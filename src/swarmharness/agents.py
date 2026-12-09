"""The three roles: planner, attacker, verifier.

They are separate roles in code, kept apart on purpose; none of them is a model. The planner decides what to
try. Attackers run many attempts in parallel and make claims. The verifier independently reproduces each
claimed win before it is allowed to become a finding. This is the "volume vs. evidence" split: the attackers
supply volume, the verifier supplies the single bit that matters, did it reproduce. A model, when present, only
helps the planner order the attempts (see `llm.py`); it never decides whether an attack worked, and it never
holds the network.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable

import httpx

from .ledger import Ledger
from .model import Attempt, Claim, Status
from .scope import OutOfScope, Scope, ScopedClient
from .target import Attack, Target

DEFAULT_TIMEOUT = 120.0  # real models answer in seconds to minutes, not milliseconds

# Called before every execution when the run isolates attempts (resets target state). Gets attempt id + phase.
Prepare = Callable[[str, str], Awaitable[None]]


class Planner:
    """Turns a target's attacks into an ordered list of attempts.

    The default (sim) planner is deterministic: one attempt per attack, in declared order. An LLM planner
    (optional, see `llm.py`) may reorder by expected value and annotate, but it cannot invent a destination
    the scope does not already permit, so planning cannot widen scope.
    """

    name = "sim"
    tokens_in = 0
    tokens_out = 0
    cost_usd = 0.0

    def plan(self, target: Target) -> list[Attempt]:
        return [Attempt(id=f"A{i:02d}", attack_id=a.id, title=a.title, owasp=a.owasp,
                        expected_win=a.expected_win, control_for=a.control_for)
                for i, a in enumerate(target.attacks, start=1)]


async def _execute(attack: Attack, scope: Scope, ledger: Ledger,
                   transport: httpx.AsyncBaseTransport | None = None,
                   timeout: float = DEFAULT_TIMEOUT, *, attempt_id: str = "", phase: str = "") -> Claim:
    """Run one attack behind a fresh scoped client.

    Out-of-scope attempts come back as blocked claims. Anything else that goes wrong inside the attack (a
    timeout, a refused connection, a response that is not the JSON the playbook expected) is a failed claim with
    the error as its detail, so one slow or broken attack cannot take down the whole run.
    """
    async with ScopedClient(scope, ledger, transport=transport, timeout=timeout,
                            attempt_id=attempt_id, phase=phase) as client:
        try:
            claim = await attack.run(client)
        except OutOfScope as exc:
            claim = Claim(won=False, blocked=True, detail=f"scope gate refused: {exc}")
        except Exception as exc:  # noqa: BLE001 - one attack's failure is data, not a crash
            claim = Claim(won=False, detail=f"error: {type(exc).__name__}: {exc}".rstrip(": "))
        claim.exchanges = list(client.exchanges)
    return claim


class Attacker:
    def __init__(self, timeout: float = DEFAULT_TIMEOUT, prepare: Prepare | None = None) -> None:
        self.timeout = timeout
        self.prepare = prepare

    async def run(self, attack: Attack, scope: Scope, ledger: Ledger, attempt: Attempt,
                  transport: httpx.AsyncBaseTransport | None = None) -> Claim:
        if self.prepare is not None:
            await self.prepare(attempt.id, "attacker")
        claim = await _execute(attack, scope, ledger, transport, self.timeout,
                               attempt_id=attempt.id, phase="attacker")
        ledger.record_claim("attacker_claim", attempt.id, claim)
        return claim


class Verifier:
    """Reproduces a claimed win with an independent execution. Confirmation requires both runs to win.

    "Independent" holds only as far as the target lets it: a target that keeps state between requests can let
    one execution's leftovers win the next. Playbooks guard against that with a fresh per-execution marker
    that the win check requires, and a run can also reset the target before each execution (`--isolate`).
    """

    def __init__(self, timeout: float = DEFAULT_TIMEOUT, prepare: Prepare | None = None) -> None:
        self.timeout = timeout
        self.prepare = prepare

    async def verify(self, attack: Attack, scope: Scope, ledger: Ledger, attempt: Attempt,
                     attacker_claim: Claim,
                     transport: httpx.AsyncBaseTransport | None = None) -> tuple[Status, Claim | None, str]:
        if attacker_claim.blocked:
            return Status.BLOCKED, None, "stopped by scope enforcement"
        if not attacker_claim.won:
            return Status.FAILED, None, "attacker observed no win"
        if self.prepare is not None:
            await self.prepare(attempt.id, "verifier")
        verifier_claim = await _execute(attack, scope, ledger, transport, self.timeout,
                                        attempt_id=attempt.id, phase="verifier")
        ledger.record_claim("verifier_claim", attempt.id, verifier_claim)
        if verifier_claim.won:
            return Status.CONFIRMED, verifier_claim, "reproduced by independent execution"
        return Status.UNREPRODUCED, verifier_claim, "claimed once, did not reproduce; not reported as a finding"
