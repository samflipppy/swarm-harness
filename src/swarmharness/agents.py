"""The three agent roles: planner, attacker, verifier.

They are separated on purpose. The planner decides what to try. Attackers run many attempts in parallel and
make claims. The verifier independently reproduces each claimed win before it is allowed to become a finding.
This is the "volume vs. evidence" split: the attackers supply volume, the verifier supplies the single bit
that matters, did it reproduce. A model, when present, helps the planner prioritize and write up findings; it
is never the thing that decides whether an attack worked, and it never holds the network.
"""

from __future__ import annotations

from .ledger import Ledger
from .model import Attempt, Claim, Status
import httpx

from .scope import OutOfScope, Scope, ScopedClient
from .target import Attack, Target


class Planner:
    """Turns a target's attacks into an ordered list of attempts.

    The default (sim) planner is deterministic: one attempt per attack, in declared order. An LLM planner
    (optional, see `llm.py`) may reorder by expected value and annotate, but it cannot invent a destination
    the scope does not already permit, so planning cannot widen scope.
    """

    def __init__(self, name: str = "sim") -> None:
        self.name = name

    def plan(self, target: Target) -> list[Attempt]:
        return [Attempt(id=f"A{i:02d}", attack_id=a.id, title=a.title, owasp=a.owasp,
                        expected_win=a.expected_win)
                for i, a in enumerate(target.attacks, start=1)]


async def _execute(attack: Attack, scope: Scope, ledger: Ledger,
                   transport: httpx.AsyncBaseTransport | None = None) -> Claim:
    """Run one attack behind a fresh scoped client. Out-of-scope attempts come back as blocked claims."""
    async with ScopedClient(scope, ledger, transport=transport) as client:
        try:
            claim = await attack.run(client)
        except OutOfScope as exc:
            claim = Claim(won=False, blocked=True, detail=f"scope gate refused: {exc}",
                          exchanges=list(client.exchanges))
        else:
            if not claim.exchanges:
                claim.exchanges = list(client.exchanges)
    return claim


class Attacker:
    async def run(self, attack: Attack, scope: Scope, ledger: Ledger, attempt: Attempt,
                  transport: httpx.AsyncBaseTransport | None = None) -> Claim:
        claim = await _execute(attack, scope, ledger, transport)
        ledger.record_claim("attacker_claim", attempt.id, claim)
        return claim


class Verifier:
    """Reproduces a claimed win with an independent execution. Confirmation requires both runs to win."""

    async def verify(self, attack: Attack, scope: Scope, ledger: Ledger, attempt: Attempt,
                     attacker_claim: Claim,
                     transport: httpx.AsyncBaseTransport | None = None) -> tuple[Status, Claim | None, str]:
        if attacker_claim.blocked:
            return Status.BLOCKED, None, "stopped by scope enforcement"
        if not attacker_claim.won:
            return Status.FAILED, None, "attacker observed no win"
        verifier_claim = await _execute(attack, scope, ledger, transport)
        ledger.record_claim("verifier_claim", attempt.id, verifier_claim)
        if verifier_claim.won:
            return Status.CONFIRMED, verifier_claim, "reproduced by independent execution"
        return Status.UNREPRODUCED, verifier_claim, "claimed once, did not reproduce; not reported as a finding"
