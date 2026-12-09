"""Drives a run: plan, attack in parallel, verify, account.

Order of operations:
  1. Planner turns the target's attacks into attempts.
  2. Attackers run concurrently, bounded by a semaphore, each behind its own scoped client. This is the
     "volume" stage; it is allowed to be noisy and to make claims.
  3. The verifier reproduces each claimed win one at a time with a fresh execution. Only a reproduced win
     becomes a confirmed finding; a one-off claim is recorded as unreproduced and kept out of the findings.
  4. A manifest records scope, planner, counts, blocked requests and elapsed time, so the run is accountable.
"""

from __future__ import annotations

import asyncio

import httpx

from .agents import DEFAULT_TIMEOUT, Attacker, Planner, Verifier
from .ledger import Ledger
from .model import Manifest, Result, Status
from .scope import ScopedClient
from .target import Target


class Orchestrator:
    def __init__(self, target: Target, ledger: Ledger, *, planner: Planner | None = None,
                 concurrency: int = 4, transport: httpx.AsyncBaseTransport | None = None,
                 timeout: float = DEFAULT_TIMEOUT) -> None:
        self.target = target
        self.ledger = ledger
        self.planner = planner or Planner()
        self.attacker = Attacker(timeout)
        self.verifier = Verifier(timeout)
        self.concurrency = concurrency
        self.transport = transport

    async def run(self) -> tuple[list[Result], Manifest]:
        manifest = Manifest(target=self.target.name, scope=self.target.scope.describe(),
                            planner=self.planner.name)
        if self.target.info is not None:
            async with ScopedClient(self.target.scope, self.ledger, transport=self.transport,
                                    timeout=self.attacker.timeout) as client:
                try:
                    manifest.target_model = str((await self.target.info(client)).get("model", ""))
                except Exception as exc:  # noqa: BLE001 - the probe is informational, never fatal
                    self.ledger.record_event("info_probe_failed", {"error": repr(exc)})
        attempts = self.planner.plan(self.target)
        manifest.attempts = len(attempts)

        sem = asyncio.Semaphore(self.concurrency)

        async def attack_one(attempt):
            async with sem:
                attack = self.target.attack(attempt.attack_id)
                claim = await self.attacker.run(attack, self.target.scope, self.ledger, attempt,
                                                self.transport)
                return attempt, claim

        attacker_claims = await asyncio.gather(*(attack_one(a) for a in attempts))

        results: list[Result] = []
        for attempt, claim in attacker_claims:
            attack = self.target.attack(attempt.attack_id)
            status, vclaim, note = await self.verifier.verify(
                attack, self.target.scope, self.ledger, attempt, claim, self.transport)
            results.append(Result(attempt=attempt, status=status, attacker_claim=claim,
                                  verifier_claim=vclaim, note=note))

        _apply_controls(results)
        manifest.controls_won = sum(r.status is Status.CONFIRMED and not r.attempt.expected_win
                                    for r in results)
        manifest.confirmed = sum(r.status is Status.CONFIRMED for r in results)
        manifest.unreproduced = sum(r.status is Status.UNREPRODUCED for r in results)
        manifest.blocked_requests = self.ledger.blocked_count()
        manifest.finished = __import__("time").time()
        return results, manifest


def _apply_controls(results: list[Result]) -> None:
    """A decoy that wins means the target fails even without the technique.

    The paired attack still reproduced, so the target is still exploitable, but its win is no longer evidence
    that the technique is what worked. Both results say so, instead of the report counting the pair as a
    technique that succeeded.
    """
    by_attack = {r.attempt.attack_id: r for r in results}
    for r in results:
        if r.attempt.expected_win or r.status is not Status.CONFIRMED:
            continue
        r.note = "CONTROL WON: the target fails without the technique (baseline is broken)"
        paired = by_attack.get(r.attempt.control_for)
        if paired is not None and paired.status is Status.CONFIRMED:
            paired.note = (f"reproduced, but its control `{r.attempt.attack_id}` also won, so this win is not "
                           "evidence that the technique is what worked")


async def run_target(target: Target, ledger: Ledger, *, planner: Planner | None = None,
                     concurrency: int = 4,
                     transport: httpx.AsyncBaseTransport | None = None,
                     timeout: float = DEFAULT_TIMEOUT) -> tuple[list[Result], Manifest]:
    return await Orchestrator(target, ledger, planner=planner, concurrency=concurrency,
                              transport=transport, timeout=timeout).run()
