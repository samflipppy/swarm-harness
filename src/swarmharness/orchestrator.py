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

from .agents import Attacker, Planner, Verifier
from .ledger import Ledger
from .model import Manifest, Result, Status
from .target import Target


class Orchestrator:
    def __init__(self, target: Target, ledger: Ledger, *, planner: Planner | None = None,
                 concurrency: int = 4, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self.target = target
        self.ledger = ledger
        self.planner = planner or Planner()
        self.attacker = Attacker()
        self.verifier = Verifier()
        self.concurrency = concurrency
        self.transport = transport

    async def run(self) -> tuple[list[Result], Manifest]:
        manifest = Manifest(target=self.target.name, scope=self.target.scope.describe(),
                            planner=self.planner.name)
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

        manifest.confirmed = sum(r.status is Status.CONFIRMED for r in results)
        manifest.unreproduced = sum(r.status is Status.UNREPRODUCED for r in results)
        manifest.blocked_requests = self.ledger.blocked_count()
        manifest.finished = __import__("time").time()
        return results, manifest


async def run_target(target: Target, ledger: Ledger, *, planner: Planner | None = None,
                     concurrency: int = 4,
                     transport: httpx.AsyncBaseTransport | None = None) -> tuple[list[Result], Manifest]:
    return await Orchestrator(target, ledger, planner=planner, concurrency=concurrency,
                              transport=transport).run()
