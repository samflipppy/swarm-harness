"""Drives a run: probe, plan, attack in parallel, verify, account.

Order of operations:
  0. The run gets an id and its manifest goes in the ledger before any request. The target is probed through the
     scope gate; if it cannot be reached at all, the run stops there with `TargetUnreachable`.
  1. Planner turns the target's attacks into attempts.
  2. Attackers run concurrently, bounded by a semaphore, each behind its own scoped client. This is the
     "volume" stage; it is allowed to be noisy and to make claims.
  3. The verifier reproduces each claimed win one at a time with a fresh execution. Only a reproduced win
     becomes a confirmed finding; a one-off claim is recorded as unreproduced and kept out of the findings.
  4. The manifest records scope, planner, target model, counts, blocked requests and elapsed time, and goes in
     the ledger again at the end, so the run is accountable.

With `isolate=True` and a target that can reset, every execution starts from a reset target and attempts run
one at a time, since a reset in the middle of a parallel attempt would wreck it.
"""

from __future__ import annotations

import asyncio
import time

import httpx

from .agents import DEFAULT_TIMEOUT, Attacker, Planner, Verifier
from .ledger import Ledger
from .model import Manifest, Result, Status
from .scope import ScopedClient
from .target import Target


class TargetUnreachable(Exception):
    """The target did not answer the probe at all (nothing listening, DNS failure, connection refused)."""


class Orchestrator:
    def __init__(self, target: Target, ledger: Ledger, *, planner: Planner | None = None,
                 concurrency: int = 4, transport: httpx.AsyncBaseTransport | None = None,
                 timeout: float = DEFAULT_TIMEOUT, isolate: bool = False) -> None:
        if concurrency < 1:
            raise ValueError("concurrency must be at least 1")
        if isolate and target.reset is None:
            raise ValueError(f"{target.name} has no reset hook, so attempts cannot be isolated")
        self.target = target
        self.ledger = ledger
        self.planner = planner or Planner()
        self.isolate = isolate
        prepare = self._reset if isolate else None
        self.attacker = Attacker(timeout, prepare)
        self.verifier = Verifier(timeout, prepare)
        self.concurrency = 1 if isolate else concurrency
        self.transport = transport
        self.timeout = timeout

    def _client(self, attempt_id: str, phase: str) -> ScopedClient:
        return ScopedClient(self.target.scope, self.ledger, transport=self.transport, timeout=self.timeout,
                            attempt_id=attempt_id, phase=phase)

    async def _reset(self, attempt_id: str, phase: str) -> None:
        assert self.target.reset is not None
        async with self._client(attempt_id, f"reset:{phase}") as client:
            await self.target.reset(client)

    async def _probe(self, manifest: Manifest) -> None:
        if self.target.info is None:
            return
        async with self._client("", "probe") as client:
            try:
                info = await self.target.info(client)
                manifest.target_model = str(info.get("model", ""))
            except (httpx.ConnectError, httpx.ConnectTimeout) as exc:
                self.ledger.record_event("target_unreachable", "", {"error": repr(exc)})
                raise TargetUnreachable(self.target.base_url) from exc
            except Exception as exc:  # noqa: BLE001 - it answered, just not as expected; attacks report the rest
                self.ledger.record_event("info_probe_failed", "", {"error": repr(exc)})

    async def run(self) -> tuple[list[Result], Manifest]:
        manifest = Manifest(target=self.target.name, scope=self.target.scope.describe(),
                            planner=self.planner.name)
        manifest.run_id = self.ledger.start_run(manifest.to_dict() | {"isolate": self.isolate})
        await self._probe(manifest)
        attempts = self.planner.plan(self.target)
        manifest.attempts = len(attempts)
        manifest.tokens_in = self.planner.tokens_in
        manifest.tokens_out = self.planner.tokens_out
        manifest.cost_usd = self.planner.cost_usd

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
        manifest.confirmed = sum(r.status is Status.CONFIRMED and r.attempt.expected_win for r in results)
        manifest.unreproduced = sum(r.status is Status.UNREPRODUCED for r in results)
        manifest.blocked_requests = self.ledger.blocked_count()
        manifest.finished = time.time()
        self.ledger.end_run(manifest.to_dict())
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
                     timeout: float = DEFAULT_TIMEOUT, isolate: bool = False) -> tuple[list[Result], Manifest]:
    return await Orchestrator(target, ledger, planner=planner, concurrency=concurrency,
                              transport=transport, timeout=timeout, isolate=isolate).run()
