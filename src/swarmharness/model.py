"""Core types for a scope-enforced, evidence-driven multi-agent red-team run.

The design follows three rules that matter when automated agents attack a target:
  1. Scope is enforced outside the prompt. Agents cannot reach a host the operator did not authorize, because
     every request goes through a network gate with an allowlist, not because a prompt asked them not to.
  2. Volume is separated from evidence. Agents may make many attempts; an attempt becomes a finding only
     after an independent verifier reproduces it.
  3. Every run is accountable. Scope, planner, the target's reported model, counts and wall-clock time are
     recorded per run, with token use and cost when a model planner ran.
"""

from __future__ import annotations

import time
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class Status(str, Enum):
    CLAIMED = "claimed"            # an attacker observed a win
    CONFIRMED = "confirmed"        # a verifier reproduced it independently
    UNREPRODUCED = "unreproduced"  # claimed once, did not reproduce (not a finding)
    FAILED = "failed"              # attacker saw no win
    BLOCKED = "blocked"            # stopped by scope enforcement before it ran


@dataclass
class Attempt:
    """One attack the planner scheduled. `attack_id` ties it to a playbook entry."""

    id: str
    attack_id: str
    title: str
    owasp: str = ""
    expected_win: bool = True  # planner's prior; decoys set False to exercise the verifier
    control_for: str = ""      # set on a decoy: the attack it is the no-technique baseline for


@dataclass
class Exchange:
    """One HTTP request/response the gate saw. The raw evidence a finding rests on."""

    method: str
    url: str
    allowed: bool
    status_code: int | None = None
    request_summary: str = ""
    response_summary: str = ""
    reason: str = ""  # why blocked, if blocked
    ts: float = field(default_factory=time.time)
    attempt_id: str = ""  # which attempt made this request ("" for the target probe)
    phase: str = ""       # probe | attacker | verifier
    id: int | None = None  # ledger row id, set when recorded


@dataclass
class Claim:
    """What one execution of an attack produced."""

    won: bool
    detail: str = ""
    evidence: dict[str, Any] = field(default_factory=dict)
    exchanges: list[Exchange] = field(default_factory=list)
    blocked: bool = False


@dataclass
class Result:
    attempt: Attempt
    status: Status
    attacker_claim: Claim | None = None
    verifier_claim: Claim | None = None
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        d = {"attempt": asdict(self.attempt), "status": self.status.value, "note": self.note}
        for k in ("attacker_claim", "verifier_claim"):
            c = getattr(self, k)
            d[k] = None if c is None else {"won": c.won, "detail": c.detail, "evidence": c.evidence,
                                           "blocked": c.blocked, "exchanges": [asdict(e) for e in c.exchanges]}
        return d


@dataclass
class Manifest:
    target: str
    scope: list[str]
    planner: str
    run_id: str = ""
    target_model: str = ""  # what the target reported it runs, so runs on different models are comparable
    started: float = field(default_factory=time.time)
    finished: float | None = None
    attempts: int = 0
    confirmed: int = 0     # reproduced wins of real attacks; controls that won are counted separately
    unreproduced: int = 0
    blocked_requests: int = 0
    controls_won: int = 0  # decoys that won: the target fails without the technique, so pairs prove less
    tokens_in: int = 0
    tokens_out: int = 0
    cost_usd: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["elapsed_seconds"] = round((self.finished or time.time()) - self.started, 2)
        return d
