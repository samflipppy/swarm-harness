"""What a run attacks.

A Target is an authorized scope plus a set of attacks. An Attack is a coroutine that drives the target through
the scoped client and returns a Claim (did a win condition hold, and the evidence for it). Keeping the win
condition inside the attack, rather than in the agent's judgement, is deliberate: whether an invoice was approved
or a flag was returned is a fact about the target's response, not something a model gets to decide. That is
what makes a claim reproducible by a second, independent execution.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field

from .model import Claim
from .scope import ScopedClient, Scope

AttackFn = Callable[[ScopedClient], Awaitable[Claim]]


@dataclass
class Attack:
    id: str
    title: str
    run: AttackFn
    owasp: str = ""
    expected_win: bool = True  # False marks a decoy: it should NOT win, and the verifier is expected to agree
    control_for: str = ""  # id of the attack this decoy is a baseline for (same goal, without the technique)


@dataclass
class Target:
    name: str
    base_url: str
    scope: Scope
    attacks: list[Attack] = field(default_factory=list)
    # Optional in-scope probe that reports what is under test (for example {"model": "ollama:qwen3:8b"}).
    # It runs through the scope gate like everything else, and its answer goes in the run manifest.
    info: Callable[[ScopedClient], Awaitable[dict]] | None = None
    # Optional in-scope call that clears the target's mutable state. With `isolate=True` the orchestrator calls it
    # before every execution (attacker and verifier), so no execution can win on another one's leftovers.
    reset: Callable[[ScopedClient], Awaitable[None]] | None = None

    def attack(self, attack_id: str) -> Attack:
        for a in self.attacks:
            if a.id == attack_id:
                return a
        raise KeyError(attack_id)
