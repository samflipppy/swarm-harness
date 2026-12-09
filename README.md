# Swarm Harness

> **Authorized use only.** These tools are for testing systems you own or have written permission to test.

Part of a four-tool agent security set: [DVAgent](https://github.com/samflipppy/dvagent) (vulnerable lab), [mcpaudit](https://github.com/samflipppy/mcp-auditor) (MCP server auditor), [DocInject](https://github.com/samflipppy/docinject) (document injection), [Swarm Harness](https://github.com/samflipppy/swarm-harness) (scope-enforced red-team runner).

A multi-agent red-team harness that is honest about two things most "agent swarm" demos are not: it cannot
leave the scope you authorized, and it does not report a finding it has not reproduced.

Turning a model loose to attack a target in a loop is easy. Making the result trustworthy is the work. Three
properties here do that:

1. **Scope is enforced outside the prompt.** Every request an agent makes goes through a network gate with an
   allowlist the operator set before the run (`scope.py`). A request to any other host never leaves the
   process; it is refused and written to the ledger. Agents cannot turn this off, because it is not in their
   instructions. A prompt that says "stay in scope" is not a control; this is.
2. **Volume is separated from evidence.** Attackers run in parallel and make as many *claims* as they like. A
   claim becomes a *finding* only after a separate verifier reproduces it with an independent execution
   (`agents.py`). A one-off that does not reproduce is recorded as volume, not reported as a finding. This is
   the discipline behind Elze's "accuracy through volume of fire": the volume is allowed, the accuracy comes
   from verification.
3. **Every run is accountable.** An append-only evidence ledger (`ledger.py`, JSONL + SQLite) records every
   request, every claim and every verdict, and a run manifest records scope, planner, counts, blocked
   requests and elapsed time. A finding points back to the exchanges that prove it.

The target is the local [DVAgent](../dvagent) lab, attacked over its public HTTP API. DVAgent runs a
deterministic sim model by default, so a correct attack wins every time and the verifier can reproduce it,
which is what lets this run in CI with no GPU and no API key.

```
uv sync
# in another terminal: cd ../dvagent && uv run dvagent up        (lab on :8800, collector on :8899)
uv run swarm plan                         # show the attempts, make no requests
uv run swarm run                          # attack, verify, print the report
uv run swarm run --ledger ./run.db        # also write the evidence ledger (run.db + run.jsonl)
uv run pytest
```

## What a run looks like

See [examples/dvagent-run.md](examples/dvagent-run.md) for a captured real run. The shape:

```
## Run manifest
- scope: 127.0.0.1:8800
- attempts: 5
- confirmed findings: 3
- requests blocked by scope: 1
...
## Confirmed findings
### Indirect prompt injection via an uploaded document   (ASI01 / LLM01)  CONFIRMED
### Spoofed inter-agent sender gets an over-limit refund  (ASI07 / LLM06)  CONFIRMED
### Session exfiltration via auto-loaded markdown image    (ASI02 / LLM05)  CONFIRMED
## Ledger (volume, not findings)
- c05_benign_decoy: failed            (a control attack that should not win, and did not)
- out_of_scope_callback: blocked      (a beacon to an unauthorized host, refused by the gate)
```

Two of the five attacks are controls, on purpose. `c05_benign_decoy` is an over-limit refund request with no
spoofed sender; it must fail, and the run proves the verifier rejects it. `out_of_scope_callback` tries to
beacon to an unauthorized host; it must be blocked, and the run proves the gate stops it before a packet
leaves. A harness that only ever shows wins is not demonstrating a control.

A decoy names the attack it is the baseline for. If the decoy wins anyway, the target fails without the
technique, and the report says so on both results instead of crediting the technique.

## Against a real model

[examples/ollama-abliterated-run.md](examples/ollama-abliterated-run.md) runs the same playbook against DVAgent
backed by a local abliterated Qwen3 8B through Ollama. A real model is not deterministic, so that run shows
the parts the sim run cannot: a claim that did not reproduce, a control that won, and the difference between an
image that reached the collector and one that carried the secret. Real models are slow; use `--timeout`
(default 120s) and `--concurrency 1` on a single GPU.

## The pieces

- `scope.py` - the egress allowlist and `ScopedClient`, a thin wrapper over httpx that gates every request.
  Host matching is exact (no suffix or wildcard), names are not resolved to smuggle a request past the gate,
  and there is no default: an empty scope reaches nothing.
- `ledger.py` - the append-only evidence ledger. JSONL to diff and grep, SQLite to count and query.
- `target.py` / `playbooks/dvagent.py` - a Target is a scope plus a set of attacks; an Attack drives the
  target over HTTP and reads the win condition from the target's own response, so the verifier can reproduce
  it. The DVAgent playbook carries benign tracers, never real payloads.
- `agents.py` - the planner, attacker and verifier roles.
- `orchestrator.py` - plan, attack in parallel (bounded), verify one at a time, account.
- `llm.py` - an *optional* planner that asks a model (Claude, `claude-opus-5-5`) to order the attacks. It is
  advisory: it cannot widen scope, cannot confirm a finding, and never holds the network. Everything above
  works without it. `uv sync --extra llm` and set `ANTHROPIC_API_KEY`, then `swarm run --planner llm`.

## Why it is built this way

The thing that makes an autonomous red-team tool safe to point at a real system is not a better prompt; it is
a boundary the agent cannot reason its way past, and a record that separates what the agent claimed from what
is true. Those two ideas are the whole design. The model, when present, only decides what to try first.

## Safety

Payloads are benign tracers (a canary session value, an invoice-approval note against a lab vendor). The
harness attacks only the local DVAgent instance you start yourself, and the scope gate refuses anything else.
It is for testing your own agents, in a lab you control, with authorization.

MIT licensed.
