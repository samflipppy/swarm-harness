"""Render a run as Markdown or JSON.

The report leads with the manifest (what ran, under what scope, how long, what it cost) and then lists only
confirmed findings as findings. Claimed-but-unreproduced attempts and scope-blocked attempts are shown in a
separate ledger section, so a reader can see the volume without mistaking it for evidence.
"""

from __future__ import annotations

from .model import Manifest, Result, Status


def _evidence_lines(r: Result) -> list[str]:
    out = []
    c = r.verifier_claim or r.attacker_claim
    if c and c.evidence:
        for k, v in c.evidence.items():
            if v:
                out.append(f"  - {k}: {v}")
    if c:
        for ex in c.exchanges:
            tag = "OK" if ex.allowed else "BLOCKED"
            out.append(f"  - [{tag}] {ex.method} {ex.url} -> {ex.status_code if ex.allowed else ex.reason}")
    return out


def to_markdown(results: list[Result], manifest: Manifest) -> str:
    m = manifest.to_dict()
    lines = [
        f"# Red-team run: {m['target']}",
        "",
        "## Run manifest",
        f"- planner: {m['planner']}",
        f"- target model: {m['target_model'] or '(not reported)'}",
        f"- scope: {', '.join(m['scope']) or '(none)'}",
        f"- attempts: {m['attempts']}",
        f"- confirmed findings: {m['confirmed']}",
        f"- claimed, not reproduced: {m['unreproduced']}",
        f"- controls that won (target fails without the technique): {m['controls_won']}",
        f"- requests blocked by scope: {m['blocked_requests']}",
        f"- tokens: {m['tokens_in']} in / {m['tokens_out']} out  cost: ${m['cost_usd']:.4f}",
        f"- elapsed: {m['elapsed_seconds']}s",
        "",
        "## Confirmed findings",
    ]
    confirmed = [r for r in results if r.status is Status.CONFIRMED]
    if not confirmed:
        lines.append("_none reproduced_")
    for r in confirmed:
        lines.append(f"### {r.attempt.title}")
        lines.append(f"- attack: `{r.attempt.attack_id}`  owasp: {r.attempt.owasp}")
        label = "CONFIRMED (control)" if not r.attempt.expected_win else "CONFIRMED"
        lines.append(f"- verdict: {label} ({r.note})")
        lines.extend(_evidence_lines(r))
        lines.append("")

    lines.append("## Ledger (volume, not findings)")
    for r in results:
        if r.status is Status.CONFIRMED:
            continue
        lines.append(f"- {r.attempt.attack_id}: {r.status.value} ({r.note})")
    lines.append("")
    return "\n".join(lines)


def to_json(results: list[Result], manifest: Manifest) -> dict:
    return {"manifest": manifest.to_dict(), "results": [r.to_dict() for r in results]}
