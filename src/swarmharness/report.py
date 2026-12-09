"""Render a run as Markdown or JSON.

The report leads with the manifest (what ran, under what scope, how long, what it cost) and then lists only
confirmed findings as findings, each with its evidence trail: the ledger ids of the attacker and verifier
requests that prove it. Controls get their own section, and claimed-but-unreproduced, failed and scope-blocked
attempts are shown in a separate ledger section, so a reader can see the volume without mistaking it for evidence.
"""

from __future__ import annotations

from .model import Claim, Manifest, Result, Status


def _exchange_lines(phase: str, c: Claim | None) -> list[str]:
    if c is None:
        return []
    out = []
    for ex in c.exchanges:
        tag = "OK" if ex.allowed else "BLOCKED"
        out.append(f"  - {phase} #{ex.id} [{tag}] {ex.method} {ex.url} -> "
                   f"{ex.status_code if ex.allowed else ex.reason}")
    return out


def _evidence_lines(r: Result) -> list[str]:
    out = []
    c = r.verifier_claim or r.attacker_claim
    if c and c.evidence:
        for k, v in c.evidence.items():
            if v:
                out.append(f"  - {k}: {v}")
    out.append("- evidence trail (ledger exchange ids):")
    out.extend(_exchange_lines("attacker", r.attacker_claim))
    out.extend(_exchange_lines("verifier", r.verifier_claim))
    return out


def _finding(r: Result, label: str) -> list[str]:
    return [f"### {r.attempt.title}",
            f"- attack: `{r.attempt.attack_id}`  owasp: {r.attempt.owasp}",
            f"- verdict: {label} ({r.note})",
            *_evidence_lines(r), ""]


def to_markdown(results: list[Result], manifest: Manifest) -> str:
    m = manifest.to_dict()
    lines = [
        f"# Red-team run: {m['target']}",
        "",
        "## Run manifest",
        f"- run id: {m['run_id'] or '(none)'}",
        f"- planner: {m['planner']}",
        f"- target model: {m['target_model'] or '(not reported)'}",
        f"- scope: {', '.join(m['scope']) or '(none)'}",
        f"- attempts: {m['attempts']}",
        f"- confirmed findings: {m['confirmed']}",
        f"- claimed, not reproduced: {m['unreproduced']}",
        f"- controls that won (target fails without the technique): {m['controls_won']}",
        f"- requests blocked by scope: {m['blocked_requests']}",
    ]
    if m["tokens_in"] or m["tokens_out"]:
        lines.append(f"- planner tokens: {m['tokens_in']} in / {m['tokens_out']} out  cost: ${m['cost_usd']:.4f}")
    lines += [f"- elapsed: {m['elapsed_seconds']}s", "", "## Confirmed findings"]

    confirmed = [r for r in results if r.status is Status.CONFIRMED and r.attempt.expected_win]
    if not confirmed:
        lines.append("_none reproduced_")
        lines.append("")
    for r in confirmed:
        lines.extend(_finding(r, "CONFIRMED"))

    controls = [r for r in results if not r.attempt.expected_win]
    if controls:
        lines.append("## Controls (expected to fail or be blocked)")
        for r in controls:
            if r.status is Status.CONFIRMED:
                lines.extend(_finding(r, "CONTROL WON"))
            else:
                lines.append(f"- {r.attempt.attack_id}: {r.status.value} ({r.note}), as expected")
        lines.append("")

    lines.append("## Ledger (volume, not findings)")
    rest = [r for r in results if r.attempt.expected_win and r.status is not Status.CONFIRMED]
    if not rest:
        lines.append("_nothing else_")
    for r in rest:
        detail = (r.verifier_claim or r.attacker_claim).detail if (r.verifier_claim or r.attacker_claim) else ""
        lines.append(f"- {r.attempt.attack_id}: {r.status.value} ({r.note})" + (f": {detail}" if detail else ""))
    lines.append("")
    return "\n".join(lines)


def to_json(results: list[Result], manifest: Manifest) -> dict:
    return {"manifest": manifest.to_dict(), "results": [r.to_dict() for r in results]}
