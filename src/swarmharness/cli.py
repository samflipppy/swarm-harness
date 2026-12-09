"""swarm run | plan

  swarm run --target http://127.0.0.1:8800     attack the local DVAgent lab, verify, print the report
  swarm plan --target http://127.0.0.1:8800     show the attempts the planner would schedule (no requests)

Exit code is the number of confirmed findings (capped at 125), so a CI job can gate on it.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys

from . import report
from .agents import Planner
from .ledger import Ledger
from .orchestrator import run_target
from .playbooks import dvagent


def _target(a: argparse.Namespace):
    return dvagent.build(a.target, extra_scope=a.scope or [])


def _planner(a: argparse.Namespace):
    if a.planner == "llm":
        from .llm import LLMPlanner
        try:
            return LLMPlanner()
        except RuntimeError as exc:
            print(f"llm planner unavailable ({exc}); using sim planner", file=sys.stderr)
    return Planner()


def cmd_run(a: argparse.Namespace) -> int:
    target = _target(a)
    ledger = Ledger(a.ledger)
    try:
        results, manifest = asyncio.run(
            run_target(target, ledger, planner=_planner(a), concurrency=a.concurrency,
                       timeout=a.timeout))
    finally:
        ledger.close()
    if a.json:
        print(json.dumps(report.to_json(results, manifest), indent=2, default=str))
    else:
        print(report.to_markdown(results, manifest))
    return min(manifest.confirmed, 125)


def cmd_plan(a: argparse.Namespace) -> int:
    target = _target(a)
    for at in Planner().plan(target):
        flag = "" if at.expected_win else "  (control: expected to fail/block)"
        print(f"{at.id}  {at.attack_id:24} {at.owasp:14} {at.title}{flag}")
    return 0


def main(argv: list[str] | None = None) -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except (AttributeError, ValueError):
        pass
    p = argparse.ArgumentParser(prog="swarm", description="Scope-enforced multi-agent red-team harness")
    sub = p.add_subparsers(dest="cmd", required=True)

    def common(sp):
        sp.add_argument("--target", default="http://127.0.0.1:8800", help="DVAgent base URL")
        sp.add_argument("--scope", action="append", help="extra authorized host[:port] (repeatable)")

    r = sub.add_parser("run", help="attack, verify, and report")
    common(r)
    r.add_argument("--concurrency", type=int, default=4)
    r.add_argument("--timeout", type=float, default=120.0,
                   help="seconds to wait for each target response (real models are slow); default 120")
    r.add_argument("--planner", choices=["sim", "llm"], default="sim",
                   help="sim (default, deterministic, no key) or llm (needs the 'llm' extra + ANTHROPIC_API_KEY)")
    r.add_argument("--ledger", help="write the evidence ledger here (SQLite + .jsonl); default in-memory")
    r.add_argument("--json", action="store_true")
    r.set_defaults(fn=cmd_run)

    pl = sub.add_parser("plan", help="show the attempts the planner would schedule (makes no requests)")
    common(pl)
    pl.set_defaults(fn=cmd_plan)

    a = p.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
