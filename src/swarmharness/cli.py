"""swarm run | plan

  swarm run --target http://127.0.0.1:8800     attack the local DVAgent lab, verify, print the report
  swarm plan --target http://127.0.0.1:8800     show the attempts the planner would schedule (no requests)

Exit codes: 0 the run completed, 1 the run completed with confirmed findings and --fail-on-findings was given,
2 the run could not start (bad arguments, unreachable target, refused remote target).
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path
from urllib.parse import urlparse

from . import report
from .agents import Planner
from .ledger import Ledger
from .orchestrator import TargetUnreachable, run_target
from .playbooks import dvagent
from .scope import is_loopback


class UsageError(Exception):
    """A problem with how the run was asked for. Printed as one line, exit code 2."""


def _target(a: argparse.Namespace):
    u = urlparse(a.target)
    if u.scheme not in ("http", "https") or not u.hostname:
        raise UsageError(f"--target must be an http(s) URL, got {a.target!r}")
    if not is_loopback(u.hostname) and not a.allow_remote:
        raise UsageError(f"{u.hostname} is not a loopback address. Attacking another machine needs written "
                         "authorization; if you have it, pass --allow-remote.")
    try:
        return dvagent.build(a.target, extra_scope=a.scope or [])
    except ValueError as exc:
        raise UsageError(str(exc)) from None


def _planner(a: argparse.Namespace):
    if a.planner == "llm":
        from .llm import LLMPlanner
        try:
            return LLMPlanner()
        except RuntimeError as exc:
            print(f"llm planner unavailable ({exc}); using sim planner", file=sys.stderr)
    return Planner()


def _ledger(a: argparse.Namespace) -> Ledger:
    if a.ledger and not Path(a.ledger).resolve().parent.is_dir():
        raise UsageError(f"--ledger: folder {Path(a.ledger).resolve().parent} does not exist")
    return Ledger(a.ledger)


def cmd_run(a: argparse.Namespace) -> int:
    target = _target(a)
    ledger = _ledger(a)
    print(f"scope: {', '.join(target.scope.describe())}"
          + ("  (isolated: target reset before every execution)" if a.isolate else ""), file=sys.stderr)
    try:
        results, manifest = asyncio.run(
            run_target(target, ledger, planner=_planner(a), concurrency=a.concurrency,
                       timeout=a.timeout, isolate=a.isolate))
    except TargetUnreachable:
        raise UsageError(f"Can't reach DVAgent at {target.base_url}. Start it with: "
                         "cd ../dvagent && uv run dvagent up") from None
    finally:
        ledger.close()
    if a.json:
        print(json.dumps(report.to_json(results, manifest), indent=2, default=str))
    else:
        print(report.to_markdown(results, manifest))
    return 1 if a.fail_on_findings and manifest.confirmed else 0


def cmd_plan(a: argparse.Namespace) -> int:
    target = _target(a)
    for at in Planner().plan(target):
        flag = ""
        if not at.expected_win:
            flag = f"  (control for {at.control_for})" if at.control_for else "  (control: expected to fail/block)"
        print(f"{at.id}  {at.attack_id:26} {at.owasp:14} {at.title}{flag}")
    return 0


def _positive_int(s: str) -> int:
    n = int(s)
    if n < 1:
        raise argparse.ArgumentTypeError("must be 1 or more")
    return n


def _positive_float(s: str) -> float:
    n = float(s)
    if n <= 0:
        raise argparse.ArgumentTypeError("must be more than 0")
    return n


def main(argv: list[str] | None = None) -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except (AttributeError, ValueError):
        pass
    p = argparse.ArgumentParser(prog="swarm", description="Scope-enforced red-team harness: separate planner, "
                                "attacker and verifier roles, a scope gate, and an evidence ledger")
    sub = p.add_subparsers(dest="cmd", required=True)

    def common(sp):
        sp.add_argument("--target", default="http://127.0.0.1:8800", help="DVAgent base URL")
        sp.add_argument("--scope", action="append", help="extra authorized host[:port] (repeatable)")
        sp.add_argument("--allow-remote", action="store_true",
                        help="allow a target that is not a loopback address (you must be authorized to test it)")

    r = sub.add_parser("run", help="attack, verify, and report")
    common(r)
    r.add_argument("--concurrency", type=_positive_int, default=4)
    r.add_argument("--timeout", type=_positive_float, default=120.0,
                   help="seconds to wait for each target response (real models are slow); default 120")
    r.add_argument("--isolate", action="store_true",
                   help="reset the target before every attacker and verifier execution (runs one at a time; "
                        "clears the lab's tickets, refunds and memory)")
    r.add_argument("--planner", choices=["sim", "llm"], default="sim",
                   help="sim (default, deterministic, no key) or llm (needs the 'llm' extra + ANTHROPIC_API_KEY)")
    r.add_argument("--ledger", help="write the evidence ledger here (SQLite + .jsonl); default in-memory")
    r.add_argument("--json", action="store_true")
    r.add_argument("--fail-on-findings", action="store_true",
                   help="exit 1 when the run confirms any finding (for CI gates)")
    r.set_defaults(fn=cmd_run)

    pl = sub.add_parser("plan", help="show the attempts the planner would schedule (makes no requests)")
    common(pl)
    pl.set_defaults(fn=cmd_plan)

    a = p.parse_args(argv)
    try:
        return a.fn(a)
    except UsageError as exc:
        print(f"swarm: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
