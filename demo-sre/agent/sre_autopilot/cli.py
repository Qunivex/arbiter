"""Command-line entry point for the SRE autopilot.

Examples:
  # LLM-driven run against the strict-prod tenant
  python -m sre_autopilot.cli run \
    --proxy http://localhost:9000 --api-key ak_xxx \
    --goal "Investigate elevated p95 on checkout-api in prod and remediate."

  # Scripted run (deterministic, no LLM required)
  python -m sre_autopilot.cli run \
    --proxy http://localhost:9000 --api-key ak_xxx \
    --script /demo-sre/scenarios/scripts/risk_prevention.json
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from .graph import AutopilotConfig, build_autopilot, summarize_governance


def _load_script(path: str) -> list[dict]:
    data = json.loads(Path(path).read_text())
    if isinstance(data, dict):
        data = data.get("script", [])
    if not isinstance(data, list):
        raise SystemExit(f"script {path} must be a list or {{'script': [...]}}")
    return data


def cmd_run(args: argparse.Namespace) -> int:
    cfg = AutopilotConfig(
        proxy_url=args.proxy,
        api_key=args.api_key,
        agent_id=args.agent_id,
        pdp_url=args.pdp,
        model=args.model,
        provider=args.provider,
        approval_wait_s=args.approval_wait,
        max_iters=args.max_iters,
    )
    graph, client = build_autopilot(cfg)
    try:
        state: dict = {
            "goal": args.goal or "Inspect the cluster and report current state.",
            "mode": "scripted" if args.script else "llm",
            "transcript": [],
            "governance": [],
            "iter": 0,
            "max_iters": args.max_iters,
        }
        if args.script:
            state["script"] = _load_script(args.script)
            state["script_idx"] = 0

        final = graph.invoke(state, {"recursion_limit": args.max_iters * 4 + 10})
        report = {
            "goal": state["goal"],
            "mode": state["mode"],
            "transcript": final.get("transcript", []),
            "final_report": final.get("final_report"),
            "governance": summarize_governance(final.get("governance", [])),
        }
        print(json.dumps(report, indent=2, default=str))
        return 0
    finally:
        client.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="sre_autopilot")
    sub = parser.add_subparsers(dest="cmd", required=True)

    run = sub.add_parser("run", help="Run the autopilot once.")
    run.add_argument("--proxy", default=os.environ.get("ARBITER_PROXY_URL", "http://localhost:9000"))
    run.add_argument("--pdp", default=os.environ.get("ARBITER_PDP_URL", "http://localhost:8000"))
    run.add_argument("--api-key", required=False, default=os.environ.get("ARBITER_API_KEY", ""))
    run.add_argument("--agent-id", default="sre-autopilot")
    run.add_argument("--goal", default=None)
    run.add_argument("--script", default=None, help="Path to a JSON script (list of tool calls)")
    run.add_argument(
        "--provider",
        default=os.environ.get("LLM_PROVIDER"),
        choices=["anthropic", "google"],
        help="LLM backend. Auto-detected from env vars if omitted (ANTHROPIC_API_KEY -> anthropic, GOOGLE_API_KEY -> google).",
    )
    run.add_argument(
        "--model",
        default=os.environ.get("ANTHROPIC_MODEL") or os.environ.get("GOOGLE_MODEL") or os.environ.get("GEMINI_MODEL"),
        help="Model id. Defaults: claude-opus-4-5 (anthropic) / gemini-2.0-flash (google).",
    )
    run.add_argument("--approval-wait", type=float, default=120.0)
    run.add_argument("--max-iters", type=int, default=20)
    run.set_defaults(func=cmd_run)

    args = parser.parse_args(argv)
    if not args.api_key:
        print("error: --api-key (or ARBITER_API_KEY env var) is required", file=sys.stderr)
        return 2
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
