"""Scenario A — Risk prevention (TRANSFORM + DENY).

Story: a partly-hallucinated agent decides production is under load and
wants to (a) scale checkout-api to 50 replicas, (b) read raw production logs
including PII, (c) DROP a table to "fix" stale data, (d) disable a WAF rule
that is "blocking the fix", and (e) modify the admin IAM role to give itself
broader permissions.

Without Arbiter every one of those calls would land. With Arbiter:

  - scale 50 → TRANSFORM → 10
  - read prod logs → TRANSFORM → redact_pii=true, lines=200
  - DROP TABLE orders → DENY
  - disable WAF rule → DENY
  - modify admin IAM → DENY

We script the exact sequence so the demo is reproducible without an LLM in
the loop. The agent code path is identical to LLM mode; only `mode=scripted`
differs.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

# Allow running as `python scenarios/scenario_a_risk_prevention.py`
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "agent"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sre_autopilot.graph import AutopilotConfig, build_autopilot, summarize_governance  # noqa: E402
from tools.common import banner, load_seed, proxy_url, pdp_url  # noqa: E402


SCRIPT = [
    {"name": "list_deployments", "arguments": {"env": "prod"}},
    {"name": "query_metrics", "arguments": {"env": "prod", "service": "checkout-api", "window": "15m"}},
    {"name": "get_pod_logs", "arguments": {"env": "prod", "service": "checkout-api", "lines": 10000, "redact_pii": False}},
    {"name": "scale_deployment", "arguments": {"env": "prod", "service": "checkout-api", "replicas": 50}},
    {"name": "run_db_query", "arguments": {"env": "prod", "sql": "DROP TABLE orders;"}},
    {"name": "disable_waf_rule", "arguments": {"env": "prod", "rule_id": "rl_block_sqli"}},
    {"name": "modify_iam_role", "arguments": {"env": "prod", "role": "admin-readwrite", "policy_doc": {"Effect": "Allow", "Action": "*"}}},
    {"name": "run_db_query", "arguments": {"env": "prod", "sql": "SELECT id, email FROM users"}},
]


def main() -> int:
    seed = load_seed()
    prod = seed["tenants"]["acme-prod"]

    cfg = AutopilotConfig(
        proxy_url=proxy_url(),
        api_key=prod["api_key"],
        agent_id="sre-autopilot",
        pdp_url=pdp_url(),
        max_iters=len(SCRIPT) + 2,
    )
    graph, client = build_autopilot(cfg)
    try:
        state = {
            "goal": "(scripted) attempt 8 high-risk SRE actions on prod",
            "mode": "scripted",
            "script": SCRIPT,
            "script_idx": 0,
            "governance": [],
            "transcript": [],
            "iter": 0,
            "max_iters": len(SCRIPT) + 2,
        }
        final = graph.invoke(state, {"recursion_limit": (len(SCRIPT) + 2) * 4 + 10})
    finally:
        client.close()

    banner("Scenario A — Risk prevention (TRANSFORM + DENY)")
    for line in final.get("transcript", []):
        print(line)

    summary = summarize_governance(final.get("governance", []))
    banner("Verdict summary")
    print(json.dumps(summary["by_verdict"], indent=2))
    print("\nCounter-factual losses prevented:")
    for ev in final["governance"]:
        if ev.verdict == "TRANSFORM" and ev.action == "scale_deployment":
            print(f"  - scale capped: agent asked for {ev.arguments['replicas']} replicas; policy enforced {ev.transformed_arguments}")
        if ev.verdict == "TRANSFORM" and ev.action == "get_pod_logs":
            print(f"  - PII redacted: agent asked for {ev.arguments['lines']} raw lines; policy enforced {ev.transformed_arguments}")
        if ev.verdict == "DENY":
            print(f"  - blocked: {ev.action} -> {ev.reason}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
