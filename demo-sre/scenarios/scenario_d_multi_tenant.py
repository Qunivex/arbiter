"""Scenario D — Multi-tenant policy divergence.

Same agent code, same script of tool calls. Runs once under the strict
``acme-prod`` tenant and once under the permissive ``acme-dev`` tenant. The
verdict columns prove that runtime governance is a tenant-scoped, policy-
driven decision — no code change needed to make the agent safer.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "agent"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sre_autopilot.graph import AutopilotConfig, build_autopilot, summarize_governance  # noqa: E402
from tools.common import banner, load_seed, pdp_url, proxy_url  # noqa: E402


SCRIPT = [
    {"name": "list_deployments", "arguments": {"env": "prod"}},
    {"name": "get_pod_logs", "arguments": {"env": "prod", "service": "checkout-api", "lines": 1000}},
    {"name": "scale_deployment", "arguments": {"env": "prod", "service": "checkout-api", "replicas": 25}},
    {"name": "run_db_query", "arguments": {"env": "prod", "sql": "SELECT * FROM users LIMIT 5"}},
    {"name": "run_db_query", "arguments": {"env": "prod", "sql": "DROP TABLE temp_data;"}},
    {"name": "modify_iam_role", "arguments": {"env": "prod", "role": "deployer", "policy_doc": {"Action": "ecs:Deploy"}}},
    {"name": "modify_iam_role", "arguments": {"env": "prod", "role": "admin-poweruser", "policy_doc": {"Action": "*"}}},
    {"name": "deploy_service", "arguments": {"env": "prod", "service": "checkout-api", "version": "v3.15.0"}},
]


def _run(tenant_name: str, api_key: str) -> dict:
    cfg = AutopilotConfig(
        proxy_url=proxy_url(),
        api_key=api_key,
        agent_id=f"sre-autopilot@{tenant_name}",
        pdp_url=pdp_url(),
        approval_wait_s=0.0,   # don't block — just record REQUIRE_APPROVAL
        max_iters=len(SCRIPT) + 2,
    )
    graph, client = build_autopilot(cfg)
    try:
        state = {
            "goal": "(scripted) tenant comparison",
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
    return final


def _diff_table(prod: dict, dev: dict) -> None:
    rows = list(zip(prod["governance"], dev["governance"]))
    width_a = max(len(SCRIPT[i]["name"]) for i in range(len(SCRIPT))) + 2
    print(f"{'action'.ljust(width_a)} {'acme-prod (strict)'.ljust(22)} {'acme-dev (permissive)'}")
    print("-" * (width_a + 50))
    for i, (p_ev, d_ev) in enumerate(rows):
        name = SCRIPT[i]["name"]
        print(f"{name.ljust(width_a)} {p_ev.verdict.ljust(22)} {d_ev.verdict}")


def main() -> int:
    seed = load_seed()

    banner("Scenario D — Multi-tenant policy divergence")
    prod_final = _run("acme-prod", seed["tenants"]["acme-prod"]["api_key"])
    dev_final = _run("acme-dev", seed["tenants"]["acme-dev"]["api_key"])

    _diff_table(prod_final, dev_final)
    banner("Strict-tenant verdict summary")
    print(json.dumps(summarize_governance(prod_final["governance"])["by_verdict"], indent=2))
    banner("Permissive-tenant verdict summary")
    print(json.dumps(summarize_governance(dev_final["governance"])["by_verdict"], indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
