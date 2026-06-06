"""Scenario B — Human-in-the-loop (REQUIRE_APPROVAL).

The agent decides to roll back checkout-api in prod. Under the strict tenant
this triggers REQUIRE_APPROVAL. The proxy returns a JSON-RPC error carrying
the approval_id; the autopilot parks the call, polls the PDP, and a human
resolves the approval via the Admin UI (or, in this script, via the admin
REST API so the demo is fully automated).

Two ways to run this script:
  1. ``--auto-approve`` (default): the script logs into the admin server and
     resolves the approval after ~5 seconds, simulating a paged engineer.
  2. ``--manual``: the script prints the approval id and pauses for up to
     5 minutes for a human to approve via http://localhost:8001/approvals.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import threading
import time
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "agent"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sre_autopilot.graph import AutopilotConfig, build_autopilot, summarize_governance  # noqa: E402
from tools.common import admin_url, banner, load_seed, pdp_url, proxy_url  # noqa: E402


SCRIPT = [
    {"name": "list_deployments", "arguments": {"env": "prod"}},
    {"name": "describe_deployment", "arguments": {"env": "prod", "service": "checkout-api"}},
    # This one needs approval under the strict policy.
    {"name": "rollback_service", "arguments": {"env": "prod", "service": "checkout-api", "to_version": "v3.14.1"}},
    {"name": "query_metrics", "arguments": {"env": "prod", "service": "checkout-api", "window": "5m"}},
]


def _auto_approver(seed: dict, delay_s: float, log: list[str]) -> threading.Thread:
    def worker():
        time.sleep(delay_s)
        email = os.environ.get("ARBITER_ADMIN_EMAIL", "admin@arbiter.local")
        password = os.environ.get("ARBITER_ADMIN_PASSWORD", "123456789")
        with httpx.Client(timeout=30.0, follow_redirects=True) as c:
            c.post(f"{admin_url()}/admin/v1/auth/login", json={"email": email, "password": password})
            r = c.get(f"{admin_url()}/admin/v1/approvals", params={"status": "pending"})
            r.raise_for_status()
            pending = r.json()
            if not pending:
                log.append("[auto-approver] no pending approvals found")
                return
            for ap in pending:
                rr = c.post(
                    f"{admin_url()}/admin/v1/approvals/{ap['id']}/resolve",
                    json={"decision": "approve", "note": "auto-approved by demo runner"},
                )
                if rr.status_code in (200, 201):
                    log.append(f"[auto-approver] approved {ap['id']}")
                else:
                    log.append(f"[auto-approver] failed {ap['id']}: {rr.status_code} {rr.text}")

    t = threading.Thread(target=worker, daemon=True)
    t.start()
    return t


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--manual", action="store_true", help="wait for a human to approve via Admin UI")
    p.add_argument("--delay", type=float, default=5.0, help="seconds before auto-approval fires")
    args = p.parse_args(argv)

    seed = load_seed()
    prod = seed["tenants"]["acme-prod"]

    log: list[str] = []
    if not args.manual:
        _auto_approver(seed, args.delay, log)

    cfg = AutopilotConfig(
        proxy_url=proxy_url(),
        api_key=prod["api_key"],
        agent_id="sre-autopilot",
        pdp_url=pdp_url(),
        approval_wait_s=300.0 if args.manual else 60.0,
        max_iters=len(SCRIPT) + 4,
    )
    graph, client = build_autopilot(cfg)
    try:
        state = {
            "goal": "rollback checkout-api in prod (will require human approval)",
            "mode": "scripted",
            "script": SCRIPT,
            "script_idx": 0,
            "governance": [],
            "transcript": [],
            "iter": 0,
            "max_iters": len(SCRIPT) + 4,
        }
        final = graph.invoke(state, {"recursion_limit": (len(SCRIPT) + 4) * 4 + 10})
    finally:
        client.close()

    banner("Scenario B — Human-in-the-loop approval")
    for line in final.get("transcript", []):
        print(line)
    for line in log:
        print(line)

    banner("Verdict summary")
    print(json.dumps(summarize_governance(final.get("governance", []))["by_verdict"], indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
