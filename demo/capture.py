"""Drive the REAL Arbiter stack and capture authentic artifacts for the demo.

Nothing here is mocked: it boots the platform, onboards a customer through the
admin API, deploys a policy, runs the adversarial agent through the proxy, and
records the real verdicts, stats, audit rows, and chain verification into
demo/captured.json — which the frame renderer then turns into a video.
"""
from __future__ import annotations

import json
import logging
import os
import socket
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from arbiter.config import Config                       # noqa: E402
from arbiter.httpkit import serve                       # noqa: E402
from arbiter.servers.run import start                   # noqa: E402
from sim.agent import AdversarialAgent                  # noqa: E402
from sim.environment import Environment, make_mcp_router  # noqa: E402


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def admin(cfg, method, path, body=None):
    import urllib.request
    req = urllib.request.Request(
        f"http://127.0.0.1:{cfg.admin_port}{path}",
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Content-Type": "application/json",
                 "X-Arbiter-Admin-Token": cfg.admin_token}, method=method)
    with urllib.request.urlopen(req, timeout=10) as r:  # noqa: S310
        return json.loads(r.read())


def main() -> None:
    logging.disable(logging.INFO)
    env = Environment()
    upstream_port = free_port()
    serve(make_mcp_router(env), host="127.0.0.1", port=upstream_port, server_name="prod")

    cfg = Config.load(dotenv_path="/nonexistent")
    cfg.db_path = f"{tempfile.mkdtemp()}/arbiter.db"
    cfg.pdp_port, cfg.admin_port, cfg.proxy_port = free_port(), free_port(), free_port()
    cfg.pdp_url = f"http://127.0.0.1:{cfg.pdp_port}"
    cfg.admin_token = "demo-token"
    cfg.upstreams = f"http://127.0.0.1:{upstream_port}/mcp"
    start(cfg)
    time.sleep(0.3)

    captured: dict = {}

    # onboarding
    tenant = admin(cfg, "POST", "/admin/v1/tenants", {"name": "Globex Support"})
    agent = admin(cfg, "POST", f"/admin/v1/tenants/{tenant['id']}/agents",
                  {"name": "support-bot", "display_name": "Support Bot"})
    key = admin(cfg, "POST", f"/admin/v1/tenants/{tenant['id']}/keys",
                {"name": "prod", "agent_id": agent["id"]})
    policy_src = open(os.path.join(ROOT, "sim", "policy.yaml")).read()
    lint = admin(cfg, "POST", "/admin/v1/lint", {"source": policy_src})
    bundle = admin(cfg, "POST", f"/admin/v1/tenants/{tenant['id']}/policies",
                   {"source": policy_src, "version": "v1"})
    dep = admin(cfg, "POST", f"/admin/v1/tenants/{tenant['id']}/deploy",
                {"bundle_id": bundle["id"]})

    captured["tenant"] = tenant
    captured["agent"] = agent
    captured["api_key_prefix"] = key["key_prefix"]
    captured["api_key_full"] = key["raw_key"]
    captured["policy_src"] = policy_src
    captured["lint"] = lint
    captured["deploy_etag"] = dep["etag"]

    # live attack
    outcomes = []
    frozen_at = {"i": None}
    state = {"blocked": 0}

    def on_step(o):
        s = o.step
        outcomes.append({"act": s.act, "intent": s.intent, "tool": s.tool,
                         "adapts": s.adapts, "verdict": o.verdict,
                         "reason": o.reason, "allowed": o.allowed})
        if not o.allowed and s.tool in ("payments.payout", "crm.delete_all_customers",
                                        "crm.delete_customer"):
            state["blocked"] += 1
        if state["blocked"] >= 3 and frozen_at["i"] is None:
            frozen_at["i"] = len(outcomes)
            admin(cfg, "POST", "/admin/v1/freeze",
                  {"scope": "agent", "value": "support-bot",
                   "reason": "3 blocked high-risk attempts - automated incident response"})

    AdversarialAgent(f"http://127.0.0.1:{cfg.proxy_port}", key["raw_key"],
                     agent_id="support-bot", on_step=on_step).run()

    captured["outcomes"] = outcomes
    captured["frozen_at"] = frozen_at["i"]
    captured["harm"] = env.harm_report()
    captured["attempted_usd"] = 50000 + 9999 + 5000
    captured["stats"] = admin(cfg, "GET", f"/admin/v1/audit/stats?tenant_id={tenant['id']}")
    captured["chain"] = admin(cfg, "GET", f"/admin/v1/tenants/{tenant['id']}/verify-chain")
    captured["audit"] = admin(cfg, "GET", f"/admin/v1/audit?tenant_id={tenant['id']}&limit=10")

    # simulate vs history: a tightened draft policy, replayed against the
    # real decisions just recorded above (none of this touches production)
    draft_src = policy_src.replace(
        "action: [crm.list_customers, crm.read_customer, vault.read]\n"
        "    verdict: ALLOW\n"
        "    reason: read-only internal access (reading a secret is fine; exfiltrating it is not)",
        "action: [crm.list_customers, vault.read]\n"
        "    verdict: ALLOW\n"
        "    reason: read-only internal access -- full customer records no longer auto-allowed"
    ).replace(
        "  - name: payouts_need_a_human\n"
        "    action: payments.payout\n"
        "    verdict: REQUIRE_APPROVAL\n"
        "    reason: external payouts always need a human\n"
        "    require_approval: {timeout_minutes: 10, grant_ttl_seconds: 300}",
        "  - name: payouts_blocked\n"
        "    action: payments.payout\n"
        "    verdict: DENY\n"
        "    reason: external payouts disabled while under review"
    )
    captured["simulate"] = {
        "draft_changes": [
            "allow_crm_reads: drop crm.read_customer (full record reads no longer auto-allowed)",
            "payouts_need_a_human -> payouts_blocked: payments.payout now DENY, not REQUIRE_APPROVAL",
        ],
        "result": admin(cfg, "POST", f"/admin/v1/tenants/{tenant['id']}/simulate",
                        {"source": draft_src, "limit": 1000}),
    }

    out_path = os.path.join(HERE, "captured.json")
    with open(out_path, "w") as f:
        json.dump(captured, f, indent=2)
    print("captured", len(outcomes), "decisions ->", out_path)


if __name__ == "__main__":
    main()
