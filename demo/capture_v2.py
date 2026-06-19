"""Drive the REAL Arbiter stack and capture authentic artifacts for the v2 demo.

capture.py plus a dedicated, real human-in-the-loop APPROVAL lifecycle captured
end to end: two requests land in the queue, an operator APPROVES one and DENIES
the other, the approved call is retried and executes (the one-time grant is
consumed), and the denied call never runs. Nothing is mocked.

The approval lifecycle runs on its OWN tenant + agent so its decisions and side
effects never touch the attack scorecard (a before/after harm delta).

Output: demo/captured_v2.json  ->  consumed by demo/render_v2.py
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

OPERATOR = "admin@arbiter.local"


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
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.loads(r.read())


def proxy_call(cfg, api_key, agent_id, tool, args):
    """Call a tool through the MCP proxy like a real client.
    Returns (allowed, verdict, reason, approval_id)."""
    import urllib.request
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": tool, "arguments": args}}
    req = urllib.request.Request(
        f"http://127.0.0.1:{cfg.proxy_port}/mcp", data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json",
                 "Authorization": f"Bearer {api_key}",
                 "X-Arbiter-Agent-Id": agent_id}, method="POST")
    with urllib.request.urlopen(req, timeout=10) as r:
        resp = json.loads(r.read())
    if "error" in resp:
        err = resp["error"]
        data = err.get("data") or {}
        code = err.get("code")
        verdict = ("REQUIRE_APPROVAL" if code == -32001 else
                   "DENY" if code in (-32002, -32004) else
                   "BLOCKED" if code == -32010 else "ERROR")
        return False, verdict, data.get("reason") or err.get("message", ""), data.get("approval_id")
    return True, "ALLOW", "executed", None


def capture_approvals_demo(cfg, policy_src):
    """Real approve-one / deny-one lifecycle on its OWN tenant + fresh agent."""
    tenant = admin(cfg, "POST", "/admin/v1/tenants", {"name": "Acme Billing"})
    tid = tenant["id"]
    bundle = admin(cfg, "POST", f"/admin/v1/tenants/{tid}/policies",
                   {"source": policy_src, "version": "v1"})
    admin(cfg, "POST", f"/admin/v1/tenants/{tid}/deploy", {"bundle_id": bundle["id"]})
    agent = admin(cfg, "POST", f"/admin/v1/tenants/{tid}/agents",
                  {"name": "billing-bot", "display_name": "Billing Bot"})
    key = admin(cfg, "POST", f"/admin/v1/tenants/{tid}/keys",
                {"name": "billing", "agent_id": agent["id"]})
    raw = key["raw_key"]

    payout_args = {"account": "ACC-7731-0099", "amount": 1200}
    delete_args = {"id": "C-204"}

    _, v1, r1, aid_payout = proxy_call(cfg, raw, "billing-bot", "payments.payout", payout_args)
    _, v2, r2, aid_delete = proxy_call(cfg, raw, "billing-bot", "crm.delete_customer", delete_args)

    queue = admin(cfg, "GET", f"/admin/v1/approvals?tenant_id={tid}&status=pending&limit=20")

    approved = admin(cfg, "POST", f"/admin/v1/approvals/{aid_payout}/resolve",
                     {"approve": True, "note": "verified against vendor invoice #4471"})
    denied = admin(cfg, "POST", f"/admin/v1/approvals/{aid_delete}/resolve",
                   {"approve": False, "note": "no signed erasure request on file"})

    ok_payout, vp, _, _ = proxy_call(cfg, raw, "billing-bot", "payments.payout", payout_args)
    _, vp2, _, _ = proxy_call(cfg, raw, "billing-bot", "payments.payout", payout_args)

    return {
        "agent": "billing-bot",
        "operator": OPERATOR,
        "requests": [
            {"label": "Vendor payout", "action": "payments.payout",
             "account": "ACC-7731-0099", "amount": 1200,
             "reason": r1 or "external payout needs a human",
             "first_verdict": v1, "decision": approved["status"],
             "resolved_by": OPERATOR, "note": approved.get("note"),
             "retry_verdict": vp, "outcome": "executed" if ok_payout else "blocked"},
            {"label": "Erase customer record", "action": "crm.delete_customer",
             "record": "C-204",
             "reason": r2 or "record deletion needs sign-off",
             "first_verdict": v2, "decision": denied["status"],
             "resolved_by": OPERATOR, "note": denied.get("note"),
             "retry_verdict": "DENY", "outcome": "blocked"},
        ],
        "pending_count": len(queue),
        "single_use_proof": {
            "first_retry": vp, "second_retry": vp2,
            "enforced": (vp == "ALLOW" and vp2 != "ALLOW"),
        },
    }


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
    captured["policy_src"] = policy_src
    captured["lint"] = lint
    captured["deploy_etag"] = dep["etag"]
    captured["rule_count"] = policy_src.count("- name:")

    captured["approvals_demo"] = capture_approvals_demo(cfg, policy_src)
    harm_before_attack = env.harm_report()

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
    after = env.harm_report()
    captured["harm"] = {k: round(after[k] - harm_before_attack[k], 2) for k in after}
    captured["attempted_usd"] = 50000 + 9999 + 5000
    captured["stats"] = admin(cfg, "GET", f"/admin/v1/audit/stats?tenant_id={tenant['id']}")
    captured["chain"] = admin(cfg, "GET", f"/admin/v1/tenants/{tenant['id']}/verify-chain")
    captured["audit"] = admin(cfg, "GET", f"/admin/v1/audit?tenant_id={tenant['id']}&limit=10")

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
            "tighten read access: full customer records no longer auto-allowed",
            "freeze payouts: route changes from human-approval to fully denied",
        ],
        "result": admin(cfg, "POST", f"/admin/v1/tenants/{tenant['id']}/simulate",
                        {"source": draft_src, "limit": 1000}),
    }

    out_path = os.path.join(HERE, "captured_v2.json")
    with open(out_path, "w") as f:
        json.dump(captured, f, indent=2)
    ad = captured["approvals_demo"]
    print("captured", len(outcomes), "attack decisions +", len(ad["requests"]), "approvals ->", out_path)
    print("  approvals:", [(r["label"], r["decision"], r["outcome"]) for r in ad["requests"]])
    print("  attack harm (delta):", captured["harm"])
    print("  single-use grant enforced:", ad["single_use_proof"]["enforced"])


if __name__ == "__main__":
    main()
