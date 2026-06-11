"""Full-stack integration over real HTTP: PDP + admin API end to end."""
from __future__ import annotations

import unittest

from tests.helpers import SAMPLE_POLICY, Stack, request


class HttpStackTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.stack = Stack()
        cls.seeded = cls.stack.seed()

    @classmethod
    def tearDownClass(cls):
        cls.stack.close()

    # ── auth ──────────────────────────────────────────────────────────────────

    def test_decide_requires_key(self):
        status, body = request("POST", f"{self.stack.pdp}/v1/decide",
                               {"action": "x"})
        self.assertEqual(status, 401)

    def test_bad_key_rejected(self):
        status, _ = self.stack.decide("ak_invalid", "crm.read_users")
        self.assertEqual(status, 401)

    def test_admin_requires_auth(self):
        status, _ = request("GET", f"{self.stack.admin}/admin/v1/tenants")
        self.assertEqual(status, 401)

    def test_admin_login_flow(self):
        status, body = request(
            "POST", f"{self.stack.admin}/admin/v1/auth/login",
            {"email": "wrong@x.com", "password": "nope"})
        self.assertEqual(status, 401)
        status, body = request(
            "POST", f"{self.stack.admin}/admin/v1/auth/login",
            {"email": self.stack.cfg.admin_email,
             "password": self.stack.cfg.admin_password})
        self.assertEqual(status, 200)

    # ── decide ────────────────────────────────────────────────────────────────

    def test_allow_and_transform(self):
        key = self.seeded["api_key"]
        _, v = self.stack.decide(key, "crm.read_users")
        self.assertEqual(v["type"], "ALLOW")
        _, v = self.stack.decide(key, "payments.refund", {"amount": 900})
        self.assertEqual(v["type"], "TRANSFORM")
        self.assertEqual(v["transformed_params"], {"amount": 500})

    def test_explain_header(self):
        key = self.seeded["api_key"]
        _, v = self.stack.decide(key, "crm.read_users", headers={"X-Arbiter-Explain": "1"})
        self.assertIn("trace", v)
        _, v2 = self.stack.decide(key, "crm.read_users")
        self.assertNotIn("trace", v2)

    def test_missing_action_400(self):
        key = self.seeded["api_key"]
        status, _ = request("POST", f"{self.stack.pdp}/v1/decide",
                            {"agent_id": "a"},
                            {"Authorization": f"Bearer {key}"})
        self.assertEqual(status, 400)

    def test_etag_endpoint(self):
        key = self.seeded["api_key"]
        status, body = request("GET", f"{self.stack.pdp}/v1/policy/etag", None,
                               {"Authorization": f"Bearer {key}"})
        self.assertEqual(status, 200)
        self.assertTrue(body["deployed"])
        self.assertGreaterEqual(body["etag"], 1)

    # ── approvals end-to-end over HTTP ────────────────────────────────────────

    def test_approval_lifecycle(self):
        key = self.seeded["api_key"]
        _, v = self.stack.decide(key, "payments.payout", {"amount": 10})
        self.assertEqual(v["type"], "REQUIRE_APPROVAL")
        approval_id = v["approval_id"]

        status, a = request("GET", f"{self.stack.pdp}/v1/approvals/{approval_id}",
                            None, {"Authorization": f"Bearer {key}"})
        self.assertEqual(a["status"], "pending")

        self.stack.admin_req("POST", f"/admin/v1/approvals/{approval_id}/resolve",
                             {"approve": True, "note": "ok"})
        _, v2 = self.stack.decide(key, "payments.payout", {"amount": 10})
        self.assertEqual(v2["type"], "ALLOW")
        self.assertIn("grant", v2["reason"])

    def test_cross_tenant_approval_polling_forbidden(self):
        _, tenant2 = self.stack.admin_req("POST", "/admin/v1/tenants", {"name": "T2"})
        _, key2 = self.stack.admin_req(
            "POST", f"/admin/v1/tenants/{tenant2['id']}/keys", {})
        _, v = self.stack.decide(self.seeded["api_key"], "payments.payout",
                                 {"amount": 77})
        status, _ = request(
            "GET", f"{self.stack.pdp}/v1/approvals/{v['approval_id']}",
            None, {"Authorization": f"Bearer {key2['raw_key']}"})
        self.assertEqual(status, 403)

    # ── lifecycle endpoints ───────────────────────────────────────────────────

    def test_lint_endpoint(self):
        _, out = self.stack.admin_req("POST", "/admin/v1/lint",
                                      {"source": "rules:\n  - name: a\n    verdict: ALLOW\n"})
        self.assertTrue(out["ok"])
        codes = [f["code"] for f in out["findings"]]
        self.assertIn("W_BROAD_ALLOW", codes)

    def test_upload_rejects_lint_errors(self):
        bad = ("rules:\n  - name: catchall\n    verdict: DENY\n"
               "  - name: never\n    action: x\n    verdict: ALLOW\n")
        status, out = self.stack.admin_req(
            "POST", f"/admin/v1/tenants/{self.seeded['tenant_id']}/policies",
            {"source": bad, "version": "bad"})
        self.assertEqual(status, 422)

    def test_simulate_endpoint(self):
        self.stack.decide(self.seeded["api_key"], "crm.read_users")
        status, out = self.stack.admin_req(
            "POST", f"/admin/v1/tenants/{self.seeded['tenant_id']}/simulate",
            {"source": "rules:\n  - name: deny_all\n    verdict: DENY\n"})
        self.assertEqual(status, 200)
        self.assertGreater(out["replayed"], 0)
        self.assertGreater(out["changed"], 0)

    def test_shadow_diff_endpoint(self):
        tid = self.seeded["tenant_id"]
        _, bundle = self.stack.admin_req(
            "POST", f"/admin/v1/tenants/{tid}/policies",
            {"source": "rules:\n  - name: deny_all\n    verdict: DENY\n",
             "version": "shadow-test"})
        self.stack.admin_req("POST", f"/admin/v1/tenants/{tid}/shadow",
                             {"bundle_id": bundle["id"]})
        _, v = self.stack.decide(self.seeded["api_key"], "crm.read_users")
        self.assertEqual(v["type"], "ALLOW")          # shadow never blocks
        _, diff = self.stack.admin_req("GET", f"/admin/v1/tenants/{tid}/shadow-diff")
        self.assertGreaterEqual(diff["disagreements"], 1)
        self.stack.admin_req("POST", f"/admin/v1/tenants/{tid}/shadow",
                             {"bundle_id": None})

    def test_deploy_rollback_history(self):
        tid = self.seeded["tenant_id"]
        _, b2 = self.stack.admin_req(
            "POST", f"/admin/v1/tenants/{tid}/policies",
            {"source": SAMPLE_POLICY, "version": "v2"})
        _, dep = self.stack.admin_req("POST", f"/admin/v1/tenants/{tid}/deploy",
                                      {"bundle_id": b2["id"]})
        etag_after_deploy = dep["etag"]
        _, dep2 = self.stack.admin_req("POST", f"/admin/v1/tenants/{tid}/rollback", {})
        self.assertEqual(dep2["etag"], etag_after_deploy + 1)
        _, full = self.stack.admin_req("GET", f"/admin/v1/tenants/{tid}/deployment")
        self.assertGreaterEqual(len(full["history"]), 2)

    def test_deny_queue_and_draft(self):
        key = self.seeded["api_key"]
        self.stack.decide(key, "forbidden.thing")
        _, rows = self.stack.admin_req(
            "GET", f"/admin/v1/audit?deny_queue=1&tenant_id={self.seeded['tenant_id']}")
        self.assertTrue(any(r["action"] == "forbidden.thing" for r in rows))
        _, draft = self.stack.admin_req(
            "GET", f"/admin/v1/tenants/{self.seeded['tenant_id']}/draft-from-traffic")
        self.assertIn("forbidden.thing", draft["source"])
        self.assertIn("verdict: DENY", draft["source"])

    def test_audit_explain_and_chain(self):
        key = self.seeded["api_key"]
        _, v = self.stack.decide(key, "crm.read_users")
        _, ex = self.stack.admin_req("GET", f"/admin/v1/audit/{v['request_id']}/explain")
        self.assertEqual(ex["id"], v["request_id"])
        self.assertIsNotNone(ex["trace"])
        _, chain = self.stack.admin_req(
            "GET", f"/admin/v1/tenants/{self.seeded['tenant_id']}/verify-chain")
        self.assertTrue(chain["ok"])

    def test_freeze_via_api(self):
        key = self.seeded["api_key"]
        self.stack.admin_req("POST", "/admin/v1/freeze",
                             {"scope": "agent", "value": "test-agent",
                              "reason": "incident"})
        _, v = self.stack.decide(key, "crm.read_users")
        self.assertEqual(v["type"], "DENY")
        self.assertIn("FROZEN", v["reason"])
        self.stack.admin_req("POST", "/admin/v1/unfreeze",
                             {"scope": "agent", "value": "test-agent"})
        _, v2 = self.stack.decide(key, "crm.read_users")
        self.assertEqual(v2["type"], "ALLOW")

    def test_freeze_requires_reason(self):
        status, _ = self.stack.admin_req("POST", "/admin/v1/freeze",
                                         {"scope": "agent", "value": "x"})
        self.assertEqual(status, 400)

    def test_overview(self):
        status, out = self.stack.admin_req("GET", "/admin/v1/overview")
        self.assertEqual(status, 200)
        self.assertGreaterEqual(out["tenants"], 1)
        self.assertIn("stats_24h", out)

    def test_webhook_callback_signature(self):
        from arbiter.notify import sign_callback
        import time as _t
        key = self.seeded["api_key"]
        _, v = self.stack.decide(key, "payments.payout", {"amount": 123})
        aid = v["approval_id"]
        # forged signature rejected
        status, _ = request(
            "GET", f"{self.stack.admin}/admin/v1/approvals/{aid}/callback"
                   f"?op=approve&exp=9999999999&sig=forged")
        self.assertEqual(status, 403)
        # valid signature works
        exp = int(_t.time()) + 600
        sig = sign_callback(self.stack.cfg.webhook_secret, aid, "approve", exp)
        status, _ = request(
            "GET", f"{self.stack.admin}/admin/v1/approvals/{aid}/callback"
                   f"?op=approve&exp={exp}&sig={sig}")
        self.assertEqual(status, 200)
        _, v2 = self.stack.decide(key, "payments.payout", {"amount": 123})
        self.assertEqual(v2["type"], "ALLOW")


class ReplayProtectionTest(unittest.TestCase):
    def test_nonce_required_and_replay_rejected(self):
        stack = Stack(replay_protection=True)
        try:
            seeded = stack.seed()
            key = seeded["api_key"]
            status, _ = stack.decide(key, "crm.read_users")
            self.assertEqual(status, 400)        # nonce required
            status, v = stack.decide(key, "crm.read_users",
                                     headers={"X-Arbiter-Nonce": "n-1"})
            self.assertEqual(status, 200)
            status, _ = stack.decide(key, "crm.read_users",
                                     headers={"X-Arbiter-Nonce": "n-1"})
            self.assertEqual(status, 409)        # replay
        finally:
            stack.close()


if __name__ == "__main__":
    unittest.main()
