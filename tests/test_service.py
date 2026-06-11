"""The Arbiter service pipeline: identity binding, grants end-to-end,
shadow evaluation, redaction-before-persistence, explain, simulate."""
from __future__ import annotations

import tempfile
import unittest

from arbiter.engine.context import Decision
from arbiter.service import Arbiter
from arbiter.store import Database

POLICY = """
version: v1
rules:
  - name: reads
    action_glob: "crm.*"
    verdict: ALLOW
  - name: approve_payout
    action: payments.payout
    verdict: REQUIRE_APPROVAL
    require_approval: {timeout_minutes: 5, grant_ttl_seconds: 60}
  - name: default
    verdict: DENY
detect: {enabled: true, on: DENY, categories: [aws_secret_key]}
"""

SHADOW = """
version: v2-candidate
rules:
  - name: reads_only_users
    action: crm.read_users
    verdict: ALLOW
  - name: default
    verdict: DENY
"""


class ServiceTest(unittest.TestCase):
    def setUp(self):
        self.arb = Arbiter(Database(f"{tempfile.mkdtemp()}/t.db"),
                           key_secret="ks", audit_secret="as")
        self.tenant = self.arb.tenants.create_tenant("T")
        self.agent = self.arb.tenants.create_agent(self.tenant["id"], "real-bot")
        self.key, self.raw = self.arb.tenants.create_api_key(
            self.tenant["id"], agent_id=self.agent["id"])
        bundle = self.arb.policies.upload_bundle(self.tenant["id"], POLICY, "v1")
        self.arb.policies.deploy(self.tenant["id"], bundle["id"], actor="op")

    def decide(self, action, params=None, agent_id="real-bot", explain=False):
        auth = self.arb.tenants.resolve_api_key(self.raw)
        return self.arb.decide(
            tenant=auth["tenant"], api_key=auth["api_key"],
            bound_agent_name=auth["bound_agent_name"], agent_id=agent_id,
            action=action, params=params or {}, explain=explain)

    def test_no_policy_is_default_deny(self):
        t2 = self.arb.tenants.create_tenant("T2")
        _, raw2 = self.arb.tenants.create_api_key(t2["id"])
        auth = self.arb.tenants.resolve_api_key(raw2)
        v = self.arb.decide(tenant=auth["tenant"], api_key=auth["api_key"],
                            bound_agent_name=None, agent_id="x",
                            action="anything", params={})
        self.assertEqual(v.decision, Decision.DENY)
        self.assertIn("no deployed policy", v.reason)

    def test_spoofed_agent_id_is_overridden(self):
        v = self.decide("crm.read_users", agent_id="admin-bot")
        rows = self.arb.audit.query_decisions(tenant_id=self.tenant["id"])
        self.assertEqual(rows[0]["agent_id"], "real-bot")
        self.assertEqual(rows[0]["metadata"].get("claimed_agent_id"), "admin-bot")
        self.assertTrue(rows[0]["metadata"].get("agent_verified"))
        self.assertEqual(v.decision, Decision.ALLOW)

    def test_approval_grant_full_cycle(self):
        v1 = self.decide("payments.payout", {"amount": 100})
        self.assertEqual(v1.decision, Decision.REQUIRE_APPROVAL)
        self.assertIsNotNone(v1.approval_id)
        # second identical call while pending: a second approval, not a grant
        v2 = self.decide("payments.payout", {"amount": 100})
        self.assertEqual(v2.decision, Decision.REQUIRE_APPROVAL)

        self.arb.approvals.resolve(v1.approval_id, approved=True, resolved_by="op")
        v3 = self.decide("payments.payout", {"amount": 100})
        self.assertEqual(v3.decision, Decision.ALLOW)
        self.assertEqual(v3.matched_layer, "grants")
        # grant is single-use
        v4 = self.decide("payments.payout", {"amount": 100})
        self.assertEqual(v4.decision, Decision.REQUIRE_APPROVAL)

    def test_approval_with_drifted_params_not_granted(self):
        v1 = self.decide("payments.payout", {"amount": 100})
        self.arb.approvals.resolve(v1.approval_id, approved=True, resolved_by="op")
        v2 = self.decide("payments.payout", {"amount": 9_999})
        self.assertEqual(v2.decision, Decision.REQUIRE_APPROVAL)

    def test_secrets_redacted_before_persistence(self):
        self.decide("crm.read_users", {"note": "AKIAABCDEFGHIJKLMNOP is the key"})
        rows = self.arb.audit.query_decisions(tenant_id=self.tenant["id"])
        self.assertNotIn("AKIAABCDEFGHIJKLMNOP", str(rows[0]["params"]))
        self.assertEqual(rows[0]["verdict"], "DENY")

    def test_shadow_recorded_and_never_blocks(self):
        shadow_bundle = self.arb.policies.upload_bundle(
            self.tenant["id"], SHADOW, "v2-candidate")
        self.arb.policies.set_shadow(self.tenant["id"], shadow_bundle["id"])

        v = self.decide("crm.search", {})          # live ALLOW, shadow would DENY
        self.assertEqual(v.decision, Decision.ALLOW)
        diff = self.arb.audit.shadow_diff(self.tenant["id"])
        self.assertEqual(diff["total"], 1)
        self.assertEqual(diff["disagreements"], 1)
        self.assertIn("ALLOW->DENY", diff["by_transition"])

        v2 = self.decide("crm.read_users", {})     # both ALLOW
        self.assertEqual(v2.decision, Decision.ALLOW)
        diff = self.arb.audit.shadow_diff(self.tenant["id"])
        self.assertEqual(diff["total"], 2)
        self.assertEqual(diff["disagreements"], 1)

    def test_broken_shadow_never_breaks_live(self):
        bundle = self.arb.policies.upload_bundle(
            self.tenant["id"], "version: x\nrules:\n  - name: d\n    verdict: DENY\n",
            "broken")
        self.arb.policies.set_shadow(self.tenant["id"], bundle["id"])
        # corrupt the shadow bundle directly in the DB (worst case)
        self.arb.db.execute("UPDATE policy_bundles SET source='{{{' WHERE id=?",
                            (bundle["id"],))
        v = self.decide("crm.read_users", {})
        self.assertEqual(v.decision, Decision.ALLOW)

    def test_explain_replays_with_trace(self):
        self.decide("payments.payout", {"amount": 5})
        row = self.arb.audit.query_decisions(tenant_id=self.tenant["id"])[0]
        out = self.arb.explain(row["id"])
        self.assertIsNotNone(out["trace"])
        matched = [t for t in out["trace"] if t["matched"]]
        self.assertEqual(matched[0]["rule"], "approve_payout")

    def test_explain_unknown_id(self):
        self.assertIsNone(self.arb.explain("no-such-id"))

    def test_simulate_diff(self):
        self.decide("crm.read_users")
        self.decide("crm.search")
        self.decide("payments.payout", {"amount": 1})
        out = self.arb.simulate(self.tenant["id"], SHADOW)
        self.assertEqual(out["replayed"], 3)
        # crm.search: ALLOW -> DENY; payout: REQUIRE_APPROVAL -> DENY
        self.assertEqual(out["by_transition"].get("ALLOW->DENY"), 1)
        self.assertEqual(out["by_transition"].get("REQUIRE_APPROVAL->DENY"), 1)

    def test_freeze_via_service(self):
        self.arb.freeze("agent", "real-bot", reason="incident", actor="op")
        v = self.decide("crm.read_users")
        self.assertEqual(v.decision, Decision.DENY)
        self.arb.unfreeze("agent", "real-bot", actor="op")
        self.assertEqual(self.decide("crm.read_users").decision, Decision.ALLOW)

    def test_etag_rides_on_verdict_and_audit(self):
        v = self.decide("crm.read_users")
        self.assertEqual(v.policy_etag, 1)
        b2 = self.arb.policies.upload_bundle(self.tenant["id"], POLICY, "v2")
        self.arb.policies.deploy(self.tenant["id"], b2["id"])
        v2 = self.decide("crm.read_users")
        self.assertEqual(v2.policy_etag, 2)


if __name__ == "__main__":
    unittest.main()
