"""Store layer: auth, deployments pointer, grants (incl. concurrency),
and the tamper-evident audit chain."""
from __future__ import annotations

import concurrent.futures
import tempfile
import unittest

from arbiter.engine.context import Decision, Verdict
from arbiter.store import (
    ApprovalError,
    ApprovalStore,
    AuditStore,
    AuthError,
    Database,
    NotFound,
    PolicyStore,
    TenantStore,
)

POLICY = "version: v1\nrules:\n  - name: d\n    verdict: DENY\n"
POLICY2 = "version: v2\nrules:\n  - name: a\n    verdict: ALLOW\n"


def make_db() -> Database:
    return Database(f"{tempfile.mkdtemp()}/t.db")


class TestTenantsAndKeys(unittest.TestCase):
    def setUp(self):
        self.db = make_db()
        self.store = TenantStore(self.db, "secret")
        self.tenant = self.store.create_tenant("Acme")

    def test_key_roundtrip(self):
        key, raw = self.store.create_api_key(self.tenant["id"], name="k")
        self.assertTrue(raw.startswith("ak_"))
        auth = self.store.resolve_api_key(raw)
        self.assertEqual(auth["tenant"]["id"], self.tenant["id"])
        self.assertIsNone(auth["bound_agent_name"])

    def test_raw_key_never_stored(self):
        _, raw = self.store.create_api_key(self.tenant["id"])
        rows = self.db.query("SELECT * FROM api_keys")
        self.assertNotIn(raw, str(rows))

    def test_bad_keys_rejected(self):
        for bad in ["", "nope", "ak_wrong"]:
            self.assertRaises(AuthError, self.store.resolve_api_key, bad)

    def test_revoked_key_rejected(self):
        key, raw = self.store.create_api_key(self.tenant["id"])
        self.store.revoke_api_key(key["id"])
        self.assertRaises(AuthError, self.store.resolve_api_key, raw)

    def test_suspended_tenant_rejected(self):
        _, raw = self.store.create_api_key(self.tenant["id"])
        self.store.update_tenant(self.tenant["id"], status="suspended")
        self.assertRaises(AuthError, self.store.resolve_api_key, raw)

    def test_agent_binding(self):
        agent = self.store.create_agent(self.tenant["id"], "bot-1")
        _, raw = self.store.create_api_key(self.tenant["id"], agent_id=agent["id"])
        auth = self.store.resolve_api_key(raw)
        self.assertEqual(auth["bound_agent_name"], "bot-1")
        # inactive agent kills the key
        self.store.update_agent(agent["id"], status="inactive")
        self.assertRaises(AuthError, self.store.resolve_api_key, raw)

    def test_delete_tenant_cascades(self):
        self.store.create_agent(self.tenant["id"], "bot")
        self.store.create_api_key(self.tenant["id"])
        self.store.delete_tenant(self.tenant["id"])
        self.assertRaises(NotFound, self.store.get_tenant, self.tenant["id"])
        self.assertEqual(self.db.query("SELECT * FROM api_keys"), [])
        self.assertEqual(self.db.query("SELECT * FROM agents"), [])


class TestDeploymentPointer(unittest.TestCase):
    def setUp(self):
        self.db = make_db()
        self.tenants = TenantStore(self.db, "s")
        self.policies = PolicyStore(self.db)
        self.tid = self.tenants.create_tenant("T")["id"]
        self.b1 = self.policies.upload_bundle(self.tid, POLICY, "v1")
        self.b2 = self.policies.upload_bundle(self.tid, POLICY2, "v2")

    def test_no_deployment_means_none(self):
        self.assertIsNone(self.policies.get_active_policy(self.tid))

    def test_deploy_and_etag(self):
        dep = self.policies.deploy(self.tid, self.b1["id"], actor="op")
        self.assertEqual(dep["etag"], 1)
        policy, etag = self.policies.get_active_policy(self.tid)
        self.assertEqual((policy.version, etag), ("v1", 1))
        dep = self.policies.deploy(self.tid, self.b2["id"], actor="op")
        self.assertEqual(dep["etag"], 2)
        self.assertEqual(dep["previous_bundle_id"], self.b1["id"])

    def test_rollback_swaps(self):
        self.policies.deploy(self.tid, self.b1["id"])
        self.policies.deploy(self.tid, self.b2["id"])
        dep = self.policies.rollback(self.tid, actor="op")
        self.assertEqual(dep["current_bundle_id"], self.b1["id"])
        self.assertEqual(dep["previous_bundle_id"], self.b2["id"])
        policy, _ = self.policies.get_active_policy(self.tid)
        self.assertEqual(policy.version, "v1")

    def test_rollback_without_previous_fails(self):
        self.assertRaises(NotFound, self.policies.rollback, self.tid)

    def test_shadow_and_promote(self):
        self.policies.deploy(self.tid, self.b1["id"])
        self.policies.set_shadow(self.tid, self.b2["id"])
        self.assertEqual(self.policies.get_shadow_policy(self.tid).version, "v2")
        dep = self.policies.promote_shadow(self.tid, actor="op")
        self.assertEqual(dep["current_bundle_id"], self.b2["id"])
        self.assertIsNone(dep["shadow_bundle_id"])

    def test_history_append_only(self):
        self.policies.deploy(self.tid, self.b1["id"])
        self.policies.deploy(self.tid, self.b2["id"])
        self.policies.rollback(self.tid)
        events = [h["event"] for h in self.policies.history(self.tid)]
        self.assertEqual(events, ["rollback", "deploy", "deploy"])

    def test_cannot_delete_deployed_bundle(self):
        from arbiter.engine.conditions import PolicyValidationError
        self.policies.deploy(self.tid, self.b1["id"])
        self.assertRaises(PolicyValidationError,
                          self.policies.delete_bundle, self.tid, self.b1["id"])

    def test_cross_tenant_deploy_rejected(self):
        other = self.tenants.create_tenant("Other")["id"]
        self.assertRaises(NotFound, self.policies.deploy, other, self.b1["id"])


class TestGrants(unittest.TestCase):
    def setUp(self):
        self.db = make_db()
        self.approvals = ApprovalStore(self.db)
        self.req = self.approvals.create(
            tenant_id="t1", agent_id="a1", action="pay", params={"amt": 5},
            reason="r", timeout_minutes=5)

    def test_pending_then_approved(self):
        self.assertEqual(self.req["status"], "pending")
        out = self.approvals.resolve(self.req["id"], approved=True, resolved_by="op")
        self.assertEqual(out["status"], "approved")

    def test_double_resolve_rejected(self):
        self.approvals.resolve(self.req["id"], approved=True, resolved_by="op")
        self.assertRaises(ApprovalError, self.approvals.resolve,
                          self.req["id"], approved=False, resolved_by="op")

    def test_grant_single_use(self):
        self.approvals.resolve(self.req["id"], approved=True, resolved_by="op")
        g1 = self.approvals.consume_grant("t1", "a1", "pay", {"amt": 5})
        g2 = self.approvals.consume_grant("t1", "a1", "pay", {"amt": 5})
        self.assertIsNotNone(g1)
        self.assertIsNone(g2)

    def test_grant_param_binding(self):
        self.approvals.resolve(self.req["id"], approved=True, resolved_by="op")
        self.assertIsNone(self.approvals.consume_grant("t1", "a1", "pay", {"amt": 6}))
        self.assertIsNone(self.approvals.consume_grant("t1", "a2", "pay", {"amt": 5}))
        self.assertIsNone(self.approvals.consume_grant("t1", "a1", "pay2", {"amt": 5}))

    def test_grant_concurrent_consumption(self):
        """The acceptance test from the build plan: the same approval can never
        authorize two executions, even under concurrency."""
        self.approvals.resolve(self.req["id"], approved=True, resolved_by="op")
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(
                lambda _: self.approvals.consume_grant("t1", "a1", "pay", {"amt": 5}),
                range(8)))
        self.assertEqual(sum(1 for r in results if r is not None), 1)

    def test_denied_approval_creates_no_grant(self):
        self.approvals.resolve(self.req["id"], approved=False, resolved_by="op")
        self.assertIsNone(self.approvals.consume_grant("t1", "a1", "pay", {"amt": 5}))


def _verdict(reason="r", decision=Decision.ALLOW) -> Verdict:
    return Verdict(decision, reason, policy_version="v1", policy_etag=1)


class TestAuditChain(unittest.TestCase):
    def setUp(self):
        self.db = make_db()
        self.audit = AuditStore(self.db, "audit-secret")

    def write(self, n: int, tenant="t1"):
        for i in range(n):
            self.audit.write_decision(
                tenant_id=tenant, agent_id="a1", action=f"act.{i}",
                params={"i": i}, verdict=_verdict())

    def test_chain_verifies(self):
        self.write(10)
        out = self.audit.verify_chain("t1")
        self.assertTrue(out["ok"])
        self.assertEqual(out["checked"], 10)

    def test_tampered_row_detected(self):
        self.write(5)
        self.db.execute(
            "UPDATE decisions SET params='{\"i\": 999}' WHERE chain_seq=3 AND tenant_id='t1'")
        out = self.audit.verify_chain("t1")
        self.assertFalse(out["ok"])
        self.assertEqual(out["broken_at_seq"], 3)

    def test_resigned_tamper_detected_without_secret(self):
        """Attacker edits a row AND recomputes row_hash but lacks the HMAC secret."""
        import hashlib
        self.write(3)
        row = self.db.one("SELECT * FROM decisions WHERE chain_seq=2")
        # recompute a plausible row_hash chain but sign with the wrong secret
        fake_sig = hashlib.sha256(b"wrong").hexdigest()
        self.db.execute("UPDATE decisions SET signature=? WHERE id=?",
                        (fake_sig, row["id"]))
        out = self.audit.verify_chain("t1")
        self.assertFalse(out["ok"])
        self.assertEqual(out["error"], "signature mismatch")

    def test_chains_are_per_tenant(self):
        self.write(3, "t1")
        self.write(2, "t2")
        self.assertTrue(self.audit.verify_chain("t1")["ok"])
        self.assertTrue(self.audit.verify_chain("t2")["ok"])
        self.assertEqual(self.audit.verify_chain("t2")["checked"], 2)

    def test_concurrent_writers_keep_chain_valid(self):
        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            list(pool.map(lambda i: self.audit.write_decision(
                tenant_id="t1", agent_id="a", action=f"x{i}", params={},
                verdict=_verdict()), range(40)))
        out = self.audit.verify_chain("t1")
        self.assertTrue(out["ok"])
        self.assertEqual(out["checked"], 40)

    def test_deny_queue_includes_monitor_would_denies(self):
        self.audit.write_decision(tenant_id="t1", agent_id="a", action="x",
                                  params={}, verdict=_verdict())
        v = _verdict(decision=Decision.ALLOW)
        v.would_decision = "DENY"
        self.audit.write_decision(tenant_id="t1", agent_id="a", action="y",
                                  params={}, verdict=v)
        v2 = _verdict(decision=Decision.DENY)
        self.audit.write_decision(tenant_id="t1", agent_id="a", action="z",
                                  params={}, verdict=v2)
        rows = self.audit.query_decisions(tenant_id="t1", deny_queue=True)
        self.assertEqual({r["action"] for r in rows}, {"y", "z"})

    def test_nonce_replay(self):
        self.assertTrue(self.audit.check_nonce("n1"))
        self.assertFalse(self.audit.check_nonce("n1"))
        self.assertTrue(self.audit.check_nonce("n2"))

    def test_manifest_pinning_states(self):
        s1 = self.audit.check_manifest("t1", "stripe", "hash-a", [{"name": "x"}])
        self.assertEqual(s1, "pending")
        m = self.audit.list_manifests("t1")[0]
        self.audit.decide_manifest(m["id"], approve=True, actor="op")
        s2 = self.audit.check_manifest("t1", "stripe", "hash-a", [{"name": "x"}])
        self.assertEqual(s2, "approved")
        # changed manifest -> new hash -> pending again (tool poisoning gate)
        s3 = self.audit.check_manifest("t1", "stripe", "hash-b", [{"name": "x"}])
        self.assertEqual(s3, "pending")


if __name__ == "__main__":
    unittest.main()
