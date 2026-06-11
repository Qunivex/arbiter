"""DecisionEngine layer behavior: ordering, freeze, limits, content,
behavior, monitor mode, response inspection, and tracing."""
from __future__ import annotations

import unittest

from arbiter.engine import Ctx, Decision, DecisionEngine, load_policy
from arbiter.engine.freeze import FreezeScope

BASE = """
version: v1
rules:
  - name: allow_reads
    action_glob: "crm.read_*"
    verdict: ALLOW
  - name: limited_email
    action: email.send
    verdict: ALLOW
    limit: {calls_per_min: 3, sum_per_day: {field: params.amount, max: 100}}
  - name: approve_payout
    action: payments.payout
    verdict: REQUIRE_APPROVAL
  - name: default
    verdict: DENY
"""


def ctx(action: str, now: float = 1_000_000.0, **params) -> Ctx:
    return Ctx(tenant_id="t1", agent_id="a1", action=action, params=params,
               api_key_id="k1", now=now)


class TestLayers(unittest.TestCase):
    def setUp(self):
        self.engine = DecisionEngine()
        self.policy = load_policy(BASE)

    def test_default_deny(self):
        v = self.engine.decide(self.policy, ctx("unknown.action"))
        self.assertEqual(v.decision, Decision.DENY)
        self.assertIn("default", v.matched_rule)

    def test_freeze_overrides_everything(self):
        self.engine.freeze.freeze(FreezeScope.AGENT, "a1", reason="incident", actor="op")
        v = self.engine.decide(self.policy, ctx("crm.read_users"))
        self.assertEqual(v.decision, Decision.DENY)
        self.assertEqual(v.matched_layer, "freeze")
        self.engine.freeze.unfreeze(FreezeScope.AGENT, "a1", actor="op")
        v = self.engine.decide(self.policy, ctx("crm.read_users"))
        self.assertEqual(v.decision, Decision.ALLOW)

    def test_freeze_scopes(self):
        for scope, value in [(FreezeScope.TENANT, "t1"), (FreezeScope.API_KEY, "k1")]:
            engine = DecisionEngine()
            engine.freeze.freeze(scope, value, reason="r", actor="op")
            v = engine.decide(self.policy, ctx("crm.read_users"))
            self.assertEqual(v.decision, Decision.DENY, scope)

    def test_rate_limit_trips(self):
        verdicts = [self.engine.decide(self.policy, ctx("email.send", now=1000.0 + i))
                    for i in range(5)]
        types = [v.decision for v in verdicts]
        self.assertEqual(types[:3], [Decision.ALLOW] * 3)
        self.assertEqual(types[3], Decision.DENY)
        self.assertEqual(verdicts[3].matched_layer, "limits")

    def test_rate_limit_window_slides(self):
        for i in range(3):
            self.engine.decide(self.policy, ctx("email.send", now=1000.0 + i))
        v = self.engine.decide(self.policy, ctx("email.send", now=1070.0))
        self.assertEqual(v.decision, Decision.ALLOW)

    def test_spend_limit(self):
        v1 = self.engine.decide(self.policy, ctx("email.send", amount=60))
        v2 = self.engine.decide(self.policy, ctx("email.send", amount=60))
        self.assertEqual(v1.decision, Decision.ALLOW)
        self.assertEqual(v2.decision, Decision.DENY)
        self.assertIn("spend limit", v2.reason)


class TestContentLayer(unittest.TestCase):
    def test_deny_on_secret(self):
        policy = load_policy(BASE + "detect: {enabled: true, on: DENY}\n")
        v = DecisionEngine().decide(
            policy, ctx("crm.read_users", note="key AKIAABCDEFGHIJKLMNOP"))
        self.assertEqual(v.decision, Decision.DENY)
        self.assertEqual(v.matched_layer, "content")
        self.assertTrue(v.findings)

    def test_redact_on_transform(self):
        policy = load_policy(
            BASE + "detect: {enabled: true, on: TRANSFORM, categories: [credit_card]}\n")
        v = DecisionEngine().decide(
            policy, ctx("crm.read_users", note="card 4111 1111 1111 1111 ok"))
        self.assertEqual(v.decision, Decision.TRANSFORM)
        self.assertEqual(v.transformed_params["note"], "[REDACTED]")

    def test_content_only_scans_allowed_flows(self):
        policy = load_policy(BASE + "detect: {enabled: true, on: DENY}\n")
        v = DecisionEngine().decide(
            policy, ctx("unknown.action", note="4111 1111 1111 1111"))
        self.assertEqual(v.matched_layer, "rules")   # denied before content


class TestBehaviorLayer(unittest.TestCase):
    POLICY = BASE + """
behavior:
  enabled: true
  watch: ["*.delete_*"]
  novel_action: REQUIRE_APPROVAL
  spike: {window_seconds: 60, max_calls: 2, escalate: DENY}
"""

    def test_novel_watched_action_escalates(self):
        policy = load_policy(self.POLICY + """
""")
        # make deletes allowed by rules so behavior is the deciding layer
        policy.rules.insert(0, load_policy(
            "rules:\n  - name: allow_del\n    action_glob: '*.delete_*'\n"
            "    verdict: ALLOW\n").rules[0])
        engine = DecisionEngine()
        v1 = engine.decide(policy, ctx("crm.delete_user"))
        self.assertEqual(v1.decision, Decision.REQUIRE_APPROVAL)
        self.assertEqual(v1.matched_layer, "behavior")
        v2 = engine.decide(policy, ctx("crm.delete_user"))
        self.assertEqual(v2.decision, Decision.ALLOW)   # no longer novel

    def test_spike_escalates(self):
        policy = load_policy(self.POLICY)
        policy.rules.insert(0, load_policy(
            "rules:\n  - name: allow_del\n    action_glob: '*.delete_*'\n"
            "    verdict: ALLOW\n").rules[0])
        policy.behavior.novel_action = None
        engine = DecisionEngine()
        results = [engine.decide(policy, ctx("crm.delete_user", now=1000.0 + i)).decision
                   for i in range(4)]
        self.assertIn(Decision.DENY, results)

    def test_unwatched_action_untouched(self):
        policy = load_policy(self.POLICY)
        v = DecisionEngine().decide(policy, ctx("crm.read_users"))
        self.assertEqual(v.decision, Decision.ALLOW)


class TestMonitorMode(unittest.TestCase):
    def test_monitor_never_blocks(self):
        policy = load_policy(BASE.replace("version: v1", "version: v1\nmode: monitor"))
        v = DecisionEngine().decide(policy, ctx("unknown.action"))
        self.assertEqual(v.decision, Decision.ALLOW)
        self.assertEqual(v.would_decision, "DENY")
        self.assertIn("[monitor]", v.reason)

    def test_freeze_ignores_monitor(self):
        policy = load_policy(BASE.replace("version: v1", "version: v1\nmode: monitor"))
        engine = DecisionEngine()
        engine.freeze.freeze(FreezeScope.TENANT, "t1", reason="r", actor="op")
        v = engine.decide(policy, ctx("crm.read_users"))
        self.assertEqual(v.decision, Decision.DENY)


class TestResponseInspection(unittest.TestCase):
    POLICY = BASE + """
response:
  detect: {enabled: true, on: TRANSFORM, categories: [credit_card]}
  rules:
    - name: cap_size
      when: [{field: result.size, op: gt, value: 1000}]
      verdict: DENY
"""

    def test_verdict_flags_inspection(self):
        policy = load_policy(self.POLICY)
        v = DecisionEngine().decide(policy, ctx("crm.read_users"))
        self.assertTrue(v.inspect_response)
        v2 = DecisionEngine().decide(load_policy(BASE), ctx("crm.read_users"))
        self.assertFalse(v2.inspect_response)

    def test_response_rule_denies(self):
        policy = load_policy(self.POLICY)
        v = DecisionEngine().inspect_response(policy, ctx("crm.read_users"),
                                              {"size": 5000})
        self.assertEqual(v.decision, Decision.DENY)

    def test_response_redaction(self):
        policy = load_policy(self.POLICY)
        v = DecisionEngine().inspect_response(
            policy, ctx("crm.read_users"),
            {"size": 10, "data": "card 4111 1111 1111 1111"})
        self.assertEqual(v.decision, Decision.TRANSFORM)
        self.assertEqual(v.transformed_params["data"], "[REDACTED]")

    def test_clean_response_allowed(self):
        policy = load_policy(self.POLICY)
        v = DecisionEngine().inspect_response(policy, ctx("crm.read_users"),
                                              {"size": 10, "data": "hello"})
        self.assertEqual(v.decision, Decision.ALLOW)


class TestTracing(unittest.TestCase):
    def test_trace_contains_rule_walk(self):
        v = DecisionEngine().decide(load_policy(BASE),
                                    ctx("payments.payout"), explain=True)
        names = [t.rule for t in v.trace]
        self.assertEqual(names, ["allow_reads", "limited_email", "approve_payout"])
        self.assertTrue(v.trace[-1].matched)

    def test_no_trace_by_default(self):
        v = DecisionEngine().decide(load_policy(BASE), ctx("payments.payout"))
        self.assertIsNone(v.trace)

    def test_layer_timings_present(self):
        v = DecisionEngine().decide(load_policy(BASE), ctx("crm.read_users"))
        layers = {t.layer for t in v.timings}
        self.assertIn("freeze", layers)
        self.assertIn("rules", layers)


if __name__ == "__main__":
    unittest.main()
