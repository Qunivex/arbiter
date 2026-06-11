"""Table-driven tests for arbiter_runtime (Build Plan P0.1 spirit).

Pure stdlib unittest so they run with zero external deps:

    PYTHONPATH=packages/runtime python3 -m unittest discover -s packages/runtime/tests -v

A policy-evaluation bug is a security bug — these are the safety net the rest of
the platform is built on.
"""
from __future__ import annotations

import unittest

from arbiter_runtime.conditions import (
    PolicyValidationError,
    evaluate_condition,
    validate_pattern,
)
from arbiter_runtime.content import redact, scan
from arbiter_runtime.context import Decision, RuntimeContext
from arbiter_runtime.engine import DecisionEngine
from arbiter_runtime.freeze import FreezeRegistry, FreezeScope
from arbiter_runtime.limits import InMemoryCounterStore, LimitLayer
from arbiter_runtime.policy import Limit, load_policy


def ctx(action="act", params=None, agent="a1", tenant="t1", now=1000.0, meta=None):
    return RuntimeContext(
        tenant_id=tenant, agent_id=agent, action=action,
        params=params or {}, metadata=meta or {}, now=now,
    )


class TestConditions(unittest.TestCase):
    def test_operator_matrix(self):
        cases = [
            # (op, value, params, expected)
            ("eq", 5, {"x": 5}, True),
            ("eq", 5, {"x": 6}, False),
            ("ne", 5, {"x": 6}, True),
            ("gt", 500, {"x": 750}, True),
            ("gt", 500, {"x": 100}, False),
            ("lt", 500, {"x": 100}, True),
            ("gte", 5, {"x": 5}, True),
            ("lte", 5, {"x": 5}, True),
            ("in", [1, 2, 3], {"x": 2}, True),
            ("in", [1, 2, 3], {"x": 9}, False),
            ("not_in", [1, 2], {"x": 9}, True),
            ("between", [1, 10], {"x": 5}, True),
            ("between", [1, 10], {"x": 50}, False),
            ("contains", "ab", {"x": "xabx"}, True),
            ("matches", r"^\d+$", {"x": "123"}, True),
            ("matches", r"^\d+$", {"x": "12a"}, False),
            ("exists", None, {"x": 1}, True),
            ("exists", None, {}, False),
            ("not_exists", None, {}, True),
        ]
        for op, val, params, expected in cases:
            cond = {"field": "params.x", "op": op, "value": val}
            self.assertEqual(
                evaluate_condition(cond, ctx(params=params)), expected,
                msg=f"{op} {val} {params}",
            )

    def test_type_confusion_never_raises(self):
        # "750" (str) vs 500 (int) would raise TypeError in naive code (P1.1).
        cond = {"field": "params.amount", "op": "gt", "value": 500}
        self.assertFalse(evaluate_condition(cond, ctx(params={"amount": "750"})))

    def test_missing_field_is_false_not_error(self):
        cond = {"field": "params.nope.deep", "op": "gt", "value": 5}
        self.assertFalse(evaluate_condition(cond, ctx(params={})))

    def test_host_in_defeats_tricks(self):
        allow = ["api.stripe.com", "github.com"]
        good = ["https://api.stripe.com/v1/x", "https://github.com"]
        bad = [
            "https://evil.com#api.stripe.com",          # fragment trick
            "https://api.stripe.com.evil.com",          # suffix trick
            "https://github.com@evil.com",              # userinfo trick
            "http://evil.com/api.stripe.com",           # path trick
        ]
        for url in good:
            self.assertTrue(
                evaluate_condition(
                    {"field": "params.url", "op": "host_in", "value": allow},
                    ctx(params={"url": url}),
                ), msg=url,
            )
        for url in bad:
            self.assertFalse(
                evaluate_condition(
                    {"field": "params.url", "op": "host_in", "value": allow},
                    ctx(params={"url": url}),
                ), msg=url,
            )

    def test_subdomain_allowed(self):
        self.assertTrue(
            evaluate_condition(
                {"field": "params.url", "op": "host_in", "value": ["stripe.com"]},
                ctx(params={"url": "https://api.stripe.com/v1"}),
            )
        )

    def test_regex_validation_rejects_catastrophic(self):
        # The real ReDoS defense is load-time rejection (input-capping alone does
        # NOT stop exponential backtracking). All of these must be refused.
        for bad in ["(a+)+$", "(a*)*", "(.*)*", "(.+)+b", "(a|aa)+b", "x" * 1000]:
            with self.assertRaises(PolicyValidationError, msg=bad):
                validate_pattern(bad)

    def test_safe_patterns_accepted(self):
        for good in [r"^\d{3}-\d{4}$", r"[A-Za-z0-9_]+", r"^stripe\.", r"\bfoo\b"]:
            validate_pattern(good)  # must not raise

    def test_linear_match_on_huge_input_is_bounded(self):
        # Secondary defense: a benign linear pattern over a huge string is capped.
        import time
        cond = {"field": "params.x", "op": "matches", "value": r"foobar"}
        t0 = time.perf_counter()
        evaluate_condition(cond, ctx(params={"x": "a" * 5_000_000}))
        self.assertLess(time.perf_counter() - t0, 0.5)


class TestLimits(unittest.TestCase):
    def test_rate_limit_trips(self):
        layer = LimitLayer(InMemoryCounterStore())
        limit = Limit(calls_per_min=3)
        results = [layer.check(ctx(now=1000.0), limit)[0] for _ in range(5)]
        self.assertEqual(results, [True, True, True, False, False])

    def test_rate_limit_window_slides(self):
        store = InMemoryCounterStore()
        layer = LimitLayer(store)
        limit = Limit(calls_per_min=2)
        self.assertTrue(layer.check(ctx(now=1000.0), limit)[0])
        self.assertTrue(layer.check(ctx(now=1000.0), limit)[0])
        self.assertFalse(layer.check(ctx(now=1000.0), limit)[0])
        # 61s later the window has cleared.
        self.assertTrue(layer.check(ctx(now=1061.0), limit)[0])

    def test_spend_limit_accumulates(self):
        layer = LimitLayer(InMemoryCounterStore())
        limit = Limit(sum_field="params.amount", sum_per_day_max=1000)
        ok1, _ = layer.check(ctx(params={"amount": 600}, now=1.0), limit)
        ok2, why = layer.check(ctx(params={"amount": 600}, now=2.0), limit)
        self.assertTrue(ok1)
        self.assertFalse(ok2)
        self.assertIn("spend limit", why)


class TestContent(unittest.TestCase):
    def test_detectors(self):
        cases = [
            ("credit_card", {"n": "4111 1111 1111 1111"}),   # luhn-valid Visa test
            ("aws_secret_key", {"k": "AKIAIOSFODNN7EXAMPLE"}),
            ("ssn", {"s": "123-45-6789"}),
            ("private_key", {"p": "-----BEGIN RSA PRIVATE KEY-----\nabc"}),
            ("jwt", {"t": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N"}),
        ]
        for cat, params in cases:
            cats = {f.category for f in scan(params)}
            self.assertIn(cat, cats, msg=f"{cat} not detected in {params}")

    def test_invalid_card_not_flagged(self):
        # Fails Luhn -> not a card.
        cats = {f.category for f in scan({"n": "1234 5678 9012 3456"})}
        self.assertNotIn("credit_card", cats)

    def test_category_filter(self):
        findings = scan({"e": "bob@acme.com"}, categories=["credit_card"])
        self.assertEqual(findings, [])

    def test_redact_replaces_only_flagged_field(self):
        params = {"to": "ok@x.com", "body": "ssn 123-45-6789"}
        findings = scan(params, categories=["ssn"])
        out = redact(params, findings)
        self.assertEqual(out["to"], "ok@x.com")
        self.assertEqual(out["body"], "[REDACTED]")


class TestFreeze(unittest.TestCase):
    def test_freeze_scopes(self):
        reg = FreezeRegistry()
        reg.freeze(FreezeScope.AGENT, "a1", reason="incident", actor="ciso")
        self.assertIsNotNone(reg.check(tenant_id="t1", agent_id="a1", api_key_id=None))
        self.assertIsNone(reg.check(tenant_id="t1", agent_id="a2", api_key_id=None))

    def test_tenant_freeze_covers_all_agents(self):
        reg = FreezeRegistry()
        reg.freeze(FreezeScope.TENANT, "t1", reason="breach", actor="ciso")
        self.assertIsNotNone(reg.check(tenant_id="t1", agent_id="anyone", api_key_id=None))

    def test_unfreeze(self):
        reg = FreezeRegistry()
        reg.freeze(FreezeScope.AGENT, "a1", reason="x", actor="ciso")
        self.assertTrue(reg.unfreeze(FreezeScope.AGENT, "a1", actor="admin"))
        self.assertIsNone(reg.check(tenant_id="t1", agent_id="a1", api_key_id=None))

    def test_reason_required(self):
        with self.assertRaises(ValueError):
            FreezeRegistry().freeze(FreezeScope.AGENT, "a1", reason="", actor="x")


POLICY = """
version: v1
detect:
  enabled: true
  on: DENY
  categories: [credit_card, aws_secret_key, ssn, private_key, high_entropy_secret]
rules:
  - name: reads
    action_glob: "crm.read_*"
    verdict: ALLOW
  - name: cap_refund
    when:
      - field: action
        op: eq
        value: payments.refund
      - field: params.amount
        op: gt
        value: 500
    verdict: TRANSFORM
    transform: { amount: 500 }
  - name: limited_email
    action_glob: "email.send"
    verdict: ALLOW
    limit: { calls_per_min: 2 }
  - name: default
    verdict: DENY
"""


class TestEngine(unittest.TestCase):
    def setUp(self):
        self.eng = DecisionEngine(load_policy(POLICY))

    def test_allow_read(self):
        v = self.eng.decide(ctx(action="crm.read_customer", params={"id": 1}))
        self.assertEqual(v.decision, Decision.ALLOW)

    def test_transform_refund(self):
        v = self.eng.decide(ctx(action="payments.refund", params={"amount": 9000}))
        self.assertEqual(v.decision, Decision.TRANSFORM)
        self.assertEqual(v.transformed_params["amount"], 500)

    def test_default_deny(self):
        v = self.eng.decide(ctx(action="anything.else"))
        self.assertEqual(v.decision, Decision.DENY)

    def test_freeze_overrides_allow(self):
        self.eng.freeze.freeze(FreezeScope.AGENT, "a1", reason="incident", actor="ciso")
        v = self.eng.decide(ctx(action="crm.read_customer", params={"id": 1}))
        self.assertEqual(v.decision, Decision.DENY)
        self.assertEqual(v.matched_layer, "freeze")

    def test_content_blocks_secret(self):
        v = self.eng.decide(ctx(action="email.send", params={"body": "AKIAIOSFODNN7EXAMPLE"}))
        self.assertEqual(v.decision, Decision.DENY)
        self.assertEqual(v.matched_layer, "content")

    def test_limits_trip_after_rule_allows(self):
        decs = [
            self.eng.decide(ctx(action="email.send", params={"to": "x@y.com"}, now=1000.0)).decision
            for _ in range(4)
        ]
        self.assertEqual(decs, [Decision.ALLOW, Decision.ALLOW, Decision.DENY, Decision.DENY])

    def test_layer_timings_present(self):
        v = self.eng.decide(ctx(action="crm.read_customer", params={"id": 1}))
        layers = {t.layer for t in v.timings}
        self.assertTrue({"freeze", "rules"}.issubset(layers))

    def test_monitor_mode_never_blocks(self):
        eng = DecisionEngine(load_policy(POLICY.replace("version: v1", "version: v1\nmode: monitor")))
        v = eng.decide(ctx(action="anything.denied"))
        self.assertEqual(v.decision, Decision.ALLOW)
        self.assertIn("would DENY", v.reason)


class TestPolicyLoad(unittest.TestCase):
    def test_rejects_bad_verdict(self):
        with self.assertRaises(PolicyValidationError):
            load_policy("version: v1\nrules:\n - name: x\n   verdict: MAYBE")

    def test_rejects_unsafe_regex_at_load(self):
        bad = "version: v1\nrules:\n - name: x\n   when:\n    - {field: params.y, op: matches, value: '(a+)+$'}\n   verdict: DENY"
        with self.assertRaises(PolicyValidationError):
            load_policy(bad)

    def test_rejects_unknown_op(self):
        with self.assertRaises(PolicyValidationError):
            load_policy("version: v1\nrules:\n - name: x\n   when:\n    - {field: a, op: frobnicate, value: 1}\n   verdict: DENY")


if __name__ == "__main__":
    unittest.main()
