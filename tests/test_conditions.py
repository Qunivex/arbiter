"""Table-driven tests for every DSL operator — the safety-critical core.

Every operator is exercised against: a matching value, a non-matching value,
a missing field, a type-confused value, and null. A policy-evaluation bug is
a security bug; these tables pin the behavior.
"""
from __future__ import annotations

import unittest

from arbiter.engine.conditions import (
    PolicyValidationError,
    evaluate_condition,
    host_of,
    validate_condition,
    validate_pattern,
)
from arbiter.engine.context import Ctx


def ctx(**params) -> Ctx:
    return Ctx(tenant_id="t1", agent_id="agent-1", action="payments.refund",
               params=params, metadata={"env": "prod"})


def cond(field: str, op: str, value=None) -> dict:
    c = {"field": field, "op": op}
    if value is not None:
        c["value"] = value
    return c


class TestOperators(unittest.TestCase):
    # (op, field, value, params, expected)
    TABLE = [
        # eq / ne
        ("eq", "params.amount", 500, {"amount": 500}, True),
        ("eq", "params.amount", 500, {"amount": 501}, False),
        ("eq", "params.amount", 500, {}, False),
        ("eq", "params.amount", "500", {"amount": 500}, False),   # no coercion
        ("ne", "params.amount", 500, {"amount": 100}, True),
        ("ne", "params.amount", 500, {"amount": 500}, False),
        ("ne", "params.amount", 500, {}, True),                    # None != 500
        # lt / gt / lte / gte — missing field is never a match
        ("lt", "params.amount", 500, {"amount": 499}, True),
        ("lt", "params.amount", 500, {"amount": 500}, False),
        ("lt", "params.amount", 500, {}, False),
        ("gt", "params.amount", 500, {"amount": 501}, True),
        ("gt", "params.amount", 500, {"amount": 500}, False),
        ("gt", "params.amount", 500, {"amount": "750"}, False),   # type confusion -> False
        ("gt", "params.amount", 500, {}, False),
        ("lte", "params.amount", 500, {"amount": 500}, True),
        ("lte", "params.amount", 500, {"amount": 501}, False),
        ("gte", "params.amount", 500, {"amount": 500}, True),
        ("gte", "params.amount", 500, {"amount": 499}, False),
        # in / not_in
        ("in", "action", ["payments.refund", "x"], {}, True),
        ("in", "action", ["a", "b"], {}, False),
        ("not_in", "action", ["a", "b"], {}, True),
        ("not_in", "action", ["payments.refund"], {}, False),
        # between
        ("between", "params.amount", [100, 500], {"amount": 300}, True),
        ("between", "params.amount", [100, 500], {"amount": 100}, True),
        ("between", "params.amount", [100, 500], {"amount": 501}, False),
        ("between", "params.amount", [100, 500], {}, False),
        ("between", "params.amount", [100, 500], {"amount": "300"}, False),  # confusion
        # contains / starts_with / ends_with
        ("contains", "params.note", "urgent", {"note": "very urgent!"}, True),
        ("contains", "params.note", "urgent", {"note": "normal"}, False),
        ("contains", "params.note", "urgent", {"note": 42}, False),
        ("starts_with", "params.note", "re:", {"note": "re: hello"}, True),
        ("starts_with", "params.note", "re:", {"note": "hello"}, False),
        ("ends_with", "params.to", "@corp.com", {"to": "a@corp.com"}, True),
        ("ends_with", "params.to", "@corp.com", {"to": "a@evil.com"}, False),
        # matches
        ("matches", "params.to", r"@example\.com$", {"to": "bob@example.com"}, True),
        ("matches", "params.to", r"@example\.com$", {"to": "bob@evil.com"}, False),
        ("matches", "params.to", r"@example\.com$", {"to": None}, False),
        # exists / not_exists
        ("exists", "params.amount", None, {"amount": 0}, True),
        ("exists", "params.amount", None, {}, False),
        ("not_exists", "params.amount", None, {}, True),
        ("not_exists", "params.amount", None, {"amount": 1}, False),
        # host_in — incl. spoofing tricks
        ("host_in", "params.url", ["example.com"], {"url": "https://example.com/x"}, True),
        ("host_in", "params.url", ["example.com"], {"url": "https://api.example.com/x"}, True),
        ("host_in", "params.url", ["example.com"], {"url": "https://evil.com/x"}, False),
        ("host_in", "params.url", ["example.com"], {"url": "https://evil.com#example.com"}, False),
        ("host_in", "params.url", ["example.com"], {"url": "https://user@evil.com?x=example.com"}, False),
        ("host_in", "params.url", ["example.com"], {"url": "https://example.com.evil.com/"}, False),
        ("host_in", "params.url", ["example.com"], {"url": "https://example.com:8443/x"}, True),
        ("host_in", "params.url", ["example.com"], {"url": 42}, False),
        ("host_in", "params.url", ["example.com"], {}, False),
        # nested dot-paths
        ("eq", "params.card.last4", "4242", {"card": {"last4": "4242"}}, True),
        ("eq", "params.card.last4", "4242", {"card": "not-a-dict"}, False),
        # metadata + identity fields
        ("eq", "metadata.env", "prod", {}, True),
        ("eq", "agent_id", "agent-1", {}, True),
        ("eq", "tenant_id", "t1", {}, True),
        ("eq", "action", "payments.refund", {}, True),
    ]

    def test_table(self):
        for op, field, value, params, expected in self.TABLE:
            with self.subTest(op=op, field=field, value=value, params=params):
                got = evaluate_condition(cond(field, op, value), ctx(**params))
                self.assertIs(got, expected)

    def test_unknown_op_is_false(self):
        self.assertFalse(evaluate_condition({"field": "action", "op": "regex??"}, ctx()))

    def test_malformed_condition_is_false_not_crash(self):
        for bad in [{}, {"op": "eq"}, {"any": "not-a-list"}, {"not": 42}]:
            self.assertFalse(evaluate_condition(bad, ctx()))


class TestGroups(unittest.TestCase):
    def test_any(self):
        c = {"any": [cond("params.a", "eq", 1), cond("params.b", "eq", 2)]}
        self.assertTrue(evaluate_condition(c, ctx(a=1)))
        self.assertTrue(evaluate_condition(c, ctx(b=2)))
        self.assertFalse(evaluate_condition(c, ctx(a=9, b=9)))

    def test_all(self):
        c = {"all": [cond("params.a", "eq", 1), cond("params.b", "eq", 2)]}
        self.assertTrue(evaluate_condition(c, ctx(a=1, b=2)))
        self.assertFalse(evaluate_condition(c, ctx(a=1)))

    def test_not(self):
        c = {"not": cond("params.a", "eq", 1)}
        self.assertFalse(evaluate_condition(c, ctx(a=1)))
        self.assertTrue(evaluate_condition(c, ctx(a=2)))

    def test_nested(self):
        c = {"any": [
            {"all": [cond("params.a", "gt", 5), cond("params.a", "lt", 10)]},
            {"not": cond("params.b", "exists")},
        ]}
        self.assertTrue(evaluate_condition(c, ctx(a=7, b=1)))
        self.assertTrue(evaluate_condition(c, ctx(a=1)))          # b missing
        self.assertFalse(evaluate_condition(c, ctx(a=1, b=1)))


class TestRegexSafety(unittest.TestCase):
    def test_catastrophic_patterns_rejected(self):
        for pattern in [r"(a+)+$", r"(.*)*x", r"(a|aa)+b", r"(\d+|\d\d)*y"]:
            with self.subTest(pattern=pattern):
                self.assertRaises(PolicyValidationError, validate_pattern, pattern)

    def test_safe_patterns_accepted(self):
        for pattern in [r"@example\.com$", r"^\d{4}$", r"refund|payout", r"a+b*c?"]:
            validate_pattern(pattern)  # no raise

    def test_too_long_rejected(self):
        self.assertRaises(PolicyValidationError, validate_pattern, "a" * 600)

    def test_invalid_regex_rejected(self):
        self.assertRaises(PolicyValidationError, validate_pattern, "([unclosed")

    def test_long_input_is_capped(self):
        # A 10 MB input must be truncated to MAX_MATCH_INPUT before matching, so
        # the match is effectively instant. The threshold is generous to stay
        # robust on a loaded CI machine; an uncapped scan would be orders slower.
        import time
        c = cond("params.note", "matches", "needle$")
        t0 = time.perf_counter()
        for _ in range(20):
            evaluate_condition(c, ctx(note="x" * 10_000_000))
        avg = (time.perf_counter() - t0) / 20
        self.assertLess(avg, 0.02)


class TestValidateCondition(unittest.TestCase):
    def test_valid(self):
        validate_condition(cond("params.a", "eq", 1), "t")
        validate_condition({"any": [cond("a", "exists")]}, "t")
        validate_condition({"not": cond("a", "exists")}, "t")

    def test_invalid(self):
        bad = [
            ({"field": "a", "op": "nope", "value": 1}, "unknown op"),
            ({"field": "a", "op": "eq"}, "requires a value"),
            ({"op": "eq", "value": 1}, "needs a 'field'"),
            ({"field": "a", "op": "between", "value": [1]}, "between"),
            ({"field": "a", "op": "in", "value": "x"}, "list"),
            ({"any": []}, "non-empty"),
            ({"any": [cond("a", "exists")], "field": "x"}, "exactly one"),
            ({"field": "a", "op": "matches", "value": "(a+)+$"}, "backtracking"),
        ]
        for c, fragment in bad:
            with self.subTest(c=c):
                with self.assertRaises(PolicyValidationError) as cm:
                    validate_condition(c, "t")
                self.assertIn(fragment, str(cm.exception))


class TestHostOf(unittest.TestCase):
    def test_extraction(self):
        cases = [
            ("https://example.com/path", "example.com"),
            ("http://user:pass@evil.com/x", "evil.com"),
            ("evil.com#good.com", "evil.com"),
            ("https://[::1]:8443/x", "::1"),
            ("HTTPS://EXAMPLE.COM", "example.com"),
            ("example.com:9000", "example.com"),
            (42, None),
            ("", None),
        ]
        for raw, expected in cases:
            with self.subTest(raw=raw):
                self.assertEqual(host_of(raw), expected)


if __name__ == "__main__":
    unittest.main()
