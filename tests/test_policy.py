"""Policy parsing, transforms, and the linter."""
from __future__ import annotations

import unittest

from arbiter.engine.conditions import PolicyValidationError
from arbiter.engine.linter import lint_source
from arbiter.engine.policy import apply_transform, load_policy


class TestPolicyParsing(unittest.TestCase):
    def test_minimal(self):
        p = load_policy("version: v1\nrules:\n  - name: d\n    verdict: DENY\n")
        self.assertEqual(p.version, "v1")
        self.assertEqual(p.mode, "enforce")
        self.assertEqual(len(p.rules), 1)

    def test_json_policy(self):
        p = load_policy('{"version": "v1", "rules": [{"name": "d", "verdict": "DENY"}]}')
        self.assertEqual(p.rules[0].name, "d")

    def test_full_blocks(self):
        p = load_policy("""
version: v9
mode: monitor
rules:
  - name: r1
    action: [a.x, a.y]
    verdict: ALLOW
    limit: {calls_per_min: 5, sum_per_day: {field: params.amt, max: 100}}
  - name: r2
    action_glob: "b.*"
    verdict: REQUIRE_APPROVAL
    require_approval: {timeout_minutes: 5, grant_ttl_seconds: 60}
detect: {enabled: true, on: TRANSFORM, categories: [ssn]}
behavior:
  enabled: true
  watch: ["*.delete*"]
  novel_action: DENY
  spike: {window_seconds: 60, max_calls: 3, escalate: DENY}
response:
  detect: {enabled: true, on: DENY}
  rules:
    - name: big
      when: [{field: result.size, op: gt, value: 10}]
      verdict: DENY
""")
        self.assertEqual(p.mode, "monitor")
        self.assertEqual(p.rules[0].limit.calls_per_min, 5)
        self.assertEqual(p.rules[0].limit.sum_per_day_max, 100)
        self.assertEqual(p.rules[1].require_approval.grant_ttl_seconds, 60)
        self.assertTrue(p.detect.enabled)
        self.assertEqual(p.behavior.spike.max_calls, 3)
        self.assertTrue(p.response.enabled)

    def test_rejections(self):
        bad = [
            ("rules: []", "non-empty"),
            ("rules:\n  - verdict: DENY", "needs a name"),
            ("rules:\n  - name: x\n    verdict: MAYBE", "bad verdict"),
            ("rules:\n  - name: x\n    verdict: TRANSFORM", "transform"),
            ("rules:\n  - name: x\n    verdict: ALLOW\n  - name: x\n    verdict: DENY",
             "duplicate"),
            ("mode: yolo\nrules:\n  - name: x\n    verdict: DENY", "mode"),
            ("rules:\n  - name: x\n    verdict: DENY\n    bogus_key: 1", "unknown keys"),
            ("rules:\n  - name: x\n    verdict: DENY\n    when:\n"
             "      - field: a\n        op: matches\n        value: '(a+)+$'",
             "backtracking"),
            ("detect: {enabled: true, categories: [alien]}\n"
             "rules:\n  - name: x\n    verdict: DENY", "unknown"),
        ]
        for source, fragment in bad:
            with self.subTest(source=source[:40]):
                with self.assertRaises(PolicyValidationError) as cm:
                    load_policy(source)
                self.assertIn(fragment, str(cm.exception).lower()
                              if fragment.islower() else str(cm.exception))

    def test_size_cap(self):
        big = "version: v1\nrules:\n  - name: d\n    verdict: DENY\n# " + "x" * 300_000
        self.assertRaises(PolicyValidationError, load_policy, big)


class TestTransforms(unittest.TestCase):
    def test_set_scalar(self):
        out = apply_transform({"amount": 900}, {"amount": 500})
        self.assertEqual(out, {"amount": 500})

    def test_clamp_max(self):
        t = {"amount": {"op": "clamp_max", "value": 500}}
        self.assertEqual(apply_transform({"amount": 900}, t)["amount"], 500)
        self.assertEqual(apply_transform({"amount": 200}, t)["amount"], 200)
        # type-confused current value falls back to the cap (fail-safe)
        self.assertEqual(apply_transform({"amount": "900"}, t)["amount"], 500)

    def test_clamp_min(self):
        t = {"amount": {"op": "clamp_min", "value": 10}}
        self.assertEqual(apply_transform({"amount": 3}, t)["amount"], 10)
        self.assertEqual(apply_transform({"amount": 30}, t)["amount"], 30)

    def test_remove(self):
        out = apply_transform({"a": 1, "secret": "x"}, {"secret": {"op": "remove"}})
        self.assertEqual(out, {"a": 1})

    def test_dot_path(self):
        out = apply_transform({"card": {"number": "4111", "exp": "12/30"}},
                              {"card.number": "[MASKED]"})
        self.assertEqual(out["card"]["number"], "[MASKED]")
        self.assertEqual(out["card"]["exp"], "12/30")

    def test_original_not_mutated(self):
        params = {"amount": 900}
        apply_transform(params, {"amount": 500})
        self.assertEqual(params["amount"], 900)


class TestLinter(unittest.TestCase):
    def codes(self, source: str) -> list[str]:
        findings, _ = lint_source(source)
        return [f.code for f in findings]

    def test_parse_error(self):
        self.assertEqual(self.codes("not: valid: ["), ["E_PARSE"])

    def test_clean_policy(self):
        src = """
rules:
  - name: a
    action: x
    verdict: ALLOW
  - name: default
    verdict: DENY
"""
        self.assertEqual(self.codes(src), [])

    def test_no_default_warning(self):
        src = "rules:\n  - name: a\n    action: x\n    verdict: ALLOW\n"
        self.assertIn("E_NO_DEFAULT", self.codes(src))

    def test_broad_allow(self):
        src = "rules:\n  - name: a\n    verdict: ALLOW\n"
        self.assertIn("W_BROAD_ALLOW", self.codes(src))

    def test_unreachable(self):
        src = """
rules:
  - name: catchall
    verdict: DENY
  - name: never
    action: x
    verdict: ALLOW
"""
        self.assertIn("E_UNREACHABLE", self.codes(src))

    def test_monitor_warning(self):
        src = "mode: monitor\nrules:\n  - name: d\n    verdict: DENY\n"
        self.assertIn("W_MONITOR_MODE", self.codes(src))

    def test_conditional_rules_not_flagged_unreachable(self):
        src = """
rules:
  - name: guard
    when: [{field: params.a, op: gt, value: 5}]
    verdict: DENY
  - name: reachable
    action: x
    verdict: ALLOW
  - name: default
    verdict: DENY
"""
        self.assertNotIn("E_UNREACHABLE", self.codes(src))


if __name__ == "__main__":
    unittest.main()
