"""SDK tests against a live stack: guard decorator, wrap_tools, approvals,
and the OpenAI tool-call shim."""
from __future__ import annotations

import unittest

from arbiter.sdk import ActionDenied, ApprovalPending, ArbiterClient
from tests.helpers import Stack

POLICY = """
version: sdk-v1
rules:
  - name: reads
    action_glob: "read_*"
    verdict: ALLOW
  - name: cap
    action: refund
    when: [{field: params.amount, op: gt, value: 100}]
    verdict: TRANSFORM
    transform: {amount: {op: clamp_max, value: 100}}
  - name: ok_refund
    action: refund
    verdict: ALLOW
  - name: payout
    action: payout
    verdict: REQUIRE_APPROVAL
  - name: default
    verdict: DENY
"""


class SdkTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.stack = Stack()
        cls.seeded = cls.stack.seed(POLICY)
        cls.client = ArbiterClient(cls.stack.pdp, api_key=cls.seeded["api_key"],
                                   agent_id="sdk-agent")

    @classmethod
    def tearDownClass(cls):
        cls.stack.close()

    def test_decide(self):
        v = self.client.decide("read_users")
        self.assertEqual(v["type"], "ALLOW")

    def test_guard_allows(self):
        @self.client.guard("read_users")
        def read_users(**kw):
            return ["alice", "bob"]
        self.assertEqual(read_users(), ["alice", "bob"])

    def test_guard_applies_transform(self):
        captured = {}

        @self.client.guard("refund")
        def refund(amount: int):
            captured["amount"] = amount
            return "refunded"

        refund(amount=900)
        self.assertEqual(captured["amount"], 100)   # clamped by policy

    def test_guard_denies(self):
        @self.client.guard("rm_rf")
        def dangerous(**kw):
            return "should never run"
        with self.assertRaises(ActionDenied):
            dangerous()

    def test_guard_approval_pending(self):
        @self.client.guard("payout")
        def payout(amount: int):
            return "paid"
        with self.assertRaises(ApprovalPending) as cm:
            payout(amount=5)
        self.assertTrue(cm.exception.approval_id)

    def test_wrap_tools(self):
        ran = []
        tools = self.client.wrap_tools({
            "read_users": lambda **kw: ran.append("read") or "ok",
            "rm_rf": lambda **kw: ran.append("rm") or "bad",
        })
        self.assertEqual(tools["read_users"](), "ok")
        self.assertRaises(ActionDenied, tools["rm_rf"])
        self.assertEqual(ran, ["read"])             # denied tool never executed

    def test_openai_shim(self):
        registry = {"read_users": lambda **kw: ["alice"],
                    "rm_rf": lambda **kw: "bad"}
        ok = self.client.execute_openai_tool_call(
            {"function": {"name": "read_users", "arguments": "{}"}}, registry)
        self.assertIn("alice", ok)
        denied = self.client.execute_openai_tool_call(
            {"function": {"name": "rm_rf", "arguments": "{}"}}, registry)
        self.assertIn("denied_by_policy", denied)

    def test_explain(self):
        v = self.client.decide("read_users")
        out = self.client.explain(v["request_id"])
        self.assertEqual(out["verdict"], "ALLOW")

    def test_govern_with_approval_wait(self):
        import threading

        def approve_soon():
            import time
            time.sleep(0.5)
            approvals = self.stack.admin_req(
                "GET", "/admin/v1/approvals?status=pending")[1]
            for a in approvals:
                self.stack.admin_req(
                    "POST", f"/admin/v1/approvals/{a['id']}/resolve",
                    {"approve": True})

        threading.Thread(target=approve_soon, daemon=True).start()
        result = self.client.govern("payout", {"amount": 42},
                                    lambda amount: f"paid {amount}",
                                    wait_approval=10)
        self.assertEqual(result, "paid 42")


if __name__ == "__main__":
    unittest.main()
