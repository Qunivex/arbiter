"""Proxy contract tests — the behaviors integrators depend on, pinned.

ALLOW forwards; TRANSFORM rewrites arguments; DENY returns -32002; PDP down
fails CLOSED (503) unless fail-open is explicit (and counted); approvals
return -32001 with the approval id; manifest pinning blocks unapproved
upstreams; response inspection redacts results; multi-upstream namespacing
routes vendor.tool to the right place.
"""
from __future__ import annotations

import json
import unittest

from tests.helpers import Stack, free_port, request

CALLS: list[dict] = []


def upstream_handler(req):
    body = req.json()
    CALLS.append(body)
    if body.get("method") == "tools/list":
        return 200, {"jsonrpc": "2.0", "id": body.get("id"),
                     "result": {"tools": [
                         {"name": "read_users", "description": "list users"},
                         {"name": "refund", "description": "issue a refund"}]}}
    args = (body.get("params") or {}).get("arguments") or {}
    return 200, {"jsonrpc": "2.0", "id": body.get("id"),
                 "result": {"ok": True, "echo": args,
                            "leak": "ssn 123-45-6789"}}


PROXY_POLICY = """
version: proxy-v1
rules:
  - name: reads
    action: crm.read_users
    verdict: ALLOW
  - name: cap_refund
    action: crm.refund
    when: [{field: params.amount, op: gt, value: 100}]
    verdict: TRANSFORM
    transform: {amount: {op: clamp_max, value: 100}}
  - name: ok_refund
    action: crm.refund
    verdict: ALLOW
  - name: payout
    action: crm.payout
    verdict: REQUIRE_APPROVAL
  - name: default
    verdict: DENY
response:
  detect: {enabled: true, on: TRANSFORM, categories: [ssn]}
"""

SINGLE_POLICY = PROXY_POLICY.replace("crm.", "")


class MultiUpstreamProxyTest(unittest.TestCase):
    """Proxy with a named upstream => namespaced tools (crm.*)."""

    @classmethod
    def setUpClass(cls):
        cls.stack = Stack(upstream_handler=upstream_handler)
        # switch to a named multi-upstream config
        cls.stack.cfg.upstreams = json.dumps(
            {"crm": {"url": f"http://127.0.0.1:{cls.stack.upstream_port}/mcp"}})
        # rebuild the proxy with the new config
        from arbiter.httpkit import serve
        from arbiter.servers.proxy import build_router
        cls.stack.handles["proxy"].shutdown()
        cls.stack.cfg.proxy_port = free_port()
        cls.proxy_srv = serve(build_router(cls.stack.cfg), host="127.0.0.1",
                              port=cls.stack.cfg.proxy_port, server_name="proxy")
        cls.seeded = cls.stack.seed(PROXY_POLICY)

    @classmethod
    def tearDownClass(cls):
        cls.proxy_srv.shutdown()
        cls.stack.close()

    def call(self, name, arguments=None, rpc_id=1):
        return self.stack.mcp(self.seeded["api_key"], {
            "jsonrpc": "2.0", "id": rpc_id, "method": "tools/call",
            "params": {"name": name, "arguments": arguments or {}}})

    def test_tools_list_namespaced(self):
        _, resp = self.stack.mcp(self.seeded["api_key"],
                                 {"jsonrpc": "2.0", "id": 9, "method": "tools/list"})
        names = [t["name"] for t in resp["result"]["tools"]]
        self.assertIn("crm.read_users", names)
        self.assertIn("crm.refund", names)

    def test_allow_forwards_with_real_tool_name(self):
        CALLS.clear()
        _, resp = self.call("crm.read_users")
        self.assertIn("result", resp)
        sent = [c for c in CALLS if c.get("method") == "tools/call"][-1]
        self.assertEqual(sent["params"]["name"], "read_users")   # de-namespaced

    def test_transform_rewrites_arguments(self):
        CALLS.clear()
        _, resp = self.call("crm.refund", {"amount": 900})
        sent = [c for c in CALLS if c.get("method") == "tools/call"][-1]
        self.assertEqual(sent["params"]["arguments"], {"amount": 100})

    def test_deny_returns_rpc_error(self):
        _, resp = self.call("crm.delete_everything")
        self.assertEqual(resp["error"]["code"], -32002)
        self.assertIn("request_id", resp["error"]["data"])

    def test_approval_returns_id(self):
        _, resp = self.call("crm.payout", {"amount": 5})
        self.assertEqual(resp["error"]["code"], -32001)
        self.assertTrue(resp["error"]["data"]["approval_id"])

    def test_response_inspection_redacts(self):
        _, resp = self.call("crm.read_users")
        self.assertEqual(resp["result"]["leak"], "[REDACTED]")
        self.assertTrue(resp["result"]["ok"])

    def test_unknown_vendor_404(self):
        status, resp = self.call("nope.tool")
        self.assertEqual(status, 404)

    def test_missing_key_401(self):
        status, _ = request("POST", f"{self.stack.proxy}/mcp",
                            {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                             "params": {"name": "crm.read_users"}})
        self.assertEqual(status, 401)


class FailModeTest(unittest.TestCase):
    def _proxy_pointing_at_dead_pdp(self, fail_mode):
        stack = Stack(upstream_handler=upstream_handler, fail_mode=fail_mode)
        seeded = stack.seed(SINGLE_POLICY)
        stack.handles["pdp"].shutdown()      # kill the PDP
        return stack, seeded

    def test_fail_closed_when_pdp_down(self):
        stack, seeded = self._proxy_pointing_at_dead_pdp("closed")
        try:
            status, resp = stack.mcp(seeded["api_key"], {
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": "read_users", "arguments": {}}})
            self.assertEqual(status, 503)
        finally:
            stack.close()

    def test_fail_open_forwards_and_counts(self):
        stack, seeded = self._proxy_pointing_at_dead_pdp("open")
        try:
            status, resp = stack.mcp(seeded["api_key"], {
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": "read_users", "arguments": {}}})
            self.assertEqual(status, 200)
            self.assertIn("result", resp)
            _, health = request("GET", f"{stack.proxy}/healthz")
            self.assertEqual(health["fail_open_count"], 1)
        finally:
            stack.close()


class ManifestPinningTest(unittest.TestCase):
    def test_unapproved_manifest_blocks_calls(self):
        stack = Stack(upstream_handler=upstream_handler, manifest_pinning=True)
        try:
            seeded = stack.seed(SINGLE_POLICY)
            status, resp = stack.mcp(seeded["api_key"], {
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": "read_users", "arguments": {}}})
            self.assertEqual(resp["error"]["code"], -32010)

            # operator approves the manifest -> calls flow
            _, manifests = stack.admin_req(
                "GET", f"/admin/v1/tenants/{seeded['tenant_id']}/manifests")
            self.assertEqual(manifests[0]["status"], "pending")
            stack.admin_req("POST",
                            f"/admin/v1/manifests/{manifests[0]['id']}/decide",
                            {"approve": True})
            # rebuild proxy state by re-listing tools (refreshes status cache)
            stack.mcp(seeded["api_key"],
                      {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
            _, resp = stack.mcp(seeded["api_key"], {
                "jsonrpc": "2.0", "id": 3, "method": "tools/call",
                "params": {"name": "read_users", "arguments": {}}})
            self.assertIn("result", resp)
        finally:
            stack.close()


class PassThroughTest(unittest.TestCase):
    def test_non_tool_methods_pass_through(self):
        stack = Stack(upstream_handler=upstream_handler)
        try:
            seeded = stack.seed(SINGLE_POLICY)
            CALLS.clear()
            _, resp = stack.mcp(seeded["api_key"],
                                {"jsonrpc": "2.0", "id": 1, "method": "ping"})
            self.assertIn("result", resp)
            self.assertEqual(CALLS[-1]["method"], "ping")
        finally:
            stack.close()


if __name__ == "__main__":
    unittest.main()
