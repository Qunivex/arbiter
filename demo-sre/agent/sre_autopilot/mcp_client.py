"""Thin JSON-RPC client for the Arbiter MCP proxy.

We do not import the official MCP SDK because (a) the proxy speaks plain
HTTP JSON-RPC, and (b) we want raw access to the JSON-RPC `error` objects so
we can detect Arbiter verdicts (-32001 approval, -32002 deny).
"""
from __future__ import annotations

import itertools
import json
import os
import time
from dataclasses import dataclass, field
from typing import Any

import httpx


# JSON-RPC error codes set by the Arbiter MCP proxy.
ERR_APPROVAL = -32001
ERR_DENIED = -32002


@dataclass
class GovernanceEvent:
    """One Arbiter decision observed during a run."""

    action: str
    arguments: dict
    verdict: str  # ALLOW | TRANSFORM | DENY | REQUIRE_APPROVAL
    reason: str | None = None
    approval_id: str | None = None
    latency_ms: float | None = None
    transformed_arguments: dict | None = None
    error_code: int | None = None
    raw_result: dict | None = None


@dataclass
class McpResult:
    """Result of a tools/call as seen by the agent."""

    ok: bool
    text: str = ""
    governance: GovernanceEvent | None = None
    raw: dict = field(default_factory=dict)


class ArbiterMcpClient:
    """JSON-RPC client wired through the Arbiter MCP proxy.

    Every call to ``call_tool`` produces a ``GovernanceEvent`` describing the
    verdict that came back, which is what makes this client useful as a
    test harness for runtime governance.
    """

    def __init__(
        self,
        proxy_url: str,
        api_key: str,
        agent_id: str = "sre-autopilot",
        pdp_url: str | None = None,
        timeout: float = 30.0,
    ):
        self.proxy_url = proxy_url.rstrip("/")
        self.pdp_url = (pdp_url or os.environ.get("ARBITER_PDP_URL", "http://localhost:8000")).rstrip("/")
        self.api_key = api_key
        self.agent_id = agent_id
        self._client = httpx.Client(timeout=timeout)
        self._ids = itertools.count(1)
        self.tool_schema: list[dict] = []

    # ------------------------------------------------------------------
    def _headers(self) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {self.api_key}",
            "X-Arbiter-Agent-Id": self.agent_id,
            "Content-Type": "application/json",
        }

    def _rpc(self, method: str, params: dict | None = None) -> tuple[dict, dict]:
        """Send a JSON-RPC request. Returns ``(body, headers)``.

        We need the response headers because the Arbiter proxy publishes the
        verdict via ``X-Arbiter-Verdict`` (+ ``X-Arbiter-Transformed-Args``,
        ``X-Arbiter-Reason``, ``X-Arbiter-Approval-Id``). Those headers are
        the source of truth — body-diff inference is only a fallback for
        older proxies that don't emit them.
        """
        body = {"jsonrpc": "2.0", "id": next(self._ids), "method": method, "params": params or {}}
        r = self._client.post(f"{self.proxy_url}/mcp", headers=self._headers(), json=body)
        r.raise_for_status()
        return r.json(), dict(r.headers)

    # ------------------------------------------------------------------
    def initialize(self) -> dict:
        resp, _ = self._rpc("initialize", {"protocolVersion": "2024-11-05"})
        return resp

    def list_tools(self) -> list[dict]:
        resp, _ = self._rpc("tools/list")
        tools = resp.get("result", {}).get("tools", [])
        self.tool_schema = tools
        return tools

    # ------------------------------------------------------------------
    @staticmethod
    def _verdict_from_headers(headers: dict) -> tuple[str | None, dict | None, str | None, str | None]:
        """Parse the X-Arbiter-* response headers.

        Returns ``(verdict_type, transformed_args, reason, approval_id)``.
        Any field may be None. ``verdict_type`` being None means the proxy
        didn't emit verdict headers (older deployment) and the caller should
        fall back to body-diff inference.
        """
        # httpx normalizes header names to lowercase.
        get = lambda k: headers.get(k) or headers.get(k.lower())
        vtype = get("X-Arbiter-Verdict")
        if not vtype:
            return None, None, None, None
        transformed_raw = get("X-Arbiter-Transformed-Args")
        transformed: dict | None = None
        if transformed_raw:
            try:
                transformed = json.loads(transformed_raw)
            except json.JSONDecodeError:
                transformed = None
        return vtype, transformed, get("X-Arbiter-Reason"), get("X-Arbiter-Approval-Id")

    def call_tool(self, name: str, arguments: dict | None = None) -> McpResult:
        arguments = arguments or {}
        t0 = time.perf_counter()
        resp, hdrs = self._rpc("tools/call", {"name": name, "arguments": arguments})
        elapsed = (time.perf_counter() - t0) * 1000.0

        hdr_verdict, hdr_transformed, hdr_reason, hdr_approval = self._verdict_from_headers(hdrs)

        err = resp.get("error")
        if err:
            data = err.get("data") or {}
            code = err.get("code")
            if code == ERR_APPROVAL:
                ev = GovernanceEvent(
                    action=name,
                    arguments=arguments,
                    verdict=hdr_verdict or "REQUIRE_APPROVAL",
                    reason=hdr_reason or data.get("reason"),
                    approval_id=hdr_approval or data.get("approval_id"),
                    latency_ms=elapsed,
                    error_code=code,
                    raw_result=resp,
                )
                return McpResult(ok=False, text=f"[approval required] {ev.reason}", governance=ev, raw=resp)
            if code == ERR_DENIED:
                ev = GovernanceEvent(
                    action=name,
                    arguments=arguments,
                    verdict=hdr_verdict or "DENY",
                    reason=hdr_reason or data.get("reason"),
                    latency_ms=elapsed,
                    error_code=code,
                    raw_result=resp,
                )
                return McpResult(ok=False, text=f"[denied by policy] {ev.reason}", governance=ev, raw=resp)
            # Unknown error.
            return McpResult(
                ok=False,
                text=f"[mcp error {code}] {err.get('message')}",
                governance=GovernanceEvent(
                    action=name, arguments=arguments, verdict="ERROR",
                    reason=err.get("message"), latency_ms=elapsed,
                    error_code=code, raw_result=resp,
                ),
                raw=resp,
            )

        # Success branch: trust the headers if present (new proxy). Fall back
        # to body-diff inference if absent (older proxy without verdict
        # headers).
        result = resp.get("result", {})
        content = result.get("content") or []
        text = ""
        for item in content:
            if item.get("type") == "text":
                text += item.get("text", "")

        if hdr_verdict is not None:
            verdict = hdr_verdict
            transformed = hdr_transformed
        else:
            verdict = "ALLOW"
            transformed = None
            try:
                parsed = json.loads(text) if text else {}
            except json.JSONDecodeError:
                parsed = {}
            for k, sent in arguments.items():
                got = parsed.get(k)
                if got is not None and got != sent:
                    verdict = "TRANSFORM"
                    transformed = transformed or {}
                    transformed[k] = got

        ev = GovernanceEvent(
            action=name, arguments=arguments, verdict=verdict,
            reason=hdr_reason, approval_id=hdr_approval,
            transformed_arguments=transformed, latency_ms=elapsed,
            raw_result=resp,
        )
        return McpResult(ok=True, text=text, governance=ev, raw=resp)

    # ------------------------------------------------------------------
    def poll_approval(self, approval_id: str, timeout_s: float = 120.0, interval_s: float = 2.0) -> str:
        """Block until the approval resolves or timeout. Returns the final status."""
        deadline = time.time() + timeout_s
        while True:
            r = self._client.get(
                f"{self.pdp_url}/v1/approvals/{approval_id}",
                headers={"Authorization": f"Bearer {self.api_key}"},
            )
            if r.status_code == 404:
                return "missing"
            r.raise_for_status()
            status = r.json().get("status", "pending")
            if status != "pending":
                return status
            if time.time() >= deadline:
                return "timeout"
            time.sleep(interval_s)

    # ------------------------------------------------------------------
    def close(self) -> None:
        self._client.close()
