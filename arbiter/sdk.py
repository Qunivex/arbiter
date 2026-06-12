"""The Arbiter SDK — govern any agent in three lines.

No dependencies; copy this file into any project or `pip install` the package.

    from arbiter.sdk import ArbiterClient, ActionDenied

    client = ArbiterClient("http://localhost:8000", api_key="ak_…")

Three integration styles, lightest first:

1. Wrap a dict of tool functions (works with ANY agent loop):

       tools = client.wrap_tools({"refund": do_refund, "email": send_email})
       tools["refund"](amount=900)        # governed: transformed to 500
                                          # raises ActionDenied on DENY

2. Decorate individual functions:

       @client.guard("payments.refund")
       def do_refund(amount: int): ...

3. Call the decision API directly (full control):

       verdict = client.decide("payments.refund", {"amount": 900})
       if verdict["type"] == "REQUIRE_APPROVAL":
           verdict = client.wait_for_approval(verdict, timeout=300)

For MCP-based agents, skip the SDK entirely: point the MCP client at the
Arbiter proxy (http://proxy:9000/mcp) with the API key as the Bearer token.
"""
from __future__ import annotations

import functools
import json
import time
import urllib.error
import urllib.request
import uuid
from typing import Any, Callable


class ArbiterError(Exception):
    pass


class ActionDenied(ArbiterError):
    def __init__(self, verdict: dict[str, Any]) -> None:
        super().__init__(f"denied by policy: {verdict.get('reason')}")
        self.verdict = verdict


class ApprovalPending(ArbiterError):
    def __init__(self, verdict: dict[str, Any]) -> None:
        super().__init__(
            f"approval required: {verdict.get('reason')} "
            f"(approval_id={verdict.get('approval_id')})")
        self.verdict = verdict
        self.approval_id = verdict.get("approval_id")


class ArbiterUnavailable(ArbiterError):
    pass


class ArbiterClient:
    def __init__(self, base_url: str = "http://127.0.0.1:8000", *,
                 api_key: str, agent_id: str = "default",
                 timeout: float = 10.0, use_nonce: bool = False) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.agent_id = agent_id
        self.timeout = timeout
        self.use_nonce = use_nonce

    # ── HTTP plumbing ─────────────────────────────────────────────────────────

    def _request(self, method: str, path: str, payload: dict[str, Any] | None = None,
                 headers: dict[str, str] | None = None) -> dict[str, Any]:
        req = urllib.request.Request(
            f"{self.base_url}{path}",
            data=json.dumps(payload).encode() if payload is not None else None,
            headers={"Content-Type": "application/json",
                     "Authorization": f"Bearer {self.api_key}",
                     **(headers or {})},
            method=method)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:  # noqa: S310
                return json.loads(resp.read())
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode(errors="replace")[:300]
            raise ArbiterError(f"HTTP {exc.code}: {detail}") from exc
        except Exception as exc:
            raise ArbiterUnavailable(f"Arbiter unreachable: {exc}") from exc

    # ── core API ──────────────────────────────────────────────────────────────

    def decide(self, action: str, params: dict[str, Any] | None = None, *,
               metadata: dict[str, Any] | None = None,
               explain: bool = False) -> dict[str, Any]:
        headers: dict[str, str] = {}
        if explain:
            headers["X-Arbiter-Explain"] = "1"
        if self.use_nonce:
            headers["X-Arbiter-Nonce"] = uuid.uuid4().hex
        verdict = self._request("POST", "/v1/decide", {
            "agent_id": self.agent_id, "action": action,
            "params": params or {}, "metadata": metadata or {}}, headers)
        # Remember the call so wait_for_approval can replay it (and consume the
        # one-time grant) once a human approves.
        verdict["_action"] = action
        verdict["_params"] = params or {}
        return verdict

    def get_approval(self, approval_id: str) -> dict[str, Any]:
        return self._request("GET", f"/v1/approvals/{approval_id}")

    def wait_for_approval(self, verdict: dict[str, Any], *, timeout: float = 300,
                          poll_interval: float = 2.0) -> dict[str, Any]:
        """Block until the approval resolves, then re-decide (consuming the
        one-time grant). Returns the final verdict."""
        approval_id = verdict.get("approval_id")
        if not approval_id:
            return verdict
        deadline = time.time() + timeout
        while time.time() < deadline:
            status = self.get_approval(approval_id).get("status")
            if status == "approved":
                return self.decide(verdict.get("_action", ""), verdict.get("_params", {}))
            if status in ("denied", "expired"):
                return {**verdict, "type": "DENY",
                        "reason": f"approval {status}"}
            time.sleep(poll_interval)
        return {**verdict, "type": "DENY", "reason": "approval wait timed out"}

    def explain(self, request_id: str) -> dict[str, Any]:
        return self._request("GET", f"/v1/decisions/{request_id}/explain")

    # ── the governed execution primitive ──────────────────────────────────────

    def govern(self, action: str, params: dict[str, Any],
               fn: Callable[..., Any], *, wait_approval: float = 0.0) -> Any:
        """decide → (maybe wait) → execute fn with possibly-transformed params."""
        verdict = self.decide(action, params)
        vtype = verdict.get("type")

        if vtype == "REQUIRE_APPROVAL" and wait_approval > 0:
            approval_id = verdict.get("approval_id")
            deadline = time.time() + wait_approval
            while time.time() < deadline:
                status = self.get_approval(approval_id).get("status")
                if status != "pending":
                    break
                time.sleep(2.0)
            verdict = self.decide(action, params)   # grant consumption on approve
            vtype = verdict.get("type")

        if vtype == "ALLOW":
            return fn(**params)
        if vtype == "TRANSFORM":
            return fn(**(verdict.get("transformed_params") or params))
        if vtype == "REQUIRE_APPROVAL":
            raise ApprovalPending(verdict)
        raise ActionDenied(verdict)

    def guard(self, action: str, *, wait_approval: float = 0.0):
        """Decorator: every call to the function is governed by Arbiter.
        Keyword arguments are the params the policy sees."""
        def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
            @functools.wraps(fn)
            def wrapper(**params: Any) -> Any:
                return self.govern(action, params, fn, wait_approval=wait_approval)
            wrapper.__arbiter_action__ = action  # type: ignore[attr-defined]
            return wrapper
        return decorator

    def wrap_tools(self, tools: dict[str, Callable[..., Any]], *,
                   prefix: str = "", wait_approval: float = 0.0,
                   ) -> dict[str, Callable[..., Any]]:
        """Wrap every tool in a dict — drop-in for any agent's tool registry."""
        return {
            name: self.guard(f"{prefix}{name}", wait_approval=wait_approval)(fn)
            for name, fn in tools.items()
        }

    # ── framework shims ───────────────────────────────────────────────────────

    def execute_openai_tool_call(self, tool_call: Any,
                                 registry: dict[str, Callable[..., Any]],
                                 *, wait_approval: float = 0.0) -> str:
        """Execute one OpenAI-style tool call through Arbiter.

        `tool_call` is the object from response.choices[].message.tool_calls[]
        (or an equivalent dict). Returns the JSON string to put in the `tool`
        role message — including structured denial messages the model can read.
        """
        if isinstance(tool_call, dict):
            name = tool_call["function"]["name"]
            args = json.loads(tool_call["function"].get("arguments") or "{}")
        else:
            name = tool_call.function.name
            args = json.loads(tool_call.function.arguments or "{}")
        fn = registry.get(name)
        if fn is None:
            return json.dumps({"error": f"unknown tool {name}"})
        try:
            result = self.govern(name, args, fn, wait_approval=wait_approval)
            return json.dumps({"result": result}, default=str)
        except ActionDenied as exc:
            return json.dumps({"error": "denied_by_policy",
                               "reason": exc.verdict.get("reason")})
        except ApprovalPending as exc:
            return json.dumps({"error": "approval_required",
                               "approval_id": exc.approval_id,
                               "reason": exc.verdict.get("reason")})
