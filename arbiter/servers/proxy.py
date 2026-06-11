"""The MCP proxy — drop-in enforcement, zero agent code changes.

Point any MCP client at  http://proxy:9000/mcp  with an Arbiter API key as the
Bearer token. The proxy:

  * gates every `tools/call` through the PDP (ALLOW / TRANSFORM / DENY /
    REQUIRE_APPROVAL with optional blocking wait),
  * fans one endpoint out to N upstream MCP servers, namespacing tools as
    `vendor.tool` so policies can say `action_glob: "stripe.*"`,
  * pins tool manifests — a changed tools/list description re-requires
    operator approval before calls flow (kills tool poisoning at the boundary),
  * inspects responses when the policy asks for it (redact / deny on result.*),
  * fails CLOSED when the PDP is unreachable. ARBITER_FAIL_MODE=open inverts
    that for availability-over-safety deployments — loudly: every fail-open is
    counted and heartbeated to the PDP so the admin UI can show a banner.

Upstream config (env):
    ARBITER_UPSTREAMS='{"stripe": {"url": "http://...", "auth": "Bearer x"},
                        "github": {"url": "http://..."}}'
  or a single bare URL:
    ARBITER_UPSTREAMS=http://my-mcp-server:9001/mcp     (no namespacing)
"""
from __future__ import annotations

import hashlib
import json
import logging
import threading
import time
import urllib.error
import urllib.request
from typing import Any

from arbiter.config import Config
from arbiter.httpkit import HttpError, Request, Router

log = logging.getLogger("arbiter.proxy")


class Upstreams:
    def __init__(self, raw: str) -> None:
        self.multi: dict[str, dict[str, str]] = {}
        self.single_url: str | None = None
        raw = (raw or "").strip()
        if not raw:
            return
        if raw.startswith("{"):
            cfg = json.loads(raw)
            self.multi = {name: {"url": u["url"], "auth": u.get("auth", "")}
                          for name, u in cfg.items()}
        else:
            self.single_url = raw

    @property
    def configured(self) -> bool:
        return bool(self.multi or self.single_url)

    def split_action(self, tool_name: str) -> tuple[str, str, dict[str, str]]:
        """tool name as the agent sees it -> (upstream_name, real_tool, upstream)."""
        if self.single_url:
            return "default", tool_name, {"url": self.single_url, "auth": ""}
        if "." in tool_name:
            vendor, real = tool_name.split(".", 1)
            if vendor in self.multi:
                return vendor, real, self.multi[vendor]
        raise HttpError(404, f"unknown upstream for tool '{tool_name}'")

    def all(self) -> dict[str, dict[str, str]]:
        if self.single_url:
            return {"default": {"url": self.single_url, "auth": ""}}
        return self.multi


def _post_json(url: str, payload: dict[str, Any], headers: dict[str, str],
               timeout: float = 30.0) -> dict[str, Any]:
    req = urllib.request.Request(
        url, data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json", **headers}, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
        return json.loads(resp.read())


def _rpc_error(rpc_id: Any, code: int, message: str, data: Any = None) -> dict[str, Any]:
    err: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": rpc_id, "error": err}


def manifest_hash(tools: list[dict[str, Any]]) -> str:
    canonical = json.dumps(
        sorted(({"name": t.get("name", ""), "description": t.get("description", "")}
                for t in tools), key=lambda t: t["name"]),
        sort_keys=True)
    return hashlib.sha256(canonical.encode()).hexdigest()


class ProxyState:
    def __init__(self) -> None:
        self.fail_open_count = 0
        self.last_api_key: str | None = None
        self.manifest_status: dict[str, str] = {}   # upstream -> status
        self.lock = threading.Lock()


def build_router(cfg: Config, proxy_id: str = "proxy-1") -> Router:
    router = Router()
    upstreams = Upstreams(cfg.upstreams)
    state = ProxyState()
    pdp = cfg.pdp_url.rstrip("/")

    # ── PDP plumbing ─────────────────────────────────────────────────────────

    def pdp_post(path: str, api_key: str, payload: dict[str, Any]) -> dict[str, Any]:
        return _post_json(f"{pdp}{path}", payload,
                          {"Authorization": f"Bearer {api_key}"}, timeout=10.0)

    def decide(api_key: str, agent_id: str, action: str,
               params: dict[str, Any]) -> dict[str, Any]:
        try:
            return pdp_post("/v1/decide", api_key,
                            {"agent_id": agent_id, "action": action, "params": params})
        except urllib.error.HTTPError as exc:
            if exc.code in (401, 403):
                raise HttpError(exc.code, "invalid Arbiter API key") from exc
            raise _pdp_down(exc) from exc
        except Exception as exc:
            raise _pdp_down(exc) from exc

    def _pdp_down(exc: Exception) -> Exception:
        if cfg.fail_mode == "open":
            with state.lock:
                state.fail_open_count += 1
            log.warning("PDP unreachable — FAIL-OPEN (%s). count=%d",
                        exc, state.fail_open_count)
            return _FailOpen()
        log.error("PDP unreachable — fail-closed: %s", exc)
        return HttpError(503, "Arbiter PDP unreachable (fail-closed)")

    class _FailOpen(Exception):
        pass

    def heartbeat() -> None:
        while True:
            time.sleep(30)
            key = state.last_api_key
            if not key:
                continue
            try:
                pdp_post("/v1/proxy/heartbeat", key,
                         {"proxy_id": proxy_id, "fail_mode": cfg.fail_mode,
                          "fail_open_count": state.fail_open_count})
            except Exception:
                pass

    threading.Thread(target=heartbeat, daemon=True, name="proxy-heartbeat").start()

    # ── manifest pinning ─────────────────────────────────────────────────────

    def check_manifest(api_key: str, upstream_name: str,
                       tools: list[dict[str, Any]]) -> str:
        try:
            out = pdp_post("/v1/manifests/check", api_key, {
                "upstream": upstream_name, "hash": manifest_hash(tools),
                "tools": [{"name": t.get("name", "")} for t in tools]})
        except Exception:
            return "unknown"
        status = out.get("status", "pending")
        if not out.get("pinning_required"):
            status = "approved"   # pinning disabled: informational only
        with state.lock:
            state.manifest_status[upstream_name] = status
        return status

    # ── upstream plumbing ────────────────────────────────────────────────────

    def forward(upstream: dict[str, str], body: dict[str, Any]) -> dict[str, Any]:
        headers = {"Authorization": upstream["auth"]} if upstream.get("auth") else {}
        return _post_json(upstream["url"], body, headers)

    def merged_tools_list(body: dict[str, Any], api_key: str) -> dict[str, Any]:
        """Fan tools/list out to every upstream; namespace and pin."""
        all_tools: list[dict[str, Any]] = []
        single = upstreams.single_url is not None
        for name, up in upstreams.all().items():
            try:
                resp = forward(up, body)
            except Exception as exc:
                log.warning("upstream %s tools/list failed: %s", name, exc)
                continue
            tools = (resp.get("result") or {}).get("tools") or []
            check_manifest(api_key, name, tools)
            for t in tools:
                t = dict(t)
                if not single:
                    t["name"] = f"{name}.{t['name']}"
                all_tools.append(t)
        return {"jsonrpc": "2.0", "id": body.get("id"), "result": {"tools": all_tools}}

    # ── routes ───────────────────────────────────────────────────────────────

    @router.route("GET", "/healthz")
    def healthz(req: Request):
        return 200, {"status": "ok", "service": "arbiter-proxy",
                     "fail_mode": cfg.fail_mode,
                     "fail_open_count": state.fail_open_count,
                     "upstreams": list(upstreams.all().keys())}

    @router.route("POST", "/mcp")
    def mcp(req: Request):
        if not upstreams.configured:
            raise HttpError(500, "no upstream configured (ARBITER_UPSTREAMS)")
        api_key = req.bearer()
        if not api_key:
            raise HttpError(401, "missing Bearer Arbiter API key")
        state.last_api_key = api_key
        agent_id = req.headers.get("x-arbiter-agent-id", "")

        body = req.json()
        method, rpc_id = body.get("method"), body.get("id")
        rpc_params = body.get("params") or {}

        if method == "tools/list":
            return 200, merged_tools_list(body, api_key)

        if method != "tools/call":
            # pass-through (initialize, ping, …) — to the single upstream, or
            # the first one for fan-in-irrelevant control messages.
            up = next(iter(upstreams.all().values()))
            try:
                return 200, forward(up, body)
            except Exception as exc:
                return 200, _rpc_error(rpc_id, -32000, f"upstream error: {exc}")

        tool_name = rpc_params.get("name")
        arguments = rpc_params.get("arguments") or {}
        if not tool_name:
            return 200, _rpc_error(rpc_id, -32602, "tools/call: missing 'name'")
        upstream_name, real_tool, upstream = upstreams.split_action(tool_name)

        # Manifest pinning: block calls to unapproved manifests.
        if cfg.manifest_pinning:
            status = state.manifest_status.get(upstream_name)
            if status is None:
                try:
                    resp = forward(upstream, {"jsonrpc": "2.0", "id": "pin",
                                              "method": "tools/list"})
                    status = check_manifest(
                        api_key, upstream_name,
                        (resp.get("result") or {}).get("tools") or [])
                except Exception:
                    status = "unknown"
            if status != "approved":
                return 200, _rpc_error(
                    rpc_id, -32010,
                    f"tool manifest for '{upstream_name}' is {status}; an operator "
                    "must approve it in the Arbiter console before calls can flow")

        # The decision.
        try:
            verdict = decide(api_key, agent_id, tool_name, arguments)
        except _FailOpen:
            verdict = {"type": "ALLOW", "reason": "fail-open: PDP unreachable",
                       "inspect_response": False, "_fail_open": True}

        vtype = verdict.get("type")

        if vtype == "TRANSFORM":
            body = dict(body)
            body["params"] = {**rpc_params, "name": real_tool,
                              "arguments": verdict.get("transformed_params") or arguments}
        elif vtype == "ALLOW":
            body = dict(body)
            body["params"] = {**rpc_params, "name": real_tool}
        elif vtype == "REQUIRE_APPROVAL":
            approval_id = verdict.get("approval_id")
            if approval_id and cfg.approval_wait_seconds > 0:
                status = _wait_approval(api_key, approval_id)
                if status == "approved":
                    # retry: the PDP consumes the one-time grant for these params
                    verdict2 = decide(api_key, agent_id, tool_name, arguments)
                    if verdict2.get("type") in ("ALLOW", "TRANSFORM"):
                        body = dict(body)
                        body["params"] = {
                            **rpc_params, "name": real_tool,
                            "arguments": verdict2.get("transformed_params") or arguments}
                        return _forward_and_inspect(
                            req, api_key, agent_id, tool_name, arguments,
                            upstream, body, rpc_id, verdict2)
                return 200, _rpc_error(
                    rpc_id, -32001, f"approval {status}",
                    {"approval_id": approval_id, "reason": verdict.get("reason")})
            return 200, _rpc_error(
                rpc_id, -32001, "approval required",
                {"approval_id": approval_id, "reason": verdict.get("reason"),
                 "request_id": verdict.get("request_id")})
        else:  # DENY or unknown — fail closed
            return 200, _rpc_error(
                rpc_id, -32002, "denied by policy",
                {"reason": verdict.get("reason"),
                 "request_id": verdict.get("request_id")})

        return _forward_and_inspect(req, api_key, agent_id, tool_name, arguments,
                                    upstream, body, rpc_id, verdict)

    def _forward_and_inspect(req: Request, api_key: str, agent_id: str,
                             action: str, params: dict[str, Any],
                             upstream: dict[str, str], body: dict[str, Any],
                             rpc_id: Any, verdict: dict[str, Any]):
        try:
            resp = forward(upstream, body)
        except Exception as exc:
            return 200, _rpc_error(rpc_id, -32000, f"upstream error: {exc}")

        if verdict.get("inspect_response") and isinstance(resp.get("result"), dict):
            try:
                inspection = pdp_post("/v1/inspect", api_key, {
                    "agent_id": agent_id, "action": action, "params": params,
                    "result": resp["result"]})
            except Exception as exc:
                if cfg.fail_mode == "open":
                    return 200, resp
                return 200, _rpc_error(rpc_id, -32003,
                                       f"response inspection unavailable: {exc}")
            itype = inspection.get("type")
            if itype == "DENY":
                return 200, _rpc_error(rpc_id, -32004, "response blocked by policy",
                                       {"reason": inspection.get("reason")})
            if itype == "TRANSFORM":
                resp = dict(resp)
                resp["result"] = inspection.get("transformed_params") or resp["result"]
        return 200, resp

    def _wait_approval(api_key: str, approval_id: str) -> str:
        deadline = time.time() + cfg.approval_wait_seconds
        while True:
            try:
                req2 = urllib.request.Request(
                    f"{pdp}/v1/approvals/{approval_id}",
                    headers={"Authorization": f"Bearer {api_key}"})
                with urllib.request.urlopen(req2, timeout=10) as resp:  # noqa: S310
                    status = json.loads(resp.read()).get("status", "pending")
            except Exception:
                return "pending"
            if status != "pending" or time.time() >= deadline:
                return status
            time.sleep(1.0)

    return router
