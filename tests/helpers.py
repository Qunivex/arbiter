"""Shared test helpers: an ephemeral full stack on random ports."""
from __future__ import annotations

import json
import socket
import tempfile
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from arbiter.config import Config
from arbiter.httpkit import Router, serve
from arbiter.servers.run import start

REPO = Path(__file__).resolve().parent.parent
SAMPLE_POLICY = (REPO / "arbiter" / "examples" / "policy.sample.yaml").read_text()


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def request(method: str, url: str, payload: dict | None = None,
            headers: dict | None = None) -> tuple[int, Any]:
    req = urllib.request.Request(
        url, data=json.dumps(payload).encode() if payload is not None else None,
        headers={"Content-Type": "application/json", **(headers or {})},
        method=method)
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:  # noqa: S310
            body = resp.read()
            try:
                return resp.status, json.loads(body)
            except json.JSONDecodeError:
                return resp.status, body.decode()
    except urllib.error.HTTPError as exc:
        body = exc.read()
        try:
            return exc.code, json.loads(body or b"{}")
        except json.JSONDecodeError:
            return exc.code, body.decode()


class Stack:
    """A full Arbiter stack + optional fake upstream, on ephemeral ports."""

    def __init__(self, *, upstream_handler=None, fail_mode: str = "closed",
                 manifest_pinning: bool = False, approval_wait: float = 0.0,
                 replay_protection: bool = False) -> None:
        self.dir = tempfile.mkdtemp(prefix="arbiter-test-")
        self.cfg = Config.load(dotenv_path="/nonexistent")
        self.cfg.db_path = f"{self.dir}/arbiter.db"
        self.cfg.pdp_port = free_port()
        self.cfg.admin_port = free_port()
        self.cfg.proxy_port = free_port()
        self.cfg.pdp_url = f"http://127.0.0.1:{self.cfg.pdp_port}"
        self.cfg.admin_token = "test-admin-token"
        self.cfg.fail_mode = fail_mode
        self.cfg.manifest_pinning = manifest_pinning
        self.cfg.approval_wait_seconds = approval_wait
        self.cfg.replay_protection = replay_protection

        self.upstream_port: int | None = None
        self._servers: list[Any] = []
        if upstream_handler is not None:
            self.upstream_port = free_port()
            up = Router()
            up.route("POST", "/mcp")(upstream_handler)
            self._servers.append(
                serve(up, host="127.0.0.1", port=self.upstream_port,
                      server_name="fake-upstream"))
            self.cfg.upstreams = f"http://127.0.0.1:{self.upstream_port}/mcp"

        self.handles = start(self.cfg)
        self.arb = self.handles.get("arbiter")
        for key in ("pdp", "admin", "proxy"):
            if key in self.handles:
                self._servers.append(self.handles[key])

    # ── URLs ──────────────────────────────────────────────────────────────────

    @property
    def pdp(self) -> str:
        return f"http://127.0.0.1:{self.cfg.pdp_port}"

    @property
    def admin(self) -> str:
        return f"http://127.0.0.1:{self.cfg.admin_port}"

    @property
    def proxy(self) -> str:
        return f"http://127.0.0.1:{self.cfg.proxy_port}"

    # ── convenience ───────────────────────────────────────────────────────────

    def admin_req(self, method: str, path: str, payload: dict | None = None):
        return request(method, f"{self.admin}{path}", payload,
                       {"X-Arbiter-Admin-Token": "test-admin-token"})

    def seed(self, policy_source: str = SAMPLE_POLICY) -> dict[str, str]:
        _, tenant = self.admin_req("POST", "/admin/v1/tenants", {"name": "TestCo"})
        _, agent = self.admin_req(
            "POST", f"/admin/v1/tenants/{tenant['id']}/agents",
            {"name": "test-agent"})
        _, key = self.admin_req(
            "POST", f"/admin/v1/tenants/{tenant['id']}/keys",
            {"name": "k", "agent_id": agent["id"]})
        _, bundle = self.admin_req(
            "POST", f"/admin/v1/tenants/{tenant['id']}/policies",
            {"source": policy_source, "version": "v1"})
        self.admin_req("POST", f"/admin/v1/tenants/{tenant['id']}/deploy",
                       {"bundle_id": bundle["id"]})
        return {"tenant_id": tenant["id"], "agent_id": agent["id"],
                "agent_name": "test-agent", "key_id": key["id"],
                "api_key": key["raw_key"], "bundle_id": bundle["id"]}

    def decide(self, api_key: str, action: str, params: dict | None = None,
               headers: dict | None = None, agent_id: str = "test-agent"):
        return request("POST", f"{self.pdp}/v1/decide",
                       {"agent_id": agent_id, "action": action, "params": params or {}},
                       {"Authorization": f"Bearer {api_key}", **(headers or {})})

    def mcp(self, api_key: str, body: dict):
        return request("POST", f"{self.proxy}/mcp", body,
                       {"Authorization": f"Bearer {api_key}"})

    def close(self) -> None:
        for s in self._servers:
            try:
                s.shutdown()
            except Exception:
                pass
