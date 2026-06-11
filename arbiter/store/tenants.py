"""Tenants, agents, and API keys.

API keys are generated as `ak_<urlsafe-32>` and persisted only as an
HMAC-SHA256 digest (constant-time, indexed lookup). The raw key exists once,
in the create response. Rotating the key secret invalidates every key.

Identity rule (anti-spoofing): when a key is bound to an agent, the bound
agent's name overrides whatever agent_id the caller claims — the
`X-Arbiter-Agent-Id` header is advisory only.
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
import time
from typing import Any

from arbiter.store.db import Database, new_id

KEY_PREFIX = "ak_"
_PREFIX_LEN = 11  # "ak_" + first 8 chars


class AuthError(Exception):
    pass


class NotFound(Exception):
    pass


def _digest(secret: str, raw_key: str) -> str:
    return hmac.new(secret.encode(), raw_key.encode(), hashlib.sha256).hexdigest()


class TenantStore:
    def __init__(self, db: Database, key_secret: str) -> None:
        if not key_secret:
            raise ValueError("key_secret must be set (ARBITER_KEY_SECRET)")
        self.db = db
        self._secret = key_secret

    # ── tenants ───────────────────────────────────────────────────────────────

    def create_tenant(self, name: str) -> dict[str, Any]:
        tid = new_id()
        self.db.execute(
            "INSERT INTO tenants (id, name, status, created_at) VALUES (?,?,?,?)",
            (tid, name, "active", time.time()),
        )
        return self.get_tenant(tid)

    def get_tenant(self, tenant_id: str) -> dict[str, Any]:
        row = self.db.one("SELECT * FROM tenants WHERE id=?", (tenant_id,))
        if row is None:
            raise NotFound(f"tenant {tenant_id} not found")
        return row

    def list_tenants(self) -> list[dict[str, Any]]:
        return self.db.query("SELECT * FROM tenants ORDER BY created_at")

    def update_tenant(self, tenant_id: str, *, name: str | None = None,
                      status: str | None = None) -> dict[str, Any]:
        self.get_tenant(tenant_id)
        if status is not None and status not in ("active", "suspended"):
            raise ValueError("status must be 'active' or 'suspended'")
        if name is not None:
            self.db.execute("UPDATE tenants SET name=? WHERE id=?", (name, tenant_id))
        if status is not None:
            self.db.execute("UPDATE tenants SET status=? WHERE id=?", (status, tenant_id))
        return self.get_tenant(tenant_id)

    def delete_tenant(self, tenant_id: str) -> None:
        self.get_tenant(tenant_id)
        for table in ("api_keys", "agents", "policy_bundles", "policy_deployments",
                      "policy_deployment_history", "approvals", "grants"):
            self.db.execute(f"DELETE FROM {table} WHERE tenant_id=?", (tenant_id,))  # noqa: S608
        self.db.execute("DELETE FROM tenants WHERE id=?", (tenant_id,))

    # ── agents ────────────────────────────────────────────────────────────────

    def create_agent(self, tenant_id: str, name: str,
                     display_name: str | None = None) -> dict[str, Any]:
        self.get_tenant(tenant_id)
        aid = new_id()
        self.db.execute(
            "INSERT INTO agents (id, tenant_id, name, display_name, status, created_at)"
            " VALUES (?,?,?,?,?,?)",
            (aid, tenant_id, name, display_name, "active", time.time()),
        )
        return self.get_agent(aid)

    def get_agent(self, agent_id: str) -> dict[str, Any]:
        row = self.db.one("SELECT * FROM agents WHERE id=?", (agent_id,))
        if row is None:
            raise NotFound(f"agent {agent_id} not found")
        return row

    def list_agents(self, tenant_id: str) -> list[dict[str, Any]]:
        return self.db.query(
            "SELECT * FROM agents WHERE tenant_id=? ORDER BY created_at", (tenant_id,)
        )

    def update_agent(self, agent_id: str, *, display_name: str | None = None,
                     status: str | None = None) -> dict[str, Any]:
        self.get_agent(agent_id)
        if status is not None and status not in ("active", "inactive"):
            raise ValueError("status must be 'active' or 'inactive'")
        if display_name is not None:
            self.db.execute("UPDATE agents SET display_name=? WHERE id=?",
                            (display_name, agent_id))
        if status is not None:
            self.db.execute("UPDATE agents SET status=? WHERE id=?", (status, agent_id))
        return self.get_agent(agent_id)

    def delete_agent(self, agent_id: str) -> None:
        self.get_agent(agent_id)
        self.db.execute("DELETE FROM api_keys WHERE agent_id=?", (agent_id,))
        self.db.execute("DELETE FROM agents WHERE id=?", (agent_id,))

    # ── api keys ──────────────────────────────────────────────────────────────

    def create_api_key(self, tenant_id: str, *, name: str | None = None,
                       agent_id: str | None = None) -> tuple[dict[str, Any], str]:
        """Returns (key_row, raw_key). The raw key is never stored or shown again."""
        self.get_tenant(tenant_id)
        if agent_id is not None:
            agent = self.get_agent(agent_id)
            if agent["tenant_id"] != tenant_id:
                raise NotFound("agent does not belong to tenant")
        raw = f"{KEY_PREFIX}{secrets.token_urlsafe(32)}"
        kid = new_id()
        self.db.execute(
            "INSERT INTO api_keys (id, tenant_id, agent_id, key_lookup, key_prefix,"
            " name, status, created_at) VALUES (?,?,?,?,?,?,?,?)",
            (kid, tenant_id, agent_id, _digest(self._secret, raw),
             raw[:_PREFIX_LEN], name, "active", time.time()),
        )
        return self.get_api_key(kid), raw

    def get_api_key(self, key_id: str) -> dict[str, Any]:
        row = self.db.one("SELECT * FROM api_keys WHERE id=?", (key_id,))
        if row is None:
            raise NotFound(f"api key {key_id} not found")
        return row

    def list_api_keys(self, tenant_id: str,
                      agent_id: str | None = None) -> list[dict[str, Any]]:
        if agent_id is not None:
            return self.db.query(
                "SELECT * FROM api_keys WHERE tenant_id=? AND agent_id=?"
                " ORDER BY created_at", (tenant_id, agent_id))
        return self.db.query(
            "SELECT * FROM api_keys WHERE tenant_id=? ORDER BY created_at", (tenant_id,))

    def revoke_api_key(self, key_id: str) -> None:
        self.db.execute("UPDATE api_keys SET revoked_at=? WHERE id=?",
                        (time.time(), key_id))

    def set_api_key_status(self, key_id: str, status: str) -> None:
        if status not in ("active", "inactive"):
            raise ValueError("status must be 'active' or 'inactive'")
        self.db.execute("UPDATE api_keys SET status=? WHERE id=?", (status, key_id))

    # ── auth (the hot path) ───────────────────────────────────────────────────

    def resolve_api_key(self, raw_key: str) -> dict[str, Any]:
        """Resolve a Bearer key to {tenant, api_key, bound_agent_name}.
        Raises AuthError on any failure — callers map that to 401/403."""
        if not raw_key or not raw_key.startswith(KEY_PREFIX):
            raise AuthError("malformed API key")
        key = self.db.one(
            "SELECT * FROM api_keys WHERE key_lookup=? AND revoked_at IS NULL",
            (_digest(self._secret, raw_key),),
        )
        if key is None:
            raise AuthError("invalid or revoked API key")
        if key["status"] != "active":
            raise AuthError("API key is inactive")

        tenant = self.db.one("SELECT * FROM tenants WHERE id=?", (key["tenant_id"],))
        if tenant is None or tenant["status"] != "active":
            raise AuthError("tenant inactive")

        bound_agent_name: str | None = None
        if key["agent_id"] is not None:
            agent = self.db.one("SELECT * FROM agents WHERE id=?", (key["agent_id"],))
            if agent is None or agent["status"] != "active":
                raise AuthError("bound agent is inactive")
            bound_agent_name = agent["name"]

        self.db.execute("UPDATE api_keys SET last_used_at=? WHERE id=?",
                        (time.time(), key["id"]))
        return {"tenant": tenant, "api_key": key, "bound_agent_name": bound_agent_name}
