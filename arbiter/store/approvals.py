"""Approvals + one-time execution grants.

A REQUIRE_APPROVAL verdict creates an approval request with a TTL. When an
operator approves, a *grant* is issued: a single-use token bound to
sha256(tenant | agent | action | canonical_params). The agent retries the
exact same call; the PDP finds the grant by recomputing the hash and consumes
it atomically. The same approval can never authorize two executions, and an
approval for `amount: 500` can never authorize `amount: 5000`.
"""
from __future__ import annotations

import hashlib
import json
import time
from typing import Any

from arbiter.store.db import Database, new_id
from arbiter.store.tenants import NotFound


class ApprovalError(Exception):
    pass


def params_hash(tenant_id: str, agent_id: str, action: str, params: dict[str, Any]) -> str:
    canonical = json.dumps(params, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(f"{tenant_id}|{agent_id}|{action}|{canonical}".encode()).hexdigest()


class ApprovalStore:
    def __init__(self, db: Database) -> None:
        self.db = db

    # ── approval requests ─────────────────────────────────────────────────────

    def create(self, *, tenant_id: str, agent_id: str, action: str,
               params: dict[str, Any], reason: str, timeout_minutes: int,
               api_key_id: str | None = None, grant_ttl: int = 600) -> dict[str, Any]:
        aid = new_id()
        now = time.time()
        self.db.execute(
            "INSERT INTO approvals (id, tenant_id, agent_id, api_key_id, action,"
            " params, reason, status, created_at, expires_at, grant_ttl)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (aid, tenant_id, agent_id, api_key_id, action, json.dumps(params),
             reason, "pending", now, now + timeout_minutes * 60, grant_ttl),
        )
        return self.get(aid)

    def get(self, approval_id: str) -> dict[str, Any]:
        row = self.db.one("SELECT * FROM approvals WHERE id=?", (approval_id,))
        if row is None:
            raise NotFound(f"approval {approval_id} not found")
        if row["status"] == "pending" and time.time() >= row["expires_at"]:
            self.db.execute(
                "UPDATE approvals SET status='expired', resolved_at=? WHERE id=?",
                (time.time(), approval_id))
            row = self.db.one("SELECT * FROM approvals WHERE id=?", (approval_id,))
        row = dict(row)
        row["params"] = json.loads(row["params"])
        return row

    def list(self, *, tenant_id: str | None = None, status: str | None = None,
             agent_id: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        self.expire_pending()
        clauses, params = [], []
        for col, val in (("tenant_id", tenant_id), ("status", status), ("agent_id", agent_id)):
            if val is not None:
                clauses.append(f"{col}=?")
                params.append(val)
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        rows = self.db.query(
            f"SELECT * FROM approvals {where} ORDER BY created_at DESC LIMIT ?",  # noqa: S608
            tuple(params + [limit]))
        for r in rows:
            r["params"] = json.loads(r["params"])
        return rows

    def resolve(self, approval_id: str, *, approved: bool, resolved_by: str,
                note: str | None = None) -> dict[str, Any]:
        """Resolve a pending approval. Approval issues a one-time grant."""
        req = self.get(approval_id)
        if req["status"] != "pending":
            raise ApprovalError(f"approval is already {req['status']}")
        now = time.time()
        status = "approved" if approved else "denied"
        with self.db.transaction() as db:
            db.execute(
                "UPDATE approvals SET status=?, resolved_at=?, resolved_by=?, note=?"
                " WHERE id=? AND status='pending'",
                (status, now, resolved_by, note, approval_id))
            if approved:
                db.execute(
                    "INSERT INTO grants (id, tenant_id, approval_id, params_hash,"
                    " created_at, expires_at) VALUES (?,?,?,?,?,?)",
                    (new_id(), req["tenant_id"], approval_id,
                     params_hash(req["tenant_id"], req["agent_id"],
                                 req["action"], req["params"]),
                     now, now + int(req["grant_ttl"])),
                )
        return self.get(approval_id)

    def expire_pending(self) -> int:
        cur = self.db.execute(
            "UPDATE approvals SET status='expired', resolved_at=?"
            " WHERE status='pending' AND expires_at<=?",
            (time.time(), time.time()))
        return cur.rowcount or 0

    # ── grants ────────────────────────────────────────────────────────────────

    def consume_grant(self, tenant_id: str, agent_id: str, action: str,
                      params: dict[str, Any]) -> dict[str, Any] | None:
        """Atomically consume a matching unexpired, unused grant.
        Returns the grant row, or None when no grant matches — the single-use
        property comes from the conditional UPDATE: only one caller can flip
        used_at from NULL."""
        h = params_hash(tenant_id, agent_id, action, params)
        now = time.time()
        with self.db.transaction() as db:
            row = db.one(
                "SELECT * FROM grants WHERE tenant_id=? AND params_hash=?"
                " AND used_at IS NULL AND expires_at>? LIMIT 1",
                (tenant_id, h, now))
            if row is None:
                return None
            cur = db.execute(
                "UPDATE grants SET used_at=? WHERE id=? AND used_at IS NULL",
                (now, row["id"]))
            if (cur.rowcount or 0) != 1:
                return None
            return row
