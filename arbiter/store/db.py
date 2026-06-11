"""SQLite persistence — zero infrastructure, one file, WAL mode.

One Database object per process. A single connection guarded by an RLock is
deliberately simple and more than fast enough for the decision path (SQLite
handles tens of thousands of writes/second in WAL mode); cross-process safety
comes from SQLite's own locking, so the PDP, admin server, and proxy can share
one file or run in one process (`python -m arbiter run`).

This module also provides the SQLite-backed implementations of the engine's
state protocols (counters, baselines, freezes) so limits and freezes are
shared across every server process.
"""
from __future__ import annotations

import json
import sqlite3
import threading
import time
import uuid
from pathlib import Path
from typing import Any

from arbiter.engine.freeze import FreezeRecord, FreezeScope

SCHEMA = """
CREATE TABLE IF NOT EXISTS tenants (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT 'active',
    created_at  REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS agents (
    id           TEXT PRIMARY KEY,
    tenant_id    TEXT NOT NULL,
    name         TEXT NOT NULL,
    display_name TEXT,
    status       TEXT NOT NULL DEFAULT 'active',
    created_at   REAL NOT NULL,
    UNIQUE (tenant_id, name)
);

CREATE TABLE IF NOT EXISTS api_keys (
    id           TEXT PRIMARY KEY,
    tenant_id    TEXT NOT NULL,
    agent_id     TEXT,                -- bound agent: decide-time identity override
    key_lookup   TEXT NOT NULL UNIQUE, -- HMAC-SHA256 of the raw key
    key_prefix   TEXT NOT NULL,
    name         TEXT,
    status       TEXT NOT NULL DEFAULT 'active',
    created_at   REAL NOT NULL,
    last_used_at REAL,
    revoked_at   REAL
);

CREATE TABLE IF NOT EXISTS policy_bundles (   -- immutable artifact store
    id          TEXT PRIMARY KEY,
    tenant_id   TEXT NOT NULL,
    version     TEXT NOT NULL,
    source      TEXT NOT NULL,                -- raw YAML/JSON as uploaded
    mode        TEXT NOT NULL DEFAULT 'enforce',
    created_at  REAL NOT NULL,
    created_by  TEXT
);
CREATE INDEX IF NOT EXISTS idx_bundles_tenant ON policy_bundles (tenant_id, created_at DESC);

CREATE TABLE IF NOT EXISTS policy_deployments (  -- the pointer (one row per tenant)
    tenant_id          TEXT PRIMARY KEY,
    current_bundle_id  TEXT,
    previous_bundle_id TEXT,
    shadow_bundle_id   TEXT,
    etag               INTEGER NOT NULL DEFAULT 0,
    updated_at         REAL NOT NULL,
    updated_by         TEXT
);

CREATE TABLE IF NOT EXISTS policy_deployment_history (  -- append-only
    id          TEXT PRIMARY KEY,
    tenant_id   TEXT NOT NULL,
    event       TEXT NOT NULL,           -- deploy | rollback | shadow_set | shadow_clear | promote
    from_bundle TEXT,
    to_bundle   TEXT,
    etag_after  INTEGER NOT NULL,
    changed_at  REAL NOT NULL,
    changed_by  TEXT,
    note        TEXT
);
CREATE INDEX IF NOT EXISTS idx_dep_history ON policy_deployment_history (tenant_id, changed_at DESC);

CREATE TABLE IF NOT EXISTS approvals (
    id           TEXT PRIMARY KEY,
    tenant_id    TEXT NOT NULL,
    agent_id     TEXT NOT NULL,
    api_key_id   TEXT,
    action       TEXT NOT NULL,
    params       TEXT NOT NULL,           -- JSON (redacted before persistence)
    reason       TEXT NOT NULL,
    status       TEXT NOT NULL DEFAULT 'pending',
    created_at   REAL NOT NULL,
    expires_at   REAL NOT NULL,
    resolved_at  REAL,
    resolved_by  TEXT,
    note         TEXT,
    grant_ttl    INTEGER NOT NULL DEFAULT 600
);
CREATE INDEX IF NOT EXISTS idx_approvals_pending ON approvals (tenant_id, status, created_at);

CREATE TABLE IF NOT EXISTS grants (       -- one-time execution grants
    id          TEXT PRIMARY KEY,
    tenant_id   TEXT NOT NULL,
    approval_id TEXT NOT NULL,
    params_hash TEXT NOT NULL,            -- sha256(tenant|agent|action|canonical_params)
    created_at  REAL NOT NULL,
    expires_at  REAL NOT NULL,
    used_at     REAL
);
CREATE INDEX IF NOT EXISTS idx_grants_hash ON grants (tenant_id, params_hash);

CREATE TABLE IF NOT EXISTS decisions (    -- the audit log: hash-chained per tenant
    id            TEXT PRIMARY KEY,
    tenant_id     TEXT NOT NULL,
    agent_id      TEXT NOT NULL,
    api_key_id    TEXT,
    action        TEXT NOT NULL,
    params        TEXT NOT NULL,          -- JSON (redacted before persistence)
    verdict       TEXT NOT NULL,
    would_verdict TEXT,                   -- set in monitor mode
    reason        TEXT,
    matched_rule  TEXT,
    matched_layer TEXT,
    policy_version TEXT NOT NULL,
    policy_etag   INTEGER NOT NULL DEFAULT 0,
    mode          TEXT NOT NULL DEFAULT 'enforce',
    findings      TEXT NOT NULL DEFAULT '[]',
    latency_ms    REAL NOT NULL,
    layer_timings TEXT NOT NULL DEFAULT '{}',
    metadata      TEXT NOT NULL DEFAULT '{}',
    issued_at     REAL NOT NULL,
    chain_seq     INTEGER NOT NULL,
    prev_hash     TEXT NOT NULL,
    row_hash      TEXT NOT NULL,
    signature     TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_decisions_tenant_time ON decisions (tenant_id, issued_at DESC);
CREATE INDEX IF NOT EXISTS idx_decisions_verdict ON decisions (tenant_id, verdict, issued_at DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_decisions_chain ON decisions (tenant_id, chain_seq);

CREATE TABLE IF NOT EXISTS chain_heads (
    tenant_id TEXT PRIMARY KEY,
    seq       INTEGER NOT NULL,
    head_hash TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS shadow_results (   -- live vs shadow verdict per request
    id             TEXT PRIMARY KEY,          -- == decisions.id
    tenant_id      TEXT NOT NULL,
    agent_id       TEXT NOT NULL,
    action         TEXT NOT NULL,
    live_verdict   TEXT NOT NULL,
    live_rule      TEXT,
    shadow_verdict TEXT NOT NULL,
    shadow_rule    TEXT,
    shadow_reason  TEXT,
    verdicts_match INTEGER NOT NULL,
    issued_at      REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_shadow_tenant ON shadow_results (tenant_id, issued_at DESC);

CREATE TABLE IF NOT EXISTS freezes (
    scope      TEXT NOT NULL,            -- tenant | agent | api_key
    value      TEXT NOT NULL,
    reason     TEXT NOT NULL,
    actor      TEXT NOT NULL,
    created_at REAL NOT NULL,
    PRIMARY KEY (scope, value)
);

CREATE TABLE IF NOT EXISTS counters (    -- shared sliding-window events
    key    TEXT NOT NULL,
    ts     REAL NOT NULL,
    amount REAL NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS idx_counters_key_ts ON counters (key, ts);

CREATE TABLE IF NOT EXISTS baseline_seen (   -- behavioral layer: actions ever seen
    key        TEXT PRIMARY KEY,
    first_seen REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS manifests (   -- tool-manifest pinning per upstream
    id            TEXT PRIMARY KEY,
    tenant_id     TEXT NOT NULL,
    upstream      TEXT NOT NULL,
    manifest_hash TEXT NOT NULL,
    tools         TEXT NOT NULL,         -- JSON list of {name, description_hash}
    status        TEXT NOT NULL DEFAULT 'pending',  -- pending | approved | rejected
    first_seen    REAL NOT NULL,
    decided_at    REAL,
    decided_by    TEXT,
    UNIQUE (tenant_id, upstream, manifest_hash)
);

CREATE TABLE IF NOT EXISTS proxy_status (    -- fail-open visibility
    proxy_id        TEXT PRIMARY KEY,
    fail_mode       TEXT NOT NULL,
    fail_open_count INTEGER NOT NULL DEFAULT 0,
    last_seen       REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS nonces (      -- replay protection on /v1/decide
    nonce TEXT PRIMARY KEY,
    ts    REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS events (      -- governance audit: who changed what
    id         TEXT PRIMARY KEY,
    tenant_id  TEXT,
    type       TEXT NOT NULL,
    actor      TEXT NOT NULL,
    payload    TEXT NOT NULL DEFAULT '{}',
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_time ON events (created_at DESC);
"""


def new_id() -> str:
    return uuid.uuid4().hex


class Database:
    """Thread-safe SQLite wrapper. All times are unix epoch floats (UTC)."""

    def __init__(self, path: str | Path = "arbiter.db") -> None:
        self.path = str(path)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            self.path, check_same_thread=False, timeout=30, isolation_level=None
        )
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=NORMAL")
            self._conn.execute("PRAGMA foreign_keys=ON")
            self._conn.executescript(SCHEMA)

    # ── primitives ────────────────────────────────────────────────────────────

    def execute(self, sql: str, params: tuple = ()) -> sqlite3.Cursor:
        with self._lock:
            return self._conn.execute(sql, params)

    def query(self, sql: str, params: tuple = ()) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(r) for r in self._conn.execute(sql, params).fetchall()]

    def one(self, sql: str, params: tuple = ()) -> dict[str, Any] | None:
        rows = self.query(sql, params)
        return rows[0] if rows else None

    def transaction(self) -> "_Txn":
        """`with db.transaction(): ...` — BEGIN IMMEDIATE, commit/rollback."""
        return _Txn(self)

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # ── event log ─────────────────────────────────────────────────────────────

    def log_event(self, *, tenant_id: str | None, type_: str, actor: str,
                  payload: dict[str, Any] | None = None) -> None:
        self.execute(
            "INSERT INTO events (id, tenant_id, type, actor, payload, created_at)"
            " VALUES (?,?,?,?,?,?)",
            (new_id(), tenant_id, type_, actor, json.dumps(payload or {}), time.time()),
        )


class _Txn:
    def __init__(self, db: Database) -> None:
        self.db = db

    def __enter__(self) -> Database:
        self.db._lock.acquire()
        self.db._conn.execute("BEGIN IMMEDIATE")
        return self.db

    def __exit__(self, exc_type: object, *exc: object) -> None:
        try:
            if exc_type is None:
                self.db._conn.execute("COMMIT")
            else:
                self.db._conn.execute("ROLLBACK")
        finally:
            self.db._lock.release()


# ── SQLite-backed engine state (shared across processes) ─────────────────────

class SqliteCounterStore:
    """Sliding-window counters over the `counters` table."""

    def __init__(self, db: Database) -> None:
        self.db = db
        self._ops = 0

    def _record(self, key: str, now: float, amount: float) -> None:
        self.db.execute("INSERT INTO counters (key, ts, amount) VALUES (?,?,?)",
                        (key, now, amount))
        self._ops += 1
        if self._ops % 1000 == 0:  # occasional prune of long-expired rows
            self.db.execute("DELETE FROM counters WHERE ts < ?", (now - 90_000,))

    def hit(self, key: str, now: float, window_s: int) -> int:
        self._record(key, now, 1)
        row = self.db.one("SELECT COUNT(*) AS n FROM counters WHERE key=? AND ts>=?",
                          (key, now - window_s))
        return int(row["n"]) if row else 0

    def add(self, key: str, now: float, window_s: int, amount: float) -> float:
        self._record(key, now, amount)
        row = self.db.one("SELECT COALESCE(SUM(amount),0) AS s FROM counters"
                          " WHERE key=? AND ts>=?", (key, now - window_s))
        return float(row["s"]) if row else 0.0


class SqliteBaselineStore:
    def __init__(self, db: Database) -> None:
        self.db = db
        self.counters = SqliteCounterStore(db)

    def seen_before(self, key: str) -> bool:
        row = self.db.one("SELECT 1 FROM baseline_seen WHERE key=?", (key,))
        if row:
            return True
        self.db.execute(
            "INSERT OR IGNORE INTO baseline_seen (key, first_seen) VALUES (?,?)",
            (key, time.time()),
        )
        return False

    def hit(self, key: str, now: float, window_s: int) -> int:
        return self.counters.hit(key, now, window_s)


class SqliteFreezeStore:
    def __init__(self, db: Database) -> None:
        self.db = db

    def is_frozen(self, scope: FreezeScope, value: str) -> FreezeRecord | None:
        row = self.db.one("SELECT * FROM freezes WHERE scope=? AND value=?",
                          (scope.value, value))
        if row is None:
            return None
        return FreezeRecord(
            scope=FreezeScope(row["scope"]), value=row["value"],
            reason=row["reason"], actor=row["actor"], created_at=row["created_at"],
        )

    def put(self, rec: FreezeRecord) -> None:
        self.db.execute(
            "INSERT OR REPLACE INTO freezes (scope, value, reason, actor, created_at)"
            " VALUES (?,?,?,?,?)",
            (rec.scope.value, rec.value, rec.reason, rec.actor, rec.created_at),
        )

    def remove(self, scope: FreezeScope, value: str) -> FreezeRecord | None:
        rec = self.is_frozen(scope, value)
        self.db.execute("DELETE FROM freezes WHERE scope=? AND value=?",
                        (scope.value, value))
        return rec

    def all(self) -> list[FreezeRecord]:
        return [
            FreezeRecord(scope=FreezeScope(r["scope"]), value=r["value"],
                         reason=r["reason"], actor=r["actor"], created_at=r["created_at"])
            for r in self.db.query("SELECT * FROM freezes ORDER BY created_at DESC")
        ]
