"""The audit log — durable, hash-chained, signed, queryable.

Durability: the decision row is written in the same transaction that advances
the per-tenant chain head, *before* the verdict is returned. If the verdict
exists, the record exists.

Tamper evidence: each row carries (chain_seq, prev_hash, row_hash, signature).
row_hash = sha256(prev_hash + canonical core fields); signature =
HMAC-SHA256(audit_secret, row_hash). `verify_chain` recomputes the whole chain
and pinpoints the first broken row. An insider with DB access can delete or
edit a row, but cannot do so undetectably without the audit secret.

Also here: shadow results, tool-manifest pinning, proxy fail-open status,
nonce replay protection, and the dashboard/stat queries.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import time
from typing import Any

from arbiter.engine.context import Verdict
from arbiter.store.db import Database, new_id

_GENESIS = "0" * 64


def _row_core(d: dict[str, Any]) -> str:
    """The canonical byte-string that is hashed. Field order is fixed."""
    return json.dumps(
        [d["id"], d["tenant_id"], d["agent_id"], d["action"], d["params"],
         d["verdict"], d["reason"], d["policy_version"], d["policy_etag"],
         round(d["issued_at"], 6), d["chain_seq"]],
        sort_keys=False, separators=(",", ":"),
    )


class AuditStore:
    def __init__(self, db: Database, audit_secret: str) -> None:
        self.db = db
        self._secret = audit_secret.encode()

    # ── writes ────────────────────────────────────────────────────────────────

    def write_decision(self, *, tenant_id: str, agent_id: str, action: str,
                       params: dict[str, Any], verdict: Verdict,
                       api_key_id: str | None = None,
                       metadata: dict[str, Any] | None = None) -> None:
        now = time.time()
        with self.db.transaction() as db:
            head = db.one("SELECT * FROM chain_heads WHERE tenant_id=?", (tenant_id,))
            seq = (int(head["seq"]) + 1) if head else 1
            prev = head["head_hash"] if head else _GENESIS

            row = {
                "id": verdict.request_id, "tenant_id": tenant_id,
                "agent_id": agent_id, "action": action,
                "params": json.dumps(params, sort_keys=True),
                "verdict": verdict.decision.value, "reason": verdict.reason,
                "policy_version": verdict.policy_version,
                "policy_etag": verdict.policy_etag,
                "issued_at": now, "chain_seq": seq,
            }
            row_hash = hashlib.sha256((prev + _row_core(row)).encode()).hexdigest()
            signature = hmac.new(self._secret, row_hash.encode(),
                                 hashlib.sha256).hexdigest()

            db.execute(
                "INSERT INTO decisions (id, tenant_id, agent_id, api_key_id, action,"
                " params, verdict, would_verdict, reason, matched_rule, matched_layer,"
                " policy_version, policy_etag, mode, findings, latency_ms,"
                " layer_timings, metadata, issued_at, chain_seq, prev_hash, row_hash,"
                " signature) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (row["id"], tenant_id, agent_id, api_key_id, action, row["params"],
                 row["verdict"], verdict.would_decision, verdict.reason,
                 verdict.matched_rule, verdict.matched_layer,
                 verdict.policy_version, verdict.policy_etag, verdict.mode,
                 json.dumps(verdict.findings), round(verdict.latency_ms, 3),
                 json.dumps({t.layer: round(t.micros, 1) for t in verdict.timings}),
                 json.dumps(metadata or {}), now, seq, prev, row_hash, signature),
            )
            db.execute(
                "INSERT OR REPLACE INTO chain_heads (tenant_id, seq, head_hash)"
                " VALUES (?,?,?)", (tenant_id, seq, row_hash))

    def write_shadow_result(self, *, decision_id: str, tenant_id: str, agent_id: str,
                            action: str, live: Verdict, shadow: Verdict) -> None:
        self.db.execute(
            "INSERT OR REPLACE INTO shadow_results (id, tenant_id, agent_id, action,"
            " live_verdict, live_rule, shadow_verdict, shadow_rule, shadow_reason,"
            " verdicts_match, issued_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (decision_id, tenant_id, agent_id, action,
             live.decision.value, live.matched_rule,
             shadow.decision.value, shadow.matched_rule, shadow.reason,
             1 if live.decision == shadow.decision else 0, time.time()),
        )

    # ── verification ──────────────────────────────────────────────────────────

    def verify_chain(self, tenant_id: str) -> dict[str, Any]:
        rows = self.db.query(
            "SELECT id, tenant_id, agent_id, action, params, verdict, reason,"
            " policy_version, policy_etag, issued_at, chain_seq, prev_hash,"
            " row_hash, signature FROM decisions WHERE tenant_id=?"
            " ORDER BY chain_seq", (tenant_id,))
        prev = _GENESIS
        for r in rows:
            expected_hash = hashlib.sha256((prev + _row_core(r)).encode()).hexdigest()
            if r["prev_hash"] != prev or r["row_hash"] != expected_hash:
                return {"ok": False, "checked": len(rows), "broken_at_seq": r["chain_seq"],
                        "broken_id": r["id"], "error": "hash chain broken"}
            expected_sig = hmac.new(self._secret, expected_hash.encode(),
                                    hashlib.sha256).hexdigest()
            if not hmac.compare_digest(r["signature"], expected_sig):
                return {"ok": False, "checked": len(rows), "broken_at_seq": r["chain_seq"],
                        "broken_id": r["id"], "error": "signature mismatch"}
            prev = r["row_hash"]
        return {"ok": True, "checked": len(rows), "head_hash": prev}

    # ── queries ───────────────────────────────────────────────────────────────

    def get_decision(self, decision_id: str) -> dict[str, Any] | None:
        row = self.db.one("SELECT * FROM decisions WHERE id=?", (decision_id,))
        return self._inflate(row) if row else None

    def query_decisions(self, *, tenant_id: str | None = None,
                        agent_id: str | None = None, verdict: str | None = None,
                        action: str | None = None, since: float | None = None,
                        until: float | None = None, deny_queue: bool = False,
                        limit: int = 100) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        for col, val in (("tenant_id", tenant_id), ("agent_id", agent_id),
                         ("verdict", verdict)):
            if val is not None:
                clauses.append(f"{col}=?")
                params.append(val)
        if action:
            clauses.append("action LIKE ?")
            params.append(f"%{action}%")
        if since is not None:
            clauses.append("issued_at>=?")
            params.append(since)
        if until is not None:
            clauses.append("issued_at<=?")
            params.append(until)
        if deny_queue:  # real denies + monitor-mode would-be denies
            clauses.append("(verdict='DENY' OR would_verdict='DENY')")
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        rows = self.db.query(
            f"SELECT * FROM decisions {where} ORDER BY issued_at DESC LIMIT ?",  # noqa: S608
            tuple(params + [min(limit, 1000)]))
        return [self._inflate(r) for r in rows]

    def stats(self, *, tenant_id: str | None = None,
              since: float | None = None) -> dict[str, Any]:
        clauses: list[str] = []
        params: list[Any] = []
        if tenant_id:
            clauses.append("tenant_id=?")
            params.append(tenant_id)
        if since is not None:
            clauses.append("issued_at>=?")
            params.append(since)
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""

        total = self.db.one(f"SELECT COUNT(*) AS n FROM decisions {where}",  # noqa: S608
                            tuple(params))["n"]
        by_verdict = {r["verdict"]: r["n"] for r in self.db.query(
            f"SELECT verdict, COUNT(*) AS n FROM decisions {where} GROUP BY verdict",  # noqa: S608
            tuple(params))}
        top_actions = {r["action"]: r["n"] for r in self.db.query(
            f"SELECT action, COUNT(*) AS n FROM decisions {where}"  # noqa: S608
            " GROUP BY action ORDER BY n DESC LIMIT 10", tuple(params))}
        latency = self.db.one(
            f"SELECT AVG(latency_ms) AS avg, MAX(latency_ms) AS max FROM decisions {where}",  # noqa: S608
            tuple(params))
        timeline = self.db.query(
            f"SELECT CAST(issued_at/3600 AS INTEGER)*3600 AS hour, verdict,"  # noqa: S608
            f" COUNT(*) AS n FROM decisions {where}"
            " GROUP BY hour, verdict ORDER BY hour DESC LIMIT 336", tuple(params))
        return {
            "total": total, "by_verdict": by_verdict, "top_actions": top_actions,
            "avg_latency_ms": round(latency["avg"] or 0, 3),
            "max_latency_ms": round(latency["max"] or 0, 3),
            "timeline": timeline,
        }

    def shadow_diff(self, tenant_id: str, since: float | None = None) -> dict[str, Any]:
        params: list[Any] = [tenant_id]
        where = "tenant_id=?"
        if since is not None:
            where += " AND issued_at>=?"
            params.append(since)
        total = self.db.one(
            f"SELECT COUNT(*) AS n FROM shadow_results WHERE {where}",  # noqa: S608
            tuple(params))["n"]
        disagreements = self.db.one(
            f"SELECT COUNT(*) AS n FROM shadow_results WHERE {where}"  # noqa: S608
            " AND verdicts_match=0", tuple(params))["n"]
        transitions = self.db.query(
            f"SELECT live_verdict || '->' || shadow_verdict AS transition,"  # noqa: S608
            f" COUNT(*) AS n FROM shadow_results WHERE {where} AND verdicts_match=0"
            " GROUP BY transition ORDER BY n DESC", tuple(params))
        samples = self.db.query(
            f"SELECT * FROM shadow_results WHERE {where} AND verdicts_match=0"  # noqa: S608
            " ORDER BY issued_at DESC LIMIT 20", tuple(params))
        return {"total": total, "disagreements": disagreements,
                "by_transition": {t["transition"]: t["n"] for t in transitions},
                "samples": samples}

    @staticmethod
    def _inflate(row: dict[str, Any]) -> dict[str, Any]:
        out = dict(row)
        for col in ("params", "findings", "layer_timings", "metadata"):
            out[col] = json.loads(out[col] or "null") or ({} if col != "findings" else [])
        return out

    # ── tool-manifest pinning ─────────────────────────────────────────────────

    def check_manifest(self, tenant_id: str, upstream: str, manifest_hash: str,
                       tools: list[dict[str, Any]]) -> str:
        """Proxy reports the hash of an upstream's tools/list. First sight of a
        hash registers it as pending; only 'approved' lets tool calls through.
        A changed description produces a new hash => pending again (blocks the
        tool-poisoning vector until a human re-approves)."""
        row = self.db.one(
            "SELECT status FROM manifests WHERE tenant_id=? AND upstream=?"
            " AND manifest_hash=?", (tenant_id, upstream, manifest_hash))
        if row:
            return row["status"]
        self.db.execute(
            "INSERT OR IGNORE INTO manifests (id, tenant_id, upstream, manifest_hash,"
            " tools, status, first_seen) VALUES (?,?,?,?,?,?,?)",
            (new_id(), tenant_id, upstream, manifest_hash,
             json.dumps(tools), "pending", time.time()))
        return "pending"

    def list_manifests(self, tenant_id: str) -> list[dict[str, Any]]:
        rows = self.db.query(
            "SELECT * FROM manifests WHERE tenant_id=? ORDER BY first_seen DESC",
            (tenant_id,))
        for r in rows:
            r["tools"] = json.loads(r["tools"])
        return rows

    def decide_manifest(self, manifest_id: str, *, approve: bool, actor: str) -> None:
        self.db.execute(
            "UPDATE manifests SET status=?, decided_at=?, decided_by=? WHERE id=?",
            ("approved" if approve else "rejected", time.time(), actor, manifest_id))

    # ── proxy fail-open visibility ────────────────────────────────────────────

    def proxy_heartbeat(self, proxy_id: str, fail_mode: str, fail_open_count: int) -> None:
        self.db.execute(
            "INSERT OR REPLACE INTO proxy_status (proxy_id, fail_mode,"
            " fail_open_count, last_seen) VALUES (?,?,?,?)",
            (proxy_id, fail_mode, fail_open_count, time.time()))

    def proxy_statuses(self) -> list[dict[str, Any]]:
        return self.db.query("SELECT * FROM proxy_status ORDER BY last_seen DESC")

    # ── replay protection ─────────────────────────────────────────────────────

    def check_nonce(self, nonce: str, window_s: int = 300) -> bool:
        """True if the nonce is fresh (and records it). False = replay."""
        now = time.time()
        self.db.execute("DELETE FROM nonces WHERE ts<?", (now - window_s,))
        cur = self.db.execute(
            "INSERT OR IGNORE INTO nonces (nonce, ts) VALUES (?,?)", (nonce, now))
        return (cur.rowcount or 0) == 1
