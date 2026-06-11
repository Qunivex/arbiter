"""Policy bundles (immutable artifacts) + the deployment pointer.

The pointer model: `policy_bundles` rows are never mutated after upload.
A single `policy_deployments` row per tenant holds which bundle is live
(`current`), which was live before (`previous`, for instant rollback), and an
optional `shadow` bundle evaluated alongside the live one. Every pointer move
is one transaction, bumps a monotonic etag, and appends to an append-only
history — so "which policy was live at time T" is always answerable.
"""
from __future__ import annotations

import time
from typing import Any

from arbiter.engine.conditions import PolicyValidationError
from arbiter.engine.policy import Policy, load_policy
from arbiter.store.db import Database, new_id
from arbiter.store.tenants import NotFound


class PolicyStore:
    def __init__(self, db: Database) -> None:
        self.db = db
        # Compiled-policy cache keyed by (tenant_id, etag): a deploy changes the
        # etag, so stale entries are simply never read again.
        self._cache: dict[tuple[str, int], Policy] = {}

    # ── bundles ───────────────────────────────────────────────────────────────

    def upload_bundle(self, tenant_id: str, source: str, version: str,
                      created_by: str | None = None) -> dict[str, Any]:
        policy = load_policy(source)  # validates; raises PolicyValidationError
        bid = new_id()
        self.db.execute(
            "INSERT INTO policy_bundles (id, tenant_id, version, source, mode,"
            " created_at, created_by) VALUES (?,?,?,?,?,?,?)",
            (bid, tenant_id, version, source, policy.mode, time.time(), created_by),
        )
        return self.get_bundle(bid)

    def get_bundle(self, bundle_id: str) -> dict[str, Any]:
        row = self.db.one("SELECT * FROM policy_bundles WHERE id=?", (bundle_id,))
        if row is None:
            raise NotFound(f"bundle {bundle_id} not found")
        return row

    def list_bundles(self, tenant_id: str) -> list[dict[str, Any]]:
        return self.db.query(
            "SELECT id, tenant_id, version, mode, created_at, created_by"
            " FROM policy_bundles WHERE tenant_id=? ORDER BY created_at DESC",
            (tenant_id,),
        )

    def delete_bundle(self, tenant_id: str, bundle_id: str) -> None:
        dep = self.get_deployment(tenant_id)
        if bundle_id in (dep.get("current_bundle_id"), dep.get("shadow_bundle_id")):
            raise PolicyValidationError("cannot delete a deployed or shadow bundle")
        self.db.execute("DELETE FROM policy_bundles WHERE id=? AND tenant_id=?",
                        (bundle_id, tenant_id))

    # ── the pointer ───────────────────────────────────────────────────────────

    def get_deployment(self, tenant_id: str) -> dict[str, Any]:
        row = self.db.one("SELECT * FROM policy_deployments WHERE tenant_id=?",
                          (tenant_id,))
        return row or {"tenant_id": tenant_id, "current_bundle_id": None,
                       "previous_bundle_id": None, "shadow_bundle_id": None,
                       "etag": 0, "updated_at": None, "updated_by": None}

    def _move_pointer(self, tenant_id: str, *, event: str, actor: str | None,
                      note: str | None, **updates: Any) -> dict[str, Any]:
        with self.db.transaction() as db:
            dep = self.get_deployment(tenant_id)
            new_etag = int(dep["etag"]) + 1
            merged = {**dep, **updates, "etag": new_etag,
                      "updated_at": time.time(), "updated_by": actor}
            db.execute(
                "INSERT OR REPLACE INTO policy_deployments"
                " (tenant_id, current_bundle_id, previous_bundle_id, shadow_bundle_id,"
                "  etag, updated_at, updated_by) VALUES (?,?,?,?,?,?,?)",
                (tenant_id, merged["current_bundle_id"], merged["previous_bundle_id"],
                 merged["shadow_bundle_id"], new_etag, merged["updated_at"], actor),
            )
            db.execute(
                "INSERT INTO policy_deployment_history (id, tenant_id, event,"
                " from_bundle, to_bundle, etag_after, changed_at, changed_by, note)"
                " VALUES (?,?,?,?,?,?,?,?,?)",
                (new_id(), tenant_id, event,
                 dep.get("current_bundle_id"), merged["current_bundle_id"],
                 new_etag, time.time(), actor, note),
            )
        return self.get_deployment(tenant_id)

    def deploy(self, tenant_id: str, bundle_id: str, *, actor: str | None = None,
               note: str | None = None) -> dict[str, Any]:
        bundle = self.get_bundle(bundle_id)
        if bundle["tenant_id"] != tenant_id:
            raise NotFound("bundle does not belong to tenant")
        dep = self.get_deployment(tenant_id)
        return self._move_pointer(
            tenant_id, event="deploy", actor=actor, note=note,
            current_bundle_id=bundle_id,
            previous_bundle_id=dep.get("current_bundle_id"),
        )

    def rollback(self, tenant_id: str, *, actor: str | None = None) -> dict[str, Any]:
        dep = self.get_deployment(tenant_id)
        if not dep.get("previous_bundle_id"):
            raise NotFound("nothing to roll back to")
        return self._move_pointer(
            tenant_id, event="rollback", actor=actor, note=None,
            current_bundle_id=dep["previous_bundle_id"],
            previous_bundle_id=dep.get("current_bundle_id"),
        )

    def set_shadow(self, tenant_id: str, bundle_id: str | None,
                   *, actor: str | None = None) -> dict[str, Any]:
        if bundle_id is not None:
            bundle = self.get_bundle(bundle_id)
            if bundle["tenant_id"] != tenant_id:
                raise NotFound("bundle does not belong to tenant")
        return self._move_pointer(
            tenant_id, event="shadow_set" if bundle_id else "shadow_clear",
            actor=actor, note=None, shadow_bundle_id=bundle_id,
        )

    def promote_shadow(self, tenant_id: str, *, actor: str | None = None) -> dict[str, Any]:
        dep = self.get_deployment(tenant_id)
        if not dep.get("shadow_bundle_id"):
            raise NotFound("no shadow bundle to promote")
        return self._move_pointer(
            tenant_id, event="promote", actor=actor, note="promoted from shadow",
            current_bundle_id=dep["shadow_bundle_id"],
            previous_bundle_id=dep.get("current_bundle_id"),
            shadow_bundle_id=None,
        )

    def history(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        return self.db.query(
            "SELECT * FROM policy_deployment_history WHERE tenant_id=?"
            " ORDER BY changed_at DESC LIMIT ?", (tenant_id, limit))

    # ── reads on the hot path ─────────────────────────────────────────────────

    def get_active_policy(self, tenant_id: str) -> tuple[Policy, int] | None:
        """Resolve pointer → compiled Policy. None means no deployment (default deny)."""
        dep = self.get_deployment(tenant_id)
        bundle_id, etag = dep.get("current_bundle_id"), int(dep["etag"])
        if not bundle_id:
            return None
        return self._compiled(tenant_id, bundle_id, etag), etag

    def get_shadow_policy(self, tenant_id: str) -> Policy | None:
        dep = self.get_deployment(tenant_id)
        bundle_id = dep.get("shadow_bundle_id")
        if not bundle_id:
            return None
        return self._compiled(tenant_id, bundle_id, -int(dep["etag"]))

    def _compiled(self, tenant_id: str, bundle_id: str, etag: int) -> Policy:
        key = (tenant_id, etag)
        cached = self._cache.get(key)
        if cached is not None:
            return cached
        policy = load_policy(self.get_bundle(bundle_id)["source"])
        if len(self._cache) > 512:
            self._cache.clear()
        self._cache[key] = policy
        return policy

    # ── drafting from traffic ─────────────────────────────────────────────────

    def draft_from_traffic(self, tenant_id: str, *, since: float | None = None,
                           limit: int = 10_000) -> str:
        """Generate a draft bundle from observed traffic: every action the
        tenant's agents actually used becomes an ALLOW rule (sorted by
        frequency), with an explicit default DENY appended. Nobody
        hand-enumerates; they observe in monitor mode, then promote."""
        params: list[Any] = [tenant_id]
        where = "tenant_id=?"
        if since is not None:
            where += " AND issued_at>=?"
            params.append(since)
        rows = self.db.query(
            f"SELECT action, COUNT(*) AS n FROM decisions WHERE {where}"  # noqa: S608
            " GROUP BY action ORDER BY n DESC LIMIT ?", tuple(params + [limit]))

        lines = ["version: draft-from-traffic", "mode: enforce", "rules:"]
        for r in rows:
            safe = r["action"].replace("'", "")
            lines += [
                f"  - name: allow_{safe.replace('.', '_').replace('*', '')}",
                f"    action: '{safe}'",
                "    verdict: ALLOW",
                f"    reason: observed {r['n']}x in monitor window",
            ]
        lines += ["  - name: default", "    verdict: DENY",
                  "    reason: not in observed traffic"]
        return "\n".join(lines) + "\n"
