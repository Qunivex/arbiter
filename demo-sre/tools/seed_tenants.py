"""Seed two Arbiter tenants for the SRE-autopilot demo.

Creates:
  * acme-prod  -> strict policy   (policies/acme-prod.yaml)
  * acme-dev   -> permissive policy (policies/acme-dev.yaml)

Each tenant gets one agent record ("sre-autopilot") and one active API key.
The raw `ak_…` keys are written to ``./.seed-output.json`` so the scenario
scripts can pick them up.

Usage:
  python tools/seed_tenants.py \
      --admin-url http://localhost:8001 \
      --email admin@arbiter.local --password 123456789
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

import httpx


HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
POLICY_DIR = ROOT / "policies"


def _die(msg: str, *, code: int = 1) -> None:
    print(f"error: {msg}", file=sys.stderr)
    sys.exit(code)


def _login(client: httpx.Client, base: str, email: str, password: str) -> None:
    for _ in range(30):
        try:
            r = client.post(f"{base}/admin/v1/auth/login", json={"email": email, "password": password})
            if r.status_code == 200:
                return
        except httpx.HTTPError:
            pass
        time.sleep(1)
    _die("could not log in to admin server (is it up?)")


def _ensure_tenant(client: httpx.Client, base: str, name: str) -> str:
    r = client.get(f"{base}/admin/v1/tenants")
    r.raise_for_status()
    for t in r.json():
        if t["name"] == name:
            return t["id"]
    r = client.post(f"{base}/admin/v1/tenants", json={"name": name})
    if r.status_code not in (200, 201):
        _die(f"create tenant {name}: {r.status_code} {r.text}")
    return r.json()["id"]


def _ensure_agent(client: httpx.Client, base: str, tenant_id: str, name: str) -> str:
    r = client.get(f"{base}/admin/v1/tenants/{tenant_id}/agents")
    r.raise_for_status()
    for a in r.json():
        if a["name"] == name:
            return a["id"]
    r = client.post(
        f"{base}/admin/v1/tenants/{tenant_id}/agents",
        json={"name": name, "display_name": "SRE Autopilot"},
    )
    if r.status_code not in (200, 201):
        _die(f"create agent {name}: {r.status_code} {r.text}")
    return r.json()["id"]


def _create_api_key(client: httpx.Client, base: str, tenant_id: str, agent_id: str) -> tuple[str, str]:
    r = client.post(
        f"{base}/admin/v1/tenants/{tenant_id}/agents/{agent_id}/api-keys",
        json={"name": "demo-key"},
    )
    if r.status_code not in (200, 201):
        _die(f"create api key: {r.status_code} {r.text}")
    data = r.json()
    return data["id"], data["raw_key"]


def _upload_and_activate_policy(
    client: httpx.Client,
    base: str,
    tenant_id: str,
    api_key_id: str,
    yaml_source: str,
    version: str,
) -> str:
    r = client.post(
        f"{base}/admin/v1/tenants/{tenant_id}/policies",
        json={"version": version, "yaml_source": yaml_source, "api_key_id": api_key_id},
    )
    if r.status_code not in (200, 201):
        _die(f"upload policy: {r.status_code} {r.text}")
    bundle_id = r.json()["id"]
    r2 = client.post(f"{base}/admin/v1/tenants/{tenant_id}/policies/{bundle_id}/activate")
    if r2.status_code not in (200, 204):
        _die(f"activate policy: {r2.status_code} {r2.text}")
    return bundle_id


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--admin-url", default=os.environ.get("ARBITER_ADMIN_URL", "http://localhost:8001"))
    p.add_argument("--email", default=os.environ.get("ARBITER_ADMIN_EMAIL", "admin@arbiter.local"))
    p.add_argument("--password", default=os.environ.get("ARBITER_ADMIN_PASSWORD", "123456789"))
    p.add_argument("--out", default=str(ROOT / ".seed-output.json"))
    args = p.parse_args(argv)

    if not POLICY_DIR.is_dir():
        _die(f"policy dir not found: {POLICY_DIR}")

    tenants = [
        ("acme-prod", POLICY_DIR / "acme-prod.yaml"),
        ("acme-dev", POLICY_DIR / "acme-dev.yaml"),
    ]

    with httpx.Client(timeout=30.0, follow_redirects=True) as client:
        _login(client, args.admin_url, args.email, args.password)

        out: dict[str, dict] = {"admin_url": args.admin_url, "tenants": {}}
        for name, yaml_path in tenants:
            yaml_source = yaml_path.read_text()
            tenant_id = _ensure_tenant(client, args.admin_url, name)
            agent_id = _ensure_agent(client, args.admin_url, tenant_id, "sre-autopilot")
            key_id, raw_key = _create_api_key(client, args.admin_url, tenant_id, agent_id)
            bundle_id = _upload_and_activate_policy(
                client, args.admin_url, tenant_id, key_id, yaml_source, version="v1"
            )
            out["tenants"][name] = {
                "tenant_id": tenant_id,
                "agent_id": agent_id,
                "api_key_id": key_id,
                "api_key": raw_key,
                "policy_bundle_id": bundle_id,
            }
            print(f"[{name}] tenant={tenant_id[:8]} agent={agent_id[:8]} bundle={bundle_id[:8]} key={raw_key[:14]}…")

    Path(args.out).write_text(json.dumps(out, indent=2))
    print(f"\nWrote {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
