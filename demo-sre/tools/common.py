"""Shared helpers for the demo scenarios."""
from __future__ import annotations

import json
import os
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
SEED_FILE = ROOT / ".seed-output.json"


def load_seed() -> dict:
    if not SEED_FILE.exists():
        raise SystemExit(
            f"missing {SEED_FILE} — run `python tools/seed_tenants.py` first."
        )
    return json.loads(SEED_FILE.read_text())


def proxy_url() -> str:
    return os.environ.get("ARBITER_PROXY_URL", "http://localhost:9000")


def pdp_url() -> str:
    return os.environ.get("ARBITER_PDP_URL", "http://localhost:8000")


def admin_url() -> str:
    return os.environ.get("ARBITER_ADMIN_URL", "http://localhost:8001")


def banner(title: str) -> None:
    bar = "─" * 78
    print(f"\n{bar}\n  {title}\n{bar}")
