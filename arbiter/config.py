"""Configuration — environment variables with sane dev defaults.

Reads an optional `.env` file from the working directory (KEY=VALUE lines)
then the process environment (environment wins). All knobs are prefixed
ARBITER_. Nothing here is required to start: defaults give a working dev
stack; production sets the three secrets.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


def _load_dotenv(path: str = ".env") -> dict[str, str]:
    out: dict[str, str] = {}
    p = Path(path)
    if not p.is_file():
        return out
    for line in p.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        out[key.strip()] = value.strip().strip('"').strip("'")
    return out


def _get(env: dict[str, str], key: str, default: str) -> str:
    return os.environ.get(key, env.get(key, default))


@dataclass
class Config:
    db_path: str = "arbiter.db"
    key_secret: str = "dev-key-secret-change-in-prod"
    audit_secret: str = "dev-audit-secret-change-in-prod"
    session_secret: str = "dev-session-secret-change-in-prod"
    admin_email: str = "admin@arbiter.local"
    admin_password: str = "changeme"
    admin_token: str = ""              # optional static token for CLI/CI clients
    pdp_port: int = 8000
    admin_port: int = 8001
    proxy_port: int = 9000
    host: str = "127.0.0.1"
    pdp_url: str = "http://127.0.0.1:8000"
    upstreams: str = ""                # JSON: {"name": {"url": ..., "auth": ...}} or single URL
    fail_mode: str = "closed"          # closed | open
    approval_wait_seconds: float = 0.0
    approval_webhook_url: str = ""     # Slack/webhook approval routing
    webhook_secret: str = "dev-webhook-secret"
    callback_base_url: str = ""        # public base URL of the admin server for callbacks
    manifest_pinning: bool = False     # require approved tools/list manifests
    replay_protection: bool = False    # require fresh nonces on /v1/decide
    extra: dict[str, str] = field(default_factory=dict)

    @classmethod
    def load(cls, dotenv_path: str = ".env") -> "Config":
        env = _load_dotenv(dotenv_path)
        g = lambda k, d: _get(env, k, d)  # noqa: E731
        return cls(
            db_path=g("ARBITER_DB", "arbiter.db"),
            key_secret=g("ARBITER_KEY_SECRET", "dev-key-secret-change-in-prod"),
            audit_secret=g("ARBITER_AUDIT_SECRET", "dev-audit-secret-change-in-prod"),
            session_secret=g("ARBITER_SESSION_SECRET", "dev-session-secret-change-in-prod"),
            admin_email=g("ARBITER_ADMIN_EMAIL", "admin@arbiter.local"),
            admin_password=g("ARBITER_ADMIN_PASSWORD", "changeme"),
            admin_token=g("ARBITER_ADMIN_TOKEN", ""),
            pdp_port=int(g("ARBITER_PDP_PORT", "8000")),
            admin_port=int(g("ARBITER_ADMIN_PORT", "8001")),
            proxy_port=int(g("ARBITER_PROXY_PORT", "9000")),
            host=g("ARBITER_HOST", "127.0.0.1"),
            pdp_url=g("ARBITER_PDP_URL", "http://127.0.0.1:8000"),
            upstreams=g("ARBITER_UPSTREAMS", g("ARBITER_UPSTREAM_URL", "")),
            fail_mode=g("ARBITER_FAIL_MODE", "closed"),
            approval_wait_seconds=float(g("ARBITER_APPROVAL_WAIT_SECONDS", "0")),
            approval_webhook_url=g("ARBITER_APPROVAL_WEBHOOK_URL", ""),
            webhook_secret=g("ARBITER_WEBHOOK_SECRET", "dev-webhook-secret"),
            callback_base_url=g("ARBITER_CALLBACK_BASE_URL", ""),
            manifest_pinning=g("ARBITER_MANIFEST_PINNING", "0") in ("1", "true", "yes"),
            replay_protection=g("ARBITER_REPLAY_PROTECTION", "0") in ("1", "true", "yes"),
        )
