"""
Server-side session management for admin authentication.
Sessions are stored in Redis with a TTL; the session token is an HMAC-signed cookie.
Falls back to in-memory session store if Redis is unavailable.
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
import time
import uuid
from typing import Any

import structlog

logger: structlog.stdlib.BoundLogger = structlog.get_logger(__name__)

# In-memory fallback session store: token → {email, created_at}
_mem_sessions: dict[str, dict[str, Any]] = {}

_REDIS_KEY_PREFIX = "arbiter:admin:session:"


class SessionStore:
    def __init__(self, secret: str, redis_client: Any | None = None, ttl: int = 86400) -> None:
        self._secret = secret.encode()
        self._redis = redis_client
        self._ttl = ttl

    def _sign(self, token: str) -> str:
        return hmac.new(self._secret, token.encode(), hashlib.sha256).hexdigest()

    def create_token(self) -> str:
        return secrets.token_urlsafe(32)

    def make_cookie_value(self, token: str) -> str:
        sig = self._sign(token)
        return f"{token}.{sig}"

    def verify_cookie_value(self, cookie: str) -> str | None:
        parts = cookie.rsplit(".", 1)
        if len(parts) != 2:
            return None
        token, sig = parts
        expected = self._sign(token)
        if not hmac.compare_digest(sig, expected):
            return None
        return token

    async def create_session(self, email: str) -> str:
        token = self.create_token()
        data = {"email": email, "created_at": time.time()}
        if self._redis:
            import json
            await self._redis.setex(
                f"{_REDIS_KEY_PREFIX}{token}", self._ttl, json.dumps(data)
            )
        else:
            _mem_sessions[token] = data
        return token

    async def get_session(self, token: str) -> dict[str, Any] | None:
        if self._redis:
            import json
            raw = await self._redis.get(f"{_REDIS_KEY_PREFIX}{token}")
            if raw is None:
                return None
            return json.loads(raw)
        return _mem_sessions.get(token)

    async def delete_session(self, token: str) -> None:
        if self._redis:
            await self._redis.delete(f"{_REDIS_KEY_PREFIX}{token}")
        else:
            _mem_sessions.pop(token, None)
