"""Admin auth: login / logout via signed session cookie + simple rate limiting."""
from __future__ import annotations

import asyncio
import secrets
import time

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel

from arbiter_admin.deps import AdminUser
from arbiter_admin.settings import get_settings

router = APIRouter(prefix="/admin/v1/auth", tags=["auth"])

# In-process rate limiter for /login: max 5 failures per IP per minute
_login_failures: dict[str, list[float]] = {}
_FAIL_WINDOW = 60.0
_FAIL_MAX = 5


def _allow_login(ip: str) -> bool:
    now = time.time()
    history = [t for t in _login_failures.get(ip, []) if now - t < _FAIL_WINDOW]
    _login_failures[ip] = history
    return len(history) < _FAIL_MAX


def _record_failure(ip: str) -> None:
    _login_failures.setdefault(ip, []).append(time.time())


class LoginRequest(BaseModel):
    email: str
    password: str


class LoginResponse(BaseModel):
    email: str


@router.post("/login", response_model=LoginResponse)
async def login(body: LoginRequest, request: Request, response: Response) -> LoginResponse:
    settings = get_settings()
    ip = request.client.host if request.client else "unknown"

    if not _allow_login(ip):
        raise HTTPException(status_code=429, detail="too many failed attempts")

    # Constant-time compare on both fields
    email_ok = secrets.compare_digest(body.email, settings.admin_email)
    pass_ok = secrets.compare_digest(body.password, settings.admin_password)
    # Always evaluate both to mask timing
    await asyncio.sleep(0)
    if not (email_ok and pass_ok):
        _record_failure(ip)
        raise HTTPException(status_code=401, detail="invalid credentials")

    store = request.app.state.session_store
    token = await store.create_session(body.email)
    response.set_cookie(
        key="arbiter_admin_session",
        value=store.make_cookie_value(token),
        httponly=True,
        secure=False,  # set ARBITER_COOKIE_SECURE=true behind HTTPS
        samesite="lax",
        max_age=settings.session_ttl_seconds,
        path="/",
    )
    return LoginResponse(email=body.email)


@router.post("/logout")
async def logout(request: Request, response: Response) -> dict[str, str]:
    cookie = request.cookies.get("arbiter_admin_session")
    if cookie:
        store = request.app.state.session_store
        token = store.verify_cookie_value(cookie)
        if token:
            await store.delete_session(token)
    response.delete_cookie("arbiter_admin_session", path="/")
    return {"status": "ok"}


@router.get("/me")
async def me(email: AdminUser) -> dict[str, str]:
    return {"email": email}
