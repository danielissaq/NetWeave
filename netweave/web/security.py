"""Web security controls for a local dashboard.

* Host header allow list: defeats DNS rebinding against 127.0.0.1.
* CSRF: double submit cookie (SameSite=Strict) for dashboard forms; the JSON
  API requires a custom ``X-NetWeave-Request`` header on every state changing
  request, which browsers cannot send cross origin without a CORS preflight
  that NetWeave never approves.
* Strict security headers and a Content Security Policy without inline script.
"""

from __future__ import annotations

import hmac
import secrets
from collections.abc import Awaitable, Callable

from fastapi import Request
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import PlainTextResponse, Response
from starlette.types import ASGIApp

CSRF_COOKIE = "nw_csrf"
CSRF_FIELD = "csrf_token"
API_HEADER = "x-netweave-request"
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}

CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'; "
    "object-src 'none'"
)


def _host_only(host_header: str) -> str:
    host = host_header.strip().lower()
    if host.startswith("["):
        return host[1 : host.find("]")] if "]" in host else host
    if host.count(":") == 1:
        return host.split(":", 1)[0]
    return host


class SecurityMiddleware(BaseHTTPMiddleware):
    def __init__(self, app: ASGIApp, *, allowed_hosts: set[str]) -> None:
        super().__init__(app)
        self.allowed_hosts = allowed_hosts

    async def dispatch(
        self, request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        host = _host_only(request.headers.get("host", ""))
        if host not in self.allowed_hosts:
            return PlainTextResponse(
                "Invalid Host header. NetWeave only answers on its configured local address.",
                status_code=400,
            )
        is_api = request.url.path.startswith("/api/")
        if is_api and request.method not in SAFE_METHODS and request.headers.get(API_HEADER) != "1":
            return PlainTextResponse(
                "Missing X-NetWeave-Request: 1 header on a state changing API request.",
                status_code=403,
            )
        token = request.cookies.get(CSRF_COOKIE) or ""
        new_token = None
        if len(token) < 32:
            new_token = token = secrets.token_urlsafe(32)
        request.state.csrf_token = token

        response = await call_next(request)

        if new_token:
            response.set_cookie(
                CSRF_COOKIE, new_token, httponly=True, samesite="strict", secure=False, path="/"
            )
        response.headers.setdefault("Content-Security-Policy", CSP)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        if is_api or request.url.path.startswith(("/evidence/", "/reports/")):
            response.headers["Cache-Control"] = "no-store"
        return response


def csrf_valid(request: Request, submitted: str | None) -> bool:
    cookie = request.cookies.get(CSRF_COOKIE) or ""
    return bool(cookie and submitted and hmac.compare_digest(cookie, submitted))
