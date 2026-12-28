"""Tunnel scoping middleware and session/CSRF checks."""

from __future__ import annotations

from dataclasses import dataclass

from fastapi import Request, Response
from sqlalchemy.orm import Session
from starlette.datastructures import Headers, MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from forseti.auth.service import UserView, resolve_user, utc_now
from forseti.auth.tokens import tokens_match
from forseti.errors import HSTS_VALUE, SECURITY_HEADERS, coded
from forseti.settings import Settings, normalize_host

_TUNNEL_HEADERS: tuple[str, ...] = ("cf-connecting-ip", "cf-ray", "cdn-loop")


class TunnelScopeGate:
    """ASGI middleware enforcing §5.2 dual-layer (method, path) tunnel isolation."""

    def __init__(self, app: ASGIApp, settings: Settings) -> None:
        self._app = app
        allowed = settings.public_route_set()
        # A HEAD request returns nothing that the GET of the same route would not.
        self._allowed = allowed | {("HEAD", path) for method, path in allowed if method == "GET"}
        self._public_hosts = settings.public_host_set()

    def _is_public(self, headers: Headers) -> bool:
        """Report whether a request came through a public entry point.

        Args:
            headers: Request headers.

        Returns:
            True for Cloudflare Tunnel requests and for a configured public host name.
        """
        if any(name in headers for name in _TUNNEL_HEADERS):
            return True
        return normalize_host(headers.get("host", "")) in self._public_hosts

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Reject requests from a public entry point to a path that is not allowlisted.

        Args:
            scope: ASGI connection scope.
            receive: ASGI receive callable.
            send: ASGI send callable.
        """
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return
        if self._is_public(Headers(scope=scope)):
            method = str(scope.get("method", "")).upper()
            path = str(scope.get("path", "/"))  # exactly what the router matches
            if (method, path) not in self._allowed:
                response = coded("not_found")
                await response(scope, receive, send)
                return
        await self._app(scope, receive, send)


class SecurityHeadersMiddleware:
    """ASGI middleware ensuring every HTTP response carries baseline security headers."""

    def __init__(self, app: ASGIApp, *, hsts: bool) -> None:
        self._app = app
        self._headers = dict(SECURITY_HEADERS)
        if hsts:
            self._headers["strict-transport-security"] = HSTS_VALUE

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Stamp baseline security headers onto every HTTP response start message.

        Args:
            scope: ASGI connection scope.
            receive: ASGI receive callable.
            send: ASGI send callable.
        """
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return
        path = str(scope.get("path", "/"))
        is_api = path.startswith("/api/")

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                for key, value in self._headers.items():
                    if key not in headers:
                        headers[key] = value
                if is_api and "cache-control" not in headers:
                    headers["cache-control"] = "no-store"
            await send(message)

        await self._app(scope, receive, send_with_headers)


@dataclass(frozen=True)
class AuthContext:
    """Resolved authenticated user and session CSRF digest."""

    user: UserView
    csrf_hash: bytes
    raw_token: str


def authenticate_request(
    request: Request,
    db: Session,
    settings: Settings,
) -> AuthContext | None:
    """Authenticate an interactive request from its session cookie.

    Args:
        request: Incoming HTTP request.
        db: Active database session.
        settings: Runtime settings.

    Returns:
        AuthContext when a live session cookie is present, otherwise None.
    """
    raw_token = request.cookies.get(settings.session_cookie_name())
    if not raw_token:
        return None
    resolved = resolve_user(db, settings, raw_token, utc_now())
    if resolved is None:
        return None
    user, csrf_hash = resolved
    return AuthContext(user=user, csrf_hash=csrf_hash, raw_token=raw_token)


def csrf_valid(request: Request, auth: AuthContext, settings: Settings) -> bool:
    """Verify the x-csrf-token header matches the active session CSRF digest.

    Args:
        request: Incoming mutating request.
        auth: Authenticated session context.
        settings: Runtime settings.

    Returns:
        True when header matches stored CSRF HMAC digest.
    """
    submitted = request.headers.get("x-csrf-token")
    return tokens_match(settings.session_secret, auth.csrf_hash, submitted)


def require_auth_and_csrf(
    request: Request,
    db: Session,
    settings: Settings,
) -> tuple[AuthContext | None, Response | None]:
    """Authenticate an interactive request and verify its CSRF token.

    Args:
        request: Incoming mutating HTTP request.
        db: Active database session.
        settings: Runtime settings.

    Returns:
        `(auth, None)` on success, or `(None, error_response)` on failure.
    """
    auth = authenticate_request(request, db, settings)
    if auth is None:
        return None, coded("unauthenticated")
    if not csrf_valid(request, auth, settings):
        return None, coded("csrf_invalid")
    return auth, None


def require_admin_and_csrf(
    request: Request,
    db: Session,
    settings: Settings,
) -> tuple[AuthContext | None, Response | None]:
    """Authenticate a write that only an admin may make, and verify its CSRF token.

    Args:
        request: Incoming mutating HTTP request.
        db: Active database session.
        settings: Runtime settings.

    Returns:
        `(auth, None)` on success, or `(None, error_response)` on failure.
    """
    auth, err = require_auth_and_csrf(request, db, settings)
    if auth is not None and auth.user.role != "admin":
        return None, coded("forbidden")
    return auth, err
