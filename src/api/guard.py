"""Protect the token-less local API from websites open in the user's own browser.

Without a token, two attacks work from any page the user visits:
- CSRF: a simple cross-origin POST (no preflight) launches or stops profiles.
- DNS rebinding: a domain re-resolved to 127.0.0.1 can read responses, so it
  could export cookies or run JavaScript inside a profile.

The middleware rejects requests whose Host is not a loopback name (defeats
rebinding) and requests whose Origin is not a loopback origin (defeats CSRF).
With a token configured neither attack applies: browsers cannot attach the
Authorization header cross-origin without a CORS grant, which the API never gives.
"""

from __future__ import annotations

import re
from urllib.parse import urlparse

from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from ..core.logging import get_logger

logger = get_logger("api.guard")

_LOOPBACK_NAMES = {"127.0.0.1", "localhost", "::1", "[::1]"}
_HOST_PORT = re.compile(r"^(\[[^\]]+\]|[^:]+)(?::(\d+))?$")


def _host_and_port(host: str) -> tuple[str, int | None]:
    match = _HOST_PORT.match(host.strip().lower())
    if not match:
        return "", None
    port = int(match.group(2)) if match.group(2) else None
    return match.group(1), port


def _host_name(host: str) -> str:
    return _host_and_port(host)[0]


def is_loopback_host_header(host: str) -> bool:
    return _host_name(host) in _LOOPBACK_NAMES


def is_loopback_origin(origin: str, host_port: int | None = None) -> bool:
    parsed = urlparse(origin.strip().lower())
    if parsed.scheme not in ("http", "https"):
        return False
    if (parsed.hostname or "") not in {"127.0.0.1", "localhost", "::1"}:
        return False
    if host_port is not None:
        origin_port = parsed.port or (443 if parsed.scheme == "https" else 80)
        if origin_port != host_port:
            return False
    return True


class LocalOnlyGuard:
    """ASGI middleware; install it only when the API runs without a token."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        hosts: list[str] = []
        origins: list[str] = []
        for k, v in scope["headers"]:
            key = k.decode("latin-1").lower()
            if key == "host":
                hosts.append(v.decode("latin-1"))
            elif key == "origin":
                origins.append(v.decode("latin-1"))
        reason = None
        if len(hosts) != 1 or not is_loopback_host_header(hosts[0]):
            reason = "Host header is not a loopback address"
        elif len(origins) > 1:
            reason = "Duplicate Origin headers are not allowed"
        elif len(origins) == 1:
            _, host_port = _host_and_port(hosts[0])
            if not is_loopback_origin(origins[0], host_port=host_port):
                # Includes Origin: null (sandboxed iframes, file:// pages) and
                # other local ports (e.g. localhost:3000 -> localhost:8000 CSRF).
                reason = "Cross-origin requests are not allowed"
        if reason:
            logger.warning(
                "Blocked local request %s %s: %s",
                scope.get("method", "?"),
                scope.get("path", "?"),
                reason,
            )
            await JSONResponse({"detail": reason}, status_code=403)(scope, receive, send)
            return
        await self.app(scope, receive, send)


class BodySizeLimitMiddleware:
    """Reject HTTP requests whose body exceeds `max_bytes` with 413 Payload Too Large."""

    def __init__(self, app: ASGIApp, max_bytes: int) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or self.max_bytes <= 0:
            await self.app(scope, receive, send)
            return
        for k, v in scope["headers"]:
            if k.decode("latin-1").lower() == "content-length":
                try:
                    if int(v.decode("latin-1")) > self.max_bytes:
                        await JSONResponse(
                            {"detail": f"Request body exceeds limit ({self.max_bytes} bytes)"},
                            status_code=413,
                        )(scope, receive, send)
                        return
                except ValueError:
                    pass

        received = 0
        exceeded = False

        async def limited_receive() -> Message:
            nonlocal received, exceeded
            message = await receive()
            if message.get("type") == "http.request":
                received += len(message.get("body", b""))
                if received > self.max_bytes:
                    exceeded = True
                    raise _BodyTooLarge
            return message

        try:
            await self.app(scope, limited_receive, send)
        except _BodyTooLarge:
            if exceeded:
                await JSONResponse(
                    {"detail": f"Request body exceeds limit ({self.max_bytes} bytes)"},
                    status_code=413,
                )(scope, receive, send)


class _BodyTooLarge(Exception):
    pass
