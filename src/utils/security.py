"""Shared security helpers: subprocess env hygiene, FS path guards, credential scrubbing."""

from __future__ import annotations

import ipaddress
import os
import pathlib
import re
import socket
import urllib.request
from typing import Final

# Env keys that must never leak into browser/cookie child processes.
_SENSITIVE_ENV_EXACT: Final[frozenset[str]] = frozenset(
    {
        "FOXPROFILE_API_TOKEN",
        "FOXPROFILE_LAUNCH_PROXY",
    }
)
_SENSITIVE_ENV_RE = re.compile(
    r"(?:^|_)(?:API_KEY|SECRET|SECRET_KEY|ACCESS_TOKEN|AUTH_TOKEN|PRIVATE_KEY|PASSWORD)$",
    re.I,
)
_CREDENTIAL_URL_RE = re.compile(r"(://)([^:/@\s]+):([^@\s]+)@")

_BLOCKED_BASENAMES: Final[frozenset[str]] = frozenset(
    {
        ".env",
        ".env.local",
        ".env.production",
        ".env.development",
        "profiles.json",
        "foxlogin.sqlite",
        "foxlogin.sqlite-wal",
        "foxlogin.sqlite-shm",
        "auto-aff.sqlite",
        "cookies.sqlite",
        "login data",
        "id_rsa",
        "id_ed25519",
        "id_ecdsa",
        "id_dsa",
        "authorized_keys",
        "known_hosts",
        "passwd",
        "shadow",
    }
)
_BLOCKED_DIR_PARTS: Final[frozenset[str]] = frozenset({".ssh", ".gnupg", ".aws"})

_LOOPBACK_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def sanitized_subprocess_env(base: dict[str, str] | None = None) -> dict[str, str]:
    """Copy environment for child browser/cookie processes without host secrets."""
    source = os.environ if base is None else base
    clean: dict[str, str] = {}
    for key, value in source.items():
        if key in _SENSITIVE_ENV_EXACT:
            continue
        if _SENSITIVE_ENV_RE.search(key):
            continue
        clean[key] = value
    return clean


def scrub_proxy_credentials(text: str) -> str:
    """Replace `scheme://user:pass@` credentials in log/error strings with `***`."""
    if not text:
        return text
    return _CREDENTIAL_URL_RE.sub(r"\1***:***@", text)


def validate_fs_path(raw_path: str, kind: str) -> str:
    """Normalize a local path, block sensitive files/dirs, and enforce FOXPROFILE_ALLOWED_FS_ROOTS.

    Raises ValueError when the path is invalid or disallowed.
    """
    text = str(raw_path or "").strip()
    if not text or "\x00" in text:
        raise ValueError(f"Invalid {kind} path")
    resolved = pathlib.Path(os.path.abspath(text)).resolve()
    if kind in ("upload", "download"):
        lower_name = resolved.name.lower()
        if lower_name in _BLOCKED_BASENAMES or lower_name.startswith(".env."):
            raise ValueError(f"{kind.capitalize()} of protected file '{resolved.name}' is not allowed")
        lower_parts = {p.lower() for p in resolved.parts[:-1]}
        if lower_parts & _BLOCKED_DIR_PARTS:
            raise ValueError(f"{kind.capitalize()} inside protected directory is not allowed")
    roots_env = os.environ.get("FOXPROFILE_ALLOWED_FS_ROOTS", "").strip()
    if roots_env:
        roots = [
            pathlib.Path(os.path.abspath(part.strip())).resolve()
            for part in re.split(r"[;,]+", roots_env)
            if part.strip()
        ]
        if roots and not any(resolved == r or resolved.is_relative_to(r) for r in roots):
            raise ValueError(f"{kind.capitalize()} path is outside FOXPROFILE_ALLOWED_FS_ROOTS")
    return str(resolved)


def is_private_or_loopback_host(host: str) -> bool:
    """True when `host` is a loopback, private, link-local, or reserved IP (or resolves to one)."""
    raw = (host or "").strip().strip("[]").lower()
    if not raw:
        return True
    if raw in ("localhost", "localhost.localdomain") or raw.endswith(".localhost"):
        return True

    def _is_non_public(ip_str: str) -> bool:
        addr = ipaddress.ip_address(ip_str)
        return (
            addr.is_loopback
            or addr.is_private
            or addr.is_link_local
            or addr.is_multicast
            or addr.is_reserved
            or addr.is_unspecified
        )

    try:
        return _is_non_public(raw)
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(raw, None)
    except OSError:
        return False
    return any(_is_non_public(info[4][0]) for info in infos)


def loopback_opener() -> urllib.request.OpenerDirector:
    """An urllib opener with an empty ProxyHandler so loopback traffic bypasses HTTP_PROXY."""
    return _LOOPBACK_OPENER
