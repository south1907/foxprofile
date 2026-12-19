"""Persistent PID registry for browser runners so orphaned trees can be reaped after crashes."""

from __future__ import annotations

import contextlib
import json
import os
import pathlib
import signal
import sys
import threading
import time
from typing import Any

from ...core.logging import get_logger
from . import display

logger = get_logger("browser.registry")

_LOCK = threading.Lock()
_REGISTRY_FILENAME = ".runners.json"
_RUNNER_MARKERS = ("chrome_engine.runner", "services/browser/runner.py", "services\\browser\\runner.py")


def _registry_path(data_dir: str) -> pathlib.Path:
    return pathlib.Path(data_dir) / _REGISTRY_FILENAME


def _load(path: pathlib.Path) -> dict[str, dict[str, Any]]:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        return raw if isinstance(raw, dict) else {}
    except (OSError, ValueError):
        return {}


def _save(path: pathlib.Path, entries: dict[str, dict[str, Any]]) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(entries, indent=2), encoding="utf-8")
        if os.name != "nt":
            with contextlib.suppress(OSError):
                os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except OSError as e:
        logger.debug("Could not persist runner registry: %s", e)


def _proc_create_time(pid: int) -> float | None:
    try:
        import psutil

        return float(psutil.Process(pid).create_time())
    except Exception:
        return None


def register_runner(data_dir: str, profile_name: str, pid: int, engine: str = "camoufox") -> None:
    """Record a live runner PID on disk for crash recovery."""
    if not pid:
        return
    path = _registry_path(data_dir)
    rec = {
        "name": profile_name,
        "pid": int(pid),
        "engine": engine,
        "create_time": _proc_create_time(pid),
        "owner_pid": os.getpid(),
        "recorded_at": time.time(),
    }
    with _LOCK:
        entries = _load(path)
        entries[profile_name.casefold()] = rec
        _save(path, entries)


def unregister_runner(data_dir: str, profile_name: str, pid: int | None = None) -> None:
    """Remove a runner record when it exits cleanly."""
    path = _registry_path(data_dir)
    key = profile_name.casefold()
    with _LOCK:
        entries = _load(path)
        existing = entries.get(key)
        if existing is None:
            return
        if pid is not None and existing.get("pid") != pid:
            return
        entries.pop(key, None)
        _save(path, entries)


def _is_matching_runner(proc: Any, rec: dict[str, Any]) -> bool:
    try:
        rec_ct = rec.get("create_time")
        if rec_ct is not None and abs(float(proc.create_time()) - float(rec_ct)) > 2.0:
            return False
        cmdline = " ".join(proc.cmdline() or [])
        return any(marker in cmdline for marker in _RUNNER_MARKERS)
    except Exception:
        return False


def reap_orphan_runners(data_dir: str) -> int:
    """Terminate leftover browser runners whose parent FoxProfile process died.

    Verifies PID create_time and command line via psutil so an unrelated
    recycled PID is never touched.
    """
    path = _registry_path(data_dir)
    with _LOCK:
        entries = _load(path)
    if not entries:
        display.sweep_stale()
        return 0

    try:
        import psutil
    except ImportError:
        display.sweep_stale()
        return 0

    reaped = 0
    remaining: dict[str, dict[str, Any]] = {}
    my_pid = os.getpid()

    for key, rec in entries.items():
        pid = rec.get("pid")
        owner_pid = rec.get("owner_pid")
        if not isinstance(pid, int) or pid <= 0:
            continue
        # Leave runners owned by another still-alive FoxProfile instance alone.
        if (
            isinstance(owner_pid, int)
            and owner_pid > 0
            and owner_pid != my_pid
            and psutil.pid_exists(owner_pid)
        ):
            remaining[key] = rec
            continue
        try:
            proc = psutil.Process(pid)
        except psutil.NoSuchProcess:
            continue
        except Exception:
            continue

        if not _is_matching_runner(proc, rec):
            continue

        children = []
        with contextlib.suppress(Exception):
            children = proc.children(recursive=True)
        for p in [*children, proc]:
            with contextlib.suppress(Exception):
                p.terminate()
        _, alive = psutil.wait_procs([*children, proc], timeout=2.0)
        for p in alive:
            with contextlib.suppress(Exception):
                if sys.platform != "win32":
                    os.kill(p.pid, signal.SIGKILL)
                else:
                    p.kill()
        display.stop_for_runner(pid)
        reaped += 1
        logger.warning("Reaped orphaned browser runner for '%s' (pid=%d)", rec.get("name", key), pid)

    with _LOCK:
        _save(path, remaining)
    display.sweep_stale()
    return reaped
