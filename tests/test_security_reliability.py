"""Regression tests for security and reliability upgrades."""

from __future__ import annotations

import io
import json
import logging
from logging.handlers import RotatingFileHandler
import urllib.error
import zipfile

import pytest

from src.core.logging import setup_logging
from src.models.profile import Profile
from src.services.browser import control as control_mod
from src.services.browser import launcher as launcher_mod
from src.services.browser import process as process_mod
from src.services.browser.control import ControlError, _safe_filename, _validate_fs_path
from src.services.browser.launcher import BrowserControlError, BrowserLauncher
from src.services.profile import transfer as transfer_mod


def test_spawn_browser_redacts_proxy_from_cli_and_uses_env(monkeypatch):
    captured: dict = {}

    def fake_popen(args, **kw):
        captured["args"] = args
        captured["env"] = kw.get("env", {})
        return object()

    monkeypatch.setattr(process_mod.subprocess, "Popen", fake_popen)
    profile = Profile(name="alice", proxy="http://secretuser:secretpass@192.0.2.10:8080")
    process_mod.spawn_browser(profile)

    assert "secretpass" not in " ".join(captured["args"])
    assert "secretuser" not in " ".join(captured["args"])
    assert captured["env"][process_mod.PROXY_ENV_VAR] == profile.proxy


def test_safe_filename_blocks_traversal():
    assert _safe_filename("../../etc/passwd") == "passwd"
    assert _safe_filename("..\\..\\evil.exe") == "evil.exe"
    assert _safe_filename("..") == "download.bin"
    assert _safe_filename("") == "download.bin"
    assert _safe_filename("clip_1080p.mp4") == "clip_1080p.mp4"


def test_validate_fs_path_blocks_sensitive_uploads_and_enforces_roots(tmp_path, monkeypatch):
    env_file = tmp_path / ".env"
    env_file.write_text("SECRET=1", encoding="utf-8")
    with pytest.raises(ControlError, match="protected"):
        _validate_fs_path(str(env_file), "upload")

    allowed_dir = tmp_path / "allowed"
    allowed_dir.mkdir()
    ok_file = allowed_dir / "video.mp4"
    ok_file.write_bytes(b"mp4")
    outside_file = tmp_path / "outside.mp4"
    outside_file.write_bytes(b"mp4")

    monkeypatch.setenv("FOXPROFILE_ALLOWED_FS_ROOTS", str(allowed_dir))
    assert _validate_fs_path(str(ok_file), "upload") == str(ok_file.resolve())
    with pytest.raises(ControlError, match="outside"):
        _validate_fs_path(str(outside_file), "upload")


def test_evaluate_does_not_mask_target_closed_crash():
    assert control_mod._NAV_DESTROYED.search("Target closed") is None
    assert control_mod._NAV_DESTROYED.search(
        "Execution context was destroyed, most likely because of a navigation"
    )


def test_import_from_zip_enforces_uncompressed_size_cap(tmp_path, monkeypatch):
    zip_path = tmp_path / "bomb.zip"
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("profile.json", json.dumps({"name": "bomb", "os_type": "windows"}))
        zf.writestr("data/big.bin", b"A" * 2048)

    monkeypatch.setattr(transfer_mod, "MAX_IMPORT_BYTES", 512)
    ok, msg = transfer_mod.import_from_zip(str(zip_path), str(tmp_path / "out"))
    assert ok is False
    assert "size limit" in msg


def test_launcher_control_handles_non_json_http_error(monkeypatch):
    bl = BrowserLauncher()

    class AliveProc:
        def poll(self):
            return None

    bl._active_sessions["p"] = AliveProc()
    bl._controls["p"] = (12345, "tok")

    def fake_urlopen(_req, timeout=0):
        raise urllib.error.HTTPError(
            "http://127.0.0.1:12345/action",
            500,
            "Internal Server Error",
            hdrs={},
            fp=io.BytesIO(b"<html>500 plain error</html>"),
        )

    monkeypatch.setattr(launcher_mod.urllib.request, "urlopen", fake_urlopen)
    try:
        with pytest.raises(BrowserControlError) as exc_info:
            bl.control("p", "tabs")
        assert exc_info.value.status == 500
        assert "500 plain error" in str(exc_info.value)
    finally:
        bl._active_sessions.clear()


def test_setup_logging_uses_rotating_handler(tmp_path):
    logger = logging.getLogger("foxprofile")
    old_handlers = list(logger.handlers)
    for h in old_handlers:
        logger.removeHandler(h)
    try:
        setup_logging(str(tmp_path), logging.INFO)
        assert any(isinstance(h, RotatingFileHandler) for h in logger.handlers)
    finally:
        for h in list(logger.handlers):
            logger.removeHandler(h)
            h.close()
        for h in old_handlers:
            logger.addHandler(h)
