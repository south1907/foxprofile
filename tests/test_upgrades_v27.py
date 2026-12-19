"""Comprehensive tests covering FoxProfile upgrade packages A1, A2, B1, B2, C1, C2."""

from __future__ import annotations

import asyncio
import json
import os
import zipfile

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from chrome_engine import engine as chrome_engine_mod
from chrome_engine import persona as personas
from chrome_engine import probe as probe_mod
from chrome_engine.proxy_bridge import PeerGuard, ProxyBridge, Upstream
from src.api import app as api_app_mod
from src.api.guard import BodySizeLimitMiddleware, LocalOnlyGuard
from src.core import config as app_config
from src.core.container import Container
from src.models.profile import Profile
from src.services.browser import control as control_mod
from src.services.browser import fingerprint as fp_mod
from src.services.browser import launcher as launcher_mod
from src.services.browser import registry as registry_mod
from src.services.browser.control import PageController
from src.services.browser.launcher import BrowserLauncher, ProfileBusyError, TooManyBrowsersError
from src.services.profile import transfer as transfer_mod
from src.utils import security as sec_mod

# ---------------------------------------------------------------------------
# Package C1 — Security Hardening
# ---------------------------------------------------------------------------


def test_sanitized_subprocess_env_strips_secrets():
    env = sec_mod.sanitized_subprocess_env(
        {
            "PATH": "/usr/bin",
            "FOXPROFILE_HEADLESS": "true",
            "FOXPROFILE_API_TOKEN": "super-secret-token-1234567890",
            "OPENAI_API_KEY": "sk-secret",
            "DB_PASSWORD": "pw",
            "MY_SECRET_KEY": "shh",
        }
    )
    assert env["PATH"] == "/usr/bin"
    assert env["FOXPROFILE_HEADLESS"] == "true"
    assert "FOXPROFILE_API_TOKEN" not in env
    assert "OPENAI_API_KEY" not in env
    assert "DB_PASSWORD" not in env
    assert "MY_SECRET_KEY" not in env


def test_scrub_proxy_credentials():
    raw = "Failed connecting via socks5://alice:s3cr3t!@203.0.113.5:1080"
    scrubbed = sec_mod.scrub_proxy_credentials(raw)
    assert "alice" not in scrubbed
    assert "s3cr3t!" not in scrubbed
    assert "socks5://***:***@203.0.113.5:1080" in scrubbed


def test_validate_fs_path_blocks_download_overwrite_of_protected_files(tmp_path):
    env_file = tmp_path / ".env"
    with pytest.raises(ValueError, match="protected"):
        sec_mod.validate_fs_path(str(env_file), "download")
    ssh_key = tmp_path / ".ssh" / "id_rsa"
    with pytest.raises(ValueError, match="protected"):
        sec_mod.validate_fs_path(str(ssh_key), "upload")


def test_local_only_guard_blocks_cross_port_origin_and_duplicate_host():
    app = FastAPI()
    app.add_middleware(LocalOnlyGuard)

    @app.post("/act")
    def act():
        return {"ok": True}

    client = TestClient(app)
    assert client.post("/act", headers={"Host": "127.0.0.1:8000", "Origin": "http://127.0.0.1:8000"}).status_code == 200
    assert client.post("/act", headers={"Host": "127.0.0.1:8000", "Origin": "http://localhost:8000"}).status_code == 200
    assert client.post("/act", headers={"Host": "127.0.0.1:8000", "Origin": "http://127.0.0.1:3000"}).status_code == 403


def test_body_size_limit_middleware_rejects_oversized_payload():
    app = FastAPI()
    app.add_middleware(BodySizeLimitMiddleware, max_bytes=32)

    @app.post("/echo")
    def echo():
        return {"ok": True}

    client = TestClient(app)
    assert client.post("/echo", content=b"x" * 16).status_code == 200
    assert client.post("/echo", content=b"x" * 64).status_code == 413


def test_docs_disabled_when_api_token_is_set(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(api_app_mod, "API_TOKEN", "x" * 32)
    monkeypatch.setattr(api_app_mod, "ENABLE_DOCS", False)
    app = api_app_mod.create_app(Container())
    assert app.docs_url is None
    assert app.openapi_url is None


def test_zip_meta_capped_and_validates_proxy(tmp_path, monkeypatch):
    bad_proxy_zip = tmp_path / "bad_proxy.zip"
    with zipfile.ZipFile(bad_proxy_zip, "w") as zf:
        zf.writestr("profile.json", json.dumps({"name": "p1", "os_type": "windows", "proxy": "not a proxy"}))
    ok, msg = transfer_mod.import_from_zip(str(bad_proxy_zip), str(tmp_path / "data"))
    assert ok is False
    assert "Invalid proxy" in str(msg)

    big_meta_zip = tmp_path / "big_meta.zip"
    with zipfile.ZipFile(big_meta_zip, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("profile.json", json.dumps({"name": "p2", "pad": "A" * 4096}))
    monkeypatch.setattr(transfer_mod, "MAX_META_BYTES", 256)
    assert transfer_mod.read_profile_meta(str(big_meta_zip)) is None
    ok, msg = transfer_mod.import_from_zip(str(big_meta_zip), str(tmp_path / "data"))
    assert ok is False
    assert "too large" in str(msg)


def test_private_proxy_ssrf_guard(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(app_config, "BLOCK_PRIVATE_PROXY", True)
    client = TestClient(api_app_mod.create_app(Container()), base_url="http://127.0.0.1")
    r = client.post("/api/v1/proxy/check", json={"proxy": "http://127.0.0.1:8080"})
    assert r.status_code == 400
    assert "Private or loopback" in r.json()["detail"]


def test_proxy_bridge_strict_guard_fails_closed():
    class FailingGuard(PeerGuard):
        def self_test(self, host: str = "127.0.0.1") -> str | None:
            return "psutil unavailable"

    async def run():
        bridge = ProxyBridge(
            Upstream.parse("http://127.0.0.1:9"),
            guard=FailingGuard(),
            strict_guard=True,
        )
        with pytest.raises(RuntimeError, match="strict mode"):
            await bridge.start()

    asyncio.run(run())


# ---------------------------------------------------------------------------
# Package C2 — Stability, Concurrency, Lifecycle & Observability
# ---------------------------------------------------------------------------


def test_launcher_case_insensitive_keys_and_max_concurrent_browsers(monkeypatch):
    class AliveProc:
        pid = 12345

        def poll(self):
            return None

    monkeypatch.setattr(launcher_mod, "spawn_browser", lambda p: AliveProc())
    monkeypatch.setattr(launcher_mod, "wait_for_exit", lambda *a: None)
    monkeypatch.setattr(launcher_mod, "register_runner", lambda *a, **k: None)
    monkeypatch.setattr(launcher_mod, "unregister_runner", lambda *a, **k: None)
    monkeypatch.setattr(app_config, "MAX_CONCURRENT_BROWSERS", 1)

    bl = BrowserLauncher()
    monkeypatch.setattr(bl, "_monitor_process", lambda *a: None)
    try:
        assert bl.start_thread(Profile(name="Alice"), lambda m: None) is True
        assert bl.is_running("alice") is True
        assert bl.is_running("ALICE") is True
        assert bl.running_profile_names() == {"Alice"}
        with pytest.raises(ProfileBusyError), bl.exclusive("alice"):
            pass
        with pytest.raises(TooManyBrowsersError):
            bl.start_thread(Profile(name="Bob"), lambda m: None)
    finally:
        bl._active_sessions.clear()


def test_stop_profile_settles_pending_launch_and_holds_busy(monkeypatch):
    class AliveProc:
        pid = 99999

        def poll(self):
            return None

    monkeypatch.setattr(launcher_mod, "spawn_browser", lambda p: AliveProc())
    monkeypatch.setattr(launcher_mod, "wait_for_exit", lambda *a: None)
    monkeypatch.setattr(launcher_mod, "register_runner", lambda *a, **k: None)
    monkeypatch.setattr(launcher_mod, "unregister_runner", lambda *a, **k: None)

    busy_during_terminate: list[bool] = []
    bl = BrowserLauncher()
    monkeypatch.setattr(bl, "_monitor_process", lambda *a: None)

    def fake_terminate(proc, name, timeout=5, graceful_requested=False):
        busy_during_terminate.append("alice" in bl._busy)

    monkeypatch.setattr(launcher_mod, "terminate", fake_terminate)
    bl.start_thread(Profile(name="Alice"), lambda m: None)
    assert bl.stop_profile("Alice") is True
    assert busy_during_terminate == [True]
    assert "alice" not in bl._busy
    ok, err = bl.wait_for_launch("Alice", timeout=0.1)
    assert ok is False and err == "Browser stopped"


def test_health_and_browser_status_enriched(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    container = Container()
    client = TestClient(api_app_mod.create_app(container), base_url="http://127.0.0.1")
    h = client.get("/api/v1/health").json()
    assert h["success"] is True
    assert "uptime_seconds" in h
    assert h["profile_count"] == 0
    assert h["running_browsers"] == 0

    assert client.post("/api/v1/profiles", json={"name": "alpha"}).status_code == 201
    st = client.get("/api/v1/browser/alpha/status").json()
    assert st == {
        "name": "alpha",
        "is_running": False,
        "control_ready": False,
        "pid": None,
        "engine": "camoufox",
    }


def test_runner_registry_roundtrip(tmp_path):
    registry_mod.register_runner(str(tmp_path), "Demo", os.getpid(), "chrome")
    reg_file = tmp_path / ".runners.json"
    assert reg_file.is_file()
    data = json.loads(reg_file.read_text(encoding="utf-8"))
    assert data["demo"]["pid"] == os.getpid()
    registry_mod.unregister_runner(str(tmp_path), "Demo", os.getpid())
    data = json.loads(reg_file.read_text(encoding="utf-8"))
    assert "demo" not in data


def test_chrome_fingerprint_summary_reports_screen(tmp_path):
    p = personas.generate("macos", seed=42)
    personas.save(tmp_path, p)
    s = fp_mod.summary(str(tmp_path))
    assert s is not None
    assert s["screen"] == f"{p.screen_width}x{p.screen_height}"


# ---------------------------------------------------------------------------
# Package A1 & A2 — Antidetect & Fingerprint
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("locale", ["zh-Hant-TW", "zh-Hans-CN", "es-419", "sr-Latn-RS"])
def test_chrome_persona_accepts_bcp47_locales(locale):
    p = personas.Persona(seed=10, platform="windows", platform_version="15.0.0", locale=locale)
    assert p.locale == locale


def test_accept_languages_preserves_script_subtag():
    assert personas.accept_languages("zh-Hant-TW") == "zh-Hant-TW,zh-Hant,zh,en-US,en"
    assert personas.accept_languages("es-419") == "es-419,es,en-US,en"


def test_windows_and_linux_varied_screens_and_win11_taskbar():
    p_win11 = personas.generate("windows", seed=12, vary_screen=True)
    assert p_win11.display is not None
    expected_tb = 48 if int(p_win11.platform_version.split(".")[0]) >= 15 else 40
    assert p_win11.display.bottom_inset == expected_tb
    args = chrome_engine_mod.build_args(p_win11, headless=True, host="windows")
    assert any(f"workAreaBottom={int(round(expected_tb * p_win11.display.scale))}" in a for a in args)

    p_linux = personas.generate("linux", seed=12, vary_screen=True)
    assert p_linux.display is not None
    assert p_linux.display.top_inset == personas.LINUX_PANEL


def test_probe_checks_high_entropy_platform_version_header():
    p = personas.Persona(seed=1, platform="windows", platform_version="19.0.0", hardware_concurrency=8)
    fp = {
        "main": {
            "userAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/148.0.0.0",
            "platform": "Win32",
            "hardwareConcurrency": 8,
            "language": "en-US",
            "languages": ["en-US", "en"],
            "timezone": "UTC",
            "webdriver": False,
        },
        "worker": {
            "userAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/148.0.0.0",
            "platform": "Win32",
            "hardwareConcurrency": 8,
            "language": "en-US",
            "languages": ["en-US", "en"],
            "timezone": "UTC",
            "webdriver": False,
        },
        "iframe": {
            "userAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/148.0.0.0",
            "platform": "Win32",
            "hardwareConcurrency": 8,
            "language": "en-US",
            "languages": ["en-US", "en"],
            "timezone": "UTC",
            "webdriver": False,
        },
        "serviceWorker": {
            "userAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/148.0.0.0",
            "platform": "Win32",
            "hardwareConcurrency": 8,
            "language": "en-US",
            "languages": ["en-US", "en"],
            "timezone": "UTC",
            "webdriver": False,
        },
        "sharedWorker": {
            "userAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/148.0.0.0",
            "platform": "Win32",
            "hardwareConcurrency": 8,
            "language": "en-US",
            "languages": ["en-US", "en"],
            "timezone": "UTC",
            "webdriver": False,
        },
        "uaData": {
            "platform": "Windows",
            "platformVersion": "19.0.0",
            "brands": [{"brand": "Google Chrome", "version": "148"}],
            "bitness": "64",
            "architecture": "x86",
        },
        "headers": {
            "user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/148.0.0.0",
            "sec-ch-ua-platform": '"Windows"',
            "sec-ch-ua": '"Google Chrome";v="148"',
            "sec-ch-ua-platform-version": '"10.0.0"',  # mismatch!
        },
        "webgl": {"renderer": "ANGLE (Intel, Intel(R) UHD Graphics Direct3D11)"},
        "cdpDetected": False,
        "webrtcCandidates": [],
        "screen": {"width": 1920, "height": 1080, "availHeight": 1032, "dpr": 1},
        "window": {"innerWidth": 1920, "innerHeight": 1000},
        "scrollbarWidth": 15,
    }
    issues = probe_mod.check(p, fp)
    assert any(i.code == "header_platform_version" and i.severity == "error" for i in issues)


# ---------------------------------------------------------------------------
# Package B1 & B2 — PageController, Contract Fixes & MCP Parity
# ---------------------------------------------------------------------------


class ExtendedFakePage:
    def __init__(self, url="https://example.test/"):
        self.url = url
        self.closed = False
        self._listeners: dict[str, list] = {}
        self.wait_load_calls: list[tuple[str, int]] = []
        self.goto_calls: list[dict] = []
        self.wait_for_calls: list[dict] = []
        self.frames = []
        self.main_frame = self
        self.name = ""
        self._storage: dict[str, dict[str, str]] = {"localStorage": {}, "sessionStorage": {}}
        self.mouse_moves: list[tuple[float, float]] = []
        self.mouse = type(
            "M",
            (),
            {
                "move": self._move,
                "click": self._mouse_click,
                "wheel": self._wheel,
            },
        )()
        self.keyboard = type("K", (), {"type": self._kb_type, "press": self._kb_press})()

    def is_closed(self):
        return self.closed

    def on(self, event, handler):
        self._listeners.setdefault(event, []).append(handler)

    async def title(self):
        return "Example"

    async def bring_to_front(self):
        pass

    async def close(self):
        self.closed = True

    async def _move(self, x, y, steps=1):
        self.mouse_moves.append((x, y))

    async def _mouse_click(self, x, y, **kw):
        self.mouse_moves.append((x, y))

    async def _wheel(self, dx, dy):
        pass

    async def _kb_type(self, ch):
        pass

    async def _kb_press(self, key):
        pass

    async def goto(self, url, **kwargs):
        self.url = url
        self.goto_calls.append({"url": url, **kwargs})
        return type("Resp", (), {"status": 200, "headers": {"Content-Type": "text/html"}})()

    async def wait_for_load_state(self, state="load", timeout=30_000):
        self.wait_load_calls.append((state, timeout))

    async def evaluate(self, script, arg=None):
        if isinstance(arg, list) and arg[0] in self._storage:
            store = self._storage[arg[0]]
            if isinstance(arg[1], dict):
                store.update(arg[1])
                return None
            if arg[1]:
                return {k: store[k] for k in arg[1] if k in store}
            return dict(store)
        if isinstance(arg, str) and arg in self._storage:
            self._storage[arg].clear()
            return None
        return None

    def locator(self, selector):
        page = self

        class Loc:
            @property
            def first(self_inner):
                return self_inner

            def nth(self_inner, i):
                return self_inner

            async def count(self_inner):
                return 2

            async def wait_for(self_inner, **kwargs):
                page.wait_for_calls.append({"selector": selector, **kwargs})

            async def inner_text(self_inner, **kwargs):
                return "visible"

            async def text_content(self_inner, **kwargs):
                return "hidden-and-visible"

            async def inner_html(self_inner, **kwargs):
                return "<b>bold</b>"

            async def is_visible(self_inner):
                return True

            async def is_enabled(self_inner, **kwargs):
                return True

            async def is_checked(self_inner, **kwargs):
                return False

            async def input_value(self_inner, **kwargs):
                return "val"

            async def bounding_box(self_inner, **kwargs):
                return {"x": 10, "y": 20, "width": 100, "height": 40}

            async def select_option(self_inner, **kwargs):
                return [kwargs.get("value") or kwargs.get("label") or "opt"]

            async def check(self_inner, **kwargs):
                pass

            async def uncheck(self_inner, **kwargs):
                pass

        return Loc()


class ExtendedFakeContext:
    def __init__(self):
        self.pages = [ExtendedFakePage("https://p0.test/"), ExtendedFakePage("https://p1.test/")]
        self.cleared_cookies = False
        self.init_scripts: list[str] = []
        self.routed = False

    def on(self, event, handler):
        pass

    async def clear_cookies(self):
        self.cleared_cookies = True

    async def add_init_script(self, script):
        self.init_scripts.append(script)

    async def route(self, pattern, handler):
        self.routed = True

    async def unroute(self, pattern, handler=None):
        self.routed = False


def test_crawler_platform_contract_fixes():
    ctx = ExtendedFakeContext()
    c = PageController(ctx)
    page = ctx.pages[-1]

    nav = asyncio.run(c.dispatch("navigate", {"url": "https://a.test/", "wait_until": "networkidle", "timeout": 45_000}))
    assert nav["status"] == 200
    assert nav["headers"]["content-type"] == "text/html"
    assert page.goto_calls[-1]["timeout"] == 45_000

    asyncio.run(c.dispatch("wait_for", {"selector": "#ok", "state": "attached", "timeout": 5_000}))
    assert page.wait_for_calls[-1]["state"] == "attached"

    asyncio.run(c.dispatch("wait_load", {"state": "networkidle", "timeout": 12_000}))
    assert page.wait_load_calls[-1] == ("networkidle", 12_000)

    t_content = asyncio.run(c.dispatch("text", {"selector": "#x", "use_text_content": True}))
    assert t_content["text"] == "hidden-and-visible"
    t_html = asyncio.run(c.dispatch("text", {"selector": "#x", "html": True}))
    assert t_html["text"] == "<b>bold</b>"


def test_elements_non_mutating_mode_and_tab_frame_reset():
    ctx = ExtendedFakeContext()
    c = PageController(ctx)
    c._frame = object()
    asyncio.run(c.dispatch("tab_select", {"index": 0}))
    assert c._frame is None

    res = asyncio.run(c.dispatch("elements", {"selector": ".card", "mark": False}))
    assert res["returned"] == 2
    assert res["elements"][0]["selector"] == ".card >> nth=0"


def test_b2_storage_route_network_console_and_primitives():
    ctx = ExtendedFakeContext()
    c = PageController(ctx)

    assert asyncio.run(c.dispatch("cookies_clear", {})) == {"cleared": True}
    assert ctx.cleared_cookies is True

    asyncio.run(c.dispatch("storage_set", {"items": {"k": "v"}}))
    got = asyncio.run(c.dispatch("storage_get", {}))
    assert got["items"] == {"k": "v"}
    asyncio.run(c.dispatch("storage_clear", {}))
    assert asyncio.run(c.dispatch("storage_get", {}))["items"] == {}

    asyncio.run(c.dispatch("add_init_script", {"script": "window.__x = 1;"}))
    assert ctx.init_scripts == ["window.__x = 1;"]

    blk = asyncio.run(c.dispatch("route_block", {"resource_types": ["image", "font"]}))
    assert blk["active"] is True and ctx.routed is True
    asyncio.run(c.dispatch("route_clear", {}))
    assert ctx.routed is False

    asyncio.run(c.dispatch("network_capture", {"enable": True}))
    c._on_response(type("R", (), {"url": "https://api.test/v1", "status": 429, "headers": {"content-type": "application/json"}, "request": type("Req", (), {"method": "GET", "resource_type": "fetch"})()})())
    logs = asyncio.run(c.dispatch("network_logs", {"status": 429}))
    assert logs["count"] == 1 and logs["logs"][0]["url"] == "https://api.test/v1"

    st = asyncio.run(c.dispatch("element_state", {"selector": "#btn"}))
    assert st["count"] == 2 and st["visible"] is True and st["value"] == "val"

    sel = asyncio.run(c.dispatch("select_option", {"selector": "select", "value": "vn"}))
    assert sel["selected"] == ["vn"]


def test_humanize_mouse_move_uses_multiple_steps():
    ctx = ExtendedFakeContext()
    c = PageController(ctx)
    page = ctx.pages[-1]
    asyncio.run(c.dispatch("mouse_move", {"x": 400, "y": 300, "humanize": True}))
    assert len(page.mouse_moves) >= 6
    assert page.mouse_moves[-1] == pytest.approx((400, 300))


def test_error_classification():
    assert control_mod._classify_error(TimeoutError("Timeout 10000ms exceeded")) == "TIMEOUT"
    assert control_mod._classify_error(RuntimeError("Target page, context or browser has been closed")) == "TARGET_CLOSED"
    assert control_mod._classify_error(RuntimeError("strict mode violation: 3 elements")) == "STRICT_MODE"
    assert control_mod._classify_error(RuntimeError("net::ERR_PROXY_CONNECTION_FAILED")) == "NETWORK_ERROR"


def test_mcp_server_has_full_parity_and_excludes_delete_profile():
    from src.mcp_server.server import mcp

    names = {t.name for t in asyncio.run(mcp.list_tools())}
    expected = {
        "browser_status",
        "geo_check",
        "browser_forward",
        "browser_reload",
        "browser_hover",
        "browser_scroll",
        "browser_attribute",
        "browser_elements",
        "browser_element_state",
        "browser_select_option",
        "browser_set_checked",
        "browser_drag_drop",
        "browser_wait_url",
        "browser_wait_popup",
        "browser_frames",
        "browser_switch_frame",
        "browser_handle_dialog",
        "browser_cookies_get",
        "browser_cookies_set",
        "browser_cookies_clear",
        "browser_storage_get",
        "browser_storage_set",
        "browser_storage_clear",
        "browser_console_logs",
        "browser_add_init_script",
        "browser_route_block",
        "browser_route_clear",
        "browser_network_capture",
        "browser_network_logs",
        "browser_wait_response",
        "browser_fetch",
        "browser_upload",
        "browser_emulate",
        "browser_network_toggle",
        "browser_window_state",
        "browser_zoom",
        "browser_wait_load",
    }
    assert expected <= names
    assert "delete_profile" not in names
