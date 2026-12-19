"""FoxProfile runner for the Chrome engine.

Same command line and stdout protocol as src/services/browser/runner.py, so
BrowserLauncher can start a Chrome profile exactly like a Camoufox one:

    python -m chrome_engine.runner <name> <proxy> <os> [timezone] [locale]

prints CONTROL:<port>:<token>, then BROWSER_STARTED, and BROWSER_CLOSED when
the last tab closes (or LAUNCH_FAILED: ...). The page-control server, tab
restore and tab snapshots are FoxProfile's own, shared with Camoufox.
"""

from __future__ import annotations

import asyncio
import os
import signal
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from chrome_engine import fetch
from chrome_engine import persona as personas
from chrome_engine.engine import ChromeEngine
from src.core.config import DATA_DIR, HEADLESS, RESTORE_TABS
from src.services.browser import control, session
from src.services.browser import display as xvfb
from src.services.browser.runner import restore_tabs, snapshot_tabs

_shutdown = asyncio.Event()


def _say(message: str) -> None:
    try:
        print(message, flush=True)
    except UnicodeEncodeError:
        sys.stdout.buffer.write((message + "\n").encode("utf-8", errors="replace"))
        sys.stdout.flush()


def _compact(exc: BaseException, limit: int = 220) -> str:
    text = " ".join(str(exc).split())
    text = text.split("Call log:", 1)[0].strip()
    return text[:limit] + ("..." if len(text) > limit else "")


def _install_progress() -> fetch.Progress:
    """Report download progress every 10% (the launcher shows these lines in the log)."""
    last = -1

    def report(done: int, total: int) -> None:
        nonlocal last
        pct = done * 100 // total if total else 0
        if pct // 10 != last // 10:
            last = pct
            _say(f"Downloading Chrome engine: {pct}% ({done / 1e6:.0f}/{total / 1e6:.0f} MB)")

    return report


async def ensure_installed() -> None:
    """Download the pinned browser build on first use."""
    if fetch.installed_executable():
        return
    _say("Chrome engine is not installed yet; downloading it once...")
    await asyncio.to_thread(fetch.install, progress=_install_progress())
    _say("Chrome engine installed")


def _headless() -> bool:
    return HEADLESS is True


def _use_virtual_display() -> bool:
    return HEADLESS == "virtual" and sys.platform.startswith("linux")


def _maybe_vary_screen_persona(profile_dir: str, os_type: str, timezone: str, locale: str) -> personas.Persona | None:
    if os.getenv("FOXPROFILE_VARY_HEADLESS_SCREEN", "").strip().lower() not in ("1", "true", "yes"):
        return None
    if os_type == "macos":
        return None
    p = personas.load_or_create(profile_dir, os_type, timezone=timezone, locale=locale)
    if p.screen_width is None:
        from dataclasses import replace as _replace

        d = (
            personas.windows_display(p.seed, p.platform_version)
            if os_type == "windows"
            else personas.linux_display(p.seed)
        )
        p = _replace(
            p,
            screen_width=d.width,
            screen_height=d.height,
            screen_top_inset=d.top_inset,
            screen_bottom_inset=d.bottom_inset,
            device_scale_factor=d.scale,
        )
        personas.save(profile_dir, p)
    return p


async def run_browser(
    profile_name: str,
    proxy_str: str,
    os_type: str,
    timezone: str = "",
    locale: str = "",
) -> int:
    if not proxy_str or proxy_str == "None":
        proxy_str = os.environ.pop("FOXPROFILE_LAUNCH_PROXY", "") or proxy_str
    profile_dir = os.path.join(os.getcwd(), DATA_DIR, profile_name)
    proxy = proxy_str if proxy_str and proxy_str != "None" else None

    virtual_display = None
    headless_flag = _headless()
    if HEADLESS == "virtual":
        if _use_virtual_display():
            try:
                from camoufox.virtdisplay import VirtualDisplay

                await asyncio.to_thread(xvfb.sweep_stale)
                virtual_display = VirtualDisplay()
                disp_id = virtual_display.get()
                xvfb.record(virtual_display.proc.pid, disp_id)
                os.environ["DISPLAY"] = disp_id
                headless_flag = False
            except Exception as e:
                _say(f"Warning: VirtualDisplay unavailable for Chrome ({e}); falling back to headless")
                headless_flag = True
        else:
            headless_flag = True

    varied_persona = _maybe_vary_screen_persona(profile_dir, os_type, timezone, locale)
    engine = ChromeEngine(
        profile_dir,
        platform=os_type,
        persona=varied_persona,
        proxy=proxy,
        headless=headless_flag,
        # "" keeps the timezone / locale following the proxy's exit IP.
        timezone=timezone,
        locale=locale,
    )
    _say(f"Starting Chrome engine for {profile_name}...")
    try:
        await ensure_installed()
        context = await engine.start()
    except asyncio.CancelledError:
        _say("LAUNCH_CANCELLED")
        await engine.stop()
        if virtual_display is not None:
            virtual_display.kill()
            xvfb.clear()
        return 1
    except Exception as e:
        _say(f"LAUNCH_FAILED: {type(e).__name__}: {_compact(e)}")
        await engine.stop()
        if virtual_display is not None:
            virtual_display.kill()
            xvfb.clear()
        return 1

    try:
        for warning in engine.warnings:
            _say(f"Warning: {warning}")
        if not context.pages:
            await context.new_page()
        if RESTORE_TABS:
            restored = await restore_tabs(context, session.load(profile_dir))
            if restored:
                _say(f"Restored {restored} tab(s)")

        close_event = asyncio.Event()

        def on_page_close(_page: object) -> None:
            if not [p for p in context.pages if not p.is_closed()]:
                close_event.set()

        def watch(page: object) -> None:
            page.on("close", on_page_close)

        for page in context.pages:
            watch(page)
        context.on("page", watch)
        context.on("close", lambda _: close_event.set())

        control_runner, port, token = await control.serve(context, on_shutdown=_shutdown.set)
        # CONTROL must precede BROWSER_STARTED (see the Camoufox runner).
        _say(f"CONTROL:{port}:{token}")
        _say("BROWSER_STARTED")

        snapshot_task = (
            asyncio.create_task(snapshot_tabs(context, profile_dir, close_event))
            if RESTORE_TABS
            else None
        )
        close_task = asyncio.create_task(close_event.wait())
        shutdown_task = asyncio.create_task(_shutdown.wait())
        done, pending = await asyncio.wait(
            [close_task, shutdown_task], return_when=asyncio.FIRST_COMPLETED
        )
        if close_task in done:
            _say("BROWSER_CLOSED")
        elif RESTORE_TABS:
            session.save(profile_dir, [p.url for p in context.pages if not p.is_closed()])
        if snapshot_task:
            snapshot_task.cancel()
        await control_runner.cleanup()
        for task in pending:
            task.cancel()
        await asyncio.gather(*pending, return_exceptions=True)
        return 0
    finally:
        await engine.stop()
        if virtual_display is not None:
            virtual_display.kill()
            xvfb.clear()


async def _async_main(argv: list[str]) -> int:
    loop = asyncio.get_running_loop()
    try:
        for sig in (signal.SIGTERM, signal.SIGINT):
            loop.add_signal_handler(sig, _shutdown.set)
    except NotImplementedError:
        pass
    return await run_browser(*argv[:5])


def main() -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    if len(sys.argv) < 4:
        _say("Usage: python -m chrome_engine.runner <name> <proxy> <os> [timezone] [locale]")
        return 1
    try:
        return asyncio.run(_async_main(sys.argv[1:]))
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
