"""Remote control of a running profile's pages.

runner.py starts `serve()` next to the browser. It listens on 127.0.0.1 on a
random port, requires a random per-launch token, and announces itself on
stdout as "CONTROL:<port>:<token>" so the launcher can forward API calls.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import math
import os
import random
import re
import secrets
import weakref
from collections import deque
from collections.abc import Callable
from typing import Any
from urllib.parse import unquote, urlparse

from aiohttp import web

from ...utils.security import validate_fs_path as _validate_fs_path_shared

ALLOWED_SCHEMES = ("http", "https", "about")
MAX_FULL_PAGE_HEIGHT = 16_384
MAX_TEXT = 40_000
TOKEN_HEADER = "X-Control-Token"
# Navigation-induced context destruction (never match "Target closed", which
# signals a crashed/closed tab or browser and must surface as an error).
_NAV_DESTROYED = re.compile(
    r"Execution context was destroyed|most likely because of a navigation|"
    r"Frame was detached|navigating frame was detached",
    re.I,
)
_BLOCKED_UPLOAD_BASENAMES = frozenset({".env", "profiles.json", "foxlogin.sqlite", "auto-aff.sqlite"})


def _safe_filename(suggested: str | None, default: str = "download.bin") -> str:
    """Strip directory traversal and control characters from a remote download filename."""
    raw = str(suggested or "").replace("\x00", "").replace("\\", "/")
    base = raw.rsplit("/", 1)[-1].strip()
    base = re.sub(r"[\x00-\x1f<>:\"|?*]", "_", base)
    if not base or base in (".", ".."):
        return default
    return base[:200]


def _validate_fs_path(raw_path: str, kind: str) -> str:
    """Normalize a local path, block sensitive files, and enforce FOXPROFILE_ALLOWED_FS_ROOTS."""
    try:
        return _validate_fs_path_shared(raw_path, kind)
    except ValueError as e:
        raise ControlError(str(e)) from e


class ControlError(Exception):
    pass


_SCHEME = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.-]*):(.*)$", re.S)


def _check_url(url: str) -> str:
    url = url.strip()
    # "%66ile:" or "java%73cript:" would miss _SCHEME and get https:// prepended;
    # decode a percent-encoded scheme and check it like any other.
    colon = url.find(":")
    slash = url.find("/")
    if colon != -1 and "%" in url[:colon] and (slash == -1 or colon < slash):
        decoded_scheme = unquote(url[:colon]).lower()
        if decoded_scheme not in ALLOWED_SCHEMES:
            raise ControlError(f"URL scheme '{decoded_scheme}' is not allowed")

    match = _SCHEME.match(url)
    # "localhost:8080/x" looks like a scheme but is host:port; bare hosts get https.
    if not match or re.match(r"\d+(/|$)", match.group(2)):
        url = "https://" + url
    try:
        parsed = urlparse(url)
        host = parsed.hostname
    except ValueError as e:  # e.g. an unclosed IPv6 bracket: "[::1"
        raise ControlError(f"Malformed URL: {e}") from e
    scheme = parsed.scheme.lower()
    if scheme in ("http", "https") and not host:
        # Older Python versions parse "https://[]" without raising.
        raise ControlError("Malformed URL: no host")
    if scheme not in ALLOWED_SCHEMES:
        # file:, view-source:, chrome: etc. would let a remote caller read
        # local files or browser internals through the snapshot.
        raise ControlError(f"URL scheme '{scheme}' is not allowed")
    if scheme == "about" and url.lower() != "about:blank":
        # about:config, about:logins etc. expose or change browser internals.
        raise ControlError("Only about:blank is allowed among about: pages")
    return url


def _truncate(text: str, limit: int) -> tuple[str, bool]:
    if len(text) <= limit:
        return text, False
    return text[:limit], True


def _classify_error(exc: Exception) -> str:
    """Map Playwright / runtime exceptions to a stable machine-readable error_code."""
    name = type(exc).__name__
    msg = str(exc)
    if name == "TimeoutError" or "Timeout " in msg or "timed out" in msg.lower():
        return "TIMEOUT"
    if (
        "Target closed" in msg
        or "Target page, context or browser has been closed" in msg
        or "Browser has been closed" in msg
    ):
        return "TARGET_CLOSED"
    if "strict mode violation" in msg.lower():
        return "STRICT_MODE"
    if _NAV_DESTROYED.search(msg):
        return "DETACHED_FRAME"
    if "net::ERR_" in msg or "NS_ERROR_" in msg:
        return "NETWORK_ERROR"
    return "PLAYWRIGHT_ERROR"


class PageController:
    """Executes control actions against a Playwright BrowserContext."""

    def __init__(self, context: Any) -> None:
        self._context = context
        self._current: Any = None
        self._frame: Any = None
        self._dialog_handler: Any = None
        self._dialog_page: Any = None
        self._dialog_policy: tuple[bool, str] | None = None
        self._action_lock = asyncio.Lock()
        self._last_mouse: tuple[float, float] = (0.0, 0.0)
        # Browser downloads (accept_downloads + downloads_path on launch).
        # Queue holds Playwright Download objects until wait_download claims them.
        self._download_queue: asyncio.Queue[Any] = asyncio.Queue(maxsize=100)
        # Downloads skipped by a pattern filter, still claimable by a later wait.
        self._held_downloads: list[Any] = []
        self._download_history: list[dict[str, Any]] = []
        self._watched_pages: weakref.WeakSet[Any] = weakref.WeakSet()
        self._bg_tasks: set[asyncio.Task[Any]] = set()
        self._route_handler: Any = None
        self._network_capture_enabled: bool = False
        self._network_logs: deque[dict[str, Any]] = deque(maxlen=200)
        self._console_logs: deque[dict[str, Any]] = deque(maxlen=200)
        for page in self._open_pages():
            self._watch_downloads(page)
        context.on("page", self._watch_downloads)

    def _watch_downloads(self, page: Any) -> None:
        """Attach download, console, and network listeners once per page."""
        try:
            if page in self._watched_pages:
                return
            self._watched_pages.add(page)
            page.on("download", self._on_download)
            page.on("console", self._on_console)
            page.on("pageerror", self._on_pageerror)
            page.on("response", self._on_response)
            if self._dialog_policy is not None:
                accept, prompt_text = self._dialog_policy
                self._attach_persistent_dialog(page, accept, prompt_text)
        except Exception:
            pass

    def _on_console(self, msg: Any) -> None:
        with contextlib.suppress(Exception):
            self._console_logs.append(
                {
                    "type": getattr(msg, "type", "log"),
                    "text": str(getattr(msg, "text", ""))[:1000],
                }
            )

    def _on_pageerror(self, err: Any) -> None:
        with contextlib.suppress(Exception):
            self._console_logs.append({"type": "pageerror", "text": str(err)[:1000]})

    def _on_response(self, response: Any) -> None:
        if not self._network_capture_enabled:
            return
        with contextlib.suppress(Exception):
            req = getattr(response, "request", None)
            headers = getattr(response, "headers", None)
            entry = {
                "url": getattr(response, "url", "") or "",
                "status": getattr(response, "status", 0),
                "method": getattr(req, "method", "") if req else "",
                "resource_type": getattr(req, "resource_type", "") if req else "",
                "content_type": (headers or {}).get("content-type", "") if isinstance(headers, dict) else "",
            }
            self._network_logs.append(entry)

    def _on_download(self, download: Any) -> None:
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return
        task = loop.create_task(self._enqueue_download(download))
        self._bg_tasks.add(task)
        task.add_done_callback(self._bg_tasks.discard)

    async def _enqueue_download(self, download: Any) -> None:
        """Wait until the download finishes (or fails), then queue it."""
        suggested = ""
        url = ""
        try:
            suggested = download.suggested_filename or ""
            url = download.url or ""
            failure = await download.failure()
            if failure:
                entry = {
                    "ok": False,
                    "error": str(failure),
                    "suggested_filename": suggested,
                    "url": url,
                }
                self._remember_download(entry)
                return
            # Keep the Download object so wait_download can still save_as().
            if self._download_queue.full():
                with contextlib.suppress(asyncio.QueueEmpty):
                    self._download_queue.get_nowait()
            await self._download_queue.put(download)
            path = None
            with contextlib.suppress(Exception):
                raw = await download.path()
                path = str(raw) if raw is not None else None
            self._remember_download(
                {
                    "ok": True,
                    "path": path,
                    "suggested_filename": suggested,
                    "url": url,
                }
            )
        except Exception as e:
            self._remember_download(
                {
                    "ok": False,
                    "error": f"{type(e).__name__}: {e}",
                    "suggested_filename": suggested,
                    "url": url,
                }
            )

    def _remember_download(self, entry: dict[str, Any]) -> None:
        self._download_history.append(entry)
        if len(self._download_history) > 50:
            self._download_history = self._download_history[-50:]

    # --- page selection ---------------------------------------------------

    def _open_pages(self) -> list[Any]:
        return [p for p in self._context.pages if not p.is_closed()]

    async def _page(self) -> Any:
        pages = self._open_pages()
        if self._current is not None and not self._current.is_closed():
            return self._current
        if pages:
            self._current = pages[-1]
            return self._current
        self._current = await self._context.new_page()
        return self._current

    async def _root(self) -> Any:
        """Page or switched frame for locator-based actions."""
        page = await self._page()
        if self._frame is not None:
            try:
                if self._frame.is_detached():
                    self._frame = None
                else:
                    return self._frame
            except Exception:
                self._frame = None
        return page

    async def _describe(self, page: Any) -> dict[str, Any]:
        title = ""
        try:
            title = await page.title()
        except Exception:
            title = ""
        return {"url": getattr(page, "url", "") or "", "title": title}

    # --- humanization helpers ---------------------------------------------

    async def _human_move(self, page: Any, target_x: float, target_y: float) -> None:
        """Move mouse along a slight cubic Bezier curve with natural acceleration."""
        sx, sy = self._last_mouse
        dist = math.hypot(target_x - sx, target_y - sy)
        if dist < 2:
            await page.mouse.move(target_x, target_y)
            self._last_mouse = (target_x, target_y)
            return
        steps = max(6, min(28, int(dist / 25)))
        spread = min(80.0, dist * 0.25)
        cx1 = sx + (target_x - sx) * 0.33 + random.uniform(-spread, spread)
        cy1 = sy + (target_y - sy) * 0.33 + random.uniform(-spread, spread)
        cx2 = sx + (target_x - sx) * 0.66 + random.uniform(-spread, spread)
        cy2 = sy + (target_y - sy) * 0.66 + random.uniform(-spread, spread)
        for i in range(1, steps + 1):
            t = i / steps
            u = 3 * t * t - 2 * t * t * t
            inv = 1.0 - u
            px = (
                inv**3 * sx
                + 3 * inv**2 * u * cx1
                + 3 * inv * u**2 * cx2
                + u**3 * target_x
            )
            py = (
                inv**3 * sy
                + 3 * inv**2 * u * cy1
                + 3 * inv * u**2 * cy2
                + u**3 * target_y
            )
            await page.mouse.move(px, py)
            await asyncio.sleep(random.uniform(0.004, 0.016))
        self._last_mouse = (target_x, target_y)

    # --- actions ----------------------------------------------------------

    async def navigate(
        self,
        url: str,
        wait_until: str = "load",
        timeout: int | None = None,
    ) -> dict[str, Any]:
        page = await self._page()
        kwargs: dict[str, Any] = {"wait_until": wait_until}
        if timeout is not None:
            kwargs["timeout"] = timeout
        resp = await page.goto(_check_url(url), **kwargs)
        self._frame = None
        info = await self._describe(page)
        if resp is not None:
            with contextlib.suppress(Exception):
                info["status"] = resp.status
                raw_headers = getattr(resp, "headers", None)
                if isinstance(raw_headers, dict):
                    info["headers"] = {k.lower(): v for k, v in raw_headers.items()}
        return info

    async def back(self, timeout: int | None = None) -> dict[str, Any]:
        page = await self._page()
        if timeout is not None:
            await page.go_back(timeout=timeout)
        else:
            await page.go_back()
        self._frame = None
        return await self._describe(page)

    async def forward(self, timeout: int | None = None) -> dict[str, Any]:
        page = await self._page()
        if timeout is not None:
            await page.go_forward(timeout=timeout)
        else:
            await page.go_forward()
        self._frame = None
        return await self._describe(page)

    async def reload(
        self,
        wait_until: str = "load",
        timeout: int | None = None,
    ) -> dict[str, Any]:
        page = await self._page()
        kwargs: dict[str, Any] = {"wait_until": wait_until}
        if timeout is not None:
            kwargs["timeout"] = timeout
        await page.reload(**kwargs)
        self._frame = None
        return await self._describe(page)

    async def snapshot(self, max_chars: int = MAX_TEXT, timeout: int | None = None) -> dict[str, Any]:
        """Accessibility tree of the page: roles, names and text, compact."""
        root = await self._root()
        if timeout is not None:
            aria = await root.locator("body").aria_snapshot(timeout=timeout)
        else:
            aria = await root.locator("body").aria_snapshot()
        aria, truncated = _truncate(aria, max_chars)
        return {**await self._describe(await self._page()), "snapshot": aria, "truncated": truncated}

    async def text(
        self,
        selector: str = "body",
        max_chars: int = MAX_TEXT,
        multiple: bool = False,
        use_text_content: bool = False,
        html: bool = False,
        timeout: int | None = None,
    ) -> dict[str, Any]:
        root = await self._root()
        loc = root.locator(selector)
        tkw: dict[str, Any] = {"timeout": timeout} if timeout is not None else {}

        async def _read(target: Any) -> str:
            if html:
                return (await target.inner_html(**tkw)) or ""
            if use_text_content:
                return (await target.text_content(**tkw)) or ""
            return (await target.inner_text(**tkw)) or ""

        if multiple:
            count = await loc.count()
            values: list[str] = []
            for index in range(min(count, 500)):
                content = await _read(loc.nth(index))
                content, _ = _truncate(content, max_chars)
                values.append(content)
            return {"texts": values, "text": values[0] if values else "", "count": len(values), "multiple": True}
        content = await _read(loc.first)
        content, truncated = _truncate(content, max_chars)
        return {"text": content, "truncated": truncated, "multiple": False}

    async def click(
        self,
        selector: str,
        timeout: int = 10_000,
        button: str = "left",
        click_count: int = 1,
        delay: int = 0,
        force: bool = False,
        humanize: bool = False,
    ) -> dict[str, Any]:
        root = await self._root()
        page = await self._page()
        btn = button if button in ("left", "right", "middle") else "left"
        count = max(1, min(int(click_count), 5))
        pause = max(0, min(int(delay), 5_000))
        loc = root.locator(selector).first
        if humanize and not force:
            with contextlib.suppress(Exception):
                await loc.scroll_into_view_if_needed(timeout=timeout)
                box = await loc.bounding_box(timeout=timeout)
                if box and box.get("width", 0) > 0 and box.get("height", 0) > 0:
                    tx = box["x"] + box["width"] * random.uniform(0.25, 0.75)
                    ty = box["y"] + box["height"] * random.uniform(0.25, 0.75)
                    await self._human_move(page, tx, ty)
                    await asyncio.sleep(random.uniform(0.03, 0.09))
                    hold = pause if pause > 0 else random.randint(45, 115)
                    await page.mouse.click(tx, ty, button=btn, click_count=count, delay=hold)
                    return await self._describe(page)
        await loc.click(
            timeout=timeout,
            button=btn,
            click_count=count,
            delay=pause,
            force=bool(force),
        )
        return await self._describe(page)

    async def type(
        self,
        selector: str,
        text: str,
        submit: bool = False,
        clear: bool = True,
        timeout: int = 10_000,
        delay: int = 0,
        humanize: bool = False,
    ) -> dict[str, Any]:
        root = await self._root()
        page = await self._page()
        field = root.locator(selector).first
        typing_delay = max(0, min(int(delay), 2_000))
        if humanize:
            await self.click(selector, timeout=timeout, humanize=True)
            if clear:
                await field.fill("", timeout=timeout)
            base_ms = typing_delay if typing_delay > 0 else 65
            for ch in text:
                await page.keyboard.type(ch)
                jitter = random.uniform(base_ms * 0.5, base_ms * 1.6) / 1000.0
                if ch in " .,!?\n":
                    jitter += random.uniform(0.02, 0.08)
                await asyncio.sleep(jitter)
        elif clear and typing_delay <= 0:
            await field.fill(text, timeout=timeout)
        else:
            if clear:
                await field.fill("", timeout=timeout)
            await field.press_sequentially(text, timeout=timeout, delay=typing_delay)
        if submit:
            if humanize:
                await asyncio.sleep(random.uniform(0.08, 0.22))
            await field.press("Enter")
        return await self._describe(page)

    async def press(
        self,
        key: str,
        selector: str | None = None,
        timeout: int | None = None,
    ) -> dict[str, Any]:
        page = await self._page()
        root = await self._root()
        if selector:
            if timeout is not None:
                await root.locator(selector).first.press(key, timeout=timeout)
            else:
                await root.locator(selector).first.press(key)
        else:
            await page.keyboard.press(key)
        return await self._describe(page)

    async def click_at(
        self,
        x: float,
        y: float,
        button: str = "left",
        click_count: int = 1,
        humanize: bool = False,
    ) -> dict[str, Any]:
        """Click viewport coordinates, as seen on a screenshot of the active tab."""
        page = await self._page()
        if humanize:
            await self._human_move(page, x, y)
            await asyncio.sleep(random.uniform(0.03, 0.08))
            await page.mouse.click(
                x,
                y,
                button=button if button in ("left", "right", "middle") else "left",
                click_count=max(1, min(int(click_count), 5)),
                delay=random.randint(45, 110),
            )
            return await self._describe(page)
        if button == "left" and click_count == 1:
            await page.mouse.click(x, y)
        else:
            await page.mouse.click(
                x,
                y,
                button=button if button in ("left", "right", "middle") else "left",
                click_count=max(1, min(int(click_count), 5)),
            )
        self._last_mouse = (x, y)
        return await self._describe(page)

    async def keyboard_type(self, text: str, humanize: bool = False) -> dict[str, Any]:
        """Type into whatever element has focus."""
        page = await self._page()
        if humanize and text:
            lines = text.replace("\r\n", "\n").split("\n")
            for idx, line in enumerate(lines):
                for ch in line:
                    await page.keyboard.type(ch)
                    await asyncio.sleep(random.uniform(0.035, 0.115))
                if idx < len(lines) - 1:
                    await page.keyboard.press("Shift+Enter")
                    await asyncio.sleep(random.uniform(0.05, 0.12))
            return await self._describe(page)
        if text and hasattr(page.keyboard, "insert_text"):
            pasted = False
            with contextlib.suppress(Exception):
                pasted = bool(
                    await page.evaluate(
                        """(rawText) => {
                            const el = document.activeElement;
                            if (!el || !el.isContentEditable) return false;
                            const cleanText = () => (el.innerText || el.textContent || '').replace(/[\\u200B-\\u200D\\uFEFF]/g, '');
                            const before = cleanText();
                            const dt = new DataTransfer();
                            dt.setData('text/plain', String(rawText));
                            const ev = new ClipboardEvent('paste', {
                                bubbles: true,
                                cancelable: true,
                                composed: true,
                                clipboardData: dt,
                            });
                            el.dispatchEvent(ev);
                            const after = cleanText();
                            return Boolean(ev.defaultPrevented) && (after !== before || !String(rawText).trim());
                        }""",
                        text,
                    )
                )
            if pasted:
                await asyncio.sleep(0.15)
                return await self._describe(page)
            lines = text.replace("\r\n", "\n").split("\n")
            for idx, line in enumerate(lines):
                if line:
                    await page.keyboard.insert_text(line)
                    await asyncio.sleep(0.04)
                if idx < len(lines) - 1:
                    await page.keyboard.press("Shift+Enter")
                    await asyncio.sleep(0.04)
            return await self._describe(page)
        await page.keyboard.type(text)
        return await self._describe(page)

    async def wait_for(
        self,
        selector: str,
        timeout: int = 15_000,
        state: str | None = None,
    ) -> dict[str, Any]:
        root = await self._root()
        kwargs: dict[str, Any] = {"timeout": timeout}
        if state in ("visible", "attached", "hidden", "detached"):
            kwargs["state"] = state
        await root.locator(selector).first.wait_for(**kwargs)
        return await self._describe(await self._page())

    async def hover(self, selector: str, timeout: int = 10_000) -> dict[str, Any]:
        root = await self._root()
        await root.locator(selector).first.hover(timeout=timeout)
        return await self._describe(await self._page())

    async def scroll(
        self,
        selector: str | None = None,
        delta_x: float = 0,
        delta_y: float = 0,
        x: float | None = None,
        y: float | None = None,
    ) -> dict[str, Any]:
        page = await self._page()
        if selector:
            root = await self._root()
            await root.locator(selector).first.scroll_into_view_if_needed()
        else:
            if x is not None and y is not None:
                await page.mouse.move(x, y)
            await page.mouse.wheel(delta_x, delta_y)
        return await self._describe(page)

    async def attribute(
        self,
        selector: str,
        name: str,
        timeout: int = 10_000,
        multiple: bool = False,
    ) -> dict[str, Any]:
        root = await self._root()
        loc = root.locator(selector)
        if multiple:
            count = await loc.count()
            values: list[str | None] = []
            for index in range(min(count, 500)):
                values.append(await loc.nth(index).get_attribute(name, timeout=timeout))
            return {"name": name, "values": values, "value": values[0] if values else None, "count": len(values), "multiple": True}
        value = await loc.first.get_attribute(name, timeout=timeout)
        return {"name": name, "value": value, "multiple": False}

    async def cookies_get(self, urls: list[str] | None = None) -> dict[str, Any]:
        if urls:
            cookies = await self._context.cookies(urls)
        else:
            cookies = await self._context.cookies()
        return {"cookies": cookies, "count": len(cookies)}

    async def cookies_set(self, cookies: list[dict[str, Any]]) -> dict[str, Any]:
        if not isinstance(cookies, list) or not cookies:
            raise ControlError("cookies must be a non-empty list")
        await self._context.add_cookies(cookies)
        return {"count": len(cookies)}

    async def switch_frame(
        self,
        selector: str | None = None,
        name: str | None = None,
        url: str | None = None,
    ) -> dict[str, Any]:
        page = await self._page()
        if not selector and not name and not url:
            self._frame = None
            return {**await self._describe(page), "frame": "main"}
        frame = None
        if selector:
            # Query self._root() so callers can descend into nested iframes.
            root = await self._root()
            handle = await root.locator(selector).first.element_handle()
            if handle is None:
                raise ControlError(f"Frame element not found: {selector}")
            frame = await handle.content_frame()
            if frame is None:
                raise ControlError(f"Element is not a frame: {selector}")
        else:
            frame = page.frame(name=name, url=url)
            if frame is None:
                raise ControlError("Frame not found")
        self._frame = frame
        return {"frame": "selected", "url": getattr(frame, "url", "") or ""}

    def _attach_persistent_dialog(self, page: Any, accept: bool, prompt_text: str) -> None:
        async def on_dialog(dialog: Any) -> None:
            with contextlib.suppress(Exception):
                if accept:
                    await dialog.accept(prompt_text or None)
                else:
                    await dialog.dismiss()

        page.on("dialog", on_dialog)

    async def handle_dialog(
        self,
        accept: bool = True,
        prompt_text: str = "",
        timeout: int = 0,
        persistent: bool = False,
    ) -> dict[str, Any]:
        """Arm a one-shot (or persistent) dialog handler, or wait for the next dialog if timeout > 0."""
        page = await self._page()
        if self._dialog_handler is not None:
            target_page = self._dialog_page or page
            with contextlib.suppress(Exception):
                target_page.remove_listener("dialog", self._dialog_handler)
            self._dialog_handler = None
            self._dialog_page = None

        if persistent:
            self._dialog_policy = (bool(accept), prompt_text)
            for p in self._open_pages():
                with contextlib.suppress(Exception):
                    self._attach_persistent_dialog(p, bool(accept), prompt_text)
            return {"armed": True, "accept": accept, "persistent": True, "mode": "persistent"}

        if timeout and timeout > 0:
            dialog = await page.wait_for_event("dialog", timeout=timeout)
            message = dialog.message
            dtype = dialog.type
            if accept:
                await dialog.accept(prompt_text or None)
            else:
                await dialog.dismiss()
            return {"accepted": accept, "message": message, "type": dtype, "mode": "wait"}

        async def on_dialog(dialog: Any) -> None:
            self._dialog_handler = None
            self._dialog_page = None
            if accept:
                await dialog.accept(prompt_text or None)
            else:
                await dialog.dismiss()

        page.once("dialog", on_dialog)
        self._dialog_handler = on_dialog
        self._dialog_page = page
        return {"armed": True, "accept": accept, "mode": "arm"}

    async def zoom(self, factor: float = 1.0) -> dict[str, Any]:
        if not (0.25 <= float(factor) <= 5.0):
            raise ControlError("zoom factor must be between 0.25 and 5")
        page = await self._page()
        await page.evaluate("(f) => { document.body.style.zoom = String(f); }", float(factor))
        return {**await self._describe(page), "zoom": float(factor)}

    async def mouse_move(
        self,
        x: float,
        y: float,
        steps: int = 1,
        humanize: bool = False,
    ) -> dict[str, Any]:
        page = await self._page()
        if humanize:
            await self._human_move(page, x, y)
        else:
            await page.mouse.move(x, y, steps=max(1, int(steps)))
            self._last_mouse = (x, y)
        return {**await self._describe(page), "x": x, "y": y}

    async def elements(
        self,
        selector: str,
        timeout: int = 10_000,
        max_count: int = 500,
        loop_id: str | None = None,
        reverse: bool = False,
        mark: bool = True,
    ) -> dict[str, Any]:
        """List matching elements and optionally tag them for live loop selectors.

        Pass ``mark=False`` to avoid mutating the page DOM with ``fox-loop`` attributes
        (returns Playwright ``>> nth=i`` selectors instead, undetectable by MutationObserver).
        """
        root = await self._root()
        loc = root.locator(selector)
        count = await loc.count()
        limit = max(0, min(int(max_count), 2000, count))
        order = list(range(limit))
        if reverse:
            order.reverse()
        safe_loop = re.sub(r"[^a-zA-Z0-9_-]", "", str(loop_id or "loop"))[:40] or "loop"
        items: list[dict[str, Any]] = []
        per_timeout = max(100, min(int(timeout), 5000))
        for seq, index in enumerate(order):
            el = loc.nth(index)
            tag = f"{safe_loop}--{seq}"
            if mark:
                try:
                    await el.evaluate("(node, value) => node.setAttribute('fox-loop', value)", tag)
                    css_selector = f'[fox-loop="{tag}"]'
                except Exception:
                    css_selector = f"{selector} >> nth={index}"
            else:
                css_selector = f"{selector} >> nth={index}"
            text = ""
            try:
                text = (await el.inner_text(timeout=per_timeout))[:500]
            except Exception:
                try:
                    text = (await el.text_content(timeout=per_timeout) or "")[:500]
                except Exception:
                    text = ""
            items.append(
                {
                    "index": index,
                    "text": text,
                    "selector": css_selector,
                    "loopTag": tag,
                }
            )
        return {
            "count": count,
            "elements": items,
            "returned": len(items),
            "loopId": safe_loop,
        }

    async def screenshot(
        self,
        full_page: bool = False,
        selector: str | None = None,
        timeout: int | None = None,
    ) -> dict[str, Any]:
        page = await self._page()
        skw: dict[str, Any] = {"type": "png"}
        if timeout is not None:
            skw["timeout"] = timeout
        if selector:
            root = await self._root()
            png = await root.locator(selector).first.screenshot(**skw)
            return {**await self._describe(page), "png_base64": base64.b64encode(png).decode()}
        if full_page:
            height = await page.evaluate("() => document.documentElement.scrollHeight")
            if height > MAX_FULL_PAGE_HEIGHT:
                raise ControlError(
                    f"Page is {height}px tall; full-page screenshots are limited to "
                    f"{MAX_FULL_PAGE_HEIGHT}px. Scroll and take viewport screenshots instead.",
                )
        png = await page.screenshot(full_page=full_page, **skw)
        return {**await self._describe(page), "png_base64": base64.b64encode(png).decode()}

    async def evaluate(self, script: str) -> dict[str, Any]:
        # Use selected frame when switch_frame is active (same as click/text).
        # Evaluating only on the top-level page misses applet iframe UI.
        #
        # Clicks that navigate (profile link, post thumb, "Xong") destroy the
        # page's JS context mid-evaluate. Treat that as soft success so flows
        # can continue with a follow-up wait/check step.
        root = await self._root()
        page = await self._page()
        try:
            return {"result": await root.evaluate(script)}
        except Exception as e:
            msg = str(e)
            if not _NAV_DESTROYED.search(msg):
                raise
            with contextlib.suppress(Exception):
                await page.wait_for_load_state("domcontentloaded", timeout=15_000)
            return {"result": "ok:navigated", "navigated": True}

    async def upload(
        self,
        selector: str,
        paths: list[str] | str,
        timeout: int = 15_000,
        click_selector: str | None = None,
    ) -> dict[str, Any]:
        """Set files on an <input type=file> (works on hidden inputs).

        If ``click_selector`` is set, click that control while waiting for a
        file chooser (Facebook Photo/video button), then set files on the chooser.
        """
        page = await self._page()
        root = await self._root()
        raw = paths if isinstance(paths, list) else [paths]
        cleaned: list[str] = []
        for item in raw:
            path = _validate_fs_path(str(item or ""), "upload")
            if not path or not os.path.isfile(path):
                raise ControlError(f"Upload file not found: {item}")
            cleaned.append(path)
        if not cleaned:
            raise ControlError("Upload requires at least one file path")

        mode = "input"
        if click_selector:
            mode = "chooser"
            async with page.expect_file_chooser(timeout=timeout) as chooser_info:
                await root.locator(click_selector).first.click(timeout=timeout)
            chooser = await chooser_info.value
            await chooser.set_files(cleaned)
        else:
            loc = root.locator(selector).first
            # File inputs are often display:none; wait for attached, not visible.
            await loc.wait_for(state="attached", timeout=timeout)
            await loc.set_input_files(cleaned, timeout=timeout)
        return {
            **(await self._describe(page)),
            "paths": cleaned,
            "count": len(cleaned),
            "mode": mode,
        }

    async def _finalize_download(
        self,
        download: Any,
        save_as: str | None = None,
    ) -> dict[str, Any]:
        suggested = _safe_filename(download.suggested_filename, "download.bin")
        url = download.url or ""
        failure = await download.failure()
        if failure:
            raise ControlError(f"Download failed: {failure}")
        if save_as and str(save_as).strip():
            raw_save = str(save_as).strip()
            dest = _validate_fs_path(raw_save.rstrip("/\\"), "download")
            # Directory marker, existing dir, or no file extension → use suggested name.
            looks_like_dir = (
                raw_save.endswith(("/", "\\"))
                or os.path.isdir(dest)
                or not os.path.splitext(dest)[1]
            )
            if looks_like_dir:
                os.makedirs(dest, exist_ok=True)
                dest = os.path.join(dest, suggested)
            else:
                parent = os.path.dirname(dest)
                if parent:
                    os.makedirs(parent, exist_ok=True)
            await download.save_as(dest)
            path = dest
        else:
            raw = await download.path()
            if not raw:
                raise ControlError("Download finished but no file path is available")
            path = str(raw)
        size = None
        with contextlib.suppress(OSError):
            size = os.path.getsize(path)
        return {
            "path": str(path),
            "suggested_filename": suggested,
            "url": url,
            "bytes": size,
        }

    async def _drain_extra_downloads(self, grace_ms: int = 400) -> int:
        """Drop sibling downloads from the same click burst (Google often fires 2)."""
        dropped = len(self._held_downloads)
        self._held_downloads.clear()

        def flush_queue() -> int:
            n = 0
            while True:
                try:
                    self._download_queue.get_nowait()
                    n += 1
                except asyncio.QueueEmpty:
                    return n

        dropped += flush_queue()
        if grace_ms > 0:
            await asyncio.sleep(grace_ms / 1000.0)
            dropped += flush_queue()
        return dropped

    async def wait_download(
        self,
        timeout: int = 120_000,
        save_as: str | None = None,
        pattern: str | None = None,
        click_selector: str | None = None,
        drain_extra: bool = False,
    ) -> dict[str, Any]:
        """Wait for a browser download and return its saved path.

        Pass ``drain_extra=True`` when a single click fires duplicate sibling downloads
        that should be discarded; by default (``False``) other queued downloads are kept
        so multi-file download workflows work cleanly.
        """
        page = await self._page()
        needle = (pattern or "").strip().lower() or None
        timeout = max(100, min(int(timeout or 120_000), 600_000))

        if click_selector:
            root = await self._root()
            async with page.expect_download(timeout=timeout) as download_info:
                await root.locator(click_selector).first.click(timeout=timeout)
            download = await download_info.value
            if needle and needle not in (download.suggested_filename or "").lower():
                raise ControlError(
                    f"Download filename {download.suggested_filename!r} "
                    f"does not match pattern {pattern!r}"
                )
            result = await self._finalize_download(download, save_as)
            # The page "download" listener may also queue this object; drop the duplicate.
            await asyncio.sleep(0.15)
            self._discard_queued_download(download)
            dropped = await self._drain_extra_downloads() if drain_extra else 0
            return {**(await self._describe(page)), **result, "dropped": dropped}

        self._prefer_queued_download(needle)

        deadline = asyncio.get_running_loop().time() + (timeout / 1000.0)
        while True:
            download = self._take_held_download(needle)
            if download is None:
                remaining = deadline - asyncio.get_running_loop().time()
                if remaining <= 0:
                    raise ControlError(
                        "Timed out waiting for a browser download"
                        + (f" matching {pattern!r}" if needle else "")
                    )
                try:
                    download = await asyncio.wait_for(
                        self._download_queue.get(),
                        timeout=remaining,
                    )
                except TimeoutError as e:
                    raise ControlError(
                        "Timed out waiting for a browser download"
                        + (f" matching {pattern!r}" if needle else "")
                    ) from e
                suggested = (download.suggested_filename or "").lower()
                if needle and needle not in suggested:
                    if len(self._held_downloads) < 100:
                        self._held_downloads.append(download)
                    continue
            result = await self._finalize_download(download, save_as)
            dropped = await self._drain_extra_downloads() if drain_extra else 0
            return {**(await self._describe(page)), **result, "dropped": dropped}

    def _take_held_download(self, needle: str | None) -> Any | None:
        if not self._held_downloads:
            return None
        if needle is None:
            return self._held_downloads.pop(0)
        for i, download in enumerate(self._held_downloads):
            suggested = (download.suggested_filename or "").lower()
            if needle in suggested:
                return self._held_downloads.pop(i)
        return None

    def _prefer_queued_download(self, needle: str | None) -> None:
        """If several downloads are already pending, surface the best match first."""
        pending: list[Any] = list(self._held_downloads)
        self._held_downloads.clear()
        while True:
            try:
                pending.append(self._download_queue.get_nowait())
            except asyncio.QueueEmpty:
                break
        if not pending:
            return

        def score(download: Any) -> tuple[int, int]:
            name = (download.suggested_filename or "").lower()
            if needle and needle not in name:
                return (0, 0)
            rank = 0
            if "1080" in name:
                rank += 3
            if name.endswith(".mp4"):
                rank += 2
            if name.endswith(".webm"):
                rank += 1
            return (1 if (needle is None or needle in name) else 0, rank)

        pending.sort(key=score, reverse=True)
        # Best candidate goes to held (claimed next); the rest stay held behind it
        # so _drain_extra_downloads can drop them after a successful claim.
        self._held_downloads.extend(pending)

    def _discard_queued_download(self, download: Any) -> None:
        """Remove ``download`` from the pending queue if the listener also queued it."""
        self._held_downloads = [d for d in self._held_downloads if d is not download]
        kept: list[Any] = []
        while True:
            try:
                item = self._download_queue.get_nowait()
            except asyncio.QueueEmpty:
                break
            if item is not download:
                kept.append(item)
        for item in kept:
            self._download_queue.put_nowait(item)

    async def downloads(self) -> dict[str, Any]:
        """Recent completed downloads observed in this browser session."""
        return {
            "downloads": list(self._download_history),
            "pending": self._download_queue.qsize() + len(self._held_downloads),
        }

    async def emulate(self, model: str = "iPhone 11") -> dict[str, Any]:
        """Emulate a named device preset (uses CDP metrics/touch/UA on Chromium, viewport fallback)."""
        presets = {
            "iPhone 11": {
                "width": 414,
                "height": 896,
                "is_mobile": True,
                "dpr": 2,
                "ua": (
                    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) "
                    "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1"
                ),
            },
            "iPhone 12": {
                "width": 390,
                "height": 844,
                "is_mobile": True,
                "dpr": 3,
                "ua": (
                    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) "
                    "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1"
                ),
            },
            "iPhone 14": {
                "width": 390,
                "height": 844,
                "is_mobile": True,
                "dpr": 3,
                "ua": (
                    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) "
                    "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1"
                ),
            },
            "Pixel 5": {
                "width": 393,
                "height": 851,
                "is_mobile": True,
                "dpr": 2.75,
                "ua": (
                    "Mozilla/5.0 (Linux; Android 14; Pixel 5) AppleWebKit/537.36 "
                    "(KHTML, like Gecko) Chrome/126.0.0.0 Mobile Safari/537.36"
                ),
            },
            "iPad": {
                "width": 768,
                "height": 1024,
                "is_mobile": True,
                "dpr": 2,
                "ua": (
                    "Mozilla/5.0 (iPad; CPU OS 17_4 like Mac OS X) "
                    "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1"
                ),
            },
            "Desktop 1280": {"width": 1280, "height": 720, "is_mobile": False, "dpr": 1, "ua": None},
            "Desktop 1920": {"width": 1920, "height": 1080, "is_mobile": False, "dpr": 1, "ua": None},
        }
        chosen_name = model if model in presets else "Desktop 1280"
        vp = presets[chosen_name]
        page = await self._page()
        cdp_applied = False
        if hasattr(self._context, "new_cdp_session"):
            with contextlib.suppress(Exception):
                cdp = await self._context.new_cdp_session(page)
                await cdp.send(
                    "Emulation.setDeviceMetricsOverride",
                    {
                        "width": vp["width"],
                        "height": vp["height"],
                        "deviceScaleFactor": vp["dpr"],
                        "mobile": vp["is_mobile"],
                    },
                )
                await cdp.send(
                    "Emulation.setTouchEmulationEnabled",
                    {"enabled": vp["is_mobile"]},
                )
                if vp["ua"]:
                    await cdp.send("Emulation.setUserAgentOverride", {"userAgent": vp["ua"]})
                with contextlib.suppress(Exception):
                    await cdp.detach()
                cdp_applied = True
        await page.set_viewport_size({"width": vp["width"], "height": vp["height"]})
        return {
            "model": chosen_name,
            "width": vp["width"],
            "height": vp["height"],
            "is_mobile": vp["is_mobile"],
            "device_scale_factor": vp["dpr"],
            "cdp": cdp_applied,
        }

    async def network_toggle(self, offline: bool = False) -> dict[str, Any]:
        await self._context.set_offline(bool(offline))
        return {"offline": bool(offline)}

    async def wait_load(
        self,
        wait_until: str = "load",
        timeout: int = 30_000,
        state: str | None = None,
    ) -> dict[str, Any]:
        page = await self._page()
        raw = state or wait_until
        target = raw if raw in ("load", "domcontentloaded", "networkidle") else "load"
        await page.wait_for_load_state(target, timeout=timeout)
        return await self._describe(page)

    async def window_state(self, state: str = "maximized") -> dict[str, Any]:
        """Set OS browser window state via CDP on Chromium, falling back to viewport sizing."""
        page = await self._page()
        mode = state if state in ("maximized", "minimized", "normal", "fullscreen") else "maximized"
        sizes = {
            "maximized": (1920, 1080),
            "fullscreen": (1920, 1080),
            "normal": (1280, 800),
            "minimized": (400, 300),
        }
        w, h = sizes[mode]
        cdp_applied = False
        if hasattr(self._context, "new_cdp_session"):
            with contextlib.suppress(Exception):
                cdp = await self._context.new_cdp_session(page)
                win = await cdp.send("Browser.getWindowForTarget")
                win_id = win.get("windowId")
                if win_id is not None:
                    bounds: dict[str, Any] = {"windowState": mode}
                    if mode == "normal":
                        bounds["width"] = w
                        bounds["height"] = h
                    await cdp.send("Browser.setWindowBounds", {"windowId": win_id, "bounds": bounds})
                    cdp_applied = True
                with contextlib.suppress(Exception):
                    await cdp.detach()
        if not cdp_applied:
            await page.set_viewport_size({"width": w, "height": h})
        return {"state": mode, "width": w, "height": h, "cdp": cdp_applied}

    # --- extended automation capabilities (Package B2) --------------------

    async def cookies_clear(self) -> dict[str, Any]:
        """Clear all cookies from the running browser context."""
        await self._context.clear_cookies()
        return {"cleared": True}

    async def storage_get(
        self,
        kind: str = "local",
        keys: list[str] | None = None,
    ) -> dict[str, Any]:
        """Read localStorage or sessionStorage from the active frame/page."""
        store = "sessionStorage" if kind == "session" else "localStorage"
        root = await self._root()
        items = await root.evaluate(
            """([storeName, filterKeys]) => {
                const s = window[storeName];
                if (!s) return {};
                const out = {};
                if (Array.isArray(filterKeys) && filterKeys.length > 0) {
                    for (const k of filterKeys) {
                        const v = s.getItem(String(k));
                        if (v !== null) out[String(k)] = v;
                    }
                    return out;
                }
                for (let i = 0; i < s.length; i++) {
                    const k = s.key(i);
                    if (k !== null) out[k] = s.getItem(k);
                }
                return out;
            }""",
            [store, keys],
        )
        return {"kind": "session" if kind == "session" else "local", "items": items or {}, "count": len(items or {})}

    async def storage_set(
        self,
        items: dict[str, str],
        kind: str = "local",
    ) -> dict[str, Any]:
        """Write key/value pairs to localStorage or sessionStorage."""
        if not isinstance(items, dict) or not items:
            raise ControlError("items must be a non-empty object")
        store = "sessionStorage" if kind == "session" else "localStorage"
        root = await self._root()
        await root.evaluate(
            """([storeName, entries]) => {
                const s = window[storeName];
                for (const [k, v] of Object.entries(entries)) {
                    s.setItem(String(k), String(v));
                }
            }""",
            [store, items],
        )
        return {"kind": "session" if kind == "session" else "local", "count": len(items)}

    async def storage_clear(self, kind: str = "local") -> dict[str, Any]:
        store = "sessionStorage" if kind == "session" else "localStorage"
        root = await self._root()
        await root.evaluate("(storeName) => { window[storeName].clear(); }", store)
        return {"kind": "session" if kind == "session" else "local", "cleared": True}

    async def frames(self) -> dict[str, Any]:
        """List all frames in the active tab."""
        page = await self._page()
        main_frame = getattr(page, "main_frame", None)
        all_frames = list(getattr(page, "frames", []) or [])
        return {
            "frames": [
                {
                    "index": i,
                    "name": getattr(f, "name", "") or "",
                    "url": getattr(f, "url", "") or "",
                    "is_main": f is main_frame,
                    "selected": f is self._frame,
                }
                for i, f in enumerate(all_frames)
            ],
            "count": len(all_frames),
        }

    async def console_logs(
        self,
        level: str | None = None,
        clear: bool = False,
        limit: int = 100,
    ) -> dict[str, Any]:
        logs = list(self._console_logs)
        if level:
            want = level.strip().lower()
            logs = [entry for entry in logs if str(entry.get("type", "")).lower() == want]
        cap = max(1, min(int(limit), 200))
        out = logs[-cap:]
        if clear:
            self._console_logs.clear()
        return {"logs": out, "count": len(out)}

    async def add_init_script(self, script: str) -> dict[str, Any]:
        """Install a script injected before page scripts on every subsequent navigation/tab."""
        if not script or not script.strip():
            raise ControlError("script must not be empty")
        await self._context.add_init_script(script)
        return {"installed": True, "length": len(script)}

    async def route_block(
        self,
        resource_types: list[str] | None = None,
        url_patterns: list[str] | None = None,
    ) -> dict[str, Any]:
        """Abort matching network requests across the context (saves proxy bandwidth)."""
        types_set = {t.strip().lower() for t in (resource_types or []) if t and t.strip()}
        patterns = [p.strip().lower() for p in (url_patterns or []) if p and p.strip()]
        if not types_set and not patterns:
            raise ControlError("Provide at least one resource_type or url_pattern to block")
        if self._route_handler is not None:
            with contextlib.suppress(Exception):
                await self._context.unroute("**/*", self._route_handler)
            self._route_handler = None

        async def _handler(route: Any) -> None:
            req = route.request
            rtype = (getattr(req, "resource_type", "") or "").lower()
            rurl = (getattr(req, "url", "") or "").lower()
            if (types_set and rtype in types_set) or any(p in rurl for p in patterns):
                await route.abort()
            else:
                await route.continue_()

        await self._context.route("**/*", _handler)
        self._route_handler = _handler
        return {
            "active": True,
            "resource_types": sorted(types_set),
            "url_patterns": patterns,
        }

    async def route_clear(self) -> dict[str, Any]:
        if self._route_handler is not None:
            with contextlib.suppress(Exception):
                await self._context.unroute("**/*", self._route_handler)
            self._route_handler = None
        return {"active": False}

    async def network_capture(
        self,
        enable: bool = True,
        clear: bool = False,
    ) -> dict[str, Any]:
        """Enable or disable ring-buffer HTTP response capture on all tabs."""
        self._network_capture_enabled = bool(enable)
        if clear:
            self._network_logs.clear()
        return {"enabled": self._network_capture_enabled, "buffered": len(self._network_logs)}

    async def network_logs(
        self,
        url_contains: str | None = None,
        status: int | None = None,
        clear: bool = False,
        limit: int = 100,
    ) -> dict[str, Any]:
        entries = list(self._network_logs)
        if url_contains:
            needle = url_contains.lower()
            entries = [e for e in entries if needle in (e.get("url") or "").lower()]
        if status is not None:
            entries = [e for e in entries if e.get("status") == int(status)]
        cap = max(1, min(int(limit), 200))
        out = entries[-cap:]
        if clear:
            self._network_logs.clear()
        return {"logs": out, "count": len(out), "enabled": self._network_capture_enabled}

    async def wait_response(
        self,
        url_pattern: str,
        status: int | None = None,
        timeout: int = 30_000,
        include_body: bool = False,
        max_body_chars: int = 50_000,
    ) -> dict[str, Any]:
        """Wait for an HTTP response matching `url_pattern` (substring or regex)."""
        page = await self._page()
        needle = url_pattern.strip()
        if not needle:
            raise ControlError("url_pattern must not be empty")

        def _pred(resp: Any) -> bool:
            u = getattr(resp, "url", "") or ""
            if needle not in u:
                try:
                    if not re.search(needle, u):
                        return False
                except re.error:
                    return False
            return status is None or getattr(resp, "status", None) == int(status)

        resp = await page.wait_for_response(_pred, timeout=timeout)
        headers = getattr(resp, "headers", None)
        out: dict[str, Any] = {
            "url": getattr(resp, "url", "") or "",
            "status": getattr(resp, "status", 0),
            "headers": {k.lower(): v for k, v in headers.items()} if isinstance(headers, dict) else {},
        }
        if include_body:
            try:
                raw_text = await resp.text()
                body, truncated = _truncate(raw_text, max(100, min(int(max_body_chars), 500_000)))
                out["body"] = body
                out["truncated"] = truncated
            except Exception as e:
                out["body_error"] = str(e)
        return out

    async def context_fetch(
        self,
        url: str,
        method: str = "GET",
        headers: dict[str, str] | None = None,
        body: str | None = None,
        timeout: int = 30_000,
        as_base64: bool = False,
        max_chars: int = 200_000,
    ) -> dict[str, Any]:
        """Make an HTTP request through the browser context (shares cookies & proxy, no CORS)."""
        checked = _check_url(url)
        req_api = getattr(self._context, "request", None)
        if req_api is None:
            raise ControlError("Browser context does not expose request API")
        kwargs: dict[str, Any] = {"method": method.upper(), "timeout": timeout}
        if headers:
            kwargs["headers"] = {str(k): str(v) for k, v in headers.items()}
        if body is not None:
            kwargs["data"] = body
        resp = await req_api.fetch(checked, **kwargs)
        resp_headers = getattr(resp, "headers", None)
        out: dict[str, Any] = {
            "url": getattr(resp, "url", checked),
            "status": getattr(resp, "status", 0),
            "ok": bool(getattr(resp, "ok", False)),
            "headers": {k.lower(): v for k, v in resp_headers.items()}
            if isinstance(resp_headers, dict)
            else {},
        }
        if as_base64:
            raw = await resp.body()
            if len(raw) > 10 * 1024 * 1024:
                raise ControlError("Response binary exceeds 10 MB cap")
            out["body_base64"] = base64.b64encode(raw).decode()
            out["bytes"] = len(raw)
        else:
            raw_text = await resp.text()
            text_val, truncated = _truncate(raw_text, max(100, min(int(max_chars), 1_000_000)))
            out["text"] = text_val
            out["truncated"] = truncated
        return out

    async def wait_popup(
        self,
        click_selector: str | None = None,
        timeout: int = 15_000,
        select: bool = True,
    ) -> dict[str, Any]:
        """Wait for a new tab/popup, optionally clicking `click_selector` to trigger it."""
        if click_selector:
            root = await self._root()
            async with self._context.expect_page(timeout=timeout) as page_info:
                await root.locator(click_selector).first.click(timeout=timeout)
            popup = await page_info.value
        else:
            popup = await self._context.wait_for_event("page", timeout=timeout)
        with contextlib.suppress(Exception):
            await popup.wait_for_load_state("domcontentloaded", timeout=min(timeout, 15_000))
        if select:
            self._current = popup
            self._frame = None
        pages = self._open_pages()
        idx = pages.index(popup) if popup in pages else len(pages) - 1
        return {**(await self._describe(popup)), "index": idx, "selected": select}

    async def select_option(
        self,
        selector: str,
        value: str | list[str] | None = None,
        label: str | list[str] | None = None,
        index: int | list[int] | None = None,
        timeout: int = 10_000,
    ) -> dict[str, Any]:
        root = await self._root()
        kwargs: dict[str, Any] = {"timeout": timeout}
        if value is not None:
            kwargs["value"] = value
        if label is not None:
            kwargs["label"] = label
        if index is not None:
            kwargs["index"] = index
        selected = await root.locator(selector).first.select_option(**kwargs)
        return {"selected": selected}

    async def set_checked(
        self,
        selector: str,
        checked: bool = True,
        timeout: int = 10_000,
        force: bool = False,
    ) -> dict[str, Any]:
        root = await self._root()
        loc = root.locator(selector).first
        if checked:
            await loc.check(timeout=timeout, force=bool(force))
        else:
            await loc.uncheck(timeout=timeout, force=bool(force))
        return {"checked": bool(checked)}

    async def drag_drop(
        self,
        source: str,
        target: str,
        timeout: int = 10_000,
    ) -> dict[str, Any]:
        root = await self._root()
        await root.drag_and_drop(source, target, timeout=timeout)
        return await self._describe(await self._page())

    async def wait_url(
        self,
        pattern: str,
        timeout: int = 15_000,
    ) -> dict[str, Any]:
        page = await self._page()
        await page.wait_for_url(pattern, timeout=timeout)
        return await self._describe(page)

    async def element_state(
        self,
        selector: str,
        timeout: int = 5_000,
    ) -> dict[str, Any]:
        """Inspect count, visibility, enabled, checked, input value, and bounding box."""
        root = await self._root()
        loc = root.locator(selector)
        count = await loc.count()
        if count == 0:
            return {
                "count": 0,
                "visible": False,
                "enabled": False,
                "checked": None,
                "value": None,
                "bounding_box": None,
            }
        first = loc.first
        visible = False
        enabled = False
        checked: bool | None = None
        value: str | None = None
        box: dict[str, Any] | None = None
        with contextlib.suppress(Exception):
            visible = await first.is_visible()
        with contextlib.suppress(Exception):
            enabled = await first.is_enabled(timeout=timeout)
        with contextlib.suppress(Exception):
            checked = await first.is_checked(timeout=min(timeout, 1000))
        with contextlib.suppress(Exception):
            value = await first.input_value(timeout=min(timeout, 1000))
        with contextlib.suppress(Exception):
            box = await first.bounding_box(timeout=min(timeout, 1000))
        return {
            "count": count,
            "visible": visible,
            "enabled": enabled,
            "checked": checked,
            "value": value,
            "bounding_box": box,
        }

    async def tabs(self) -> dict[str, Any]:
        current = await self._page()
        pages = self._open_pages()
        result_tabs: list[dict[str, Any]] = []
        for i, p in enumerate(pages):
            try:
                title = await p.title()
            except Exception:
                title = ""
            result_tabs.append(
                {"index": i, "url": getattr(p, "url", "") or "", "title": title, "active": p is current}
            )
        return {"tabs": result_tabs}

    async def tab_new(
        self,
        url: str | None = None,
        wait_until: str = "load",
        active: bool = True,
        timeout: int | None = None,
    ) -> dict[str, Any]:
        page = await self._context.new_page()
        if active:
            self._current = page
            self._frame = None
        if url:
            kwargs: dict[str, Any] = {"wait_until": wait_until}
            if timeout is not None:
                kwargs["timeout"] = timeout
            await page.goto(_check_url(url), **kwargs)
        return await self.tabs()

    async def tab_select(self, index: int) -> dict[str, Any]:
        pages = self._open_pages()
        if not 0 <= index < len(pages):
            raise ControlError(f"No tab at index {index}")
        self._current = pages[index]
        self._frame = None
        await self._current.bring_to_front()
        return await self.tabs()

    async def tab_close(self, index: int) -> dict[str, Any]:
        pages = self._open_pages()
        if not 0 <= index < len(pages):
            raise ControlError(f"No tab at index {index}")
        if len(pages) == 1:
            # Closing the last tab closes the profile's browser.
            raise ControlError("Cannot close the last tab; stop the profile instead")
        target = pages[index]
        was_current = target is self._current
        await target.close()
        if was_current:
            self._current = None
            self._frame = None
        return await self.tabs()

    ACTIONS = (
        "navigate",
        "back",
        "forward",
        "reload",
        "snapshot",
        "text",
        "click",
        "type",
        "press",
        "click_at",
        "keyboard_type",
        "wait_for",
        "hover",
        "scroll",
        "attribute",
        "cookies_get",
        "cookies_set",
        "cookies_clear",
        "storage_get",
        "storage_set",
        "storage_clear",
        "frames",
        "switch_frame",
        "console_logs",
        "add_init_script",
        "route_block",
        "route_clear",
        "network_capture",
        "network_logs",
        "wait_response",
        "context_fetch",
        "wait_popup",
        "select_option",
        "set_checked",
        "drag_drop",
        "wait_url",
        "element_state",
        "handle_dialog",
        "zoom",
        "mouse_move",
        "elements",
        "screenshot",
        "evaluate",
        "upload",
        "wait_download",
        "downloads",
        "emulate",
        "network_toggle",
        "wait_load",
        "window_state",
        "tabs",
        "tab_new",
        "tab_select",
        "tab_close",
    )

    async def dispatch(self, action: str, params: dict[str, Any]) -> Any:
        if action not in self.ACTIONS:
            raise ControlError(f"Unknown action '{action}'")
        async with self._action_lock:
            try:
                return await getattr(self, action)(**params)
            except TypeError as e:
                raise ControlError(f"Invalid parameters for '{action}': {e}") from e


def build_app(
    controller: PageController,
    token: str,
    on_shutdown: Callable[[], None] | None = None,
) -> web.Application:
    async def handle(request: web.Request) -> web.Response:
        if not secrets.compare_digest(request.headers.get(TOKEN_HEADER, ""), token):
            return web.json_response(
                {"ok": False, "error": "unauthorized", "error_code": "UNAUTHORIZED"},
                status=401,
            )
        try:
            body = await request.json()
            result = await controller.dispatch(body.get("action", ""), body.get("params") or {})
            return web.json_response({"ok": True, "result": result})
        except ControlError as e:
            return web.json_response(
                {"ok": False, "error": str(e), "error_code": "CONTROL_ERROR"},
                status=400,
            )
        except Exception as e:  # Playwright timeouts, navigation errors, JS errors
            message = " ".join(str(e).split())
            if "Call log:" in message:
                message = message.split("Call log:", 1)[0].strip()
            return web.json_response(
                {
                    "ok": False,
                    "error": f"{type(e).__name__}: {message[:500]}",
                    "error_code": _classify_error(e),
                },
                status=422,
            )

    async def handle_shutdown(request: web.Request) -> web.Response:
        if not secrets.compare_digest(request.headers.get(TOKEN_HEADER, ""), token):
            return web.json_response({"ok": False, "error": "unauthorized"}, status=401)
        if on_shutdown is not None:
            on_shutdown()
        return web.json_response({"ok": True, "stopping": True})

    app = web.Application(client_max_size=4 * 1024 * 1024)
    app.router.add_post("/action", handle)
    app.router.add_post("/shutdown", handle_shutdown)
    return app


async def serve(
    context: Any,
    on_shutdown: Callable[[], None] | None = None,
) -> tuple[web.AppRunner, int, str]:
    """Start the control server for a context. Returns (runner, port, token)."""
    token = secrets.token_urlsafe(24)
    runner = web.AppRunner(
        build_app(PageController(context), token, on_shutdown=on_shutdown),
        access_log=None,
    )
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]
    return runner, port, token
