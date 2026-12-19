"""Remote control of a running profile's pages.

runner.py starts `serve()` next to the browser. It listens on 127.0.0.1 on a
random port, requires a random per-launch token, and announces itself on
stdout as "CONTROL:<port>:<token>" so the launcher can forward API calls.
"""

from __future__ import annotations

import asyncio
import base64
from collections.abc import Callable
import contextlib
import os
import pathlib
import re
import secrets
from typing import Any
from urllib.parse import unquote, urlparse

from aiohttp import web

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
    """Normalize a local path and enforce optional FOXPROFILE_ALLOWED_FS_ROOTS."""
    text = str(raw_path or "").strip()
    if not text or "\x00" in text:
        raise ControlError(f"Invalid {kind} path")
    resolved = pathlib.Path(os.path.abspath(text)).resolve()
    if kind == "upload" and resolved.name.lower() in _BLOCKED_UPLOAD_BASENAMES:
        raise ControlError(f"Upload of protected file '{resolved.name}' is not allowed")
    roots_env = os.environ.get("FOXPROFILE_ALLOWED_FS_ROOTS", "").strip()
    if roots_env:
        roots = [
            pathlib.Path(os.path.abspath(part.strip())).resolve()
            for part in re.split(r"[;,]+", roots_env)
            if part.strip()
        ]
        if roots and not any(resolved == r or resolved.is_relative_to(r) for r in roots):
            raise ControlError(f"{kind.capitalize()} path is outside FOXPROFILE_ALLOWED_FS_ROOTS")
    return str(resolved)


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


class PageController:
    """Executes control actions against a Playwright BrowserContext."""

    def __init__(self, context: Any) -> None:
        self._context = context
        self._current: Any = None
        self._frame: Any = None
        self._dialog_handler: Any = None
        # Browser downloads (accept_downloads + downloads_path on launch).
        # Queue holds Playwright Download objects until wait_download claims them.
        self._download_queue: asyncio.Queue[Any] = asyncio.Queue()
        # Downloads skipped by a pattern filter, still claimable by a later wait.
        self._held_downloads: list[Any] = []
        self._download_history: list[dict[str, Any]] = []
        self._watched_pages: set[int] = set()
        for page in self._open_pages():
            self._watch_downloads(page)
        context.on("page", self._watch_downloads)

    def _watch_downloads(self, page: Any) -> None:
        """Attach a download listener once per page (existing + newly opened)."""
        try:
            key = id(page)
            if key in self._watched_pages:
                return
            self._watched_pages.add(key)
            page.on("download", self._on_download)
        except Exception:
            pass

    def _on_download(self, download: Any) -> None:
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return
        loop.create_task(self._enqueue_download(download))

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

    # --- actions ----------------------------------------------------------

    async def navigate(self, url: str, wait_until: str = "load") -> dict[str, Any]:
        page = await self._page()
        await page.goto(_check_url(url), wait_until=wait_until)
        return await self._describe(page)

    async def back(self) -> dict[str, Any]:
        page = await self._page()
        await page.go_back()
        return await self._describe(page)

    async def forward(self) -> dict[str, Any]:
        page = await self._page()
        await page.go_forward()
        return await self._describe(page)

    async def reload(self, wait_until: str = "load") -> dict[str, Any]:
        page = await self._page()
        await page.reload(wait_until=wait_until)
        return await self._describe(page)

    async def snapshot(self, max_chars: int = MAX_TEXT) -> dict[str, Any]:
        """Accessibility tree of the page: roles, names and text, compact."""
        root = await self._root()
        aria = await root.locator("body").aria_snapshot()
        aria, truncated = _truncate(aria, max_chars)
        return {**await self._describe(await self._page()), "snapshot": aria, "truncated": truncated}

    async def text(
        self,
        selector: str = "body",
        max_chars: int = MAX_TEXT,
        multiple: bool = False,
    ) -> dict[str, Any]:
        root = await self._root()
        loc = root.locator(selector)
        if multiple:
            count = await loc.count()
            values: list[str] = []
            for index in range(min(count, 500)):
                content = await loc.nth(index).inner_text()
                content, _ = _truncate(content, max_chars)
                values.append(content)
            return {"texts": values, "text": values[0] if values else "", "count": len(values), "multiple": True}
        content = await loc.first.inner_text()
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
    ) -> dict[str, Any]:
        root = await self._root()
        btn = button if button in ("left", "right", "middle") else "left"
        count = max(1, min(int(click_count), 5))
        pause = max(0, min(int(delay), 5_000))
        await root.locator(selector).first.click(
            timeout=timeout,
            button=btn,
            click_count=count,
            delay=pause,
            force=bool(force),
        )
        return await self._describe(await self._page())

    async def type(
        self,
        selector: str,
        text: str,
        submit: bool = False,
        clear: bool = True,
        timeout: int = 10_000,
        delay: int = 0,
    ) -> dict[str, Any]:
        root = await self._root()
        field = root.locator(selector).first
        typing_delay = max(0, min(int(delay), 2_000))
        if clear and typing_delay <= 0:
            await field.fill(text, timeout=timeout)
        else:
            if clear:
                await field.fill("", timeout=timeout)
            await field.press_sequentially(text, timeout=timeout, delay=typing_delay)
        if submit:
            await field.press("Enter")
        return await self._describe(await self._page())

    async def press(self, key: str, selector: str | None = None) -> dict[str, Any]:
        page = await self._page()
        root = await self._root()
        if selector:
            await root.locator(selector).first.press(key)
        else:
            await page.keyboard.press(key)
        return await self._describe(page)

    async def click_at(self, x: float, y: float) -> dict[str, Any]:
        """Click viewport coordinates, as seen on a screenshot of the active tab."""
        page = await self._page()
        await page.mouse.click(x, y)
        return await self._describe(page)

    async def keyboard_type(self, text: str) -> dict[str, Any]:
        """Type into whatever element has focus."""
        page = await self._page()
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

    async def wait_for(self, selector: str, timeout: int = 15_000) -> dict[str, Any]:
        root = await self._root()
        await root.locator(selector).first.wait_for(timeout=timeout)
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
            handle = await page.locator(selector).first.element_handle()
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

    async def handle_dialog(
        self,
        accept: bool = True,
        prompt_text: str = "",
        timeout: int = 0,
    ) -> dict[str, Any]:
        """Arm a one-shot dialog handler, or wait for the next dialog if timeout > 0."""
        page = await self._page()
        if self._dialog_handler is not None:
            try:
                page.remove_listener("dialog", self._dialog_handler)
            except Exception:
                pass
            self._dialog_handler = None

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
            if accept:
                await dialog.accept(prompt_text or None)
            else:
                await dialog.dismiss()

        page.once("dialog", on_dialog)
        self._dialog_handler = on_dialog
        return {"armed": True, "accept": accept, "mode": "arm"}

    async def zoom(self, factor: float = 1.0) -> dict[str, Any]:
        if not (0.25 <= float(factor) <= 5.0):
            raise ControlError("zoom factor must be between 0.25 and 5")
        page = await self._page()
        await page.evaluate("(f) => { document.body.style.zoom = String(f); }", float(factor))
        return {**await self._describe(page), "zoom": float(factor)}

    async def mouse_move(self, x: float, y: float, steps: int = 1) -> dict[str, Any]:
        page = await self._page()
        await page.mouse.move(x, y, steps=max(1, int(steps)))
        return {**await self._describe(page), "x": x, "y": y}

    async def elements(
        self,
        selector: str,
        timeout: int = 10_000,
        max_count: int = 500,
        loop_id: str | None = None,
        reverse: bool = False,
    ) -> dict[str, Any]:
        """List matching elements and optionally tag them for live loop selectors.

        When ``loop_id`` is set, each element gets ``fox-loop="<loop_id>--<i>"`` and the
        returned ``selector`` is ``[fox-loop="…"]`` so workflow steps can click/type the
        current iteration target.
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
            try:
                await el.evaluate("(node, value) => node.setAttribute('fox-loop', value)", tag)
                css_selector = f'[fox-loop="{tag}"]'
            except Exception:
                # Fallback: Playwright nth chaining still targets the live node.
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

    async def screenshot(self, full_page: bool = False) -> dict[str, Any]:
        page = await self._page()
        if full_page:
            height = await page.evaluate("() => document.documentElement.scrollHeight")
            if height > MAX_FULL_PAGE_HEIGHT:
                raise ControlError(
                    f"Page is {height}px tall; full-page screenshots are limited to "
                    f"{MAX_FULL_PAGE_HEIGHT}px. Scroll and take viewport screenshots instead.",
                )
        png = await page.screenshot(full_page=full_page, type="png")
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
    ) -> dict[str, Any]:
        """Wait for a browser download and return its saved path.

        Call after (or while) a UI action that triggers a download. Downloads are
        also collected in the background from page ``download`` events, so a file
        that finished during an earlier wait (e.g. an upscaling toast) is still
        available here.

        If ``click_selector`` is set, click that element while waiting (atomic
        ``expect_download``), same pattern as ``upload`` + ``click_selector``.
        ``pattern`` filters by substring of the suggested filename (case-insensitive).
        ``save_as`` copies the file to an absolute path; omit to keep the file under
        the profile ``downloads/`` directory.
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
            dropped = await self._drain_extra_downloads()
            return {**(await self._describe(page)), **result, "dropped": dropped}

        # Prefer a 1080p / largest sibling if several downloads are already queued
        # (one UI click on Google Flow often starts more than one file).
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
                    self._held_downloads.append(download)
                    continue
            result = await self._finalize_download(download, save_as)
            dropped = await self._drain_extra_downloads()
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
        """Set viewport to a named device preset (best-effort mobile emulation)."""
        presets = {
            "iPhone 11": {"width": 414, "height": 896, "is_mobile": True},
            "iPhone 12": {"width": 390, "height": 844, "is_mobile": True},
            "iPhone 14": {"width": 390, "height": 844, "is_mobile": True},
            "Pixel 5": {"width": 393, "height": 851, "is_mobile": True},
            "iPad": {"width": 768, "height": 1024, "is_mobile": True},
            "Desktop 1280": {"width": 1280, "height": 720, "is_mobile": False},
            "Desktop 1920": {"width": 1920, "height": 1080, "is_mobile": False},
        }
        vp = presets.get(model) or presets["Desktop 1280"]
        page = await self._page()
        await page.set_viewport_size({"width": vp["width"], "height": vp["height"]})
        return {"model": model if model in presets else "Desktop 1280", **vp}

    async def network_toggle(self, offline: bool = False) -> dict[str, Any]:
        await self._context.set_offline(bool(offline))
        return {"offline": bool(offline)}

    async def wait_load(
        self,
        wait_until: str = "load",
        timeout: int = 30_000,
    ) -> dict[str, Any]:
        page = await self._page()
        state = wait_until if wait_until in ("load", "domcontentloaded", "networkidle") else "load"
        await page.wait_for_load_state(state, timeout=timeout)
        return await self._describe(page)

    async def window_state(self, state: str = "maximized") -> dict[str, Any]:
        """Best-effort window/viewport state (Playwright has no OS minimize)."""
        page = await self._page()
        mode = state if state in ("maximized", "minimized", "normal", "fullscreen") else "maximized"
        sizes = {
            "maximized": (1920, 1080),
            "fullscreen": (1920, 1080),
            "normal": (1280, 800),
            "minimized": (400, 300),
        }
        w, h = sizes[mode]
        await page.set_viewport_size({"width": w, "height": h})
        return {"state": mode, "width": w, "height": h}

    async def tabs(self) -> dict[str, Any]:
        current = await self._page()
        pages = self._open_pages()
        return {
            "tabs": [
                {"index": i, "url": p.url, "title": await p.title(), "active": p is current}
                for i, p in enumerate(pages)
            ],
        }

    async def tab_new(self, url: str | None = None) -> dict[str, Any]:
        self._current = await self._context.new_page()
        if url:
            await self._current.goto(_check_url(url))
        return await self.tabs()

    async def tab_select(self, index: int) -> dict[str, Any]:
        pages = self._open_pages()
        if not 0 <= index < len(pages):
            raise ControlError(f"No tab at index {index}")
        self._current = pages[index]
        await self._current.bring_to_front()
        return await self.tabs()

    async def tab_close(self, index: int) -> dict[str, Any]:
        pages = self._open_pages()
        if not 0 <= index < len(pages):
            raise ControlError(f"No tab at index {index}")
        if len(pages) == 1:
            # Closing the last tab closes the profile's browser.
            raise ControlError("Cannot close the last tab; stop the profile instead")
        await pages[index].close()
        self._current = None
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
        "switch_frame",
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
            return web.json_response({"ok": False, "error": "unauthorized"}, status=401)
        try:
            body = await request.json()
            result = await controller.dispatch(body.get("action", ""), body.get("params") or {})
            return web.json_response({"ok": True, "result": result})
        except ControlError as e:
            return web.json_response({"ok": False, "error": str(e)}, status=400)
        except Exception as e:  # Playwright timeouts, navigation errors, JS errors
            message = " ".join(str(e).split())
            if "Call log:" in message:
                message = message.split("Call log:", 1)[0].strip()
            return web.json_response(
                {"ok": False, "error": f"{type(e).__name__}: {message[:500]}"},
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
