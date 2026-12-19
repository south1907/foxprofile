import asyncio
import os

import pytest

from src.services.browser.control import ControlError, PageController, _check_url


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("example.com", "https://example.com"),
        ("http://a.vn/x", "http://a.vn/x"),
        ("about:blank", "about:blank"),
        ("localhost:8080/x", "https://localhost:8080/x"),
    ],
)
def test_allowed_urls(url, expected):
    assert _check_url(url) == expected


@pytest.mark.parametrize(
    "url",
    [
        "file:///C:/Windows/win.ini",
        "view-source:https://a.com",
        "javascript:alert(1)",
        "chrome://x",
        "about:config",
        "about:logins",
        "data:text/html,<script>alert(1)</script>",
    ],
)
def test_blocked_urls(url):
    with pytest.raises(ControlError):
        _check_url(url)


class FakePage:
    def __init__(self, url="about:blank"):
        self.url = url
        self.closed = False
        self._listeners: dict[str, list] = {}

    def is_closed(self):
        return self.closed

    def on(self, event, handler):
        self._listeners.setdefault(event, []).append(handler)

    async def title(self):
        return "T"

    async def goto(self, url, wait_until="load"):
        self.url = url

    async def close(self):
        self.closed = True

    async def bring_to_front(self):
        pass


class FakeContext:
    def __init__(self, n=1):
        self.pages = [FakePage(f"https://p{i}.test/") for i in range(n)]
        self._listeners: dict[str, list] = {}

    def on(self, event, handler):
        self._listeners.setdefault(event, []).append(handler)

    async def new_page(self):
        page = FakePage()
        self.pages.append(page)
        return page


def run(coro):
    return asyncio.run(coro)


def test_dispatch_rejects_unknown_action_and_bad_params():
    c = PageController(FakeContext())
    with pytest.raises(ControlError, match="Unknown action"):
        run(c.dispatch("rm_rf", {}))
    with pytest.raises(ControlError, match="Invalid parameters"):
        run(c.dispatch("navigate", {"nope": 1}))


def test_navigate_uses_active_tab():
    ctx = FakeContext(2)
    c = PageController(ctx)
    result = run(c.dispatch("navigate", {"url": "example.com"}))
    assert result == {"url": "https://example.com", "title": "T"}
    assert ctx.pages[-1].url == "https://example.com"


def test_tabs_select_and_close():
    ctx = FakeContext(2)
    c = PageController(ctx)
    tabs = run(c.dispatch("tab_select", {"index": 0}))["tabs"]
    assert [t["active"] for t in tabs] == [True, False]
    tabs = run(c.dispatch("tab_close", {"index": 0}))["tabs"]
    assert [t["url"] for t in tabs] == ["https://p1.test/"]
    with pytest.raises(ControlError, match="last tab"):
        run(c.dispatch("tab_close", {"index": 0}))
    with pytest.raises(ControlError, match="No tab"):
        run(c.dispatch("tab_select", {"index": 5}))


class RichFakePage(FakePage):
    def __init__(self, url="about:blank"):
        super().__init__(url)
        self.history = [url]
        self.history_index = 0
        self.zoomed = None
        self.mouse_pos = None
        self.events = {}
        self.keyboard = type("K", (), {"press": self._press, "type": self._type})()
        self.mouse = type(
            "M",
            (),
            {
                "click": self._click,
                "move": self._move,
                "wheel": self._wheel,
            },
        )()
        self._wheel_calls = []
        self._press_calls = []
        self._type_calls = []

    async def _press(self, key):
        self._press_calls.append(key)

    async def _type(self, text):
        self._type_calls.append(text)

    async def _click(self, x, y):
        self.mouse_pos = (x, y)

    async def _move(self, x, y, steps=1):
        self.mouse_pos = (x, y)

    async def _wheel(self, dx, dy):
        self._wheel_calls.append((dx, dy))

    async def go_back(self):
        if self.history_index > 0:
            self.history_index -= 1
            self.url = self.history[self.history_index]

    async def go_forward(self):
        if self.history_index < len(self.history) - 1:
            self.history_index += 1
            self.url = self.history[self.history_index]

    async def reload(self, wait_until="load"):
        pass

    async def goto(self, url, wait_until="load"):
        self.url = url
        self.history = self.history[: self.history_index + 1]
        self.history.append(url)
        self.history_index = len(self.history) - 1

    async def evaluate(self, script, *args):
        if args:
            self.zoomed = args[0]
        return None

    def once(self, event, handler):
        self.events[event] = handler

    def remove_listener(self, event, handler):
        if self.events.get(event) is handler:
            del self.events[event]

    def locator(self, selector):
        page = self

        class Loc:
            @property
            def first(self_inner):
                return self_inner

            async def hover(self_inner, timeout=10_000):
                page._hovered = selector

            async def scroll_into_view_if_needed(self_inner):
                page._scrolled = selector

            async def get_attribute(self_inner, name, timeout=10_000):
                return f"{name}-value"

            async def element_handle(self_inner):
                return None

            async def click(self_inner, timeout=10_000):
                pass

            async def fill(self_inner, text, timeout=10_000):
                pass

            async def press(self_inner, key):
                pass

            async def wait_for(self_inner, timeout=15_000):
                pass

            async def inner_text(self_inner):
                return "hello"

            async def aria_snapshot(self_inner):
                return "snap"

        return Loc()


class RichFakeContext:
    def __init__(self):
        self.pages = [RichFakePage("https://start.test/")]
        self._cookies = [{"name": "a", "value": "1", "domain": "start.test", "path": "/"}]
        self._listeners: dict[str, list] = {}

    def on(self, event, handler):
        self._listeners.setdefault(event, []).append(handler)

    async def new_page(self):
        page = RichFakePage()
        self.pages.append(page)
        return page

    async def cookies(self, urls=None):
        return list(self._cookies)

    async def add_cookies(self, cookies):
        self._cookies.extend(cookies)


class FakeDownload:
    def __init__(self, path, suggested="file.bin", url="https://x/file.bin", fail=None):
        self._path = path
        self.suggested_filename = suggested
        self.url = url
        self._fail = fail
        self.saved_as = None

    async def failure(self):
        return self._fail

    async def path(self):
        return self._path

    async def save_as(self, dest):
        self.saved_as = dest
        with open(self._path, "rb") as src, open(dest, "wb") as dst:
            dst.write(src.read())


def test_wait_download_from_queue(tmp_path):
    src = tmp_path / "src.bin"
    src.write_bytes(b"abc")
    dest = tmp_path / "out.bin"
    ctx = FakeContext()
    c = PageController(ctx)
    run(c._download_queue.put(FakeDownload(str(src), suggested="clip.mp4")))
    result = run(
        c.dispatch(
            "wait_download",
            {"timeout": 2_000, "save_as": str(dest), "pattern": ".mp4"},
        )
    )
    assert result["path"] == str(dest)
    assert isinstance(result["path"], str)
    assert result["suggested_filename"] == "clip.mp4"
    assert result["bytes"] == 3
    assert dest.read_bytes() == b"abc"
    listed = run(c.dispatch("downloads", {}))
    assert listed["pending"] == 0


def test_wait_download_save_as_directory_uses_suggested_name(tmp_path):
    src = tmp_path / "src.bin"
    src.write_bytes(b"xyz")
    out_dir = tmp_path / "out"
    out_dir.mkdir()
    c = PageController(FakeContext())
    run(c._download_queue.put(FakeDownload(str(src), suggested="vid_1080p.mp4")))
    result = run(
        c.dispatch(
            "wait_download",
            {"timeout": 2_000, "save_as": str(out_dir) + os.sep, "pattern": "1080"},
        )
    )
    assert result["path"] == str(out_dir / "vid_1080p.mp4")
    assert (out_dir / "vid_1080p.mp4").read_bytes() == b"xyz"


def test_wait_download_timeout():
    c = PageController(FakeContext())
    with pytest.raises(ControlError, match="Timed out"):
        run(c.dispatch("wait_download", {"timeout": 100}))


def test_reload_forward_hover_scroll_zoom_mouse():
    ctx = RichFakeContext()
    c = PageController(ctx)
    page = ctx.pages[0]
    run(c.dispatch("navigate", {"url": "https://a.test/"}))
    run(c.dispatch("navigate", {"url": "https://b.test/"}))
    assert page.url == "https://b.test/"
    run(c.dispatch("back", {}))
    assert page.url == "https://a.test/"
    result = run(c.dispatch("forward", {}))
    assert result["url"] == "https://b.test/"
    run(c.dispatch("reload", {}))
    run(c.dispatch("hover", {"selector": "#x"}))
    assert page._hovered == "#x"
    run(c.dispatch("scroll", {"delta_y": 200}))
    assert page._wheel_calls == [(0, 200)]
    run(c.dispatch("scroll", {"selector": "#el"}))
    assert page._scrolled == "#el"
    zoomed = run(c.dispatch("zoom", {"factor": 1.5}))
    assert zoomed["zoom"] == 1.5
    moved = run(c.dispatch("mouse_move", {"x": 10, "y": 20}))
    assert moved["x"] == 10 and page.mouse_pos == (10, 20)
    attr = run(c.dispatch("attribute", {"selector": "a", "name": "href"}))
    assert attr == {"name": "href", "value": "href-value", "multiple": False}


def test_cookies_get_set_and_dialog_arm():
    ctx = RichFakeContext()
    c = PageController(ctx)
    got = run(c.dispatch("cookies_get", {}))
    assert got["count"] == 1
    set_result = run(c.dispatch("cookies_set", {"cookies": [{"name": "b", "value": "2", "url": "https://start.test/"}]}))
    assert set_result["count"] == 1
    with pytest.raises(ControlError, match="non-empty"):
        run(c.dispatch("cookies_set", {"cookies": []}))
    armed = run(c.dispatch("handle_dialog", {"accept": False}))
    assert armed["armed"] is True and armed["accept"] is False
    with pytest.raises(ControlError, match="zoom"):
        run(c.dispatch("zoom", {"factor": 9}))


def test_switch_frame_main_clears():
    ctx = RichFakeContext()
    c = PageController(ctx)
    c._frame = object()
    result = run(c.dispatch("switch_frame", {}))
    assert result["frame"] == "main"
    assert c._frame is None


def test_evaluate_soft_succeeds_when_navigation_destroys_context():
    """Clicks that navigate kill the page JS context mid-evaluate."""
    ctx = RichFakeContext()
    page = ctx.pages[0]
    page._load_waits = 0

    async def boom(script, *args):
        raise Exception("Page.evaluate: Execution context was destroyed, most likely because of a navigation.")

    async def wait_load(state="load", timeout=0):
        page._load_waits += 1

    page.evaluate = boom
    page.wait_for_load_state = wait_load
    c = PageController(ctx)
    result = run(c.dispatch("evaluate", {"script": "() => { location.href='/x'; }"}))
    assert result["result"] == "ok:navigated"
    assert result["navigated"] is True
    assert page._load_waits == 1


def test_evaluate_still_raises_other_errors():
    ctx = RichFakeContext()
    page = ctx.pages[0]

    async def boom(script, *args):
        raise Exception("ReferenceError: foo is not defined")

    page.evaluate = boom
    c = PageController(ctx)
    with pytest.raises(Exception, match="ReferenceError"):
        run(c.dispatch("evaluate", {"script": "foo"}))


# ---------------------------------------------------------------------------
# Percent-encoded scheme bypass (fix 3)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "%66ile:///C:/Windows/win.ini",  # decodes to file:///...
        "java%73cript:alert(1)",  # decodes to javascript:...
        "%76iew-source:https://a.com",  # decodes to view-source:...
    ],
)
def test_percent_encoded_blocked_schemes(url):
    """Percent-encoded disallowed schemes must be caught before scheme detection."""
    with pytest.raises(ControlError):
        _check_url(url)


@pytest.mark.parametrize("url", ["[", "[]", "[::1", "http://[::1"])
def test_malformed_url_is_a_control_error(url):
    with pytest.raises(ControlError):
        _check_url(url)
