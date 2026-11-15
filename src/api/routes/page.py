"""Control the pages of a running profile: navigate, read, click, type, capture."""

from __future__ import annotations

import base64
from typing import TYPE_CHECKING, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Response

from ...services.browser.launcher import BrowserControlError
from ..dependencies import get_browser_launcher, get_profile_manager
from ..helpers import require_profile
from ..schemas.page import (
    AttributeRequest,
    ClickAtRequest,
    ClickRequest,
    CookiesSetRequest,
    ElementsRequest,
    EmulateRequest,
    EvaluateRequest,
    HandleDialogRequest,
    HoverRequest,
    KeyboardTypeRequest,
    MouseMoveRequest,
    NavigateRequest,
    NetworkToggleRequest,
    PressRequest,
    ReloadRequest,
    ScrollRequest,
    SwitchFrameRequest,
    TabNewRequest,
    TypeRequest,
    UploadRequest,
    WaitDownloadRequest,
    WaitLoadRequest,
    WaitRequest,
    WindowStateRequest,
    ZoomRequest,
)

if TYPE_CHECKING:
    from ...interfaces import IBrowserLauncher, IProfileManager

router = APIRouter(prefix="/browser/{name}/page", tags=["page"])


def _run(
    name: str,
    pm: IProfileManager,
    bl: IBrowserLauncher,
    action: str,
    params: dict[str, Any] | None = None,
    control_timeout: float | None = None,
) -> Any:
    require_profile(name, pm)
    if control_timeout is None and params and isinstance(params.get("timeout"), (int, float)):
        derived = float(params["timeout"]) / 1000.0 + 15.0
        if derived > 135.0:
            control_timeout = derived
    try:
        if control_timeout is None:
            return bl.control(name, action, params or {})
        return bl.control(name, action, params or {}, timeout=control_timeout)
    except BrowserControlError as e:
        raise HTTPException(status_code=e.status, detail=str(e)) from e


_PM = Depends(get_profile_manager)
_BL = Depends(get_browser_launcher)


@router.post("/navigate")
def navigate(name: str, body: NavigateRequest, pm=_PM, bl=_BL) -> dict:
    """Open a URL (http, https or about:) in the active tab."""
    return _run(name, pm, bl, "navigate", body.model_dump())


@router.post("/back")
def back(name: str, pm=_PM, bl=_BL) -> dict:
    return _run(name, pm, bl, "back")


@router.post("/forward")
def forward(name: str, pm=_PM, bl=_BL) -> dict:
    return _run(name, pm, bl, "forward")


@router.post("/reload")
def reload(name: str, body: ReloadRequest | None = None, pm=_PM, bl=_BL) -> dict:
    params = body.model_dump() if body else {}
    return _run(name, pm, bl, "reload", params)


@router.get("/snapshot")
def snapshot(name: str, max_chars: int = Query(40_000, ge=500, le=200_000), pm=_PM, bl=_BL) -> dict:
    """Accessibility tree of the active tab, the best view for choosing selectors."""
    return _run(name, pm, bl, "snapshot", {"max_chars": max_chars})


@router.get("/text")
def text(
    name: str,
    selector: str = "body",
    max_chars: int = Query(40_000, ge=500, le=200_000),
    multiple: bool = Query(False),
    pm=_PM,
    bl=_BL,
) -> dict:
    return _run(name, pm, bl, "text", {"selector": selector, "max_chars": max_chars, "multiple": multiple})


@router.post("/click")
def click(name: str, body: ClickRequest, pm=_PM, bl=_BL) -> dict:
    """Click the first element matching a Playwright selector (CSS, text=, role=)."""
    return _run(name, pm, bl, "click", body.model_dump())


@router.post("/type")
def type_text(name: str, body: TypeRequest, pm=_PM, bl=_BL) -> dict:
    return _run(name, pm, bl, "type", body.model_dump())


@router.post("/press")
def press(name: str, body: PressRequest, pm=_PM, bl=_BL) -> dict:
    return _run(name, pm, bl, "press", body.model_dump())


@router.post("/click-at")
def click_at(name: str, body: ClickAtRequest, pm=_PM, bl=_BL) -> dict:
    """Click viewport coordinates (as on a non-full-page screenshot)."""
    return _run(name, pm, bl, "click_at", body.model_dump())


@router.post("/keyboard")
def keyboard_type(name: str, body: KeyboardTypeRequest, pm=_PM, bl=_BL) -> dict:
    """Type text into the focused element."""
    return _run(name, pm, bl, "keyboard_type", body.model_dump())


@router.post("/wait")
def wait_for(name: str, body: WaitRequest, pm=_PM, bl=_BL) -> dict:
    return _run(name, pm, bl, "wait_for", body.model_dump())


@router.post("/hover")
def hover(name: str, body: HoverRequest, pm=_PM, bl=_BL) -> dict:
    return _run(name, pm, bl, "hover", body.model_dump())


@router.post("/scroll")
def scroll(name: str, body: ScrollRequest, pm=_PM, bl=_BL) -> dict:
    return _run(name, pm, bl, "scroll", body.model_dump())


@router.post("/attribute")
def attribute(name: str, body: AttributeRequest, pm=_PM, bl=_BL) -> dict:
    return _run(name, pm, bl, "attribute", body.model_dump())


@router.get("/cookies")
def cookies_get(
    name: str,
    urls: list[str] | None = Query(None),
    pm=_PM,
    bl=_BL,
) -> dict:
    """Runtime cookies of the running browser context."""
    return _run(name, pm, bl, "cookies_get", {"urls": urls} if urls else {})


@router.post("/cookies")
def cookies_set(name: str, body: CookiesSetRequest, pm=_PM, bl=_BL) -> dict:
    return _run(name, pm, bl, "cookies_set", body.model_dump())


@router.post("/frame")
def switch_frame(name: str, body: SwitchFrameRequest | None = None, pm=_PM, bl=_BL) -> dict:
    """Switch locator scope into an iframe; empty body returns to the main frame."""
    params = body.model_dump() if body else {}
    return _run(name, pm, bl, "switch_frame", params)


@router.post("/dialog")
def handle_dialog(name: str, body: HandleDialogRequest, pm=_PM, bl=_BL) -> dict:
    return _run(name, pm, bl, "handle_dialog", body.model_dump())


@router.post("/zoom")
def zoom(name: str, body: ZoomRequest, pm=_PM, bl=_BL) -> dict:
    return _run(name, pm, bl, "zoom", body.model_dump())


@router.post("/mouse-move")
def mouse_move(name: str, body: MouseMoveRequest, pm=_PM, bl=_BL) -> dict:
    return _run(name, pm, bl, "mouse_move", body.model_dump())


@router.post("/elements")
def elements(name: str, body: ElementsRequest, pm=_PM, bl=_BL) -> dict:
    """List matching elements for loop_elements (index, text, live fox-loop selector)."""
    return _run(name, pm, bl, "elements", body.model_dump(exclude_none=True))


@router.get("/screenshot", responses={200: {"content": {"image/png": {}}}})
def screenshot(
    name: str,
    full_page: bool = False,
    format: str = Query("png", pattern="^(png|json)$"),
    pm=_PM,
    bl=_BL,
) -> Any:
    """PNG of the active tab; `format=json` returns it base64-encoded with url and title."""
    result = _run(name, pm, bl, "screenshot", {"full_page": full_page})
    if format == "json":
        return result
    return Response(
        base64.b64decode(result["png_base64"]),
        media_type="image/png",
        headers={"Cache-Control": "no-store"},
    )


@router.post("/evaluate")
def evaluate(name: str, body: EvaluateRequest, pm=_PM, bl=_BL) -> dict:
    """Run JavaScript in the active tab and return its JSON-serialisable result."""
    return _run(name, pm, bl, "evaluate", body.model_dump())


@router.post("/upload")
def upload(name: str, body: UploadRequest, pm=_PM, bl=_BL) -> dict:
    """Attach local file(s) to an <input type=file> via Playwright set_input_files."""
    return _run(name, pm, bl, "upload", body.model_dump())


@router.post("/wait-download")
def wait_download(name: str, body: WaitDownloadRequest, pm=_PM, bl=_BL) -> dict:
    """Wait for a browser download (profile downloads/ or save_as path)."""
    params = body.model_dump()
    # HTTP timeout to the control server must outlive Playwright's wait.
    return _run(
        name,
        pm,
        bl,
        "wait_download",
        params,
        control_timeout=(params.get("timeout") or 120_000) / 1000.0 + 30.0,
    )


@router.get("/downloads")
def downloads(name: str, pm=_PM, bl=_BL) -> dict:
    """List recent downloads observed in this browser session."""
    return _run(name, pm, bl, "downloads")


@router.post("/emulate")
def emulate(name: str, body: EmulateRequest, pm=_PM, bl=_BL) -> dict:
    return _run(name, pm, bl, "emulate", body.model_dump())


@router.post("/network-toggle")
def network_toggle(name: str, body: NetworkToggleRequest, pm=_PM, bl=_BL) -> dict:
    return _run(name, pm, bl, "network_toggle", body.model_dump())


@router.post("/wait-load")
def wait_load(name: str, body: WaitLoadRequest, pm=_PM, bl=_BL) -> dict:
    return _run(name, pm, bl, "wait_load", body.model_dump())


@router.post("/window-state")
def window_state(name: str, body: WindowStateRequest, pm=_PM, bl=_BL) -> dict:
    return _run(name, pm, bl, "window_state", body.model_dump())


@router.get("/tabs")
def tabs(name: str, pm=_PM, bl=_BL) -> dict:
    return _run(name, pm, bl, "tabs")


@router.post("/tabs")
def tab_new(name: str, body: TabNewRequest, pm=_PM, bl=_BL) -> dict:
    return _run(name, pm, bl, "tab_new", body.model_dump())


@router.post("/tabs/{index}/select")
def tab_select(name: str, index: int, pm=_PM, bl=_BL) -> dict:
    return _run(name, pm, bl, "tab_select", {"index": index})


@router.delete("/tabs/{index}")
def tab_close(name: str, index: int, pm=_PM, bl=_BL) -> dict:
    return _run(name, pm, bl, "tab_close", {"index": index})
