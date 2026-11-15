from typing import Literal

from pydantic import BaseModel, Field


class NavigateRequest(BaseModel):
    url: str
    wait_until: Literal["load", "domcontentloaded", "networkidle", "commit"] = "load"


class ClickRequest(BaseModel):
    selector: str = Field(
        description="Playwright selector: CSS, text=..., or role=button[name='...']"
    )
    timeout: int = Field(10_000, ge=100, le=120_000)
    button: Literal["left", "right", "middle"] = "left"
    click_count: int = Field(1, ge=1, le=5)
    delay: int = Field(0, ge=0, le=5_000, description="Pause between mousedown/mouseup in ms")
    force: bool = Field(
        False,
        description="Bypass actionability checks (useful when overlays intercept pointer events)",
    )


class TypeRequest(BaseModel):
    selector: str
    text: str = Field(max_length=20_000)
    submit: bool = Field(False, description="Press Enter after typing")
    clear: bool = Field(True, description="Replace the field's value instead of appending")
    timeout: int = Field(10_000, ge=100, le=120_000)
    delay: int = Field(0, ge=0, le=2_000, description="Delay between keystrokes in ms")


class PressRequest(BaseModel):
    key: str = Field(description="Key name such as Enter, Tab, Escape, Control+A")
    selector: str | None = None


class ClickAtRequest(BaseModel):
    x: float = Field(ge=0, description="Viewport X in CSS pixels, as on a screenshot")
    y: float = Field(ge=0, description="Viewport Y in CSS pixels, as on a screenshot")


class KeyboardTypeRequest(BaseModel):
    text: str = Field(max_length=20_000)


class WaitRequest(BaseModel):
    selector: str
    timeout: int = Field(15_000, ge=100, le=120_000)


class EvaluateRequest(BaseModel):
    script: str = Field(
        max_length=200_000,
        description="JavaScript expression or function body, e.g. document.title",
    )


class UploadRequest(BaseModel):
    selector: str = Field(
        description="File input selector, e.g. input[type=file] or form input[accept*='image']"
    )
    paths: list[str] | str = Field(description="Absolute path(s) to local file(s)")
    timeout: int = Field(15_000, ge=100, le=120_000)
    click_selector: str | None = Field(
        None,
        description="Optional control to click while catching the file chooser (e.g. Photo/video)",
    )


class WaitDownloadRequest(BaseModel):
    timeout: int = Field(
        120_000,
        ge=100,
        le=600_000,
        description="How long to wait for the next browser download (ms)",
    )
    save_as: str | None = Field(
        None,
        max_length=4_000,
        description="Absolute path to copy the file to; omit to keep profile downloads/",
    )
    pattern: str | None = Field(
        None,
        max_length=500,
        description="Optional substring filter on the suggested filename (case-insensitive)",
    )
    click_selector: str | None = Field(
        None,
        max_length=2_000,
        description="Optional element to click while waiting (atomic expect_download)",
    )


class TabNewRequest(BaseModel):
    url: str | None = None


class HoverRequest(BaseModel):
    selector: str
    timeout: int = Field(10_000, ge=100, le=120_000)


class ScrollRequest(BaseModel):
    selector: str | None = None
    delta_x: float = 0
    delta_y: float = 0
    x: float | None = Field(None, ge=0)
    y: float | None = Field(None, ge=0)


class AttributeRequest(BaseModel):
    selector: str
    name: str = Field(description="Attribute name, e.g. href, value, class")
    timeout: int = Field(10_000, ge=100, le=120_000)
    multiple: bool = False


class CookiesSetRequest(BaseModel):
    cookies: list[dict] = Field(description="Playwright cookie objects")


class SwitchFrameRequest(BaseModel):
    selector: str | None = Field(None, description="iframe CSS/Playwright selector; omit to return to main")
    name: str | None = None
    url: str | None = None


class HandleDialogRequest(BaseModel):
    accept: bool = True
    prompt_text: str = Field("", max_length=10_000)
    timeout: int = Field(
        0,
        ge=0,
        le=120_000,
        description="0 = arm one-shot handler; >0 = wait for dialog up to timeout ms",
    )


class ZoomRequest(BaseModel):
    factor: float = Field(1.0, ge=0.25, le=5.0)


class MouseMoveRequest(BaseModel):
    x: float = Field(ge=0)
    y: float = Field(ge=0)
    steps: int = Field(1, ge=1, le=100)


class ReloadRequest(BaseModel):
    wait_until: Literal["load", "domcontentloaded", "networkidle", "commit"] = "load"


class ElementsRequest(BaseModel):
    selector: str
    timeout: int = Field(10_000, ge=100, le=120_000)
    max_count: int = Field(500, ge=1, le=2000)
    loop_id: str | None = Field(
        None,
        max_length=64,
        description="Tag matching nodes with fox-loop attributes (live selectors)",
    )
    reverse: bool = Field(False, description="Return elements in reverse document order")


class EmulateRequest(BaseModel):
    model: str = Field("iPhone 11", max_length=80)


class NetworkToggleRequest(BaseModel):
    offline: bool = False


class WaitLoadRequest(BaseModel):
    wait_until: Literal["load", "domcontentloaded", "networkidle"] = "load"
    timeout: int = Field(30_000, ge=100, le=120_000)


class WindowStateRequest(BaseModel):
    state: Literal["maximized", "minimized", "normal", "fullscreen"] = "maximized"
