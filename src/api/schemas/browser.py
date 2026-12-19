from pydantic import BaseModel


class BrowserStatusResponse(BaseModel):
    name: str
    is_running: bool
    control_ready: bool = False
    pid: int | None = None
    engine: str | None = None


class RunningBrowsersResponse(BaseModel):
    running: list[str]
    count: int


class LaunchResponse(BaseModel):
    success: bool
    message: str
