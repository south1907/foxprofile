from __future__ import annotations

import threading
import time
from typing import TYPE_CHECKING

import uvicorn

from ..core.config import API_HOST, API_PORT
from ..core.logging import get_logger

if TYPE_CHECKING:
    from fastapi import FastAPI

logger = get_logger("api.server")


class APIServer:
    """Runs the FastAPI app in a background daemon thread."""

    def __init__(self, app: FastAPI) -> None:
        self._app = app
        self._server: uvicorn.Server | None = None
        self._thread: threading.Thread | None = None
        self.start_error: str | None = None

    def start(self, wait_timeout: float = 2.0) -> bool:
        config = uvicorn.Config(
            app=self._app,
            host=API_HOST,
            port=API_PORT,
            log_level="warning",
            access_log=False,
        )
        self._server = uvicorn.Server(config)
        self.start_error = None

        def _run() -> None:
            try:
                assert self._server is not None
                self._server.run()
            except BaseException as e:
                self.start_error = str(e)
                logger.error("API server failed on %s:%s: %s", API_HOST, API_PORT, e)

        self._thread = threading.Thread(
            target=_run,
            daemon=True,
            name="foxprofile-api",
        )
        self._thread.start()

        deadline = time.monotonic() + wait_timeout
        while time.monotonic() < deadline:
            if self._server.started:
                logger.info("API server started on http://%s:%s", API_HOST, API_PORT)
                return True
            if not self._thread.is_alive():
                logger.error(
                    "API server exited during startup on %s:%s (%s)",
                    API_HOST,
                    API_PORT,
                    self.start_error or "port may already be in use",
                )
                return False
            time.sleep(0.05)

        logger.info("API server starting on http://%s:%s", API_HOST, API_PORT)
        return self._thread.is_alive()

    def stop(self) -> None:
        if self._server:
            self._server.should_exit = True
            logger.info("API server shutdown requested")

    @property
    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()
