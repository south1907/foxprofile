import atexit
import contextlib
import json
import subprocess
import threading
import urllib.error
import urllib.request
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from ...core import config as app_config
from ...core.logging import get_logger
from ...core.strings import get_string
from ...models.profile import Profile
from ...utils.security import loopback_opener
from .control import TOKEN_HEADER
from .process import spawn_browser, terminate, wait_for_exit
from .registry import register_runner, unregister_runner

logger = get_logger("browser.launcher")
_ORIG_URLOPEN = urllib.request.urlopen


def _urlopen_loopback(request: urllib.request.Request, timeout: float) -> Any:
    """Send a loopback HTTP request bypassing HTTP_PROXY/ALL_PROXY unless urlopen is mocked."""
    if urllib.request.urlopen is not _ORIG_URLOPEN:
        return urllib.request.urlopen(request, timeout=timeout)
    return loopback_opener().open(request, timeout=timeout)

_NOISY_PREFIXES = (
    "- [pid=",
    "console.error:",
    "Crash Annotation",
    "JavaScript error:",
    "WARNING: At least one completion condition",
)


class _LaunchResult:
    """Outcome of one launch, settled once the browser is ready or has failed."""

    def __init__(self) -> None:
        self.settled = threading.Event()
        self.ok = False
        self.error: str | None = None
        self._lock = threading.Lock()

    def settle(self, ok: bool, error: str | None = None) -> None:
        with self._lock:
            if self.settled.is_set():
                return
            self.ok = ok
            self.error = error
            self.settled.set()


class ProfileBusyError(Exception):
    """The profile's browser is running or another operation holds its data dir."""


class TooManyBrowsersError(ProfileBusyError):
    """The configured FOXPROFILE_MAX_CONCURRENT_BROWSERS limit has been reached."""


class BrowserControlError(Exception):
    """A page action failed or the profile has no controllable browser."""

    def __init__(self, message: str, status: int = 400, error_code: str | None = None) -> None:
        super().__init__(message)
        self.status = status
        self.error_code = error_code


class BrowserLauncher:
    _MAX_LAUNCH_RESULTS = 200

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._active_sessions: dict[str, subprocess.Popen] = {}
        self._session_names: dict[str, str] = {}
        self._stop_notifiers: dict[str, threading.Event] = {}
        self._launch_results: dict[str, _LaunchResult] = {}
        self._busy: set[str] = set()
        self._controls: dict[str, tuple[int, str]] = {}
        atexit.register(self.shutdown_all)

    @staticmethod
    def _key(profile_name: str) -> str:
        return profile_name.casefold()

    def _lookup_session(self, profile_name: str) -> tuple[str, subprocess.Popen | None]:
        key = self._key(profile_name)
        proc = self._active_sessions.get(key)
        if proc is not None:
            return key, proc
        if profile_name in self._active_sessions:
            return profile_name, self._active_sessions[profile_name]
        return key, None

    def _prune_launch_results(self) -> None:
        if len(self._launch_results) <= self._MAX_LAUNCH_RESULTS:
            return
        for k in list(self._launch_results.keys()):
            if len(self._launch_results) <= self._MAX_LAUNCH_RESULTS:
                break
            if k not in self._active_sessions and self._launch_results[k].settled.is_set():
                self._launch_results.pop(k, None)

    @contextlib.contextmanager
    def exclusive(self, profile_name: str) -> Iterator[None]:
        """Hold a stopped profile's data dir; launches are refused meanwhile."""
        key = self._key(profile_name)
        with self._lock:
            if key in self._busy:
                raise ProfileBusyError(profile_name)
            _, proc = self._lookup_session(profile_name)
            if proc is not None and proc.poll() is None:
                raise ProfileBusyError(profile_name)
            self._busy.add(key)
        try:
            yield
        finally:
            with self._lock:
                self._busy.discard(key)

    def wait_for_launch(self, profile_name: str, timeout: float) -> tuple[bool, str | None]:
        """Block until the latest launch of a profile is ready or has failed.

        Returns (ok, error). A launch still pending after `timeout` reports
        (False, "timeout") while the browser keeps starting in the background.
        """
        key = self._key(profile_name)
        with self._lock:
            result = self._launch_results.get(key) or self._launch_results.get(profile_name)
        if result is None:
            return False, "No launch in progress"
        if not result.settled.wait(timeout):
            return False, "timeout"
        return result.ok, result.error

    def _request_graceful_shutdown(self, endpoint: tuple[int, str] | None) -> bool:
        """Ask the runner's control server to shut down cleanly (saves tabs & closes browser)."""
        if endpoint is None:
            return False
        port, token = endpoint
        request = urllib.request.Request(
            f"http://127.0.0.1:{port}/shutdown",
            data=b"{}",
            headers={"Content-Type": "application/json", TOKEN_HEADER: token},
            method="POST",
        )
        try:
            with _urlopen_loopback(request, timeout=1.5) as response:
                return 200 <= response.status < 300
        except Exception:
            return False

    def shutdown_all(self) -> None:
        with self._lock:
            items = []
            for key, proc in list(self._active_sessions.items()):
                display_name = self._session_names.pop(key, key)
                notifier = self._stop_notifiers.pop(key, None)
                endpoint = self._controls.pop(key, None)
                res = self._launch_results.get(key)
                if notifier:
                    notifier.set()
                if res:
                    res.settle(False, "Server shutting down")
                items.append((display_name, proc, endpoint))
            self._active_sessions.clear()
        if not items:
            return

        def _stop_one(item: tuple[str, subprocess.Popen, tuple[int, str] | None]) -> None:
            name, proc, endpoint = item
            graceful = self._request_graceful_shutdown(endpoint)
            terminate(proc, name, timeout=3, graceful_requested=graceful)
            unregister_runner(app_config.DATA_DIR, name, getattr(proc, "pid", None))

        if len(items) == 1:
            _stop_one(items[0])
        else:
            with ThreadPoolExecutor(max_workers=min(8, len(items))) as pool:
                list(pool.map(_stop_one, items))
        logger.info("All browser sessions terminated (%d)", len(items))

    def start_thread(
        self,
        profile: Profile,
        log_callback: Callable[[str], None],
        on_start: Callable[[], None] | None = None,
        on_ready: Callable[[], None] | None = None,
        on_stop: Callable[[], None] | None = None,
    ) -> bool:
        """Launch a profile's browser in the background.

        Returns False, without calling any callback, when the profile already
        has a browser. Otherwise returns True and later calls on_ready or
        on_stop, also when spawning fails. Raises ProfileBusyError while
        another launch or a stopped-profile operation holds the profile, or
        TooManyBrowsersError when MAX_CONCURRENT_BROWSERS is reached.
        """
        key = self._key(profile.name)
        with self._lock:
            _, existing = self._lookup_session(profile.name)
            if existing is not None:
                if existing.poll() is None:
                    return False
                self._active_sessions.pop(key, None)
                self._session_names.pop(key, None)
                self._stop_notifiers.pop(key, None)
                self._controls.pop(key, None)
            if key in self._busy:
                raise ProfileBusyError(profile.name)
            limit = app_config.MAX_CONCURRENT_BROWSERS
            if limit > 0:
                active_count = sum(1 for p in self._active_sessions.values() if p.poll() is None)
                if active_count >= limit:
                    raise TooManyBrowsersError(
                        f"Maximum concurrent browsers limit reached ({limit})"
                    )
            # Reserve the profile until the process is registered, so two
            # concurrent launches cannot both spawn a browser.
            self._busy.add(key)

        stop_event = threading.Event()
        notify_lock = threading.Lock()
        result = _LaunchResult()

        def notify_stopped() -> None:
            with notify_lock:
                if stop_event.is_set():
                    return
                stop_event.set()
                result.settle(False, "Browser exited before it was ready")
                pid_to_clear: int | None = None
                with self._lock:
                    # A newer launch may already own this name; leave it alone.
                    if self._stop_notifiers.get(key) is stop_event:
                        proc_ref = self._active_sessions.pop(key, None)
                        pid_to_clear = getattr(proc_ref, "pid", None)
                        self._session_names.pop(key, None)
                        self._controls.pop(key, None)
                        self._stop_notifiers.pop(key, None)
                        self._prune_launch_results()
                unregister_runner(app_config.DATA_DIR, profile.name, pid_to_clear)
                log_callback(get_string("session_ended", name=profile.name))
                logger.info(f"Session ended for profile: {profile.name}")
                if on_stop:
                    on_stop()

        registered = False
        try:
            with self._lock:
                self._launch_results[key] = result
                self._prune_launch_results()
            log_callback(get_string("starting_profile", name=profile.name, os=profile.os_type))
            logger.info(f"Starting browser for profile: {profile.name}")
            if on_start:
                on_start()

            try:
                proc = spawn_browser(profile)
                with self._lock:
                    self._active_sessions[key] = proc
                    self._session_names[key] = profile.name
                    self._stop_notifiers[key] = stop_event
                    self._busy.discard(key)
                    registered = True
                pid = getattr(proc, "pid", None)
                if isinstance(pid, int) and pid > 0:
                    register_runner(app_config.DATA_DIR, profile.name, pid, profile.engine)

                threading.Thread(
                    target=self._monitor_process,
                    args=(proc, profile.name, log_callback, on_ready, notify_stopped, result),
                    daemon=True,
                ).start()
                threading.Thread(
                    target=wait_for_exit,
                    args=(proc, profile.name, notify_stopped),
                    daemon=True,
                ).start()
            except Exception as e:
                logger.exception(f"Error starting browser for {profile.name}: {e}")
                result.settle(False, str(e))
                with self._lock:
                    self._busy.discard(key)
                log_callback(get_string("error_starting", error=e))
                if on_stop:
                    on_stop()
        finally:
            # Never keep the reservation when a callback raised before the
            # process was registered; the profile would stay busy for good.
            if not registered:
                with self._lock:
                    self._busy.discard(key)
        return True

    def stop_profile(self, profile_name: str, timeout: int = 4) -> bool:
        key = self._key(profile_name)
        with self._lock:
            actual_key, proc = self._lookup_session(profile_name)
            if proc is None:
                return False
            self._busy.add(key)
            self._active_sessions.pop(actual_key, None)
            display_name = self._session_names.pop(actual_key, profile_name)
            notifier = self._stop_notifiers.pop(actual_key, None)
            endpoint = self._controls.pop(actual_key, None)
            pending_result = self._launch_results.get(actual_key) or self._launch_results.get(key)
        try:
            if notifier:
                notifier.set()
            if pending_result:
                pending_result.settle(False, "Browser stopped")
            graceful = self._request_graceful_shutdown(endpoint)
            terminate(proc, display_name, timeout, graceful_requested=graceful)
            unregister_runner(app_config.DATA_DIR, display_name, getattr(proc, "pid", None))
            logger.info("Stopped browser for profile: %s", display_name)
            return True
        finally:
            with self._lock:
                self._busy.discard(key)
                self._prune_launch_results()

    def session_info(self, profile_name: str) -> dict[str, Any]:
        """Return live session status (is_running, control_ready, pid) for a profile."""
        with self._lock:
            actual_key, proc = self._lookup_session(profile_name)
            if proc is None or proc.poll() is not None:
                if proc is not None:
                    self._active_sessions.pop(actual_key, None)
                    self._session_names.pop(actual_key, None)
                    self._stop_notifiers.pop(actual_key, None)
                    self._controls.pop(actual_key, None)
                return {"is_running": False, "control_ready": False, "pid": None}
            endpoint = self._controls.get(actual_key) or self._controls.get(profile_name)
            pid = getattr(proc, "pid", None)
            return {
                "is_running": True,
                "control_ready": endpoint is not None,
                "pid": pid if isinstance(pid, int) else None,
            }

    def control(
        self,
        profile_name: str,
        action: str,
        params: dict[str, Any] | None = None,
        timeout: float = 135,
    ) -> Any:
        """Run a page action in a running profile's browser and return its result."""
        key = self._key(profile_name)
        with self._lock:
            endpoint = self._controls.get(key) or self._controls.get(profile_name)
        if not self.is_running(profile_name):
            raise BrowserControlError("Browser is not running", status=409, error_code="NOT_RUNNING")
        if endpoint is None:
            # Process is up but has not announced its control channel yet.
            raise BrowserControlError(
                "Browser is still starting", status=503, error_code="NOT_READY"
            )
        port, token = endpoint
        request = urllib.request.Request(
            f"http://127.0.0.1:{port}/action",
            data=json.dumps({"action": action, "params": params or {}}).encode(),
            headers={"Content-Type": "application/json", TOKEN_HEADER: token},
            method="POST",
        )
        try:
            with _urlopen_loopback(request, timeout=timeout) as response:
                raw_body = response.read()
                try:
                    body = json.loads(raw_body)
                except ValueError as e:
                    raise BrowserControlError(
                        f"Invalid JSON response from browser control: {raw_body[:200]!r}",
                        status=502,
                        error_code="INVALID_RESPONSE",
                    ) from e
        except urllib.error.HTTPError as e:
            raw_err = e.read() or b""
            error_code = None
            try:
                body = json.loads(raw_err or b"{}")
                message = body.get("error", f"HTTP {e.code}")
                error_code = body.get("error_code")
            except ValueError:
                message = raw_err.decode("utf-8", errors="replace")[:300].strip() or f"HTTP {e.code}"
            raise BrowserControlError(message, status=e.code, error_code=error_code) from e
        except (urllib.error.URLError, TimeoutError) as e:
            raise BrowserControlError(
                f"Browser did not respond: {e}", status=504, error_code="CONTROL_TIMEOUT"
            ) from e
        return body["result"]

    def running_profile_names(self) -> set[str]:
        with self._lock:
            stale = [k for k, p in self._active_sessions.items() if p.poll() is not None]
            for k in stale:
                self._active_sessions.pop(k, None)
                self._session_names.pop(k, None)
                self._stop_notifiers.pop(k, None)
                self._controls.pop(k, None)
            return {self._session_names.get(k, k) for k in self._active_sessions}

    def running_count(self) -> int:
        return len(self.running_profile_names())

    def is_running(self, profile_name: str) -> bool:
        with self._lock:
            actual_key, proc = self._lookup_session(profile_name)
            if proc is None:
                return False
            if proc.poll() is None:
                return True
            self._active_sessions.pop(actual_key, None)
            self._session_names.pop(actual_key, None)
            self._stop_notifiers.pop(actual_key, None)
            self._controls.pop(actual_key, None)
            return False

    def _monitor_process(
        self,
        proc: subprocess.Popen,
        name: str,
        log_callback: Callable[[str], None],
        on_ready: Callable[[], None] | None,
        notify_stopped: Callable[[], None],
        result: _LaunchResult,
    ) -> None:
        key = self._key(name)
        ready_notified = False
        try:
            if proc.stdout is None:
                return
            for line in iter(proc.stdout.readline, ""):
                msg = line.strip()
                if not msg:
                    continue
                if msg.startswith("CONTROL:"):
                    # Holds the control token: never log this line.
                    _, port, token = msg.split(":", 2)
                    with self._lock:
                        self._controls[key] = (int(port), token)
                    continue
                if msg == "BROWSER_STARTED":
                    result.settle(True)
                    if not ready_notified:
                        ready_notified = True
                        if on_ready:
                            on_ready()
                    log_callback(get_string("browser_started"))
                    logger.info("Browser started for profile: %s", name)
                    continue
                if msg == "BROWSER_CLOSED":
                    logger.info("Browser close detected for profile: %s", name)
                    terminate(proc, name, timeout=1)
                    notify_stopped()
                    continue
                if msg.startswith("LAUNCH_FAILED:") or msg == "LAUNCH_CANCELLED":
                    result.settle(False, msg.removeprefix("LAUNCH_FAILED:").strip())
                    log_callback(f"[{name}] {msg}")
                    logger.warning("Launch failed for profile %s: %s", name, msg)
                    terminate(proc, name, timeout=1)
                    notify_stopped()
                    break
                if msg.startswith(_NOISY_PREFIXES):
                    logger.debug("[%s] %s", name, msg)
                    continue
                if len(msg) > 400:
                    msg = msg[:400] + "..."
                log_callback(f"[{name}] {msg}")
                logger.debug("[%s] %s", name, msg)
        except Exception as e:
            logger.exception("Monitor error for profile %s: %s", name, e)
            log_callback(f"[{name}] Monitor error: {e}")
        finally:
            if proc.stdout is not None:
                with contextlib.suppress(Exception):
                    proc.stdout.close()
