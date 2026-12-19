import contextlib
import os
import pathlib
import subprocess
import sys
from collections.abc import Callable

from ...core.logging import get_logger
from ...models.profile import Profile
from ...utils.security import sanitized_subprocess_env
from . import display

logger = get_logger("browser.process")


_PROJECT_ROOT = str(pathlib.Path(__file__).parents[3])


PROXY_ENV_VAR = "FOXPROFILE_LAUNCH_PROXY"


def runner_command(profile: Profile, *, redact_proxy: bool = False) -> list[str]:
    """The runner for the profile's engine; both speak the same stdout protocol."""
    if profile.engine == "chrome":
        runner = ["-m", "chrome_engine.runner"]
    else:
        runner = [os.path.join(pathlib.Path(__file__).parent, "runner.py")]
    proxy_arg = "None" if redact_proxy else str(profile.proxy)
    return [
        sys.executable,
        *runner,
        profile.name,
        proxy_arg,
        profile.os_type,
        profile.timezone or "",
        profile.locale or "",
    ]


def spawn_browser(profile: Profile) -> subprocess.Popen:
    """Spawn the browser subprocess for the given profile.

    Passes the proxy via environment variable instead of CLI argv so proxy
    credentials are never exposed in process command-line listings.
    """
    env = sanitized_subprocess_env()
    existing_pythonpath = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = _PROJECT_ROOT + (
        os.pathsep + existing_pythonpath if existing_pythonpath else ""
    )
    if profile.proxy:
        env[PROXY_ENV_VAR] = str(profile.proxy)
    else:
        env.pop(PROXY_ENV_VAR, None)
    return subprocess.Popen(
        runner_command(profile, redact_proxy=True),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        cwd=pathlib.Path.cwd(),
        env=env,
        text=True,
        encoding="utf-8",
        errors="replace",
        bufsize=1,
    )


def _kill_windows_tree(pid: int) -> bool:
    """Force-terminate a Windows process and all of its child browser/driver processes."""
    if sys.platform != "win32" or not pid:
        return False
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        res = subprocess.run(
            ["taskkill", "/PID", str(pid), "/T", "/F"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5,
            creationflags=creationflags,
            check=False,
        )
        return res.returncode == 0
    except Exception:
        return False


def _terminate_posix_tree(proc: subprocess.Popen, name: str, timeout: int) -> None:
    """Terminate a POSIX runner and all of its descendant browser/driver processes via psutil."""
    pid = getattr(proc, "pid", 0)
    descendants: list = []
    if pid:
        try:
            import psutil

            parent = psutil.Process(pid)
            descendants = parent.children(recursive=True)
        except Exception:
            descendants = []

    proc.terminate()
    for child in descendants:
        with contextlib.suppress(Exception):
            child.terminate()

    try:
        proc.wait(timeout=timeout)
        logger.info("Browser %s terminated gracefully", name)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=1)
        logger.warning("Browser %s force killed after timeout", name)

    # Ensure no orphaned Playwright Node driver or browser children linger after the runner exits.
    if descendants:
        with contextlib.suppress(Exception):
            import psutil

            _, alive = psutil.wait_procs(descendants, timeout=1.0)
            for child in alive:
                with contextlib.suppress(Exception):
                    child.kill()


def terminate(
    proc: subprocess.Popen,
    name: str,
    timeout: int = 5,
    *,
    graceful_requested: bool = False,
) -> None:
    """Gracefully terminate a browser process, force-killing the process tree on timeout."""
    if proc.poll() is not None:
        return
    try:
        if graceful_requested:
            try:
                proc.wait(timeout=timeout)
                logger.info("Browser %s exited gracefully", name)
                return
            except subprocess.TimeoutExpired:
                pass
        if sys.platform == "win32":
            # On Windows proc.terminate() hard-kills only the Python wrapper,
            # leaving Camoufox/Chrome and Playwright driver children orphaned.
            # Kill the full process tree so profile locks and RAM are released.
            if not _kill_windows_tree(getattr(proc, "pid", 0)):
                proc.kill()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=1)
            logger.info("Browser %s process tree terminated", name)
        else:
            _terminate_posix_tree(proc, name, timeout)
    except Exception as e:
        logger.exception("Error terminating browser %s: %s", name, e)
    finally:
        cleanup(proc)


def cleanup(proc: subprocess.Popen) -> None:
    """Stop the Xvfb of a runner that exited without stopping it (killed, crashed)."""
    if proc.poll() is not None:
        display.stop_for_runner(proc.pid)


def wait_for_exit(
    proc: subprocess.Popen,
    name: str,
    notify_stopped: Callable[[], None],
) -> None:
    """Block until the process exits, then fire the callback."""
    returncode: int | None = None
    try:
        returncode = proc.wait()
        if returncode not in (None, 0):
            logger.warning("Browser runner for %s exited with code %s", name, returncode)
    except Exception as e:
        logger.exception("Wait error for profile %s: %s", name, e)
    finally:
        # A runner that died on its own (crash, OOM kill) never ran its cleanup.
        cleanup(proc)
        notify_stopped()
