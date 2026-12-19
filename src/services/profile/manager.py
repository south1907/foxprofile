import contextlib
import json
import os
import pathlib
import shutil
import tempfile
import threading
import time
from collections.abc import Iterator
from datetime import datetime

from ...core.config import DATA_DIR, PROFILES_FILE
from ...core.logging import get_logger
from ...models.profile import ENGINES, Profile
from ...utils.validation import (
    valid_or_none,
    validate_locale,
    validate_profile_name,
    validate_timezone,
)
from .transfer import export_to_zip, import_from_zip, read_profile_meta

logger = get_logger("profile.manager")


def _engine_or_default(value: object) -> str:
    return value if value in ENGINES else "camoufox"


def _replace(src: pathlib.Path, dst: pathlib.Path, attempts: int = 10) -> None:
    """os.replace, retried briefly: on Windows it fails with a sharing violation
    while another process (antivirus, indexer, a reader) has the target open."""
    for i in range(attempts):
        try:
            os.replace(src, dst)
            return
        except PermissionError:
            if i == attempts - 1:
                raise
            time.sleep(0.02 * (i + 1))


@contextlib.contextmanager
def _interprocess_lock(target: pathlib.Path) -> Iterator[None]:
    """Best-effort cross-process advisory file lock around profiles.json mutations."""
    lock_path = target.parent / f".{target.name}.lock"
    lock_path.parent.mkdir(exist_ok=True, parents=True)
    fh = None
    try:
        fh = lock_path.open("a+", encoding="utf-8")
        if os.name == "nt":
            import msvcrt

            msvcrt.locking(fh.fileno(), msvcrt.LK_LOCK, 1)
        else:
            import fcntl

            fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
        yield
    except OSError:
        yield
    finally:
        if fh is not None:
            with contextlib.suppress(OSError):
                if os.name == "nt":
                    import msvcrt

                    fh.seek(0)
                    msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl

                    fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
            with contextlib.suppress(OSError):
                fh.close()


class ProfileManager:
    def __init__(self) -> None:
        self._lock = threading.RLock()
        self.profiles: dict[str, Profile] = {}
        self._load_profiles()
        pathlib.Path(DATA_DIR).mkdir(exist_ok=True, parents=True)

    def _find_by_casefold(self, name: str) -> str | None:
        """Return the existing profile key that case-folds to *name*, or None.

        Used to enforce case-insensitive uniqueness across all platforms so that
        a profiles.json exported on Linux (case-sensitive FS) can be imported on
        Windows/macOS (case-insensitive FS) without data-dir collisions.
        """
        lower = name.casefold()
        return next((k for k in self.profiles if k.casefold() == lower), None)

    def _data_path(self, name: str) -> str:
        return os.path.join(DATA_DIR, name)

    def _load_profiles(self) -> None:
        path = pathlib.Path(PROFILES_FILE)
        if path.exists():
            try:
                with path.open(encoding="utf-8") as f:
                    data = json.load(f)
                    if not isinstance(data, dict):
                        raise ValueError("profiles.json root must be an object")
                    for name, p_data in data.items():
                        if not isinstance(p_data, dict):
                            continue
                        if not validate_profile_name(name)[0] or p_data.get("name") != name:
                            logger.warning("Skipping profile with unsafe name: %r", name)
                            continue
                        clean_data = {
                            "name": p_data.get("name"),
                            "proxy": p_data.get("proxy"),
                            "os_type": p_data.get(
                                "os_type",
                                p_data.get("config", {}).get("os", "windows"),
                            ),
                            "timezone": valid_or_none(p_data.get("timezone"), validate_timezone),
                            "locale": valid_or_none(p_data.get("locale"), validate_locale),
                            "engine": _engine_or_default(p_data.get("engine")),
                        }
                        self.profiles[name] = Profile(**clean_data)
                logger.info("Loaded %d profiles", len(self.profiles))
            except Exception as e:
                logger.exception("Error loading profiles: %s", e)
                backup = path.with_name(
                    f"{path.name}.corrupt.{datetime.now().strftime('%Y%m%d_%H%M%S')}"
                )
                with contextlib.suppress(OSError):
                    shutil.copy2(path, backup)
                    logger.warning("Backed up corrupt profiles file to %s", backup)

    def save_profiles(self) -> None:
        """Atomic write with fsync and cross-process file lock."""
        path = pathlib.Path(PROFILES_FILE)
        path.parent.mkdir(exist_ok=True, parents=True)
        tmp = path.with_suffix(f".{os.getpid()}.json.tmp")
        payload = json.dumps(
            {name: p.to_dict() for name, p in self.profiles.items()},
            indent=4,
        )
        with _interprocess_lock(path):
            try:
                with tmp.open("w", encoding="utf-8") as f:
                    f.write(payload)
                    f.flush()
                    with contextlib.suppress(OSError):
                        os.fsync(f.fileno())
                if os.name != "nt":
                    with contextlib.suppress(OSError):
                        os.chmod(tmp, 0o600)
                _replace(tmp, path)
                logger.debug("Profiles saved")
            except Exception as e:
                logger.exception("Error saving profiles: %s", e)
                with contextlib.suppress(OSError):
                    tmp.unlink(missing_ok=True)
                raise

    def add_profile(
        self,
        name: str,
        proxy: str,
        os_type: str,
        timezone: str | None = None,
        locale: str | None = None,
        engine: str = "camoufox",
    ) -> bool:
        with self._lock:
            if self._find_by_casefold(name) is not None:
                return False
            # Create directory before touching profiles.json so a mkdir failure
            # does not leave an entry with no data dir on disk.
            try:
                pathlib.Path(self._data_path(name)).mkdir(exist_ok=True, parents=True)
            except OSError as e:
                logger.warning("Could not create data dir for %s: %s", name, e)
                return False
            self.profiles[name] = Profile(
                name=name,
                proxy=proxy or None,
                os_type=os_type,
                timezone=timezone or None,
                locale=locale or None,
                engine=engine,
            )
            try:
                self.save_profiles()
            except Exception:
                self.profiles.pop(name, None)
                return False
            logger.info("Created profile: %s", name)
            return True

    def update_profile(
        self,
        original_name: str,
        new_name: str,
        new_proxy: str,
        new_os: str,
        new_timezone: str | None = None,
        new_locale: str | None = None,
    ) -> bool:
        """Replace every field; a None/empty timezone or locale means automatic."""
        with self._lock:
            if original_name not in self.profiles:
                return False

            if new_name != original_name:
                # Case-insensitive uniqueness: a case-only rename of the profile
                # itself is allowed; renaming to another profile's casefold is not.
                conflicting = self._find_by_casefold(new_name)
                if conflicting is not None and conflicting != original_name:
                    return False

            # Rename the data directory BEFORE mutating in-memory state so that
            # an OSError leaves memory and JSON untouched.
            if new_name != original_name:
                old_dir = pathlib.Path(self._data_path(original_name))
                new_dir = pathlib.Path(self._data_path(new_name))
                if old_dir.exists():
                    if new_dir.exists():
                        # On case-insensitive filesystems (Windows/macOS) a
                        # case-only rename sees the target as existing because
                        # both paths point to the same directory entry.  Allow
                        # the rename only in that situation.
                        try:
                            same = old_dir.samefile(new_dir)
                        except OSError:
                            same = False
                        if not same:
                            # Refuse: do NOT delete potential user data.
                            logger.warning(
                                "Cannot rename %s -> %s: target data dir already exists",
                                original_name,
                                new_name,
                            )
                            return False
                    try:
                        old_dir.rename(new_dir)
                    except OSError as e:
                        logger.warning("Could not rename data dir for %s: %s", original_name, e)
                        return False

            profile = self.profiles[original_name]
            profile.name = new_name
            profile.proxy = new_proxy or None
            profile.os_type = new_os
            profile.timezone = new_timezone or None
            profile.locale = new_locale or None

            if new_name != original_name:
                del self.profiles[original_name]
                self.profiles[new_name] = profile

            self.save_profiles()
            logger.info("Updated profile: %s -> %s", original_name, new_name)
            return True

    def delete_profile(self, name: str) -> bool:
        with self._lock:
            if name not in self.profiles:
                return False
            del self.profiles[name]
            self.save_profiles()
            # Inside the lock: a profile re-created under the same (or, on a
            # case-insensitive file system, a case-variant) name must not have
            # its fresh data dir removed by this delete.
            shutil.rmtree(self._data_path(name), ignore_errors=True)
        logger.info("Deleted profile: %s", name)
        return True

    def list_profiles(self) -> list[Profile]:
        with self._lock:
            return list(self.profiles.values())

    def export_profile(
        self,
        name: str,
        export_path: str,
        include_data: bool = True,
    ) -> tuple[bool, str]:
        with self._lock:
            if name not in self.profiles:
                return False, "Profile not found"
            profile = self.profiles[name]
            data_path = self._data_path(name)
        return export_to_zip(profile, data_path, export_path, include_data)

    def import_profile(
        self,
        zip_path: str,
        overwrite: bool = False,
    ) -> tuple[bool, str]:
        # Validate metadata and collision before doing heavy extraction outside self._lock
        # so list_profiles / other API calls stay responsive during large ZIP imports.
        meta = read_profile_meta(zip_path) or {}
        name = meta.get("name")
        with self._lock:
            existing_key = self._find_by_casefold(name) if isinstance(name, str) and name else None
            if existing_key is not None and not overwrite:
                return False, f"Profile '{name}' already exists"

        pathlib.Path(DATA_DIR).mkdir(exist_ok=True, parents=True)
        staging_parent = tempfile.mkdtemp(prefix=".stage_import_", dir=DATA_DIR)
        try:
            success, result = import_from_zip(zip_path, staging_parent)
            if not success:
                return False, result
            profile = result
            staged_profile_dir = pathlib.Path(staging_parent) / profile.name

            with self._lock:
                existing_key = self._find_by_casefold(profile.name)
                if existing_key is not None:
                    if not overwrite:
                        return False, f"Profile '{profile.name}' already exists"
                    if profile.engine != self.profiles[existing_key].engine:
                        shutil.rmtree(self._data_path(existing_key), ignore_errors=True)
                    if existing_key != profile.name:
                        old_dir = pathlib.Path(self._data_path(existing_key))
                        new_dir = pathlib.Path(self._data_path(profile.name))
                        if old_dir.exists() and not (new_dir.exists() and old_dir.samefile(new_dir)):
                            shutil.rmtree(old_dir, ignore_errors=True)
                        del self.profiles[existing_key]

                dest_dir = pathlib.Path(self._data_path(profile.name))
                if staged_profile_dir.exists():
                    if not dest_dir.exists():
                        os.replace(staged_profile_dir, dest_dir)
                    else:
                        for src_root, _dirs, files in os.walk(staged_profile_dir):
                            rel_root = os.path.relpath(src_root, staged_profile_dir)
                            dst_root = dest_dir if rel_root == "." else dest_dir / rel_root
                            dst_root.mkdir(exist_ok=True, parents=True)
                            for fname in files:
                                os.replace(
                                    os.path.join(src_root, fname),
                                    os.path.join(str(dst_root), fname),
                                )

                self.profiles[profile.name] = profile
                self.save_profiles()
                logger.info("Registered imported profile: %s", profile.name)
                return True, profile.name
        finally:
            shutil.rmtree(staging_parent, ignore_errors=True)
