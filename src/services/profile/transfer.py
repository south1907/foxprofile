import contextlib
import json
import os
import pathlib
import shutil
import stat
import tempfile
import zipfile
from datetime import datetime

from ...core.logging import get_logger
from ...models.profile import ENGINES, Profile
from ...utils.validation import (
    valid_or_none,
    validate_locale,
    validate_profile_name,
    validate_proxy_format,
    validate_timezone,
)
from ..browser.fingerprint import IDENTITY_FILES

logger = get_logger("profile.transfer")

MAX_META_BYTES = 1 * 1024 * 1024        # 1 MB for profile.json
MAX_IMPORT_FILES = 25_000               # Cap archive entry count (zip bomb guard)
MAX_IMPORT_BYTES = 2 * 1024 * 1024 * 1024  # 2 GB uncompressed extraction cap
_COPY_CHUNK = 64 * 1024
_VALID_OS_TYPES = frozenset({"windows", "macos", "linux"})


def _read_zip_member_capped(zipf: zipfile.ZipFile, info: zipfile.ZipInfo, limit: int) -> bytes:
    """Read a ZIP member up to `limit` bytes without trusting spoofed header `file_size`."""
    if info.file_size > limit:
        raise ValueError("member exceeds size limit")
    chunks: list[bytes] = []
    total = 0
    with zipf.open(info) as src:
        while True:
            chunk = src.read(min(_COPY_CHUNK, limit - total + 1))
            if not chunk:
                break
            total += len(chunk)
            if total > limit:
                raise ValueError("member exceeds size limit")
            chunks.append(chunk)
    return b"".join(chunks)


def _is_regular_file(path: str) -> bool:
    """True only for regular files (skips broken symlinks, Unix sockets, FIFOs)."""
    try:
        st = os.lstat(path)
        return stat.S_ISREG(st.st_mode)
    except OSError:
        return False


def export_to_zip(
    profile: Profile,
    profile_data_dir: str,
    export_path: str,
    include_data: bool = True,
) -> tuple[bool, str]:
    """Create a ZIP archive of a profile and optionally its browser data atomically."""
    tmp_path: str | None = None
    try:
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        zip_filename = f"{profile.name}_{timestamp}.zip"
        zip_path = os.path.join(export_path, zip_filename)
        tmp_path = zip_path + f".{os.getpid()}.tmp"

        with zipfile.ZipFile(tmp_path, "w", zipfile.ZIP_DEFLATED) as zipf:
            zipf.writestr("profile.json", json.dumps(profile.to_dict(), indent=2))

            if include_data and pathlib.Path(profile_data_dir).exists():
                for root, _dirs, files in os.walk(profile_data_dir, followlinks=False):
                    for file in files:
                        file_path = os.path.join(root, file)
                        if not _is_regular_file(file_path):
                            continue
                        arcname = os.path.join(
                            "data",
                            os.path.relpath(file_path, profile_data_dir),
                        )
                        try:
                            zipf.write(file_path, arcname)
                        except OSError as file_err:
                            logger.debug("Skipping unreadable file during export %s: %s", file_path, file_err)
            else:
                # The fingerprint is the profile's identity, not browser data:
                # keep it so the imported profile presents the same device.
                for identity in IDENTITY_FILES:
                    fp_file = os.path.join(profile_data_dir, identity)
                    if _is_regular_file(fp_file):
                        zipf.write(fp_file, os.path.join("data", identity))

        os.replace(tmp_path, zip_path)
        tmp_path = None
        logger.info("Exported profile %s to %s", profile.name, zip_path)
        return True, zip_path
    except Exception as e:
        logger.exception("Error exporting profile %s: %s", profile.name, e)
        return False, str(e)
    finally:
        if tmp_path:
            with contextlib.suppress(OSError):
                pathlib.Path(tmp_path).unlink(missing_ok=True)


def read_profile_meta(zip_path: str) -> dict | None:
    """profile.json of an archive without extracting anything, or None if unreadable."""
    try:
        with zipfile.ZipFile(zip_path, "r") as zipf:
            info = zipf.getinfo("profile.json")
            raw = _read_zip_member_capped(zipf, info, MAX_META_BYTES)
            data = json.loads(raw)
            return data if isinstance(data, dict) else None
    except (OSError, KeyError, ValueError, zipfile.BadZipFile):
        return None


def import_from_zip(
    zip_path: str,
    data_dir: str,
) -> tuple[bool, Profile | str]:
    """Extract a profile from a ZIP archive.

    Returns (True, Profile) on success or (False, error_message) on failure.
    The caller is responsible for registering the profile in the manager.
    """
    try:
        with zipfile.ZipFile(zip_path, "r") as zipf:
            if "profile.json" not in zipf.namelist():
                return False, "Invalid profile archive (missing profile.json)"

            meta_info = zipf.getinfo("profile.json")
            try:
                raw_meta = _read_zip_member_capped(zipf, meta_info, MAX_META_BYTES)
            except ValueError:
                return False, "Invalid profile archive (profile.json too large)"
            profile_data = json.loads(raw_meta)
            if not isinstance(profile_data, dict):
                return False, "Invalid profile archive (profile.json must be an object)"
            name = profile_data.get("name")

            if not name or not isinstance(name, str):
                return False, "Invalid profile data (missing name)"
            valid, msg = validate_profile_name(name)
            if not valid:
                return False, f"Invalid profile name in archive: {msg}"

            raw_os = profile_data.get("os_type", "windows")
            os_type = raw_os if isinstance(raw_os, str) and raw_os in _VALID_OS_TYPES else "windows"
            raw_proxy = profile_data.get("proxy")
            proxy: str | None = None
            if isinstance(raw_proxy, str) and raw_proxy.strip():
                ok_proxy, proxy_msg = validate_proxy_format(raw_proxy.strip())
                if not ok_proxy:
                    return False, f"Invalid proxy in archive: {proxy_msg}"
                proxy = raw_proxy.strip()

            profile = Profile(
                name=name,
                proxy=proxy,
                os_type=os_type,
                timezone=valid_or_none(profile_data.get("timezone"), validate_timezone),
                locale=valid_or_none(profile_data.get("locale"), validate_locale),
                engine=profile_data.get("engine")
                if profile_data.get("engine") in ENGINES
                else "camoufox",
            )

            data_infos = [
                info
                for info in zipf.infolist()
                if info.filename.startswith("data/") and not info.is_dir()
            ]
            if len(data_infos) > MAX_IMPORT_FILES:
                return False, f"Archive exceeds maximum file count ({MAX_IMPORT_FILES})"
            declared_bytes = sum(max(0, info.file_size) for info in data_infos)
            if declared_bytes > MAX_IMPORT_BYTES:
                return False, "Archive exceeds maximum uncompressed size limit"

            if data_infos:
                pathlib.Path(data_dir).mkdir(exist_ok=True, parents=True)
                staging_dir = tempfile.mkdtemp(prefix=f".import_{name}_", dir=data_dir)
                staging_root = pathlib.Path(staging_dir).resolve()
                try:
                    written_total = 0
                    for info in data_infos:
                        file = info.filename
                        rel = os.path.relpath(file, "data")
                        target_path = os.path.join(staging_dir, rel)
                        # Reject entries such as data/../../evil that would be
                        # written outside the staging directory.
                        if not pathlib.Path(target_path).resolve().is_relative_to(staging_root):
                            return False, f"Unsafe path in archive: {file}"
                        pathlib.Path(target_path).parent.mkdir(
                            exist_ok=True,
                            parents=True,
                        )
                        with zipf.open(info) as src, open(target_path, "wb") as dst:
                            while True:
                                chunk = src.read(_COPY_CHUNK)
                                if not chunk:
                                    break
                                written_total += len(chunk)
                                if written_total > MAX_IMPORT_BYTES:
                                    return False, "Archive exceeds maximum uncompressed size limit"
                                dst.write(chunk)

                    profile_data_dir = pathlib.Path(os.path.join(data_dir, name))
                    if not profile_data_dir.exists():
                        os.replace(staging_dir, profile_data_dir)
                    else:
                        # Merge extracted files into existing profile directory (overwrite mode).
                        for src_root, _dirs, files in os.walk(staging_dir):
                            rel_root = os.path.relpath(src_root, staging_dir)
                            dst_root = (
                                profile_data_dir if rel_root == "." else profile_data_dir / rel_root
                            )
                            dst_root.mkdir(exist_ok=True, parents=True)
                            for fname in files:
                                os.replace(
                                    os.path.join(src_root, fname),
                                    os.path.join(str(dst_root), fname),
                                )
                finally:
                    shutil.rmtree(staging_dir, ignore_errors=True)

            logger.info("Imported profile from zip: %s", name)
            return True, profile
    except zipfile.BadZipFile:
        return False, "Invalid zip file"
    except Exception as e:
        logger.exception("Error importing profile: %s", e)
        return False, str(e)
