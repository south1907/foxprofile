import json
import os
import pathlib
import zipfile
from datetime import datetime

from ...core.logging import get_logger
from ...models.profile import ENGINES, Profile
from ...utils.validation import (
    valid_or_none,
    validate_locale,
    validate_profile_name,
    validate_timezone,
)
from ..browser.fingerprint import IDENTITY_FILES

logger = get_logger("profile.transfer")

MAX_META_BYTES = 1 * 1024 * 1024        # 1 MB for profile.json
MAX_IMPORT_FILES = 25_000               # Cap archive entry count (zip bomb guard)
MAX_IMPORT_BYTES = 2 * 1024 * 1024 * 1024  # 2 GB uncompressed extraction cap
_COPY_CHUNK = 64 * 1024


def export_to_zip(
    profile: Profile,
    profile_data_dir: str,
    export_path: str,
    include_data: bool = True,
) -> tuple[bool, str]:
    """Create a ZIP archive of a profile and optionally its browser data."""
    try:
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        zip_filename = f"{profile.name}_{timestamp}.zip"
        zip_path = os.path.join(export_path, zip_filename)

        with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zipf:
            zipf.writestr("profile.json", json.dumps(profile.to_dict(), indent=2))

            if include_data and pathlib.Path(profile_data_dir).exists():
                for root, _dirs, files in os.walk(profile_data_dir):
                    for file in files:
                        file_path = os.path.join(root, file)
                        arcname = os.path.join(
                            "data",
                            os.path.relpath(file_path, profile_data_dir),
                        )
                        zipf.write(file_path, arcname)
            else:
                # The fingerprint is the profile's identity, not browser data:
                # keep it so the imported profile presents the same device.
                for identity in IDENTITY_FILES:
                    fp_file = os.path.join(profile_data_dir, identity)
                    if pathlib.Path(fp_file).exists():
                        zipf.write(fp_file, os.path.join("data", identity))

        logger.info("Exported profile %s to %s", profile.name, zip_path)
        return True, zip_path
    except Exception as e:
        logger.exception("Error exporting profile %s: %s", profile.name, e)
        return False, str(e)


def read_profile_meta(zip_path: str) -> dict | None:
    """profile.json of an archive without extracting anything, or None if unreadable."""
    try:
        with zipfile.ZipFile(zip_path, "r") as zipf:
            info = zipf.getinfo("profile.json")
            if info.file_size > MAX_META_BYTES:
                return None
            return json.loads(zipf.read("profile.json"))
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
            if meta_info.file_size > MAX_META_BYTES:
                return False, "Invalid profile archive (profile.json too large)"
            profile_data = json.loads(zipf.read("profile.json"))
            name = profile_data.get("name")

            if not name:
                return False, "Invalid profile data (missing name)"
            valid, msg = validate_profile_name(name)
            if not valid:
                return False, f"Invalid profile name in archive: {msg}"

            profile = Profile(
                name=name,
                proxy=profile_data.get("proxy"),
                os_type=profile_data.get("os_type", "windows"),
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
                profile_data_dir = os.path.join(data_dir, name)
                root = pathlib.Path(profile_data_dir).resolve()
                root.mkdir(exist_ok=True, parents=True)

                written_total = 0
                for info in data_infos:
                    file = info.filename
                    rel = os.path.relpath(file, "data")
                    target_path = os.path.join(profile_data_dir, rel)
                    # Reject entries such as data/../../evil that would be
                    # written outside the profile's own directory.
                    if not pathlib.Path(target_path).resolve().is_relative_to(root):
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
                                dst.close()
                                pathlib.Path(target_path).unlink(missing_ok=True)
                                return False, "Archive exceeds maximum uncompressed size limit"
                            dst.write(chunk)

            logger.info("Imported profile from zip: %s", name)
            return True, profile
    except zipfile.BadZipFile:
        return False, "Invalid zip file"
    except Exception as e:
        logger.exception("Error importing profile: %s", e)
        return False, str(e)
