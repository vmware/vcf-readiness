"""Validate and save standalone Lab-Installer ZIPs without activating them."""

import hashlib
import io
import json
import re
import tempfile
import threading
import zipfile
import zlib
from pathlib import Path
from typing import Any

from vcf_hci.logging_utils import sanitize_filename
from vcf_hci.plugins.vdt_install import MAX_ZIP_BYTES, checked_zip_members

SCHEMA = "vcfr-lab-installer/1"
_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+-]{0,79}\Z")
_IMPORT_LOCK = threading.Lock()


def _unique_fields(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("Duplicate Lab-Installer manifest field.")
    return fields


def _read_manifest(data: bytes) -> dict[str, str]:
    if not data or len(data) > MAX_ZIP_BYTES:
        raise ValueError("Choose a Lab-Installer ZIP no larger than 32 MiB.")
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            members = checked_zip_members(archive)
            if len(members) != len(archive.infolist()):
                raise ValueError("Remove Finder metadata from the Lab-Installer ZIP.")
            files = {path.as_posix(): info for info, path in members if not info.is_dir()}
            if not {"plugin.json", "README.md", "LICENSE.md"}.issubset(files):
                raise ValueError("The ZIP must include root plugin.json, README.md, and LICENSE.md files.")
            if files["plugin.json"].file_size > 64 * 1024:
                raise ValueError("Lab-Installer plugin.json exceeds 64 KiB.")
            try:
                manifest = json.loads(archive.read(files["plugin.json"]), object_pairs_hook=_unique_fields)
            except (json.JSONDecodeError, UnicodeDecodeError, RecursionError) as exc:
                raise ValueError("Lab-Installer plugin.json must be a valid JSON object.") from exc
            if (
                not isinstance(manifest, dict)
                or set(manifest) != {"schema", "version", "runtime_entrypoint", "ui_entrypoint", "managed_system_access"}
                or any(not isinstance(value, str) for value in manifest.values())
                or manifest["schema"] != SCHEMA
                or not _VERSION.fullmatch(manifest["version"])
                or manifest["managed_system_access"] not in ("read-only", "read-write")
            ):
                raise ValueError("The ZIP requires a vcfr-lab-installer/1 manifest with a valid version and declared access.")
            runtime = manifest["runtime_entrypoint"]
            ui = manifest["ui_entrypoint"]
            if (runtime in ("plugin.json", "README.md", "LICENSE.md", ui)
                    or runtime not in files or not files[runtime].file_size
                    or ui not in files or not ui.endswith(".html") or not files[ui].file_size):
                raise ValueError("The ZIP must include the declared runtime and HTML UI entry points.")
            if archive.testzip() is not None:
                raise ValueError("The Lab-Installer ZIP contains a corrupt member.")
            return manifest
    except (zipfile.BadZipFile, zipfile.LargeZipFile, EOFError, RuntimeError, NotImplementedError, UnicodeDecodeError, zlib.error) as exc:
        raise ValueError("Choose an intact, supported Lab-Installer ZIP.") from exc


def import_lab_installer_zip(data: bytes, plugin_root: Path) -> dict[str, Any]:
    """Keep only the original archive in an import area outside plugin discovery."""
    manifest = _read_manifest(data)
    digest = hashlib.sha256(data).hexdigest()
    imports = plugin_root / ".lab-installer-imports"
    destination = imports / sanitize_filename(digest + ".zip")
    with _IMPORT_LOCK:
        if plugin_root.is_symlink() or imports.is_symlink():
            raise ValueError("The plugin import folder must not be a symbolic link.")
        plugin_root.mkdir(mode=0o700, parents=True, exist_ok=True)
        imports.mkdir(mode=0o700, exist_ok=True)
        if destination.is_symlink():
            raise ValueError("The existing Lab-Installer archive path is a symbolic link.")
        already_imported = destination.exists()
        if already_imported:
            if not destination.is_file() or destination.stat().st_size != len(data):
                raise ValueError("The existing Lab-Installer archive has changed.")
            with destination.open("rb") as saved:
                if saved.read(len(data) + 1) != data:
                    raise ValueError("The existing Lab-Installer archive has changed.")
        else:
            with tempfile.TemporaryDirectory(prefix=".import-", dir=imports) as temporary:
                staged = Path(temporary) / destination.name
                staged.write_bytes(data)
                staged.chmod(0o600)
                staged.replace(destination)
    return {"version": manifest["version"], "managed_system_access": manifest["managed_system_access"],
            "archive_path": str(destination), "archive_sha256": digest, "already_imported": already_imported}
