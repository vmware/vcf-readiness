"""Stage the evidence needed for offline regeneration from a scan folder or ZIP."""

import re
import shutil
import stat
import zipfile
from pathlib import Path, PurePosixPath
from typing import Optional

from vcf_hci.logging_utils import sanitize_filename
from vcf_hci.summary_io import (
    MAX_ZIP_ENTRIES,
    MAX_ZIP_MEMBER_BYTES,
    MAX_ZIP_TOTAL_BYTES,
    ArchiveLimitError,
    _read_zip_member_bounded,
)

_CAPTURE = re.compile(r"redfish_mockup_.+\.zip")
_SUMMARY = re.compile(r"(?:vcf_summary_.+|OBFUSCATED_Host-.+|(?:OBFUSCATED_)?fleet_summary(?:_part\d+)?)\.json(?:\.gz)?")
_CAPTURE_METADATA = re.compile(r"(?:actions|endpoints)_manifest_.+\.(?:json|csv)")


def _evidence_path(path: PurePosixPath, capture_only: bool) -> Optional[Path]:
    """Allow known inputs and map them into the normal scan directory layout."""
    name = path.name
    if not name or name != sanitize_filename(name) or ".." in path.parts or path.is_absolute():
        return None
    parent = path.parent.name
    if _CAPTURE.fullmatch(name) or _CAPTURE_METADATA.fullmatch(name):
        return Path("data", name) if parent != "Inventory-files" else None
    if name == "MANIFEST.json":
        return None if capture_only else Path(name)
    if not capture_only and _SUMMARY.fullmatch(name):
        return Path("data", name)
    if name == "digest.json":
        return Path(name)
    if name in ("00_failed_hosts.csv", "failed_hosts.csv"):
        return Path("Inventory-files", name)
    return None


def stage_scan_inputs(source: Path, destination: Path, *, capture_only: bool = False) -> None:
    """Copy bounded evidence into an owned destination without extracting archive paths."""
    if source.is_dir():
        files: dict[Path, Path] = {}
        for parent in (source / "data", source, source / "Inventory-files"):
            if parent.is_symlink() or not parent.is_dir():
                continue
            for entry in sorted(parent.iterdir()):
                relative = _evidence_path(PurePosixPath(entry.relative_to(source).as_posix()), capture_only)
                if relative and not entry.is_symlink() and entry.is_file():
                    files.setdefault(relative, entry)
        if len(files) > MAX_ZIP_ENTRIES:
            raise ArchiveLimitError("Scan folder exceeds the evidence file limit")
        total = 0
        for relative, entry in files.items():
            size = entry.stat().st_size
            total += size
            if size > MAX_ZIP_MEMBER_BYTES or total > MAX_ZIP_TOTAL_BYTES:
                raise ArchiveLimitError("Scan folder exceeds the evidence size limit")
            target = destination / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(entry, target)
        return

    with zipfile.ZipFile(source) as archive:
        entries: dict[Path, str] = {}
        if len(archive.infolist()) > MAX_ZIP_ENTRIES:
            raise ArchiveLimitError("Scan ZIP exceeds the entry limit")
        for entry in archive.infolist():
            path = PurePosixPath(entry.filename)
            if entry.is_dir() or stat.S_ISLNK(entry.external_attr >> 16):
                continue
            if not (len(path.parts) <= 2 or (len(path.parts) == 3 and path.parent.name in ("data", "Inventory-files"))):
                continue
            relative = _evidence_path(path, capture_only)
            if relative is None:
                continue
            if relative in entries:
                raise ValueError("Scan ZIP contains duplicate evidence files")
            entries[relative] = entry.filename

        budget = [0]
        for relative, name in entries.items():
            content = _read_zip_member_bounded(archive, name, budget)
            target = destination / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(content)
