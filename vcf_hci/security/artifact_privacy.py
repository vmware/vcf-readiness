"""Check rendered export content against selected original identities."""
from __future__ import annotations

import base64
import io
import re
import zipfile
from typing import Any, BinaryIO, Iterator, Tuple

from vcf_hci.security.source_identities import IdentityReferences, source_identities

_DOCUMENTATION_IP = re.compile(r"(?:192\.0\.2|198\.51\.100|203\.0\.113)\.\d{1,3}")
_ESCAPED = re.compile(r"\\(?:u([0-9a-f]{4})|x([0-9a-f]{2}))", re.I)
_EMBEDDED_WORKBOOK = re.compile(r'\b_(?:EMBEDDED_EXCEL|EMBEDDED_OBF_ZIP|PUBLIC_EXCEL)_B64\s*=\s*"([A-Za-z0-9+/=]+)"')


def _export_identities(source: Any) -> Iterator[Tuple[str, str]]:
    if isinstance(source, dict) and source.get("obfuscated") is not True:
        yield from (
            (kind, value) for kind, value in source_identities(source)
            if kind != "hostname" or not re.fullmatch(r"Host-\d+", value, re.I)
        )
        system = source.get("system") or {}
        if not isinstance(system, dict):
            return
        for mapping in (system, source):
            for key in ("ip", "bmc_ip", "host", "target"):
                value = mapping.get(key)
                if (isinstance(value, str) and len(value) >= 4
                        and not re.fullmatch(r"Host-\d+", value, re.I)
                        and not _DOCUMENTATION_IP.fullmatch(value)
                        and value.lower() not in {"localhost", "unknown", "host", "none"}):
                    yield "host", value
    elif isinstance(source, list):
        for item in source:
            if isinstance(item, dict):
                yield from _export_identities(item)


class ArtifactPrivacyError(ValueError):
    """A share candidate failed a source-identity check."""


class ArtifactPrivacyCheck:
    def __init__(self, *sources: Any) -> None:
        self.references = IdentityReferences(identity for source in sources for identity in _export_identities(source))

    def text(self, text: str) -> None:
        decoded = _ESCAPED.sub(lambda match: chr(int(match[1] or match[2], 16)), text)
        if self.references.contains(text) or self.references.contains(decoded):
            raise ArtifactPrivacyError("Export retained a source identifier")

    def check(self, name: str, data: bytes) -> None:
        if not self.references.identities:
            return
        self.text(name)
        suffix = name.lower().rsplit(".", 1)[-1]
        if suffix in {"zip", "xlsx"}:
            if zipfile.is_zipfile(io.BytesIO(data)):
                self.archive(io.BytesIO(data))
            else:
                self.text(data.decode("utf-8", errors="replace"))
        elif suffix in {"html", "htm", "json", "xml", "rels", "csv", "txt", "md", "pdf"}:
            text = data.decode("utf-8", errors="replace")
            self.text(text)
            if suffix in {"html", "htm"}:
                for match in _EMBEDDED_WORKBOOK.finditer(text):
                    self.check("embedded.xlsx", base64.b64decode(match[1], validate=True))

    def archive(self, stream: BinaryIO) -> None:
        if not self.references.identities:
            return
        with zipfile.ZipFile(stream) as archive:
            names = set()
            for member in archive.infolist():
                if member.filename in names:
                    raise ArtifactPrivacyError("Export contains a duplicate archive member")
                names.add(member.filename)
                if member.filename.rsplit("/", 1)[-1].lower() == "obfuscation_key.json":
                    raise ArtifactPrivacyError("Share archive contains a private mapping")
                if not member.is_dir():
                    self.check(member.filename, archive.read(member))
