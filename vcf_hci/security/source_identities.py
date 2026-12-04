"""Match source-backed identity references across decoded artifact surfaces."""
from __future__ import annotations

import html
import re
from typing import Any, Callable, Dict, Iterator, List, Tuple
from urllib.parse import unquote

_WWN = r"(?:[0-9a-f]{16}|(?:[0-9a-f]{2}[:-]){7}[0-9a-f]{2})"
_UEFI_WWN = re.compile(rf"\b(?:Fibre(?:Ex)?|Sas(?:Ex)?)\((?:0x)?({_WWN})(?=[,)])", re.I)
_NETWORK_ID = re.compile(r"^(?:[0-9a-f]{2}[:-]){5,7}[0-9a-f]{2}$|^[0-9a-f]{12}(?:[0-9a-f]{4})?$", re.I)
_PLACEHOLDERS = {"none", "unknown", "n/a", "redacted", "default string", "to be filled by o.e.m.",
                 "null", "system serial number", "1234567890"}
_PUBLIC_ORGS = {"dell", "dell inc.", "dell technologies", "hewlett packard enterprise", "hpe",
                "lenovo", "cisco", "cisco systems", "cisco systems, inc.", "supermicro",
                "super micro computer, inc.", "intel", "intel corporation", "broadcom",
                "broadcom inc.", "vmware", "vmware, inc.", "advanced micro devices, inc."}


def network_id(value: str) -> str:
    return value.replace(":", "").replace("-", "").lower()


def organization_needs_mask(value: str) -> bool:
    value = value.strip()
    return bool(value and value.lower() not in _PLACEHOLDERS | _PUBLIC_ORGS
                and not re.fullmatch(r"Example Org [A-F0-9]+", value, re.I))


def source_identities(obj: Any, field: str = "") -> Iterator[Tuple[str, str]]:
    if isinstance(obj, dict):
        if obj.get("obfuscated") is True and not field:
            return
        for key, child in obj.items():
            yield from source_identities(child, str(key))
    elif isinstance(obj, list):
        for child in obj:
            yield from source_identities(child, field)
    elif isinstance(obj, str):
        value = obj.strip()
        normalized = re.sub(r"[^a-z0-9]", "", field.lower().rsplit(".", 1)[-1])
        for match in _UEFI_WWN.finditer(obj):
            yield "wwn", match[1]
        if len(value) < 4 or value.lower() in _PLACEHOLDERS or len(set(value)) < 3:
            return
        if normalized.endswith(("serialnumber", "serial", "servicetag", "encloseserialnum", "assettag")):
            yield ("asset" if normalized.endswith("assettag") else "serial"), value
        elif normalized in {"nodeid", "uniqueid"} and not value.isdecimal():
            yield "serial", value
        elif normalized.endswith(("hostname", "dnsname", "dnsracname", "fqdn")):
            yield "hostname", value
        elif normalized in {"organization", "organizationalunit", "organizationname"} and organization_needs_mask(value):
            yield "organization", value
        elif _NETWORK_ID.fullmatch(value):
            if normalized.endswith(("wwn", "wwpn", "wwnn", "sasaddress", "durablename", "eui64")):
                yield "wwn", value
            elif normalized.endswith(("macaddress", "mac", "associatednetworkaddresses")):
                yield "mac", value


class IdentityReferences:
    """Source-derived matcher with bounded tokens and network spelling variants."""

    def __init__(self, identities: Iterator[Tuple[str, str]]) -> None:
        self.identities: Dict[str, Tuple[str, str]] = {}
        patterns: Dict[str, str] = {}
        for kind, value in identities:
            key = network_id(value) if kind in {"wwn", "mac"} else value.lower()
            if key in self.identities:
                continue
            self.identities[key] = (kind, value)
            patterns[key] = r"[:-]?".join(key[i:i + 2] for i in range(0, len(key), 2)) if kind in {"wwn", "mac"} else re.escape(value)
        ordered = sorted(patterns, key=len, reverse=True)
        self.patterns: List[re.Pattern] = [
            re.compile(r"(?:(?<![a-z0-9])|(?<=0x))(?:" + "|".join(patterns[key] for key in ordered[i:i + 256])
                       + r")(?![a-z0-9])", re.I)
            for i in range(0, len(ordered), 256)
        ]

    def _identity(self, spelling: str) -> Tuple[str, str]:
        return self.identities[spelling.lower()] if spelling.lower() in self.identities else self.identities[network_id(spelling)]

    def rewrite(self, text: str, replace: Callable[[str, str], str]) -> str:
        def substitute(match: re.Match) -> str:
            return replace(self._identity(match[0])[0], match[0])

        # URL-escaped identity characters are handled without decoding route
        # delimiters that can change resource identity.
        for pattern in self.patterns:
            text = pattern.sub(substitute, text)
        if "%" in text:
            from urllib.parse import quote
            for match in re.finditer(r"(?:[a-z0-9._~-]|%[a-f0-9]{2})+", text, re.I):
                spelling = match[0]
                if "%" not in spelling:
                    continue
                decoded = unquote(spelling)
                replacement = decoded
                for pattern in self.patterns:
                    replacement = pattern.sub(substitute, replacement)
                if replacement != decoded:
                    text = text.replace(spelling, quote(replacement, safe="._~-"))
        return text

    def contains(self, text: str) -> bool:
        decoded = unquote(html.unescape(text))
        return any(pattern.search(text) or pattern.search(decoded) for pattern in self.patterns)
