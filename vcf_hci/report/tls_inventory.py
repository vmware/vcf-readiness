"""Shared TLS observations for fleet reports and spreadsheet exports."""

from collections import Counter
from typing import Any, Optional, TypedDict

from vcf_hci.report.helpers import _h
from vcf_hci.security.pqc_observations import leaf_algorithm_classification, tls_group_classification
from vcf_hci.security.scoring import is_fleet_manager_asset

TLS_EXPORT_HEADERS = (
    "Host IP", "Hostname", "TLS observation", "Protocol", "Cipher suite",
    "Key agreement group", "Group classification", "CA verification mode", "Pin matched",
    "Subject key algorithm", "Subject key OID", "Subject key classification",
    "Subject curve", "Subject RSA bits", "Subject key parameters OID",
    "Certificate signature algorithm", "Certificate signature OID", "Certificate signature classification",
    "Certificate signature parameters OID",
)

_SCOPE = "Counts cover host BMCs in the report. Failed targets and fleet managers are outside this view."


class TlsFleetCoverage(TypedDict):
    hosts: int
    sessions: int
    groups: int
    subject_keys: int
    signatures: int
    group_classes: dict[str, int]


def _mapping(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _text(value: object) -> str:
    return value.strip() if isinstance(value, str) else ""


def _inventories(results: list[dict[str, Any]]) -> list[tuple[dict[str, Any], Optional[dict[str, Any]]]]:
    records = []
    for host in results:
        if not isinstance(host, dict) or is_fleet_manager_asset(host):
            continue
        inventory = _mapping(host.get("bmc_tls_inventory"))
        records.append((host, inventory if inventory.get("schema_version") == 1 else None))
    return records


def _algorithms(session: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    leaf = _mapping(session.get("peer_leaf"))
    return _mapping(leaf.get("subject_key")), _mapping(leaf.get("signature"))


def tls_fleet_coverage(results: list[dict[str, Any]]) -> Optional[TlsFleetCoverage]:
    records = _inventories(results)
    if not any(inventory is not None for _, inventory in records):
        return None
    sessions = groups = subjects = signatures = 0
    classes: Counter[str] = Counter()
    for _, inventory in records:
        session = _mapping((inventory or {}).get("session"))
        sessions += bool(session)
        group = _text(session.get("group"))
        if group:
            groups += 1
            classes[tls_group_classification(group)] += 1
        subject, signature = _algorithms(session)
        subjects += bool(_text(subject.get("algorithm_oid")) or _text(subject.get("algorithm")))
        signatures += bool(_text(signature.get("algorithm_oid")) or _text(signature.get("algorithm")))
    return {
        "hosts": len(records), "sessions": sessions, "groups": groups,
        "subject_keys": subjects, "signatures": signatures,
        "group_classes": dict(sorted(classes.items())),
    }


def tls_coverage_lines(coverage: TlsFleetCoverage) -> list[str]:
    total = coverage["hosts"]
    labels = (
        ("TLS session", coverage["sessions"]), ("Key agreement group", coverage["groups"]),
        ("Leaf certificate subject key", coverage["subject_keys"]),
        ("Leaf certificate signature", coverage["signatures"]),
    )
    lines = [f"{label}: {count} of {total} observed, {total - count} missing" for label, count in labels]
    if coverage["group_classes"]:
        classes = ", ".join(f"{label}: {count}" for label, count in coverage["group_classes"].items())
        lines.append(f"Observed key agreement groups: {classes}")
    return lines


def render_tls_fleet_coverage(coverage: Optional[TlsFleetCoverage]) -> str:
    if coverage is None:
        return ""
    items = "".join(f"<li>{_h(line)}</li>" for line in tls_coverage_lines(coverage))
    return (
        '<section class="bmc-tls-fleet-evidence"><h2>BMC TLS Evidence Coverage</h2>'
        f'<ul>{items}</ul><p>{_SCOPE}</p></section>'
    )


def tls_inventory_rows(results: list[dict[str, Any]]) -> list[list[str]]:
    records = _inventories(results)
    if not any(inventory is not None for _, inventory in records):
        return []
    rows = []
    for host, inventory in records:
        system = _mapping(host.get("system"))
        session = _mapping((inventory or {}).get("session"))
        group = _text(session.get("group"))
        subject, signature = _algorithms(session)
        subject_name = _text(subject.get("algorithm"))
        signature_name = _text(signature.get("algorithm"))
        rsa_bits = subject.get("rsa_bits")
        pin = session.get("pin_matched")
        rows.append([
            _text(system.get("ip") or system.get("bmc_ip") or host.get("host")),
            _text(system.get("hostname")),
            "Observed" if session else "Not collected" if inventory is not None else "Inventory unavailable",
            _text(session.get("protocol")), _text(session.get("cipher")), group,
            tls_group_classification(group) if session else "",
            _text(session.get("verification_mode")),
            "Yes" if pin is True else "No" if pin is False else "",
            subject_name, _text(subject.get("algorithm_oid")), leaf_algorithm_classification(subject_name),
            _text(subject.get("curve")), str(rsa_bits) if type(rsa_bits) is int else "",
            _text(subject.get("parameters_oid")),
            signature_name, _text(signature.get("algorithm_oid")),
            leaf_algorithm_classification(signature_name, signature=True),
            _text(signature.get("parameters_oid")),
        ])
    return rows
