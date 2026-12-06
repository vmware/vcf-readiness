"""
VCF Readiness Tool — CSV export generator (stdlib CSV writer).

Generates standardized, forward-compatible CSV exports for fleet summaries,
storage drive inventories, NIC topologies, GPUs, and failed hosts (Schema v2.0).
Zero external dependencies (stdlib csv only).
"""

import csv
import io
import os
import re
from typing import Any, Dict, List, Optional

from vcf_hci.collector.pci_utils import clean_oem_adapter_title
from vcf_hci.constants import (
    is_generic_name,
    is_unfriendly_nic_name,
    prefer_storage_ctrl_display_name,
)
from vcf_hci.drive_counters import nonnegative_io_total
from vcf_hci.logging_utils import sanitize_filename
from vcf_hci.report.formatting import compact_storage_tier_labels
from vcf_hci.report.schema_registry import (
    FLEET_SUMMARY_FIELDS,
    strip_html,
)
from vcf_hci.report.tls_inventory import TLS_EXPORT_HEADERS, tls_inventory_rows
from vcf_hci.storage_capacity import drive_capacity_display

_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
_SAFE_NUMERIC_RE = re.compile(r"^-?\d+(?:\.\d+)?\Z")


def _neutralize_formula_lines(text: str) -> str:
    """Prefix CSV formula triggers including leading-whitespace or embedded-newline lines."""
    if _SAFE_NUMERIC_RE.match(text):
        return text
    stripped = text.lstrip(" \t\r\n")
    if text[0] in _CSV_FORMULA_PREFIXES or (stripped and stripped[0] in _CSV_FORMULA_PREFIXES):
        return "'" + text
    for line in re.split(r"[\r\n]+", text):
        line_stripped = line.lstrip(" \t")
        if line_stripped and line_stripped[0] in _CSV_FORMULA_PREFIXES:
            return "'" + text
    return text


def sanitize_csv_cell(value: Any) -> Any:
    """Neutralize CSV formula injection while preserving legitimate numeric values."""
    if value is None or isinstance(value, (bool, int, float)):
        return value
    text = str(value)
    if not text:
        return text
    return _neutralize_formula_lines(text)


def _write_csv_row(writer: Any, row: List[Any]) -> None:
    writer.writerow([sanitize_csv_cell(cell) for cell in row])


def generate_fleet_summary_csv(
    results: List[Dict[str, Any]],
    output_path: Optional[str] = None,
) -> str:
    """Build standardized Fleet Summary CSV (1 row per host)."""
    headers = [f.header for f in FLEET_SUMMARY_FIELDS]
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(headers)

    for data in results:
        row = []
        for field in FLEET_SUMMARY_FIELDS:
            try:
                val = field.extractor(data)
            except Exception:
                val = ""
            if isinstance(val, str) and field.group != "Groups":
                val = strip_html(val)
            row.append(val if val is not None else "")
        _write_csv_row(writer, row)

    csv_content = buf.getvalue()
    if output_path:
        os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
        with open(output_path, "w", encoding="utf-8", errors="replace", newline="") as f:
            f.write(csv_content)

    return csv_content


def generate_drives_csv(
    results: List[Dict[str, Any]],
    output_path: Optional[str] = None,
) -> str:
    """Build comprehensive Storage & Drive Inventory CSV (1 row per drive)."""
    headers = [
        "Host / IP", "Hostname", "Controller", "Controller FW", "Drive ID",
        "Drive Name", "Model", "Serial Number", "Part Number", "Media Type",
        "Protocol", "Capacity GB", "Category", "HCL Tier", "Drive Health",
        "Endurance Life %", "TBW Written (TB)", "Power-On Hours", "Temperature (°C)",
        "Unsafe Shutdowns", "Behind Tri-Mode", "Form Factor", "Firmware",
        "Media Errors", "Power Cycles", "Available Spare %", "Available Spare Raw", "Thermal Throttled",
        "Source Reported Capacity GB", "Capacity Data Quality",
    ]
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(headers)

    for data in results:
        si = data.get("system") or {}
        ip = str(si.get("ip") or data.get("host") or "").strip()
        host = str(si.get("hostname") or "").strip()
        for ctrl in data.get("storage_subsystem", []):
            ctrl_model = str(ctrl.get("ctrl_model") or ctrl.get("controller_model") or "").strip()
            ctrl_fw = str(ctrl.get("ctrl_firmware") or ctrl.get("firmware_version") or "").strip()
            for d in ctrl.get("drives", []):
                if not d.get("populated", True) and d.get("category") == "Empty":
                    continue
                ctrl_name = prefer_storage_ctrl_display_name(
                    name=d.get("controller_name") or ctrl.get("name"),
                    ctrl_model=ctrl_model,
                    ctrl_id=ctrl.get("id"),
                )
                ep = d.get("endurance_remaining_pct", "")
                if ep in (255, "255", "255%"):
                    ep = "N/A"
                ep_str = f"{ep}%" if (ep != "" and ep != "N/A" and ep is not None) else "N/A"
                tbw = nonnegative_io_total(d.get("tbw_written"))
                _write_csv_row(writer, [
                    ip,
                    host,
                    ctrl_name,
                    ctrl_fw,
                    str(d.get("id") or d.get("bay_slot") or "").strip(),
                    str(d.get("name") or "").strip(),
                    str(d.get("model") or "").strip(),
                    str(d.get("serial_number") or d.get("serial") or "").strip(),
                    str(d.get("part_number") or "").strip(),
                    str(d.get("media_type") or "").strip(),
                    str(d.get("protocol") or "").strip(),
                    drive_capacity_display(d),
                    strip_html(d.get("category", "")),
                    compact_storage_tier_labels(strip_html(d.get("hcl_str") or d.get("status_badge", ""))),
                    strip_html(d.get("drive_health", "")),
                    ep_str,
                    str(tbw) if tbw is not None else "",
                    str(d.get("power_on_hours") if d.get("power_on_hours") is not None else ""),
                    str(d.get("temperature_c") if d.get("temperature_c") is not None else ""),
                    str(d.get("unsafe_shutdowns") if d.get("unsafe_shutdowns") is not None else ""),
                    "Yes" if (d.get("behind_trimode") or d.get("category") == "Unsupported NVMe Tri-Mode") else "No",
                    str(d.get("form_factor_label") or "").strip(),
                    str(d.get("firmware") or "").strip(),
                    d.get("media_errors") if d.get("media_errors") is not None else "Unknown",
                    d.get("power_cycles") if d.get("power_cycles") is not None else "Unknown",
                    d.get("available_spare_pct") if isinstance(d.get("available_spare_pct"), (int, float)) and 0 <= d["available_spare_pct"] <= 100 else "Unknown",
                    d.get("available_spare_pct_raw") if d.get("available_spare_pct_raw") is not None else "",
                    d.get("thermal_throttled") if d.get("thermal_throttled") is not None else "Unknown",
                    d.get("source_reported_capacity_gb", ""),
                    d.get("capacity_data_quality_note", ""),
                ])

    csv_content = buf.getvalue()
    if output_path:
        os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
        with open(output_path, "w", encoding="utf-8", errors="replace", newline="") as f:
            f.write(csv_content)

    return csv_content


def generate_nics_csv(
    results: List[Dict[str, Any]],
    output_path: Optional[str] = None,
) -> str:
    """Build Network Adapters, Ports & Switch Topology CSV (1 row per port)."""
    headers = [
        "Host / IP", "Hostname", "Adapter Name", "Part Number", "Port ID",
        "MAC Address", "Link Status", "Speed Gbps", "Firmware Version",
        "PCI Quad", "CNA / NPAR", "LLDP Switch Name", "LLDP Switch Port",
        "LLDP Chassis ID", "LLDP Mgmt IP",
        "Transceiver Type", "Transceiver Media", "Transceiver Vendor", "Transceiver Part Number",
    ]
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(headers)

    for data in results:
        si = data.get("system") or {}
        ip = str(si.get("ip") or data.get("host") or "").strip()
        host = str(si.get("hostname") or "").strip()

        # Build lookup for LLDP neighbor by port_id / interface / mac
        lldp_lookup: Dict[str, Dict[str, Any]] = {}
        for lldp in data.get("lldp_neighbors", []):
            if lldp.get("local_iface"):
                lldp_lookup[str(lldp["local_iface"]).strip()] = lldp
            if lldp.get("local_mac"):
                lldp_lookup[str(lldp["local_mac"]).strip().lower()] = lldp

        for n in data.get("network_adapters", []):
            nic_name = str(n.get("name") or "Network Adapter").strip()
            pn = str(n.get("part_number") or "").strip()
            if is_unfriendly_nic_name(nic_name, pn):
                cand_m = str(n.get("model") or "").strip()
                if cand_m and not is_unfriendly_nic_name(cand_m, pn):
                    nic_name = cand_m
                elif pn and not is_generic_name(pn):
                    nic_name = pn
            sys_m = str((data.get("system") or {}).get("manufacturer") or "")
            nic_name = clean_oem_adapter_title(nic_name, host_mfg=sys_m, adapter_mfg=str(n.get("manufacturer") or ""), part_number=pn)
            pn = str(n.get("part_number") or "").strip()
            fw = str(n.get("firmware_version") or "").strip()
            pci = str(n.get("pci_quad") or n.get("pci_pair") or "").strip()
            cna_status = "CNA (VIC Virtual)" if n.get("is_vic_virtual") else "CNA & NPAR" if (n.get("is_cna") and n.get("is_npar")) else "CNA" if n.get("is_cna") else "NPAR" if n.get("is_npar") else "Standard"

            for p in n.get("ports", []):
                pid = str(p.get("port_id") or p.get("name") or "").strip()
                mac = str(p.get("mac_address") or "").strip()
                speed = p.get("current_speed_gbps", "")
                link = str(p.get("link_status") or "").strip()

                lldp_info = lldp_lookup.get(pid) or lldp_lookup.get(mac.lower()) or {}
                sw_name = str(lldp_info.get("switch_name") or "").strip()
                sw_port = str(lldp_info.get("switch_port") or "").strip()
                sw_chassis = str(lldp_info.get("chassis_id") or "").strip()
                sw_mgmt = str(lldp_info.get("mgmt_ipv4") or "").strip()

                _write_csv_row(writer, [
                    ip, host, nic_name, pn, pid, mac, link, speed, fw,
                    pci, cna_status, sw_name, sw_port, sw_chassis, sw_mgmt,
                    str(p.get("transceiver_identifier") or "N/A"),
                    str(p.get("transceiver_interface") or "N/A"),
                    str(p.get("transceiver_vendor") or "N/A"),
                    str(p.get("transceiver_part_number") or "N/A"),
                ])

    csv_content = buf.getvalue()
    if output_path:
        os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
        with open(output_path, "w", encoding="utf-8", errors="replace", newline="") as f:
            f.write(csv_content)

    return csv_content


def generate_gpus_csv(
    results: List[Dict[str, Any]],
    output_path: Optional[str] = None,
) -> str:
    """Build GPU & Acceleration Hardware CSV (1 row per accelerator)."""
    headers = [
        "Host / IP", "Hostname", "GPU / Device Name", "Manufacturer",
        "PCIe Slot", "PCIe Gen", "Lanes", "PCI Quad", "Part Number",
        "Serial Number", "Health / State", "VCF AI / vGPU Readiness",
        "Temperature (°C)", "Max Operating Temp (°C)", "Power Brake Status",
    ]
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(headers)

    for data in results:
        si = data.get("system") or {}
        ip = str(si.get("ip") or data.get("host") or "").strip()
        host = str(si.get("hostname") or "").strip()

        for g in data.get("gpu_accelerators", []):
            raw = (str(g.get("name") or "") + " " + str(g.get("manufacturer") or "")).upper()
            vcf_ai = "High (Enterprise AI/LLM)" if any(k in raw for k in ("H100", "H200", "A100", "L40", "MI300")) else "Supported (vGPU / Compute)"
            _write_csv_row(writer, [
                ip,
                host,
                str(g.get("name") or "GPU").strip(),
                str(g.get("manufacturer") or "").strip(),
                str(g.get("slot") or g.get("slot_label") or "").strip(),
                str(g.get("pcie_gen") or "").strip(),
                g.get("lanes", ""),
                str(g.get("pci_quad") or g.get("pci_pair") or "").strip(),
                str(g.get("part_number") or "").strip(),
                str(g.get("serial_number") or "").strip(),
                strip_html(g.get("health", "OK")),
                vcf_ai,
                str(g.get("temperature_c") if g.get("temperature_c") is not None else ""),
                str(g.get("max_operating_temp_c") if g.get("max_operating_temp_c") is not None else ""),
                str(g.get("power_brake_status") or "N/A"),
            ])

    csv_content = buf.getvalue()
    if output_path:
        os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
        with open(output_path, "w", encoding="utf-8", errors="replace", newline="") as f:
            f.write(csv_content)

    return csv_content


def generate_failed_hosts_csv(
    failed_hosts: List[Dict[str, Any]],
    output_path: Optional[str] = None,
) -> str:
    """Build Unreachable / Failed Hosts CSV."""
    headers = ["BMC IP", "Hostname", "Failure Reason", "Stage", "Details"]
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(headers)

    for fh in failed_hosts:
        _write_csv_row(writer, [
            str(fh.get("ip") or "").strip(),
            str(fh.get("hostname") or "Unknown").strip(),
            str(fh.get("reason_label") or fh.get("reason_code") or "Failed").strip(),
            str(fh.get("stage") or "N/A").strip(),
            str(fh.get("detail") or "").strip(),
        ])

    csv_content = buf.getvalue()
    if output_path:
        os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
        with open(output_path, "w", encoding="utf-8", errors="replace", newline="") as f:
            f.write(csv_content)

    return csv_content


def generate_component_evidence_csv(results, output_path=None):
    """Export retained service, sensor, locality, firmware and metric evidence."""
    from vcf_hci.report.evidence_inventory import (
        firmware_context,
        pcie_locality,
        power_context,
        sensor_inventory,
        service_inventory,
        telemetry_inventory,
    )

    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(["Host", "Model", "Capture Timestamp", "Collection Partial", "Section", "Component", "Field", "Value"])
    for data in results:
        system = data.get("system") or {}
        common = [system.get("hostname") or system.get("ip") or "Unknown", system.get("model") or "",
                  data.get("scanned_at") or data.get("timestamp") or "Unknown", bool(data.get("partial_scan"))]
        sections = [("Service", service_inventory(data)), ("Sensors", sensor_inventory(data)),
                    ("PCIe locality", pcie_locality(data)), ("Firmware", firmware_context(data)),
                    ("Telemetry", telemetry_inventory(data)), ("Power", [power_context(data)])]
        license_info = data.get("bmc_license") or {}
        sections.append(("BMC license", [{key: license_info.get(key) for key in ("license_name", "edition", "license_term", "expiry", "status", "source")}]))
        for section, rows in sections:
            for row in rows:
                name = row.get("name") or row.get("id") or section
                for key, value in row.items():
                    _write_csv_row(writer, common + [section, name, key, value if value is not None else "Unknown"])
    content = buf.getvalue()
    if output_path:
        with open(output_path, "w", encoding="utf-8", newline="") as handle:
            handle.write(content)
    return content


def generate_telemetry_completeness_csv(results, output_path=None):
    """Report full and assessed denominators; eligibility is never guessed."""
    from vcf_hci.report.evidence_inventory import telemetry_inventory

    groups = {}
    for data in results:
        for row in telemetry_inventory(data):
            key = (row["name"], row["period"])
            counts = groups.setdefault(key, {"available": 0, "assessed": 0, "statuses": {}})
            counts["available"] += row["status"] == "available"
            counts["assessed"] += bool(row["assessed"])
            counts["statuses"][row["status"]] = counts["statuses"].get(row["status"], 0) + 1
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(["Metric", "Period", "Full Fleet", "Assessed", "Available", "Status", "Hosts"])
    for (metric, period), counts in sorted(groups.items()):
        for status, count in sorted(counts["statuses"].items()):
            _write_csv_row(writer, [metric, period, len(results), counts["assessed"], counts["available"], status, count])
    content = buf.getvalue()
    if output_path:
        with open(output_path, "w", encoding="utf-8", newline="") as handle:
            handle.write(content)
    return content


def generate_firmware_spread_csv(results, output_path=None):
    """Compare like component names within the same OEM and server model."""
    from vcf_hci.report.evidence_inventory import firmware_context

    groups = {}
    for index, data in enumerate(results):
        system = data.get("system") or {}
        for row in firmware_context(data):
            key = (system.get("vendor") or "Unknown", system.get("model") or "Unknown", row["name"] or "Unknown")
            version = row["version"] or "Unknown"
            groups.setdefault(key, {}).setdefault(version, set()).add(index)
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(["OEM", "Server Model", "Component", "Known Version Count", "Version", "Hosts"])
    for key, versions in sorted(groups.items()):
        known = len([v for v in versions if v != "Unknown"])
        for version, hosts in sorted(versions.items()):
            _write_csv_row(writer, list(key) + [known, version, len(hosts)])
    content = buf.getvalue()
    if output_path:
        with open(output_path, "w", encoding="utf-8", newline="") as handle:
            handle.write(content)
    return content


def export_all_csvs(
    results: List[Dict[str, Any]],
    outdir: str,
    obfuscated: bool = False,
    failed_hosts: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, str]:
    """Generate CSV exports into the Inventory-files subfolder of outdir.

    Returns dict mapping artifact name -> absolute filepath.
    """
    outdir = os.path.join(outdir, "Inventory-files")
    prefix = "00_OBFUSCATED_" if obfuscated else "00_"
    os.makedirs(outdir, exist_ok=True)

    if obfuscated:
        _salt = os.urandom(16).hex()
        if results:
            from vcf_hci.obfuscation import obfuscate_host_data
            _needs_obf = any(not r.get("obfuscated") for r in results)
            if _needs_obf:
                results = [
                    obfuscate_host_data(r, f"Host-{i+1}", _salt) if not r.get("obfuscated") else r
                    for i, r in enumerate(results)
                ]
        if failed_hosts:
            from vcf_hci.obfuscation import obfuscate_failed_hosts
            _needs_fh_obf = any(not fh.get("obfuscated") for fh in failed_hosts)
            if _needs_fh_obf:
                failed_hosts = obfuscate_failed_hosts(failed_hosts, salt=_salt, start_idx=len(results) + 1)

    artifacts = {}
    tls_rows = tls_inventory_rows(results)
    if tls_rows:
        path = os.path.join(outdir, sanitize_filename(prefix + "bmc_tls_evidence.csv"))
        with open(path, "w", encoding="utf-8", newline="") as handle:
            writer = csv.writer(handle, lineterminator="\n")
            writer.writerow(TLS_EXPORT_HEADERS)
            writer.writerows([
                "'" + value if value.lstrip().startswith(("=", "+", "-", "@")) else value
                for value in row
            ] for row in tls_rows)
        artifacts["bmc_tls_evidence_csv"] = path
    for key, suffix, generator in (
        ("component_evidence_csv", "component_evidence.csv", generate_component_evidence_csv),
        ("telemetry_completeness_csv", "telemetry_completeness.csv", generate_telemetry_completeness_csv),
        ("firmware_spread_csv", "firmware_spread.csv", generate_firmware_spread_csv),
    ):
        path = os.path.join(outdir, sanitize_filename(prefix + suffix))
        generator(results, path)
        artifacts[key] = path


    # 1. Fleet Summary CSV
    sum_fname = sanitize_filename(f"{prefix}fleet_summary.csv")
    sum_path = os.path.join(outdir, sum_fname)
    generate_fleet_summary_csv(results, sum_path)
    artifacts["fleet_summary_csv"] = sum_path

    # 2. Drives Inventory CSV
    drives_fname = sanitize_filename(f"{prefix}drives_inventory.csv")
    drives_path = os.path.join(outdir, drives_fname)
    generate_drives_csv(results, drives_path)
    artifacts["drives_csv"] = drives_path

    # 3. NICs Inventory CSV
    nics_fname = sanitize_filename(f"{prefix}nics_inventory.csv")
    nics_path = os.path.join(outdir, nics_fname)
    generate_nics_csv(results, nics_path)
    artifacts["nics_csv"] = nics_path

    # 4. GPUs CSV (if any GPUs present)
    has_gpus = any(bool(r.get("gpu_accelerators")) for r in results)
    if has_gpus:
        gpus_fname = sanitize_filename(f"{prefix}gpus_inventory.csv")
        gpus_path = os.path.join(outdir, gpus_fname)
        generate_gpus_csv(results, gpus_path)
        artifacts["gpus_csv"] = gpus_path

    # 5. Failed Hosts CSV (if any failed targets)
    if failed_hosts:
        failed_fname = sanitize_filename(f"{prefix}failed_hosts.csv")
        failed_path = os.path.join(outdir, failed_fname)
        generate_failed_hosts_csv(failed_hosts, failed_path)
        artifacts["failed_hosts_csv"] = failed_path

    return artifacts
