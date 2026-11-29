"""Cross-source Redfish hardware gating and NVMe capacity fallback for MTAT Memory Tiering."""

from __future__ import annotations

from decimal import Decimal
from typing import Any, Dict, List, Mapping, Optional, Sequence

from vcf_hci.hcl.cross_reference import detect_qlc_nvme
from vcf_hci.hcl.memory_tiering import memory_tiering_matches
from vcf_hci.plugins.mtat.models import HostRow
from vcf_hci.plugins.mtat.numbers import quantize

# 4 TiB = 4 * 1024^4 bytes = 4,398,046,511,104 bytes = 4398.046511104 GB (decimal GB)
MAX_NVME_TIER_GB_PER_HOST = Decimal("4398.046511104")
DEFAULT_RAID1_MIRRORING = True


def _norm_host(value: Any) -> str:
    text = str(value or "").strip().lower().rstrip(".")
    if not text or text in ("unknown", "none", "n/a", "localhost", "—", "-"):
        return ""
    return text


def _short_host(value: str) -> str:
    if not value:
        return ""
    parts = value.split(".")
    if len(parts) == 4 and all(p.isdigit() for p in parts):
        return value
    return parts[0]


def _host_tokens(host_data: Mapping[str, Any]) -> set[str]:
    tokens: set[str] = set()
    sys_info = host_data.get("system") or {}
    host_os = host_data.get("host_os") or {}
    vsphere_ctx = host_data.get("vsphere_context") or {}
    candidates = (
        vsphere_ctx.get("esxi_host"),
        host_os.get("hostname"),
        sys_info.get("dns_name"),
        sys_info.get("hostname"),
        sys_info.get("ip"),
        sys_info.get("bmc_ip"),
        host_data.get("host"),
    )
    for raw in candidates:
        tok = _norm_host(raw)
        if tok:
            tokens.add(tok)
            short = _short_host(tok)
            if short:
                tokens.add(short)
    return tokens


def match_redfish_host(
    mtat_host_name: str,
    redfish_hosts: Sequence[Mapping[str, Any]],
) -> Optional[Mapping[str, Any]]:
    """Find the Redfish host dict matching an MTAT ESXi host name."""
    target = _norm_host(mtat_host_name)
    if not target:
        return None
    target_short = _short_host(target)
    for host_data in redfish_hosts:
        if not isinstance(host_data, Mapping):
            continue
        tokens = _host_tokens(host_data)
        if target in tokens or (target_short and target_short in tokens):
            return host_data
    return None


def _is_nvme_drive(drive: Mapping[str, Any]) -> bool:
    if not drive.get("populated", True):
        return False
    category = str(drive.get("category") or "")
    if drive.get("is_boot") or category == "Boot Device":
        return False
    protocol = str(drive.get("protocol") or "").upper()
    if protocol:
        return "NVME" in protocol or "PCIE" in protocol
    combined = f"{category} {drive.get('model') or ''} {drive.get('interface') or ''}".upper()
    return "NVME" in combined


def _is_qlc_drive(drive: Mapping[str, Any]) -> bool:
    if drive.get("is_qlc"):
        return True
    nand = str(drive.get("nand_type") or drive.get("flash_type") or "").upper()
    if "QLC" in nand:
        return True
    category = str(drive.get("category") or "").upper()
    if "QLC" in category:
        return True
    model = str(drive.get("model") or "")
    return bool(model and detect_qlc_nvme(model))


def _is_trimode_drive(drive: Mapping[str, Any], ctrl: Mapping[str, Any]) -> bool:
    if drive.get("behind_trimode"):
        return True
    if str(drive.get("category") or "") == "Unsupported NVMe Tri-Mode":
        return True
    if ctrl.get("is_trimode"):
        return True
    ctrl_text = f"{ctrl.get('model') or ''} {ctrl.get('name') or ''}".lower()
    return "tri-mode" in ctrl_text or "trimode" in ctrl_text


def _drive_capacity_gb(drive: Mapping[str, Any]) -> Decimal:
    cap_bytes = drive.get("capacity_bytes")
    if cap_bytes is not None:
        try:
            b_val = Decimal(str(cap_bytes))
            if b_val > 0:
                return quantize(b_val / Decimal("1000000000"), 3)
        except Exception:
            pass
    raw_gb = drive.get("capacity_gb")
    if raw_gb is None or raw_gb == "":
        return Decimal(0)
    try:
        val = Decimal(str(raw_gb))
    except Exception:
        return Decimal(0)
    if val <= 0:
        return Decimal(0)
    unit = str(drive.get("capacity_unit") or drive.get("capacity_units") or "").upper()
    if unit == "GIB":
        return quantize(val * Decimal("1.073741824"), 3)
    return quantize(val, 3)


def _pcie_link_degraded(item: Mapping[str, Any]) -> Optional[str]:
    """Return a short advisory description if a PCIe device/link shows degradation."""
    link = item.get("pcie_link") if isinstance(item.get("pcie_link"), Mapping) else item
    if not isinstance(link, Mapping):
        return None
    label = str(item.get("name") or item.get("model") or item.get("slot") or "PCIe device")
    if link.get("degraded") or link.get("link_degraded"):
        return f"{label} PCIe link degraded"
    status_str = str(link.get("link_status") or link.get("pcie_link_status") or "").lower()
    if any(tok in status_str for tok in ("degraded", "downshift", "downgraded")):
        return f"{label} ({status_str})"
    try:
        cur_w = int(link.get("current_width") or link.get("lanes_in_use") or 0)
        max_w = int(link.get("max_width") or link.get("max_lanes") or 0)
        if cur_w > 0 and max_w > 0 and cur_w < max_w:
            return f"{label} PCIe width x{cur_w} < max x{max_w}"
    except (TypeError, ValueError):
        pass
    try:
        cur_s = float(link.get("current_speed_gts") or link.get("current_gen") or 0)
        max_s = float(link.get("max_speed_gts") or link.get("max_gen") or 0)
        if cur_s > 0 and max_s > 0 and cur_s < max_s:
            return f"{label} PCIe speed {cur_s:g} < max {max_s:g}"
    except (TypeError, ValueError):
        pass
    return None


def evaluate_host_redfish_gate(
    host_data: Mapping[str, Any],
    json_hcl: Optional[dict] = None,
) -> Dict[str, Any]:
    """Evaluate Redfish hardware-gating rules for MTAT Memory Tiering on a single host.

    Rules:
    - QLC NVMe = Unsupported (hard block).
    - Tri-Mode RAID = Supported, Not Recommended (warning/advisory, NOT hard block).
    - Intel VMD / PCIe link degradation = advisory.
    - Mixed-Use NVMe HCL only (no RI-TLC smaller-namespace redeployment).
    """
    qlc_models: List[str] = []
    trimode_models: List[str] = []
    mixed_use_hcl_count = 0
    hcl_nvme_gb = Decimal(0)
    non_qlc_nvme_gb = Decimal(0)
    non_qlc_nvme_count = 0
    vmd_detected = bool((host_data.get("bios_checks") or {}).get("vmd_enabled_flag"))
    pcie_issues: List[str] = []

    for ctrl in host_data.get("storage_subsystem") or ():
        if not isinstance(ctrl, Mapping):
            continue
        if ctrl.get("is_vmd"):
            vmd_detected = True
        ctrl_pcie = _pcie_link_degraded(ctrl)
        if ctrl_pcie:
            pcie_issues.append(ctrl_pcie)
        for drive in ctrl.get("drives") or ():
            if not isinstance(drive, Mapping):
                continue
            if not _is_nvme_drive(drive):
                continue
            if drive.get("behind_vmd"):
                vmd_detected = True
            drv_pcie = _pcie_link_degraded(drive)
            if drv_pcie:
                pcie_issues.append(drv_pcie)

            model = str(drive.get("model") or drive.get("name") or "NVMe Drive").strip()
            cap_gb = _drive_capacity_gb(drive)

            # 1. QLC NVMe is a hard block (Unsupported)
            if _is_qlc_drive(drive):
                qlc_models.append(model)
                continue

            # 2. Tri-Mode RAID is Supported, Not Recommended (advisory, NOT hard block)
            if _is_trimode_drive(drive, ctrl):
                trimode_models.append(model)

            non_qlc_nvme_count += 1
            non_qlc_nvme_gb += cap_gb

            # 3. Mixed-Use NVMe HCL check (intentionally excludes RI-TLC namespace redeployment)
            if memory_tiering_matches(dict(drive), json_hcl):
                mixed_use_hcl_count += 1
                hcl_nvme_gb += cap_gb

    for pdev in host_data.get("pcie_devices") or ():
        if not isinstance(pdev, Mapping):
            continue
        dev_class = str(pdev.get("device_class") or pdev.get("class") or pdev.get("name") or "").lower()
        if any(k in dev_class for k in ("nvme", "storage", "massstorage", "raid", "ssd", "vmd")):
            issue = _pcie_link_degraded(pdev)
            if issue and issue not in pcie_issues:
                pcie_issues.append(issue)

    blocked_reasons: List[str] = []
    advisories: List[str] = []

    qlc_hard_block = bool(qlc_models) and (non_qlc_nvme_count == 0)
    if qlc_hard_block:
        blocked_reasons.append(
            "QLC NVMe detected (%s): Unsupported for Memory Tiering (hard block)."
            % ", ".join(sorted(set(qlc_models)))
        )
    elif qlc_models:
        advisories.append(
            "QLC NVMe drive(s) detected (%s): Unsupported for Memory Tiering and excluded from usable tiering capacity."
            % ", ".join(sorted(set(qlc_models)))
        )

    if trimode_models:
        advisories.append(
            "Tri-Mode RAID NVMe detected (%s): Supported, Not Recommended for Memory Tiering "
            "(advisory only; direct PCIe NVMe attachment is recommended for optimal latency)."
            % ", ".join(sorted(set(trimode_models)))
        )

    if vmd_detected:
        advisories.append(
            "Intel VMD is enabled on this host: verify native ESXi NVMe pass-through requirements for Memory Tiering."
        )

    if pcie_issues:
        advisories.append(
            "PCIe link advisory: %s." % "; ".join(pcie_issues[:5])
        )

    if qlc_hard_block:
        status = "Unsupported"
    elif trimode_models:
        status = "Supported, Not Recommended"
    else:
        status = "Supported"

    physical_nvme_gb = hcl_nvme_gb if hcl_nvme_gb > 0 else non_qlc_nvme_gb

    return {
        "status": status,
        "hard_block": qlc_hard_block,
        "qlc_blocked": qlc_hard_block,
        "qlc_present": bool(qlc_models),
        "trimode_advisory": bool(trimode_models),
        "vmd_advisory": vmd_detected,
        "pcie_link_advisory": bool(pcie_issues),
        "blocked_reasons": blocked_reasons,
        "advisories": advisories,
        "mixed_use_hcl_count": mixed_use_hcl_count,
        "physical_nvme_gb": float(quantize(physical_nvme_gb, 3)),
        "qlc_models": sorted(set(qlc_models)),
        "trimode_models": sorted(set(trimode_models)),
    }


def evaluate_cluster_redfish_gate(
    hosts: Sequence[HostRow],
    redfish_hosts: Optional[Sequence[Mapping[str, Any]]],
    json_hcl: Optional[dict] = None,
) -> Dict[str, Any]:
    """Evaluate Redfish hardware gating and NVMe capacity fallback across an MTAT cluster."""
    if not redfish_hosts:
        return {
            "evaluated": False,
            "matched_hosts": 0,
            "status": "Not Evaluated",
            "hard_block": False,
            "qlc_blocked": False,
            "trimode_advisory": False,
            "vmd_advisory": False,
            "pcie_link_advisory": False,
            "blocked_reasons": [],
            "advisories": [],
            "host_gates": {},
            "nvme_fallback_by_host": {},
        }

    host_gates: Dict[str, Dict[str, Any]] = {}
    nvme_fallback_by_host: Dict[str, Decimal] = {}
    blocked_reasons: List[str] = []
    advisories: List[str] = []
    any_hard_block = False
    any_trimode = False
    any_vmd = False
    any_pcie = False

    for row in hosts:
        matched = match_redfish_host(row.host_name, redfish_hosts)
        if matched is None:
            continue
        gate = evaluate_host_redfish_gate(matched, json_hcl=json_hcl)
        host_gates[row.host_name] = gate
        if gate["hard_block"]:
            any_hard_block = True
            for reason in gate["blocked_reasons"]:
                blocked_reasons.append(f"{row.host_name}: {reason}")
        if gate["trimode_advisory"]:
            any_trimode = True
        if gate["vmd_advisory"]:
            any_vmd = True
        if gate["pcie_link_advisory"]:
            any_pcie = True
        for adv in gate["advisories"]:
            advisories.append(f"{row.host_name}: {adv}")

        # Pass Redfish physical nvme_gb fallback when esxcli/vCenter returns Unknown or None
        if (row.nvme_gb is None or str(row.tiering).strip().lower() == "unknown") and not gate["hard_block"]:
            if gate["physical_nvme_gb"] > 0:
                nvme_fallback_by_host[row.host_name] = Decimal(str(gate["physical_nvme_gb"]))

    if not host_gates:
        return {
            "evaluated": False,
            "matched_hosts": 0,
            "status": "Not Evaluated",
            "hard_block": False,
            "qlc_blocked": False,
            "trimode_advisory": False,
            "vmd_advisory": False,
            "pcie_link_advisory": False,
            "blocked_reasons": [],
            "advisories": [],
            "host_gates": {},
            "nvme_fallback_by_host": {},
        }

    if any_hard_block:
        cluster_status = "Unsupported"
    elif any_trimode:
        cluster_status = "Supported, Not Recommended"
    else:
        cluster_status = "Supported"

    return {
        "evaluated": True,
        "matched_hosts": len(host_gates),
        "status": cluster_status,
        "hard_block": any_hard_block,
        "qlc_blocked": any_hard_block,
        "trimode_advisory": any_trimode,
        "vmd_advisory": any_vmd,
        "pcie_link_advisory": any_pcie,
        "blocked_reasons": blocked_reasons,
        "advisories": advisories,
        "host_gates": host_gates,
        "nvme_fallback_by_host": {k: float(v) for k, v in nvme_fallback_by_host.items()},
    }
