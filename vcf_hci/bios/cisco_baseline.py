"""
VCF Readiness Tool — Cisco UCS BIOS Golden Baseline Drift Engine.

Evaluates Cisco UCS (C-Series rack, B-Series blade, X-Series modular) BIOS configuration
against Broadcom VCF 9.1 and vSAN Express Storage Architecture (ESA) recommended golden
performance baselines, incorporating official guidance from Cisco UCS Performance Tuning
Guides across server generations (M4, M5, M6, M7, M8) and VMware vSphere 9.0 Performance
Best Practices.

Clean-room implementation using Python 3.9+ standard library only.
Strictly non-destructive and read-only.
"""
import logging
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger("vcf_assess")

VMWARE_PERF_GUIDE_TITLE = "VMware vSphere 9.0 Performance Best Practices"
VMWARE_PERF_GUIDE_URL = "https://www.vmware.com/docs/vsphere-esxi-vcenter-server-90-performance-best-practices"
VCF_ARCH_GUIDE_URL = "https://docs.vmware.com/en/VMware-Cloud-Foundation/index.html"

_ENABLED_SUBSTRINGS = ("enabled", "true", "1", "enable", "auto", "platform-default")
_ENABLED_EXACT = ("enabled", "true", "1", "enable")
_DISABLED_EXACT = ("disabled", "false", "0", "disable")
_DISABLED_SUBSTRINGS = ("disabled", "off", "0", "disable")

# Generation-specific Cisco UCS Performance Tuning Whitepapers
CISCO_TUNING_GUIDES = {
    "M4-Intel": {
        "title": "Cisco UCS M4 Performance Tuning Guide",
        "url": "https://www.cisco.com/c/dam/global/zh_cn/partners/liangjian/files/ucs/whitepaper/cisco_unified_computing_system_bios_settings.pdf",
        "generation": "M4",
        "platform": "Cisco UCS M4 (Intel Xeon E5 v3/v4)",
    },
    "M5-Intel": {
        "title": "Performance Tuning Guide for Cisco UCS M5 Servers",
        "url": "https://www.cisco.com/c/en/us/products/collateral/servers-unified-computing/ucs-b-series-blade-servers/white-paper-c11-744678.html",
        "generation": "M5",
        "platform": "Cisco UCS M5 (Intel Xeon Scalable 1st/2nd Gen)",
    },
    "M5-AMD": {
        "title": "Performance Tuning for Cisco UCS C125 M5 with AMD EPYC",
        "url": "https://www.cisco.com/c/en/us/products/collateral/servers-unified-computing/ucs-c-series-rack-servers/performance-tuning-guide.pdf",
        "generation": "M5",
        "platform": "Cisco UCS C125 M5 (AMD EPYC 7001/7002)",
    },
    "M6-Intel": {
        "title": "Performance Tuning Guide for Cisco UCS M6 Servers",
        "url": "https://www.cisco.com/c/en/us/products/collateral/servers-unified-computing/ucs-b-series-blade-servers/performance-tuning-guide-ucs-m6-servers.html#BIOSsettingsforCiscoUCSM6servers",
        "generation": "M6",
        "platform": "Cisco UCS M6 (Intel Xeon Scalable 3rd Gen Ice Lake)",
    },
    "M6-AMD": {
        "title": "Performance Tuning for Cisco UCS C225 M6 and C245 M6 with AMD EPYC",
        "url": "https://www.cisco.com/c/en/us/products/collateral/servers-unified-computing/ucs-c-series-rack-servers/performance-tuning-wp.html",
        "generation": "M6",
        "platform": "Cisco UCS M6 (AMD EPYC 7003 Milan)",
    },
    "M7-Intel": {
        "title": "Performance Tuning Best Practices Guide for Cisco UCS M7 Platforms",
        "url": "https://www.cisco.com/c/en/us/products/collateral/servers-unified-computing/ucs-b-series-blade-servers/ucs-m7-platforms-wp.html",
        "generation": "M7",
        "platform": "Cisco UCS M7 (Intel Xeon Scalable 4th/5th Gen Sapphire/Emerald Rapids)",
    },
    "M8-Intel": {
        "title": "BIOS Performance and Workload Tuning Guide for Cisco UCS M8 Platforms",
        "url": "https://www.cisco.com/c/en/us/products/collateral/servers-unified-computing/ucs-c-series-rack-servers/bios-tuning-guide-ucs-m8-intel-xeon-wp.html",
        "generation": "M8",
        "platform": "Cisco UCS M8 (Intel Xeon 6)",
    },
    "M8-AMD": {
        "title": "Performance Tuning for Cisco UCS M8 Platforms with AMD EPYC",
        "url": "https://www.cisco.com/c/en/us/products/collateral/servers-unified-computing/ucs-c-series-rack-servers/ucs-c245-m8-rack-ser-4th-gen-amd-epyc-pro-wp.html",
        "generation": "M8",
        "platform": "Cisco UCS M8 (AMD EPYC 9004/9005 Genoa/Turin)",
    },
}

# Table-driven specs for binary Enabled/Disabled baseline checks
_BINARY_RULE_SPECS: Dict[str, Dict[str, Any]] = {
    "ProcVirtualization": {
        "keys": ("CbsCmnCpuSvmMode", "IntelVT", "ProcVirtualization", "SVM Mode", "SvmMode"),
        "setting_name": "Hardware Virtualization (Intel VT / AMD-V)",
        "expected_value": "Enabled",
        "tokens": _ENABLED_SUBSTRINGS,
        "match_mode": "substring",
        "drift_severity": "blocker",
        "compliant_rationale": (
            "Hardware-assisted CPU virtualization is Enabled. Required for VMware ESXi 64-bit hypervisor execution."
        ),
        "drift_rationale": (
            "Hardware virtualization is Disabled ({val}). ESXi cannot run 64-bit virtual machines. "
            "Critical Blocker: Enable Intel VT / AMD-V in BIOS."
        ),
        "na_rationale": "Hardware virtualization attribute not exposed in BIOS telemetry.",
        "citation_suffix": "Processor Configuration",
    },
    "VtdSupport": {
        "keys": ("CbsCmnGnbNbIOMMU", "CbsCmnGnbNbIommu", "AmdIoMmu", "IntelVTD", "VtdSupport", "IOMMU", "Iommu"),
        "setting_name": "Directed I/O (Intel VT-d / AMD IOMMU)",
        "expected_value": "Enabled",
        "tokens": _ENABLED_SUBSTRINGS,
        "match_mode": "substring",
        "drift_severity": "blocker",
        "compliant_rationale": (
            "Intel VT for Directed I/O (VT-d / AMD IOMMU) is Enabled (or Auto). "
            "Required for DMA isolation, memory protection, and PCIe passthrough."
        ),
        "drift_rationale": (
            "Directed I/O is Disabled ({val}). ESXi requires VT-d / IOMMU for device memory isolation "
            "and direct DMA. Critical Blocker: Enable in BIOS."
        ),
        "na_rationale": "Directed I/O attribute not exposed in BIOS telemetry.",
        "citation_suffix": "Processor Configuration",
    },
    "LogicalProc": {
        "keys": ("CbsCmnCpuSmtCtrl", "IntelHyperThread", "LogicalProc", "SMT Mode", "SmtMode"),
        "setting_name": "Hyper-Threading / SMT",
        "expected_value": "Enabled",
        "tokens": _ENABLED_SUBSTRINGS,
        "match_mode": "substring",
        "drift_severity": "warning",
        "compliant_rationale": (
            "Logical Processor / Hyper-Threading is Enabled. "
            "Maximizes vCPU scheduling capacity and compute throughput."
        ),
        "drift_rationale": (
            "Hyper-Threading is Disabled ({val}). Available logical cores are halved, "
            "reducing VM consolidation density. Recommended: Enabled."
        ),
        "na_rationale": "Hyper-Threading attribute not exposed in BIOS telemetry.",
        "citation_suffix": "Processor Configuration",
    },
    "ProcTurboMode": {
        "keys": ("CbsCmnCpuCpb", "IntelTurboBoostTech", "ProcTurboMode", "Core Performance Boost", "CorePerformanceBoost"),
        "setting_name": "Processor Turbo Boost",
        "expected_value": "Enabled",
        "tokens": _ENABLED_SUBSTRINGS,
        "match_mode": "substring",
        "drift_severity": "warning",
        "compliant_rationale": (
            "Processor Turbo Boost is Enabled. Allows processors to opportunistically "
            "exceed base operating frequencies under workload demand."
        ),
        "drift_rationale": (
            "Turbo Boost is Disabled ({val}). Processors are locked to base clock frequencies, "
            "degrading peak compute throughput. Recommended: Enabled."
        ),
        "na_rationale": "Processor Turbo Boost attribute not exposed in BIOS telemetry.",
        "citation_suffix": "Processor Configuration",
    },
    "SpeedStep": {
        "keys": ("EnhancedIntelSpeedStep", "SpeedStep"),
        "setting_name": "Enhanced Intel SpeedStep (EIST)",
        "expected_value": "Enabled",
        "tokens": _ENABLED_EXACT,
        "match_mode": "exact",
        "drift_severity": "info",
        "compliant_rationale": (
            "Enhanced Intel SpeedStep is Enabled. Permits ESXi host power policies to regulate dynamic P-states."
        ),
        "drift_rationale": (
            "Enhanced Intel SpeedStep is Disabled ({val}). "
            "Processor operates at static frequency without dynamic P-state scaling."
        ),
        "na_rationale": "SpeedStep attribute not exposed in BIOS telemetry.",
        "citation": "vSphere 9.0 Performance Best Practices, Power Management (p. 22)",
        "citation_url": VMWARE_PERF_GUIDE_URL,
    },
    "NUMAOptimize": {
        "keys": ("NUMAOptimize",),
        "setting_name": "NUMA Optimization",
        "expected_value": "Enabled",
        "tokens": _ENABLED_EXACT,
        "match_mode": "exact",
        "drift_severity": "warning",
        "compliant_rationale": (
            "NUMA Optimization is Enabled (Platform Default). "
            "Hardware NUMA topology is exposed directly to the ESXi hypervisor."
        ),
        "drift_rationale": (
            "NUMA Optimization is Disabled ({val}). Memory is interleaved across sockets, "
            "hiding NUMA topology from ESXi. Recommended: Enabled."
        ),
        "na_rationale": "NUMA Optimization attribute not exposed in BIOS telemetry.",
        "citation": "vSphere 9.0 Performance Best Practices, NUMA Considerations (p. 23)",
        "citation_url": VMWARE_PERF_GUIDE_URL,
    },
    "HardwarePrefetch": {
        "keys": ("HardwarePrefetch", "AdjacentCacheLinePrefetch"),
        "setting_name": "Hardware & Cache Prefetchers",
        "expected_value": "Enabled",
        "tokens": _ENABLED_EXACT,
        "match_mode": "exact",
        "drift_severity": "warning",
        "compliant_rationale": (
            "Hardware & Cache Line Prefetchers are Enabled (Platform Default). "
            "Data prefetching active across caches for sequential memory streaming."
        ),
        "drift_rationale": (
            "Hardware Prefetcher is Disabled ({val}). Degrades memory streaming throughput "
            "for virtual machine workloads. Recommended: Enabled."
        ),
        "na_rationale": "Hardware Prefetcher attribute not exposed in BIOS telemetry.",
        "citation_suffix": "Processor Configuration",
    },
    "OptimizedPowerMode": {
        "keys": ("OptimizedPowerMode",),
        "setting_name": "Optimized Power Mode (M8 Intel)",
        "expected_value": "Disabled",
        "tokens": _DISABLED_SUBSTRINGS,
        "match_mode": "substring",
        "ignore_not_exposed": True,
        "drift_severity": "warning",
        "compliant_rationale": (
            "Optimized Power Mode is Disabled. Ensures maximum deterministic performance "
            "without uncore frequency throttling."
        ),
        "drift_rationale": (
            "Optimized Power Mode is Enabled ({val}). "
            "Cisco recommends Disabled for enterprise virtualization workloads."
        ),
        "na_rationale": "Optimized Power Mode attribute not exposed on this server generation.",
        "citation_suffix": "BIOS Settings for Cisco UCS M8 Intel",
    },
}


def _is_amd_cpu(cpu_info: Optional[Dict[str, Any]]) -> bool:
    """Check if processor architecture is AMD EPYC."""
    if not isinstance(cpu_info, dict):
        return False
    arch = str(cpu_info.get("architecture") or "").lower()
    model = str(cpu_info.get("model") or "").lower()
    return "amd" in model or "zen" in arch or "epyc" in model


def get_cisco_tuning_guide(
    model: Optional[str] = None,
    bios_version: Optional[str] = None,
    cpu_info: Optional[Dict[str, Any]] = None,
) -> Dict[str, str]:
    """Identify the generation-specific Cisco UCS Performance Tuning Guide.

    Determines server generation (M4-M8) and CPU vendor (Intel vs AMD) from
    model string (e.g. UCSC-C240-M6S, UCSB-B200-M5, UCSC-C245-M8), BIOS version,
    or CPU telemetry.

    Returns:
        Dict with keys: 'title', 'url', 'generation', 'platform'.
    """
    m_str = str(model or "").upper()
    bv_str = str(bios_version or "").upper()
    is_amd = _is_amd_cpu(cpu_info)

    # Specific AMD model prefixes in Cisco UCS
    if any(k in m_str for k in ("C125", "C225", "C245")):
        if is_amd or "AMD" in m_str:
            is_amd = True

    # Generation pattern match
    gen = "M6"  # sensible baseline default
    if "M8" in m_str or "M8" in bv_str:
        gen = "M8"
    elif "M7" in m_str or "M7" in bv_str:
        gen = "M7"
    elif "M6" in m_str or "M6" in bv_str:
        gen = "M6"
    elif "M5" in m_str or "M5" in bv_str:
        gen = "M5"
    elif "M4" in m_str or "M4" in bv_str:
        gen = "M4"
    else:
        cpu_model = str((cpu_info or {}).get("model") or "").lower()
        if "xeon 6" in cpu_model or "granite" in cpu_model:
            gen = "M8"
        elif any(k in cpu_model for k in ("sapphire", "emerald", "84", "85", "64", "65", "54", "55")):
            gen = "M7"
        elif any(k in cpu_model for k in ("ice lake", "83", "63", "53", "43", "milan", "7003")):
            gen = "M6"
        elif any(k in cpu_model for k in ("cascade", "skylake", "82", "81", "62", "61", "rome", "7002")):
            gen = "M5"
        elif any(k in cpu_model for k in ("v3", "v4", "e5-26")):
            gen = "M4"

    key = f"{gen}-AMD" if is_amd else f"{gen}-Intel"
    return CISCO_TUNING_GUIDES.get(key, CISCO_TUNING_GUIDES["M6-Intel"])


def _make_rule(
    attribute: str,
    setting_name: str,
    current_value: str,
    expected_value: str,
    severity: Optional[str],
    status: str,
    rationale: str,
    citation: str,
    citation_url: str,
) -> Dict[str, Any]:
    """Build a canonical Cisco BIOS baseline rule evaluation record."""
    return {
        "attribute": attribute,
        "setting_name": setting_name,
        "current_value": current_value,
        "expected_value": expected_value,
        "severity": severity,
        "status": status,
        "rationale": rationale,
        "citation": citation,
        "citation_url": citation_url,
    }


def _first_attr(
    attrs: Dict[str, Any],
    keys: Tuple[str, ...],
    ignore_not_exposed: bool = False,
) -> Optional[str]:
    """Return the first non-empty string value among candidate attribute keys."""
    raw = None
    for key in keys:
        candidate = attrs.get(key)
        if candidate:
            raw = candidate
            break
    if raw is None:
        return None
    val = str(raw).strip()
    if not val:
        return None
    if ignore_not_exposed and val.lower() == "not exposed":
        return None
    return val


def _eval_binary_rule(
    attrs: Dict[str, Any],
    attribute: str,
    guide_title: str,
    guide_url: str,
) -> Dict[str, Any]:
    """Evaluate a table-driven binary Enabled/Disabled Cisco BIOS rule."""
    spec = _BINARY_RULE_SPECS[attribute]
    citation = spec.get("citation") or f"{guide_title}, {spec['citation_suffix']}"
    citation_url = spec.get("citation_url") or guide_url
    val = _first_attr(attrs, spec["keys"], ignore_not_exposed=spec.get("ignore_not_exposed", False))
    if val is None:
        return _make_rule(
            attribute,
            spec["setting_name"],
            "Not Exposed",
            spec["expected_value"],
            None,
            "not_applicable",
            spec["na_rationale"],
            citation,
            citation_url,
        )
    val_lower = val.lower()
    if spec["match_mode"] == "exact":
        is_ok = val_lower in spec["tokens"]
    else:
        is_ok = any(tok in val_lower for tok in spec["tokens"])
    if is_ok:
        return _make_rule(
            attribute,
            spec["setting_name"],
            val,
            spec["expected_value"],
            None,
            "compliant",
            spec["compliant_rationale"],
            citation,
            citation_url,
        )
    return _make_rule(
        attribute,
        spec["setting_name"],
        val,
        spec["expected_value"],
        spec["drift_severity"],
        "drifted",
        spec["drift_rationale"].format(val=val),
        citation,
        citation_url,
    )


def _eval_vmd_rule(attrs: Dict[str, Any], is_esa_candidate: bool) -> Dict[str, Any]:
    """Rule 6: Intel Volume Management Device (VMD)."""
    citation = "VMware Cloud Foundation 9.1 Architecture Guide — vSAN ESA Storage Requirements"
    val = _first_attr(attrs, ("VMDEnable", "VmdSupport"))
    if val is None:
        return _make_rule(
            "VmdSupport", "Intel Volume Management Device (VMD)", "Not Exposed", "Disabled",
            None, "not_applicable", "Intel VMD attribute not exposed in BIOS telemetry.",
            citation, VCF_ARCH_GUIDE_URL,
        )
    if val.lower() in _DISABLED_EXACT:
        return _make_rule(
            "VmdSupport", "Intel Volume Management Device (VMD)", val, "Disabled",
            None, "compliant",
            "Intel VMD is Disabled in BIOS (Platform Default). Native PCIe pass-through mode active for vSAN ESA NVMe SSDs.",
            citation, VCF_ARCH_GUIDE_URL,
        )
    sev = "blocker" if is_esa_candidate else "warning"
    return _make_rule(
        "VmdSupport", "Intel Volume Management Device (VMD)", val, "Disabled",
        sev, "drifted",
        (
            f"Intel VMD is Enabled ({val}). For vSAN ESA, Intel VMD must be Disabled in BIOS to permit native NVMe driver "
            f"direct attachment. {'Critical Blocker for vSAN ESA.' if is_esa_candidate else 'Recommended Disabled for native NVMe performance.'}"
        ),
        citation, VCF_ARCH_GUIDE_URL,
    )


def _eval_memory_ras(attrs: Dict[str, Any], guide_title: str, guide_url: str) -> Dict[str, Any]:
    """Rule 7: Memory RAS (SelectMemoryRAS)."""
    citation = f"{guide_title}, Memory RAS Configuration"
    val = _first_attr(attrs, ("SelectMemoryRAS", "MemOpMode"))
    if val is None:
        return _make_rule(
            "MemOpMode", "Memory RAS Configuration", "Not Exposed", "ADDDC Sparing",
            None, "not_applicable", "Memory RAS attribute not exposed in BIOS telemetry.",
            citation, guide_url,
        )
    v_low = val.lower()
    if "adddc" in v_low:
        return _make_rule(
            "MemOpMode", "Memory RAS Configuration", val, "ADDDC Sparing / Maximum Performance",
            None, "compliant",
            (
                "ADDDC Sparing is active (Cisco Platform Default & Virtualization Recommended). Adaptive Double Device Data "
                "Correction provides enterprise DRAM rank fault tolerance with minimal latency overhead."
            ),
            citation, guide_url,
        )
    if "max" in v_low or "perf" in v_low:
        return _make_rule(
            "MemOpMode", "Memory RAS Configuration", val, "ADDDC Sparing / Maximum Performance",
            None, "compliant",
            "Maximum Performance mode active. Standard ECC operation without sparing overhead; full memory bandwidth available.",
            citation, guide_url,
        )
    if "mirror" in v_low:
        return _make_rule(
            "MemOpMode", "Memory RAS Configuration", val, "ADDDC Sparing / Maximum Performance",
            "warning", "drifted",
            (
                f"Memory Mirroring is active ({val}). 50% of installed memory capacity is consumed as mirror redundancy. "
                "Re-validate vSAN node usable RAM sizing."
            ),
            "vSphere 9.0 Performance Best Practices, Memory Configuration", VMWARE_PERF_GUIDE_URL,
        )
    return _make_rule(
        "MemOpMode", "Memory RAS Configuration", val, "ADDDC Sparing / Maximum Performance",
        "info", "compliant", f"Memory RAS operating mode is {val}.", citation, guide_url,
    )


def _eval_sub_numa_clustering(attrs: Dict[str, Any], guide_title: str, guide_url: str) -> Dict[str, Any]:
    """Rule 9: Sub-NUMA Clustering (SNC) / AMD NPS."""
    citation = f"{guide_title}, Memory Configuration"
    val = _first_attr(attrs, ("SNC", "SubNumaCluster", "NumaNodesPerSocket"))
    if val is None:
        return _make_rule(
            "SubNumaCluster", "Sub-NUMA Clustering (SNC)", "Not Exposed", "Disabled",
            None, "not_applicable", "Sub-NUMA Clustering attribute not exposed in BIOS telemetry.",
            citation, guide_url,
        )
    if val.lower() in ("disabled", "auto", "off", "1", "nps1"):
        rationale = "Sub-NUMA Clustering is Disabled (Platform Default). Sockets exposed as single NUMA domains, optimal for general-purpose virtualization."
    else:
        rationale = f"Sub-NUMA Clustering is set to {val}. Sockets partitioned into sub-NUMA domains; ensure VMs are sized to fit within cluster boundaries."
    return _make_rule(
        "SubNumaCluster", "Sub-NUMA Clustering (SNC)", val, "Disabled / SNC2",
        None, "compliant", rationale, citation, guide_url,
    )


def _eval_cpu_perf_profile(attrs: Dict[str, Any], guide_title: str, guide_url: str) -> Dict[str, Any]:
    """Rule 10: CPU Performance Profile."""
    citation = f"{guide_title}, BIOS Profile Settings"
    val = _first_attr(attrs, ("CPUPerformance", "SysProfile"))
    if val is None:
        return _make_rule(
            "SysProfile", "CPU Performance Profile", "Not Exposed", "Enterprise",
            None, "not_applicable", "CPU Performance profile attribute not exposed in BIOS telemetry.",
            citation, guide_url,
        )
    v_low = val.lower()
    if any(k in v_low for k in ("enterprise", "throughput", "hpc", "custom", "performance")):
        return _make_rule(
            "SysProfile", "CPU Performance Profile", val, "Enterprise / Custom",
            None, "compliant",
            f"CPU Performance is set to {val} (Cisco Platform Default). Prefetchers and acceleration knobs tuned for enterprise virtualization.",
            citation, guide_url,
        )
    if "power" in v_low or "energy" in v_low:
        return _make_rule(
            "SysProfile", "CPU Performance Profile", val, "Enterprise / Custom",
            "warning", "drifted",
            f"CPU Performance profile is tuned for power savings ({val}). May degrade vSAN latency and VM performance. Recommended: Enterprise.",
            citation, guide_url,
        )
    return _make_rule(
        "SysProfile", "CPU Performance Profile", val, "Enterprise / Custom",
        None, "compliant", f"CPU Performance profile is {val}.", citation, guide_url,
    )


def _eval_workload_config(attrs: Dict[str, Any], guide_title: str, guide_url: str) -> Dict[str, Any]:
    """Rule 11: Workload Configuration."""
    citation = f"{guide_title}, Workload Configuration"
    val = _first_attr(attrs, ("WorkLdConfig",))
    if val is None:
        return _make_rule(
            "WorkLdConfig", "Workload Configuration", "Not Exposed", "IO Sensitive",
            None, "not_applicable", "Workload Configuration attribute not exposed in BIOS telemetry.",
            citation, guide_url,
        )
    v_low = val.lower()
    if "io" in v_low or "sensitive" in v_low or "balanced" in v_low:
        return _make_rule(
            "WorkLdConfig", "Workload Configuration", val, "IO Sensitive / Balanced",
            None, "compliant",
            f"Workload Configuration is set to {val} (Cisco Platform Default). Maximizes I/O and memory throughput across interconnect links.",
            citation, guide_url,
        )
    return _make_rule(
        "WorkLdConfig", "Workload Configuration", val, "IO Sensitive",
        "info", "compliant", f"Workload Configuration is set to {val}.", citation, guide_url,
    )


def _eval_energy_perf_tuning(attrs: Dict[str, Any]) -> Dict[str, Any]:
    """Rule 12: Energy Performance Tuning (PwrPerfTuning)."""
    citation = "vSphere 9.0 Performance Best Practices, Power Management (p. 22)"
    val = _first_attr(attrs, ("PwrPerfTuning",))
    if val is None:
        return _make_rule(
            "PwrPerfTuning", "Energy Performance Tuning", "Not Exposed", "OS",
            None, "not_applicable", "Energy Performance Tuning attribute not exposed in BIOS telemetry.",
            citation, VMWARE_PERF_GUIDE_URL,
        )
    if "os" in val.lower():
        rationale = "Energy Performance Tuning is set to OS (Cisco Platform Default). Operating system (ESXi) Host Power Policy governs CPU energy bias."
    else:
        rationale = f"Energy Performance Tuning is set to {val}."
    return _make_rule(
        "PwrPerfTuning", "Energy Performance Tuning", val, "OS / BIOS",
        None, "compliant", rationale, citation, VMWARE_PERF_GUIDE_URL,
    )


def _eval_boot_mode(attrs: Dict[str, Any]) -> Dict[str, Any]:
    """Rule 14: System Boot Mode."""
    citation = "VMware Cloud Foundation 9.1 Architecture and Deployment Guide"
    val = _first_attr(attrs, ("BootMode",), ignore_not_exposed=True)
    if val is None:
        return _make_rule(
            "BootMode", "System Boot Mode", "Not Exposed", "UEFI",
            None, "not_applicable", "Boot Mode attribute not exposed in BIOS telemetry.",
            citation, VCF_ARCH_GUIDE_URL,
        )
    v_low = val.lower()
    if "uefi" in v_low:
        return _make_rule(
            "BootMode", "System Boot Mode", val, "UEFI",
            None, "compliant",
            f"Boot Mode is {val}. Broadcom VCF 9.1 mandates Pure UEFI boot mode across all workload and management domains.",
            citation, VCF_ARCH_GUIDE_URL,
        )
    if any(k in v_low for k in ("unknown", "none", "n/a")):
        return _make_rule(
            "BootMode", "System Boot Mode", val, "UEFI",
            "warning", "drifted",
            f"Boot Mode is {val} in BIOS telemetry. Broadcom VCF 9.1 mandates Pure UEFI boot mode across all hosts.",
            citation, VCF_ARCH_GUIDE_URL,
        )
    return _make_rule(
        "BootMode", "System Boot Mode", val, "UEFI",
        "blocker", "drifted",
        f"Boot Mode is Legacy CSM ({val}). Broadcom VCF 9.1 mandates Pure UEFI boot mode. Critical Blocker: Switch to UEFI.",
        citation, VCF_ARCH_GUIDE_URL,
    )


def _eval_core_cstates(attrs: Dict[str, Any], guide_title: str, guide_url: str) -> Dict[str, Any]:
    """Rule 15: Processor Core C-States & C1E."""
    citation = f"{guide_title}, Processor Power Management"
    val = _first_attr(attrs, ("CoreCState", "ProcCStates", "C1E", "C6State"), ignore_not_exposed=True)
    if val is None:
        return _make_rule(
            "CoreCState", "Processor Core C-States", "Not Exposed", "Disabled / Enabled",
            None, "not_applicable", "Processor Core C-States attribute not exposed in BIOS telemetry.",
            citation, guide_url,
        )
    if any(ok in val.lower() for ok in ("disabled", "off", "0", "no")):
        rationale = (
            "Core C-States are Disabled. Cisco UCS M5 tuning guide and VMware KB 1018206 recommend disabling C-states "
            "for latency-sensitive workloads to eliminate core sleep wake-up transitions. "
            "When BIOS is set to high performance, Cisco recommends setting ESXi Host Power Policy to High Performance."
        )
    else:
        rationale = (
            f"Core C-States are Enabled ({val}). In Cisco UCS M6/M7/M8 virtualization guidance, C-states are enabled "
            "to allow idle cores to enter low-power sleep and yield higher Turbo Boost frequencies for active cores. "
            "(Note: In M5, Cisco recommended disabling C-states; for lowest deterministic latency per KB 1018206, disable C-states)."
        )
    return _make_rule(
        "CoreCState", "Processor Core C-States", val, "Disabled (MaxPerf) / Enabled (Dynamic Turbo)",
        None, "compliant", rationale, citation, guide_url,
    )


def _eval_latency_optimized_mode(attrs: Dict[str, Any], guide_title: str, guide_url: str) -> Dict[str, Any]:
    """Rule 16: Latency Optimized Mode (Cisco UCS M8 Intel)."""
    citation = f"{guide_title}, BIOS Settings for Cisco UCS M8 Intel"
    val = _first_attr(attrs, ("LatencyOptimizedMode", "LatencyOptMode"), ignore_not_exposed=True)
    if val is None:
        return _make_rule(
            "LatencyOptimizedMode", "Latency Optimized Mode (M8 Intel)", "Not Exposed", "Enabled / Disabled",
            None, "not_applicable", "Latency Optimized Mode attribute not exposed on this server generation.",
            citation, guide_url,
        )
    val_lower = val.lower()
    if "enable" in val_lower:
        return _make_rule(
            "LatencyOptimizedMode", "Latency Optimized Mode (M8 Intel)", val,
            "Enabled (Low-Latency) / Disabled (Throughput)", None, "compliant",
            "Latency Optimized Mode is Enabled. Optimizes interconnect fabric latency for deterministic virtualization.",
            citation, guide_url,
        )
    if "disable" in val_lower:
        return _make_rule(
            "LatencyOptimizedMode", "Latency Optimized Mode (M8 Intel)", val,
            "Enabled (Low-Latency) / Disabled (Throughput)", None, "compliant",
            "Latency Optimized Mode is Disabled. Maximizes all-core aggregate memory bandwidth for general virtualization.",
            citation, guide_url,
        )
    return _make_rule(
        "LatencyOptimizedMode", "Latency Optimized Mode (M8 Intel)", val,
        "Enabled (Low-Latency) / Disabled (Throughput)", "info", "drifted",
        f"Latency Optimized Mode is set to {val}.", citation, guide_url,
    )


def _eval_amd_determinism(
    attrs: Dict[str, Any],
    guide_title: str,
    guide_url: str,
) -> Optional[Dict[str, Any]]:
    """Rule 18: AMD Fabric & Determinism Tuning (AMD EPYC)."""
    val = _first_attr(attrs, ("DeterminismSlider", "Determinism"))
    if val is None:
        return None
    citation = f"{guide_title}, AMD Processor Configuration"
    if "power" in val.lower():
        return _make_rule(
            "DeterminismSlider", "AMD Processor Determinism Slider", val, "Power Determinism",
            None, "compliant",
            "AMD Determinism Slider is set to Power Determinism. Cisco recommends Power determinism for consistent cross-core frequencies.",
            citation, guide_url,
        )
    return _make_rule(
        "DeterminismSlider", "AMD Processor Determinism Slider", val, "Power Determinism",
        "info", "drifted",
        f"AMD Determinism Slider is set to {val}. Cisco recommends Power determinism for deterministic performance across sockets.",
        citation, guide_url,
    )


def _score_cisco_rules(rules: List[Dict[str, Any]], guide: Dict[str, str]) -> Dict[str, Any]:
    """Aggregate compliance metrics, severity counts, and status badge from evaluated rules."""
    applicable_rules = [r for r in rules if r.get("status") != "not_applicable"]
    total_rules = len(applicable_rules)
    drifts = [r for r in applicable_rules if r.get("status") == "drifted"]
    drift_count = len(drifts)
    passed_count = total_rules - drift_count

    blocker_count = sum(1 for d in drifts if d.get("severity") == "blocker")
    warning_count = sum(1 for d in drifts if d.get("severity") == "warning")
    info_count = sum(1 for d in drifts if d.get("severity") == "info")

    compliance_pct = round((passed_count / total_rules) * 100.0, 1) if total_rules > 0 else 100.0

    if blocker_count > 0:
        status = "blocker"
        badge = (
            f"<span class='badge danger'>🔴 Cisco BIOS Drift: {blocker_count} Blocker"
            f"{'s' if blocker_count > 1 else ''} ({compliance_pct}% Compliant)</span>"
        )
    elif warning_count > 0:
        status = "warning"
        badge = (
            f"<span class='badge warning'>🟡 Cisco BIOS Drift: {warning_count} Warning"
            f"{'s' if warning_count > 1 else ''} ({compliance_pct}% Compliant)</span>"
        )
    elif info_count > 0:
        status = "info"
        badge = (
            f"<span class='badge info'>ℹ️ Cisco BIOS Optimization: {info_count} Note"
            f"{'s' if info_count > 1 else ''} ({compliance_pct}% Compliant)</span>"
        )
    else:
        status = "pass"
        badge = "<span class='badge success'>🟢 Cisco BIOS Golden Baseline: 100% Compliant</span>"

    return {
        "compliance_pct": compliance_pct,
        "total_rules": total_rules,
        "passed_count": passed_count,
        "drift_count": drift_count,
        "blocker_count": blocker_count,
        "warning_count": warning_count,
        "info_count": info_count,
        "status": status,
        "badge": badge,
        "drifts": drifts,
        "rules": rules,
        "tuning_guide": guide,
        "guide_title": guide["title"],
        "guide_url": guide["url"],
        "oem_guide_title": guide["title"],
        "oem_guide_url": guide["url"],
        "vmware_guide_title": VMWARE_PERF_GUIDE_TITLE,
        "vmware_guide_url": VMWARE_PERF_GUIDE_URL,
    }


def evaluate_cisco_bios_baseline(
    bios_attrs: Optional[Dict[str, Any]],
    cpu_info: Optional[Dict[str, Any]] = None,
    is_esa_candidate: bool = False,
    model: Optional[str] = None,
    bios_version: Optional[str] = None,
) -> Dict[str, Any]:
    """Evaluate Cisco UCS BIOS configuration attributes against VCF 9.1 Golden Baseline.

    Evaluates 14 canonical performance, reliability, and security rules:
      1. Intel VT / AMD-V: Expected Enabled (Critical Blocker if disabled)
      2. Intel VT-d / AMD IOMMU: Expected Enabled (Critical Blocker if disabled)
      3. Hyper-Threading / SMT: Expected Enabled (Warning if disabled)
      4. Turbo Boost: Expected Enabled (Warning if disabled)
      5. Enhanced Intel SpeedStep (EIST): Expected Enabled (Compliant)
      6. Intel VMD: Expected Disabled for native NVMe pass-through (Critical Blocker for ESA)
      7. Memory RAS: Expected ADDDC Sparing (Platform Default & Virtualization Recommended)
      8. NUMA Optimization: Expected Enabled (Warning if disabled)
      9. Sub-NUMA Clustering (SNC): Expected Disabled for general virtualization
     10. CPU Performance Profile: Expected Enterprise or Custom
     11. Workload Configuration: Expected IO Sensitive (Platform Default) or Balanced
     12. Energy Performance Tuning: Expected OS (Platform Default, permits ESXi Host Power Policy)
     13. Hardware & Cache Prefetchers: Expected Enabled (Platform Default)
     14. Boot Mode: Expected UEFI (Critical Blocker if legacy BIOS)

    Args:
        bios_attrs: Dictionary of BIOS attributes (raw or normalized).
        cpu_info: CPU summary information dictionary.
        is_esa_candidate: Boolean indicating whether server is targeted for vSAN ESA.
        model: Server hardware model string (e.g. UCSC-C240-M6S).
        bios_version: Server BIOS firmware version string.

    Returns:
        Dictionary with compliance percentage, total drift count, severity counts,
        badge, per-attribute drift breakdown, and generation-specific whitepaper link.
    """
    from ..collector.oem.cisco import normalize_cisco_bios_attributes

    raw_attrs = bios_attrs if isinstance(bios_attrs, dict) else {}
    norm_attrs = normalize_cisco_bios_attributes(raw_attrs)
    attrs = dict(raw_attrs)
    attrs.update(norm_attrs)

    guide = get_cisco_tuning_guide(model, bios_version, cpu_info)
    guide_title = guide["title"]
    guide_url = guide["url"]

    rules: List[Dict[str, Any]] = [
        _eval_binary_rule(attrs, "ProcVirtualization", guide_title, guide_url),
        _eval_binary_rule(attrs, "VtdSupport", guide_title, guide_url),
        _eval_binary_rule(attrs, "LogicalProc", guide_title, guide_url),
        _eval_binary_rule(attrs, "ProcTurboMode", guide_title, guide_url),
        _eval_binary_rule(attrs, "SpeedStep", guide_title, guide_url),
        _eval_vmd_rule(attrs, is_esa_candidate),
        _eval_memory_ras(attrs, guide_title, guide_url),
        _eval_binary_rule(attrs, "NUMAOptimize", guide_title, guide_url),
        _eval_sub_numa_clustering(attrs, guide_title, guide_url),
        _eval_cpu_perf_profile(attrs, guide_title, guide_url),
        _eval_workload_config(attrs, guide_title, guide_url),
        _eval_energy_perf_tuning(attrs),
        _eval_binary_rule(attrs, "HardwarePrefetch", guide_title, guide_url),
        _eval_boot_mode(attrs),
        _eval_core_cstates(attrs, guide_title, guide_url),
        _eval_latency_optimized_mode(attrs, guide_title, guide_url),
        _eval_binary_rule(attrs, "OptimizedPowerMode", guide_title, guide_url),
    ]

    if _is_amd_cpu(cpu_info) or "AMD" in str(model or "").upper():
        amd_rule = _eval_amd_determinism(attrs, guide_title, guide_url)
        if amd_rule is not None:
            rules.append(amd_rule)

    return _score_cisco_rules(rules, guide)
