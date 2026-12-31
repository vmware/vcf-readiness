"""Lenovo XCC security evaluator.

Evaluates standard DMTF Redfish controls and Lenovo XCC OEM security telemetry
(Oem.Lenovo.Security, Oem.Lenovo.BMCSettings, Oem.Lenovo.SystemGuard).
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from vcf_hci.security.contract import (
    ReasonCode,
    control_finding,
    evidence_item,
)
from vcf_hci.security.evaluation import (
    evaluate_c09_ssh,
    evaluate_c21_ipmi_lan,
    evaluate_c23_telnet,
    evaluate_c24_snmp,
    evaluate_c29_session_auth,
    evaluate_c37_session_timeout,
    evaluate_c43_directory_and_lockout,
    evaluate_c53_secure_boot,
    evaluate_standard_security_controls,
)

OEM_SUPPORT = "supported"
OEM_SUPPORT_REASON = (
    "Lenovo XCC SCG evaluates standard DMTF Redfish and Lenovo OEM security telemetry "
    "(Oem.Lenovo.Security, BMCSettings, SystemGuard)."
)
OEM_SUPPORT_WITHOUT_EVIDENCE = "experimental"
OEM_SUPPORT_WITHOUT_EVIDENCE_REASON = (
    "Lenovo XCC OEM security telemetry was not collected. "
    "Standard DMTF controls only. Unknowns never count as pass."
)


def lenovo_support_for_evidence(evidence: Dict[str, Any]) -> Dict[str, str]:
    """Use one label at the evaluator and the audit API.

    OEM telemetry present is supported. Missing OEM evidence stays experimental
    and is not upgraded to a pass.
    """
    oem = evidence.get("oem") if isinstance(evidence, dict) else None
    if isinstance(oem, dict) and oem:
        label = OEM_SUPPORT
        reason = OEM_SUPPORT_REASON
    else:
        label = OEM_SUPPORT_WITHOUT_EVIDENCE
        reason = OEM_SUPPORT_WITHOUT_EVIDENCE_REASON
    return {"oem_support": label, "oem_support_reason": reason}

DELL_SPECIFIC_RUNBOOK_CONTROLS = {
    "C46", "C47", "C48", "C49", "C50", "C51", "C52", "C57", "C58", "C59"
}


def _safe_int(value: Any) -> Optional[int]:
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _first_present(*values: Any) -> Any:
    for v in values:
        if v is not None:
            return v
    return None


def evaluate_lenovo_security_controls(evidence: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Evaluate Lenovo XCC security controls.

    When OEM evidence is empty, evaluates standard 8 controls.
    When OEM evidence is present, evaluates standard + Lenovo XCC OEM controls.
    """
    oem = evidence.get("oem") or {}
    standard = evidence.get("standard") or {}
    if not oem:
        # Fallback to standard 8 controls for minimal evidence fixtures
        findings = evaluate_standard_security_controls(evidence)
        support = lenovo_support_for_evidence(evidence)
        for f in findings:
            f.setdefault("oem_support", support["oem_support"])
            f.setdefault("oem_support_reason", support["oem_support_reason"])
            f.setdefault("vendor", evidence.get("vendor") or "lenovo")
        return findings

    sec_svc = oem.get("security_service") or {}
    bmc_settings = (oem.get("bmc_settings") or {}).get("Attributes") or {}
    system_guard = oem.get("system_guard") or {}
    net_proto = standard.get("network_protocol") or {}
    acct_svc = standard.get("account_service") or {}
    cert_svc = standard.get("certificate_service") or {}
    bios_attrs = standard.get("bios_attributes") or {}
    sec_boot = standard.get("secure_boot") or {}

    findings: List[Dict[str, Any]] = []

    # ── Standard Base Controls ──────────────────────────────────────────
    findings.append(evaluate_c09_ssh(standard))
    findings.append(evaluate_c21_ipmi_lan(standard))
    findings.append(evaluate_c23_telnet(standard))
    findings.append(evaluate_c24_snmp(standard))
    findings.append(evaluate_c29_session_auth(standard))
    findings.append(evaluate_c37_session_timeout(standard))
    findings.append(evaluate_c43_directory_and_lockout(standard))
    findings.append(evaluate_c53_secure_boot(standard))

    # ── C01: HTTPS / HTTP to HTTPS Redirection ──────────────────────────
    https_en = _first_present(
        bmc_settings.get("HTTPSEnabled"),
        (sec_svc.get("SSLSettings") or {}).get("EnableHttps"),
        (net_proto.get("HTTPS") or {}).get("ProtocolEnabled"),
    )
    if https_en in (True, "True", "true", "Enabled"):
        findings.append(control_finding(
            control_id="C01",
            status="pass",
            expected="HTTPS Enabled (Port 443)",
            observed="HTTPS Enabled",
            reason_code=ReasonCode.OEM_REDFISH_PASS,
            evidence=[evidence_item("oem_redfish", "/redfish/v1/Managers/1/Oem/Lenovo/BMCSettings", "HTTPSEnabled", https_en, "True")],
        ))
    elif https_en in (False, "False", "false", "Disabled"):
        findings.append(control_finding(
            control_id="C01",
            status="fail",
            expected="HTTPS Enabled (Port 443)",
            observed="Disabled",
            reason_code=ReasonCode.OEM_REDFISH_FAIL,
            evidence=[evidence_item("oem_redfish", "/redfish/v1/Managers/1/Oem/Lenovo/BMCSettings", "HTTPSEnabled", https_en, "False")],
        ))
    else:
        findings.append(control_finding(
            control_id="C01",
            status="unknown_not_exposed",
            expected="HTTPS Enabled (Port 443)",
            observed=None,
            reason_code=ReasonCode.PROPERTY_NOT_EXPOSED,
            evidence=[],
        ))

    # ── C02: Minimum TLS Version ─────────────────────────────────────────
    min_tls = (
        (sec_svc.get("CryptographyManagement") or {}).get("MinTLSLevel")
        or bmc_settings.get("TLSLevel")
    )
    if min_tls and any(v in str(min_tls) for v in ("1_2", "1_3", "1.2", "1.3")):
        findings.append(control_finding(
            control_id="C02",
            status="pass",
            expected="TLS 1.2 or TLS 1.3",
            observed=str(min_tls),
            reason_code=ReasonCode.OEM_REDFISH_PASS,
            evidence=[evidence_item("oem_redfish", "/redfish/v1/Managers/1/Oem/Lenovo/Security", "MinTLSLevel", min_tls, str(min_tls))],
        ))
    elif min_tls:
        findings.append(control_finding(
            control_id="C02",
            status="fail",
            expected="TLS 1.2 or TLS 1.3",
            observed=str(min_tls),
            reason_code=ReasonCode.OEM_REDFISH_FAIL,
            evidence=[evidence_item("oem_redfish", "/redfish/v1/Managers/1/Oem/Lenovo/Security", "MinTLSLevel", min_tls, str(min_tls))],
        ))
    else:
        findings.append(control_finding(
            control_id="C02",
            status="unknown_not_exposed",
            expected="TLS 1.2 or TLS 1.3",
            observed=None,
            reason_code=ReasonCode.PROPERTY_NOT_EXPOSED,
            evidence=[],
        ))

    # ── C08: FIPS / Security Mode (NIST SP 800-131A Compliance) ──────────
    sec_mode_obj = sec_svc.get("SecurityMode") or {}
    cur_mode = str(sec_mode_obj.get("CurrentMode") or "").strip()
    mode_status = str(sec_mode_obj.get("Status") or "").strip()
    mode_status_low = mode_status.lower()
    if mode_status_low == "compliant" or (cur_mode in ("Standard", "Strict") and "non-compliant" not in mode_status_low):
        findings.append(control_finding(
            control_id="C08",
            status="pass",
            expected="Standard or Strict Compliant (NIST SP 800-131A)",
            observed=f"{cur_mode} ({mode_status})",
            reason_code=ReasonCode.OEM_REDFISH_PASS,
            evidence=[evidence_item("oem_redfish", "/redfish/v1/Managers/1/Oem/Lenovo/Security", "SecurityMode", cur_mode, mode_status)],
        ))
    elif cur_mode or mode_status:
        findings.append(control_finding(
            control_id="C08",
            status="fail",
            expected="Standard or Strict Compliant (NIST SP 800-131A)",
            observed=f"{cur_mode} ({mode_status})",
            reason_code=ReasonCode.OEM_REDFISH_FAIL,
            evidence=[evidence_item("oem_redfish", "/redfish/v1/Managers/1/Oem/Lenovo/Security", "SecurityMode", cur_mode, mode_status)],
        ))
    else:
        findings.append(control_finding(
            control_id="C08",
            status="unknown_not_exposed",
            expected="Standard or Strict Compliant",
            observed=None,
            reason_code=ReasonCode.PROPERTY_NOT_EXPOSED,
            evidence=[],
        ))

    # ── C05: BMC Certificate Service ─────────────────────────────────────
    cert_count = cert_svc.get("CertificatesCount") or cert_svc.get("CertificateLocationsCount") or 0
    if cert_svc.get("ServiceEnabled") or cert_count > 0 or cert_svc.get("CertificateLocationsLink"):
        findings.append(control_finding(
            control_id="C05",
            status="pass",
            expected="Certificate Service Active",
            observed=f"Active ({cert_count} certificate locations)" if cert_count else "Active",
            reason_code=ReasonCode.STANDARD_REDFISH_PASS,
            evidence=[evidence_item("standard_redfish", "/redfish/v1/CertificateService", "CertificateLocationsCount", cert_count, str(cert_count))],
        ))
    else:
        findings.append(control_finding(
            control_id="C05",
            status="unknown_not_exposed",
            expected="Certificate Service Active",
            observed=None,
            reason_code=ReasonCode.PROPERTY_NOT_EXPOSED,
            evidence=[],
        ))

    # ── C20: IPMI over KCS Interface ─────────────────────────────────────
    kcs_en = bmc_settings.get("IPMIoverKCSEnabled")
    if kcs_en in (False, "False", "false", "Disabled"):
        findings.append(control_finding(
            control_id="C20",
            status="pass",
            expected="Disabled (Host KCS interface disabled)",
            observed="Disabled",
            reason_code=ReasonCode.OEM_REDFISH_PASS,
            evidence=[evidence_item("oem_redfish", "/redfish/v1/Managers/1/Oem/Lenovo/BMCSettings", "IPMIoverKCSEnabled", kcs_en, "False")],
        ))
    elif kcs_en in (True, "True", "true", "Enabled"):
        findings.append(control_finding(
            control_id="C20",
            status="fail",
            expected="Disabled (Host KCS interface disabled for zero-trust isolation)",
            observed="Enabled",
            reason_code=ReasonCode.OEM_REDFISH_FAIL,
            evidence=[evidence_item("oem_redfish", "/redfish/v1/Managers/1/Oem/Lenovo/BMCSettings", "IPMIoverKCSEnabled", kcs_en, "True")],
        ))
    else:
        findings.append(control_finding(
            control_id="C20",
            status="unknown_not_exposed",
            expected="Disabled",
            observed=None,
            reason_code=ReasonCode.PROPERTY_NOT_EXPOSED,
            evidence=[],
        ))

    # ── C22: Serial-Over-LAN (SOL) Protocol ──────────────────────────────
    sol_en = _first_present(bmc_settings.get("IPMISOLEth0Enabled"), bmc_settings.get("IPMISOLEth1Enabled"))
    if sol_en in (False, "False", "false", "Disabled"):
        findings.append(control_finding(
            control_id="C22",
            status="pass",
            expected="Disabled or Encrypted SOL",
            observed="Disabled",
            reason_code=ReasonCode.OEM_REDFISH_PASS,
            evidence=[evidence_item("oem_redfish", "/redfish/v1/Managers/1/Oem/Lenovo/BMCSettings", "IPMISOLEth0Enabled", sol_en, "False")],
        ))
    elif sol_en in (True, "True", "true", "Enabled"):
        findings.append(control_finding(
            control_id="C22",
            status="fail",
            expected="Disabled or Encrypted SOL",
            observed=f"Enabled ({sol_en})",
            reason_code=ReasonCode.OEM_REDFISH_FAIL,
            evidence=[evidence_item("oem_redfish", "/redfish/v1/Managers/1/Oem/Lenovo/BMCSettings", "IPMISOLEth0Enabled", sol_en, str(sol_en))],
        ))
    else:
        findings.append(control_finding(
            control_id="C22",
            status="unknown_not_exposed",
            expected="Disabled or Encrypted SOL",
            observed=None,
            reason_code=ReasonCode.PROPERTY_NOT_EXPOSED,
            evidence=[],
        ))

    # ── C07: Remote Syslog over TLS ──────────────────────────────────────
    syslog_tcp = bmc_settings.get("SyslogOverTCPEnabled")
    if syslog_tcp in (True, "True", "true"):
        findings.append(control_finding(
            control_id="C07",
            status="pass",
            expected="TLS Encrypted Remote Syslog",
            observed="Enabled (TCP/TLS)",
            reason_code=ReasonCode.OEM_REDFISH_PASS,
            evidence=[evidence_item("oem_redfish", "/redfish/v1/Managers/1/Oem/Lenovo/BMCSettings", "SyslogOverTCPEnabled", syslog_tcp, "True")],
        ))
    elif syslog_tcp in (False, "False", "false"):
        findings.append(control_finding(
            control_id="C07",
            status="fail",
            expected="TLS Encrypted Remote Syslog",
            observed="Disabled",
            reason_code=ReasonCode.OEM_REDFISH_FAIL,
            evidence=[evidence_item("oem_redfish", "/redfish/v1/Managers/1/Oem/Lenovo/BMCSettings", "SyslogOverTCPEnabled", syslog_tcp, "False")],
        ))
    else:
        findings.append(control_finding(
            control_id="C07",
            status="unknown_not_exposed",
            expected="TLS Encrypted Remote Syslog",
            observed=None,
            reason_code=ReasonCode.PROPERTY_NOT_EXPOSED,
            evidence=[],
        ))

    # ── C18: SSDP / Auto-Discovery Protocol Disablement ──────────────────
    ssdp_en = (net_proto.get("SSDP") or {}).get("ProtocolEnabled")
    if ssdp_en is False:
        findings.append(control_finding(
            control_id="C18",
            status="pass",
            expected="Disabled",
            observed="Disabled",
            reason_code=ReasonCode.STANDARD_REDFISH_PASS,
            evidence=[evidence_item("standard_redfish", "/redfish/v1/Managers/1/NetworkProtocol", "SSDP.ProtocolEnabled", False, "False")],
        ))
    elif ssdp_en is True:
        findings.append(control_finding(
            control_id="C18",
            status="fail",
            expected="Disabled (SSDP discovery service attack surface reduction)",
            observed="Enabled",
            reason_code=ReasonCode.STANDARD_REDFISH_FAIL,
            evidence=[evidence_item("standard_redfish", "/redfish/v1/Managers/1/NetworkProtocol", "SSDP.ProtocolEnabled", True, "True")],
        ))
    else:
        findings.append(control_finding(
            control_id="C18",
            status="unknown_not_exposed",
            expected="Disabled",
            observed=None,
            reason_code=ReasonCode.PROPERTY_NOT_EXPOSED,
            evidence=[],
        ))

    # ── C28: Network Time Protocol (NTP) Synchronisation ─────────────────
    ntp_info = net_proto.get("NTP") or {}
    ntp_en = ntp_info.get("ProtocolEnabled")
    ntp_srvs = [s for s in (ntp_info.get("NTPServers") or []) if s and str(s).strip()]
    ntp_count = _safe_int(ntp_info.get("NTPServersCount"))
    if ntp_count is None:
        ntp_count = _safe_int(ntp_info.get("StaticNTPServersCount")) or _safe_int(ntp_info.get("NetworkSuppliedServersCount")) or 0
    has_ntp_servers = bool(ntp_srvs) or ntp_count > 0
    if ntp_en is True and has_ntp_servers:
        observed_ntp = f"Enabled ({', '.join(ntp_srvs[:2])})" if ntp_srvs else f"Enabled ({ntp_count} server(s))"
        findings.append(control_finding(
            control_id="C28",
            status="pass",
            expected="NTP Active with Configured Servers",
            observed=observed_ntp,
            reason_code=ReasonCode.STANDARD_REDFISH_PASS,
            evidence=[evidence_item("standard_redfish", "/redfish/v1/Managers/1/NetworkProtocol", "NTP.NTPServersCount", ntp_count or len(ntp_srvs), observed_ntp)],
        ))
    elif ntp_en is True:
        findings.append(control_finding(
            control_id="C28",
            status="fail",
            expected="NTP Active with Configured Servers",
            observed="Enabled but no NTP servers defined",
            reason_code=ReasonCode.STANDARD_REDFISH_FAIL,
            evidence=[],
        ))
    elif ntp_en is False:
        findings.append(control_finding(
            control_id="C28",
            status="fail",
            expected="NTP Active with Configured Servers",
            observed="Disabled",
            reason_code=ReasonCode.STANDARD_REDFISH_FAIL,
            evidence=[],
        ))
    else:
        findings.append(control_finding(
            control_id="C28",
            status="unknown_not_exposed",
            expected="NTP Active with Configured Servers",
            observed=None,
            reason_code=ReasonCode.PROPERTY_NOT_EXPOSED,
            evidence=[],
        ))

    # ── C40: Password Quality Policy (Length & Complexity) ───────────────
    min_pw_val = _safe_int(_first_present(bmc_settings.get("MinimumPasswordLength"), acct_svc.get("MinPasswordLength")))
    complex_pw = bmc_settings.get("ComplexPassword")
    if min_pw_val is not None:
        pw_ok = min_pw_val >= 8 and complex_pw not in (False, "False", "false")
        obs_parts = [f"{min_pw_val} characters"]
        if complex_pw is not None:
            obs_parts.append(f"complexity={complex_pw}")
        findings.append(control_finding(
            control_id="C40",
            status="pass" if pw_ok else "fail",
            expected=">= 8 characters with complexity enforced",
            observed=", ".join(obs_parts),
            reason_code=ReasonCode.OEM_REDFISH_PASS if pw_ok else ReasonCode.OEM_REDFISH_FAIL,
            evidence=[evidence_item("oem_redfish", "/redfish/v1/Managers/1/Oem/Lenovo/BMCSettings", "MinimumPasswordLength", min_pw_val, str(min_pw_val))],
        ))
    elif complex_pw in (True, "True", "true", False, "False", "false"):
        pw_ok = complex_pw in (True, "True", "true")
        findings.append(control_finding(
            control_id="C40",
            status="pass" if pw_ok else "fail",
            expected=">= 8 characters with complexity enforced",
            observed=f"complexity={complex_pw}",
            reason_code=ReasonCode.OEM_REDFISH_PASS if pw_ok else ReasonCode.OEM_REDFISH_FAIL,
            evidence=[evidence_item("oem_redfish", "/redfish/v1/Managers/1/Oem/Lenovo/BMCSettings", "ComplexPassword", complex_pw, str(complex_pw))],
        ))
    else:
        findings.append(control_finding(
            control_id="C40",
            status="unknown_not_exposed",
            expected=">= 8 characters with complexity enforced",
            observed=None,
            reason_code=ReasonCode.PROPERTY_NOT_EXPOSED,
            evidence=[],
        ))

    # ── C16: IP / Address Login Blocking ─────────────────────────────────
    ip_lockout_dur = _safe_int(_first_present(
        bmc_settings.get("IPLockoutDurationMinutes"),
        (sec_svc.get("AddressLockout") or {}).get("LockoutDurationMinutes"),
    ))
    if ip_lockout_dur is not None and ip_lockout_dur >= 15:
        findings.append(control_finding(
            control_id="C16",
            status="pass",
            expected="IP Lockout Active (>= 15 minutes)",
            observed=f"{ip_lockout_dur} minutes",
            reason_code=ReasonCode.OEM_REDFISH_PASS,
            evidence=[evidence_item("oem_redfish", "/redfish/v1/Managers/1/Oem/Lenovo/BMCSettings", "IPLockoutDurationMinutes", ip_lockout_dur, str(ip_lockout_dur))],
        ))
    elif ip_lockout_dur is not None:
        findings.append(control_finding(
            control_id="C16",
            status="fail",
            expected="IP Lockout Active (>= 15 minutes)",
            observed=f"{ip_lockout_dur} minutes",
            reason_code=ReasonCode.OEM_REDFISH_FAIL,
            evidence=[evidence_item("oem_redfish", "/redfish/v1/Managers/1/Oem/Lenovo/BMCSettings", "IPLockoutDurationMinutes", ip_lockout_dur, str(ip_lockout_dur))],
        ))
    else:
        findings.append(control_finding(
            control_id="C16",
            status="unknown_not_exposed",
            expected="IP Lockout Active",
            observed=None,
            reason_code=ReasonCode.PROPERTY_NOT_EXPOSED,
            evidence=[],
        ))

    # ── C44: LDAPS / Directory Transport Security ────────────────────────
    ldaps_en = (sec_svc.get("SSLSettings") or {}).get("EnableLDAPS")
    if ldaps_en in (True, "True", "true"):
        findings.append(control_finding(
            control_id="C44",
            status="pass",
            expected="LDAPS Enabled",
            observed="True",
            reason_code=ReasonCode.OEM_REDFISH_PASS,
            evidence=[evidence_item("oem_redfish", "/redfish/v1/Managers/1/Oem/Lenovo/Security", "SSLSettings.EnableLDAPS", ldaps_en, "True")],
        ))
    elif ldaps_en in (False, "False", "false"):
        findings.append(control_finding(
            control_id="C44",
            status="fail",
            expected="LDAPS Enabled",
            observed="False",
            reason_code=ReasonCode.OEM_REDFISH_FAIL,
            evidence=[evidence_item("oem_redfish", "/redfish/v1/Managers/1/Oem/Lenovo/Security", "SSLSettings.EnableLDAPS", ldaps_en, "False")],
        ))
    else:
        findings.append(control_finding(
            control_id="C44",
            status="unknown_not_exposed",
            expected="LDAPS Enabled",
            observed=None,
            reason_code=ReasonCode.PROPERTY_NOT_EXPOSED,
            evidence=[],
        ))

    # ── C45: LDAP Server Certificate Validation ──────────────────────────
    ldap_cert_val = bmc_settings.get("LDAPVerifyServerCert")
    if ldap_cert_val in (True, "True", "true"):
        findings.append(control_finding(
            control_id="C45",
            status="pass",
            expected="Enabled (Verify LDAP Server Certificate)",
            observed="True",
            reason_code=ReasonCode.OEM_REDFISH_PASS,
            evidence=[evidence_item("oem_redfish", "/redfish/v1/Managers/1/Oem/Lenovo/BMCSettings", "LDAPVerifyServerCert", ldap_cert_val, "True")],
        ))
    elif ldap_cert_val in (False, "False", "false"):
        findings.append(control_finding(
            control_id="C45",
            status="fail",
            expected="Enabled (Verify LDAP Server Certificate)",
            observed="False",
            reason_code=ReasonCode.OEM_REDFISH_FAIL,
            evidence=[evidence_item("oem_redfish", "/redfish/v1/Managers/1/Oem/Lenovo/BMCSettings", "LDAPVerifyServerCert", ldap_cert_val, "False")],
        ))
    else:
        findings.append(control_finding(
            control_id="C45",
            status="unknown_not_exposed",
            expected="Enabled",
            observed=None,
            reason_code=ReasonCode.PROPERTY_NOT_EXPOSED,
            evidence=[],
        ))

    # ── C54: UEFI Secure Boot Keys / User Mode ───────────────────────────
    sb_mode = sec_boot.get("SecureBootMode")
    if sb_mode == "UserMode":
        findings.append(control_finding(
            control_id="C54",
            status="pass",
            expected="UserMode (Production PK/KEK/DB Keys Active)",
            observed="UserMode",
            reason_code=ReasonCode.STANDARD_REDFISH_PASS,
            evidence=[evidence_item("standard_redfish", "/redfish/v1/Systems/1/SecureBoot", "SecureBootMode", sb_mode, "UserMode")],
        ))
    elif sb_mode:
        findings.append(control_finding(
            control_id="C54",
            status="fail",
            expected="UserMode",
            observed=str(sb_mode),
            reason_code=ReasonCode.STANDARD_REDFISH_FAIL,
            evidence=[],
        ))
    else:
        findings.append(control_finding(
            control_id="C54",
            status="unknown_not_exposed",
            expected="UserMode",
            observed=None,
            reason_code=ReasonCode.PROPERTY_NOT_EXPOSED,
            evidence=[],
        ))

    # ── I07: Dual-ROM Auto-Promotion / BIOS Recovery ─────────────────────
    auto_rom = bmc_settings.get("AutoROMPromotionEnabled") or bmc_settings.get("BackupAutoPromoteEnabled")
    if auto_rom in (True, "True", "true"):
        findings.append(control_finding(
            control_id="I07",
            status="pass",
            expected="Enabled (Auto ROM Promotion)",
            observed="True",
            reason_code=ReasonCode.OEM_REDFISH_PASS,
            evidence=[evidence_item("oem_redfish", "/redfish/v1/Managers/1/Oem/Lenovo/BMCSettings", "AutoROMPromotionEnabled", auto_rom, "True")],
        ))
    else:
        findings.append(control_finding(
            control_id="I07",
            status="unknown_not_exposed",
            expected="Enabled",
            observed=None,
            reason_code=ReasonCode.PROPERTY_NOT_EXPOSED,
            evidence=[],
        ))

    # ── I04: Signed Firmware Rollback Protection Policy ──────────────────
    fw_rollback = (sec_svc.get("Configurator") or {}).get("FWRollback")
    if fw_rollback in ("Enabled", "enabled", True, "True"):
        findings.append(control_finding(
            control_id="I04",
            status="pass",
            expected="Enabled (Firmware Rollback Protection)",
            observed="Enabled",
            reason_code=ReasonCode.OEM_REDFISH_PASS,
            evidence=[evidence_item("oem_redfish", "/redfish/v1/Managers/1/Oem/Lenovo/Security", "Configurator.FWRollback", fw_rollback, "Enabled")],
        ))
    elif fw_rollback in ("Disabled", "disabled", False, "False"):
        findings.append(control_finding(
            control_id="I04",
            status="fail",
            expected="Enabled (Firmware Rollback Protection)",
            observed="Disabled",
            reason_code=ReasonCode.OEM_REDFISH_FAIL,
            evidence=[],
        ))
    else:
        findings.append(control_finding(
            control_id="I04",
            status="unknown_not_exposed",
            expected="Enabled",
            observed=None,
            reason_code=ReasonCode.PROPERTY_NOT_EXPOSED,
            evidence=[],
        ))

    # ── I01: Hardware Root of Trust / TPM 2.0 ────────────────────────────
    tpm_dev = bios_attrs.get("TrustedComputingGroup_TPMDevice") or ""
    tpm_stat = bios_attrs.get("TrustedComputingGroup_DeviceStatus") or ""
    if tpm_dev.lower() == "enabled" and ("tpm2.0" in tpm_stat.lower() or "tpm 2.0" in tpm_stat.lower()):
        findings.append(control_finding(
            control_id="I01",
            status="pass",
            expected="TPM 2.0 Enabled and Active",
            observed=f"{tpm_stat} ({tpm_dev})",
            reason_code=ReasonCode.OEM_REDFISH_PASS,
            evidence=[evidence_item("oem_redfish", "/redfish/v1/Systems/1/Bios", "TrustedComputingGroup_DeviceStatus", tpm_stat, "TPM 2.0 Active")],
        ))
    elif tpm_dev:
        findings.append(control_finding(
            control_id="I01",
            status="fail",
            expected="TPM 2.0 Enabled and Active",
            observed=f"{tpm_stat} ({tpm_dev})",
            reason_code=ReasonCode.OEM_REDFISH_FAIL,
            evidence=[],
        ))
    else:
        findings.append(control_finding(
            control_id="I01",
            status="unknown_not_exposed",
            expected="TPM 2.0 Enabled and Active",
            observed=None,
            reason_code=ReasonCode.PROPERTY_NOT_EXPOSED,
            evidence=[],
        ))

    # ── I02: Intel TXT / Measured Launch ─────────────────────────────────
    txt_supp = bios_attrs.get("Processors_TrustedExecutionTechnology") or bios_attrs.get("TXTSupport") or ""
    if txt_supp.lower() == "enabled":
        findings.append(control_finding(
            control_id="I02",
            status="pass",
            expected="Enabled (Intel TXT Measured Launch)",
            observed="Enabled",
            reason_code=ReasonCode.OEM_REDFISH_PASS,
            evidence=[evidence_item("oem_redfish", "/redfish/v1/Systems/1/Bios", "Processors_TrustedExecutionTechnology", txt_supp, "Enabled")],
        ))
    elif txt_supp:
        findings.append(control_finding(
            control_id="I02",
            status="fail",
            expected="Enabled (Intel TXT Measured Launch)",
            observed=str(txt_supp),
            reason_code=ReasonCode.OEM_REDFISH_FAIL,
            evidence=[evidence_item("oem_redfish", "/redfish/v1/Systems/1/Bios", "Processors_TrustedExecutionTechnology", txt_supp, str(txt_supp))],
        ))
    else:
        findings.append(control_finding(
            control_id="I02",
            status="unknown_not_exposed",
            expected="Enabled",
            observed=None,
            reason_code=ReasonCode.PROPERTY_NOT_EXPOSED,
            evidence=[],
        ))

    # ── I03: Signed Firmware Verification / Trusted Build ID ─────────────
    build_id = sec_svc.get("TrustedBuildId")
    if build_id:
        findings.append(control_finding(
            control_id="I03",
            status="pass",
            expected="Cryptographically Signed Firmware Build ID",
            observed=f"Build {build_id}",
            reason_code=ReasonCode.OEM_REDFISH_PASS,
            evidence=[evidence_item("oem_redfish", "/redfish/v1/Managers/1/Oem/Lenovo/Security", "TrustedBuildId", build_id, str(build_id))],
        ))
    else:
        findings.append(control_finding(
            control_id="I03",
            status="unknown_not_exposed",
            expected="Cryptographically Signed Firmware Build ID",
            observed=None,
            reason_code=ReasonCode.PROPERTY_NOT_EXPOSED,
            evidence=[],
        ))

    # ── I09: SystemGuard Configuration & Firmware Integrity ──────────────
    if system_guard and not system_guard.get("error"):
        findings.append(control_finding(
            control_id="I09",
            status="pass",
            expected="Configuration Integrity Protection Active (SystemGuard)",
            observed="Active",
            reason_code=ReasonCode.OEM_REDFISH_PASS,
            evidence=[evidence_item("oem_redfish", "/redfish/v1/Managers/1/Oem/Lenovo/SystemGuard", "Id", "SystemGuard", "Active")],
        ))
    else:
        findings.append(control_finding(
            control_id="I09",
            status="unknown_not_exposed",
            expected="Configuration Integrity Protection Active",
            observed=None,
            reason_code=ReasonCode.PROPERTY_NOT_EXPOSED,
            evidence=[],
        ))

    # ── Dell-specific Runbook Controls Marked Not Applicable ─────────────
    for cid in sorted(DELL_SPECIFIC_RUNBOOK_CONTROLS):
        findings.append(control_finding(
            control_id=cid,
            status="not_applicable",
            expected="Not applicable on Lenovo XCC platform",
            observed=None,
            reason_code=ReasonCode.NOT_APPLICABLE,
            evidence=[],
        ))

    # Deduplicate findings by control_id preserving first occurrence
    seen_cids = set()
    deduped_findings: List[Dict[str, Any]] = []
    for f in findings:
        cid = f.get("control_id")
        if cid and cid not in seen_cids:
            seen_cids.add(cid)
            support = lenovo_support_for_evidence(evidence)
            f.setdefault("oem_support", support["oem_support"])
            f.setdefault("oem_support_reason", support["oem_support_reason"])
            f.setdefault("vendor", evidence.get("vendor") or "lenovo")
            deduped_findings.append(f)

    return deduped_findings
