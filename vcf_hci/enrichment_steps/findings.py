"""Job queue findings and final hardware-blocker verdicts."""
import re
from typing import Any, Dict, Optional

from vcf_hci.compat_engine import decode_dell_message_id


def enrich_job_queue(host_data: Dict[str, Any]) -> None:
    """Append job readiness findings without replacing caller-owned lists."""
    # 12. Lifecycle Controller / BMC Job Queue Pre-Flight Evaluation
    job_q = host_data.get("job_queue")
    if isinstance(job_q, dict) and job_q:
        failed_jobs = int(job_q.get("failed_jobs") or 0)
        stale_jobs = int(job_q.get("stale_jobs") or 0)
        pending_reboot_jobs = int(job_q.get("pending_reboot_jobs") or 0)

        if failed_jobs > 0 or stale_jobs > 0:
            finding = f"Stale/Failed LC Jobs Detected ({failed_jobs} failed, {stale_jobs} stale). May block VCF host staging or reboot."
            remediation = "Log into iDRAC Web UI or run RACADM `jobqueue delete` to clear stalled tasks prior to VCF commissioning."
            eval_dict = {
                "severity": "WARNING",
                "finding": finding,
                "remediation": remediation,
                "failed_jobs": failed_jobs,
                "stale_jobs": stale_jobs,
                "pending_reboot_jobs": pending_reboot_jobs,
                "status": "warning",
            }
            job_q["evaluation"] = eval_dict
            if finding not in host_data.setdefault("readiness_findings", []):
                host_data["readiness_findings"].append(finding)
            if finding not in host_data.setdefault("readiness_warnings", []):
                host_data["readiness_warnings"].append(finding)
            rem_warn = f"{finding} Remediation: {remediation}"
            if rem_warn not in host_data.setdefault("warnings", []):
                host_data["warnings"].append(rem_warn)
        elif pending_reboot_jobs > 0:
            finding = f"Lifecycle Controller has {pending_reboot_jobs} job(s) pending reboot."
            eval_dict = {
                "severity": "INFO",
                "finding": finding,
                "remediation": "Power-cycle or reboot host to allow staged configuration jobs to complete.",
                "failed_jobs": 0,
                "stale_jobs": 0,
                "pending_reboot_jobs": pending_reboot_jobs,
                "status": "info",
            }
            job_q["evaluation"] = eval_dict
        else:
            job_q["evaluation"] = {
                "severity": "OK",
                "finding": "LC Job Queue clean (0 failed, 0 stale).",
                "remediation": "",
                "failed_jobs": 0,
                "stale_jobs": 0,
                "pending_reboot_jobs": 0,
                "status": "ok",
            }


_LOC_PATTERNS = (
    re.compile(r"\b(?:pcie?\s+slot|slot)\s*#?\s*([a-z0-9_-]+)", re.IGNORECASE),
    re.compile(r"\b(?:bay|drive|disk)\s*#?\s*([a-z0-9:_-]+)", re.IGNORECASE),
    re.compile(r"\b(?:dimm|mem)\s*#?\s*([a-z0-9_-]+)", re.IGNORECASE),
    re.compile(r"\b(?:cpu|proc(?:essor)?)\s*#?\s*([0-9]+)", re.IGNORECASE),
    re.compile(r"\b(?:psu|power\s+supply)\s*#?\s*([0-9]+)", re.IGNORECASE),
)

_NON_DELL_CRITICAL_FAULT_PATTERNS = (
    ("OEM-MEM-UCE", "Memory", re.compile(r"uncorrectable\s+(?:memory|ecc|dimm)|dimm\s+.*(?:failed|fault|disabled)|memory\s+.*uncorrectable", re.IGNORECASE),
     "Uncorrectable memory/DIMM fault reported in BMC event log.",
     "Replace the affected DIMM and verify clean ECC status before VCF deployment."),
    ("OEM-PCIE-FATAL", "PCIe", re.compile(r"pcie?\s+.*(?:fatal|uncorrectable|bus\s+error|link\s+down\s+critical)", re.IGNORECASE),
     "Fatal PCIe hardware error reported in BMC event log.",
     "Reseat or replace the failing PCIe adapter/riser and clear BMC hardware faults."),
    ("OEM-STOR-FAIL", "Storage", re.compile(r"(?:drive|disk|nvme|ssd|hdd|raid)\s+.*(?:failed|predictive\s+failure|media\s+error|critical\s+fault)", re.IGNORECASE),
     "Critical storage/drive fault reported in BMC event log.",
     "Replace the failing drive or controller before creating vSAN disk groups/storage pools."),
    ("OEM-PSU-CRIT", "Power", re.compile(r"(?:power\s+supply|psu)\s+.*(?:failed|fault|critical|lost\s+redundancy)", re.IGNORECASE),
     "Critical power supply fault or redundancy loss reported in BMC event log.",
     "Restore redundant power supply health before VCF deployment."),
)


def _normalize_fault_location(message: str) -> str:
    text = str(message or "")
    for pat in _LOC_PATTERNS:
        m = pat.search(text)
        if m:
            return m.group(0).strip().upper()
    return ""


def _decode_non_dell_sel_blocker(event: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    severity = str(event.get("severity") or "").strip().lower()
    if severity not in ("critical", "fatal", "error"):
        return None
    msg_text = str(event.get("message") or "")
    msg_id = str(event.get("message_id") or "")
    combined = f"{msg_id} {msg_text}"
    for code, domain, pat, impact, remediation in _NON_DELL_CRITICAL_FAULT_PATTERNS:
        if pat.search(combined):
            return {
                "code": code,
                "domain": domain,
                "severity": "Critical",
                "vcf_impact": impact,
                "explanation": msg_text.strip() or impact,
                "remediation": remediation,
                "doc_url": "",
                "message": msg_text,
                "timestamp": str(event.get("timestamp") or ""),
            }
    return None


def enrich_event_blockers(host_data: Dict[str, Any], system: Dict[str, Any]) -> None:
    """Decode events in order and share verdict/blocker aliases with the host."""
    # 13. System Event Log (SEL / FaultList) EEMS & Multi-Vendor Decoding & Blocker Prioritization
    sel_events = host_data.get("sel_alarms") or host_data.get("sel") or host_data.get("system_event_log") or []
    vcf_blockers = list(host_data.get("vcf_blockers") or [])
    seen_keys = {
        (str(b.get("code") or ""), _normalize_fault_location(str(b.get("message") or "")))
        for b in vcf_blockers
        if isinstance(b, dict)
    }
    if isinstance(sel_events, list) and sel_events:
        for event in sel_events:
            if not isinstance(event, dict):
                continue
            msg_id = event.get("message_id")
            msg_text = event.get("message")
            decoded = decode_dell_message_id(msg_id, msg_text)
            blocker_info: Optional[Dict[str, Any]] = None
            if decoded:
                event["eems"] = decoded.to_dict()
                event["is_vcf_blocker"] = decoded.is_vcf_blocker
                event["vcf_impact"] = decoded.vcf_impact
                event["explanation"] = decoded.explanation
                event["remediation"] = decoded.remediation
                event["doc_url"] = decoded.doc_url
                event["domain"] = decoded.domain
                event["eems_code"] = decoded.code
                if decoded.is_vcf_blocker:
                    blocker_info = {
                        "code": decoded.code,
                        "domain": decoded.domain,
                        "severity": decoded.severity,
                        "vcf_impact": decoded.vcf_impact,
                        "explanation": decoded.explanation,
                        "remediation": decoded.remediation,
                        "doc_url": decoded.doc_url,
                        "message": str(msg_text or ""),
                        "timestamp": str(event.get("timestamp") or ""),
                    }
            else:
                blocker_info = _decode_non_dell_sel_blocker(event)
                if blocker_info:
                    event["is_vcf_blocker"] = True
                    event["vcf_impact"] = blocker_info["vcf_impact"]
                    event["explanation"] = blocker_info["explanation"]
                    event["remediation"] = blocker_info["remediation"]
                    event["domain"] = blocker_info["domain"]

            if blocker_info:
                dedup_key = (blocker_info["code"], _normalize_fault_location(blocker_info["message"]))
                if dedup_key not in seen_keys:
                    seen_keys.add(dedup_key)
                    blocker_info["occurrences"] = 1
                    vcf_blockers.append(blocker_info)
                else:
                    for existing in vcf_blockers:
                        if (
                            existing.get("code") == dedup_key[0]
                            and _normalize_fault_location(str(existing.get("message") or "")) == dedup_key[1]
                        ):
                            existing["occurrences"] = int(existing.get("occurrences") or 1) + 1
                            break

                finding = f"VCF Hardware Blocker ({blocker_info['code']}): {blocker_info['vcf_impact']} — {blocker_info['explanation']}"
                if finding not in host_data.setdefault("readiness_findings", []):
                    host_data["readiness_findings"].append(finding)
                if finding not in host_data.setdefault("readiness_warnings", []):
                    host_data["readiness_warnings"].append(finding)
                rem_warn = f"{finding} Remediation: {blocker_info['remediation']}"
                if rem_warn not in host_data.setdefault("warnings", []):
                    host_data["warnings"].append(rem_warn)

    if vcf_blockers:
        blocker_codes = list(dict.fromkeys(b["code"] for b in vcf_blockers))
        blocker_summary_str = f"BLOCKED: {len(vcf_blockers)} Critical Hardware Blocker(s) Detected ({', '.join(blocker_codes)})"
        host_data["vcf_blockers"] = vcf_blockers
        host_data["hardware_fault_blockers"] = vcf_blockers
        host_data["overall_verdict"] = "NON_COMPLIANT (Hardware Blocker)"
        host_data["vcf9_verdict"] = "NON_COMPLIANT (Hardware Blocker)"
        eval_summary = {
            "status": "BLOCKED",
            "is_blocked": True,
            "blocker_count": len(vcf_blockers),
            "blockers": vcf_blockers,
            "summary": blocker_summary_str,
        }
        host_data["assessment_verdict"] = eval_summary
        system["assessment_verdict"] = eval_summary
    else:
        eval_summary = {
            "status": "PASSED",
            "is_blocked": False,
            "blocker_count": 0,
            "blockers": [],
            "summary": "No hardware fault blockers detected.",
        }
        host_data["assessment_verdict"] = eval_summary
        system["assessment_verdict"] = eval_summary
