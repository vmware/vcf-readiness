"""Regenerate standard scan artifacts from saved capture evidence."""

import concurrent.futures
import glob
import json
import logging
import os
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from vcf_hci.capture_replay import replay_mockup
from vcf_hci.constants import TOOL_VERSION
from vcf_hci.enrichment import enrich_host_result
from vcf_hci.fleet_library import read_scan_manifest, write_scan_manifest
from vcf_hci.hcl import import_hcl_bundle, load_vsan_hcl_json
from vcf_hci.logging_utils import (
    create_obfuscated_scan_zip_archive,
    create_scan_zip_archive,
    sanitize_filename,
)
from vcf_hci.obfuscation import obfuscate_host_data
from vcf_hci.report import write_scan_readme
from vcf_hci.report.csv_export import export_all_csvs
from vcf_hci.report.excel_export import _build_excel_sheets, _write_xlsx
from vcf_hci.report.fleet_report import _generate_combined_html, generate_summary_html
from vcf_hci.report.host_report import generate_host_html_report
from vcf_hci.summary_io import load_summary, write_fleet_summary

logger = logging.getLogger(__name__)


def _process_single_mockup(
    zf_path: str,
    json_hcl: Optional[Dict[str, Any]],
    csv_db: Any,
    prior: Optional[Dict[str, Any]],
) -> Optional[Dict[str, Any]]:
    """Worker to replay Redfish hardware collection and enrichment for a single mockup zip."""
    try:
        capture_id = _capture_id(zf_path)
        target = _host_target(prior) if prior else capture_id
        raw_data = replay_mockup(zf_path, target)
        if not raw_data:
            return None

        # Replay can regenerate assessments, but cannot remeasure capture time or TLS.
        if prior:
            for key in ("scanned_at", "timestamp", "scan_duration_sec", "bmc_tls_inventory",
                        "server_group_host_id", "server_groups", "site", "source_scan"):
                if key in prior:
                    raw_data[key] = prior[key]
            for key in ("actions_manifest", "endpoint_manifest"):
                if not raw_data.get(key) and prior.get(key):
                    raw_data[key] = prior[key]

        if not raw_data.get("actions_manifest"):
            actions_path = os.path.join(os.path.dirname(zf_path), f"actions_manifest_{capture_id}.json")
            if os.path.exists(actions_path):
                try:
                    with open(actions_path, encoding="utf-8") as f:
                        raw_data["actions_manifest"] = json.load(f)
                except (OSError, ValueError):
                    logger.debug("Could not read saved action metadata", exc_info=True)

        enrich_host_result(raw_data, json_hcl=json_hcl, csv_db=csv_db, force=True)
        return raw_data
    except Exception:
        logger.debug("Saved capture replay failed", exc_info=True)
        return None


def _capture_id(path: str) -> str:
    return os.path.basename(path).removeprefix("redfish_mockup_").removesuffix(".zip")


def _host_target(host: Dict[str, Any]) -> str:
    system = host.get("system") or {}
    return str(system.get("bmc_ip") or system.get("ip") or host.get("host") or system.get("hostname") or "").strip()


def _render_single_host(
    host_data: Dict[str, Any],
    idx: int,
    data_dir: str,
    reports_dir: str,
    json_hcl: Optional[Dict[str, Any]],
    obf_salt: str,
    generate_obf: bool = True,
    scan_dir: Optional[str] = None,
    report_identifier: str = "",
) -> Tuple[str, Optional[str], Dict[str, Any], Optional[Dict[str, Any]]]:
    """Render individual host HTML reports (plain and optional obfuscated) and write summary JSON."""
    ip = _host_target(host_data) or f"Host-{idx}"
    safe_ip = report_identifier or sanitize_filename(ip)

    # 1. Save vcf_summary_<IP>.json
    json_path = os.path.join(data_dir, f"vcf_summary_{safe_ip}.json")
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(host_data, f, indent=2, default=str)

    # 1b. Synchronize hosts/<IP>/host_summary.json if present
    if scan_dir:
        host_sub_dir = os.path.join(scan_dir, "hosts", safe_ip)
        hsum_path = os.path.join(host_sub_dir, "host_summary.json")
        if os.path.exists(hsum_path):
            try:
                with open(hsum_path, "w", encoding="utf-8") as f:
                    json.dump(host_data, f, indent=2, default=str)
            except Exception as exc:
                logger.debug("Failed updating %s: %s", hsum_path, exc)

    # 2. Plain host report
    host_html_path = os.path.join(reports_dir, f"vsphere_vsan_report_{safe_ip}.html")
    generate_host_html_report(host_data, host_html_path, json_hcl=json_hcl, obfuscated=False)

    obf_html_path = None
    obf_data = None
    if generate_obf:
        alias = f"Host-{idx}"
        obf_data = obfuscate_host_data(host_data, alias, obf_salt)

        obf_json_path = os.path.join(data_dir, f"OBFUSCATED_{alias}.json")
        with open(obf_json_path, "w", encoding="utf-8") as f:
            json.dump(obf_data, f, indent=2, default=str)

        obf_html_path = os.path.join(reports_dir, f"OBFUSCATED_{alias}.html")
        generate_host_html_report(obf_data, obf_html_path, json_hcl=json_hcl, obfuscated=True)

    return host_html_path, obf_html_path, host_data, obf_data


@dataclass
class RegeneratedScan:
    results: List[Dict[str, Any]]
    report_paths: List[str]
    failed_hosts: List[Dict[str, Any]]
    replayed_hosts: int
    summary_hosts: int
    zip_path: str
    excel_path: str


def regenerate_scan(
    scan_dir: str,
    workers: int = 8,
    obfuscate: bool = True,
    log_callback: Optional[Any] = None,
    hcl_bundle_path: Optional[str] = None,
) -> Optional[RegeneratedScan]:
    """Regenerate all reports, exports, and archives for a scan directory in place."""
    t_start = time.time()
    scan_dir = os.path.abspath(scan_dir)

    def _log(msg: str) -> None:
        if log_callback:
            try:
                log_callback(msg)
            except Exception:
                pass
        logger.info("%s", msg)

    if not os.path.isdir(scan_dir):
        _log(f"[!] Target scan directory does not exist: {scan_dir}")
        return None

    data_dir = os.path.join(scan_dir, "data")
    reports_dir = os.path.join(scan_dir, "reports")
    os.makedirs(reports_dir, exist_ok=True)
    os.makedirs(data_dir, exist_ok=True)

    json_hcl, csv_db, hcl_metadata = (
        import_hcl_bundle(hcl_bundle_path) if hcl_bundle_path
        else (load_vsan_hcl_json(refresh_live=False), None, None)
    )

    # Look for mockups
    zip_files = sorted(glob.glob(os.path.join(data_dir, "redfish_mockup_*.zip")))
    if not zip_files:
        zip_files = sorted(glob.glob(os.path.join(scan_dir, "redfish_mockup_*.zip")))

    results: List[Dict[str, Any]] = []
    stored_hosts = load_summary(scan_dir)
    stored_by_capture: Dict[str, List[Dict[str, Any]]] = {}
    for host in stored_hosts:
        target = _host_target(host)
        key = sanitize_filename(target).casefold()
        stored_by_capture.setdefault(key, []).append(host)
        system = host.get("system") or {}
        sled = str(system.get("serial_number") or system.get("hostname") or "").strip()
        if sled and sled != target:
            sled_key = f"{key}_{sanitize_filename(sled).casefold()}"
            stored_by_capture.setdefault(sled_key, []).append(host)

    replayed_summaries = set()
    replay_failures = []
    if zip_files:
        _log(f"Replaying {len(zip_files)} saved Redfish capture(s) offline.")
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
            jobs = []
            for path in zip_files:
                capture_id = _capture_id(path)
                matches = stored_by_capture.get(capture_id.casefold(), [])
                if len(matches) > 1:
                    _log(f"Using stored summaries for the shared capture {capture_id}.")
                    continue
                prior = matches[0] if matches else None
                future = executor.submit(_process_single_mockup, path, json_hcl, csv_db, prior)
                jobs.append((future, capture_id, matches))
            for future, capture_id, matches in jobs:
                host = future.result()
                if host:
                    results.append(host)
                    if len(matches) == 1:
                        replayed_summaries.add(id(matches[0]))
                else:
                    if not matches:
                        replay_failures.append(capture_id)
                    _log(f"Could not replay the capture for {capture_id}; checking for a stored summary.")
    replayed_hosts = len(results)
    fallback_hosts = [host for host in stored_hosts if id(host) not in replayed_summaries]
    if fallback_hosts:
        _log(f"Re-evaluating {len(fallback_hosts)} stored host summaries with the current engine.")
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
            enriched_hosts = executor.map(
                lambda host: enrich_host_result(host, json_hcl=json_hcl, csv_db=csv_db, force=True), fallback_hosts
            )
            results.extend(host for host in enriched_hosts if isinstance(host, dict))
    from vcf_hci.server_groups import hydrate_groups
    hydrate_groups(results)

    if not results:
        _log(f"[!] No valid host results could be collected or enriched for {scan_dir}")
        return None

    results.sort(key=_host_target)

    # Preserve failed hosts from digest.json or 00_failed_hosts.csv if present
    failed_hosts: List[Dict[str, Any]] = []
    digest_path = os.path.join(scan_dir, "digest.json")
    if os.path.isfile(digest_path):
        try:
            with open(digest_path, encoding="utf-8") as df:
                d_obj = json.load(df)
            if isinstance(d_obj, dict):
                for res in d_obj.get("results", []):
                    if res.get("status") == "fail":
                        tgt = str(res.get("target") or "")
                        f_info = res.get("failure_info") or {}
                        errs = res.get("errors") or []
                        err_str = "; ".join(str(e) for e in errs) if errs else "No data / scan incomplete"
                        failed_hosts.append({
                            "ip": tgt,
                            "hostname": f_info.get("hostname") or tgt or "Unknown",
                            "stage": f_info.get("stage") or "scan_hosts",
                            "reason_label": f_info.get("reason_label") or ("Timed Out" if "timeout" in err_str.lower() else "Unreachable / Failed"),
                            "reason_code": f_info.get("reason_code") or ("timeout" if "timeout" in err_str.lower() else "unreachable"),
                            "detail": f_info.get("detail") or err_str,
                        })
        except Exception as exc:
            logger.debug("Failed parsing %s: %s", digest_path, exc)

    if not failed_hosts:
        for csv_name in ("00_failed_hosts.csv", "failed_hosts.csv"):
            csv_path = os.path.join(scan_dir, "Inventory-files", csv_name)
            if not os.path.isfile(csv_path):
                csv_path = os.path.join(scan_dir, csv_name)
            if os.path.isfile(csv_path):
                try:
                    import csv
                    with open(csv_path, newline="", encoding="utf-8") as cf:
                        for row in csv.DictReader(cf):
                            ip = str(row.get("BMC IP") or row.get("ip") or "").strip()
                            if ip:
                                failed_hosts.append({
                                    "ip": ip,
                                    "hostname": str(row.get("Hostname") or ip or "Unknown").strip(),
                                    "stage": str(row.get("Stage") or "scan_hosts").strip(),
                                    "reason_label": str(row.get("Failure Reason") or "Unreachable / Failed").strip(),
                                    "reason_code": "timeout" if "timeout" in str(row.get("Details") or "").lower() else "unreachable",
                                    "detail": str(row.get("Details") or "").strip(),
                                })
                    if failed_hosts:
                        break
                except Exception as exc:
                    logger.debug("Failed parsing %s: %s", csv_path, exc)

    usable_targets = {_host_target(host).casefold() for host in results}
    failed_targets = {str(host.get("ip") or "").casefold() for host in failed_hosts}
    failed_hosts.extend({
        "ip": target, "hostname": target, "stage": "offline_replay",
        "reason_label": "Capture replay failed", "reason_code": "offline_replay_failed",
        "detail": "Saved Redfish capture could not be replayed and no stored summary was available.",
    } for target in replay_failures if target.casefold() not in usable_targets | failed_targets)

    if failed_hosts:
        _log(f"[ℹ] Preserved {len(failed_hosts)} failed host(s) for reporting.")

    # Render host reports & summaries in parallel
    _log(f"[📄] Rendering standalone host reports & summaries for {len(results)} hosts...")
    obf_salt = f"vcf_readiness_{int(time.time())}"

    report_identifiers = []
    used_identifiers = set()
    for idx, host in enumerate(results, 1):
        system = host.setdefault("system", {})
        if not system.get("ip"):
            system["ip"] = _host_target(host) or f"Host-{idx}"
        identity = sanitize_filename(str(system["ip"]))
        candidate = identity
        suffix = idx
        while candidate.casefold() in used_identifiers:
            candidate = f"{identity}_{suffix}"
            suffix += 1
        used_identifiers.add(candidate.casefold())
        report_identifiers.append(candidate)

    rendered_tasks: List[Any] = [None] * len(results)

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
        future_to_idx = {
            executor.submit(
                _render_single_host, r, idx, data_dir, reports_dir, json_hcl, obf_salt, obfuscate, scan_dir,
                report_identifiers[idx - 1],
            ): idx
            for idx, r in enumerate(results, 1)
        }
        for fut in concurrent.futures.as_completed(future_to_idx):
            idx = future_to_idx[fut]
            rendered_tasks[idx - 1] = fut.result()

    host_report_paths: List[str] = [t[0] for t in rendered_tasks if t and t[0] and os.path.isfile(t[0])]
    if len(host_report_paths) != len(results):
        raise OSError("Could not render every host report")
    obf_report_paths: List[str] = [t[1] for t in rendered_tasks if t and t[1] and os.path.isfile(t[1])]
    obf_results: List[Dict[str, Any]] = [t[3] for t in rendered_tasks if t and t[3]]

    # Save fleet_summary.json and OBFUSCATED_fleet_summary.json using partitioned writer
    for old_gz in glob.glob(os.path.join(data_dir, "*fleet_summary*.json*")):
        try:
            os.remove(old_gz)
        except OSError:
            pass

    write_fleet_summary(results, data_dir, prefix="fleet_summary", indent=2)
    if obfuscate and obf_results:
        write_fleet_summary(obf_results, data_dir, prefix="OBFUSCATED_fleet_summary", indent=2)

    _log("[📊] Generating fleet summaries, combined HTML reports, and CSV exports...")

    # Fleet summary HTML
    summary_html = os.path.join(scan_dir, "00_fleet_summary.html")
    generate_summary_html(
        results, summary_html, obfuscated=False, failed_hosts=failed_hosts, has_obfuscated_companion=obfuscate,
        json_hcl=json_hcl, hcl_bundle_metadata=hcl_metadata,
    )

    if obfuscate and obf_results:
        obf_summary_html = os.path.join(scan_dir, "00_OBFUSCATED_fleet_summary.html")
        generate_summary_html(obf_results, obf_summary_html, obfuscated=True, failed_hosts=failed_hosts)

    # CSV exports
    export_all_csvs(results, scan_dir, obfuscated=False, failed_hosts=failed_hosts)
    if obfuscate and obf_results:
        export_all_csvs(obf_results, scan_dir, obfuscated=True, failed_hosts=failed_hosts)

    # Excel exports
    for old_xlsx in glob.glob(os.path.join(scan_dir, "*vcf_readiness_*.xlsx")):
        try:
            os.remove(old_xlsx)
        except OSError:
            pass

    ts = time.strftime("%Y%m%d_%H%M%S")
    sheets = _build_excel_sheets(results, failed_hosts=failed_hosts, obfuscated=False)
    xlsx_bytes = _write_xlsx(sheets)
    xlsx_path = os.path.join(scan_dir, f"vcf_readiness_{ts}.xlsx")
    with open(xlsx_path, "wb") as f:
        f.write(xlsx_bytes)

    if obfuscate and obf_results:
        obf_sheets = _build_excel_sheets(obf_results, failed_hosts=failed_hosts, obfuscated=True)
        obf_xlsx_bytes = _write_xlsx(obf_sheets)
        obf_xlsx_path = os.path.join(scan_dir, f"00_OBFUSCATED_vcf_readiness_{ts}.xlsx")
        with open(obf_xlsx_path, "wb") as f:
            f.write(obf_xlsx_bytes)

    # Preserve capture provenance: offline rendering is not another measurement.
    prior_manifest = read_scan_manifest(scan_dir) or {}
    prior_profile = str(prior_manifest.get("scan_profile") or "")
    prior_offline = prior_profile.startswith("offline") or prior_profile in ("imported", "assembled")
    provenance_known = not prior_offline or prior_manifest.get("capture_provenance_preserved") is True
    captured_at = (prior_manifest.get("scanned_at") if provenance_known else None) or "Unknown"
    capture_version = prior_manifest.get("capture_tool_version") or (
        prior_manifest.get("tool_version") if not prior_offline else None) or "Unknown"
    # Resolve sidecar workbook links only after the current exports exist.
    combined_html = _generate_combined_html(
        results, host_report_paths, scan_dir, obfuscated=False, json_hcl=json_hcl, has_obfuscated_companion=obfuscate,
    )
    if not combined_html or not os.path.isfile(summary_html):
        raise OSError("Could not generate the fleet reports")
    if obfuscate and obf_results:
        _generate_combined_html(obf_results, obf_report_paths, scan_dir, obfuscated=True, json_hcl=json_hcl)

    # Update manifest & readme
    now_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    write_scan_manifest(
        outdir=scan_dir,
        host_count=len(results),
        site=prior_manifest.get("site"),
        collector_id=prior_manifest.get("collector_id"),
        scanned_at=captured_at,
        tool_version=TOOL_VERSION,
        scan_profile="offline-regenerated",
        obfuscated=False,  # Original outputs remain beside sanitized copies.
        extra_meta={
            "report_generated_at": now_iso, "capture_tool_version": capture_version,
            "capture_provenance_preserved": True, "previous_manifest_timestamp": prior_manifest.get("scanned_at"),
            "replayed_hosts": replayed_hosts, "summary_hosts": len(fallback_hosts),
        },
    )
    try:
        write_scan_readme(
            outdir=scan_dir,
            host_count=len(results),
            scanned_at=captured_at,
            tool_version=TOOL_VERSION,
            scan_profile="offline-regenerated",
            obfuscated=False,
        )
    except Exception:
        pass

    # Recompress scan zip archives
    _log("[📦] Recompressing scan zip archives...")
    for old_zip in glob.glob(os.path.join(scan_dir, "*.zip")):
        if os.path.basename(old_zip).startswith("redfish_mockup_"):
            continue
        try:
            os.remove(old_zip)
        except OSError:
            pass

    zip_path = create_scan_zip_archive(scan_dir)
    if obfuscate and obf_results:
        create_obfuscated_scan_zip_archive(scan_dir, failed_hosts=failed_hosts, results=obf_results)

    elapsed = time.time() - t_start
    _log("=" * 80)
    _log(f"[✔] Scan directory successfully regenerated in {elapsed:.2f}s ({len(results)} hosts)!")
    _log(f"    Path: {scan_dir}")
    _log("=" * 80)
    return RegeneratedScan(
        results, host_report_paths, failed_hosts, replayed_hosts, len(fallback_hosts), zip_path, xlsx_path
    )
