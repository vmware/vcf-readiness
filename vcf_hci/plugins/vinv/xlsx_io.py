"""Stdlib .xlsx writer, safe .xlsx/.csv reader, and JSON serializer for VinvSnapshot."""

from __future__ import annotations

import csv
import json
import re
import xml.etree.ElementTree as ET
import zipfile
from datetime import datetime, timedelta, timezone
from io import BytesIO, StringIO
from pathlib import Path
from typing import Dict, List, Mapping, Sequence, Set, Tuple, Union
from xml.parsers import expat

from vcf_hci.plugins.vinv import limits
from vcf_hci.plugins.vinv.constants import (
    ALL_TAB_NAMES,
    CORE_TAB_NAMES,
    OPTIONAL_FILEINFO_TAB,
    TAB_HEADERS,
    UNIFIED_TAB_NAME_MAP,
)
from vcf_hci.plugins.vinv.models import VinvSnapshot, VinvTab
from vcf_hci.plugins.vinv.parity import HEADER_ALIASES, with_aliases
from vcf_hci.plugins.vinv.schema import evaluate_vhealth_rows, snapshot_to_excel_sheet_dicts
from vcf_hci.report.excel_export import _write_xlsx

_MAIN_NS = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"
_REL_NS = "{http://schemas.openxmlformats.org/officeDocument/2006/relationships}"
_PKG_REL_NS = "{http://schemas.openxmlformats.org/package/2006/relationships}"
_CELL_REF_RE = re.compile(r"^([A-Z]+)(\d+)$")
_REVERSE_UNIFIED_MAP = {v: k for k, v in UNIFIED_TAB_NAME_MAP.items()}
_TAB_NAME_LOOKUP = {name.lower(): name for name in ALL_TAB_NAMES}
_TAB_NAME_LOOKUP.update({k.lower(): v for k, v in _REVERSE_UNIFIED_MAP.items()})
_BUILTIN_DATE_NUMFMT_IDS = frozenset({
    14, 15, 16, 17, 18, 19, 20, 21, 22,
    27, 28, 29, 30, 31, 32, 33, 34, 35, 36,
    45, 46, 47, 50, 51, 52, 53, 54, 55, 56, 57, 58,
})
_FMT_STRIP_RE = re.compile(r'"[^"]*"|\[[^\]]*\]|\\.')
_DATE_TOKEN_RE = re.compile(r"[ymdhs]", re.IGNORECASE)
_READ_CHUNK_BYTES = 65536

# Reference workbooks write measurement cells as Excel numbers. Keep identifiers, dates,
# versions, custom attributes and missing evidence as text.
_NUMERIC_HEADERS = {
    "vInfo": frozenset({"CPUs", "Memory", "Active Memory", "NICs", "Disks"}) | frozenset({
        "Total disk capacity MiB", "Provisioned MiB", "In Use MiB", "Unshared MiB",
        "FT Bandwidth", "FT Sec. Latency", "Num Monitors", "Video Ram KiB",
        "Boot delay", "Boot retry delay", "Op Notification Timeout",
    }),
    "vCPU": frozenset({"CPUs", "Sockets", "Cores p/s", "Max", "Overall", "Shares", "Reservation",
                         "Entitlement", "DRS Entitlement", "Limit"}),
    "vMemory": frozenset({"Size MiB", "Overhead", "Max", "Consumed", "Consumed Overhead", "Private",
                            "Shared", "Swapped", "Ballooned", "Active", "Entitlement", "DRS Entitlement",
                            "Shares", "Reservation", "Limit"}),
    "vDisk": frozenset({"Capacity MiB", "Shares", "Reservation", "Limit", "SCSI Unit #", "Unit #"}),
    "vPartition": frozenset({"Capacity MiB", "Consumed MiB", "Free MiB", "Free %"}),
    "vSnapshot": frozenset({"Size MiB (vmsn)", "Size MiB (total)"}),
    "vRP": frozenset({"# VMs total", "# VMs", "# vCPUs"}) | frozenset({
        "CPU limit", "CPU overheadLimit", "CPU reservation", "CPU shares",
        "CPU maxUsage", "CPU overallUsage", "CPU reservationUsed",
        "CPU reservationUsedForVm", "CPU unreservedForPool", "CPU unreservedForVm",
        "Mem Configured", "Mem limit", "Mem overheadLimit", "Mem reservation",
        "Mem shares", "Mem maxUsage", "Mem overallUsage", "Mem reservationUsed",
        "Mem reservationUsedForVm", "Mem unreservedForPool", "Mem unreservedForVm",
        "QS overallCpuDemand", "QS overallCpuUsage", "QS staticCpuEntitlement",
        "QS distributedCpuEntitlement", "QS balloonedMemory", "QS compressedMemory",
        "QS consumedOverheadMemory", "QS distributedMemoryEntitlement",
        "QS guestMemoryUsage", "QS hostMemoryUsage", "QS overheadMemory",
        "QS privateMemory", "QS sharedMemory", "QS staticMemoryEntitlement",
        "QS swappedMemory",
    }),
    "vCluster": frozenset({"NumHosts", "numEffectiveHosts", "TotalCpu", "NumCpuCores", "NumCpuThreads",
                             "Effective Cpu", "TotalMemory", "Effective Memory", "Num VMotions", "Failover Level",
                             "Max Failures", "Max Failure Window", "Failure Interval", "Min Up Time",
                             "DRS vmotion rate", "DPM Host Power Action Rate"}),
    "vHost": frozenset({"Speed", "# CPU", "Cores per CPU", "# Cores", "CPU usage %", "# Memory",
                          "Memory usage %", "# NICs", "# HBAs", "# VMs total", "# VMs", "VMs per Core",
                          "# vCPUs", "vCPUs per Core", "vRAM", "VM Used memory", "VM Memory Swapped",
                          "VM Memory Ballooned"}),
    "vNIC": frozenset({"Speed"}),
    "dvSwitch": frozenset({"Max Ports", "# Ports", "# VMs", "In Avg", "In Peak", "In Burst",
                             "Out Avg", "Out Peak", "Out Burst", "Max MTU"}),
    "dvPort": frozenset({"# Ports", "VLAN", "Speed", "In Avg", "In Peak", "In Burst", "Out Avg",
                           "Out Peak", "Out Burst", "Percentage"}),
    "vSC_VMK": frozenset({"MTU"}),
    "vDatastore": frozenset({"# VMs total", "# VMs", "Capacity MiB", "Provisioned MiB", "In Use MiB",
                               "Free MiB", "Free %", "SIOC Threshold", "# Hosts", "Block size", "Max Blocks",
                               "# Extents", "Major Version"}),
}


def _col_index(letters: str) -> int:
    idx = 0
    for ch in letters:
        idx = idx * 26 + (ord(ch) - ord("A") + 1)
    return idx - 1


def _check_safe_xml(raw_bytes: bytes) -> None:
    parser = expat.ParserCreate()

    def reject(*args: object) -> None:
        raise ValueError("XML DTD / entity declarations are forbidden in workbooks")

    def reject_external(context: str, base: Union[str, None], system_id: Union[str, None], public_id: Union[str, None]) -> int:
        raise ValueError("XML DTD / entity declarations are forbidden in workbooks")

    parser.StartDoctypeDeclHandler = reject
    parser.EntityDeclHandler = reject
    parser.ExternalEntityRefHandler = reject_external
    try:
        parser.Parse(raw_bytes, True)
    except expat.ExpatError:
        raise ValueError("invalid workbook XML") from None


def render_vinv_xlsx(snapshot: VinvSnapshot) -> bytes:
    """Render a standalone 26-tab (or 27-tab) vSphere Inventory .xlsx workbook."""
    sheets = snapshot_to_excel_sheet_dicts(snapshot, unified_mode=False)
    for sheet in sheets:
        numeric_headers = _NUMERIC_HEADERS.get(sheet["name"], frozenset())
        if not numeric_headers:
            continue
        rows = sheet["rows"]
        numeric_indexes = [
            index for index, header in enumerate(rows[0])
            if header[0] in numeric_headers
        ]
        for row in rows[1:]:
            for index in numeric_indexes:
                value = row[index]
                if value != "" and re.fullmatch(r"-?(?:0|[1-9]\d*)(?:\.\d+)?", str(value)):
                    row[index] = (value, "number")
    return _write_xlsx(sheets)


def _read_zip_member_capped(
    zf: zipfile.ZipFile,
    member_name: str,
    total_read: List[int],
    max_total_bytes: int = limits.MAX_XLSX_UNCOMPRESSED_BYTES,
    max_member_bytes: int = limits.MAX_XLSX_MEMBER_BYTES,
) -> bytes:
    """Stream a ZIP member with hard per-entry and cumulative uncompressed byte caps."""
    chunks: List[bytes] = []
    member_bytes = 0
    with zf.open(member_name, "r") as stream:
        while True:
            chunk = stream.read(_READ_CHUNK_BYTES)
            if not chunk:
                break
            member_bytes += len(chunk)
            total_read[0] += len(chunk)
            if member_bytes > max_member_bytes:
                raise ValueError("workbook XML entry byte limit exceeded")
            if total_read[0] > max_total_bytes:
                raise ValueError("workbook uncompressed size limit exceeded")
            chunks.append(chunk)
    return b"".join(chunks)


def _check_zip_limits(zf: zipfile.ZipFile) -> None:
    infos = zf.infolist()
    if len(infos) > limits.MAX_XLSX_ENTRIES:
        raise ValueError("workbook zip entry count limit exceeded")
    total_uncompressed = 0
    for info in infos:
        if info.file_size > limits.MAX_XLSX_MEMBER_BYTES:
            raise ValueError("workbook XML entry byte limit exceeded")
        total_uncompressed += info.file_size
        if total_uncompressed > limits.MAX_XLSX_UNCOMPRESSED_BYTES:
            raise ValueError("workbook uncompressed size limit exceeded")
        if info.compress_size > 0 and (info.file_size / info.compress_size) > limits.MAX_XLSX_COMPRESSION_RATIO:
            raise ValueError("workbook compression ratio limit exceeded")


def _is_date_num_fmt(num_fmt_id: int, custom_fmts: Mapping[int, str]) -> bool:
    if num_fmt_id in _BUILTIN_DATE_NUMFMT_IDS:
        return True
    fmt_code = custom_fmts.get(num_fmt_id, "")
    if not fmt_code:
        return False
    cleaned = _FMT_STRIP_RE.sub("", fmt_code)
    return bool(_DATE_TOKEN_RE.search(cleaned))


def _parse_styles_date_xfs(zf: zipfile.ZipFile, total_read: List[int]) -> Set[int]:
    """Return 0-based cellXf style indices formatted as Excel dates or datetimes."""
    if "xl/styles.xml" not in zf.namelist():
        return set()
    styles_bytes = _read_zip_member_capped(zf, "xl/styles.xml", total_read)
    _check_safe_xml(styles_bytes)
    styles_root = ET.fromstring(styles_bytes)
    custom_fmts: Dict[int, str] = {}
    num_fmts = styles_root.find(f"{_MAIN_NS}numFmts")
    if num_fmts is not None:
        for nf in num_fmts.findall(f"{_MAIN_NS}numFmt"):
            try:
                nf_id = int(nf.attrib.get("numFmtId", ""))
            except ValueError:
                continue
            custom_fmts[nf_id] = nf.attrib.get("formatCode", "")
    date_xfs: Set[int] = set()
    cell_xfs = styles_root.find(f"{_MAIN_NS}cellXfs")
    if cell_xfs is not None:
        for idx, xf in enumerate(cell_xfs.findall(f"{_MAIN_NS}xf")):
            try:
                nf_id = int(xf.attrib.get("numFmtId", "0"))
            except ValueError:
                continue
            if _is_date_num_fmt(nf_id, custom_fmts):
                date_xfs.add(idx)
    return date_xfs


def excel_serial_to_iso(serial_str: str, date1904: bool = False) -> str:
    """Convert an Excel serial date number (1900 or 1904 epoch) to ISO-8601 UTC string."""
    text = str(serial_str or "").strip()
    if not text:
        return ""
    try:
        serial = float(text)
    except ValueError:
        return text
    if serial < 0 or serial > 2958465:
        return text
    if date1904:
        base = datetime(1904, 1, 1, tzinfo=timezone.utc)
        dt = base + timedelta(days=serial)
    else:
        # Excel 1900 date system includes the nonexistent leap day 1900-02-29 (serial 60).
        if serial >= 60:
            base = datetime(1899, 12, 30, tzinfo=timezone.utc)
        else:
            base = datetime(1899, 12, 31, tzinfo=timezone.utc)
        dt = base + timedelta(days=serial)
    if dt.microsecond >= 500000:
        dt = dt.replace(microsecond=0) + timedelta(seconds=1)
    else:
        dt = dt.replace(microsecond=0)
    if dt.hour == 0 and dt.minute == 0 and dt.second == 0:
        return dt.strftime("%Y-%m-%d")
    return dt.strftime("%Y-%m-%d %H:%M:%S")


def _decode_ooxml_bool(raw: str) -> str:
    val = str(raw or "").strip().lower()
    if val in ("1", "true"):
        return "True"
    if val in ("0", "false"):
        return "False"
    return raw


def _build_snapshot_from_parsed_sheets(
    parsed_sheets: Dict[str, Tuple[Tuple[str, ...], Tuple[Tuple[str, ...], ...]]],
) -> VinvSnapshot:
    if "vInfo" not in parsed_sheets and "vHost" not in parsed_sheets:
        raise ValueError("workbook does not contain vInfo or vHost inventory sheets")

    vc_server = ""
    vc_version = ""
    vc_build = ""
    vc_uuid = ""
    vc_fullname = ""
    gen_utc = ""
    scope_cluster = ""
    tls_verified = False
    warnings: Tuple[str, ...] = ()

    if "vMetaData" in parsed_sheets and parsed_sheets["vMetaData"][1]:
        m_hdr, m_rows = parsed_sheets["vMetaData"]
        m_dict = dict(zip(m_hdr, m_rows[0]))
        vc_server = m_dict.get("vCenter Server", "") or m_dict.get("Server", "")
        vc_version = m_dict.get("vCenter Version", "")
        vc_build = m_dict.get("vCenter Build", "")
        vc_uuid = m_dict.get("vCenter UUID", "")
        gen_utc = m_dict.get("Generated UTC", "") or m_dict.get("xlsx creation datetime", "")
        scope_cluster = m_dict.get("Scope Cluster", "")
        tls_verified = m_dict.get("TLS Verified", "").strip().lower() == "true"
        warnings = tuple(part.strip() for part in m_dict.get("Collection Warnings", "").split(";") if part.strip())

    if "vSource" in parsed_sheets and parsed_sheets["vSource"][1]:
        s_hdr, s_rows = parsed_sheets["vSource"]
        s_dict = dict(zip(s_hdr, s_rows[0]))
        vc_server = vc_server or s_dict.get("VI SDK Server", "") or s_dict.get("Name", "")
        vc_version = vc_version or s_dict.get("Version", "")
        vc_build = vc_build or s_dict.get("Build", "")
        vc_uuid = vc_uuid or s_dict.get("VI SDK UUID", "")
        vc_fullname = s_dict.get("Fullname", "")

    if not vc_server and "vHost" in parsed_sheets and parsed_sheets["vHost"][1]:
        h_hdr, h_rows = parsed_sheets["vHost"]
        h_dict = dict(zip(h_hdr, h_rows[0]))
        vc_server = h_dict.get("VI SDK Server", "imported-vcenter.rainpole.net")
        vc_uuid = vc_uuid or h_dict.get("VI SDK UUID", "")

    if not vc_server and "vInfo" in parsed_sheets and parsed_sheets["vInfo"][1]:
        i_hdr, i_rows = parsed_sheets["vInfo"]
        i_dict = dict(zip(i_hdr, i_rows[0]))
        vc_server = i_dict.get("VI SDK Server", "imported-vcenter.rainpole.net")
        vc_uuid = vc_uuid or i_dict.get("VI SDK UUID", "")

    resolved_vc_server = vc_server or "imported-vcenter.rainpole.net"

    tabs_by_name: Dict[str, VinvTab] = {}
    for tab_name in CORE_TAB_NAMES:
        expected_headers = TAB_HEADERS[tab_name]
        if tab_name in parsed_sheets:
            hdr, r_tuples = parsed_sheets[tab_name]
            tabs_by_name[tab_name] = _align_tab(tab_name, hdr, r_tuples)
        else:
            tabs_by_name[tab_name] = VinvTab(name=tab_name, headers=expected_headers, rows=())

    # Synthesize vHealth findings on imports that lack a populated vHealth tab
    has_vhealth = "vHealth" in parsed_sheets and bool(parsed_sheets["vHealth"][1])
    if not has_vhealth:
        def _as_dicts(name: str) -> List[Dict[str, str]]:
            tab = tabs_by_name[name]
            return [with_aliases(name, dict(zip(tab.headers, row))) for row in tab.rows]

        synth_health = evaluate_vhealth_rows(
            _as_dicts("vInfo"),
            _as_dicts("vSnapshot"),
            _as_dicts("vCD"),
            _as_dicts("vTools"),
            _as_dicts("vDatastore"),
            _as_dicts("vHost"),
            vc_server=resolved_vc_server,
            vc_uuid=vc_uuid,
        )
        tabs_by_name["vHealth"] = VinvTab(
            name="vHealth",
            headers=TAB_HEADERS["vHealth"],
            rows=tuple(synth_health),
        )

    tabs: List[VinvTab] = [tabs_by_name[name] for name in CORE_TAB_NAMES]
    include_file_info = OPTIONAL_FILEINFO_TAB in parsed_sheets
    if include_file_info:
        f_hdr, f_rows = parsed_sheets[OPTIONAL_FILEINFO_TAB]
        tabs.append(_align_tab(OPTIONAL_FILEINFO_TAB, f_hdr, f_rows))

    return VinvSnapshot(
        vcenter_server=resolved_vc_server,
        vcenter_version=vc_version,
        vcenter_build=vc_build,
        vcenter_uuid=vc_uuid,
        vcenter_fullname=vc_fullname,
        generated_utc=gen_utc or "imported",
        scope_cluster=scope_cluster or "All Clusters",
        include_file_info=include_file_info,
        tls_verified=tls_verified,
        acknowledged=True,
        tabs=tuple(tabs),
        warnings=warnings,
    )


def parse_vinv_xlsx(source: Union[bytes, str, Path]) -> VinvSnapshot:
    """Parse a vSphere inventory .xlsx workbook using Python stdlib only."""
    if isinstance(source, (str, Path)):
        p = Path(source)
        if p.suffix.lower() != ".xlsx" or p.stat().st_size > limits.MAX_UPLOAD_BYTES:
            raise ValueError("workbook must be a .xlsx file within upload size limits")
        raw_zip = p.read_bytes()
    else:
        if len(source) > limits.MAX_UPLOAD_BYTES:
            raise ValueError("workbook exceeds upload size limit")
        raw_zip = source

    try:
        zf = zipfile.ZipFile(BytesIO(raw_zip), "r")
    except Exception:
        raise ValueError("invalid .xlsx zip archive") from None

    with zf:
        _check_zip_limits(zf)
        namelist = set(zf.namelist())
        if "xl/workbook.xml" not in namelist:
            raise ValueError("missing xl/workbook.xml")

        total_read = [0]

        # Shared strings table (optional when inlineStr is used)
        shared_strings: List[str] = []
        if "xl/sharedStrings.xml" in namelist:
            ss_bytes = _read_zip_member_capped(zf, "xl/sharedStrings.xml", total_read)
            _check_safe_xml(ss_bytes)
            ss_root = ET.fromstring(ss_bytes)
            for si in ss_root.findall(f"{_MAIN_NS}si"):
                texts = [t.text or "" for t in si.iter(f"{_MAIN_NS}t")]
                shared_strings.append("".join(texts)[: limits.MAX_XLSX_CELL_CHARS])

        # Styles table for Excel serial date format detection
        date_style_indices = _parse_styles_date_xfs(zf, total_read)

        # Relationships from xl/_rels/workbook.xml.rels
        rels_map: Dict[str, str] = {}
        rels_path = "xl/_rels/workbook.xml.rels"
        if rels_path in namelist:
            rels_bytes = _read_zip_member_capped(zf, rels_path, total_read)
            _check_safe_xml(rels_bytes)
            rels_root = ET.fromstring(rels_bytes)
            for rel in rels_root.findall(f"{_PKG_REL_NS}Relationship"):
                rid = rel.attrib.get("Id", "")
                target = rel.attrib.get("Target", "").lstrip("/")
                if not target.startswith("xl/"):
                    target = "xl/" + target
                rels_map[rid] = target

        wb_bytes = _read_zip_member_capped(zf, "xl/workbook.xml", total_read)
        _check_safe_xml(wb_bytes)
        wb_root = ET.fromstring(wb_bytes)

        wb_pr = wb_root.find(f"{_MAIN_NS}workbookPr")
        date1904 = False
        if wb_pr is not None:
            d1904 = str(wb_pr.attrib.get("date1904", "")).strip().lower()
            date1904 = d1904 in ("1", "true")

        sheet_elems = wb_root.findall(f".//{_MAIN_NS}sheet")
        if not sheet_elems or len(sheet_elems) > limits.MAX_XLSX_SHEETS:
            raise ValueError("workbook sheet count out of bounds")

        parsed_sheets: Dict[str, Tuple[Tuple[str, ...], Tuple[Tuple[str, ...], ...]]] = {}
        total_rows = 0

        for idx, sh in enumerate(sheet_elems, 1):
            raw_name = sh.attrib.get("name", f"Sheet{idx}").strip()
            canonical_name = _REVERSE_UNIFIED_MAP.get(raw_name, raw_name)
            if canonical_name not in ALL_TAB_NAMES:
                continue
            rid = sh.attrib.get(f"{_REL_NS}id", "")
            target_path = rels_map.get(rid, f"xl/worksheets/sheet{idx}.xml")
            if target_path not in namelist:
                continue
            sh_bytes = _read_zip_member_capped(zf, target_path, total_read)
            _check_safe_xml(sh_bytes)
            sh_root = ET.fromstring(sh_bytes)

            rows_list: List[List[str]] = []
            for row_elem in sh_root.findall(f".//{_MAIN_NS}sheetData/{_MAIN_NS}row"):
                total_rows += 1
                if total_rows > limits.MAX_XLSX_ROWS:
                    raise ValueError("workbook row limit exceeded")
                cells_dict: Dict[int, str] = {}
                max_col = -1
                for c_idx, cell_elem in enumerate(row_elem.findall(f"{_MAIN_NS}c")):
                    ref = cell_elem.attrib.get("r", "")
                    m = _CELL_REF_RE.match(ref)
                    col_i = _col_index(m.group(1)) if m else c_idx
                    if col_i >= limits.MAX_XLSX_COLUMNS:
                        raise ValueError("workbook column limit exceeded")
                    max_col = max(max_col, col_i)
                    c_type = cell_elem.attrib.get("t", "")
                    val_str = ""
                    if c_type == "inlineStr":
                        t_nodes = [t.text or "" for t in cell_elem.iter(f"{_MAIN_NS}t")]
                        val_str = "".join(t_nodes)
                    elif c_type == "s":
                        v_elem = cell_elem.find(f"{_MAIN_NS}v")
                        if v_elem is not None and v_elem.text is not None:
                            try:
                                ss_i = int(v_elem.text)
                                if 0 <= ss_i < len(shared_strings):
                                    val_str = shared_strings[ss_i]
                            except ValueError:
                                val_str = ""
                    elif c_type == "str":
                        v_elem = cell_elem.find(f"{_MAIN_NS}v")
                        if v_elem is not None and v_elem.text is not None:
                            val_str = v_elem.text
                    elif c_type == "b":
                        v_elem = cell_elem.find(f"{_MAIN_NS}v")
                        if v_elem is not None and v_elem.text is not None:
                            val_str = _decode_ooxml_bool(v_elem.text)
                    else:
                        v_elem = cell_elem.find(f"{_MAIN_NS}v")
                        if v_elem is not None and v_elem.text is not None:
                            raw_val = v_elem.text
                            if c_type in ("", "n") and date_style_indices:
                                s_attr = cell_elem.attrib.get("s", "")
                                try:
                                    if s_attr and int(s_attr) in date_style_indices:
                                        raw_val = excel_serial_to_iso(raw_val, date1904=date1904)
                                except ValueError:
                                    pass
                            val_str = raw_val
                    cells_dict[col_i] = val_str[: limits.MAX_XLSX_CELL_CHARS].strip()
                if max_col >= 0:
                    row_vals = [cells_dict.get(i, "") for i in range(max_col + 1)]
                    rows_list.append(row_vals)

            if not rows_list:
                continue
            header = tuple(rows_list[0])
            width = len(header)
            data_rows = tuple(
                tuple((r[i] if i < len(r) else "") for i in range(width))
                for r in rows_list[1:]
                if any(cell != "" for cell in r)
            )
            parsed_sheets[canonical_name] = (header, data_rows)

    return _build_snapshot_from_parsed_sheets(parsed_sheets)


def detect_csv_tab_name(headers: Sequence[str], filename: str = "") -> str:
    """Identify the canonical RVTools / vinv tab name from filename or CSV headers."""
    stem = Path(filename).stem.strip() if filename else ""
    if stem:
        low = stem.lower()
        if low in _TAB_NAME_LOOKUP:
            return _TAB_NAME_LOOKUP[low]
        # Handle RVTools_tabvHost, RVTools_export_all_vInfo, etc.
        for prefix in ("rvtools_tab", "rvtools_", "tab"):
            if low.startswith(prefix):
                candidate = low[len(prefix):]
                if candidate in _TAB_NAME_LOOKUP:
                    return _TAB_NAME_LOOKUP[candidate]
        for token in re.split(r"[^a-zA-Z0-9_]+", stem):
            if token.lower() in _TAB_NAME_LOOKUP:
                return _TAB_NAME_LOOKUP[token.lower()]
            if token.lower().startswith("tab") and token[3:].lower() in _TAB_NAME_LOOKUP:
                return _TAB_NAME_LOOKUP[token[3:].lower()]

    header_set = {str(h).strip() for h in headers if str(h).strip()}
    if not header_set:
        return ""
    best_tab = ""
    best_score = 0
    for tab_name in ALL_TAB_NAMES:
        expected = set(TAB_HEADERS[tab_name]) | set(HEADER_ALIASES.get(tab_name, {}).values())
        overlap = len(header_set & expected)
        if overlap > best_score:
            best_score = overlap
            best_tab = tab_name
    # Require at least 2 matching columns to avoid misclassifying arbitrary CSVs
    return best_tab if best_score >= 2 else ""


def _parse_single_csv_rows(raw_text: str, total_rows_ref: List[int]) -> Tuple[Tuple[str, ...], Tuple[Tuple[str, ...], ...]]:
    text = raw_text.lstrip("\ufeff")
    first_line = text.splitlines()[0] if text.splitlines() else ""
    delimiter = ";" if (";" in first_line and "," not in first_line) else ","
    reader = csv.reader(StringIO(text), delimiter=delimiter)
    rows_list: List[List[str]] = []
    for row in reader:
        total_rows_ref[0] += 1
        if total_rows_ref[0] > limits.MAX_XLSX_ROWS:
            raise ValueError("CSV row limit exceeded")
        if len(row) > limits.MAX_XLSX_COLUMNS:
            raise ValueError("CSV column limit exceeded")
        cleaned = [cell[: limits.MAX_XLSX_CELL_CHARS].strip() for cell in row]
        rows_list.append(cleaned)
    if not rows_list:
        raise ValueError("CSV file is empty")
    header = tuple(rows_list[0])
    width = len(header)
    data_rows = tuple(
        tuple((r[i] if i < len(r) else "") for i in range(width))
        for r in rows_list[1:]
        if any(cell != "" for cell in r)
    )
    return header, data_rows


def parse_vinv_csv(
    source: Union[bytes, str, Path],
    filename: str = "",
    tab_name: str = "",
) -> VinvSnapshot:
    """Parse a single RVTools .csv export (e.g., vInfo.csv or vHost.csv) into a VinvSnapshot."""
    if isinstance(source, Path):
        if source.stat().st_size > limits.MAX_UPLOAD_BYTES:
            raise ValueError("CSV file exceeds upload size limit")
        raw_text = source.read_bytes().decode("utf-8-sig")
        filename = filename or source.name
    elif isinstance(source, bytes):
        if len(source) > limits.MAX_UPLOAD_BYTES:
            raise ValueError("CSV file exceeds upload size limit")
        raw_text = source.decode("utf-8-sig")
    else:
        if len(source.encode("utf-8")) > limits.MAX_UPLOAD_BYTES:
            raise ValueError("CSV file exceeds upload size limit")
        raw_text = source

    total_rows = [0]
    header, data_rows = _parse_single_csv_rows(raw_text, total_rows)
    resolved_tab = _TAB_NAME_LOOKUP.get(tab_name.strip().lower(), tab_name.strip()) if tab_name else ""
    if not resolved_tab:
        resolved_tab = detect_csv_tab_name(header, filename=filename)
    if resolved_tab not in ALL_TAB_NAMES:
        raise ValueError("unable to recognize RVTools CSV tab from headers or filename")
    return _build_snapshot_from_parsed_sheets({resolved_tab: (header, data_rows)})


def parse_vinv_csv_files(files: Mapping[str, Union[bytes, str]]) -> VinvSnapshot:
    """Parse a mapping of filename -> CSV bytes/text into a multi-tab VinvSnapshot."""
    if not files:
        raise ValueError("no CSV files provided")
    parsed_sheets: Dict[str, Tuple[Tuple[str, ...], Tuple[Tuple[str, ...], ...]]] = {}
    total_rows = [0]
    total_bytes = 0
    for fname, content in files.items():
        if isinstance(content, bytes):
            total_bytes += len(content)
            if total_bytes > limits.MAX_XLSX_UNCOMPRESSED_BYTES:
                raise ValueError("CSV bundle size limit exceeded")
            raw_text = content.decode("utf-8-sig")
        else:
            raw_text = content
            total_bytes += len(raw_text.encode("utf-8"))
            if total_bytes > limits.MAX_XLSX_UNCOMPRESSED_BYTES:
                raise ValueError("CSV bundle size limit exceeded")
        header, data_rows = _parse_single_csv_rows(raw_text, total_rows)
        tab_name = detect_csv_tab_name(header, filename=fname)
        if tab_name in ALL_TAB_NAMES:
            parsed_sheets[tab_name] = (header, data_rows)
    return _build_snapshot_from_parsed_sheets(parsed_sheets)


def parse_vinv_csv_zip(source: Union[bytes, str, Path]) -> VinvSnapshot:
    """Parse a ZIP archive containing RVTools .csv files with streaming byte and entry caps."""
    if isinstance(source, (str, Path)):
        p = Path(source)
        if p.stat().st_size > limits.MAX_UPLOAD_BYTES:
            raise ValueError("CSV archive exceeds upload size limit")
        raw_zip = p.read_bytes()
    else:
        if len(source) > limits.MAX_UPLOAD_BYTES:
            raise ValueError("CSV archive exceeds upload size limit")
        raw_zip = source

    try:
        zf = zipfile.ZipFile(BytesIO(raw_zip), "r")
    except Exception:
        raise ValueError("invalid CSV zip archive") from None

    csv_files: Dict[str, bytes] = {}
    with zf:
        _check_zip_limits(zf)
        total_read = [0]
        for info in zf.infolist():
            if info.is_dir():
                continue
            if not info.filename.lower().endswith(".csv"):
                continue
            csv_files[Path(info.filename).name] = _read_zip_member_capped(zf, info.filename, total_read)
    if not csv_files:
        raise ValueError("zip archive contains no CSV files")
    return parse_vinv_csv_files(csv_files)


def snapshot_to_json(snapshot: VinvSnapshot) -> str:
    payload = {
        "vcenter_server": snapshot.vcenter_server,
        "vcenter_version": snapshot.vcenter_version,
        "vcenter_build": snapshot.vcenter_build,
        "vcenter_uuid": snapshot.vcenter_uuid,
        "vcenter_fullname": snapshot.vcenter_fullname,
        "generated_utc": snapshot.generated_utc,
        "scope_cluster": snapshot.scope_cluster,
        "include_file_info": snapshot.include_file_info,
        "tls_verified": snapshot.tls_verified,
        "acknowledged": snapshot.acknowledged,
        "warnings": list(snapshot.warnings),
        "tabs": [
            {"name": tab.name, "headers": list(tab.headers), "rows": [list(r) for r in tab.rows]}
            for tab in snapshot.tabs
        ],
    }
    return json.dumps(payload, indent=2, sort_keys=True)


def snapshot_from_json(raw: str) -> VinvSnapshot:
    data = json.loads(raw)
    if not isinstance(data, dict) or not isinstance(data.get("tabs"), list):
        raise ValueError("not a vSphere inventory snapshot")
    if len(data["tabs"]) > limits.MAX_XLSX_SHEETS:
        raise ValueError("snapshot has too many tabs")
    by_name: Dict[str, VinvTab] = {}
    total_rows = 0
    for item in data["tabs"]:
        if not isinstance(item, dict):
            raise ValueError("invalid snapshot tab")
        name = str(item.get("name", ""))
        if name not in TAB_HEADERS or name in by_name:
            raise ValueError("unknown or duplicate snapshot tab")
        headers = [str(h) for h in item.get("headers") or ()]
        rows = item.get("rows", [])
        if len(headers) > limits.MAX_XLSX_COLUMNS or not isinstance(rows, list):
            raise ValueError("invalid snapshot tab shape")
        total_rows += len(rows)
        if total_rows > limits.MAX_XLSX_ROWS:
            raise ValueError("snapshot row limit exceeded")
        for row in rows:
            if not isinstance(row, list):
                raise ValueError("invalid snapshot row")
            if any(len(str(c)) > limits.MAX_XLSX_CELL_CHARS for c in row):
                raise ValueError("snapshot cell size limit exceeded")
        by_name[name] = _align_tab(name, tuple(headers), tuple(tuple(str(c) for c in row) for row in rows))
    if "vInfo" not in by_name and "vHost" not in by_name:
        raise ValueError("snapshot requires a vInfo or vHost tab")
    order = list(CORE_TAB_NAMES) + [OPTIONAL_FILEINFO_TAB]
    tabs = tuple(by_name.get(n) or VinvTab(name=n, headers=TAB_HEADERS[n], rows=()) for n in order
                 if n in by_name or n in CORE_TAB_NAMES)
    return VinvSnapshot(
        vcenter_server=str(data.get("vcenter_server", "")),
        vcenter_version=str(data.get("vcenter_version", "")),
        vcenter_build=str(data.get("vcenter_build", "")),
        vcenter_uuid=str(data.get("vcenter_uuid", "")),
        vcenter_fullname=str(data.get("vcenter_fullname", "")),
        generated_utc=str(data.get("generated_utc", "")),
        scope_cluster=str(data.get("scope_cluster", "")),
        include_file_info=bool(data.get("include_file_info", False)),
        tls_verified=bool(data.get("tls_verified", True)),
        acknowledged=bool(data.get("acknowledged", True)),
        tabs=tabs,
        warnings=tuple(str(w) for w in data.get("warnings", ())),
    )


def _align_tab(name: str, headers: Tuple[str, ...], rows: Tuple[Tuple[str, ...], ...]) -> VinvTab:
    if len(set(headers)) != len(headers):
        raise ValueError("duplicate inventory headers")
    expected = TAB_HEADERS[name]
    output = expected + tuple(h for h in headers if h not in expected and h not in HEADER_ALIASES.get(name, {}).values())
    if len(output) > limits.MAX_XLSX_COLUMNS:
        raise ValueError("inventory column limit exceeded")
    aligned = []
    for row in rows:
        record = with_aliases(name, dict(zip(headers, row)))
        aligned.append(tuple(str(record.get(h, "")) for h in output))
    return VinvTab(name=name, headers=output, rows=tuple(aligned))
