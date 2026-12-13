"""Load saved Redfish evidence and route collector reads to it offline."""

import json
import os
import re
import zipfile
from typing import Any, Dict, List, Optional, Set, Type

from vcf_hci.collector.base import BaseRedfishCollector
from vcf_hci.collector.oem import _REGISTRY
from vcf_hci.collector.oem.generic import GenericCollector
from vcf_hci.summary_io import MAX_ZIP_ENTRIES, ArchiveLimitError, _read_zip_member_bounded


def is_error_body(data: Any) -> bool:
    """Check if loaded JSON is an error payload indicating ResourceMissingAtURI."""
    if not isinstance(data, dict):
        return False
    if "error" in data:
        err = data.get("error")
        if isinstance(err, dict):
            err_str = json.dumps(err)
            if "ResourceMissingAtURI" in err_str:
                return True
    return False


def _normalize_endpoint_keys(endpoint: str) -> List[str]:
    """Generate candidate lookup keys for an endpoint string."""
    if not endpoint:
        return []
    if "://" in endpoint:
        endpoint = "/" + endpoint.split("://", 1)[1].split("/", 1)[-1]

    clean = endpoint.lstrip("/")
    if clean == "redfish/v1" or clean == "redfish/v1/":
        suffix = ""
    elif clean.startswith("redfish/v1/"):
        suffix = clean[len("redfish/v1/"):].lstrip("/")
    else:
        suffix = clean

    if suffix:
        candidates = [
            f"/redfish/v1/{suffix}",
            f"redfish/v1/{suffix}",
            f"/{suffix}",
            suffix,
        ]
    else:
        candidates = [
            "/redfish/v1",
            "redfish/v1",
            "/redfish/v1/",
            "redfish/v1/",
            "/",
            "",
        ]

    seen: Set[str] = set()
    res: List[str] = []
    for c in candidates:
        if c not in seen:
            seen.add(c)
            res.append(c)
    return res


def _process_json_entry(
    rel_path: str,
    data: Any,
    mapping: Dict[str, Any],
) -> None:
    """Index a loaded JSON document into mapping under candidate endpoint keys."""
    if is_error_body(data):
        return

    norm_path = rel_path.replace("\\", "/").lstrip("/")
    filename = os.path.basename(norm_path)
    parent_dir = os.path.dirname(norm_path)

    # 1. Index by @odata.id if present
    odata_id = data.get("@odata.id") if isinstance(data, dict) else None
    if isinstance(odata_id, str) and odata_id.strip():
        for key in _normalize_endpoint_keys(odata_id.strip()):
            mapping.setdefault(key, data)

    # 2. Index by DMTF nested directory tree index.json path
    if filename == "index.json":
        clean_dir = parent_dir.strip("/")
        if "redfish/v1" in clean_dir:
            idx = clean_dir.find("redfish/v1")
            sub = clean_dir[idx + len("redfish/v1"):].strip("/")
            target_uri = f"/redfish/v1/{sub}" if sub else "/redfish/v1"
            for key in _normalize_endpoint_keys(target_uri):
                mapping.setdefault(key, data)
        elif clean_dir:
            for key in _normalize_endpoint_keys(f"/redfish/v1/{clean_dir}"):
                mapping.setdefault(key, data)
            for key in _normalize_endpoint_keys(clean_dir):
                mapping.setdefault(key, data)
        else:
            for key in _normalize_endpoint_keys("/redfish/v1"):
                mapping.setdefault(key, data)

    # 3. Index by flat redfish_v1_*.json filename
    stem = filename[:-5] if filename.endswith(".json") else filename
    if stem.startswith("redfish_v1_"):
        remainder = stem[len("redfish_v1_"):]
        remainder_path = remainder.replace("_", "/")
        for key in _normalize_endpoint_keys(remainder_path):
            mapping.setdefault(key, data)
    elif filename != "index.json":
        cand_path = norm_path[:-5] if norm_path.endswith(".json") else norm_path
        if "redfish/v1" in cand_path:
            idx = cand_path.find("redfish/v1")
            sub = cand_path[idx + len("redfish/v1"):].strip("/")
            target_uri = f"/redfish/v1/{sub}" if sub else "/redfish/v1"
            for key in _normalize_endpoint_keys(target_uri):
                mapping.setdefault(key, data)
        else:
            for key in _normalize_endpoint_keys(cand_path):
                mapping.setdefault(key, data)
            for key in _normalize_endpoint_keys(f"/redfish/v1/{cand_path.lstrip('/')}"):
                mapping.setdefault(key, data)

    # 4. ServiceRoot fallback
    if isinstance(data, dict):
        if data.get("RedfishVersion") or (data.get("Name") == "Root Service" and "Systems" in data):
            for key in _normalize_endpoint_keys("/redfish/v1"):
                mapping.setdefault(key, data)


def load_dump_map(dump_dir: str) -> Dict[str, Any]:
    """
    Load JSON dump files from dump_dir (directory or .zip file) into an endpoint URI mapping.
    Supports flat redfish_v1_*.json files, recursive DMTF index.json directory hierarchies,
    and direct zip archive loading.
    Synthesizes collection pages (/Systems, /Chassis, /Managers) if missing.
    Skips error dumps and non-JSON files.
    """
    mapping: Dict[str, Any] = {}
    if not dump_dir or not isinstance(dump_dir, str):
        return mapping

    # Case 1: Direct zip archive
    if dump_dir.endswith(".zip") or (os.path.isfile(dump_dir) and zipfile.is_zipfile(dump_dir)):
        try:
            with zipfile.ZipFile(dump_dir, "r") as zf:
                if len(zf.infolist()) > MAX_ZIP_ENTRIES:
                    raise ArchiveLimitError("Redfish capture exceeds the ZIP entry limit")
                budget = [0]
                for name in sorted(zf.namelist()):
                    if not name.endswith(".json") or name.startswith("__MACOSX") or "/." in name:
                        continue
                    try:
                        raw = _read_zip_member_bounded(zf, name, budget)
                        data = json.loads(raw.decode("utf-8", errors="replace"))
                    except ArchiveLimitError:
                        raise
                    except (json.JSONDecodeError, ValueError, OSError):
                        continue
                    _process_json_entry(name, data, mapping)
        except (zipfile.BadZipFile, OSError):
            return mapping

    # Case 2: Directory path
    elif os.path.isdir(dump_dir):
        # 1. Look for and load any zip archives (e.g. redfish_mockup.zip) in the directory
        for root, _, files in os.walk(dump_dir):
            for filename in sorted(files):
                if filename.endswith(".zip") and not filename.startswith("."):
                    zip_filepath = os.path.join(root, filename)
                    try:
                        with zipfile.ZipFile(zip_filepath, "r") as zf:
                            if len(zf.infolist()) > MAX_ZIP_ENTRIES:
                                raise ArchiveLimitError("Redfish capture exceeds the ZIP entry limit")
                            budget = [0]
                            for name in sorted(zf.namelist()):
                                if not name.endswith(".json") or name.startswith("__MACOSX") or "/." in name:
                                    continue
                                try:
                                    raw = _read_zip_member_bounded(zf, name, budget)
                                    data = json.loads(raw.decode("utf-8", errors="replace"))
                                except ArchiveLimitError:
                                    raise
                                except (json.JSONDecodeError, ValueError, OSError):
                                    continue
                                _process_json_entry(name, data, mapping)
                    except (zipfile.BadZipFile, OSError):
                        continue

        # 2. Also load any loose endpoint JSON files (skipping manifests)
        manifest_names = {
            "endpoints_manifest.json",
            "actions_manifest.json",
            "vcf_summary.json",
            "host_summary.json",
            "fleet_summary.json",
            "manifest.json",
        }
        for root, _, files in os.walk(dump_dir):
            for filename in sorted(files):
                if not filename.endswith(".json") or filename.startswith("."):
                    continue
                if filename.lower() in manifest_names:
                    continue
                filepath = os.path.join(root, filename)
                rel_path = os.path.relpath(filepath, dump_dir)
                try:
                    with open(filepath, encoding="utf-8", errors="replace") as f:
                        data = json.load(f)
                except (json.JSONDecodeError, ValueError, OSError):
                    continue
                _process_json_entry(rel_path, data, mapping)
    else:
        return mapping

    # Step 2: Synthesize collection pages if missing
    collections = [
        ("Systems", "/redfish/v1/Systems"),
        ("Chassis", "/redfish/v1/Chassis"),
        ("Managers", "/redfish/v1/Managers"),
    ]

    for coll_name, coll_uri in collections:
        if coll_uri in mapping or coll_name in mapping:
            continue

        member_uris: List[str] = []
        prefix = f"{coll_name}/"
        for key, res in list(mapping.items()):
            clean_key = key.lstrip("/")
            if clean_key.startswith("redfish/v1/"):
                clean_key = clean_key[len("redfish/v1/"):].lstrip("/")
            if clean_key.startswith(prefix):
                rest = clean_key[len(prefix):]
                seg = rest.split("/")[0]
                if seg:
                    m_uri = res.get("@odata.id") if isinstance(res, dict) and res.get("@odata.id") else f"/redfish/v1/{coll_name}/{seg}"
                    member_uris.append(m_uri)

        if member_uris:
            sorted_uris = sorted(set(member_uris))
            synth_doc = {"Members": [{"@odata.id": u} for u in sorted_uris]}
            for key in _normalize_endpoint_keys(coll_name):
                mapping[key] = synth_doc

    return mapping


def detect_collector_class(dump_map: Dict[str, Any]) -> Type[BaseRedfishCollector]:
    """Inspect loaded Redfish endpoint tree and return the matching OEM collector class."""
    candidate_parts: List[str] = []

    # 1. Inspect ServiceRoot Oem keys
    root = dump_map.get("/redfish/v1") or {}
    if isinstance(root, dict):
        oem = root.get("Oem")
        if isinstance(oem, dict):
            candidate_parts.extend(oem.keys())

    # 2. Inspect Systems collection members
    sys_coll = dump_map.get("/redfish/v1/Systems") or {}
    members = []
    if isinstance(sys_coll, dict) and "Members" in sys_coll:
        members = sys_coll["Members"]

    sys_uris = []
    for m in members:
        if isinstance(m, dict) and m.get("@odata.id"):
            sys_uris.append(m["@odata.id"])

    if not sys_uris:
        sys_uris = [
            k
            for k in dump_map
            if k.startswith("/redfish/v1/Systems/")
            and "/" not in k[len("/redfish/v1/Systems/"):].strip("/")
        ]

    for s_uri in sys_uris:
        s_data = dump_map.get(s_uri) or {}
        if isinstance(s_data, dict):
            for field in ("Manufacturer", "Vendor", "Model", "Name", "Product"):
                val = s_data.get(field)
                if val:
                    candidate_parts.append(str(val))
            s_oem = s_data.get("Oem")
            if isinstance(s_oem, dict):
                candidate_parts.extend(s_oem.keys())
                for o_k, o_v in s_oem.items():
                    if isinstance(o_v, dict):
                        for sub_k in ("Manufacturer", "Vendor", "Model"):
                            if sub_k in o_v:
                                candidate_parts.append(str(o_v[sub_k]))

    # 3. Inspect Managers collection members
    mgr_coll = dump_map.get("/redfish/v1/Managers") or {}
    mgr_members = []
    if isinstance(mgr_coll, dict) and "Members" in mgr_coll:
        mgr_members = mgr_coll["Members"]

    mgr_uris = []
    for m in mgr_members:
        if isinstance(m, dict) and m.get("@odata.id"):
            mgr_uris.append(m["@odata.id"])

    if not mgr_uris:
        mgr_uris = [
            k
            for k in dump_map
            if k.startswith("/redfish/v1/Managers/")
            and "/" not in k[len("/redfish/v1/Managers/"):].strip("/")
        ]

    for m_uri in mgr_uris:
        m_data = dump_map.get(m_uri) or {}
        if isinstance(m_data, dict):
            m_oem = m_data.get("Oem")
            if isinstance(m_oem, dict):
                candidate_parts.extend(m_oem.keys())

    blob = " ".join(candidate_parts).upper()
    for vendor_strings, cls in _REGISTRY:
        if any(v in blob for v in vendor_strings):
            return cls

    return GenericCollector


def extract_target_ip(dump_source: str, dump_map: Dict[str, Any]) -> str:
    """Derive target IP address from filename or dump endpoints."""
    # Match IP from filename
    fname = os.path.basename(dump_source)
    m = re.search(r"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})", fname)
    if m:
        return m.group(1)

    # Search for BMC IP in EthernetInterfaces
    for k, doc in dump_map.items():
        if "EthernetInterfaces" in k and isinstance(doc, dict):
            ipv4_addrs = doc.get("IPv4Addresses")
            if isinstance(ipv4_addrs, list):
                for addr_obj in ipv4_addrs:
                    if isinstance(addr_obj, dict):
                        addr = addr_obj.get("Address")
                        if addr and str(addr).strip() and not str(addr).startswith("127."):
                            return str(addr).strip()

    return "192.0.2.1"


def bind_capture(collector: Any, mapping: Dict[str, Any]) -> None:
    """Route collector reads to the supplied capture and disable session creation."""
    collector._replay_requests = []

    def mock_get(endpoint: str, _retry: bool = True, timeout: int = 12, **kwargs) -> Optional[dict]:
        if not endpoint:
            return None

        if endpoint.startswith("http"):
            url = endpoint
        elif endpoint.startswith("/redfish/v1"):
            url = f"https://{collector.host}{endpoint}"
        else:
            url = f"https://{collector.host}/redfish/v1/{endpoint.lstrip('/')}"

        # 1. Check in-memory request cache first (matches redfish_get cache behavior)
        if hasattr(collector, "_request_cache") and isinstance(collector._request_cache, dict):
            cache_lock = getattr(collector, "_cache_lock", None)
            if cache_lock:
                with cache_lock:
                    if url in collector._request_cache:
                        return collector._request_cache[url]
                    if endpoint in collector._request_cache:
                        return collector._request_cache[endpoint]
            else:
                if url in collector._request_cache:
                    return collector._request_cache[url]
                if endpoint in collector._request_cache:
                    return collector._request_cache[endpoint]

        collector._replay_requests.append(endpoint)

        # Check for illegal wildcard expansion if collector requires period syntax (e.g. HPE ProLiant iLO 5/6)
        if "$expand" in endpoint:
            syntax = getattr(collector, "expand_syntax", None)
            if syntax == "." and ("$expand=*" in endpoint or "$expand= * " in endpoint):
                return {
                    "error": {
                        "code": "Base.1.0.QueryParameterValueError",
                        "message": "The query parameter $expand has invalid value '*'",
                        "@Message.ExtendedInfo": [
                            {
                                "MessageId": "Base.1.0.QueryParameterValueError",
                                "Message": "The query parameter $expand value '*' is not supported on this BMC.",
                                "Resolution": "Use period syntax ($expand=.) for subordinate resource expansion.",
                            }
                        ],
                    }
                }

        for cand in _normalize_endpoint_keys(endpoint):
            if cand in mapping:
                data = mapping[cand]
                if hasattr(collector, "_request_cache") and isinstance(collector._request_cache, dict):
                    cache_lock = getattr(collector, "_cache_lock", None)
                    if cache_lock:
                        with cache_lock:
                            collector._request_cache[url] = data
                    else:
                        collector._request_cache[url] = data
                return data

        # 2. Dynamic $expand synthesis if base collection and members exist in replay dump
        if "$expand" in endpoint:
            base_ep = endpoint.split("?", 1)[0]
            query_str = endpoint.split("?", 1)[1] if "?" in endpoint else ""
            levels = 1
            levels_match = re.search(r"(?:\$levels|levels)=(\d+)", query_str)
            if levels_match:
                levels = int(levels_match.group(1))
            base_doc = None
            for cand in _normalize_endpoint_keys(base_ep):
                if cand in mapping:
                    base_doc = mapping[cand]
                    break
            if isinstance(base_doc, dict) and isinstance(base_doc.get("Members"), list):
                expanded_members = []
                for m in base_doc["Members"]:
                    m_uri = m.get("@odata.id") if isinstance(m, dict) else (m if isinstance(m, str) else None)
                    if m_uri:
                        m_obj = None
                        for mcand in _normalize_endpoint_keys(m_uri):
                            if mcand in mapping:
                                m_obj = mapping[mcand]
                                break
                        if m_obj and isinstance(m_obj, dict):
                            m_obj_copy = dict(m_obj)
                            if isinstance(m_obj.get("Drives"), list):
                                exp_drives = []
                                for d in m_obj["Drives"]:
                                    d_uri = d.get("@odata.id") if isinstance(d, dict) else (d if isinstance(d, str) else None)
                                    if d_uri:
                                        d_obj = None
                                        for dcand in _normalize_endpoint_keys(d_uri):
                                            if dcand in mapping:
                                                d_obj = mapping[dcand]
                                                break
                                        exp_drives.append(d_obj if d_obj else d)
                                    else:
                                        exp_drives.append(d)
                                m_obj_copy["Drives"] = exp_drives

                            # Multi-level expansion (levels >= 2) for subordinate resources and collections
                            if levels >= 2:
                                for sub_key in (
                                    "NetworkPorts",
                                    "NetworkDeviceFunctions",
                                    "Ports",
                                    "PCIeFunctions",
                                    "Controllers",
                                    "StorageControllers",
                                ):
                                    sub_val = m_obj.get(sub_key)
                                    if isinstance(sub_val, dict) and sub_val.get("@odata.id"):
                                        sub_uri = sub_val["@odata.id"]
                                        sub_doc = None
                                        for scand in _normalize_endpoint_keys(sub_uri):
                                            if scand in mapping:
                                                sub_doc = mapping[scand]
                                                break
                                        if sub_doc and isinstance(sub_doc, dict):
                                            if isinstance(sub_doc.get("Members"), list):
                                                sub_doc_copy = dict(sub_doc)
                                                exp_sub_members = []
                                                for sm in sub_doc["Members"]:
                                                    sm_uri = sm.get("@odata.id") if isinstance(sm, dict) else (sm if isinstance(sm, str) else None)
                                                    if sm_uri:
                                                        sm_obj = None
                                                        for smcand in _normalize_endpoint_keys(sm_uri):
                                                            if smcand in mapping:
                                                                sm_obj = mapping[smcand]
                                                                break
                                                        exp_sub_members.append(sm_obj if sm_obj else sm)
                                                    else:
                                                        exp_sub_members.append(sm)
                                                sub_doc_copy["Members"] = exp_sub_members
                                                m_obj_copy[sub_key] = sub_doc_copy
                                            else:
                                                m_obj_copy[sub_key] = dict(sub_doc)
                                    elif isinstance(sub_val, list):
                                        exp_list = []
                                        for sm in sub_val:
                                            sm_uri = sm.get("@odata.id") if isinstance(sm, dict) else (sm if isinstance(sm, str) else None)
                                            if sm_uri:
                                                sm_obj = None
                                                for smcand in _normalize_endpoint_keys(sm_uri):
                                                    if smcand in mapping:
                                                        sm_obj = mapping[smcand]
                                                        break
                                                exp_list.append(sm_obj if sm_obj else sm)
                                            else:
                                                exp_list.append(sm)
                                        m_obj_copy[sub_key] = exp_list

                            expanded_members.append(m_obj_copy)
                        else:
                            expanded_members.append(m)
                    else:
                        expanded_members.append(m)
                syn_doc = dict(base_doc)
                syn_doc["Members"] = expanded_members
                if hasattr(collector, "_request_cache") and isinstance(collector._request_cache, dict):
                    cache_lock = getattr(collector, "_cache_lock", None)
                    if cache_lock:
                        with cache_lock:
                            collector._request_cache[url] = syn_doc
                            collector._request_cache[endpoint] = syn_doc
                    else:
                        collector._request_cache[url] = syn_doc
                        collector._request_cache[endpoint] = syn_doc
                return syn_doc

        return None

    collector._get = mock_get
    collector.create_session = lambda *args, **kwargs: None


def replay_mockup(path: str, target: str) -> Optional[Dict[str, Any]]:
    """Replay a saved BMC capture without opening network connections."""
    mapping = load_dump_map(path)
    if not mapping or not target:
        return None
    collector: Any = detect_collector_class(mapping)(target, "", "", verify_ssl=True)
    bind_capture(collector, mapping)
    collector._conn_pool = None
    if hasattr(collector, "_query_cisco_xml"):
        collector._query_cisco_xml = lambda *args, **kwargs: None
    try:
        result = collector.run_assessment()
    finally:
        collector.close()
    if not isinstance(result, dict):
        # Stored per-sled summaries retain their identities until the replay can
        # reliably correlate every sled to those summaries.
        return None
    if result:
        result["host"] = target
        result.setdefault("system", {}).update(ip=target, bmc_ip=target)
    return result
