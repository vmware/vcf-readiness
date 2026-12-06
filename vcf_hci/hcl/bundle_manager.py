"""
VCF Readiness Tool — HCL bundle manager.

Manages explicit creation and offline import of dark-site HCL zip bundles
for air-gapped environments.
"""
import csv
import glob
import gzip
import hashlib
import io
import json
import logging
import os
import ssl
import tempfile
import time
import urllib.request
import zipfile
from typing import Any, Dict, List, Optional

logger = logging.getLogger("vcf_assess")

from vcf_hci.constants import LIVE_VSAN_HCL_JSON_URL, TOOL_VERSION
from vcf_hci.hcl.loader import _apply_hcl_supplements, _apply_io_nics_catalog, sanitize_hcl_entry

MAX_BUNDLE_ZIP_ENTRIES = 1_000
MAX_BUNDLE_MEMBER_BYTES = 64 * 1024 * 1024
MAX_BUNDLE_TOTAL_BYTES = 128 * 1024 * 1024
MAX_BUNDLE_GZIP_BYTES = 64 * 1024 * 1024
_BUNDLE_CHUNK_BYTES = 65_536


class ArchiveLimitError(ValueError):
    """Raised when an HCL bundle archive or gzip payload exceeds safety limits."""


class BundleIntegrityError(ValueError):
    """Raised when an HCL bundle member fails SHA-256 or schema verification."""


def _read_stream_bounded(stream: Any, max_bytes: int, label: str) -> bytes:
    chunks: List[bytes] = []
    total = 0
    while True:
        chunk = stream.read(_BUNDLE_CHUNK_BYTES)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise ArchiveLimitError(
                f"{label} exceeds maximum decompressed size of {max_bytes} bytes"
            )
        chunks.append(chunk)
    return b"".join(chunks)


def _gunzip_bytes_bounded(
    data: bytes,
    max_bytes: Optional[int] = None,
    label: str = "gzip payload",
) -> bytes:
    limit = MAX_BUNDLE_GZIP_BYTES if max_bytes is None else max_bytes
    with gzip.GzipFile(fileobj=io.BytesIO(data), mode="rb") as gz:
        return _read_stream_bounded(gz, limit, label)


def _read_zip_member_bounded(
    zf: zipfile.ZipFile,
    name: str,
    budget: List[int],
    *,
    max_member_bytes: Optional[int] = None,
    max_total_bytes: Optional[int] = None,
) -> bytes:
    member_cap = MAX_BUNDLE_MEMBER_BYTES if max_member_bytes is None else max_member_bytes
    total_cap = MAX_BUNDLE_TOTAL_BYTES if max_total_bytes is None else max_total_bytes
    info = zf.getinfo(name)
    if info.file_size > member_cap:
        raise ArchiveLimitError(
            f"Bundle ZIP member '{name}' exceeds maximum size of {member_cap} bytes"
        )
    if budget[0] + info.file_size > total_cap:
        raise ArchiveLimitError(
            f"Bundle ZIP total decompressed size exceeds {total_cap} bytes"
        )
    chunks: List[bytes] = []
    member_total = 0
    with zf.open(info, "r") as stream:
        while True:
            chunk = stream.read(_BUNDLE_CHUNK_BYTES)
            if not chunk:
                break
            member_total += len(chunk)
            if member_total > member_cap:
                raise ArchiveLimitError(
                    f"Bundle ZIP member '{name}' exceeds maximum size of {member_cap} bytes"
                )
            budget[0] += len(chunk)
            if budget[0] > total_cap:
                raise ArchiveLimitError(
                    f"Bundle ZIP total decompressed size exceeds {total_cap} bytes"
                )
            chunks.append(chunk)
    return b"".join(chunks)


def hcl_member_digests(files: Dict[str, bytes]) -> Dict[str, Dict[str, str]]:
    """Hash the exact member bytes written to an offline bundle."""
    return {
        algorithm: {name: hashlib.new(algorithm, raw).hexdigest() for name, raw in files.items()}
        for algorithm in ("sha256", "sha384", "sha512")
    }


def get_hcl_dir() -> str:
    """Returns stable user HCL directory path (~/.vcf-readiness/hcl/).
    Creates directory if it does not exist. Fallbacks to current working directory
    if home directory is not accessible/writable.
    """
    try:
        hcl_dir = os.path.expanduser("~/.vcf-readiness/hcl")
        os.makedirs(hcl_dir, exist_ok=True)
        return hcl_dir
    except Exception:
        return os.path.abspath(".")


class HCLBundleManager:
    """Air-Gapped Dark-Site HCL Bundle Manager.
    Bundles live Broadcom vSAN HCL JSON and CSV datasets into an offline ZIP archive,
    or loads HCL datasets from an imported dark-site bundle ZIP.
    """
    @staticmethod
    def get_dir() -> str:
        return get_hcl_dir()

    @staticmethod
    def create_bundle(output_zip_path: Optional[str] = None) -> str:
        return create_hcl_bundle(output_zip_path)

    @staticmethod
    def load_bundle(bundle_zip_path: str) -> tuple:
        return import_hcl_bundle(bundle_zip_path)

    @staticmethod
    def ensure_bundle(bundle_name: str = "vcf_hcl_bundle_latest.zip", max_age_days: int = 30) -> Optional[str]:
        return ensure_auto_hcl_bundle(bundle_name, max_age_days)


def ensure_auto_hcl_bundle(bundle_name: str = "vcf_hcl_bundle_latest.zip", max_age_days: int = 30) -> Optional[str]:
    """
    Return the newest existing local HCL bundle without network access.

    The historical function name is retained for API compatibility. Missing or
    stale bundles are never built/refreshed here; callers must explicitly use
    ``create_hcl_bundle`` (CLI ``--bundle-hcl``) or the refresh workflow.
    """
    hcl_dir = get_hcl_dir()
    candidates = set()

    # Search only in the dedicated ~/.vcf-readiness/hcl/ directory (never untrusted CWD)
    candidates.update([p for p in glob.glob(os.path.join(hcl_dir, "vcf_hcl_bundle_*.zip")) if os.path.exists(p)])

    existing_bundles = sorted(
        list(candidates),
        key=lambda p: os.path.getmtime(p),
        reverse=True
    )

    if os.path.isabs(bundle_name):
        target_path = bundle_name
    else:
        target_path = os.path.join(hcl_dir, bundle_name)

    if os.path.exists(target_path):
        candidates.add(os.path.abspath(target_path))
        existing_bundles = sorted(
            candidates,
            key=lambda p: os.path.getmtime(p),
            reverse=True,
        )

    if not existing_bundles:
        logger.debug("No local HCL bundle found; continuing offline without a downloaded bundle")
        return None

    newest_bundle = existing_bundles[0]
    age_days = (time.time() - os.path.getmtime(newest_bundle)) / 86400.0
    if age_days > max_age_days:
        logger.info(
            "Local HCL bundle '%s' is %.1f days old; using it offline. "
            "Use an explicit HCL refresh or bundle command to update it.",
            newest_bundle,
            age_days,
        )
    return newest_bundle


def create_hcl_bundle(output_zip_path: Optional[str] = None) -> str:
    """
    Downloads Broadcom live vSAN HCL JSON and CSV datasets, creates bundle metadata,
    and packages them into a dark-site zip archive.
    """
    hcl_dir = get_hcl_dir()
    if not output_zip_path or output_zip_path == "DEFAULT":
        today_str = time.strftime("%Y%m%d")
        output_zip_path = os.path.join(hcl_dir, f"vcf_hcl_bundle_{today_str}.zip")
    elif not os.path.isabs(output_zip_path) and not os.path.dirname(output_zip_path):
        output_zip_path = os.path.join(hcl_dir, output_zip_path)

    logger.info(f"Generating dark-site HCL bundle: {output_zip_path}")
    raw_json = None
    dataset_timestamp = None
    urls_to_try = [LIVE_VSAN_HCL_JSON_URL]
    if LIVE_VSAN_HCL_JSON_URL.endswith(".gz"):
        urls_to_try.append(LIVE_VSAN_HCL_JSON_URL[:-3])

    for url in urls_to_try:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0", "Accept-Encoding": "gzip"})
            ctx = ssl.create_default_context()
            with urllib.request.urlopen(req, context=ctx, timeout=15) as r:
                raw_bytes = _read_stream_bounded(r, MAX_BUNDLE_GZIP_BYTES, url)
                if raw_bytes.startswith(b"\x1f\x8b"):
                    try:
                        raw_bytes = _gunzip_bytes_bounded(raw_bytes, label=url)
                    except ArchiveLimitError:
                        raise
                    except Exception as ge:
                        logger.debug(f"gzip decompress error on {url}: {ge}")
                raw_json = raw_bytes
                dataset_timestamp = time.time()
                break
        except Exception as e:
            logger.warning(f"Could not download live vSAN HCL JSON for bundle from {url}: {e}")

    if not raw_json:
        for json_path in [os.path.join(hcl_dir, "all.json"), "all.json", os.path.join("hcl", "all.json")]:
            if os.path.exists(json_path):
                with open(json_path, "rb") as f:
                    raw_json = f.read()
                dataset_timestamp = os.path.getmtime(json_path)
                break

    if not raw_json:
        raw_json = json.dumps({
            "status": "baseline_offline",
            "drives": [
                {"model": "DELL PERC H755N", "tier": "vSAN ESA Certified"},
                {"model": "SAMSUNG MZQL21T9HCJR-00A07", "tier": "vSAN ESA NVMe Tier"},
                {"model": "KIOXIA KCD61LUL1T92", "tier": "vSAN ESA NVMe Tier"}
            ]
        }, indent=2).encode("utf-8")

    csv_content = None
    for csv_path in [os.path.join(hcl_dir, "vsan_drives.csv"), "vsan_drives.csv", os.path.join("hcl", "vsan_drives.csv")]:
        if os.path.exists(csv_path):
            with open(csv_path, encoding="utf-8") as f:
                csv_content = f.read()
            break

    if not csv_content:
        csv_content = "Model,Tier,Interface,CapacityGB,Vendor\n" \
                      "SAMSUNG MZQL21T9HCJR-00A07,ESA NVMe,NVMe Direct,1920,Samsung\n" \
                      "KIOXIA KCD61LUL1T92,ESA NVMe,NVMe Direct,1920,Kioxia\n" \
                      "DELL PERC H755N,OSA RAID,SAS/SATA,N/A,Dell\n"

    io_nics_content = None
    for io_path in [
        os.path.join(hcl_dir, "io_nics.json"),
        os.path.join(os.path.dirname(__file__), "io_nics.json"),
        "io_nics.json",
        "vcf_hci/hcl/io_nics.json",
    ]:
        if os.path.exists(io_path):
            with open(io_path, "rb") as f:
                io_nics_content = f.read()
            break

    metadata = {
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "created_timestamp": time.time(),
        "dataset_timestamp": dataset_timestamp,
        "tool_version": TOOL_VERSION,
        "schema_version": "1.0",
        "source": "Broadcom VCF / vSAN Dark-Site HCL Bundle Manager",
        "hcl_json_url": LIVE_VSAN_HCL_JSON_URL,
        "files": ["all.json", "vsan_drives.csv", "bundle_metadata.json"]
    }
    if io_nics_content:
        metadata["files"].append("io_nics.json")
    from vcf_hci.hcl.memory_tiering_data import MEMBER, load_memory_tiering_catalog
    memory_tiering = load_memory_tiering_catalog(refresh_live=True)
    metadata['files'].append(MEMBER)
    metadata['memory_tiering_fetched_at'] = memory_tiering['fetched_at']
    files = {"all.json": raw_json, "vsan_drives.csv": csv_content.encode("utf-8")}
    if io_nics_content:
        files["io_nics.json"] = io_nics_content
    files[MEMBER] = json.dumps(memory_tiering).encode("utf-8")
    metadata.update(hcl_member_digests(files))

    try:
        compression = zipfile.ZIP_DEFLATED
    except Exception:
        compression = zipfile.ZIP_STORED

    with tempfile.NamedTemporaryFile(dir=os.path.dirname(os.path.abspath(output_zip_path)),
                                     prefix='hcl-bundle-', suffix='.tmp', delete=False) as temporary:
        temporary_path = temporary.name
    try:
        with zipfile.ZipFile(temporary_path, "w", compression=compression) as z:
            for name, raw in files.items():
                z.writestr(name, raw)
            z.writestr("bundle_metadata.json", json.dumps(metadata, indent=2))
        os.replace(temporary_path, output_zip_path)
    finally:
        if os.path.exists(temporary_path):
            os.unlink(temporary_path)

    logger.info(f"Successfully created dark-site HCL bundle archive: {output_zip_path}")
    return output_zip_path


def import_hcl_bundle(bundle_zip_path: str) -> tuple:
    """
    Imports an air-gapped dark-site HCL bundle zip archive.
    Returns (json_hcl: dict, csv_db: dict, metadata: dict).
    """
    if not os.path.exists(bundle_zip_path):
        logger.error(f"Dark-site HCL bundle not found at {bundle_zip_path}")
        return {}, {}, {}

    json_hcl = {
        "quads": {},
        "pairs": {},
        "models": {},
        "csv_drives": {},
        "_pci_quads": {},
        "_pci_pairs": {},
    }
    csv_db = {}
    metadata = {}

    try:
        with zipfile.ZipFile(bundle_zip_path, "r") as z:
            namelist = z.namelist()
            if len(namelist) > MAX_BUNDLE_ZIP_ENTRIES:
                raise ArchiveLimitError(
                    f"HCL bundle ZIP exceeds maximum entry count of {MAX_BUNDLE_ZIP_ENTRIES}"
                )
            budget = [0]

            if "bundle_metadata.json" in namelist:
                try:
                    metadata = json.loads(
                        _read_zip_member_bounded(z, "bundle_metadata.json", budget).decode("utf-8")
                    )
                except ArchiveLimitError:
                    raise
                except Exception:
                    pass

            if not metadata:
                mtime = os.path.getmtime(bundle_zip_path)
                metadata = {
                    "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(mtime)),
                    "created_timestamp": mtime,
                    "schema_version": "1.0",
                    "source": os.path.basename(bundle_zip_path),
                }

            created_ts = metadata.get("dataset_timestamp", metadata.get("created_timestamp"))
            ts_val = float(created_ts) if isinstance(created_ts, (int, float)) else os.path.getmtime(bundle_zip_path)
            dataset_age_days = round((time.time() - ts_val) / 86400.0, 1)
            if "dataset_timestamp" in metadata and metadata["dataset_timestamp"] is None:
                dataset_age_days = None
            metadata["dataset_age_days"] = dataset_age_days
            metadata["bundle_filename"] = os.path.basename(bundle_zip_path)

            expected_digests = metadata.get("sha256", metadata.get("digests", {}))
            if not isinstance(expected_digests, dict):
                raise BundleIntegrityError("Invalid HCL bundle digest metadata")

            def _verify_member_digest(member_name: str, payload_bytes: bytes) -> None:
                exp = expected_digests.get(member_name)
                if exp is not None:
                    if not isinstance(exp, str) or hashlib.sha256(payload_bytes).hexdigest() != exp.strip().lower():
                        raise BundleIntegrityError(f"HCL bundle member digest mismatch for '{member_name}'")

            if "all.json" in namelist:
                try:
                    raw_bytes = _read_zip_member_bounded(z, "all.json", budget)
                    _verify_member_digest("all.json", raw_bytes)
                    if raw_bytes.startswith(b"\x1f\x8b"):
                        try:
                            raw_bytes = _gunzip_bytes_bounded(raw_bytes, label="all.json")
                        except ArchiveLimitError:
                            raise
                        except Exception:
                            pass
                    raw_data = json.loads(raw_bytes.decode("utf-8"))
                    metadata["dataset_is_baseline"] = isinstance(raw_data, dict) and raw_data.get("status") == "baseline_offline"
                    dev_list = []
                    sub_data = raw_data.get("data", {})
                    if isinstance(sub_data, dict):
                        cat_prog_map = {
                            "nic": "rdmanic",
                            "controller": "vsanio",
                            "drives": "ssd",
                        }
                        for cat in ["ssd", "hdd", "controller", "drives", "nic"]:
                            prog = cat_prog_map.get(cat, cat)
                            for entry in sub_data.get(cat, []):
                                if isinstance(entry, dict) and "hcl_program" not in entry:
                                    entry["hcl_program"] = prog
                            dev_list.extend(sub_data.get(cat, []))
                    elif isinstance(sub_data, list):
                        dev_list = sub_data

                    if not dev_list:
                        dev_list = (
                            raw_data.get("drives", [])
                            or (raw_data if isinstance(raw_data, list) else [])
                        )

                    for entry in dev_list:
                        if isinstance(entry, dict):
                            sanitized = sanitize_hcl_entry(entry)
                            model = sanitized["model"]
                            tier = sanitized["tier"]
                            releases = sanitized["releases"]
                            vid = sanitized["vendor_id"]
                            did = sanitized["device_id"]
                            svid = sanitized["subsystem_vendor_id"]
                            ssid = sanitized["subsystem_id"]
                            rec_driver = sanitized["recommended_driver"]
                            rec_fw = sanitized["recommended_firmware"]
                            release_matrix = sanitized["release_matrix"]

                            item = {
                                "model": model,
                                "tier": tier,
                                "releases": releases,
                                "vendor_id": vid,
                                "device_id": did,
                                "subsystem_vendor_id": svid,
                                "subsystem_id": ssid,
                                "recommended_driver": rec_driver,
                                "recommended_firmware": rec_fw,
                                "release_matrix": release_matrix,
                                "product_id": sanitized.get("product_id", ""),
                                "hcl_program": sanitized.get("hcl_program", ""),
                                "vcglink": sanitized.get("vcglink", ""),
                                "rdma_supported": sanitized.get("rdma_supported", False),
                            }

                            model_code = sanitized.get("model_code", "")
                            part_number = sanitized.get("part_number", "")

                            if model:
                                json_hcl["models"][model.upper()] = item
                                json_hcl[model.upper()] = item
                            if model_code:
                                json_hcl["models"][model_code.upper()] = item
                                json_hcl[model_code.upper()] = item
                            if part_number:
                                json_hcl["models"][part_number.upper()] = item
                                json_hcl[part_number.upper()] = item

                            if vid and did:
                                if svid and ssid:
                                    quad_key = f"{vid}:{did}:{svid}:{ssid}"
                                    json_hcl["quads"][quad_key] = item
                                    json_hcl["_pci_quads"][quad_key] = item
                                    json_hcl[quad_key] = item
                                pair_key = f"{vid}:{did}"
                                json_hcl["pairs"].setdefault(pair_key, []).append(item)
                                json_hcl["_pci_pairs"].setdefault(pair_key, []).append(item)
                                json_hcl[pair_key] = item
                except (ArchiveLimitError, BundleIntegrityError):
                    raise
                except Exception as e:
                    logger.warning(f"Error parsing all.json from bundle: {e}")

            validated_io_bytes = None
            if "io_nics.json" in namelist:
                try:
                    raw_io_bytes = _read_zip_member_bounded(z, "io_nics.json", budget)
                    _verify_member_digest("io_nics.json", raw_io_bytes)
                    io_cat = json.loads(raw_io_bytes.decode("utf-8"))
                    if not isinstance(io_cat, (dict, list)):
                        raise BundleIntegrityError("Invalid io_nics.json schema: expected object or array")
                    _apply_io_nics_catalog(json_hcl, io_catalog=io_cat)
                    validated_io_bytes = raw_io_bytes
                except (ArchiveLimitError, BundleIntegrityError):
                    raise
                except Exception as e:
                    logger.warning(f"Error parsing io_nics.json from bundle: {e}")
            else:
                _apply_io_nics_catalog(json_hcl)

            from vcf_hci.hcl.memory_tiering_data import MEMBER, packaged_catalog, validate_catalog
            memory_tiering = packaged_catalog()
            if MEMBER in namelist:
                try:
                    mt_bytes = _read_zip_member_bounded(
                        z,
                        MEMBER,
                        budget,
                        max_member_bytes=min(8 * 1024 * 1024, MAX_BUNDLE_MEMBER_BYTES),
                    )
                    _verify_member_digest(MEMBER, mt_bytes)
                    memory_tiering = validate_catalog(json.loads(mt_bytes.decode('utf-8')))
                except (ArchiveLimitError, BundleIntegrityError):
                    raise
                except (json.JSONDecodeError, UnicodeError, ValueError, KeyError, TypeError) as exc:
                    logger.error('Invalid Memory Tiering dataset in HCL bundle: %s', exc)
                    return {}, {}, {}
            json_hcl['_memory_tiering'] = memory_tiering
            metadata['memory_tiering_fetched_at'] = memory_tiering['fetched_at']
            metadata['memory_tiering_source'] = 'bundle' if MEMBER in namelist else 'packaged'

            _apply_hcl_supplements(json_hcl)

            csv_files = [f for f in namelist if f.endswith(".csv")]
            for csv_name in csv_files:
                try:
                    csv_raw = _read_zip_member_bounded(z, csv_name, budget)
                    _verify_member_digest(csv_name, csv_raw)
                    lines = csv_raw.decode("utf-8", errors="ignore").splitlines()
                    reader = csv.DictReader(lines)
                    for row in reader:
                        model = str(row.get("Model", "")).strip()
                        tier = str(row.get("Tier", "")).strip()
                        if model:
                            csv_db.setdefault(model, set())
                            for t in tier.split("\n"):
                                if t.strip():
                                    csv_db[model].add(t.strip())
                except (ArchiveLimitError, BundleIntegrityError):
                    raise
                except Exception as e:
                    logger.warning(f"Error parsing {csv_name} from bundle: {e}")

            if validated_io_bytes is not None:
                cached_io_path = os.path.join(get_hcl_dir(), "io_nics.json")
                try:
                    fd_io, tmp_io = tempfile.mkstemp(prefix=".io_nics-", suffix=".tmp", dir=get_hcl_dir())
                    try:
                        with os.fdopen(fd_io, "wb") as f_out:
                            f_out.write(validated_io_bytes)
                        os.replace(tmp_io, cached_io_path)
                    finally:
                        if os.path.exists(tmp_io):
                            os.unlink(tmp_io)
                except Exception:
                    pass
            metadata["json_models_count"] = len(json_hcl)
            metadata["csv_models_count"] = len(csv_db)

    except (ArchiveLimitError, BundleIntegrityError):
        raise
    except Exception as e:
        logger.error(f"Failed to open HCL bundle zip {bundle_zip_path}: {e}")

    return json_hcl, csv_db, metadata
