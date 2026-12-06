"""
VCF Readiness Tool — logging configuration and shared utility helpers.
"""
import ipaddress
import json
import logging
import os
import re
import socket
import sys
import threading
import time
import zipfile
from typing import Optional, Tuple

logger = logging.getLogger("vcf_assess")


def scan_contains_original_artifacts(outdir: str) -> bool:
    """Detect conventional original deliverables before labelling a package sanitized.

    This is a conservative naming check, not content sanitization or certification.
    """
    for subdir in ("", "reports", "data", "Inventory-files", "executive reports"):
        directory = os.path.join(outdir, subdir)
        if not os.path.isdir(directory):
            continue
        for name in os.listdir(directory):
            if name.startswith(("00_OBFUSCATED_", "OBFUSCATED_", "redfish_explorer_Host-", "vcf_summary_Host-")):
                continue
            if name.startswith(("00_", "vcf_summary_", "redfish_mockup_", "redfish_explorer_")):
                return True
            if name.endswith((".xlsx", ".log")) or (subdir == "reports" and name.endswith(".html")):
                return True
    return False


def configure_logging(debug: bool = False, log_file: Optional[str] = None, mode: str = "w"):
    level = logging.DEBUG if debug else logging.WARNING
    fmt = logging.Formatter("[%(asctime)s] %(levelname)s %(name)s: %(message)s")

    # Reset the named logger directly so repeated calls (GUI multi-scan) work correctly.
    # logging.basicConfig() is a no-op when the root logger already has handlers, so we
    # configure the "vcf_assess" logger explicitly instead.
    log = logging.getLogger("vcf_assess")
    for _h in list(log.handlers):
        try:
            _h.close()
        except Exception:
            pass
        log.removeHandler(_h)
    log.setLevel(level)
    log.propagate = False

    _stdout_h = logging.StreamHandler(sys.stdout)
    _stdout_h.setFormatter(fmt)
    log.addHandler(_stdout_h)

    if log_file:
        file_mode = mode if mode in ("w", "a") else "w"
        _open_flags = os.O_WRONLY | os.O_CREAT | (os.O_APPEND if file_mode == "a" else os.O_TRUNC)
        try:
            _fd = os.open(log_file, _open_flags, 0o600)
            os.close(_fd)
        except Exception:
            pass
        _file_h = logging.FileHandler(log_file, mode=file_mode, encoding="utf-8")
        try:
            os.chmod(log_file, 0o600)
        except Exception:
            pass
        try:
            from vcf_hci.vault.store import _harden_file
            _harden_file(log_file)
        except Exception:
            pass
        _file_h.setFormatter(fmt)
        log.addHandler(_file_h)


# ---------------------------------------------------------------------------
# Utility helpers
# ---------------------------------------------------------------------------
def get_nested(d, *keys, default=None):
    """Safely traverse nested dictionaries even if intermediate keys map to None or non-dict values."""
    curr = d
    for k in keys:
        if not isinstance(curr, dict):
            return default
        curr = curr.get(k)
    return curr if curr is not None else default


def sanitize_filename(name: str) -> str:
    """Make a string safe for use as a filename on all platforms (Windows included)."""
    for ch in r':*?"<>|/\\' + "'":
        name = name.replace(ch, "_")
    # Strip control characters
    name = "".join(c if ord(c) >= 32 else "_" for c in name)
    # Windows: no trailing dots/spaces, no reserved device names
    name = name.strip().rstrip(". ")
    stem = name.split(".")[0].upper()
    if stem in {"CON", "PRN", "AUX", "NUL",
                *(f"COM{i}" for i in range(1, 10)),
                *(f"LPT{i}" for i in range(1, 10))}:
        name = f"_{name}"
    return name or "_"


_CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")
_LINK_LOCAL_V4 = ipaddress.ip_network("169.254.0.0/16")
_LINK_LOCAL_V6 = ipaddress.ip_network("fe80::/10")
_NAT64_PREFIX = ipaddress.ip_network("64:ff9b::/96")
_NAT64_LOCAL_PREFIX = ipaddress.ip_network("64:ff9b:1::/48")
_LOCAL_TARGET_SUFFIXES = (".local", ".internal", ".lan", ".home.arpa")


def _is_private_ip_obj(ip_obj) -> bool:
    if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_reserved:
        return True
    return isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in _CGNAT_NETWORK


def is_private_or_local_target(target: str) -> bool:
    """Check if a target IP address or hostname is a private/local/loopback network address.

    Recognizes:
      - RFC1918 (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16)
      - Loopback (127.0.0.0/8, ::1)
      - Link-Local (169.254.0.0/16, fe80::/10)
      - RFC6598 Shared Carrier (100.64.0.0/10)
      - Private IPv6 (fc00::/7)
      - Local hostnames (.local, .internal, localhost, .lan)
    """
    if not target or not isinstance(target, str):
        return False
    clean = target.strip().lower().rstrip(".")
    if clean.startswith("[") and clean.endswith("]"):
        clean = clean[1:-1]
    if clean in ("localhost", "127.0.0.1", "::1"):
        return True

    # Try parsing as IP
    try:
        ip_obj = ipaddress.ip_address(clean)
        return _is_private_ip_obj(ip_obj)
    except ValueError:
        pass

    # If hostname, inspect all resolved addresses so spoofed/public DNS names cannot hide behind .local
    try:
        infos = socket.getaddrinfo(clean, None, 0, socket.SOCK_STREAM)
        addrs = []
        for info in infos:
            addr = info[4][0]
            if isinstance(addr, str):
                addrs.append(addr.split("%", 1)[0])
        if addrs:
            return all(_is_private_ip_obj(ipaddress.ip_address(a)) for a in addrs)
    except Exception:
        pass
    return clean.endswith(_LOCAL_TARGET_SUFFIXES)


_CLOUD_METADATA_IPS = {
    "169.254.169.254",
    "169.254.169.253",
    "169.254.169.123",
    "169.254.170.2",
    "100.100.100.200",
    "168.63.129.16",
    "192.0.0.192",
    "fd00:ec2::254",
}
_CLOUD_METADATA_HOSTNAMES = {
    "instance-data",
    "metadata.google.internal",
    "metadata",
}


def _is_cloud_metadata_ip(ip_str: str) -> bool:
    if not isinstance(ip_str, str):
        return False
    text = ip_str.split("%", 1)[0].strip().lower()
    if text in _CLOUD_METADATA_IPS:
        return True
    try:
        ip_obj = ipaddress.ip_address(text)
    except ValueError:
        return False
    if isinstance(ip_obj, ipaddress.IPv6Address):
        if ip_obj in _LINK_LOCAL_V6 or ip_obj.exploded == ipaddress.ip_address("fd00:ec2::254").exploded:
            return True
        if ip_obj.ipv4_mapped is not None:
            return _is_cloud_metadata_ip(str(ip_obj.ipv4_mapped))
        if ip_obj.sixtofour is not None:
            return _is_cloud_metadata_ip(str(ip_obj.sixtofour))
        if ip_obj.teredo is not None:
            return _is_cloud_metadata_ip(str(ip_obj.teredo[0])) or _is_cloud_metadata_ip(str(ip_obj.teredo[1]))
        if ip_obj in _NAT64_PREFIX or ip_obj in _NAT64_LOCAL_PREFIX:
            embedded_v4 = ipaddress.IPv4Address(int(ip_obj) & 0xFFFFFFFF)
            return _is_cloud_metadata_ip(str(embedded_v4))
        # Deprecated IPv4-compatible IPv6 (::w.x.y.z) excluding :: and ::1
        if (int(ip_obj) >> 32) == 0 and int(ip_obj) not in (0, 1):
            embedded_v4 = ipaddress.IPv4Address(int(ip_obj) & 0xFFFFFFFF)
            return _is_cloud_metadata_ip(str(embedded_v4))
        return False
    if isinstance(ip_obj, ipaddress.IPv4Address):
        return ip_obj in _LINK_LOCAL_V4 or str(ip_obj) in _CLOUD_METADATA_IPS
    return False


class CloudMetadataBlocked(OSError):
    """The target is a cloud metadata service, or DNS returned one.

    Raised before a socket is connected so the dial cannot use that address.
    """


def _clean_metadata_target(target: str) -> str:
    if not target or not isinstance(target, str):
        raise OSError("empty target")
    clean = target.strip().lower().rstrip(".")
    if clean.startswith("[") and clean.endswith("]"):
        clean = clean[1:-1]
    return clean


def resolve_pinned_addresses(target: str, port: int = 0):
    """Return getaddrinfo tuples that are safe to pass to socket.connect.

    IP literals are not resolved. A hostname is resolved with one getaddrinfo
    call. Every returned address is checked before this function returns. If
    any address is a cloud metadata address, CloudMetadataBlocked is raised
    and the caller must not connect. Callers dial these sockaddrs and do not
    pass the original name to the system resolver again.
    """
    clean = _clean_metadata_target(target)
    try:
        port_i = int(port)
    except (TypeError, ValueError) as exc:
        raise OSError("invalid port") from exc
    if clean in _CLOUD_METADATA_HOSTNAMES:
        raise CloudMetadataBlocked(
            "target %s is a prohibited cloud metadata endpoint" % clean
        )
    try:
        literal = ipaddress.ip_address(clean)
    except ValueError:
        literal = None
    if literal is not None:
        if _is_cloud_metadata_ip(str(literal)):
            raise CloudMetadataBlocked(
                "target %s is a prohibited cloud metadata endpoint" % clean
            )
        if isinstance(literal, ipaddress.IPv4Address):
            family = socket.AF_INET
            sockaddr = (str(literal), port_i)
        else:
            family = socket.AF_INET6
            sockaddr = (str(literal), port_i, 0, 0)
        return [(family, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", sockaddr)]
    if not clean or len(clean) > 253 or not re.match(r"^[a-z0-9.\-_]+$", clean):
        raise OSError("target is not a resolvable hostname")
    try:
        infos = socket.getaddrinfo(clean, port_i, 0, socket.SOCK_STREAM)
    except (socket.gaierror, OSError, UnicodeError) as exc:
        raise OSError("could not resolve %s" % clean) from exc
    checked = []
    for info in infos:
        sockaddr = info[4]
        addr = sockaddr[0]
        if isinstance(addr, str):
            addr = addr.split("%", 1)[0]
        if _is_cloud_metadata_ip(str(addr)):
            raise CloudMetadataBlocked(
                "target %s resolves to prohibited cloud metadata address %s"
                % (clean, addr)
            )
        checked.append(info)
    if not checked:
        raise OSError("could not resolve %s" % clean)
    return checked


_DEFAULT_TIMEOUT = getattr(socket, "_GLOBAL_DEFAULT_TIMEOUT", object())


def create_pinned_connection(address, timeout=_DEFAULT_TIMEOUT, source_address=None):
    """Connect to a metadata-checked literal address.

    address is (host, port). The host is resolved here. socket.connect is
    called with a sockaddr from that resolution, not with the hostname.
    """
    host, port = address
    infos = resolve_pinned_addresses(host, port)
    last_exc = None
    for info in infos:
        family, socktype, proto, _canon, sockaddr = info
        addr = sockaddr[0]
        if isinstance(addr, str) and _is_cloud_metadata_ip(addr.split("%", 1)[0]):
            raise CloudMetadataBlocked(
                "refusing to dial cloud metadata address %s" % addr
            )
        sock = None
        try:
            sock = socket.socket(family, socktype, proto)
            if timeout is not _DEFAULT_TIMEOUT:
                sock.settimeout(timeout)
            if source_address:
                sock.bind(source_address)
            sock.connect(sockaddr)
            return sock
        except OSError as exc:
            last_exc = exc
            if sock is not None:
                sock.close()
    if last_exc is not None:
        raise last_exc
    raise OSError("could not connect to %s" % host)


def first_pinned_address(host: str, port: int = 0) -> str:
    """Return one metadata-checked IP literal for host.

    ssh and ssh-keyscan receive this literal so they do not resolve host.
    """
    infos = resolve_pinned_addresses(host, port)
    addr = str(infos[0][4][0])
    literal = addr.split("%", 1)[0]
    try:
        ipaddress.ip_address(literal)
    except ValueError as exc:
        raise OSError("resolved address is not an IP literal") from exc
    if any(ch.isspace() for ch in addr):
        raise OSError("resolved address is not an IP literal")
    return addr


def is_cloud_metadata_target(target: str) -> bool:
    """Return True when a target is a prohibited cloud metadata service.

    This is the early reject for parsers and forms. Connecting code must use
    create_pinned_connection, or an HTTP connection class that calls it, so
    the dial is pinned to the addresses checked at connect time.
    """
    try:
        resolve_pinned_addresses(target, 0)
    except CloudMetadataBlocked:
        return True
    except OSError:
        return False
    return False

_DNS_LOCK = threading.Lock()
_DNS_CACHE = {}


def resolve_target_fqdn(ip: str, timeout: float = 3.0) -> Optional[str]:
    """Resolve IP to hostname via PTR lookup and perform Forward-Confirmed Reverse DNS (FCrDNS).

    Returns verified FQDN string if reverse lookup and forward confirmation match;
    returns None if lookup fails, forward confirmation does not match the IP, or host is not resolvable.
    """
    if not ip or not isinstance(ip, str):
        return None
    clean_ip = ip.strip()
    with _DNS_LOCK:
        if clean_ip in _DNS_CACHE:
            return _DNS_CACHE[clean_ip]

    try:
        # Check if clean_ip is an IP address
        try:
            ipaddress.ip_address(clean_ip)
            is_ip = True
        except ValueError:
            is_ip = False

        if not is_ip:
            # It is already a hostname; verify forward resolution without mutating global socket timeout
            socket.getaddrinfo(clean_ip, None, 0, socket.SOCK_STREAM)
            with _DNS_LOCK:
                _DNS_CACHE[clean_ip] = clean_ip
            return clean_ip

        # Reverse PTR lookup (gethostbyaddr never respects socket.setdefaulttimeout)
        hostname, _, _ = socket.gethostbyaddr(clean_ip)

        if not hostname:
            with _DNS_LOCK:
                _DNS_CACHE[clean_ip] = None
            return None

        # Forward confirmation check (FCrDNS)
        infos = socket.getaddrinfo(hostname, None, 0, socket.SOCK_STREAM)
        resolved_ips = {info[4][0].split("%", 1)[0] for info in infos if info and info[4]}

        if clean_ip in resolved_ips:
            logger.debug("FCrDNS verified: %s -> %s", clean_ip, hostname)
            with _DNS_LOCK:
                _DNS_CACHE[clean_ip] = hostname
            return hostname
        else:
            logger.debug("FCrDNS mismatch for IP %s: reverse PTR %s resolved to %s", clean_ip, hostname, sorted(resolved_ips))
            with _DNS_LOCK:
                _DNS_CACHE[clean_ip] = None
            return None
    except Exception as exc:
        logger.debug("DNS resolution lookup failed for %s: %s", clean_ip, exc)
        with _DNS_LOCK:
            _DNS_CACHE[clean_ip] = None
        return None


def strip_url_userinfo(host: str) -> str:
    """Return a host with URL userinfo removed.

    Embedded credentials are discarded. The password stays on the separate
    argument, which is supplied by getpass, an environment variable, or stdin.
    """
    from urllib.parse import urlsplit

    text = str(host or "").strip()
    if "@" not in text:
        return text
    parsed = urlsplit("//" + text)
    hostname = parsed.hostname
    if not hostname:
        raise ValueError("target must not include embedded credentials")
    if ":" in hostname:
        hostname = "[%s]" % hostname
    if parsed.port:
        return "%s:%s" % (hostname, parsed.port)
    return hostname


def parse_ip_targets(
    target_str: str,
    max_targets: int = 1024,
    force: bool = False,
    restrict_private: bool = False,
    block_metadata: bool = True,
) -> list:
    if not target_str or not isinstance(target_str, str):
        return []

    # Strip dangerous HTML/control characters for hygiene
    clean_raw = re.sub(r"[<>\"'`;]", "", target_str)
    targets = []
    parts = [p.strip() for p in clean_raw.split(",") if p.strip()]
    for part in parts:
        if "@" in part:
            raise ValueError(
                "target must not include embedded credentials; "
                "pass the password via getpass, an environment variable, or --creds-stdin"
            )
        if len(part) > 255:
            raise ValueError(f"Target entry '{part[:30]}...' is excessively long (>255 characters).")
        m = re.match(r"^(\d+)\.(\d+)\.(\d+)\.(\d+)-(\d+)$", part)
        m_full = re.match(r"^(\d+)\.(\d+)\.(\d+)\.(\d+)-(\d+)\.(\d+)\.(\d+)\.(\d+)$", part)
        if m:
            o1, o2, o3, start, end = (
                int(m.group(1)),
                int(m.group(2)),
                int(m.group(3)),
                int(m.group(4)),
                int(m.group(5)),
            )
            if not (0 <= o1 <= 255 and 0 <= o2 <= 255 and 0 <= o3 <= 255):
                raise ValueError(f"Invalid IP octet in range '{part}': octets must be between 0 and 255.")
            if not (0 <= start <= 255 and 0 <= end <= 255):
                raise ValueError(f"Invalid range octet in '{part}': range bounds must be between 0 and 255.")
            if start > end:
                raise ValueError(f"Invalid range in '{part}': start value ({start}) cannot be greater than end value ({end}).")
            targets.extend([f"{o1}.{o2}.{o3}.{i}" for i in range(start, end + 1)])
        elif m_full:
            o1, o2, o3, start = int(m_full.group(1)), int(m_full.group(2)), int(m_full.group(3)), int(m_full.group(4))
            e1, e2, e3, end = int(m_full.group(5)), int(m_full.group(6)), int(m_full.group(7)), int(m_full.group(8))
            if (o1, o2, o3) == (e1, e2, e3):
                if not (0 <= start <= 255 and 0 <= end <= 255):
                    raise ValueError(f"Invalid range octet in '{part}': range bounds must be between 0 and 255.")
                if start > end:
                    raise ValueError(f"Invalid range in '{part}': start value ({start}) cannot be greater than end value ({end}).")
                targets.extend([f"{o1}.{o2}.{o3}.{i}" for i in range(start, end + 1)])
            else:
                start_ip = int(ipaddress.IPv4Address(f"{o1}.{o2}.{o3}.{start}"))
                end_ip = int(ipaddress.IPv4Address(f"{e1}.{e2}.{e3}.{end}"))
                if start_ip > end_ip:
                    raise ValueError(f"Invalid range in '{part}': start address cannot be greater than end address.")
                span = end_ip - start_ip + 1
                if not force and (span > max_targets or len(targets) + span > max_targets):
                    raise ValueError(
                        f"Target range '{part}' ({span} addresses) exceeds maximum limit of {max_targets}. "
                        "Use --force to bypass this limit or specify a smaller target range."
                    )
                if force and span > 1_048_576:
                    raise ValueError(f"Target range '{part}' is too large to expand into memory.")
                targets.extend([str(ipaddress.IPv4Address(i)) for i in range(start_ip, end_ip + 1)])
        elif "/" in part:
            try:
                net = ipaddress.ip_network(part, strict=False)
                if not force and net.prefixlen <= 16:
                    raise ValueError(f"Refusing to scan CIDR '{part}' with prefix length /{net.prefixlen} (<= /16). Use --force to override.")
                if not force and (net.num_addresses > max_targets or len(targets) + max(1, net.num_addresses - 2) > max_targets):
                    raise ValueError(
                        f"Target CIDR '{part}' ({net.num_addresses} addresses) exceeds maximum limit of {max_targets}. "
                        "Use --force to bypass this limit or specify a smaller target range."
                    )
                if net.num_addresses > 1_048_576:
                    raise ValueError(f"Target CIDR '{part}' is too large to expand into memory.")
                if net.num_addresses == 1:
                    targets.append(str(net.network_address))
                else:
                    targets.extend([str(ip) for ip in net.hosts()])
            except ValueError as exc:
                if any(msg in str(exc) for msg in ("Refusing to scan CIDR", "exceeds maximum limit", "too large to expand")):
                    raise
                pass
        else:
            if re.match(r"^\d+\.\d+\.\d+\.\d+$", part):
                octets = [int(x) for x in part.split(".")]
                if any(o > 255 for o in octets):
                    raise ValueError(f"Invalid IP address '{part}': octets must be between 0 and 255.")
            targets.append(part)

    unique_targets = list(dict.fromkeys(targets))
    if len(unique_targets) > max_targets and not force:
        raise ValueError(
            f"Target count ({len(unique_targets)}) exceeds maximum limit of {max_targets}. "
            "Use --force to bypass this limit or specify a smaller target range."
        )

    if block_metadata:
        metadata_targets = [t for t in unique_targets if is_cloud_metadata_target(t)]
        if metadata_targets:
            sample = ", ".join(metadata_targets[:3])
            raise ValueError(
                f"Target range includes prohibited cloud metadata endpoint(s): {sample}. "
                "Scanning cloud instance metadata services is blocked for security."
            )

    if restrict_private:
        public_targets = [t for t in unique_targets if not is_private_or_local_target(t)]
        if public_targets:
            sample = ", ".join(public_targets[:3])
            more = f" and {len(public_targets) - 3} more" if len(public_targets) > 3 else ""
            raise ValueError(
                f"Target range includes public IP address(es): {sample}{more}. "
                "Scanning public targets is blocked because private target restriction is enabled."
            )

    return unique_targets


def parse_version_tuple(v_str: str) -> tuple:
    if not v_str:
        return (0, 0, 0, 0)
    m = re.search(r"(\d+)\.(\d+)(?:\.(\d+))?(?:\.(\d+))?", str(v_str))
    if m:
        g1 = int(m.group(1))
        g2 = int(m.group(2))
        g3 = int(m.group(3)) if m.group(3) else 0
        g4 = int(m.group(4)) if m.group(4) else 0
        return (g1, g2, g3, g4)
    return (0, 0, 0, 0)


def is_root_user() -> Tuple[bool, Optional[str]]:
    """
    Check if the process is running as root / superuser.
    Returns (True, sudo_user) if root, where sudo_user is $SUDO_USER if launched via sudo, else None.
    Returns (False, None) if running as a standard non-root user.
    """
    try:
        euid_fn = getattr(os, "geteuid", None)
        if euid_fn is not None and euid_fn() == 0:
            raw_user = os.environ.get("SUDO_USER")
            # Sanitize username: validate against standard POSIX username characters to prevent path traversal
            if raw_user and re.match(r"^[a-zA-Z0-9_.-]+$", raw_user) and not any(p == ".." for p in raw_user.split("/")):
                return True, raw_user
            return True, None
    except Exception:
        pass
    return False, None


def normalize_output_dir(dir_path: Optional[str] = None) -> str:
    """
    Normalize output directory path, ensuring all output lands inside a 'VCF-Scans' or 'Redfish-Library' container folder.
    Expands '~' and resolves relative paths. If dir_path is empty/None, returns default output dir.
    """
    if not dir_path or not str(dir_path).strip():
        return get_default_output_dir()

    expanded = os.path.abspath(os.path.expanduser(str(dir_path).strip()))
    # If the path already has a 'vcf-scans' or 'redfish-library' container component, do not nest another VCF-Scans
    path_parts = [p.lower() for p in expanded.split(os.sep)]
    if "vcf-scans" in path_parts or "redfish-library" in path_parts:
        return expanded

    if os.path.basename(expanded).lower() not in ("vcf-scans", "redfish-library"):
        expanded = os.path.join(expanded, "VCF-Scans")
    return expanded


def get_default_output_dir() -> str:
    """
    Determine a safe and sensible default output directory for generated reports.

    When running as a standard user, defaults to `~/Desktop/VCF-Scans` if `~/Desktop` exists.
    Supports REDFISH_LIBRARY_DIR environment override or fallback to ~/Documents/Redfish-Library.
    When running as root (or via sudo), attempts to find the real user's Desktop, `/Users/Shared`,
    or fallback to current working directory, appended with `VCF-Scans`.
    """
    raw_env_dir = os.environ.get("REDFISH_LIBRARY_DIR")
    if raw_env_dir and str(raw_env_dir).strip():
        try:
            resolved_env_dir = os.path.realpath(os.path.expanduser(str(raw_env_dir).strip()))
            if os.path.isdir(resolved_env_dir):
                return resolved_env_dir
        except Exception:
            pass

    is_root, sudo_user = is_root_user()

    base_dir = None
    if sudo_user:
        candidate_paths = [
            f"/Users/{sudo_user}/Desktop",
            f"/home/{sudo_user}/Desktop",
        ]
        for c in candidate_paths:
            if os.path.isdir(c):
                base_dir = c
                break

    if not base_dir:
        user_desktop = os.path.expanduser("~/Desktop")
        if not is_root and os.path.isdir(user_desktop):
            base_dir = user_desktop
        elif os.path.isdir("/Users/Shared"):
            base_dir = "/Users/Shared"
        elif os.path.isdir(user_desktop):
            base_dir = user_desktop
        else:
            base_dir = os.getcwd()

    if os.path.basename(base_dir).lower() != "vcf-scans":
        return os.path.join(base_dir, "VCF-Scans")
    return base_dir


def generate_scan_dirname(
    host_count: int,
    quick: bool = False,
    obfuscate: bool = False,
    lean: bool = False,
    save_json: bool = False,
    now: Optional[time.struct_time] = None,
) -> str:
    """
    Generate a concise, descriptive directory name for a scan execution.
    Schema: Scan_YYYY-MM-DD_HHMM_[N]hosts_[flags]

    Examples:
      Scan_2026-08-19_1430_4hosts
      Scan_2026-08-19_1435_10hosts_quick_obf
    """
    t = now or time.localtime()
    timestamp_str = time.strftime("%Y-%m-%d_%H%M", t)
    host_label = f"{host_count}host" if host_count == 1 else f"{host_count}hosts"

    flags = []
    if quick:
        flags.append("quick")
    if obfuscate:
        flags.append("obf")
    if lean:
        flags.append("lean")
    if save_json:
        flags.append("json")

    parts = ["Scan", timestamp_str, host_label] + flags
    return "_".join(parts)


def create_scan_output_dir(
    base_dir: str,
    host_count: int,
    quick: bool = False,
    obfuscate: bool = False,
    lean: bool = False,
    save_json: bool = False,
    now: Optional[time.struct_time] = None,
) -> str:
    """
    Create a unique per-scan subfolder inside `base_dir`.
    Handles name collisions by appending `_01`, `_02`, etc. if a scan
    with identical parameters runs in the exact same minute.
    Returns the created absolute/normalized directory path.
    """
    base_dir = os.path.expanduser(base_dir)
    os.makedirs(base_dir, exist_ok=True)

    folder_name = generate_scan_dirname(
        host_count=host_count,
        quick=quick,
        obfuscate=obfuscate,
        lean=lean,
        save_json=save_json,
        now=now,
    )

    candidate = os.path.join(base_dir, folder_name)
    if not os.path.exists(candidate):
        os.makedirs(candidate, exist_ok=True)
        return candidate

    for seq in range(1, 100):
        seq_candidate = os.path.join(base_dir, f"{folder_name}_{seq:02d}")
        if not os.path.exists(seq_candidate):
            os.makedirs(seq_candidate, exist_ok=True)
            return seq_candidate

    os.makedirs(candidate, exist_ok=True)
    return candidate


def create_scan_zip_archive(scan_dir: str, zip_filepath: Optional[str] = None) -> str:
    """
    Compress all files in `scan_dir` into a .zip archive.
    If `zip_filepath` is not provided, defaults to placing the zip archive inside `scan_dir`.
    Returns the created zip archive path.
    """
    scan_dir = os.path.abspath(scan_dir)
    if not zip_filepath:
        zip_filepath = os.path.join(scan_dir, f"{os.path.basename(scan_dir)}.zip")
    else:
        zip_filepath = os.path.abspath(zip_filepath)

    parent_dir = os.path.dirname(scan_dir)

    with zipfile.ZipFile(zip_filepath, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for root, _dirs, files in os.walk(scan_dir):
            _dirs[:] = [name for name in _dirs if name != "__MACOSX" and not name.startswith("._")]
            for file in files:
                if file in (".DS_Store", "Icon\r") or file.startswith("._"):
                    continue
                abs_path = os.path.join(root, file)
                if os.path.abspath(abs_path) == zip_filepath:
                    continue
                rel_path = os.path.relpath(abs_path, parent_dir)
                zf.write(abs_path, arcname=rel_path)

    return zip_filepath


OBFUSCATED_PACKAGE_README = """================================================================================
VCF / vSphere 9.1 HCI Readiness Assessment — Obfuscated Fleet Scan Package
================================================================================

HOW TO VIEW THE ASSESSMENT REPORTS:
--------------------------------------------------------------------------------
1. Interactive Fleet Dashboard:
   -> Open "00_OBFUSCATED_fleet_combined.html" in any modern web browser.
      Features:
      - Executive summary tiles (CPU support, TPM 2.0, vSAN ESA/OSA readiness)
      - Detailed Inventory SE Decision Matrix with search and filtering
      - Host selection dropdown for instant hardware specification views
      - Dynamic sub-report drill-downs for each host

2. High-Level Executive Summary Only:
   -> Open "00_OBFUSCATED_fleet_summary.html" for a concise, printable overview.

3. Tabular Hardware & Component Spreadsheets:
   -> Open "00_OBFUSCATED_vcf_readiness_*.xlsx" in Excel or compatible viewer.
   -> Standardized CSV tables:
      - 00_OBFUSCATED_fleet_summary.csv
      - 00_OBFUSCATED_drives_inventory.csv
      - 00_OBFUSCATED_nics_inventory.csv
      - 00_OBFUSCATED_gpus_inventory.csv (if GPUs present)
      - 00_OBFUSCATED_failed_hosts.csv (if unreachable targets exist)

4. Individual Host Sub-Reports:
   -> Located in the "reports/" folder (e.g., reports/OBFUSCATED_Host-1.html).
      These are loaded dynamically by the combined fleet dashboard.

5. Raw Sanitized JSON Telemetry:
   -> Located in the "data/" folder (e.g., data/OBFUSCATED_Host-1.json).


DATA SANITIZATION & PRIVACY POLICY:
--------------------------------------------------------------------------------
This archive has been thoroughly sanitized and is safe for external review:
- Target IP addresses have been replaced with anonymous identifiers (Host-1..N).
- Hostnames, DNS names, and asset tags have been scrubbed or masked.
- Hardware serial numbers and service tags are replaced with salted hash tokens.
- Network MAC addresses and WWNs are normalized to private documentation prefixes.
- Hardware architectures, CPU models, RAM topologies, firmware baselines, and
  vSAN ESA compatibility rules reflect 100% authentic Redfish telemetry.
================================================================================
"""


def create_obfuscated_scan_zip_archive(
    scan_dir: str,
    zip_filepath: Optional[str] = None,
    failed_hosts: Optional[list] = None,
    results: Optional[list] = None,
    include_excel: Optional[bool] = None,
    include_csv: Optional[bool] = None,
    source_results: Optional[list] = None,
) -> str:
    """
    Package obfuscated artifacts and check the archive against available source identities.

    The archive contains:
      - 00_OBFUSCATED_fleet_combined.html (interactive fleet hub)
      - 00_OBFUSCATED_fleet_summary.html (executive summary)
      - 00_OBFUSCATED_vcf_readiness_*.xlsx (Excel workbook)
      - 00_OBFUSCATED_*.csv (standardized CSV tables)
      - reports/OBFUSCATED_Host-*.html (sub-reports)
      - data/OBFUSCATED_Host-*.json & fleet summary JSON parts
      - README.txt (viewer guide & data sanitization policy)
      - MANIFEST.json (fleet drop metadata with obfuscated: True)

    Returns the created zip archive path.
    """
    from tempfile import TemporaryDirectory

    from vcf_hci.constants import TOOL_VERSION
    from vcf_hci.security.artifact_privacy import ArtifactPrivacyCheck

    scan_dir = os.path.abspath(scan_dir)
    scan_basename = sanitize_filename(os.path.basename(scan_dir))
    archive_root_name = (
        scan_basename if scan_basename.endswith("_OBFUSCATED")
        else f"{scan_basename}_OBFUSCATED"
    )

    if not zip_filepath:
        zip_filepath = os.path.join(scan_dir, f"{archive_root_name}.zip")
    else:
        zip_filepath = os.path.abspath(zip_filepath)

    originals = source_results if source_results is not None else [
        result for result in results or [] if not result.get("obfuscated")
    ]
    if source_results is None and not originals:
        from glob import glob

        for filename in glob(os.path.join(scan_dir, "data", "vcf_summary_*.json")):
            try:
                with open(filename, encoding="utf-8") as stream:
                    source = json.load(stream)
            except (OSError, ValueError):
                continue
            if isinstance(source, dict):
                originals.append(source)

    privacy = ArtifactPrivacyCheck(originals, failed_hosts)
    if privacy.references.contains(archive_root_name):
        archive_root_name = "Scan_OBFUSCATED"
        if not zip_filepath or os.path.dirname(zip_filepath) == scan_dir:
            zip_filepath = os.path.join(scan_dir, f"{archive_root_name}.zip")
    privacy.text(os.path.basename(zip_filepath))

    # 1. Determine if obfuscated results exist or can be loaded
    obf_results = results
    if obf_results is None:
        data_dir = os.path.join(scan_dir, "data")
        if os.path.isdir(data_dir):
            loaded = []
            json_files = sorted(
                [
                    f for f in os.listdir(data_dir)
                    if (f.startswith("OBFUSCATED_Host-") or f.startswith("OBFUSCATED_vcf_summary_Host-"))
                    and f.endswith(".json")
                ],
                key=lambda x: [
                    int(t) if t.isdigit() else t
                    for t in re.split(r"(\d+)", x)
                ],
            )
            for jf in json_files:
                try:
                    with open(os.path.join(data_dir, jf), encoding="utf-8") as f:
                        loaded.append(json.load(f))
                except Exception:
                    pass
            if loaded:
                obf_results = loaded

    # If still no obfuscated results, check if un-obfuscated data exists to obfuscate
    if obf_results is None and not os.path.isfile(os.path.join(scan_dir, "00_OBFUSCATED_fleet_combined.html")):
        data_dir = os.path.join(scan_dir, "data")
        if os.path.isdir(data_dir):
            raw_loaded = []
            for jf in sorted(os.listdir(data_dir)):
                if (jf.startswith("vcf_summary_") or (jf.startswith("Host-") and not jf.startswith("OBFUSCATED_"))) and jf.endswith(".json"):
                    try:
                        with open(os.path.join(data_dir, jf), encoding="utf-8") as f:
                            raw_loaded.append(json.load(f))
                    except Exception:
                        pass
            if raw_loaded:
                from vcf_hci.obfuscation import obfuscate_host_data
                obf_salt = os.urandom(16).hex()
                obf_results = [obfuscate_host_data(r, f"Host-{i+1}", obf_salt) for i, r in enumerate(raw_loaded)]

    # If results are passed as un-obfuscated, obfuscate them
    if obf_results and not any(r.get("obfuscated") for r in obf_results):
        from vcf_hci.obfuscation import obfuscate_host_data
        obf_salt = os.urandom(16).hex()
        obf_results = [obfuscate_host_data(r, f"Host-{i+1}", obf_salt) for i, r in enumerate(obf_results)]

    # Generate missing HTML reports if needed
    if obf_results and not os.path.isfile(os.path.join(scan_dir, "00_OBFUSCATED_fleet_combined.html")):
        try:
            from vcf_hci.report import _generate_combined_html, generate_host_html_report, generate_summary_html
            obf_report_paths = []
            reports_dir = os.path.join(scan_dir, "reports")
            os.makedirs(reports_dir, exist_ok=True)
            data_dir = os.path.join(scan_dir, "data")
            os.makedirs(data_dir, exist_ok=True)
            for i, r in enumerate(obf_results):
                t = r.get("target") or f"Host-{i+1}"
                r_path = os.path.join(reports_dir, f"OBFUSCATED_{t}.html")
                generate_host_html_report(r, r_path, obfuscated=True)
                obf_report_paths.append(r_path)
                with open(os.path.join(data_dir, f"OBFUSCATED_{t}.json"), "w", encoding="utf-8") as f:
                    json.dump(r, f, indent=2)
            _generate_combined_html(obf_results, obf_report_paths, scan_dir, obfuscated=True)
            generate_summary_html(obf_results, os.path.join(scan_dir, "00_OBFUSCATED_fleet_summary.html"), obfuscated=True)
        except Exception as _rep_exc:
            logger.debug("Could not auto-generate missing obfuscated HTML reports: %s", _rep_exc)

    # Generate missing CSV exports if needed
    if include_csv is None:
        raw_csv = [
            f for directory in (scan_dir, os.path.join(scan_dir, "Inventory-files"))
            if os.path.isdir(directory) for f in os.listdir(directory)
            if f.endswith(".csv") and not f.startswith("00_OBFUSCATED_")
        ]
        should_include_csv = bool(raw_csv)
    else:
        should_include_csv = bool(include_csv)

    csv_summary_path = os.path.join(scan_dir, "Inventory-files", "00_OBFUSCATED_fleet_summary.csv")
    if should_include_csv and not os.path.isfile(csv_summary_path) and obf_results:
        try:
            from vcf_hci.report.csv_export import export_all_csvs
            export_all_csvs(obf_results, scan_dir, obfuscated=True, failed_hosts=failed_hosts)
        except Exception as _csv_exc:
            logger.debug("Could not auto-generate obfuscated CSVs: %s", _csv_exc)

    # Generate missing obfuscated Excel if needed
    if include_excel is None:
        raw_xlsx = [
            f for f in os.listdir(scan_dir)
            if f.endswith(".xlsx") and not f.startswith("00_OBFUSCATED_")
        ]
        should_include_excel = bool(raw_xlsx)
    else:
        should_include_excel = bool(include_excel)

    existing_xlsx = [
        f for f in os.listdir(scan_dir)
        if f.startswith("00_OBFUSCATED_") and f.endswith(".xlsx")
    ]
    if should_include_excel and not existing_xlsx and obf_results:
        try:
            from vcf_hci.report.excel_export import export_to_excel
            export_to_excel(obf_results, scan_dir, failed_hosts=failed_hosts, obfuscated=True)
        except Exception as _xlsx_exc:
            logger.debug("Could not auto-generate obfuscated Excel: %s", _xlsx_exc)

    # 2. Prepare sanitized MANIFEST.json
    manifest_data = None
    manifest_src = os.path.join(scan_dir, "MANIFEST.json")
    if os.path.isfile(manifest_src):
        try:
            with open(manifest_src, encoding="utf-8") as f:
                manifest_data = json.load(f)
        except Exception:
            manifest_data = None

    if isinstance(manifest_data, dict):
        manifest_data = {
            key: manifest_data[key] for key in ("tool_version", "scanned_at", "host_count", "scan_profile")
            if key in manifest_data
        }
        manifest_data.update(obfuscated=True, site="sanitized", collector_id="vcf-fleet-collector")
    else:
        rep_dir = os.path.join(scan_dir, "reports")
        n_hosts = len(obf_results) if obf_results else 0
        if not n_hosts and os.path.isdir(rep_dir):
            n_hosts = len([f for f in os.listdir(rep_dir) if f.startswith("OBFUSCATED_") and f.endswith(".html")])
        manifest_data = {
            "tool_version": TOOL_VERSION,
            "scanned_at": time.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "host_count": n_hosts,
            "collector_id": "vcf-fleet-collector",
            "site": "sanitized",
            "scan_profile": "readiness-full",
            "obfuscated": True,
        }

    # 3. Build the zip archive with strict sanitization deny-list
    os.makedirs(os.path.dirname(zip_filepath), exist_ok=True)

    # Generate sanitized Readme.txt
    try:
        from vcf_hci.report.readme import generate_scan_readme
        readme_content = generate_scan_readme(
            outdir=scan_dir,
            host_count=manifest_data.get("host_count", 0),
            site=manifest_data.get("site", "sanitized"),
            collector_id=manifest_data.get("collector_id", "vcf-fleet-collector"),
            scan_profile=manifest_data.get("scan_profile", "readiness-full"),
            obfuscated=True,
            tool_version=manifest_data.get("tool_version", TOOL_VERSION),
            failed_count=len(failed_hosts) if failed_hosts else 0,
            sanitized_archive=True,
        )
    except Exception:
        readme_content = OBFUSCATED_PACKAGE_README

    with TemporaryDirectory(dir=os.path.dirname(zip_filepath), prefix=".obf-review-") as workdir:
        candidate = os.path.join(workdir, "candidate.zip")
        with zipfile.ZipFile(candidate, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            # Write root metadata files
            zf.writestr(f"{archive_root_name}/README.txt", readme_content)
            zf.writestr(f"{archive_root_name}/MANIFEST.json", json.dumps(manifest_data, indent=2))

            # Root files: strictly starting with 00_OBFUSCATED_ or OBFUSCATED_
            for f in sorted(os.listdir(scan_dir)):
                if f.endswith(".zip"):
                    continue
                abs_p = os.path.join(scan_dir, f)
                if not os.path.isfile(abs_p):
                    continue
                if abs_p == zip_filepath:
                    continue
                if f.startswith("00_OBFUSCATED_") or f.startswith("OBFUSCATED_"):
                    zf.write(abs_p, arcname=f"{archive_root_name}/{f}")

            inventory_dir = os.path.join(scan_dir, "Inventory-files")
            if os.path.isdir(inventory_dir):
                for name in sorted(os.listdir(inventory_dir)):
                    source = os.path.join(inventory_dir, name)
                    if name.startswith("00_OBFUSCATED_") and name.endswith(".csv") and os.path.isfile(source):
                        zf.write(source, arcname=f"{archive_root_name}/Inventory-files/{name}")

            # Include only sanitized executive artifacts, never their standard companions.
            executive_dir = os.path.join(scan_dir, "executive reports")
            if os.path.isdir(executive_dir):
                for name in sorted(os.listdir(executive_dir)):
                    source = os.path.join(executive_dir, name)
                    if name in ("00_OBFUSCATED_executive_summary.html", "00_OBFUSCATED_executive_summary.pdf") and os.path.isfile(source):
                        zf.write(source, arcname=f"{archive_root_name}/executive reports/{name}")

            # reports/ folder: strictly starting with OBFUSCATED_
            reports_dir = os.path.join(scan_dir, "reports")
            if os.path.isdir(reports_dir):
                for f in sorted(os.listdir(reports_dir)):
                    abs_p = os.path.join(reports_dir, f)
                    if os.path.isfile(abs_p) and f.startswith("OBFUSCATED_"):
                        zf.write(abs_p, arcname=f"{archive_root_name}/reports/{f}")

            # data/ folder: strictly starting with OBFUSCATED_
            data_dir = os.path.join(scan_dir, "data")
            if os.path.isdir(data_dir):
                for f in sorted(os.listdir(data_dir)):
                    abs_p = os.path.join(data_dir, f)
                    if os.path.isfile(abs_p) and f.startswith("OBFUSCATED_"):
                        zf.write(abs_p, arcname=f"{archive_root_name}/data/{f}")

        if privacy.references.identities:
            with open(candidate, "rb") as stream:
                privacy.archive(stream)
        os.replace(candidate, zip_filepath)

    return zip_filepath


def update_latest_scan_aliases(scan_dir: str, base_dir: Optional[str] = None) -> dict:
    """
    Maintain root-level HTML redirect alias files in `base_dir` pointing to the
    latest reports inside `scan_dir`.

    Aliases created if corresponding report exists in `scan_dir`:
      - `!00_LATEST_FLEET_SUMMARY.html` -> `<scan_dir>/00_fleet_summary.html`
      - `!00_LATEST_FLEET_COMBINED.html` -> `<scan_dir>/00_fleet_combined.html`
      - `!00_LATEST_OBFUSCATED_FLEET_SUMMARY.html` -> `<scan_dir>/00_OBFUSCATED_fleet_summary.html`
      - `!00_LATEST_OBFUSCATED_FLEET_COMBINED.html` -> `<scan_dir>/00_OBFUSCATED_fleet_combined.html`

    Removes any alias file in `base_dir` if the corresponding report does NOT exist in `scan_dir`.
    Returns dict mapping alias file path to target relative path.
    """
    scan_dir = os.path.abspath(scan_dir)
    if not base_dir:
        base_dir = os.path.dirname(scan_dir)
    else:
        base_dir = os.path.abspath(os.path.expanduser(base_dir))

    alias_map = {
        "!00_LATEST_FLEET_SUMMARY.html": "00_fleet_summary.html",
        "!00_LATEST_FLEET_COMBINED.html": "00_fleet_combined.html",
        "!00_LATEST_OBFUSCATED_FLEET_SUMMARY.html": "00_OBFUSCATED_fleet_summary.html",
        "!00_LATEST_OBFUSCATED_FLEET_COMBINED.html": "00_OBFUSCATED_fleet_combined.html",
    }

    created_aliases = {}
    rel_scan_dir = os.path.relpath(scan_dir, base_dir)

    for alias_name, target_name in alias_map.items():
        target_abs = os.path.join(scan_dir, target_name)
        alias_abs = os.path.join(base_dir, alias_name)

        if os.path.isfile(target_abs):
            import html as _html

            rel_target = os.path.join(rel_scan_dir, target_name).replace("\\", "/")
            esc_target = _html.escape(rel_target, quote=True)
            js_target = json.dumps(rel_target)
            html_content = (
                f'<!DOCTYPE html>\n'
                f'<html>\n'
                f'<head>\n'
                f'<meta charset="utf-8">\n'
                f'<meta http-equiv="refresh" content="0; url={esc_target}">\n'
                f'<script>window.location.replace({js_target});</script>\n'
                f'<title>Redirecting to Latest Report...</title>\n'
                f'</head>\n'
                f'<body>\n'
                f'<p>Redirecting to latest report: <a href="{esc_target}">{esc_target}</a></p>\n'
                f'</body>\n'
                f'</html>\n'
            )
            try:
                with open(alias_abs, "w", encoding="utf-8") as f:
                    f.write(html_content)
                time.sleep(0.01)
                os.utime(alias_abs, None)
                created_aliases[alias_abs] = rel_target
            except Exception as exc:
                logger.debug(f"Failed writing alias file {alias_abs}: {exc}")
        else:
            if os.path.exists(alias_abs):
                try:
                    os.remove(alias_abs)
                except Exception as exc:
                    logger.debug(f"Failed removing stale alias file {alias_abs}: {exc}")

    # Copy latest debug log if available in scan_dir, or remove stale debug alias
    dbg_candidates = [
        os.path.join(scan_dir, "data", "vcf_assess_debug.log"),
        os.path.join(scan_dir, "vcf_assess_debug.log"),
    ]
    dbg_source = None
    for cand in dbg_candidates:
        if os.path.isfile(cand):
            dbg_source = cand
            break

    latest_dbg_aliases = [
        os.path.join(base_dir, "!00_LATEST_vcf_assess_debug.log"),
        os.path.join(base_dir, "vcf_assess_debug.log"),
    ]

    if dbg_source:
        try:
            import tempfile
            with open(dbg_source, "rb") as sf:
                dbg_data = sf.read()
            for dst in latest_dbg_aliases:
                fd, tmp_dst = tempfile.mkstemp(prefix=".vcfr_dbg_", suffix=".tmp", dir=base_dir)
                try:
                    try:
                        os.chmod(tmp_dst, 0o600)
                    except Exception:
                        pass
                    with os.fdopen(fd, "wb") as df:
                        df.write(dbg_data)
                    os.replace(tmp_dst, dst)
                    try:
                        os.chmod(dst, 0o600)
                    except Exception:
                        pass
                    try:
                        from vcf_hci.vault.store import _harden_file
                        _harden_file(dst)
                    except Exception:
                        pass
                finally:
                    if os.path.exists(tmp_dst):
                        try:
                            os.unlink(tmp_dst)
                        except Exception:
                            pass
                time.sleep(0.01)
                os.utime(dst, None)
                created_aliases[dst] = os.path.relpath(dbg_source, base_dir).replace("\\", "/")
        except Exception as exc:
            logger.debug(f"Failed copying latest debug log from {dbg_source}: {exc}")
    else:
        for dst in latest_dbg_aliases:
            if os.path.exists(dst):
                try:
                    os.remove(dst)
                except Exception as exc:
                    logger.debug(f"Failed removing stale debug log alias {dst}: {exc}")

    return created_aliases



