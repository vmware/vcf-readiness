"""Local capability discovery for opt-in hybrid SSH key agreement."""

import os
import shutil
import subprocess
from functools import lru_cache
from typing import Optional

HYBRID_SSH_ENV = "VCF_READINESS_REQUIRE_HYBRID_SSH"
_HYBRID_SSH_KEX = (
    "mlkem768x25519-sha256",
    "sntrup761x25519-sha512",
    "sntrup761x25519-sha512@openssh.com",
)


@lru_cache(maxsize=8)
def _query_hybrid_ssh_kex(executable: str, identity: tuple[int, int, int, int, int]) -> str:
    # File identity invalidates successful probes when the client is upgraded.
    try:
        result = subprocess.run(
            [executable, "-Q", "kex"], stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True, timeout=5,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise ValueError("Could not query local SSH key agreement capabilities.") from exc
    supported = set(result.stdout.splitlines())
    allowed = [name for name in _HYBRID_SSH_KEX if name.encode("ascii") in supported]
    if not allowed:
        raise ValueError("The local SSH client supports no approved hybrid key agreement group.")
    return ",".join(allowed)


def required_hybrid_ssh() -> Optional[tuple[str, str]]:
    """Return the executable and exact KEX allowlist when enforcement is enabled."""
    mode = os.environ.get(HYBRID_SSH_ENV, "0")
    if mode == "0":
        return None
    if mode != "1":
        raise ValueError(f"{HYBRID_SSH_ENV} must be 0 or 1.")
    found = shutil.which("ssh")
    if not found:
        raise ValueError("Hybrid SSH key agreement requires a local ssh client.")
    executable = os.path.abspath(found)
    try:
        stat = os.stat(executable)
    except OSError as exc:
        raise ValueError("Could not inspect the local ssh client.") from exc
    identity = (stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns)
    return executable, _query_hybrid_ssh_kex(executable, identity)
