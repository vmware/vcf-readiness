"""Emit the Redfish Explorer only when a raw capture is on the host dict."""
from __future__ import annotations

import importlib.util
import os
import re
from pathlib import Path
from typing import Any, Dict, Optional

_SAFE_EXPLORER_IP_RE = re.compile(r"[^A-Za-z0-9._-]+")


def _sanitize_explorer_ip(raw_ip: Any) -> str:
    cleaned = _SAFE_EXPLORER_IP_RE.sub("_", str(raw_ip or "").strip()).strip("._")
    return cleaned[:96] or "host"


def explorer_allowed(data: Optional[Dict[str, Any]]) -> bool:
    return bool(data and data.get("_explorer_written"))


def try_write_explorer(data: Dict[str, Any], output_filepath: str) -> bool:
    """Write redfish_explorer_<ip>.html beside the host report when a capture exists."""
    if data.get("_explorer_written"):
        return True
    data["_explorer_written"] = False
    capture = data.get("raw_redfish_capture")
    if not capture or not output_filepath:
        return False
    tool = Path(__file__).resolve().parents[2] / "tools" / "generate_redfish_explorer.py"
    if not tool.is_file():
        return False
    spec = importlib.util.spec_from_file_location("generate_redfish_explorer", tool)
    if spec is None or spec.loader is None:
        return False
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    ip = _sanitize_explorer_ip((data.get("system") or {}).get("ip"))
    out_dir = Path(os.path.abspath(output_filepath)).parent
    dest_path = (out_dir / f"redfish_explorer_{ip}.html").resolve()
    if dest_path.parent != out_dir.resolve():
        return False
    module.generate_redfish_explorer_html(data, str(dest_path))
    data["_explorer_written"] = True
    return True
