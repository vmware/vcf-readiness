"""Static JavaScript asset loader for the VCF HCI Web UI.

Loads ``.js`` assets from ``vcf_hci/web/static/`` using stdlib
``importlib.resources`` so both editable installs, wheels, and PyInstaller
``--collect-all vcf_hci`` bundles resolve cleanly with zero external deps.
"""

from importlib import resources


def load_static_js(filename: str) -> str:
    """Read a UTF-8 JavaScript asset from ``vcf_hci/web/static/<filename>``."""
    return (
        resources.files("vcf_hci.web")
        .joinpath("static")
        .joinpath(filename)
        .read_text(encoding="utf-8")
    )
