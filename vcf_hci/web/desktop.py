"""
VCF Readiness Tool — Desktop & Folder Helpers (vcf_hci.web.desktop)

Native OS folder browsing dialogs and desktop folder launcher utilities
for macOS, Windows, and Linux.
"""

import logging
import os
import re
import shutil
import subprocess
import sys
import tempfile
from typing import Optional

from vcf_hci.logging_utils import get_default_output_dir

logger = logging.getLogger("vcf_assess")
_SENSITIVE_DIR_NAMES = frozenset({
    ".ssh", ".vcf-readiness", ".aws", ".gnupg", ".kube", ".docker", ".azure",
})


def _windows_system_exe(rel_path: str) -> str:
    """Return an explicit path under %SystemRoot% on Windows to prevent CWD hijacking."""
    sys_root = os.environ.get("SYSTEMROOT") or os.environ.get("WINDIR") or r"C:\Windows"
    return os.path.join(sys_root, rel_path)


def _is_unc_path(path: str) -> bool:
    clean = str(path or "").strip()
    return clean.startswith("\\\\") or clean.startswith("//")


def _has_sensitive_component(path: str) -> bool:
    parts = [p.lower() for p in re.split(r"[\\/]+", os.path.abspath(os.path.expanduser(path))) if p]
    return any(p in _SENSITIVE_DIR_NAMES for p in parts)


def _browse_folder_dialog(initial_dir: Optional[str] = None) -> Optional[str]:
    """
    Display a native desktop folder chooser dialog.
    Supports macOS (AppleScript / osascript), Windows (PowerShell FolderBrowserDialog),
    and Linux (zenity / kdialog / yad).
    Returns the chosen folder path, or None if cancelled or unavailable.
    """
    safe_initial: Optional[str] = None
    if initial_dir and not _is_unc_path(initial_dir) and _is_safe_desktop_folder(initial_dir):
        cand = os.path.abspath(os.path.expanduser(initial_dir))
        if os.path.isdir(cand):
            safe_initial = cand

    # macOS
    if sys.platform == "darwin" and shutil.which("osascript"):
        script = (
            'set initDir to system attribute "VCFR_INITIAL_DIR"\n'
            'if initDir is not "" then\n'
            '  POSIX path of (choose folder with prompt "Select VCF Assessment Output Folder" default location (POSIX file initDir))\n'
            'else\n'
            '  POSIX path of (choose folder with prompt "Select VCF Assessment Output Folder")\n'
            'end if'
        )
        env = dict(os.environ)
        env["VCFR_INITIAL_DIR"] = safe_initial or ""
        try:
            res = subprocess.run(
                ["osascript", "-e", script],
                capture_output=True,
                text=True,
                timeout=120,
                env=env,
            )
            if res.returncode == 0:
                chosen = res.stdout.strip()
                if chosen:
                    return os.path.abspath(os.path.expanduser(chosen))
            return None
        except Exception:
            return None

    # Windows
    if sys.platform == "win32":
        ps = (
            "[System.Reflection.Assembly]::LoadWithPartialName('System.Windows.Forms') | Out-Null; "
            "$f = New-Object System.Windows.Forms.FolderBrowserDialog; "
            "$f.Description = 'Select VCF Assessment Output Folder'; "
            "$f.ShowNewFolderButton = $true; "
            "if ($env:VCFR_INITIAL_DIR -and (Test-Path -LiteralPath $env:VCFR_INITIAL_DIR -PathType Container)) { "
            "$f.SelectedPath = $env:VCFR_INITIAL_DIR }; "
            "if ($f.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { Write-Output $f.SelectedPath }"
        )
        env = dict(os.environ)
        if safe_initial:
            env["VCFR_INITIAL_DIR"] = safe_initial
        else:
            env.pop("VCFR_INITIAL_DIR", None)
        ps_exe = _windows_system_exe(r"System32\WindowsPowerShell\v1.0\powershell.exe")
        if not os.path.isabs(ps_exe) or not os.path.isfile(ps_exe):
            return None
        try:
            _CREATE_NO_WINDOW = 0x08000000
            res = subprocess.run(
                [ps_exe, "-NoProfile", "-NonInteractive", "-Command", ps],
                capture_output=True,
                text=True,
                timeout=120,
                creationflags=_CREATE_NO_WINDOW,
                env=env,
            )
            if res.returncode == 0:
                chosen = res.stdout.strip()
                if chosen and os.path.isdir(chosen):
                    return os.path.abspath(chosen)
            return None
        except Exception:
            return None

    # Linux / other Unix desktop
    if shutil.which("zenity"):
        cmd = ["zenity", "--file-selection", "--directory", "--title=Select VCF Assessment Output Folder"]
        if safe_initial:
            cmd.extend(["--filename", safe_initial])
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
            if res.returncode == 0:
                chosen = res.stdout.strip()
                if chosen:
                    return os.path.abspath(os.path.expanduser(chosen))
            return None
        except Exception:
            return None

    if shutil.which("kdialog"):
        start_dir = safe_initial or os.path.expanduser("~")
        cmd = ["kdialog", "--getexistingdirectory", start_dir, "--title", "Select VCF Assessment Output Folder"]
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
            if res.returncode == 0:
                chosen = res.stdout.strip()
                if chosen:
                    return os.path.abspath(os.path.expanduser(chosen))
            return None
        except Exception:
            return None

    if shutil.which("yad"):
        cmd = ["yad", "--file", "--directory", "--title=Select VCF Assessment Output Folder"]
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
            if res.returncode == 0:
                chosen = res.stdout.strip()
                if chosen:
                    return os.path.abspath(os.path.expanduser(chosen))
            return None
        except Exception:
            return None

    return None


def _is_safe_desktop_folder(path: str) -> bool:
    """Validate that path is within the user home, cwd, temporary directory, or designated report output directory."""
    if not path or not isinstance(path, str):
        return False
    clean = path.strip()
    if not clean or _is_unc_path(clean) or _components_escape(clean):
        return False
    # Reject Windows drive-letter / backslash paths on POSIX to prevent relative path confusion
    if sys.platform != "win32" and ("\\" in clean or re.match(r"^[a-zA-Z]:", clean)):
        return False
    try:
        if _has_sensitive_component(clean):
            return False
        abs_p = os.path.normcase(os.path.realpath(os.path.abspath(os.path.expanduser(clean))))
        home_dir = os.path.normcase(os.path.realpath(os.path.abspath(os.path.expanduser("~"))))
        cwd_dir = os.path.normcase(os.path.realpath(os.path.abspath(os.getcwd())))
        default_out = os.path.normcase(os.path.realpath(os.path.abspath(os.path.expanduser(get_default_output_dir()))))
        temp_dir = os.path.normcase(os.path.realpath(os.path.abspath(tempfile.gettempdir())))

        # System root directories that must never be opened directly
        system_roots = {
            os.path.normcase(r)
            for r in ("/", "/root", "/bin", "/sbin", "/etc", "/usr", "/var", "/private", "C:\\", "C:\\Windows", "C:\\Windows\\System32")
        }
        if abs_p in system_roots or os.path.normcase(clean) in system_roots:
            return False

        return any(_within_directory(abs_p, safe_root) for safe_root in (home_dir, cwd_dir, default_out, temp_dir))
    except Exception:
        return False


def _resolve_safe_output_dir(
    raw_outdir: Optional[str],
    is_remote: bool,
    *,
    is_append: bool = False,
) -> Optional[str]:
    """Validate and normalize a web-supplied output directory (or append_outdir)."""
    from vcf_hci.logging_utils import normalize_output_dir

    default_root = os.path.realpath(os.path.abspath(os.path.expanduser(get_default_output_dir())))
    clean = str(raw_outdir or "").strip()
    if not clean:
        return None if is_append else default_root
    if _is_unc_path(clean) or _components_escape(clean) or _has_sensitive_component(clean):
        return None
    if sys.platform != "win32" and ("\\" in clean or re.match(r"^[A-Za-z]:", clean)):
        return None
    if is_remote:
        candidate = os.path.abspath(os.path.expanduser(clean))
        resolved = os.path.realpath(candidate)
        if not _within_directory(resolved, default_root):
            return None
        return resolved if is_append else normalize_output_dir(resolved)
    if not _is_safe_desktop_folder(clean):
        return None
    expanded = os.path.abspath(os.path.expanduser(clean))
    return expanded if is_append else normalize_output_dir(expanded)


def _components_escape(path: str) -> bool:
    """True when any slash-separated component is '..'."""
    return any(part == ".." for part in re.split(r"[\\/]", path))


def _within_directory(candidate: str, root: str) -> bool:
    cand = os.path.normcase(os.path.abspath(candidate))
    base = os.path.normcase(os.path.abspath(root))
    if cand == base:
        return True
    prefix = base if base.endswith(os.sep) else base + os.sep
    return cand.startswith(prefix)


def _resolve_desktop_open_path(folder_path: str, allowed_root: str) -> Optional[str]:
    """Return a real directory inside allowed_root, or None.

    Rejects '..', absolute paths outside allowed_root, and symlink escapes.
    Creates a missing directory only when the resolved path is allowed_root
    or a child of it.
    """
    if not isinstance(folder_path, str) or not isinstance(allowed_root, str):
        return None
    clean = folder_path.strip()
    root_text = allowed_root.strip()
    if not clean or not root_text:
        return None
    if _components_escape(clean) or _components_escape(root_text):
        return None
    if sys.platform != "win32" and ("\\" in clean or re.match(r"^[A-Za-z]:", clean)):
        return None

    root_real = os.path.realpath(os.path.abspath(os.path.expanduser(root_text)))
    raw = os.path.expanduser(clean)
    if os.path.isabs(raw):
        expanded = os.path.abspath(raw)
    else:
        expanded = os.path.abspath(os.path.join(root_real, raw))

    resolved = os.path.realpath(expanded)
    if not _within_directory(resolved, root_real):
        return None

    if os.path.isfile(resolved):
        resolved = os.path.realpath(os.path.dirname(resolved))
        if not _within_directory(resolved, root_real):
            return None

    if not os.path.isdir(resolved):
        same_root = os.path.normcase(resolved) == os.path.normcase(root_real)
        parent = os.path.dirname(resolved)
        if not same_root:
            if os.path.islink(parent) or not _within_directory(os.path.realpath(parent), root_real):
                return None
        try:
            os.makedirs(resolved, exist_ok=True)
        except OSError:
            return None
        resolved = os.path.realpath(resolved)
        if not _within_directory(resolved, root_real):
            return None

    if os.path.islink(resolved) or not os.path.isdir(resolved):
        return None
    final = os.path.realpath(resolved)
    if not _within_directory(final, root_real):
        return None
    return final


def _open_folder_in_desktop(folder_path: str, allowed_root: Optional[str] = None) -> bool:
    """
    Open a directory or file's parent directory in the native OS desktop file manager
    (Finder on macOS, Windows Explorer on Windows, xdg-open on Linux).

    folder_path must resolve inside allowed_root. When allowed_root is omitted,
    the anchor is the default scan output directory.
    """
    if not folder_path or not str(folder_path).strip():
        return False

    root = allowed_root if isinstance(allowed_root, str) and allowed_root.strip() else get_default_output_dir()
    target = _resolve_desktop_open_path(str(folder_path), root)
    if not target:
        logger.warning("Blocked attempt to open unsafe directory path: %s", folder_path)
        return False

    try:
        if sys.platform == "darwin" and shutil.which("open"):
            subprocess.run(["open", target], check=False, timeout=10)
            return True
        if sys.platform == "win32":
            _CREATE_NO_WINDOW = 0x08000000
            explorer_exe = _windows_system_exe("explorer.exe")
            if not os.path.isabs(explorer_exe) or not os.path.isfile(explorer_exe):
                return False
            subprocess.run(
                [explorer_exe, os.path.normpath(target)],
                check=False,
                timeout=10,
                creationflags=_CREATE_NO_WINDOW,
            )
            return True
        if shutil.which("xdg-open"):
            subprocess.run(["xdg-open", target], check=False, timeout=10)
            return True
    except Exception:
        return False
    return False
