"""Standard Redfish Secure Boot state and its report badge."""

from typing import Optional


def normalize_secure_boot_current(value: object) -> Optional[str]:
    """Return a recognized SecureBootCurrentBoot enum value."""
    return value if isinstance(value, str) and value in ("Enabled", "Disabled") else None


def secure_boot_badge(enabled: object, current_boot: object) -> str:
    """Render the next-boot setting and current-boot state from raw Redfish values."""
    current = normalize_secure_boot_current(current_boot)
    if enabled is None and current_boot is None:
        return "<span class='badge info'>ℹ️ Secure Boot: Not Exposed</span>"
    if enabled is True and current == "Enabled":
        return "<span class='badge success'>🟢 Secure Boot: Enabled &amp; Active</span>"
    if enabled is True and current_boot is None:
        return "<span class='badge success'>🟢 Secure Boot: Enabled for next boot, current boot unknown</span>"
    if enabled is True and current == "Disabled":
        return "<span class='badge warning'>🟡 Secure Boot: Inactive on current boot, enabled for next boot</span>"
    if enabled is False and current == "Enabled":
        return "<span class='badge warning'>🟡 Secure Boot: Active on current boot, disabled for next boot</span>"
    if enabled is False and current is not None:
        return "<span class='badge warning'>🟡 Secure Boot: Disabled</span>"
    next_setting = "enabled" if enabled is True else "disabled" if enabled is False else "unknown"
    current_state = {"Enabled": "Active", "Disabled": "Inactive"}.get(current or "", "Unknown")
    severity = "warning" if enabled is False else "info"
    return f"<span class='badge {severity}'>Secure Boot: {current_state} on current boot, {next_setting} for next boot</span>"
