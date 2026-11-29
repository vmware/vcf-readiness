"""
Fleet Actions & Export Web UI JavaScript: Report launchers, Excel/CSV/JSON exports,
host HTML pre-render, pagination controls, fleet library modal, and session teardown hooks.
"""

from vcf_hci.web.js._loader import load_static_js

JS_ACTIONS = load_static_js("actions.js")
