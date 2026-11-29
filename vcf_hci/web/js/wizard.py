"""Unified scan wizard. Scope, credentials, discovery, then the existing collectors."""

from vcf_hci.web.js._loader import load_static_js

JS_WIZARD = load_static_js("wizard.js")
