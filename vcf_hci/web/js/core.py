"""
Core Web UI JavaScript: theme management, shutdown handler, DOM/network helpers,
session persistence, and profile management.
"""

from vcf_hci.web.js._loader import load_static_js

JS_CORE = load_static_js("core.js")
