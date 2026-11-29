"""
Scan SSE & Assessment Web UI JavaScript: Server-Sent Events (SSE) listener,
host status cards, progress tracking, stage management, and scan trigger/cancellation.
"""

from vcf_hci.web.js._loader import load_static_js

JS_SCAN = load_static_js("scan.js")
