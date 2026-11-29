"""Shared saved-instance selector; secrets are resolved only by the server."""

from vcf_hci.web.js._loader import load_static_js

JS_PLUGIN_CREDENTIALS = load_static_js("plugin_credentials.js")
