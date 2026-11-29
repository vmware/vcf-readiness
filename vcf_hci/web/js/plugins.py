"""Progressive VDT UI; file data stays out of persistence and query strings."""

import json

from vcf_hci.plugins.mtat.lifecycle import catalog_entry
from vcf_hci.plugins.vinv.lifecycle import catalog_entry as vinv_catalog_entry
from vcf_hci.web.js._loader import load_static_js
from vcf_hci.web.mtat_html import MTAT_INTRO

JS_PLUGINS = (
    load_static_js("plugins.js")
    .replace("__MTAT_INTRO__", json.dumps(MTAT_INTRO))
    .replace("__MTAT_DEFAULT_CATALOG__", json.dumps(catalog_entry(True)))
    .replace("__VINV_DEFAULT_CATALOG__", json.dumps(vinv_catalog_entry(True)))
)
