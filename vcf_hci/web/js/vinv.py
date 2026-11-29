"""Experimental vSphere inventory page script. It calls only the vinv routes."""

from vcf_hci.web.js._loader import load_static_js

JS_VINV = load_static_js("vinv.js")
