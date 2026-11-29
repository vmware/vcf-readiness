"""Experimental MTAT page script. It calls only the MTAT routes."""

from vcf_hci.web.js._loader import load_static_js
from vcf_hci.web.js.mtat_tco import JS_MTAT_TCO

JS_MTAT = load_static_js("mtat.js") + JS_MTAT_TCO
