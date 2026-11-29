"""Always-on local Clarity icons and scanner density preferences."""
from vcf_hci.ui_clarity import APPEARANCE_JS, UI_ICONS_JS
from vcf_hci.web.js._loader import load_static_js

JS_CLARITY = APPEARANCE_JS + UI_ICONS_JS + load_static_js("clarity.js")
