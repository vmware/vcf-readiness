"""
VCF Readiness Tool — Documentation viewer HTML builder.
Renders packed DOCS_DATA into a Clarity-styled interactive documentation portal.
"""

import html
import json
import re
from typing import Dict

from vcf_hci.branding import FAVICON_DATA_URI, render_nav_brand
from vcf_hci.constants import TOOL_VERSION
from vcf_hci.ui_clarity import APPEARANCE_JS, UI_ICONS_JS, appearance_controls_html, replace_ui_icons
from vcf_hci.web.docs_css import DOCS_CSS
from vcf_hci.web.docs_js import DOCS_JS

try:
    from vcf_hci.web.docs_data import DOCS_DATA
except ImportError:
    DOCS_DATA: Dict[str, dict] = {}


def build_docs_html(initial_doc_id: str = "readme", tool_version: str = TOOL_VERSION) -> str:
    """Build a standalone, single-page documentation app with tab switching and search."""
    from vcf_hci.hcl.memory_tiering import namespace_preview_enabled
    docs = {key: value for key, value in DOCS_DATA.items()
            if key != 'nvme_namespace' or namespace_preview_enabled()}
    if not initial_doc_id or not re.match(r"^[a-zA-Z0-9_-]+$", str(initial_doc_id)) or initial_doc_id not in docs:
        initial_doc_id = "readme"

    safe_version = html.escape(str(tool_version))
    docs_json = json.dumps(docs, ensure_ascii=False).replace("</script", "<\\/script")
    initial_doc_id_json = json.dumps(initial_doc_id)

    return replace_ui_icons(f"""<!DOCTYPE html>
<html lang="en" cds-base-font="16" data-theme="dark" cds-theme="dark">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>VCF Readiness — Documentation &amp; Help</title>
  <link rel="icon" type="image/svg+xml" href="{FAVICON_DATA_URI}">
  <link rel="stylesheet" href="/assets/clarity.css">
  <style>
{DOCS_CSS}  </style>
</head>
<body>

<header class="nav-header">
  {render_nav_brand("Documentation &amp; Help")}
  <span class="nav-version">v{safe_version}</span>
  <a href="/" class="nav-btn">← Back to Scanner</a>
  {appearance_controls_html("docsDensity")}
</header>

<div class="docs-layout">

  <!-- Sidebar -->
  <aside class="docs-sidebar">
    <div class="sidebar-title">Documentation Index</div>
    <div id="sidebarList"></div>
  </aside>

  <!-- Main Content -->
  <main class="docs-main">
    <div class="docs-toolbar">
      <div class="search-input-wrap">
        <span class="search-icon">🔍</span>
        <input type="text" id="docSearch" class="docs-search" placeholder="Search in document or across all guides... (e.g. python, redfish)" autocomplete="off" spellcheck="false">
        <button type="button" id="searchClear" class="search-clear-btn" title="Clear search (Esc)">✕</button>
      </div>
      <div id="searchControls" class="search-controls">
        <span id="searchMatchCount" class="search-count">0 matches</span>
        <button type="button" id="searchPrevBtn" class="search-nav-btn" title="Previous match (Shift+Enter)">▲</button>
        <button type="button" id="searchNextBtn" class="search-nav-btn" title="Next match (Enter)">▼</button>
      </div>
    </div>

    <div id="tocBox" class="toc-box">
      <div class="toc-title">Table of Contents</div>
      <ul id="tocList" class="toc-list"></ul>
    </div>

    <article id="docContent" class="docs-content"></article>
  </main>

</div>

<script>
{APPEARANCE_JS}
{UI_ICONS_JS}
(function() {{
  "use strict";

  var DOCS_DATA = {docs_json};
  var currentDocId = {initial_doc_id_json};
{DOCS_JS}
  // Keep Clarity cds-theme and appearance controls synchronized with DOCS_JS theme state.
  var _docsRoot = document.documentElement;
  var _docsThemeBtn = document.getElementById('themeToggle');
  function _syncDocsClarityTheme() {{
    var isDark = _docsRoot.getAttribute('data-theme') === 'dark';
    if (isDark) _docsRoot.setAttribute('cds-theme', 'dark');
    else _docsRoot.removeAttribute('cds-theme');
    if (window.VCFAppearance && _docsThemeBtn) window.VCFAppearance.theme(_docsThemeBtn, isDark);
  }}
  _syncDocsClarityTheme();
  new MutationObserver(_syncDocsClarityTheme).observe(_docsRoot, {{ attributes: true, attributeFilter: ['data-theme'] }});
  var _docsDensity = document.getElementById('docsDensity');
  if (_docsDensity && window.VCFAppearance) {{
    var _d = 'comfortable';
    try {{ _d = localStorage.getItem('vcf-scanner-density') || _d; }} catch(e) {{}}
    if (['comfortable', 'compact'].indexOf(_d) < 0) _d = 'comfortable';
    function _setDocsDensity(val) {{
      _docsRoot.setAttribute('data-ui-density', val);
      window.VCFAppearance.density(_docsDensity, val);
      try {{ localStorage.setItem('vcf-scanner-density', val); }} catch(e) {{}}
    }}
    _setDocsDensity(_d);
    _docsDensity.addEventListener('click', function() {{
      _setDocsDensity(_docsDensity.value === 'compact' ? 'comfortable' : 'compact');
    }});
  }}
}})();
</script>
</body>
</html>""")
