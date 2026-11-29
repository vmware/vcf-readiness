"""
Clarity-token-aligned custom component CSS for the web UI.
"""

from vcf_hci.ui_clarity import CLARITY_UI_CSS, SCANNER_CLARITY_CSS
from vcf_hci.web.group_html import GROUP_CSS
from vcf_hci.web.summary_css import SUMMARY_CSS
from vcf_hci.web.workflow_ui import WORKFLOW_CSS

APP_CSS = """
    /* ── Clarity-token-aligned custom component CSS ───────────────── */

    /* Palette — light (Clarity @cds/core 5.7.0 token-backed with safe fallbacks) */
    :root {
      --vcf-bg:        var(--cds-alias-object-app-background, #f4f6f8);
      --vcf-card:      var(--cds-alias-object-container-background, #ffffff);
      --vcf-nav:       var(--cds-global-color-construction-900, #1b2a32);
      --vcf-nav-text:  var(--cds-global-color-construction-100, #e2eaf0);
      --vcf-text:      var(--cds-global-typography-color-400, #313131);
      --vcf-muted:     var(--cds-global-typography-color-300, #526777);
      --vcf-text-muted:var(--vcf-muted);
      --vcf-border:    var(--cds-alias-object-border-color, #cccccc);
      --vcf-primary:   var(--cds-alias-status-info, #0072a3);
      --vcf-primary-h: var(--cds-alias-status-info-shade, #005674);
      --vcf-success:   var(--cds-alias-status-success, #146c43);
      --vcf-warning:   var(--cds-alias-status-warning-dark, #805000);
      --vcf-danger:    var(--cds-alias-status-danger, #b4232d);
      --vcf-info:      var(--cds-alias-status-info, #0072a3);
      --vcf-radius:    var(--cds-alias-object-border-radius-100, 3px);
      --vcf-shadow:    var(--cds-alias-object-shadow-100, 0 1px 3px rgba(0,0,0,.15));
      --vcf-space-xs:  var(--cds-global-space-3, .25rem);
      --vcf-space-sm:  var(--cds-global-space-5, .5rem);
      --vcf-space-md:  var(--cds-global-space-7, 1rem);
      --vcf-space-lg:  var(--cds-global-space-9, 1.5rem);
      --vcf-input-bg:  var(--cds-alias-object-interaction-background, #ffffff);
      --vcf-select-bg: var(--cds-alias-object-interaction-background, #ffffff);
      --vcf-bg-subtle:   var(--cds-alias-object-container-background-tint, #f8f9fa);
      --vcf-bg-secondary:var(--cds-alias-object-container-background-shade, #f4f6f8);
      --vcf-pulse-shadow: rgba(0, 114, 163, 0.7);
      --vcf-pulse-shadow-fade: rgba(0, 114, 163, 0.25);
    }

    /* Palette — dark (Clarity @cds/core 5.7.0 token-backed with safe fallbacks) */
    [data-theme="dark"], [cds-theme="dark"] {
      --vcf-bg:        var(--cds-alias-object-app-background, #17242d);
      --vcf-card:      var(--cds-alias-object-container-background, #21333f);
      --vcf-nav:       var(--cds-global-color-construction-1000, #0a1218);
      --vcf-nav-text:  var(--cds-global-typography-color-300, #c5d5de);
      --vcf-text:      var(--cds-global-typography-color-400, #e5edf2);
      --vcf-muted:     var(--cds-global-typography-color-300, #b5c6d1);
      --vcf-text-muted:var(--vcf-muted);
      --vcf-border:    var(--cds-alias-object-border-color, #647b8a);
      --vcf-primary:   var(--cds-alias-status-info, #49afd9);
      --vcf-primary-h: var(--cds-global-typography-link-color-hover, #6dcfee);
      --vcf-success:   var(--cds-alias-status-success, #8be0b1);
      --vcf-warning:   var(--cds-alias-status-warning, #ffd17a);
      --vcf-danger:    var(--cds-alias-status-danger, #ffabb0);
      --vcf-info:      var(--cds-alias-status-info, #49afd9);
      --vcf-shadow:    var(--cds-alias-object-shadow-100, 0 1px 3px rgba(0,0,0,.5));
      --vcf-input-bg:  var(--cds-alias-object-interaction-background, #293f4c);
      --vcf-select-bg: var(--cds-alias-object-interaction-background, #293f4c);
      --vcf-bg-subtle:   var(--cds-alias-object-container-background-tint, #1b2c36);
      --vcf-bg-secondary:var(--cds-alias-object-container-background-shade, #293f4c);
      --vcf-pulse-shadow: rgba(73, 175, 217, 0.75);
      --vcf-pulse-shadow-fade: rgba(73, 175, 217, 0.25);
    }

    *, *::before, *::after { box-sizing: border-box; }

    body {
      margin: 0;
      font-family: var(--cds-global-typography-font-family, "CDS City", "Metropolis", "Avenir Next", "Helvetica Neue", Arial, sans-serif);
      font-size: 14px;
      line-height: 1.5;
      background: var(--vcf-bg);
      color: var(--vcf-text);
      transition: background .15s, color .15s;
    }

    /* ── Navigation header ───────────────────────────────────────────── */
    .nav-header {
      background: var(--vcf-nav);
      color: var(--vcf-nav-text);
      display: flex;
      align-items: center;
      padding: 0 1.25rem;
      height: 48px;
      box-shadow: 0 1px 4px rgba(0,0,0,.4);
      position: sticky;
      top: 0;
      z-index: 100;
      gap: .75rem;
    }
    .nav-brand { font-size: 1rem; font-weight: 600; letter-spacing: .01em; flex: 1; }
    .nav-version { font-size: .75rem; color: #8a9aa5; }
    .nav-update { font-size: .75rem; color: #a9ddf5; text-decoration: none; white-space: nowrap; padding: .15rem .4rem; border: 1px solid #678b9c; border-radius: var(--vcf-radius); }
    .nav-update:hover { color: #fff; text-decoration: underline; }
    .nav-update:focus-visible { outline: 2px solid #a9ddf5; outline-offset: 3px; }
    @media (max-width: 700px) {
      .nav-header { height: auto; min-height: 48px; flex-wrap: wrap; padding: .5rem .75rem; gap: .5rem; }
      .nav-header .nav-brand { flex-basis: 100%; }
    }
    .nav-btn {
      background: none;
      border: 1px solid rgba(255,255,255,.2);
      color: var(--vcf-nav-text);
      border-radius: var(--vcf-radius);
      padding: .25rem .6rem;
      font-size: .78rem;
      cursor: pointer;
      transition: background .12s;
    }
    .nav-btn:hover { background: rgba(255,255,255,.08); }

    /* Clarity-style secondary navigation, using local theme tokens. */
    .scanner-subnav {
      display: flex;
      flex-wrap: wrap;
      gap: 0 1.5rem;
      padding: 0 1.25rem;
      background: var(--vcf-card);
      border-bottom: 1px solid var(--vcf-border);
    }
    .scanner-subnav a {
      display: inline-flex;
      align-items: center;
      min-height: 48px;
      padding: .65rem .25rem;
      border-bottom: 3px solid transparent;
      color: var(--vcf-text);
      text-decoration: none;
      font-weight: 500;
    }
    .scanner-subnav a:hover { color: var(--vcf-primary); }
    .scanner-subnav a[aria-current="page"] {
      color: var(--vcf-primary);
      border-bottom-color: var(--vcf-primary);
    }
    .scanner-subnav a:focus-visible, .section-shortcut:focus-visible {
      outline: 2px solid var(--vcf-primary);
      outline-offset: -2px;
    }
    [data-app-section][hidden] { display: none !important; }
    .section-heading { font-size: 1.4rem; margin: 0 0 1rem; scroll-margin-top: 110px; }
    .section-shortcut { display: inline-block; color: var(--vcf-primary); margin: .5rem 0; }

    /* ── Layout ──────────────────────────────────────────────────────── */
    .main-wrap {
      max-width: 1100px;
      margin: 0 auto;
      padding: 1.5rem 1.25rem 3rem;
    }

    /* ── Cards ───────────────────────────────────────────────────────── */
    .card {
      background: var(--vcf-card);
      border: 1px solid var(--vcf-border);
      border-radius: var(--vcf-radius);
      box-shadow: var(--vcf-shadow);
      margin-bottom: 1rem;
    }
    .card-header {
      padding: .6rem 1rem;
      border-bottom: 1px solid var(--vcf-border);
      font-size: .78rem;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: .07em;
      color: var(--vcf-muted);
      display: flex;
      align-items: center;
      gap: .5rem;
    }
    .card-body { padding: 1rem; }
    .card-footer {
      padding: .6rem 1rem;
      border-top: 1px solid var(--vcf-border);
      display: flex;
      gap: .5rem;
      align-items: center;
      flex-wrap: wrap;
    }

    /* ── Two-column form grid ────────────────────────────────────────── */
    .form-grid {
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: .75rem 1.25rem;
    }
    .form-grid .span-2 { grid-column: 1 / -1; }
    @media (max-width: 640px) {
      .form-grid { grid-template-columns: 1fr; }
      .form-grid .span-2 { grid-column: 1; }
    }

    /* ── Form fields ─────────────────────────────────────────────────── */
    .clr-form-group { display: flex; flex-direction: column; gap: .25rem; }
    .clr-control-label {
      font-size: .78rem;
      font-weight: 600;
      color: var(--vcf-muted);
      text-transform: uppercase;
      letter-spacing: .05em;
    }
    .clr-input, .clr-select, .clr-textarea {
      width: 100%;
      padding: .42rem .65rem;
      border: 1px solid var(--vcf-border);
      border-radius: var(--vcf-radius);
      background: var(--vcf-input-bg);
      color: var(--vcf-text);
      font-size: .875rem;
      font-family: inherit;
      outline: none;
      transition: border-color .12s, box-shadow .12s;
    }
    .clr-input:focus, .clr-select:focus, .clr-textarea:focus {
      border-color: var(--vcf-primary);
      box-shadow: 0 0 0 2px rgba(0,114,163,.2);
    }
    .clr-input[readonly], .clr-textarea[readonly] {
      background: var(--vcf-bg-subtle);
      color: var(--vcf-text);
      cursor: default;
    }
    .clr-input::placeholder, .clr-textarea::placeholder {
      color: var(--vcf-muted);
      opacity: 0.75;
    }
    .clr-textarea { resize: vertical; min-height: 56px; }
    .clr-select { appearance: none; -webkit-appearance: none;
                   background-image: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='10' height='6'%3E%3Cpath d='M0 0l5 6 5-6z' fill='%23737373'/%3E%3C/svg%3E");
                   background-repeat: no-repeat;
                   background-position: right .6rem center;
                   padding-right: 2rem; }
    .clr-hint { font-size: .75rem; color: var(--vcf-muted); margin-top: .15rem; }

    /* Inline checkbox / radio */
    .clr-check-row { display: flex; align-items: center; gap: .5rem; padding: .2rem 0; }
    .clr-check-row input[type=checkbox],
    .clr-check-row input[type=radio] {
      width: 14px; height: 14px; accent-color: var(--vcf-primary); cursor: pointer; flex-shrink: 0;
    }
    .clr-check-row label { font-size: .875rem; cursor: pointer; }
    .clr-check-hint { font-size: .75rem; color: var(--vcf-muted); margin-left: 1.4rem; }
    #useVaultRow { cursor: pointer; }
    #useVaultChk:disabled { pointer-events: none; }

    /* Number spinbox */
    input[type=number].clr-input { -moz-appearance: textfield; }
    input[type=number].clr-input::-webkit-inner-spin-button,
    input[type=number].clr-input::-webkit-outer-spin-button { opacity: 1; }

    /* ── Buttons ─────────────────────────────────────────────────────── */
    .btn {
      display: inline-flex;
      align-items: center;
      gap: .35rem;
      padding: .42rem 1rem;
      border: 1px solid transparent;
      border-radius: var(--vcf-radius);
      font-size: .875rem;
      font-weight: 600;
      cursor: pointer;
      transition: background .12s, border-color .12s, color .12s;
      white-space: nowrap;
      text-decoration: none;
      font-family: inherit;
    }
    .btn:disabled { opacity: .45; cursor: not-allowed; }
    .btn-primary {
      background: var(--vcf-primary);
      border-color: var(--vcf-primary);
      color: #fff;
    }
    .btn-primary:hover:not(:disabled) { background: var(--vcf-primary-h); border-color: var(--vcf-primary-h); }
    .btn-outline {
      background: transparent;
      border-color: var(--vcf-primary);
      color: var(--vcf-primary);
    }
    .btn-outline:hover:not(:disabled) { background: rgba(0,114,163,.08); }
    .btn-flat {
      background: transparent;
      border-color: var(--vcf-border);
      color: var(--vcf-text);
    }
    .btn-flat:hover:not(:disabled) { background: var(--vcf-bg); }
    .btn-danger {
      background: var(--vcf-danger);
      border-color: var(--vcf-danger);
      color: #fff;
    }
    .btn-danger:hover:not(:disabled) { filter: brightness(.88); }
    .btn-success-solid {
      background: var(--vcf-success);
      border-color: var(--vcf-success);
      color: #fff;
    }
    .btn-success-solid:hover:not(:disabled) { filter: brightness(.9); }
    .btn-warning-solid {
      background: var(--vcf-warning, #805000);
      border-color: var(--vcf-warning, #805000);
      color: var(--cds-global-color-white, #ffffff);
      font-weight: 600;
    }
    .btn-warning-solid:hover:not(:disabled) { filter: brightness(.92); }
    [data-theme="dark"] .btn-warning-solid,
    [cds-theme="dark"] .btn-warning-solid {
      background: var(--vcf-warning, #ffd17a);
      border-color: var(--vcf-warning, #ffd17a);
      color: var(--cds-global-color-construction-1000, #17242d);
    }
    .oem-mode-badge {
      background: var(--vcf-primary-h, #005674);
      color: var(--cds-global-color-white, #ffffff);
      font-size: 0.75rem;
      padding: 0.2rem 0.5rem;
      border-radius: var(--vcf-radius);
      font-weight: 600;
    }
    [data-theme="dark"] .oem-mode-badge,
    [cds-theme="dark"] .oem-mode-badge {
      background: var(--cds-alias-status-info-tint, #0c3550);
      color: var(--cds-global-color-white, #ffffff);
      border: 1px solid var(--vcf-primary);
    }
    .crawl-warning-box {
      margin-left: var(--vcf-space-lg, 1.5rem);
      margin-top: 0.35rem;
      margin-bottom: 0.6rem;
      padding: 0.65rem 0.85rem;
      background: var(--vcf-bg-subtle);
      border: 1px solid var(--vcf-border);
      border-left: 4px solid var(--vcf-danger);
      border-radius: var(--vcf-radius);
      font-size: 0.8rem;
      line-height: 1.45;
      color: var(--vcf-text);
    }
    .crawl-warning-title {
      font-weight: 600;
      color: var(--vcf-danger);
      margin-bottom: 0.3rem;
    }
    .tls-verify-options {
      margin-left: var(--vcf-space-lg, 1.5rem);
      margin-top: 0.35rem;
      padding: var(--vcf-space-sm, 0.5rem);
      background: var(--vcf-bg-subtle);
      border: 1px solid var(--vcf-border);
      border-radius: var(--vcf-radius);
    }
    .results-page-label {
      display: inline-flex;
      align-items: center;
      gap: 0.35rem;
      color: var(--vcf-muted);
    }
    .results-page-select {
      padding: 2px 6px;
      border-radius: var(--vcf-radius);
      border: 1px solid var(--vcf-border);
      background: var(--vcf-card);
      color: var(--vcf-text);
      font-size: 0.85rem;
    }
    .failed-hosts-card {
      border-left: 3px solid var(--vcf-danger);
    }
    .active-scan-details-wrap {
      margin: 0.75rem 0;
      padding: 0.75rem;
      border: 1px solid var(--vcf-border);
      border-radius: var(--vcf-radius);
      background: var(--vcf-bg-subtle);
    }
    .btn-sm { padding: .25rem .65rem; font-size: .78rem; }
    .btn-run {
      padding: .7rem 2rem;
      font-size: 1rem;
      letter-spacing: .02em;
    }

    /* ── Badge / label chips ─────────────────────────────────────────── */
    .badge {
      display: inline-block;
      padding: .18rem .55rem;
      border-radius: 2px;
      font-size: .75rem;
      font-weight: 700;
      vertical-align: middle;
    }
    .badge-success { background: #dff0d2; color: var(--vcf-success); }
    .badge-warning  { background: #fef3e0; color: var(--vcf-warning); }
    .badge-danger   { background: #fae1de; color: var(--vcf-danger);  }
    .badge-info     { background: #ddf0f7; color: var(--vcf-info);    }
    .badge-secondary { background: #e2e8f0; color: #475569; }
    [data-theme="dark"] .badge-success { background: #2b4a10; color: #a3d64c; }
    [data-theme="dark"] .badge-warning  { background: #4a3200; color: #e8aa3a; }
    [data-theme="dark"] .badge-danger   { background: #4a1210; color: #f88; }
    [data-theme="dark"] .badge-info     { background: #0c3550; color: #49afd9; }
    [data-theme="dark"] .badge-secondary { background: #334155; color: #cbd5e1; }

    /* ── Alert banners ───────────────────────────────────────────────── */
    .alert {
      display: flex;
      align-items: flex-start;
      gap: .6rem;
      padding: .65rem .9rem;
      border-radius: var(--vcf-radius);
      font-size: .875rem;
      margin-bottom: .75rem;
      border-left: 3px solid transparent;
    }
    .alert-success { background: #dff0d2; border-color: var(--vcf-success); color: #2e6200; }
    .alert-warning  { background: #fef3e0; border-color: var(--vcf-warning); color: #7a4900; }
    .alert-danger   { background: #fae1de; border-color: var(--vcf-danger);  color: #7e1700; }
    .alert-info     { background: #ddf0f7; border-color: var(--vcf-info);    color: #004a68; }
    [data-theme="dark"] .alert-success { background: #2b4a10; color: #a3d64c; }
    [data-theme="dark"] .alert-warning  { background: #4a3200; color: #e8aa3a; }
    [data-theme="dark"] .alert-danger   { background: #4a1210; color: #f88; }
    [data-theme="dark"] .alert-info     { background: #0c3550; color: #49afd9; }

    /* ── Progress bar ────────────────────────────────────────────────── */
    .progress-track {
      height: 6px;
      background: var(--vcf-border);
      border-radius: 3px;
      overflow: hidden;
      margin: .4rem 0;
    }
    .progress-bar {
      height: 100%;
      background: var(--vcf-primary);
      border-radius: 3px;
      transition: width .3s ease;
      width: 0%;
    }
    .progress-label { font-size: .78rem; color: var(--vcf-muted); }

    /* ── Host discovery list ─────────────────────────────────────────── */
    .host-list {
      max-height: 160px;
      overflow-y: auto;
      border: 1px solid var(--vcf-border);
      border-radius: var(--vcf-radius);
      background: var(--vcf-input-bg);
    }
    .host-row {
      display: flex;
      align-items: center;
      gap: .5rem;
      padding: .3rem .65rem;
      border-bottom: 1px solid var(--vcf-border);
      font-size: .8rem;
    }
    .host-row:last-child { border-bottom: none; }
    .host-row input { flex-shrink: 0; accent-color: var(--vcf-primary); }
    .host-ip { font-family: monospace; font-size: .8rem; }
    .host-port { font-size: .72rem; color: var(--vcf-muted); }
    .host-status { margin-left: auto; }

    /* ── Certificate Trust Modal & Components ─────────────────────────── */
    .vcf-modal-backdrop {
      position: fixed;
      top: 0; left: 0; right: 0; bottom: 0;
      background: rgba(0, 0, 0, 0.7);
      display: flex;
      align-items: center;
      justify-content: center;
      z-index: 1000;
      padding: 1rem;
    }
    .vcf-modal-dialog {
      background: var(--vcf-card);
      border: 1px solid var(--vcf-border);
      border-radius: var(--vcf-radius);
      box-shadow: 0 8px 32px rgba(0,0,0,0.45);
      width: 100%;
      max-width: 950px;
      padding: 1.25rem;
      color: var(--vcf-text);
      display: flex;
      flex-direction: column;
      max-height: 85vh;
    }
    .vcf-modal-header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      border-bottom: 1px solid var(--vcf-border);
      padding-bottom: 0.75rem;
    }
    .vcf-modal-body {
      overflow-y: auto;
      padding: 1rem 0;
      flex: 1;
    }
    .vcf-modal-footer {
      display: flex;
      justify-content: space-between;
      align-items: center;
      border-top: 1px solid var(--vcf-border);
      padding-top: 0.75rem;
      flex-wrap: wrap;
      gap: 0.5rem;
    }
    .vcf-cert-table {
      width: 100%;
      border-collapse: collapse;
      font-size: 0.82rem;
    }
    .vcf-cert-table th, .vcf-cert-table td {
      padding: 0.4rem 0.5rem;
      border-bottom: 1px solid var(--vcf-border);
      text-align: left;
    }
    .vcf-thumbprint-code {
      font-family: monospace;
      font-size: 0.75rem;
      letter-spacing: 0.02em;
      word-break: break-all;
      background: var(--vcf-input-bg);
      padding: 2px 4px;
      border-radius: 2px;
      border: 1px solid var(--vcf-border);
      display: inline-block;
    }

    /* ── Missing BMC Password Modal Target Box ──────────────────────── */
    .missing-pwd-hosts-box {
      max-height: 140px;
      overflow-y: auto;
      background: var(--vcf-bg-subtle);
      border: 1px solid var(--vcf-border);
      border-radius: var(--vcf-radius);
      padding: 0.5rem 0.75rem;
      font-family: "SFMono-Regular", "Consolas", "Liberation Mono", monospace;
      font-size: 0.82rem;
      line-height: 1.5;
      color: var(--vcf-text);
    }
    .missing-pwd-host-item {
      display: flex;
      align-items: center;
      gap: 0.45rem;
      padding: 0.15rem 0;
      color: var(--vcf-text);
    }
    .missing-pwd-host-bullet {
      color: var(--vcf-warning);
      font-weight: bold;
      font-size: 0.85rem;
      line-height: 1;
      user-select: none;
    }
    .missing-pwd-host-ip {
      font-family: inherit;
      color: var(--vcf-text);
      letter-spacing: 0.02em;
    }

    /* ── BMC certificate pin gate ───────────────────────────────────── */
    .cert-pin-list {
      max-height: 240px;
      overflow-y: auto;
      margin-top: 0.75rem;
      background: var(--vcf-bg-subtle);
      border: 1px solid var(--vcf-border);
      border-radius: var(--vcf-radius);
    }
    .cert-pin-row {
      display: grid;
      grid-template-columns: 1.25rem minmax(7.5rem, 10rem) 1fr;
      gap: 0.15rem 0.55rem;
      align-items: center;
      padding: 0.5rem 0.7rem;
      border-bottom: 1px solid var(--vcf-border);
      cursor: pointer;
      font-size: 0.82rem;
    }
    .cert-pin-row:last-child { border-bottom: none; }
    .cert-pin-row input { grid-row: 1 / span 2; margin: 0; }
    .cert-pin-ip { font-family: monospace; font-weight: 600; }
    .cert-pin-meta { color: var(--vcf-text-muted); }
    .cert-pin-row .vcf-thumbprint-code { grid-column: 2 / span 2; grid-row: 2; }

    /* ── Active in-flight scans box ─────────────────────────────────── */
    .active-scans-box {
      background: var(--vcf-card, #f8fafc);
      border: 1px solid var(--vcf-border, #cbd5e1);
      border-radius: var(--vcf-radius, 6px);
      padding: .75rem 1rem;
      margin-top: .9rem;
      margin-bottom: .5rem;
    }
    .active-scans-header {
      display: flex;
      align-items: center;
      font-size: .85rem;
      font-weight: 600;
      margin-bottom: .5rem;
      padding-bottom: .4rem;
      border-bottom: 1px solid var(--vcf-border, #e2e8f0);
    }
    .active-scans-list {
      display: flex;
      flex-direction: column;
      gap: .5rem;
      max-height: 280px;
      overflow-y: auto;
    }
    .active-scan-row {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: .75rem;
      background: var(--vcf-bg, #ffffff);
      border: 1px solid var(--vcf-border, #cbd5e1);
      border-radius: 6px;
      padding: .45rem .75rem;
      font-size: .83rem;
      transition: background .15s ease, border-color .15s ease;
    }
    [data-theme="dark"] .active-scan-row {
      background: var(--vcf-input-bg, #1e293b);
    }
    .active-scan-row.slow-host {
      background: #fefce8;
      border-color: #fde047;
    }
    [data-theme="dark"] .active-scan-row.slow-host {
      background: #422006;
      border-color: #ca8a04;
    }
    .active-scan-info {
      display: flex;
      align-items: center;
      gap: .6rem;
      flex-wrap: wrap;
      min-width: 0;
    }
    .active-scan-actions {
      display: flex;
      align-items: center;
      gap: .6rem;
      flex-shrink: 0;
    }
    .active-spinner {
      display: inline-block;
      width: 14px;
      height: 14px;
      border: 2px solid var(--vcf-primary, #2563eb);
      border-top-color: transparent;
      border-radius: 50%;
      animation: spin .75s linear infinite;
      flex-shrink: 0;
    }
    .stage-pill {
      display: inline-flex;
      align-items: center;
      gap: .35rem;
      background: rgba(37, 99, 235, 0.08);
      color: var(--vcf-primary, #2563eb);
      border: 1px solid rgba(37, 99, 235, 0.2);
      padding: .15rem .55rem;
      border-radius: 12px;
      font-size: .75rem;
      font-weight: 500;
      white-space: nowrap;
    }
    [data-theme="dark"] .stage-pill {
      background: rgba(59, 130, 246, 0.15);
      color: #60a5fa;
      border-color: rgba(96, 165, 250, 0.3);
    }
    .pulse-dot {
      width: 6px;
      height: 6px;
      border-radius: 50%;
      background-color: var(--vcf-primary, #2563eb);
      display: inline-block;
      animation: pulse-ring 1.5s infinite ease-in-out;
    }
    @keyframes pulse-ring {
      0%, 100% { opacity: .3; transform: scale(.8); }
      50% { opacity: 1; transform: scale(1.2); }
    }
    .timer-badge {
      font-family: monospace;
      font-size: .78rem;
      font-weight: 600;
      color: var(--vcf-muted, #64748b);
      background: var(--vcf-card, #f1f5f9);
      padding: .2rem .5rem;
      border-radius: 4px;
      border: 1px solid var(--vcf-border, #cbd5e1);
      white-space: nowrap;
    }
    [data-theme="dark"] .timer-badge {
      background: rgba(255, 255, 255, 0.05);
    }
    .btn-skip {
      background: #dc2626;
      color: #ffffff;
      border: none;
      padding: .25rem .6rem;
      border-radius: 4px;
      font-size: .75rem;
      font-weight: 600;
      cursor: pointer;
      transition: background .15s ease;
    }
    .btn-skip:hover { background: #b91c1c; }
    .btn-skip:disabled { opacity: .5; cursor: not-allowed; }

    /* ── Log output ──────────────────────────────────────────────────── */
    .log-box {
      background: var(--vcf-nav);
      color: #a8c0cb;
      font-family: "SFMono-Regular", "Consolas", "Liberation Mono", monospace;
      font-size: .78rem;
      line-height: 1.5;
      padding: .75rem;
      border-radius: var(--vcf-radius);
      height: 180px;
      overflow-y: auto;
      white-space: pre-wrap;
      word-break: break-all;
    }
    .log-box .ok    { color: #6ea005; }
    .log-box .err   { color: #f54f47; }
    .log-box .warn  { color: #e59c00; }
    .log-box .lock  { color: #49afd9; }
    .log-box .retry { color: #49afd9; font-weight: 500; }
    .log-box .info  { color: #0079b8; font-weight: 500; }

    /* ── Results table ───────────────────────────────────────────────── */
    .results-table {
      width: 100%;
      border-collapse: collapse;
      font-size: .83rem;
    }
    .results-table th, .results-table td {
      padding: .45rem .75rem;
      text-align: left;
      border-bottom: 1px solid var(--vcf-border);
    }
    .results-table th {
      font-size: .75rem;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: .05em;
      color: var(--vcf-muted);
      background: var(--vcf-bg);
    }
    .results-table a { color: var(--vcf-primary); text-decoration: none; font-weight: 600; }
    .results-table a:hover { text-decoration: underline; }

    /* ── Vault table scroll container & sticky header ────────────────── */
    .vault-table-container {
      max-height: 280px;
      overflow-y: auto;
      overflow-x: auto;
      border: 1px solid var(--vcf-border);
      border-radius: 4px;
    }
    .vault-table-container thead th {
      position: sticky;
      top: 0;
      background: var(--vcf-bg);
      z-index: 2;
      box-shadow: 0 1px 0 var(--vcf-border);
    }
    .vault-entries-toggle {
      display: flex;
      align-items: center;
      cursor: pointer;
      user-select: none;
      padding: .4rem .6rem;
      background: var(--vcf-bg-subtle, #f8f9fa);
      border: 1px solid var(--vcf-border);
      border-radius: 4px;
      font-size: .83rem;
      margin-bottom: .5rem;
    }
    .vault-entries-toggle:hover {
      background: var(--vcf-bg);
    }

    /* ── Collapsible section ─────────────────────────────────────────── */
    .collapsible { display: none; }
    .collapsible.open { display: block; }

    /* ── Separator ───────────────────────────────────────────────────── */
    .vcf-sep { border: none; border-top: 1px solid var(--vcf-border); margin: 1rem 0; }

    /* ── Loading spinner ─────────────────────────────────────────────── */
    @keyframes spin { to { transform: rotate(360deg); } }
    .spinner {
      display: inline-block;
      width: 14px; height: 14px;
      border: 2px solid var(--vcf-border);
      border-top-color: var(--vcf-primary);
      border-radius: 50%;
      animation: spin .7s linear infinite;
      vertical-align: middle;
    }

    /* ── Pulse highlight animation for anchor navigation ─────────────── */
    @keyframes pulse-highlight {
      0% {
        box-shadow: 0 0 0 0 var(--vcf-pulse-shadow, rgba(0, 114, 163, 0.7));
        border-color: var(--vcf-primary, #0072a3);
      }
      50% {
        box-shadow: 0 0 0 8px var(--vcf-pulse-shadow-fade, rgba(0, 114, 163, 0.25));
        border-color: var(--vcf-primary, #0072a3);
      }
      100% {
        box-shadow: 0 0 0 0 transparent;
      }
    }
    .card.pulse-highlight,
    .pulse-highlight {
      animation: pulse-highlight 2s ease-out 2;
      border-color: var(--vcf-primary, #0072a3);
      outline: none;
    }

    /* ── Utility ─────────────────────────────────────────────────────── */
    .hidden { display: none !important; }
    .text-muted { color: var(--vcf-muted); }
    .text-sm { font-size: .78rem; }
    .text-xs { font-size: .72rem; }
    .fw-bold { font-weight: 600; }
    .mt-half { margin-top: .5rem; }
    .mb-3xs { margin-bottom: .2rem; }
    .flex { display: flex; }
    .flex-col { flex-direction: column; }
    .flex-wrap { flex-wrap: wrap; }
    .gap-xs { gap: .35rem; }
    .gap-sm { gap: .5rem; }
    .gap-md { gap: 1rem; }
    .gap-lg { gap: 1.5rem; }
    .gap-xl { gap: 2rem; }
    .items-center { align-items: center; }
    .items-start { align-items: flex-start; }

    .run-bar {
      position: sticky;
      bottom: 0;
      z-index: 30;
      background: var(--vcf-card);
      padding-top: .35rem;
      padding-bottom: .35rem;
    }
    .run-reason {
      display: block;
      font-size: .75rem;
      color: var(--vcf-muted);
      font-weight: 400;
      margin-top: .15rem;
    }
"""

APP_CSS += """
    [hidden] { display: none !important; }
    .sr-only { position: absolute; width: 1px; height: 1px; padding: 0; overflow: hidden; clip-path: inset(50%); white-space: nowrap; }
    .workflow { display: grid; grid-template-columns: 230px minmax(0, 1fr); border: 1px solid var(--vcf-border); background: var(--vcf-card); border-radius: var(--vcf-radius); }
    .workflow-steps { background: var(--vcf-bg-secondary); border-right: 1px solid var(--vcf-border); padding: 1rem 0; }
    .workflow-steps ol { list-style: none; margin: 0; padding: 0; }
    .workflow-steps button { display: block; width: 100%; padding: 1rem; text-align: left; color: var(--vcf-text); background: transparent; border: 0; border-left: 4px solid transparent; font: inherit; cursor: pointer; }
    .workflow-steps button:disabled { opacity: .6; cursor: default; }
    .workflow-steps .step-complete { border-left-color: var(--vcf-success); }
    .workflow-steps [aria-current="step"] { background: var(--vcf-input-bg); border-left-color: var(--vcf-primary); font-weight: 600; }
    .workflow-steps .step-error { border-left-color: var(--vcf-danger); }
    .workflow button:focus-visible, details summary:focus-visible, [role="button"]:focus-visible { outline: 2px solid var(--vcf-primary); outline-offset: -2px; }
    .workflow-content { min-width: 0; padding: 1.25rem; }
    .workflow-content h2 { font-size: 1.2rem; margin: .5rem 0 1rem; }
    .workflow-content .card { box-shadow: none; }
    #wizardClusterBlock .clr-select { max-width: min(100%, 32rem); }
    .workflow-footer, .library-footer { display: flex; flex-wrap: wrap; justify-content: flex-end; align-items: center; gap: .5rem; padding-top: 1.25rem; margin-top: 1rem; border-top: 1px solid var(--vcf-border); }
    .workflow-footer > :first-child, .library-footer > :first-child { margin-right: auto; }
    .workflow-review { display: grid; grid-template-columns: 150px minmax(0, 1fr); gap: .75rem 1rem; }
    .workflow-review dt { font-weight: 600; }
    .workflow-review dd { margin: 0; overflow-wrap: anywhere; }
    .hcl-help { margin-top: 1rem; padding: .75rem; background: var(--vcf-bg-secondary); border: 1px solid var(--vcf-border); }
    .hcl-help summary { cursor: pointer; color: var(--vcf-primary); font-weight: 600; }
    .hcl-help code { overflow-wrap: anywhere; white-space: normal; }
    .shared-results:has(> .hidden) { display: none; }
    #scan-library input { max-width: 100%; }
    #scan-library .vcf-cert-table { min-width: 620px; width: 100%; }
    @media (max-width: 700px) {
      .workflow { grid-template-columns: minmax(0, 1fr); }
      .workflow-steps { border-right: 0; border-bottom: 1px solid var(--vcf-border); }
      .workflow-steps button { padding: .65rem 1rem; }
      .workflow-content { padding: .75rem; }
      .workflow-review { grid-template-columns: minmax(0, 1fr); gap: .25rem; }
      .workflow-review dd { margin-bottom: .75rem; }
      .scanner-subnav { gap: 0 .75rem; }
    }
"""

APP_CSS += """
.skip-link { position: fixed; top: -100px; left: 1rem; z-index: 1000; padding: .75rem; background: var(--vcf-card); color: var(--vcf-primary); }
.skip-link:focus { top: .5rem; }
"""

APP_CSS += """
.library-output-label { display: block; margin-top: .75rem; }
.vcf-modal-dialog { max-height: calc(100dvh - 2rem); overflow-y: auto; }
"""

APP_CSS += """
.workflow-steps .step-error::after { content: " — needs attention"; }
.workflow-steps .step-complete:not(.step-error)::after { content: " ✓"; }
"""

APP_CSS += """
.main-wrap a:not(.btn) { color: var(--vcf-primary); }
.workflow-content h2 { scroll-margin-top: 110px; }
"""

APP_CSS += '\n    .badge-success,.badge-warning,.badge-danger,.badge-info,.badge-secondary,\n    [data-theme="dark"] .badge-success,[data-theme="dark"] .badge-warning,[data-theme="dark"] .badge-danger,[data-theme="dark"] .badge-info,[data-theme="dark"] .badge-secondary {\n      color:var(--vcf-text);background:var(--vcf-bg-secondary);border:1px solid var(--vcf-border);border-inline-start-width:3px;\n    }\n    .badge-success,[data-theme="dark"] .badge-success {border-inline-start-color:var(--vcf-success)}\n    .badge-warning,[data-theme="dark"] .badge-warning {border-inline-start-color:var(--vcf-warning)}\n    .badge-danger,[data-theme="dark"] .badge-danger {border-inline-start-color:var(--vcf-danger)}\n    .badge-info,[data-theme="dark"] .badge-info {border-inline-start-color:var(--vcf-info)}\n    .btn-success-solid {background:transparent;color:var(--vcf-primary);border-color:var(--vcf-primary)}\n'

APP_CSS += SUMMARY_CSS

APP_CSS += CLARITY_UI_CSS + SCANNER_CLARITY_CSS + WORKFLOW_CSS

APP_CSS += """
/* ── MTAT Phased Wizard & Qualification Reporting ────────────────── */
.mtat-workflow { min-width: 0; }
.mtat-stepper {
  border: 1px solid var(--vcf-border);
  border-radius: var(--vcf-radius);
  background: var(--vcf-bg-secondary);
  padding: 0;
  margin-bottom: .5rem;
}
.mtat-stepper ol {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  list-style: none;
  margin: 0;
  padding: 0;
}
.mtat-stepper li {
  min-width: 0;
  border-right: 1px solid var(--vcf-border);
}
.mtat-stepper li:last-child { border-right: 0; }
.mtat-stepper button {
  display: flex;
  align-items: center;
  justify-content: center;
  width: 100%;
  padding: .75rem 1rem;
  text-align: center;
  border: 0;
  border-top: 3px solid transparent;
  border-left: 0;
  background: transparent;
  color: var(--vcf-muted);
  font: inherit;
  font-weight: 500;
  cursor: pointer;
}
.mtat-stepper button[aria-current="step"] {
  background: var(--vcf-card);
  color: var(--vcf-text);
  border-top-color: var(--vcf-primary);
  border-left-color: transparent;
  font-weight: 600;
}
.mtat-stepper button.step-complete {
  color: var(--vcf-text);
}
.mtat-step-status {
  margin: .25rem 0 .75rem;
  font-size: .82rem;
}
.mtat-section-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: .5rem .75rem;
  margin-bottom: .75rem;
}
.mtat-section-header h2,
.mtat-section-header h3 {
  margin: 0;
}
.mtat-checklist-heading {
  font-size: .85rem;
  font-weight: 700;
  letter-spacing: .03em;
  text-transform: uppercase;
}
.mtat-inline-control {
  display: inline-flex;
  align-items: center;
  gap: .5rem;
  flex-wrap: wrap;
  min-width: 0;
}
.mtat-inline-control .clr-select {
  width: auto;
  min-width: 180px;
  max-width: 100%;
}
.mtat-workbook-section {
  padding: .75rem;
  border: 1px solid var(--vcf-border);
  border-radius: var(--vcf-radius);
  background: var(--vcf-bg-subtle);
}
.mtat-workbook-section h3 {
  margin: 0 0 .25rem;
  font-size: .95rem;
}
.mtat-scope-grid {
  align-items: start;
}
.mtat-scope-left,
.mtat-scope-right {
  min-width: 0;
}
.mtat-range-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: .5rem;
  flex-wrap: wrap;
  margin-bottom: .25rem;
}
.mtat-range-box {
  border: 1px solid var(--vcf-border);
  border-radius: var(--vcf-radius);
  background: var(--vcf-input-bg);
  padding: .5rem .75rem;
  display: flex;
  flex-direction: column;
  gap: .2rem;
}
.mtat-action-bar {
  display: flex;
  flex-wrap: wrap;
  gap: .5rem;
  align-items: center;
}
.mtat-analyze-btn {
  flex: 1 1 240px;
  justify-content: center;
  font-weight: 600;
}
.mtat-checklist-panel {
  border: 1px solid var(--vcf-border);
  border-radius: var(--vcf-radius);
  background: var(--vcf-bg-subtle);
  padding: .75rem 1rem;
  display: flex;
  flex-direction: column;
  gap: .6rem;
}
.mtat-checklist-row {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: .5rem 1rem;
  padding: .25rem 0;
  border-bottom: 1px solid var(--vcf-border);
}
.mtat-checklist-row:last-child { border-bottom: 0; }
.mtat-checklist-metric {
  font-weight: 600;
  min-width: 140px;
}
.mtat-checklist-target {
  color: var(--vcf-muted);
  font-variant-numeric: tabular-nums;
  min-width: 120px;
}
.mtat-checklist-value {
  font-weight: 700;
  font-variant-numeric: tabular-nums;
  min-width: 64px;
}
.mtat-checklist-note {
  color: var(--vcf-primary);
  font-weight: 600;
  font-size: .82rem;
  overflow-wrap: anywhere;
}
.mtat-matrix-table .mtat-cluster-cell {
  color: var(--vcf-primary);
  font-weight: 600;
  vertical-align: middle;
}
.mtat-kpi-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(min(18rem, 100%), 1fr));
  gap: .75rem;
}
.mtat-kpi-card {
  border: 1px solid var(--vcf-border);
  border-radius: var(--vcf-radius);
  background: var(--vcf-bg-subtle);
  padding: .75rem 1rem;
  min-width: 0;
}
.mtat-kpi-card h4 {
  margin: 0 0 .35rem;
  font-size: .82rem;
  color: var(--vcf-muted);
  text-transform: uppercase;
  letter-spacing: .04em;
}
.mtat-kpi-primary {
  font-size: 1.25rem;
  font-weight: 700;
  font-variant-numeric: tabular-nums;
  margin-bottom: .25rem;
}
.mtat-kpi-sub {
  font-size: .82rem;
  color: var(--vcf-muted);
  line-height: 1.45;
}
.mtat-tco {
  border-top: 1px solid var(--vcf-border);
  padding-top: 1rem;
}
.mtat-tco-range-row {
  display: flex;
  align-items: center;
  gap: .75rem;
}
.mtat-tco-range-row input[type=range] {
  flex: 1 1 auto;
  min-width: 0;
  accent-color: var(--vcf-primary);
}
.mtat-tco-range-row output {
  min-width: 3.5rem;
  font-weight: 700;
  font-variant-numeric: tabular-nums;
}
.mtat-tco-price-state {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: .5rem;
  margin-top: .3rem;
}
.mtat-tco-charts {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(min(40rem, 100%), 1fr));
  gap: .75rem;
}
.mtat-tco-figure {
  margin: 0;
  min-width: 0;
  border: 1px solid var(--vcf-border);
  border-radius: var(--vcf-radius);
  background: var(--vcf-bg-subtle);
  padding: .75rem;
}
.mtat-tco-figure figcaption {
  font-size: .82rem;
  font-weight: 600;
  color: var(--vcf-muted);
  text-transform: uppercase;
  letter-spacing: .04em;
  margin-bottom: .4rem;
}
.mtat-tco-chart-scroll { overflow-x: auto; }
.mtat-tco-chart-wrap { position: relative; min-width: 30rem; }
.mtat-tco-chart { display: block; width: 100%; height: auto; }
.mtat-tco-chart text { font-family: inherit; }
.mtat-tco-axis { font-size: 13px; fill: var(--vcf-muted); }
.mtat-tco-axis.mtat-tco-good { fill: var(--vcf-success); font-weight: 600; }
.mtat-tco-axis-title { font-size: 13px; fill: var(--vcf-muted); font-weight: 600; }
.mtat-tco-value { font-size: 14px; fill: var(--vcf-text); font-weight: 700; }
.mtat-tco-grid { stroke: var(--vcf-border); stroke-width: 1; stroke-dasharray: 3 3; }
.mtat-tco-marker { stroke: var(--vcf-text); stroke-width: 1.5; stroke-dasharray: 4 3; opacity: .6; }
.mtat-tco-hover { stroke: var(--vcf-muted); stroke-width: 1; }
.mtat-tco-overlay { fill: transparent; cursor: crosshair; }
.mtat-tco-line { fill: none; stroke-width: 2; stroke-linejoin: round; }
.mtat-tco-line-selected { stroke-width: 3.5; }
.mtat-tco-dot { stroke: var(--vcf-card); stroke-width: 1.5; }
.mtat-tco-line.mtat-tco-r0 { stroke: var(--vcf-muted); }
.mtat-tco-line.mtat-tco-r25 { stroke: var(--vcf-success); }
.mtat-tco-line.mtat-tco-r50 { stroke: var(--vcf-primary); }
.mtat-tco-line.mtat-tco-r100 { stroke: var(--vcf-warning); }
.mtat-tco-dot.mtat-tco-r0, .mtat-tco-swatch.mtat-tco-r0 { fill: var(--vcf-muted); background: var(--vcf-muted); }
.mtat-tco-dot.mtat-tco-r25, .mtat-tco-swatch.mtat-tco-r25 { fill: var(--vcf-success); background: var(--vcf-success); }
.mtat-tco-dot.mtat-tco-r50, .mtat-tco-swatch.mtat-tco-r50 { fill: var(--vcf-primary); background: var(--vcf-primary); }
.mtat-tco-dot.mtat-tco-r100, .mtat-tco-swatch.mtat-tco-r100 { fill: var(--vcf-warning); background: var(--vcf-warning); }
rect.mtat-tco-dram { fill: var(--vcf-primary); }
rect.mtat-tco-nvme { fill: var(--vcf-success); }
.mtat-tco-swatch.mtat-tco-dram { background: var(--vcf-primary); }
.mtat-tco-swatch.mtat-tco-nvme { background: var(--vcf-success); }
.mtat-tco-bar[role="button"] { cursor: pointer; }
.mtat-tco-bar[role="button"]:focus { outline: none; }
.mtat-tco-bar[role="button"]:focus-visible rect,
.mtat-tco-bar.mtat-tco-selected rect { stroke: var(--vcf-text); stroke-width: 2; }
.mtat-tco-legend {
  display: flex;
  flex-wrap: wrap;
  gap: .35rem 1rem;
  list-style: none;
  margin: .4rem 0 0;
  padding: 0;
  font-size: .8rem;
  color: var(--vcf-muted);
}
.mtat-tco-swatch {
  display: inline-block;
  width: .75rem;
  height: .75rem;
  border-radius: 2px;
  margin-right: .35rem;
  vertical-align: -1px;
}
.mtat-tco-tooltip {
  position: absolute;
  z-index: 2;
  pointer-events: none;
  padding: .45rem .6rem;
  font-size: .78rem;
  line-height: 1.5;
  white-space: nowrap;
  color: var(--vcf-text);
  background: var(--vcf-card);
  border: 1px solid var(--vcf-border);
  border-radius: var(--vcf-radius);
  box-shadow: var(--vcf-shadow);
  font-variant-numeric: tabular-nums;
}
#mtatTcoTable .mtat-tco-row-selected td { background: var(--vcf-bg-secondary); font-weight: 600; }
@media (max-width: 700px) {
  .mtat-stepper ol { grid-template-columns: minmax(0, 1fr); }
  .mtat-stepper li { border-right: 0; border-bottom: 1px solid var(--vcf-border); }
  .mtat-stepper li:last-child { border-bottom: 0; }
  .mtat-stepper button { justify-content: flex-start; text-align: left; border-top: 0; border-left: 3px solid transparent; }
  .mtat-stepper button[aria-current="step"] { border-top-color: transparent; border-left-color: var(--vcf-primary); }
  .mtat-analyze-btn { flex-basis: 100%; }
}
"""

APP_CSS += GROUP_CSS
