
  // ── CSRF token injection for all mutating same-origin fetch() calls ───────
  (function() {
    var meta = document.querySelector('meta[name="vcfr-csrf"]');
    var csrfToken = meta ? (meta.getAttribute('content') || '') : '';
    if (!csrfToken || typeof window.fetch !== 'function') return;
    var origFetch = window.fetch.bind(window);
    window.fetch = function(input, init) {
      var opts = init ? Object.assign({}, init) : {};
      var method = String(opts.method || (input && typeof input === 'object' && input.method) || 'GET').toUpperCase();
      if (method === 'POST' || method === 'PUT' || method === 'DELETE' || method === 'PATCH') {
        var hdrs = new Headers(opts.headers || (input && typeof input === 'object' && input.headers) || undefined);
        if (!hdrs.has('X-VCFR-CSRF')) hdrs.set('X-VCFR-CSRF', csrfToken);
        opts.headers = hdrs;
      }
      return origFetch(input, opts);
    };
  })();

  function esc(s) {
    if (!s) return '';
    return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  }

  // ── Theme toggle ──────────────────────────────────────────────────────────
  var root     = document.documentElement;
  var themeBtn = document.getElementById('themeToggle');
  var savedTheme = (function() {
    try { return localStorage.getItem('vcf-theme'); } catch(e) { return null; }
  })();
  var currentTheme = ['dark','light'].indexOf(savedTheme) >= 0 ? savedTheme : 'dark';

  function applyTheme(t) {
    root.setAttribute('data-theme', t);
    if (t === 'dark') root.setAttribute('cds-theme','dark'); else root.removeAttribute('cds-theme');
    window.VCFAppearance.theme(themeBtn,t==='dark');
    try { localStorage.setItem('vcf-theme', t); } catch(e) {}
    currentTheme = t;
  }
  applyTheme(currentTheme);
  themeBtn.addEventListener('click', function() {
    applyTheme(currentTheme === 'dark' ? 'light' : 'dark');
  });

  window.addEventListener('storage',function(event) { if (event.key === 'vcf-theme' && ['dark','light'].indexOf(event.newValue) >= 0) applyTheme(event.newValue); });

  // ── Quit ──────────────────────────────────────────────────────────────────
  document.getElementById('shutdownBtn').addEventListener('click', function() {
    if (!confirm('Quit the VCF Readiness tool?')) return;
    fetch('/api/shutdown', {method:'POST', credentials: 'same-origin'}).catch(function(){});
    document.body.innerHTML = '<div style="text-align:center;padding:4rem;font-size:1.1rem">✔ Shutdown signal sent — you can close this tab.</div>';
  });

  // ── Helpers ───────────────────────────────────────────────────────────────
  function show(el) { if(el) el.classList.remove('hidden'); }
  function hide(el) { if(el) el.classList.add('hidden'); }
  function toggle(el, cond) { cond ? show(el) : hide(el); }

  document.querySelector('.skip-link').addEventListener('click', function(event) {
    event.preventDefault();
    document.getElementById('mainContent').focus();
  });

  // Section links retain form nodes and active scan connections.
  function activeAppSection() {
    var name = window.location.hash.slice(1);
    var section = document.getElementById(name);
    return section && section.hasAttribute('data-app-section') ? name : 'scan-wizard';
  }

  function showAppSection(focusHeading) {
    var name = activeAppSection();
    var section = document.getElementById(name);
    if (typeof syncWizardLayout === 'function') syncWizardLayout(name);
    document.querySelectorAll('[data-app-section]').forEach(function(panel) {
      panel.hidden = panel !== section;
    });
    document.querySelectorAll('[data-section-link]').forEach(function(link) {
      if (link.dataset.sectionLink === name || (link.dataset.sectionLink === 'plugins' && (name === 'mtat-experimental' || name === 'vinv-experimental' || name === 'vdt-plugin'))) link.setAttribute('aria-current', 'page');
      else link.removeAttribute('aria-current');
    });
    if (name === 'credential-vault' && typeof _vaultState !== 'undefined') refreshVaultStatus();
    if (name === 'scan-library' && typeof _discoveredScans !== 'undefined') discoverFleetScans();
    if (focusHeading) section.querySelector('h1').focus({preventScroll: true});
  }
  window.addEventListener('hashchange', function() { showAppSection(true); });
  showAppSection(false);

  // ── Anchor Navigation & Pulse Highlight ───────────────────────────────────
  function highlightAnchor(element) {
    if (!element) return;
    setTimeout(function() {
      var el = element;
      if (el.offsetParent === null) {
        var fallback = document.getElementById('vaultToggle');
        if (fallback && fallback.offsetParent !== null) {
          el = fallback;
        }
      }
      el.scrollIntoView({ behavior: 'smooth', block: 'center' });
      try {
        el.focus({ preventScroll: true });
      } catch (e) {
        try { el.focus(); } catch (e2) {}
      }
      el.classList.remove('pulse-highlight');
      void el.offsetWidth;
      el.classList.add('pulse-highlight');
      setTimeout(function() {
        el.classList.remove('pulse-highlight');
      }, 4500);
    }, 50);
  }

  function openAndHighlightVault(targetInputId) {
    window.location.hash = 'credential-vault';
    showAppSection(false);
    var targetEl = null;
    if (targetInputId) {
      targetEl = document.getElementById(targetInputId);
    }
    if (!targetEl) {
      if (typeof _vaultState !== 'undefined') {
        if (_vaultState.exists && !_vaultState.unlocked) {
          targetEl = document.getElementById('vaultUnlockPass');
        } else if (!_vaultState.exists) {
          targetEl = document.getElementById('vaultNewPass1');
        } else if (_vaultState.unlocked) {
          targetEl = document.getElementById('jumpId') || document.getElementById('vaultAddTarget');
        }
      }
    }
    if (!targetEl) targetEl = document.getElementById('vaultToggle');
    if (targetEl) highlightAnchor(targetEl);
  }

  function _handleFetchResponse(r) {
    return r.json().catch(function() { return null; }).then(function(data) {
      if (!r.ok) {
        var msg = (data && data.error) ? data.error : ('HTTP ' + r.status + ' ' + r.statusText);
        var err = new Error(msg);
        err.status = r.status;
        err.data = data;
        throw err;
      }
      return data || {};
    });
  }

  function post(url, body) {
    var headers = {'Content-Type': 'application/json'};
    return fetch(url, {
      method: 'POST',
      headers: headers,
      credentials: 'same-origin',
      body: JSON.stringify(body)
    }).then(_handleFetchResponse);
  }
  function get(url) {
    return fetch(url, {credentials: 'same-origin'}).then(_handleFetchResponse);
  }
  function del(url) {
    return fetch(url, {
      method: 'DELETE',
      credentials: 'same-origin'
    }).then(_handleFetchResponse);
  }

  // Execution-specific outer host concurrency; SSH transport latency is not BMC latency.
  var scanConcurrencyMode = 'local';
  var scanConcurrencyChoices = {local:{value:12, source:'default'}, remote:{value:16, source:'default'}};
  var scanDirectLatency = null;
  function scanExecutionMode() { return document.getElementById('execRemote').checked ? 'remote' : 'local'; }
  function boundedHostConcurrency(value) {
    if (typeof value !== 'number' && typeof value !== 'string') return null;
    var number = Number(value);
    return Number.isInteger(number) && number >= 1 && number <= 32 ? number : null;
  }
  function syncScanConcurrency() {
    var mode = scanExecutionMode(), input = document.getElementById('threadsInput');
    if (mode !== scanConcurrencyMode) {
      var previous = boundedHostConcurrency(input.value);
      if (previous !== null) scanConcurrencyChoices[scanConcurrencyMode].value = previous;
      scanConcurrencyMode = mode;
    }
    var choice = scanConcurrencyChoices[mode];
    input.value = choice.value;
    var remote = mode === 'remote';
    document.getElementById('threadsLabel').textContent = remote ? 'Concurrent BMC hosts per jump host' : 'Concurrent BMC hosts';
    var reason = {manual:'Your manual setting. ', profile:'Loaded from a scan profile. ', saved:'Restored from your saved setting. ', legacy:'Restored from the previous session for direct scans. ', latency:'Adjusted for high BMC latency measured from this computer. ', retry:'Gentle retry setting. ', default:'Recommended starting point. '}[choice.source] || '';
    document.getElementById('threadsHint').textContent = reason + (remote ?
      'Start with 16 simultaneous BMC host assessments per jump host (adjustable 1–32). Your VPN to the jump host does not set this count. Each worker adapts to its own BMC latency and CPU/memory pressure.' :
      'Simultaneous BMC host assessments from this computer (1–32): usually 12 on a LAN, 6 when direct BMC latency is high.');
    document.getElementById('threadsScopeHint').textContent = 'This controls hardware host scans, not individual HTTPS connections or vCenter Inventory/MTAT collections. Inventory and MTAT use separate collection scheduling.';
    var warning = document.getElementById('vpnWarning');
    if (warning) toggle(warning, !remote && !!scanDirectLatency);
  }
  function setScanConcurrency(value, source) {
    syncScanConcurrency();
    var number = boundedHostConcurrency(value);
    if (number === null) return;
    scanConcurrencyChoices[scanConcurrencyMode] = {value:number, source:source};
    syncScanConcurrency();
  }
  function applyDiscoveryConcurrency(highLatency, average, targets) {
    // Ignore stale discovery responses after the target field changes.
    if (targets !== document.getElementById('rangeInput').value.trim()) return;
    scanDirectLatency = highLatency ? {average:average || 0} : null;
    var local = scanConcurrencyChoices.local;
    if (['default','latency','legacy'].indexOf(local.source) >= 0) {
      scanConcurrencyChoices.local = {value:highLatency ? 6 : (local.source === 'latency' ? 12 : local.value), source:highLatency ? 'latency' : local.source === 'latency' ? 'default' : local.source};
    }
    document.getElementById('vpnLatency').textContent = average || '0';
    syncScanConcurrency();
  }
  function restoreScanConcurrency(session) {
    var preferences = session.host_concurrency;
    if (preferences && typeof preferences === 'object') {
      ['local','remote'].forEach(function(mode) {
        if (['manual','profile','retry'].indexOf(scanConcurrencyChoices[mode].source) >= 0) return;
        var record = preferences[mode], value = record && boundedHostConcurrency(record.value);
        if (value !== null && value !== undefined && record) scanConcurrencyChoices[mode] = {value:value, source:['manual','profile','saved','legacy','latency','retry','default'].indexOf(record.source) >= 0 ? record.source : 'saved'};
      });
    } else if (boundedHostConcurrency(session.threads) !== null && ['manual','profile','retry'].indexOf(scanConcurrencyChoices.local.source) < 0) {
      // Legacy sessions did not identify execution mode: never apply their VPN value to a jump host.
      scanConcurrencyChoices.local = {value:Number(session.threads), source:'legacy'};
    }
    syncScanConcurrency();
  }
  document.getElementById('threadsInput').addEventListener('input',function(event) {
    if (!event.isTrusted) return;
    var value = boundedHostConcurrency(this.value);
    if (value !== null) scanConcurrencyChoices[scanExecutionMode()] = {value:value, source:'manual'};
    // Keep partial/invalid edits intact for the existing change/validation handling.
  });
  document.getElementById('threadsInput').addEventListener('change',function(event) {
    if (event.isTrusted) setScanConcurrency(Math.max(1, Math.min(32, parseInt(this.value, 10) || 12)), 'manual');
  });
  document.getElementById('threadsResetBtn').addEventListener('click',function() {
    setScanConcurrency(scanExecutionMode() === 'remote' ? 16 : scanDirectLatency ? 6 : 12, scanExecutionMode() === 'local' && scanDirectLatency ? 'latency' : 'default');
  });
  syncScanConcurrency();

  // ── Session save/restore ──────────────────────────────────────────────────
  function saveSession() {
    var chosenProfile = (document.querySelector('input[name=scanProfile]:checked') || {}).value || 'readiness-full';
    post('/api/session', {
      range:           document.getElementById('rangeInput').value,
      username:        document.getElementById('usernameInput').value,
      output_dir:      document.getElementById('outdirInput').value,
      threads:         document.getElementById('threadsInput').value,
      host_concurrency: scanConcurrencyChoices,
      profile:         chosenProfile,
      mode:            chosenProfile === 'inventory-lite' ? 'quick' : 'full',
      combined_report: document.getElementById('combinedChk').checked,
      debug_log:       document.getElementById('debugChk').checked,
      save_json:       document.getElementById('saveJsonChk').checked,
      include_raw:     document.getElementById('includeRawChk').checked,
      crawl_endpoints: document.getElementById('crawlEndpointsChk') ? document.getElementById('crawlEndpointsChk').checked : false,
      lean:            chosenProfile === 'readiness-lean' || chosenProfile === 'inventory-lite',
      obfuscate:       document.getElementById('obfuscateChk').checked,
      export_sheets:   document.getElementById('exportSpreadsheetChk') ? document.getElementById('exportSpreadsheetChk').checked : true,
      allow_partial:   document.getElementById('allowPartialChk').checked,
      auto_retry:      document.getElementById('autoRetryChk') ? document.getElementById('autoRetryChk').checked : true,
      extend_timeout:  document.getElementById('extendTimeoutChk').checked,
      host_timeout_min: parseInt(document.getElementById('timeoutMinutesInput').value, 10) || 10,
      ignore_tls:      document.getElementById('ignoreTlsChk') ? document.getElementById('ignoreTlsChk').checked : true,
      tls_mode:        (document.querySelector('input[name=tlsMode]:checked') || {}).value || 'system',
      ca_bundle:       document.getElementById('caBundleInput') ? document.getElementById('caBundleInput').value : '',
      dns_lookup:      document.getElementById('dnsLookupChk') ? document.getElementById('dnsLookupChk').checked : false,
      restrict_private: document.getElementById('restrictPrivateChk') ? document.getElementById('restrictPrivateChk').checked : false,
      enable_dash:     document.getElementById('enableDashChk') ? document.getElementById('enableDashChk').checked : false,
      pinned_thumbprints: _pinnedThumbprints,
      dark_mode:       currentTheme === 'dark',
    });
  }
  document.getElementById('outdirInput').addEventListener('input', function() {
    this.dataset.customized = 'true';
  });

  var browseBtn = document.getElementById('browseOutdirBtn');
  if (browseBtn) {
    browseBtn.addEventListener('click', function() {
      var curDir = document.getElementById('outdirInput').value.trim();
      var btn = this;
      btn.disabled = true;
      post('/api/browse-folder', {initial_dir: curDir}).then(function(res) {
        btn.disabled = false;
        if (res && res.ok && res.path) {
          var inp = document.getElementById('outdirInput');
          inp.value = res.path;
          inp.dataset.customized = 'true';
          saveSession();
        }
      }).catch(function() {
        btn.disabled = false;
      });
    });
  }

  function estimateHostCount(rawStr) {
    if (!rawStr) return 0;
    var parts = rawStr.split(/[,\s]+/).filter(Boolean);
    var total = 0;
    parts.forEach(function(part) {
      if (part.indexOf('-') !== -1) {
        var dashParts = part.split('-');
        if (dashParts.length === 2) {
          var startIp = dashParts[0].trim();
          var endStr = dashParts[1].trim();
          var startOctets = startIp.split('.');
          if (startOctets.length === 4) {
            var startNum = parseInt(startOctets[3], 10);
            var endNum = parseInt(endStr.indexOf('.') !== -1 ? endStr.split('.')[3] : endStr, 10);
            if (!isNaN(startNum) && !isNaN(endNum) && endNum >= startNum) {
              total += (endNum - startNum + 1);
              return;
            }
          }
        }
      }
      if (part.indexOf('/') !== -1) {
        var cidrParts = part.split('/');
        if (cidrParts.length === 2) {
          var mask = parseInt(cidrParts[1], 10);
          if (!isNaN(mask) && mask >= 0 && mask <= 32) {
            total += Math.pow(2, 32 - mask);
            return;
          }
        }
      }
      total += 1;
    });
    return total;
  }

  function getHostCount() {
    var checkedHosts = Array.from(document.querySelectorAll('.host-chk:checked'));
    if (checkedHosts.length) {
      return checkedHosts.length;
    }
    var raw = document.getElementById('rangeInput').value.trim();
    return estimateHostCount(raw);
  }

  function updateCombinedGate() {
    var count = getHostCount();
    var chk = document.getElementById('combinedChk');
    var note = document.getElementById('combinedNote');
    if (!chk) return;
    chk.disabled = false;
    if (count > 64) {
      if (note) {
        note.textContent = 'Large fleet (' + count + ' hosts): Fleet Hub will be generated as a sidecar pack with lazy on-demand host frames (no 256-host limit). fleet_summary.html is also generated. For multiple independent scans, use Open Fleet Library to assemble.';
        note.style.display = 'block';
      }
    } else {
      if (note) note.style.display = 'none';
    }
  }

  function updateFleetNotice() {
    var count = getHostCount();
    var notice = document.getElementById('fleetNotice');
    var label = document.getElementById('fleetCountLabel');
    if (notice) {
      if (count >= 100) {
        if (label) label.textContent = count + ' hosts';
        show(notice);
      } else {
        hide(notice);
      }
    }
  }

  function updateHostGates() {
    updateCombinedGate();
    updateFleetNotice();
  }

  document.getElementById('rangeInput').addEventListener('input', updateHostGates);

  function restoreSession(s) {
    if (!s) return;
    if (s.range)       document.getElementById('rangeInput').value    = s.range;
    if (s.username)    document.getElementById('usernameInput').value = s.username;
    if (s.output_dir)  {
      var inp = document.getElementById('outdirInput');
      inp.value = s.output_dir;
      inp.dataset.customized = 'true';
    }
    restoreScanConcurrency(s);
    if (s.profile) {
      var pRadio = document.querySelector('input[name=scanProfile][value="'+s.profile+'"]');
      if (pRadio) pRadio.checked = true;
    } else if (s.lean) {
      var pLean = document.getElementById('profLean');
      if (pLean) pLean.checked = true;
    } else if (s.mode === 'quick') {
      var pLite = document.getElementById('profLite');
      if (pLite) pLite.checked = true;
    } else if (s.mode === 'full') {
      var pFull = document.getElementById('profFull');
      if (pFull) pFull.checked = true;
    }
    if (s.oem_mode) {
      var pFull = document.getElementById('profFull');
      if (pFull) pFull.checked = true;
      if (document.getElementById('crawlEndpointsChk')) document.getElementById('crawlEndpointsChk').checked = true;
      document.getElementById('includeRawChk').checked = true;
      document.getElementById('saveJsonChk').checked = true;
      document.getElementById('allowPartialChk').checked = true;
      document.getElementById('extendTimeoutChk').checked = true;
      document.getElementById('timeoutMinutesInput').value = 15;
    } else if ('crawl_endpoints' in s && document.getElementById('crawlEndpointsChk')) {
      document.getElementById('crawlEndpointsChk').checked = !!s.crawl_endpoints;
    }
    updateCrawlWarningVisibility();
    function setChecked(id, val) {
      var el = document.getElementById(id);
      if (el) el.checked = !!val;
    }
    function setValue(id, val) {
      var el = document.getElementById(id);
      if (el) el.value = val;
    }
    if ('combined_report' in s && !s.oem_mode) setChecked('combinedChk', s.combined_report);
    if ('debug_log' in s && !s.oem_mode)       setChecked('debugChk', s.debug_log);
    if ('save_json' in s && !s.oem_mode)       setChecked('saveJsonChk', s.save_json);
    if ('include_raw' in s && !s.oem_mode)     setChecked('includeRawChk', s.include_raw);
    if ('obfuscate' in s)       setChecked('obfuscateChk', s.obfuscate);
    if ('export_sheets' in s)   setChecked('exportSpreadsheetChk', s.export_sheets);
    if ('allow_partial' in s)   setChecked('allowPartialChk', s.allow_partial);
    if ('auto_retry' in s)      setChecked('autoRetryChk', s.auto_retry);
    if ('extend_timeout' in s)  setChecked('extendTimeoutChk', s.extend_timeout);
    if (s.host_timeout_min)     setValue('timeoutMinutesInput', String(Math.min(45, Math.max(1, parseInt(s.host_timeout_min, 10) || 10))));
    updateTimeoutBoxVisibility();
    if ('ignore_tls' in s)      setChecked('ignoreTlsChk', s.ignore_tls);
    if (s.tls_mode) {
      var tr = document.querySelector('input[name=tlsMode][value="'+s.tls_mode+'"]');
      if (tr) tr.checked = true;
    }
    if (s.ca_bundle) setValue('caBundleInput', s.ca_bundle);
    if ('dns_lookup' in s)       setChecked('dnsLookupChk', s.dns_lookup);
    if ('restrict_private' in s) setChecked('restrictPrivateChk', s.restrict_private);
    if ('enable_dash' in s)      setChecked('enableDashChk', s.enable_dash);
    if (s.pinned_thumbprints && typeof s.pinned_thumbprints === 'object') {
      _pinnedThumbprints = Object.assign({}, s.pinned_thumbprints);
      if (typeof updatePinnedCertUi === 'function') updatePinnedCertUi();
    }
    if (typeof syncTlsUi === 'function') syncTlsUi();
    if ('dark_mode' in s)       applyTheme(s.dark_mode ? 'dark' : 'light');
    updateHostGates();
    if (typeof refreshServerGroups === 'function') { refreshServerGroups(); refreshGroupFleet(true); }
  }
  get('/api/session').then(restoreSession).catch(function(){});

  // The scanner checks GitHub once in a daemon thread; these reads are local.
  function checkReleaseNotice(attempt) {
    get('/api/update').then(function(info) {
      var notice = document.getElementById('updateAvailable');
      if (!notice || !info) return;
      var releasePrefix = 'https://github.com/vmware/vcf-readiness/releases/tag/';
      var releaseUrl = typeof info.release_url === 'string' ? info.release_url : '';
      if (info.update_available && releaseUrl.indexOf(releasePrefix) === 0 && /^[vV]?[0-9]+[.][0-9]+[.][0-9]+$/.test(releaseUrl.slice(releasePrefix.length))) {
        notice.href = releaseUrl;
        notice.title = 'Version ' + info.latest_version + ' is available on GitHub';
        notice.setAttribute('aria-label', 'Update available: version ' + info.latest_version + ' on GitHub (opens in a new tab)');
        notice.classList.remove('hidden');
      } else if (!info.checked && attempt < 10) {
        setTimeout(function() { checkReleaseNotice(attempt + 1); }, 1000);
      }
    }).catch(function(){});
  }
  checkReleaseNotice(0);

  get('/api/version').then(function(v) {
    if (v) {
      var outInp = document.getElementById('outdirInput');
      if (v.default_outdir && outInp && !outInp.dataset.customized) {
        var curVal = outInp.value;
        if (!curVal || curVal === '~/Desktop' || curVal === '~/Desktop/VCF-Scans') {
          outInp.value = v.default_outdir;
        }
      }
      if (v.is_root) {
        var banner = document.getElementById('rootAlertBanner');
        var pathEl = document.getElementById('rootBannerPath');
        if (pathEl) pathEl.textContent = v.default_outdir || '';
        if (banner) banner.classList.remove('hidden');
      }
    }
  }).catch(function(){});

  // ── Profile management ────────────────────────────────────────────────────
  var profileSel = document.getElementById('profileSelect');
  function refreshProfiles() {
    get('/api/profiles').then(function(profiles) {
      profileSel.innerHTML = '<option value="">— select —</option>';
      Object.keys(profiles).sort().forEach(function(name) {
        var opt = document.createElement('option');
        opt.value = name; opt.textContent = name;
        profileSel.appendChild(opt);
      });
    });
  }
  refreshProfiles();

  document.getElementById('loadProfileBtn').addEventListener('click', function() {
    var name = profileSel.value;
    if (!name) return;
    get('/api/profiles').then(function(profiles) {
      var p = profiles[name];
      if (!p) return;
      if (p.range)      { document.getElementById('rangeInput').value = p.range || ''; updateHostGates(); }
      if (p.username)   document.getElementById('usernameInput').value = p.username || '';
      if (p.output_dir) document.getElementById('outdirInput').value   = p.output_dir || '';
      if (p.threads) setScanConcurrency(p.threads, 'profile');
      // Load password from keychain
      post('/api/keychain/retrieve', {key: 'profile:' + name}).then(function(r) {
        if (r.value) document.getElementById('passwordInput').value = r.value;
      });
    });
  });

  document.getElementById('saveProfileBtn').addEventListener('click', function() {
    var name = prompt('Profile name:');
    if (!name || !name.trim()) return;
    post('/api/profiles', {
      name:       name.trim(),
      range:      document.getElementById('rangeInput').value,
      username:   document.getElementById('usernameInput').value,
      output_dir: document.getElementById('outdirInput').value,
      threads:    document.getElementById('threadsInput').value,
      password:   document.getElementById('passwordInput').value,
    }).then(function() { refreshProfiles(); });
  });

  document.getElementById('deleteProfileBtn').addEventListener('click', function() {
    var name = profileSel.value;
    if (!name || !confirm('Delete profile "' + name + '"?')) return;
    del('/api/profiles/' + encodeURIComponent(name))
      .then(refreshProfiles);
  });


  // Keyboard and focus support shared by scanner dialogs and disclosures.
  document.querySelectorAll('.vcf-modal-backdrop').forEach(function(backdrop) {
    var previousFocus = null;
    var dialog = backdrop.querySelector('[role="dialog"]');
    if (!dialog) return;
    new MutationObserver(function() {
      if (!backdrop.classList.contains('hidden')) {
        previousFocus = document.activeElement;
        var first = dialog.querySelector('button, input, select, textarea, a[href]');
        (first || dialog).focus();
      } else if (previousFocus && previousFocus.isConnected) {
        previousFocus.focus();
        previousFocus = null;
      }
    }).observe(backdrop, {attributes:true, attributeFilter:['class']});
    dialog.addEventListener('keydown', function(event) {
      var controls = Array.from(dialog.querySelectorAll('button:not(:disabled), input:not(:disabled), select:not(:disabled), textarea:not(:disabled), a[href], [tabindex="0"]')).filter(function(el) { return el.getClientRects().length > 0; });
      if (event.key === 'Escape') {
        var close = controls.find(function(el) { return /^(close|cancel)/i.test(el.id); });
        if (close) { event.preventDefault(); close.click(); }
      }
      if (event.key !== 'Tab') return;
      var first = controls[0], last = controls[controls.length - 1];
      if (!first) { event.preventDefault(); dialog.focus(); return; }
      if (event.shiftKey && (document.activeElement === first || document.activeElement === dialog)) { event.preventDefault(); last.focus(); }
      else if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); first.focus(); }
    });
  });
  [['dellToggle','dellBody'], ['vaultEntriesToggle','vaultEntriesBody']].forEach(function(pair) {
    var toggle = document.getElementById(pair[0]), body = document.getElementById(pair[1]);
    if (!toggle || !body) return;
    toggle.setAttribute('role', 'button'); toggle.tabIndex = 0;
    toggle.setAttribute('aria-controls', pair[1]);
    function sync() { toggle.setAttribute('aria-expanded', String(body.classList.contains('open'))); }
    sync();
    new MutationObserver(sync).observe(body, {attributes:true, attributeFilter:['class']});
    toggle.addEventListener('keydown', function(event) { if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); toggle.click(); } });
  });
