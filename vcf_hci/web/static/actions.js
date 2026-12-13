
  // ── Open fleet summary ──────────────────────────────────────────────────
  document.getElementById('openSummaryBtn').addEventListener('click', function() {
    var rpt = this.dataset.report || '00_fleet_summary.html';
    if (rpt) window.open('/reports/' + encodeURIComponent(rpt), '_blank', 'noopener,noreferrer');
  });

  document.getElementById('openObfSummaryBtn').addEventListener('click', function() {
    var rpt = this.dataset.report || '00_OBFUSCATED_fleet_summary.html';
    if (rpt) window.open('/reports/' + encodeURIComponent(rpt), '_blank', 'noopener,noreferrer');
  });

  // ── Open combined report ──────────────────────────────────────────────────
  document.getElementById('openReportBtn').addEventListener('click', function() {
    var rpt = this.dataset.report;
    if (rpt) window.open('/reports/' + encodeURIComponent(rpt), '_blank', 'noopener,noreferrer');
  });

  document.getElementById('openObfReportBtn').addEventListener('click', function() {
    var rpt = this.dataset.report || '00_OBFUSCATED_fleet_combined.html';
    if (rpt) window.open('/reports/' + encodeURIComponent(rpt), '_blank', 'noopener,noreferrer');
  });

  // ── Export Excel ──────────────────────────────────────────────────────────
  document.getElementById('exportXlsxBtn').addEventListener('click', function() {
    var isObf = document.getElementById('obfuscateChk') && document.getElementById('obfuscateChk').checked;
    var ep = '/api/export-excel' + (isObf ? '?obfuscated=1' : '');
    fetch(ep, {method:'POST', credentials: 'same-origin'}).then(function(r) {
      if (!r.ok) { r.json().then(function(j){showContextMessage('Excel error: '+j.error);}); return; }
      return r.blob().then(function(blob) {
        var url = URL.createObjectURL(blob);
        var a2 = document.createElement('a');
        a2.href = url;
        a2.download = (isObf ? '00_OBFUSCATED_' : '') + 'vcf_readiness_' + new Date().toISOString().slice(0,10) + '.xlsx';
        a2.click();
        URL.revokeObjectURL(url);
      });
    });
  });

  // ── Export Obfuscated Excel + Key ZIP ──────────────────────────────────────
  var expObfBtn = document.getElementById('exportObfXlsxBtn');
  if (expObfBtn) {
    expObfBtn.addEventListener('click', function() {
      fetch('/api/export-inventory-excel-obfuscated', {method:'POST', credentials: 'same-origin'}).then(function(r) {
        if (!r.ok) { r.json().then(function(j){showContextMessage('Obfuscated Excel error: '+(j.error||r.status));}); return; }
        return r.blob().then(function(blob) {
          var url = URL.createObjectURL(blob);
          var a2 = document.createElement('a');
          a2.href = url;
          a2.download = 'vcf_inventory_obfuscated_' + new Date().toISOString().slice(0,10) + '.zip';
          a2.click();
          URL.revokeObjectURL(url);
        });
      });
    });
  }

  // ── Export Obfuscated Package ZIP ─────────────────────────────────────────
  var expObfZipBtn = document.getElementById('exportObfZipBtn');
  if (expObfZipBtn) {
    expObfZipBtn.addEventListener('click', function() {
      fetch('/api/export-obfuscated-zip', {method:'POST', credentials: 'same-origin'}).then(function(r) {
        if (!r.ok) { r.json().then(function(j){showContextMessage('Obfuscated ZIP error: '+(j.error||r.status));}); return; }
        return r.blob().then(function(blob) {
          var url = URL.createObjectURL(blob);
          var a2 = document.createElement('a');
          a2.href = url;
          a2.download = '00_OBFUSCATED_vcf_readiness_' + new Date().toISOString().slice(0,10) + '.zip';
          a2.click();
          URL.revokeObjectURL(url);
        });
      });
    });
  }

  // ── Pre-render all host HTML reports ──────────────────────────────────────
  var prerenderBtn = document.getElementById('prerenderReportsBtn');
  if (prerenderBtn) {
    prerenderBtn.addEventListener('click', function() {
      prerenderBtn.disabled = true;
      var origText = prerenderBtn.textContent;
      prerenderBtn.textContent = '⏳ Pre-rendering...';
      setOperationProgress('prerenderReportsBtn',{busy:true,label:'Preparing host reports; duration unknown'});
      post('/api/fleet/prerender', {})
        .then(function(res) {
          setOperationProgress('prerenderReportsBtn',{busy:false,label:'Report preparation finished'});
          prerenderBtn.disabled = false;
          if (res && res.ok) {
            prerenderBtn.textContent = '✓ Pre-rendered (' + res.rendered + '/' + res.total + ')';
            setTimeout(function() { prerenderBtn.textContent = origText; }, 4000);
            if (typeof loadFleetIndexPage === 'function') {
              loadFleetIndexPage(_fleetPageIndex);
            }
          } else {
            showContextMessage('Pre-render error: ' + (res ? res.error : 'Unknown error'));
            prerenderBtn.textContent = origText;
          }
        })
        .catch(function(err) {
          setOperationProgress('prerenderReportsBtn',{busy:false,label:'Report preparation finished'});
          prerenderBtn.disabled = false;
          prerenderBtn.textContent = origText;
          showContextMessage('Pre-render error: ' + err);
        });
    });
  }

  // ── Open Scan Folder in File Manager ───────────────────────────────────────
  function openScanFolder(targetPath) {
    var outdir = targetPath || _lastScanOutdir || (document.getElementById('outdirInput') ? document.getElementById('outdirInput').value.trim() : '');
    post('/api/open-folder', {path: outdir}).catch(function(err) {
      showContextMessage('Could not open folder: ' + err);
    });
  }

  var sumOpenBtn = document.getElementById('summaryOpenFolderBtn');
  if (sumOpenBtn) {
    sumOpenBtn.addEventListener('click', function() {
      var pathText = document.getElementById('summaryOutdirText').textContent.trim();
      openScanFolder(pathText !== '—' ? pathText : '');
    });
  }

  var openFldBtn = document.getElementById('openFolderBtn');
  if (openFldBtn) {
    openFldBtn.addEventListener('click', function() {
      openScanFolder();
    });
  }

  // ── Results Pagination Controller ──────────────────────────────────────────
  var _fleetPageIndex = 0;
  var _fleetPageSize = 50;
  var _fleetFilterText = '';
  var _fleetFilterDebounceTimer = null;

  function applyLocalResultsPage(pageIdx) {
    if (pageIdx !== undefined) _fleetPageIndex = pageIdx;
    var tbody = document.getElementById('resultsBody');
    if (!tbody) return;
    var rows = Array.prototype.slice.call(tbody.querySelectorAll('tr'));
    var q = (_fleetFilterText || '').toLowerCase();
    var matched = [];
    for (var i = 0; i < rows.length; i++) {
      var text = (rows[i].textContent || '').toLowerCase();
      if (!q || text.indexOf(q) !== -1) matched.push(rows[i]);
    }
    var size = _fleetPageSize > 0 ? _fleetPageSize : 50;
    var total = matched.length;
    var totalPages = Math.max(1, Math.ceil(total / size));
    if (_fleetPageIndex >= totalPages) _fleetPageIndex = totalPages - 1;
    if (_fleetPageIndex < 0) _fleetPageIndex = 0;
    var start = _fleetPageIndex * size;
    var end = start + size;
    for (var k = 0; k < rows.length; k++) rows[k].style.display = 'none';
    for (var n = 0; n < matched.length; n++) {
      matched[n].style.display = (n >= start && n < end) ? '' : 'none';
    }
    var pageInfo = document.getElementById('resultsPageInfo');
    if (pageInfo) pageInfo.textContent = 'Page ' + (_fleetPageIndex + 1) + ' of ' + totalPages + ' (' + total + ' hosts)';
    var prevBtn = document.getElementById('resultsPrevPageBtn');
    if (prevBtn) prevBtn.disabled = (_fleetPageIndex <= 0);
    var nextBtn = document.getElementById('resultsNextPageBtn');
    if (nextBtn) nextBtn.disabled = ((_fleetPageIndex + 1) >= totalPages);
  }

  function loadFleetIndexPage(pageIdx) {
    applyLocalResultsPage(pageIdx);
  }

  var prevPageBtn = document.getElementById('resultsPrevPageBtn');
  if (prevPageBtn) {
    prevPageBtn.addEventListener('click', function() {
      if (_fleetPageIndex > 0) loadFleetIndexPage(_fleetPageIndex - 1);
    });
  }

  var nextPageBtn = document.getElementById('resultsNextPageBtn');
  if (nextPageBtn) {
    nextPageBtn.addEventListener('click', function() {
      loadFleetIndexPage(_fleetPageIndex + 1);
    });
  }

  var pageSizeSel = document.getElementById('resultsPageSizeSelect');
  if (pageSizeSel) {
    pageSizeSel.addEventListener('change', function() {
      var val = pageSizeSel.value;
      _fleetPageSize = (val === 'all') ? 500 : (parseInt(val, 10) || 50);
      _fleetPageIndex = 0;
      loadFleetIndexPage(0);
    });
  }

  var filterInput = document.getElementById('resultsFilterInput');
  if (filterInput) {
    filterInput.addEventListener('input', function() {
      clearTimeout(_fleetFilterDebounceTimer);
      _fleetFilterDebounceTimer = setTimeout(function() {
        _fleetFilterText = filterInput.value.trim();
        _fleetPageIndex = 0;
        loadFleetIndexPage(0);
      }, 250);
    });
  }

  // ── Fleet Library Modal & Multi-Scan Assembly ─────────────────────────────
  var _discoveredScans = [];
  var _discoveredLibraryDir = '';
  var _libraryDiscoveryRequest = 0;

  function updateLibrarySelectionSummary() {
    var checkedBoxes = document.querySelectorAll('#fleetLibraryTableBody input[type="checkbox"]:checked');
    var count = checkedBoxes.length;
    var summaryEl = document.getElementById('fleetLibrarySelectionSummary');
    if (summaryEl) {
      summaryEl.textContent = count + ' scan(s) selected';
    }
    var assembleBtn = document.getElementById('fleetLibraryAssembleBtn');
    var regenerateBtn = document.getElementById('fleetLibraryRegenerateBtn');
    var all = document.getElementById('selectAllLibraryScansChk');
    var total = document.querySelectorAll('#fleetLibraryTableBody .lib-scan-chk').length;
    if (all) { all.checked = total > 0 && count === total; all.indeterminate = count > 0 && count < total; }
    if (assembleBtn) {
      assembleBtn.disabled = (count === 0) || !!_scanRunning;
    }
    if (regenerateBtn) regenerateBtn.disabled = count !== 1 || !!_scanRunning;
  }

  function discoverFleetScans() {
    var request = ++_libraryDiscoveryRequest;
    var pathInput = document.getElementById('fleetLibraryPathInput');
    var libPath = pathInput ? pathInput.value.trim() : '';
    var loadingEl = document.getElementById('fleetLibraryLoading');
    var emptyEl = document.getElementById('fleetLibraryEmpty');
    var wrapEl = document.getElementById('fleetLibraryScansWrap');
    var statusEl = document.getElementById('fleetLibraryStatusMsg');
    var tableBody = document.getElementById('fleetLibraryTableBody');
    var countEl = document.getElementById('fleetLibraryCount');

    if (loadingEl) show(loadingEl);
    if (emptyEl) hide(emptyEl);
    if (wrapEl) hide(wrapEl);
    if (statusEl) statusEl.textContent = '';
    if (tableBody) tableBody.innerHTML = '';
    _discoveredScans = [];
    _discoveredLibraryDir = '';
    updateLibrarySelectionSummary();

    post('/api/fleet/discover', {library_dir: libPath})
      .then(function(resp) {
        if (request !== _libraryDiscoveryRequest) return;
        if (loadingEl) hide(loadingEl);
        if (!resp || !resp.ok) {
          if (statusEl) statusEl.textContent = 'Discovery error: ' + ((resp && resp.error) || 'Failed to query library');
          return;
        }
        _discoveredScans = resp.scans || [];
        _discoveredLibraryDir = resp.library_dir || libPath;
        if (countEl) countEl.textContent = _discoveredScans.length + ' scan(s) discovered';

        if (_discoveredScans.length === 0) {
          if (emptyEl) show(emptyEl);
          updateLibrarySelectionSummary();
          return;
        }

        if (tableBody) {
          tableBody.innerHTML = _discoveredScans.map(function(s, idx) {
            var dateStr = s.scanned_at ? esc(s.scanned_at.substring(0, 16).replace('T', ' ')) : '—';
            var hostsStr = (s.host_count !== null && s.host_count !== undefined) ? esc(String(s.host_count)) : '—';
            var siteStr = s.site ? esc(s.site) : '<span class="text-muted">—</span>';
            var typeBadge = s.is_zip ? '<span class="badge badge-secondary">ZIP</span>'
                                     : '<span class="badge badge-secondary">Folder</span>';
            if (s.obfuscated) {
              typeBadge += ' <span class="badge badge-warning">Obfuscated</span>';
            }
            return '<tr>'
              + '<td><input type="checkbox" aria-label="Select scan ' + esc(s.scan_id) + '" class="lib-scan-chk" data-idx="' + idx + '" checked></td>'
              + '<td><strong title="' + esc(s.path) + '">' + esc(s.scan_id) + '</strong></td>'
              + '<td><small class="text-muted">' + dateStr + '</small></td>'
              + '<td>' + hostsStr + '</td>'
              + '<td>' + siteStr + '</td>'
              + '<td>' + typeBadge + '</td>'
              + '</tr>';
          }).join('');

          var chks = tableBody.querySelectorAll('.lib-scan-chk');
          chks.forEach(function(chk) {
            chk.addEventListener('change', updateLibrarySelectionSummary);
          });
        }

        if (wrapEl) show(wrapEl);
        updateLibrarySelectionSummary();
      })
      .catch(function(err) {
        if (request !== _libraryDiscoveryRequest) return;
        if (loadingEl) hide(loadingEl);
        if (statusEl) statusEl.textContent = 'Discovery failed: ' + err;
      });
  }

  var discLibBtn = document.getElementById('fleetLibraryDiscoverBtn');
  if (discLibBtn) discLibBtn.addEventListener('click', discoverFleetScans);

  var browseLibraryOutdir = document.getElementById('libraryBrowseOutdirBtn');
  if (browseLibraryOutdir) {
    browseLibraryOutdir.addEventListener('click', function() {
      var input = document.getElementById('libraryOutdirInput');
      var status = document.getElementById('fleetLibraryStatusMsg');
      browseLibraryOutdir.disabled = true;
      post('/api/browse-folder', {initial_dir: input.value.trim()}).then(function(resp) {
        if (resp && resp.ok && resp.path) input.value = resp.path;
        else if (resp && resp.error) status.textContent = resp.error;
      }).catch(function() {
        status.textContent = 'Could not open the folder chooser. Enter the output path in the field.';
      }).finally(function() {
        browseLibraryOutdir.disabled = false;
      });
    });
  }

  var regenerateBtn = document.getElementById('fleetLibraryRegenerateBtn');
  if (regenerateBtn) {
    regenerateBtn.addEventListener('click', function() {
      var selected = document.querySelectorAll('#fleetLibraryTableBody .lib-scan-chk:checked');
      if (_scanRunning || selected.length !== 1) return;
      var scan = _discoveredScans[Number(selected[0].dataset.idx)];
      if (!scan) return;
      var status = document.getElementById('fleetLibraryStatusMsg');
      var output = document.getElementById('libraryOutdirInput').value.trim();
      status.textContent = 'Regenerating ' + scan.scan_id + ' from saved evidence…';
      _scanRunning = true;
      updateLibrarySelectionSummary();
      post('/api/fleet/regenerate', {
        library_dir: _discoveredLibraryDir,
        scan_path: scan.path,
        output_dir: output
      }).then(function(resp) {
        if (!resp || !resp.ok) {
          status.textContent = 'Regeneration failed: ' + ((resp && resp.error) || 'No reports were generated.');
          return;
        }
        document.getElementById('resultsBody').innerHTML = '';
        _failedHostsMap = Object.create(null);
        renderFailedHosts();
        hide(document.getElementById('openObfSummaryBtn'));
        hide(document.getElementById('openObfReportBtn'));
        resp.hosts.forEach(addResultRow);
        onScanDone(resp);
        loadFleetIndexPage(0);
        var failureText = resp.n_total > resp.n_ok ? ' ' + (resp.n_total - resp.n_ok) + ' failed host(s).' : '';
        status.textContent = 'Saved to ' + resp.outdir + '. ' + resp.replayed_hosts + ' replayed, '
          + resp.summary_hosts + ' rebuilt from summaries.' + failureText;
      }).catch(function(err) {
        status.textContent = 'Regeneration failed: ' + err.message;
      }).finally(function() {
        _scanRunning = false;
        updateLibrarySelectionSummary();
      });
    });
  }

  var selectAllLibChk = document.getElementById('selectAllLibraryScansChk');
  if (selectAllLibChk) {
    selectAllLibChk.addEventListener('change', function() {
      var isChecked = selectAllLibChk.checked;
      var chks = document.querySelectorAll('#fleetLibraryTableBody .lib-scan-chk');
      chks.forEach(function(c) { c.checked = isChecked; });
      updateLibrarySelectionSummary();
    });
  }

  var assembleBtn = document.getElementById('fleetLibraryAssembleBtn');
  if (assembleBtn) {
    assembleBtn.addEventListener('click', function() {
      if (_scanRunning) { showContextMessage('Wait for the current assessment or import to finish before assembling a fleet.'); return; }
      var pathInput = document.getElementById('fleetLibraryPathInput');
      var libPath = pathInput ? pathInput.value.trim() : '';
      var siteInput = document.getElementById('fleetLibrarySiteInput');
      var siteVal = siteInput ? siteInput.value.trim() : '';
      var obfChk = document.getElementById('fleetLibraryObfuscateChk');
      var isObf = obfChk ? obfChk.checked : false;

      var checkedBoxes = document.querySelectorAll('#fleetLibraryTableBody .lib-scan-chk:checked');
      var selectedPaths = [];
      checkedBoxes.forEach(function(c) {
        var idx = parseInt(c.dataset.idx, 10);
        if (_discoveredScans[idx]) {
          selectedPaths.push(_discoveredScans[idx].path || _discoveredScans[idx].scan_id);
        }
      });

      if (selectedPaths.length === 0) return;

      var statusEl = document.getElementById('fleetLibraryStatusMsg');
      if (statusEl) statusEl.textContent = '⏳ Assembling fleet artifacts across ' + selectedPaths.length + ' scan(s)…';
      _scanRunning = true;
      updateLibrarySelectionSummary();

      post('/api/fleet/assemble', {
        library_dir: libPath,
        scan_paths: selectedPaths,
        site: siteVal,
        obfuscate: isObf
      })
        .then(function(resp) {
          _scanRunning = false;
          updateLibrarySelectionSummary();
          if (!resp || !resp.ok) {
            if (statusEl) statusEl.textContent = 'Assembly error: ' + ((resp && resp.error) || 'Failed to assemble fleet');
            return;
          }
          if (statusEl) statusEl.textContent = 'Fleet assembled. Results and report actions are available below.';

          // Set scan status & show post-scan actions
          _scanRunning = false;
          _isImportScan = true;
          onScanDone(resp);
          appendLog('[✓] ' + (resp.scan_summary || 'Fleet assembly completed successfully.'));

          // Load paginated results table
          loadFleetIndexPage(0);
        })
        .catch(function(err) {
          _scanRunning = false;
          updateLibrarySelectionSummary();
          if (statusEl) statusEl.textContent = 'Assembly failed: ' + err;
        });
    });
  }

  // ── Clear log ─────────────────────────────────────────────────────────────
  document.getElementById('clearLogBtn').addEventListener('click', function() {
    document.getElementById('logBox').innerHTML = '';
  });

  // ── Save session on visibility change ────────────────────────────────────
  document.addEventListener('visibilitychange', function() {
    if (document.visibilityState === 'hidden') saveSession();
  });
  window.addEventListener('beforeunload', saveSession);
