(function () {
  'use strict';

  var $ = function (id) { return document.getElementById(id); };
  var state = {
    csrf: '',
    devices: [],
    jobs: [],
    resultJob: null,
    selected: new Set(),
    knownDeviceIds: new Set(),
    ssidSelected: new Set(),
    busy: false,
    view: 'loading',
    telegram: null,
    telegramLoaded: false,
    telegramFormDirty: false,
    telegramBusy: false
  };
  var toastTimer = null;
  var telegramRefreshTimer = null;

  // ---------- small helpers ----------

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = text;
    return node;
  }

  function show(node, visible) {
    if (!node) return;
    node.classList.toggle('hidden', !visible);
  }

  function setFormError(id, message) {
    var node = $(id);
    if (!node) return;
    node.textContent = message || '';
    show(node, !!message);
  }

  function toast(message, isError) {
    var node = $('toast');
    node.textContent = message;
    node.className = 'toast' + (isError ? ' toast-error' : ' toast-success');
    show(node, true);
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(function () { show(node, false); }, 4500);
  }

  function formatDate(value) {
    if (!value) return '—';
    var d = new Date(value);
    if (isNaN(d.getTime()) || d.getFullYear() < 2000) return 'Never';
    return d.toLocaleString([], { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
  }

  function modeLabel(mode) {
    switch (mode) {
      case 'custom': return 'Custom password';
      case 'shared': return 'Shared generated password';
      case 'unique': return 'Unique generated passwords';
      case 'rollback': return 'Rollback';
      default: return mode || '';
    }
  }

  function kindLabel(kind) {
    return kind === 'rollback' ? 'Rollback' : 'Password change';
  }

  function statusLabel(status) {
    switch (status) {
      case 'success': return 'Success';
      case 'partial': return 'Partial';
      case 'failed': return 'Failed';
      case 'unverified': return 'Unverified';
      case 'running': return 'Running';
      default: return status || 'Unknown';
    }
  }

  function statusBadge(status) {
    var cls = 'badge';
    if (status === 'success') cls += ' badge-success';
    else if (status === 'failed') cls += ' badge-danger';
    else if (status === 'partial' || status === 'unverified') cls += ' badge-warn';
    else if (status === 'running') cls += ' badge-running';
    return el('span', cls, statusLabel(status));
  }

  function maskKey(key) {
    return key ? '••••••••••••' : '(not available)';
  }

  async function copyText(text) {
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(text);
        return true;
      }
    } catch (e) { /* fall through to legacy method */ }
    var ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.className = 'sr-only';
    document.body.appendChild(ta);
    ta.select();
    var ok = false;
    try { ok = document.execCommand('copy'); } catch (e) { ok = false; }
    ta.remove();
    return ok;
  }

  // ---------- API ----------

  async function api(path, options) {
    options = options || {};
    var method = options.method || 'GET';
    var headers = {};
    if (options.body !== undefined) headers['Content-Type'] = 'application/json';
    if (method !== 'GET' && state.csrf) headers['X-CSRF-Token'] = state.csrf;
    var res;
    try {
      res = await fetch(path, {
        method: method,
        headers: headers,
        credentials: 'same-origin',
        cache: 'no-store',
        body: options.body !== undefined ? JSON.stringify(options.body) : undefined
      });
    } catch (e) {
      throw new Error('Could not reach the app server. Check that it is still running.');
    }
    var data = {};
    try { data = await res.json(); } catch (e) { data = {}; }
    if (!res.ok) {
      if (res.status === 401 && path !== '/api/login' && path !== '/api/setup' && path !== '/api/status') {
        showLoginView();
      }
      var err = new Error(data.error || ('Request failed (HTTP ' + res.status + ')'));
      err.status = res.status;
      throw err;
    }
    return data;
  }

  // ---------- views ----------

  function setView(name) {
    state.view = name;
    ['loading', 'setup', 'login', 'dashboard'].forEach(function (v) {
      show($('view-' + v), v === name);
    });
    show($('logout-btn'), name === 'dashboard');
  }

  function showLoginView() {
    state.csrf = '';
    state.devices = [];
    state.jobs = [];
    state.resultJob = null;
    state.telegram = null;
    state.telegramLoaded = false;
    state.telegramFormDirty = false;
    state.telegramBusy = false;
    if (telegramRefreshTimer) { clearTimeout(telegramRefreshTimer); telegramRefreshTimer = null; }
    $('login-form').reset();
    setFormError('login-error', '');
    setView('login');
  }

  async function enterDashboard() {
    setView('dashboard');
    // Refresh every saved device on login, page reopen and session resume so
    // Last seen and the SSID list reflect the routers' current state.
    var refreshError = '';
    show($('refresh-all-banner'), true);
    try {
      await api('/api/devices/refresh-all', { method: 'POST', body: {} });
    } catch (e) {
      refreshError = e.message;
    } finally {
      show($('refresh-all-banner'), false);
    }
    if (state.view === 'dashboard') {
      await loadDashboard();
      if (refreshError) toast('Could not refresh saved devices: ' + refreshError, true);
    }
  }

  async function handleSetup(ev) {
    ev.preventDefault();
    setFormError('setup-error', '');
    var p1 = $('setup-password').value;
    var p2 = $('setup-confirm').value;
    if (p1.length < 8) { setFormError('setup-error', 'App password must be at least 8 characters.'); return; }
    if (p1 !== p2) { setFormError('setup-error', 'The two passwords do not match.'); return; }
    var btn = $('setup-btn');
    btn.disabled = true;
    btn.textContent = 'Creating…';
    try {
      var data = await api('/api/setup', { method: 'POST', body: { password: p1 } });
      state.csrf = data.csrf || '';
      $('setup-form').reset();
      await enterDashboard();
    } catch (e) {
      setFormError('setup-error', e.message);
    } finally {
      btn.disabled = false;
      btn.textContent = 'Create password & continue';
    }
  }

  async function handleLogin(ev) {
    ev.preventDefault();
    setFormError('login-error', '');
    var pw = $('login-password').value;
    if (!pw) { setFormError('login-error', 'Enter your app password.'); return; }
    var btn = $('login-btn');
    btn.disabled = true;
    btn.textContent = 'Signing in…';
    try {
      var data = await api('/api/login', { method: 'POST', body: { password: pw } });
      state.csrf = data.csrf || '';
      $('login-form').reset();
      await enterDashboard();
    } catch (e) {
      setFormError('login-error', e.message);
    } finally {
      btn.disabled = false;
      btn.textContent = 'Sign in';
    }
  }

  async function handleLogout() {
    try { await api('/api/logout', { method: 'POST', body: {} }); } catch (e) { /* ignore */ }
    state.selected.clear();
    state.knownDeviceIds.clear();
    state.ssidSelected.clear();
    $('devices-list').replaceChildren();
    $('history-list').replaceChildren();
    show($('result-panel'), false);
    showLoginView();
  }

  // ---------- dashboard data ----------

  async function loadDashboard() {
    try {
      var results = await Promise.all([api('/api/devices'), api('/api/jobs'), api('/api/settings/telegram')]);
      state.devices = (results[0] && results[0].devices) || [];
      state.jobs = (results[1] && results[1].jobs) || [];
      state.telegram = results[2] || null;
      // Auto-select newly discovered devices, keep existing selections, drop removed ones.
      var present = new Set(state.devices.map(function (d) { return d.id; }));
      state.selected.forEach(function (id) { if (!present.has(id)) state.selected.delete(id); });
      state.knownDeviceIds.forEach(function (id) { if (!present.has(id)) state.knownDeviceIds.delete(id); });
      state.devices.forEach(function (d) {
        if (!state.knownDeviceIds.has(d.id)) {
          state.knownDeviceIds.add(d.id);
          state.selected.add(d.id);
        }
      });
      renderDevices();
      renderHistory();
      renderResult();
      renderTelegramSettings(false);
    } catch (e) {
      if (state.view === 'dashboard') toast(e.message, true);
    }
  }

  // ---------- devices ----------

  function interfaceRow(iface) {
    var row = el('div', 'iface' + (iface.enabled ? '' : ' iface-off'));
    row.appendChild(el('span', 'band-tag', iface.band || 'WiFi'));
    row.appendChild(el('span', 'iface-ssid', iface.ssid || '(no SSID)'));
    var meta = (iface.ifname || iface.id || '') + (iface.security ? ' · ' + iface.security : '') + (iface.hidden ? ' · hidden' : '');
    row.appendChild(el('span', 'iface-meta', meta));
    if (iface.enabled) {
      row.appendChild(el('span', 'badge badge-ok', 'enabled'));
    } else {
      row.appendChild(el('span', 'badge', 'disabled'));
    }
    return row;
  }

  function renderDevices() {
    var list = $('devices-list');
    list.replaceChildren();
    var count = state.devices.length;
    $('device-count').textContent = count + (count === 1 ? ' device' : ' devices');
    show($('devices-empty'), count === 0);
    show($('change-panel'), count > 0);

    state.devices.forEach(function (dev) {
      var card = el('article', 'card device-card');
      var head = el('div', 'device-head');

      var selectWrap = el('label', 'device-select-wrap');
      var cb = document.createElement('input');
      cb.type = 'checkbox';
      cb.className = 'device-select';
      cb.checked = state.selected.has(dev.id);
      cb.setAttribute('aria-label', 'Select ' + dev.name);
      cb.addEventListener('change', function () {
        if (cb.checked) state.selected.add(dev.id); else state.selected.delete(dev.id);
        renderSSIDList();
      });
      selectWrap.appendChild(cb);
      head.appendChild(selectWrap);

      var main = el('div', 'device-main');
      var titleRow = el('div', 'device-title-row');
      titleRow.appendChild(el('h3', '', dev.name || dev.base_url));
      var info = dev.info || {};
      if (info.mode_label) titleRow.appendChild(el('span', 'badge badge-accent', info.mode_label));
      if (info.combined) titleRow.appendChild(el('span', 'badge badge-combined', 'Unified 2.4/5 GHz'));
      if (dev.last_error) titleRow.appendChild(el('span', 'badge badge-danger', 'Last check failed'));
      else titleRow.appendChild(el('span', 'badge badge-ok', 'Ready'));
      main.appendChild(titleRow);

      var modelBits = [];
      if (info.vendor) modelBits.push(info.vendor);
      if (info.model) modelBits.push(info.model);
      var metaParts = [dev.base_url];
      if (modelBits.length) metaParts.push(modelBits.join(' '));
      if (info.firmware) metaParts.push('Firmware ' + info.firmware);
      main.appendChild(el('div', 'device-meta', metaParts.join(' · ')));
      if (dev.last_error) main.appendChild(el('div', 'error-text', dev.last_error));
      head.appendChild(main);

      var actions = el('div', 'device-actions');
      var refreshBtn = el('button', 'btn btn-ghost btn-small', 'Refresh');
      refreshBtn.type = 'button';
      refreshBtn.addEventListener('click', function () { handleRefresh(dev.id, refreshBtn); });
      var deleteBtn = el('button', 'btn btn-danger-ghost btn-small', 'Remove');
      deleteBtn.type = 'button';
      deleteBtn.addEventListener('click', function () { handleDelete(dev); });
      actions.appendChild(refreshBtn);
      actions.appendChild(deleteBtn);
      head.appendChild(actions);
      card.appendChild(head);

      var ifaces = dev.interfaces || [];
      if (ifaces.length) {
        var ifaceList = el('div', 'iface-list');
        ifaces.forEach(function (iface) { ifaceList.appendChild(interfaceRow(iface)); });
        card.appendChild(ifaceList);
      } else {
        card.appendChild(el('div', 'device-meta', 'No WiFi AP interfaces were reported by this device.'));
      }

      if (info.uplink_ssid) {
        var note = el('div', 'uplink-note');
        note.appendChild(document.createTextNode('Bridge/repeater uplink: '));
        note.appendChild(el('strong', '', info.uplink_ssid));
        note.appendChild(document.createTextNode(' — its credentials are not modified by AP password changes.'));
        card.appendChild(note);
      }

      var foot = el('div', 'device-foot');
      foot.appendChild(el('span', '', 'Last seen: ' + formatDate(dev.last_seen)));
      foot.appendChild(el('span', '', dev.driver_id || ''));
      card.appendChild(foot);
      list.appendChild(card);
    });

    renderSSIDList();
  }

  // ---------- SSID picker ----------

  function selectedDevices() {
    return state.devices.filter(function (d) { return state.selected.has(d.id); });
  }

  // Unique SSID options across the selected devices, only enabled and
  // password-protected interfaces that the backend can change.
  function collectSSIDOptions() {
    var byName = new Map();
    selectedDevices().forEach(function (dev) {
      (dev.interfaces || []).forEach(function (iface) {
        if (!iface.enabled || !iface.can_change_key || !iface.ssid) return;
        var opt = byName.get(iface.ssid);
        if (!opt) {
          opt = { ssid: iface.ssid, bands: [], devices: [], seenBands: {}, seenDevices: {} };
          byName.set(iface.ssid, opt);
        }
        if (iface.band && !opt.seenBands[iface.band]) {
          opt.seenBands[iface.band] = true;
          opt.bands.push(iface.band);
        }
        var devName = dev.name || dev.base_url;
        if (!opt.seenDevices[devName]) {
          opt.seenDevices[devName] = true;
          opt.devices.push(devName);
        }
      });
    });
    return Array.from(byName.values());
  }

  function renderSSIDList() {
    var options = collectSSIDOptions();
    var names = new Set(options.map(function (o) { return o.ssid; }));
    // Drop selections for SSIDs that are no longer available on the selected devices.
    state.ssidSelected.forEach(function (name) { if (!names.has(name)) state.ssidSelected.delete(name); });

    var list = $('ssid-list');
    list.replaceChildren();
    show($('ssid-empty'), options.length === 0);
    show(list, options.length > 0);

    options.forEach(function (opt) {
      var label = el('label', 'ssid-option');
      var cb = document.createElement('input');
      cb.type = 'checkbox';
      cb.className = 'ssid-checkbox';
      cb.checked = state.ssidSelected.has(opt.ssid);
      cb.setAttribute('aria-label', 'Change SSID ' + opt.ssid);
      cb.addEventListener('change', function () {
        if (cb.checked) state.ssidSelected.add(opt.ssid); else state.ssidSelected.delete(opt.ssid);
        updateChangeControls();
      });
      var body = el('span', 'ssid-option-main');
      body.appendChild(el('strong', 'ssid-option-name', opt.ssid));
      body.appendChild(el('small', 'ssid-option-meta', opt.bands.join(' + ') + ' · ' + opt.devices.join(', ')));
      label.appendChild(cb);
      label.appendChild(body);
      list.appendChild(label);
    });

    updateChangeControls();
  }

  async function handleRefresh(id, btn) {
    btn.disabled = true;
    btn.textContent = 'Refreshing…';
    try {
      await api('/api/devices/' + encodeURIComponent(id) + '/refresh', { method: 'POST', body: {} });
      toast('Device refreshed.', false);
    } catch (e) {
      toast(e.message, true);
    }
    await loadDashboard();
  }

  async function handleDelete(dev) {
    if (!window.confirm('Remove "' + (dev.name || dev.base_url) + '" from the app?\n\nThis does not reset the router; it only stops managing it here.')) return;
    try {
      await api('/api/devices/' + encodeURIComponent(dev.id), { method: 'DELETE' });
      state.selected.delete(dev.id);
      state.knownDeviceIds.delete(dev.id);
      toast('Device removed.', false);
    } catch (e) {
      toast(e.message, true);
    }
    await loadDashboard();
  }

  function openAddPanel(open) {
    show($('add-device-panel'), open);
    $('toggle-add-btn').textContent = open ? 'Close' : '+ Add device';
    setFormError('add-device-error', '');
    if (open) $('device-url').focus();
  }

  async function handleAddDevice(ev) {
    ev.preventDefault();
    setFormError('add-device-error', '');
    var payload = {
      name: $('device-name').value.trim(),
      url: $('device-url').value.trim(),
      username: $('device-username').value.trim() || 'admin',
      password: $('device-password').value
    };
    if (!payload.url) { setFormError('add-device-error', 'Enter the router address, for example http://192.168.0.205'); return; }
    if (!payload.password) { setFormError('add-device-error', 'Enter the router admin password.'); return; }
    var btn = $('add-device-btn');
    btn.disabled = true;
    btn.textContent = 'Connecting & identifying…';
    try {
      await api('/api/devices', { method: 'POST', body: payload });
      $('add-device-form').reset();
      openAddPanel(false);
      toast('Device added.', false);
      await loadDashboard();
    } catch (e) {
      setFormError('add-device-error', e.message);
    } finally {
      btn.disabled = false;
      btn.textContent = 'Connect & add device';
    }
  }

  // ---------- one-click change ----------

  function selectedMode() {
    var checked = document.querySelector('input[name="change-mode"]:checked');
    return checked ? checked.value : 'custom';
  }

  function syncModeFields() {
    var mode = selectedMode();
    show($('custom-password-wrap'), mode === 'custom');
    setFormError('change-error', '');
  }

  function updateChangeControls() {
    var btn = $('change-btn');
    var n = state.selected.size;
    var s = state.ssidSelected.size;
    var options = collectSSIDOptions();
    btn.disabled = state.busy || n === 0 || s === 0;
    if (state.busy) {
      btn.textContent = 'Changing passwords…';
    } else if (s === 0) {
      btn.textContent = 'Select SSIDs to change';
    } else {
      btn.textContent = 'Change password · ' + s + ' SSID' + (s === 1 ? '' : 's') + (n > 0 ? ' · ' + n + (n === 1 ? ' device' : ' devices') : '');
    }
    document.querySelectorAll('input[name="change-mode"], #custom-password').forEach(function (input) {
      input.disabled = state.busy;
    });
    document.querySelectorAll('.ssid-checkbox').forEach(function (cb) {
      cb.disabled = state.busy;
    });
    var allSelected = options.length > 0 && options.every(function (o) { return state.ssidSelected.has(o.ssid); });
    $('select-all-ssids-btn').disabled = state.busy || options.length === 0 || allSelected;
    $('clear-ssids-btn').disabled = state.busy || s === 0;
  }

  async function handleChange(ev) {
    ev.preventDefault();
    if (state.busy) return;
    setFormError('change-error', '');
    var ids = state.devices.filter(function (d) { return state.selected.has(d.id); }).map(function (d) { return d.id; });
    if (!ids.length) { setFormError('change-error', 'Select at least one device.'); return; }
    var targetSSIDs = collectSSIDOptions().map(function (o) { return o.ssid; }).filter(function (name) {
      return state.ssidSelected.has(name);
    });
    if (!targetSSIDs.length) { setFormError('change-error', 'Check at least one SSID to change.'); return; }
    var mode = selectedMode();
    var body = { device_ids: ids, mode: mode, ssids: targetSSIDs };
    if (mode === 'custom') {
      var pw = $('custom-password').value;
      if (!/^[\x20-\x7e]{8,63}$/.test(pw)) {
        setFormError('change-error', 'WiFi password must be 8 to 63 printable ASCII characters.');
        return;
      }
      body.password = pw;
    }
    state.busy = true;
    updateChangeControls();
    show($('change-busy'), true);
    try {
      var data = await api('/api/change', { method: 'POST', body: body });
      state.resultJob = data.job;
      $('custom-password').value = '';
      await loadDashboard();
      renderResult();
      var ok = data.job && data.job.status === 'success';
      toast('Job finished: ' + statusLabel(data.job ? data.job.status : ''), !ok);
      var panel = $('result-panel');
      if (panel.scrollIntoView) panel.scrollIntoView({ behavior: 'smooth', block: 'start' });
    } catch (e) {
      setFormError('change-error', e.message);
      try { await loadDashboard(); } catch (e2) { /* ignore */ }
    } finally {
      state.busy = false;
      show($('change-busy'), false);
      updateChangeControls();
    }
  }

  // ---------- result + history ----------

  function secretLine(label, value, isNew) {
    var row = el('div', 'secret-line');
    row.appendChild(el('span', 'secret-label', label));
    var code = el('code', 'secret' + (isNew ? ' secret-new' : ''), maskKey(value));
    row.appendChild(code);
    if (!value) return row;
    var revealed = false;
    var toggleBtn = el('button', 'btn btn-ghost btn-small', 'Show');
    toggleBtn.type = 'button';
    toggleBtn.addEventListener('click', function () {
      revealed = !revealed;
      code.textContent = revealed ? value : maskKey(value);
      toggleBtn.textContent = revealed ? 'Hide' : 'Show';
    });
    var copyBtn = el('button', 'btn btn-ghost btn-small', 'Copy');
    copyBtn.type = 'button';
    copyBtn.addEventListener('click', async function () {
      var ok = await copyText(value);
      copyBtn.textContent = ok ? 'Copied' : 'Copy failed';
      setTimeout(function () { if (copyBtn.isConnected) copyBtn.textContent = 'Copy'; }, 1500);
    });
    row.appendChild(toggleBtn);
    row.appendChild(copyBtn);
    return row;
  }

  function hasRollbackCandidate(job) {
    if (!job || job.kind !== 'change' || job.rolled_back) return false;
    return (job.devices || []).some(function (d) {
      return (d.status === 'success' || d.status === 'unverified') &&
        d.changes && d.changes.some(function (c) { return c.old_key !== c.new_key; });
    });
  }

  function formatJobSummary(job) {
    var bits = [];
    bits.push(kindLabel(job.kind));
    if (job.mode) bits.push(modeLabel(job.mode));
    var n = (job.devices || []).length;
    bits.push(n + (n === 1 ? ' device' : ' devices'));
    bits.push(formatDate(job.created_at));
    return bits.join(' · ');
  }

  function renderResult() {
    var panel = $('result-panel');
    var job = state.resultJob;
    if (!job) { show(panel, false); return; }
    show(panel, true);
    var content = $('result-content');
    content.replaceChildren();

    var summary = el('div', 'job-summary');
    summary.appendChild(statusBadge(job.status));
    summary.appendChild(el('strong', '', formatJobSummary(job)));
    if (job.rolled_back) summary.appendChild(el('span', 'badge', 'Rolled back'));
    if (job.source_job_id) summary.appendChild(el('span', '', 'source job ' + job.source_job_id.slice(0, 8)));
    content.appendChild(summary);
    if (job.kind === 'change' && job.target_ssids && job.target_ssids.length) {
      var targetsLine = el('div', 'job-targets');
      targetsLine.appendChild(el('span', 'muted', 'Selected SSIDs: '));
      targetsLine.appendChild(el('strong', '', job.target_ssids.join(', ')));
      content.appendChild(targetsLine);
    }

    (job.devices || []).forEach(function (res) {
      var box = el('div', 'result-device');
      var head = el('div', 'result-device-head');
      head.appendChild(el('h3', '', res.device_name || res.device_id));
      head.appendChild(statusBadge(res.status));
      if (res.base_url) head.appendChild(el('span', 'device-meta', res.base_url));
      box.appendChild(head);
      if (res.message) box.appendChild(el('p', 'result-msg', res.message));

      if (res.changes && res.changes.length) {
        var changes = el('div', 'changes');
        res.changes.forEach(function (c) {
          var row = el('div', 'change-row');
          var meta = el('div', 'change-meta');
          if (c.band) meta.appendChild(el('span', 'band-tag', c.band));
          meta.appendChild(el('strong', '', c.ssid || '(no SSID)'));
          if (c.ifname || c.interface_id) meta.appendChild(el('span', 'muted', c.ifname || c.interface_id));
          row.appendChild(meta);
          if (job.kind === 'rollback') {
            row.appendChild(secretLine('Before', c.old_key, false));
            row.appendChild(secretLine('Restored', c.new_key, true));
          } else {
            row.appendChild(secretLine('Old', c.old_key, false));
            row.appendChild(secretLine('New', c.new_key, true));
          }
          changes.appendChild(row);
        });
        box.appendChild(changes);
      }
      content.appendChild(box);
    });

    var actions = el('div', 'result-actions');
    if (hasRollbackCandidate(job)) {
      var rollbackBtn = el('button', 'btn btn-danger-ghost', 'Roll back this job');
      rollbackBtn.type = 'button';
      rollbackBtn.addEventListener('click', function () { handleRollback(job.id, rollbackBtn); });
      actions.appendChild(rollbackBtn);
      actions.appendChild(el('span', 'result-note', 'Restores the previously recorded passwords. Offline devices can only be rolled back once they reconnect.'));
    } else if (job.kind === 'change' && job.rolled_back) {
      actions.appendChild(el('span', 'result-note', 'This job has been rolled back to the previous passwords.'));
    } else if (job.kind === 'rollback') {
      actions.appendChild(el('span', 'result-note', 'Rollback uses the previous passwords recorded in the original job.'));
    }
    if (actions.childNodes.length) content.appendChild(actions);
  }

  async function handleRollback(jobId, btn) {
    if (!window.confirm('Roll back this job?\n\nSelected devices will be switched back to their previously recorded WiFi passwords.')) return;
    btn.disabled = true;
    btn.textContent = 'Rolling back… waiting for devices to reconnect';
    try {
      var data = await api('/api/jobs/' + encodeURIComponent(jobId) + '/rollback', { method: 'POST', body: {} });
      state.resultJob = data.job;
      await loadDashboard();
      renderResult();
      var ok = data.job && data.job.status === 'success';
      toast('Rollback finished: ' + statusLabel(data.job ? data.job.status : ''), !ok);
    } catch (e) {
      toast(e.message, true);
      await loadDashboard();
    }
  }

  function renderHistory() {
    var list = $('history-list');
    list.replaceChildren();
    var jobs = state.jobs || [];
    show($('history-empty'), jobs.length === 0);
    jobs.forEach(function (job) {
      var item = el('div', 'history-item');
      var main = el('div', 'history-main');
      main.appendChild(statusBadge(job.status));
      main.appendChild(el('strong', '', kindLabel(job.kind) + (job.kind === 'rollback' ? ' · ' + formatDate(job.created_at) : '')));
      if (job.kind !== 'rollback') {
        var names = (job.devices || []).map(function (d) { return d.device_name; }).filter(Boolean).join(', ');
        var ssidText = (job.target_ssids && job.target_ssids.length) ? ' · SSIDs: ' + job.target_ssids.join(', ') : '';
        main.appendChild(el('span', 'history-meta', modeLabel(job.mode) + (names ? ' · ' + names : '') + ssidText + ' · ' + formatDate(job.created_at)));
      } else if (job.source_job_id) {
        main.appendChild(el('span', 'history-meta', 'source ' + job.source_job_id.slice(0, 8)));
      }
      if (job.rolled_back) main.appendChild(el('span', 'badge', 'Rolled back'));
      item.appendChild(main);
      var actions = el('div', 'history-actions');
      var viewBtn = el('button', 'btn btn-ghost btn-small', 'View');
      viewBtn.type = 'button';
      viewBtn.addEventListener('click', function () {
        state.resultJob = job;
        renderResult();
        var panel = $('result-panel');
        if (panel.scrollIntoView) panel.scrollIntoView({ behavior: 'smooth', block: 'start' });
      });
      actions.appendChild(viewBtn);
      item.appendChild(actions);
      list.appendChild(item);
    });
  }

  // ---------- Telegram settings ----------

  function applyTelegramFields(tg) {
    $('telegram-enabled').checked = !!tg.enabled;
    $('telegram-token').value = '';
    $('telegram-group-id').value = tg.group_chat_id || '';
    $('telegram-notify').checked = !!tg.notify_group;
    $('telegram-allowed').value = tg.allowed_user_ids || '';
    state.telegramLoaded = true;
    state.telegramFormDirty = false;
  }

  function renderTelegramSettings(populate) {
    var tg = state.telegram;
    if (!tg) return;
    if (populate || !state.telegramLoaded) applyTelegramFields(tg);

    var badge = $('telegram-badge');
    var badgeClass = 'badge';
    var badgeText = 'Disabled';
    if (!tg.enabled) {
      badgeText = 'Disabled';
    } else if (tg.status && tg.status.last_error) {
      badgeClass += ' badge-danger';
      badgeText = 'Connection error';
    } else if (tg.status && tg.status.running) {
      badgeClass += ' badge-ok';
      badgeText = 'Connected' + (tg.bot_username ? ' · @' + tg.bot_username : '');
    } else if (tg.bot_token_set) {
      badgeClass += ' badge-warn';
      badgeText = 'Starting…';
    } else {
      badgeClass += ' badge-danger';
      badgeText = 'Needs token';
    }
    badge.className = badgeClass;
    badge.textContent = badgeText;

    var username = (tg.status && tg.status.username) || tg.bot_username || '';
    var statusLine = '';
    if (!tg.enabled) {
      statusLine = 'Telegram integration is disabled. Save settings with “Enable Telegram integration” checked to start the bot.';
    } else if (tg.status && tg.status.last_error) {
      statusLine = 'Bot connection issue: ' + tg.status.last_error + (tg.status.running ? ' (retrying automatically)' : '');
    } else if (tg.status && tg.status.running) {
      statusLine = 'Bot connected' + (username ? ' as @' + username : '') + '. ' +
        (tg.notify_group && tg.group_chat_id ? 'New passwords will be sent only to group ' + tg.group_chat_id + '.' : 'Group notifications are off; /change still works in a private chat.');
    } else if (tg.bot_token_set) {
      statusLine = 'Bot listener is starting…';
    } else {
      statusLine = 'Save a bot token from @BotFather to start the bot.';
    }
    $('telegram-status-line').textContent = statusLine;

    $('telegram-token').placeholder = tg.bot_token_set ? 'Saved — leave blank to keep it' : '123456789:AA...';
    $('telegram-token-hint').textContent = tg.bot_token_set
      ? ('Token saved' + (username ? ' · bot @' + username : (tg.enabled ? ' · waiting for connection' : ' · integration disabled')))
      : 'Not saved yet. Create a bot with @BotFather and paste its token here.';
  }

  async function refreshTelegramSettings() {
    if (state.view !== 'dashboard') return;
    try {
      state.telegram = await api('/api/settings/telegram');
      renderTelegramSettings(false);
    } catch (e) { /* status refresh is best-effort */ }
  }

  function scheduleTelegramRefresh(delay) {
    if (telegramRefreshTimer) clearTimeout(telegramRefreshTimer);
    telegramRefreshTimer = setTimeout(function () {
      telegramRefreshTimer = null;
      refreshTelegramSettings();
    }, delay);
  }

  function setTelegramBusy(busy) {
    state.telegramBusy = busy;
    $('telegram-save-btn').disabled = busy;
    $('telegram-test-btn').disabled = busy;
    show($('telegram-busy'), busy);
  }

  function setTelegramOk(message) {
    var node = $('telegram-ok');
    node.textContent = message || '';
    show(node, !!message);
  }

  async function handleTelegramSave(ev) {
    ev.preventDefault();
    if (state.telegramBusy) return;
    setFormError('telegram-error', '');
    setTelegramOk('');
    var payload = {
      enabled: $('telegram-enabled').checked,
      bot_token: $('telegram-token').value.trim(),
      group_chat_id: $('telegram-group-id').value.trim(),
      notify_group: $('telegram-notify').checked,
      allowed_user_ids: $('telegram-allowed').value.trim()
    };
    setTelegramBusy(true);
    try {
      state.telegram = await api('/api/settings/telegram', { method: 'POST', body: payload });
      renderTelegramSettings(true);
      setTelegramOk('Telegram settings saved.' + (payload.enabled ? ' Connecting the bot…' : ''));
      scheduleTelegramRefresh(1200);
    } catch (e) {
      setFormError('telegram-error', e.message);
    } finally {
      setTelegramBusy(false);
    }
  }

  async function handleTelegramTest() {
    if (state.telegramBusy) return;
    setFormError('telegram-error', '');
    setTelegramOk('');
    setTelegramBusy(true);
    try {
      var data = await api('/api/settings/telegram/test', { method: 'POST', body: {} });
      setTelegramOk('Test message sent to group ' + data.group_chat_id +
        (data.bot_username ? ' as @' + data.bot_username : '') + '.');
      scheduleTelegramRefresh(200);
    } catch (e) {
      setFormError('telegram-error', e.message);
    } finally {
      setTelegramBusy(false);
    }
  }

  // ---------- boot ----------

  function bindEvents() {
    $('setup-form').addEventListener('submit', handleSetup);
    $('login-form').addEventListener('submit', handleLogin);
    $('logout-btn').addEventListener('click', handleLogout);
    $('toggle-add-btn').addEventListener('click', function () {
      openAddPanel($('add-device-panel').classList.contains('hidden'));
    });
    $('cancel-add-btn').addEventListener('click', function () { openAddPanel(false); });
    $('add-device-form').addEventListener('submit', handleAddDevice);
    $('select-all-ssids-btn').addEventListener('click', function () {
      collectSSIDOptions().forEach(function (o) { state.ssidSelected.add(o.ssid); });
      renderSSIDList();
    });
    $('clear-ssids-btn').addEventListener('click', function () {
      state.ssidSelected.clear();
      renderSSIDList();
    });
    $('change-form').addEventListener('submit', handleChange);
    document.querySelectorAll('input[name="change-mode"]').forEach(function (input) {
      input.addEventListener('change', syncModeFields);
    });
    $('close-result-btn').addEventListener('click', function () {
      state.resultJob = null;
      show($('result-panel'), false);
    });
    $('telegram-form').addEventListener('submit', handleTelegramSave);
    $('telegram-test-btn').addEventListener('click', handleTelegramTest);
    ['telegram-enabled', 'telegram-token', 'telegram-group-id', 'telegram-notify', 'telegram-allowed'].forEach(function (id) {
      $(id).addEventListener('input', function () { state.telegramFormDirty = true; });
      $(id).addEventListener('change', function () { state.telegramFormDirty = true; });
    });
  }

  async function init() {
    bindEvents();
    try {
      var status = await api('/api/status');
      if (status.version) $('version-label').textContent = 'v' + status.version;
      if (status.setup_required) {
        setView('setup');
        $('setup-password').focus();
      } else if (status.authenticated) {
        state.csrf = status.csrf || '';
        await enterDashboard();
      } else {
        showLoginView();
        $('login-password').focus();
      }
    } catch (e) {
      setView('loading');
      var p = $('view-loading').querySelector('p');
      if (p) p.textContent = e.message;
    }
  }

  init();
})();
