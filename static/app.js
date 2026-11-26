'use strict';

let token = sessionStorage.getItem('deviceWatchToken') || '';
let refreshTimer = null;
let refreshing = false;
let deviceCache = {};

const $ = (id) => document.getElementById(id);

function node(tag, className, text) {
  const element = document.createElement(tag);
  if (className) element.className = className;
  if (text !== undefined) element.textContent = text;
  return element;
}

async function api(path, options = {}) {
  if (!token) throw new Error('Connect with the dashboard token first.');
  const headers = { 'Authorization': `Bearer ${token}`, 'Content-Type': 'application/json' };
  const response = await fetch(path, { ...options, headers });
  let body = null;
  try { body = await response.json(); } catch (error) { body = null; }
  if (response.status === 401) throw new Error('Invalid dashboard token.');
  if (!response.ok) throw new Error((body && body.error) || `Request failed (${response.status}).`);
  return body;
}

function toast(message) {
  const element = $('toast');
  element.textContent = message;
  element.classList.add('show');
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => element.classList.remove('show'), 5000);
}

function when(value) {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return 'unknown';
  const seconds = Math.round((Date.now() - date.getTime()) / 1000);
  if (seconds < 60) return `${Math.max(seconds, 0)}s ago`;
  if (seconds < 3600) return `${Math.round(seconds / 60)}m ago`;
  if (seconds < 86400) return `${Math.round(seconds / 3600)}h ago`;
  return date.toLocaleString();
}

function online(device) {
  return Date.now() - new Date(device.last_seen).getTime() < 120000;
}

function platformOf(value) {
  return value && value.platform === 'android' ? 'android' : 'windows';
}

function capabilitiesOf(device) {
  try {
    const parsed = JSON.parse((device && device.capabilities) || '[]');
    return Array.isArray(parsed) ? parsed : [];
  } catch (error) {
    return [];
  }
}

function androidActions(device, actions) {
  const caps = capabilitiesOf(device);
  if (caps.includes('isolate_network')) {
    const isolate = node('button', 'danger small', 'Isolate network');
    isolate.addEventListener('click', () => {
      if (!confirm('Block network traffic for all other apps on this phone for 15 minutes? Calls, messages over Wi-Fi and updates will stop. Device Watch keeps its own connection.')) return;
      send(device.device, 'isolate_network', { minutes: 15 });
    });
    actions.append(isolate);
  }
  if (caps.includes('restore_network')) {
    const restore = node('button', 'secondary small', 'Restore network');
    restore.addEventListener('click', () => send(device.device, 'restore_network', {}));
    actions.append(restore);
  }
  if (caps.includes('lock_device')) {
    const lock = node('button', 'secondary small', 'Lock device');
    lock.addEventListener('click', () => {
      if (!confirm('Lock this Android device now?')) return;
      send(device.device, 'lock_device', {});
    });
    actions.append(lock);
  }
}

function renderDevices(devices) {
  const container = $('devices');
  container.replaceChildren();
  if (!devices.length) {
    container.append(node('p', 'muted', 'No devices yet. Start the agent on your Windows PC.'));
    return;
  }
  for (const device of devices) {
    const card = node('article', 'device-card');
    const heading = node('div', 'device-head');
    heading.append(node('strong', '', device.hostname || device.device));
    heading.append(node('span', `pill ${platformOf(device)}`, platformOf(device) === 'android' ? 'Android' : 'Windows'));
    heading.append(node('span', online(device) ? 'pill online' : 'pill offline',
      online(device) ? 'Online' : 'Offline'));
    card.append(heading);
    card.append(node('p', 'muted', device.os || 'Windows'));
    const anomaly = Number(device.anomaly) || 0;
    const bar = node('div', 'bar');
    const fill = node('div', anomaly >= 70 ? 'fill critical' : anomaly >= 45 ? 'fill high' : 'fill');
    fill.style.width = `${Math.min(anomaly, 100)}%`;
    bar.append(fill);
    card.append(bar);
    card.append(node('p', 'muted', `Anomaly score ${anomaly}/100 · ${device.open_alerts || 0} open alert(s) · ${when(device.last_seen)}`));
    if ((Number(device.observations) || 0) < 20) {
      card.append(node('p', 'learning', `Learning baseline (${device.observations || 0}/20 observations)`));
    }
    const actions = node('div', 'actions');
    const evidence = node('button', 'secondary small', 'Collect evidence');
    evidence.addEventListener('click', () => send(device.device, 'collect_forensics', {}));
    actions.append(evidence);
    if (platformOf(device) === 'android') androidActions(device, actions);
    card.append(actions);
    container.append(card);
  }
}

function severityBadge(severity) {
  return node('span', `badge ${severity}`, String(severity).toUpperCase());
}

function renderEvidence(evidence) {
  const details = node('details');
  details.append(node('summary', '', 'Evidence'));
  const list = node('dl', 'evidence');
  for (const [key, value] of Object.entries(evidence || {})) {
    const shown = value === null || value === undefined ? '—'
      : typeof value === 'object' ? JSON.stringify(value) : String(value);
    list.append(node('dt', '', key.replaceAll('_', ' ')));
    list.append(node('dd', '', shown));
  }
  details.append(list);
  return details;
}

async function send(device, action, params) {
  try {
    await api('/api/commands', {
      method: 'POST',
      body: JSON.stringify({ device, action, params }),
    });
    toast(`Queued ${action.replaceAll('_', ' ')}. The agent applies it within one interval.`);
    await refresh();
  } catch (error) {
    toast(error.message);
  }
}

function alertActions(alert) {
  const actions = node('div', 'actions');
  const evidence = alert.evidence || {};
  const cached = deviceCache[alert.device] || {};
  const device = { ...cached, device: alert.device, platform: alert.platform || cached.platform || 'windows' };
  const platform = platformOf(device);

  if (platform === 'android') {
    androidActions(device, actions);
  } else {
    if (evidence.remote_ip) {
      const block = node('button', 'danger small', 'Block address');
      block.addEventListener('click', () => {
        if (!confirm(`Block all traffic to and from ${evidence.remote_ip} for 60 minutes?`)) return;
        send(alert.device, 'block_ip', { ip: evidence.remote_ip, minutes: 60 });
      });
      actions.append(block);
    }
    if (evidence.pid && ['suspicious_execution', 'remote_access_tool', 'masquerading_process', 'new_destination'].includes(alert.kind)) {
      const stop = node('button', 'danger small', 'Stop process');
      stop.addEventListener('click', () => {
        if (!confirm(`Stop PID ${evidence.pid} (${evidence.name || evidence.process_name || 'unknown'})? Unsaved work in it will be lost.`)) return;
        send(alert.device, 'kill_process', { pid: evidence.pid, name: evidence.name || evidence.process_name || '' });
      });
      actions.append(stop);
    }
    if (evidence.path) {
      const quarantine = node('button', 'secondary small', 'Quarantine copy');
      quarantine.addEventListener('click', () => send(alert.device, 'quarantine_file', { path: evidence.path }));
      actions.append(quarantine);
    }
    if (alert.kind === 'new_autorun' && evidence.command) {
      const copy = node('button', 'secondary small', 'Copy path');
      copy.addEventListener('click', () => {
        navigator.clipboard?.writeText(evidence.command);
        toast('Path copied.');
      });
      actions.append(copy);
    }
  }
  const forensics = node('button', 'secondary small', 'Collect evidence');
  forensics.addEventListener('click', () => send(alert.device, 'collect_forensics', {}));
  actions.append(forensics);

  const ack = node('button', 'secondary small', 'Acknowledge');
  ack.addEventListener('click', () => act(`/api/alerts/${alert.id}/ack`));
  actions.append(ack);

  const allow = node('button', 'secondary small', 'Mark as expected');
  allow.addEventListener('click', () => {
    if (!confirm('Stop alerting for this exact behaviour on this device?')) return;
    act(`/api/alerts/${alert.id}/allow`);
  });
  actions.append(allow);
  return actions;
}

async function act(path) {
  try {
    await api(path, { method: 'POST', body: '{}' });
    toast('Updated.');
    await refresh();
  } catch (error) {
    toast(error.message);
  }
}

function renderAlerts(alerts) {
  const container = $('alerts');
  container.replaceChildren();
  if (!alerts.length) {
    container.append(node('p', 'muted', 'No alerts at this level.'));
    return;
  }
  for (const alert of alerts) {
    const card = node('article', `alert ${alert.severity}`);
    const head = node('div', 'alert-head');
    head.append(severityBadge(alert.severity));
    head.append(node('h3', '', alert.title));
    if (Number(alert.count) > 1) head.append(node('span', 'count', `×${alert.count}`));
    if (alert.status === 'acked') head.append(node('span', 'pill', 'Acknowledged'));
    card.append(head);
    card.append(node('p', 'meta', `${alert.device} · ${platformOf({ platform: alert.platform })} · last seen ${when(alert.last_seen)} · first seen ${when(alert.created)}`));
    card.append(node('p', '', alert.details));
    card.append(renderEvidence(alert.evidence));
    card.append(alertActions(alert));
    container.append(card);
  }
}

function renderCommands(commands) {
  const container = $('commands');
  container.replaceChildren();
  if (!commands.length) {
    container.append(node('p', 'muted', 'No response actions yet.'));
    return;
  }
  for (const command of commands.slice(0, 20)) {
    const row = node('div', 'command-row');
    row.append(node('span', `badge ${command.status === 'failed' ? 'critical' : 'low'}`, command.status));
    row.append(node('strong', '', `${command.device} · ${command.action.replaceAll('_', ' ')}`));
    row.append(node('span', 'muted', command.completed ? when(command.completed) : when(command.created)));
    if (command.result) {
      let result = command.result;
      try { result = JSON.parse(result); } catch (error) { /* keep text */ }
      row.append(node('p', 'muted', typeof result === 'string' ? result : JSON.stringify(result)));
    }
    container.append(row);
  }
}


async function refresh() {
  if (refreshing) return;
  refreshing = true;
  try {
    const [summary, devices, alerts, commands] = await Promise.all([
      api('/api/summary'),
      api('/api/devices'),
      api(`/api/alerts?status=${$('show-all').checked ? 'all' : 'open'}`),
      api('/api/commands'),
    ]);
    $('stat-devices').textContent = summary.devices;
    $('stat-open').textContent = summary.open_alerts;
    $('stat-high').textContent = (summary.by_severity.critical || 0) + (summary.by_severity.high || 0);
    $('stat-learning').textContent = devices.filter((d) => (Number(d.observations) || 0) < 20).length;
    $('server-time').textContent = `Server time ${new Date(summary.server_time).toLocaleTimeString()}`;
    deviceCache = Object.fromEntries(devices.map((device) => [device.device, device]));
    renderDevices(devices);
    renderAlerts(alerts);
    renderCommands(commands);
    $('connection').textContent = 'Connected';
    $('connection').className = 'pill online';
    $('login-status').textContent = '';
  } catch (error) {
    $('connection').textContent = 'Disconnected';
    $('connection').className = 'pill offline';
    if (error.message.includes('token')) {
      $('login-status').textContent = error.message;
      token = '';
      sessionStorage.removeItem('deviceWatchToken');
      $('dashboard').hidden = true;
      $('login').hidden = false;
    } else {
      toast(error.message);
    }
  } finally {
    refreshing = false;
  }
}

function start() {
  $('login').hidden = true;
  $('dashboard').hidden = false;
  refresh();
  clearInterval(refreshTimer);
  refreshTimer = setInterval(refresh, 5000);
}

$('login-form').addEventListener('submit', (event) => {
  event.preventDefault();
  token = $('token').value.trim();
  $('token').value = '';
  sessionStorage.setItem('deviceWatchToken', token);
  start();
});

$('refresh').addEventListener('click', refresh);
$('show-all').addEventListener('change', refresh);

if (token) {
  start();
} else {
  $('login').hidden = false;
}

if ('serviceWorker' in navigator) {
  window.addEventListener('load', () => {
    navigator.serviceWorker.register('/sw.js').catch(() => {
      /* Offline shell is optional; the dashboard still works without it. */
    });
  });
}

