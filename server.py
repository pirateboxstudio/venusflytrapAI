"""Device Watch monitoring server and dashboard API.

The server stores observations, learns per-device baselines, scores anomalies,
deduplicates alerts, and queues containment commands for the endpoint agent.
It is not a sandbox and does not make an endpoint tamper-proof.
"""
import hmac
import ipaddress
import json
import os
import secrets
import sqlite3
import sys
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))
import detection

ROOT = Path(__file__).resolve().parent
DB = os.environ.get('WATCH_DB', str(ROOT / 'watch.sqlite3'))
TOKEN = os.environ.get('WATCH_TOKEN', '')
AGENT_TOKEN = os.environ.get('WATCH_AGENT_TOKEN', '') or TOKEN
MAX_BODY = 4 * 1024 * 1024
OFFLINE_AFTER = timedelta(seconds=120)
ACTIONS = {'block_ip', 'unblock_ip', 'kill_process', 'quarantine_file', 'collect_forensics',
           'isolate_network', 'restore_network', 'lock_device'}
WINDOWS_ACTIONS = {'block_ip', 'unblock_ip', 'kill_process', 'quarantine_file', 'collect_forensics'}
ANDROID_ACTIONS = {'collect_forensics', 'isolate_network', 'restore_network', 'lock_device'}


def utcnow():
    return datetime.now(timezone.utc)


def now_iso():
    return utcnow().isoformat()


def connect():
    db = sqlite3.connect(DB, timeout=20)
    db.row_factory = sqlite3.Row
    db.execute('PRAGMA busy_timeout=20000')
    db.execute('PRAGMA journal_mode=WAL')
    return db


def init_db():
    with connect() as db:
        db.executescript('''
        CREATE TABLE IF NOT EXISTS devices (
            device TEXT PRIMARY KEY, hostname TEXT, os TEXT, first_seen TEXT NOT NULL,
            last_seen TEXT NOT NULL, observations INTEGER NOT NULL DEFAULT 0,
            anomaly INTEGER NOT NULL DEFAULT 0, platform TEXT NOT NULL DEFAULT 'windows',
            capabilities TEXT NOT NULL DEFAULT '[]');
        CREATE TABLE IF NOT EXISTS observations (
            id INTEGER PRIMARY KEY AUTOINCREMENT, device TEXT NOT NULL,
            ts TEXT NOT NULL, data TEXT NOT NULL);
        CREATE INDEX IF NOT EXISTS observations_device ON observations(device, id DESC);
        CREATE TABLE IF NOT EXISTS alerts (
            id TEXT PRIMARY KEY, device TEXT NOT NULL, created TEXT NOT NULL,
            last_seen TEXT NOT NULL, signature TEXT NOT NULL, kind TEXT NOT NULL,
            title TEXT NOT NULL, severity TEXT NOT NULL, score INTEGER NOT NULL,
            details TEXT NOT NULL, evidence TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'open', count INTEGER NOT NULL DEFAULT 1);
        CREATE INDEX IF NOT EXISTS alerts_signature ON alerts(device, signature, status);
        CREATE TABLE IF NOT EXISTS baseline (
            device TEXT NOT NULL, kind TEXT NOT NULL, key TEXT NOT NULL,
            count INTEGER NOT NULL DEFAULT 0, first_seen TEXT NOT NULL,
            last_seen TEXT NOT NULL, PRIMARY KEY (device, kind, key));
        CREATE TABLE IF NOT EXISTS allowlist (
            device TEXT NOT NULL, signature TEXT NOT NULL, created TEXT NOT NULL,
            PRIMARY KEY (device, signature));
        CREATE TABLE IF NOT EXISTS commands (
            id TEXT PRIMARY KEY, device TEXT NOT NULL, action TEXT NOT NULL,
            params TEXT NOT NULL, created TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending',
            dispatched TEXT, completed TEXT, result TEXT);
        CREATE INDEX IF NOT EXISTS commands_pending ON commands(device, status);
        ''')
        columns = {row['name'] for row in db.execute('PRAGMA table_info(devices)')}
        if 'platform' not in columns:
            db.execute("ALTER TABLE devices ADD COLUMN platform TEXT NOT NULL DEFAULT 'windows'")
        if 'capabilities' not in columns:
            db.execute("ALTER TABLE devices ADD COLUMN capabilities TEXT NOT NULL DEFAULT '[]'")


def bearer(header):
    if not header or not header.startswith('Bearer '):
        return ''
    return header[7:].strip()


def check(token, expected):
    return bool(expected) and hmac.compare_digest(token.encode(), expected.encode())


def valid_ip(value):
    try:
        address = ipaddress.ip_address(str(value))
    except ValueError:
        return None
    if address.is_loopback or address.is_multicast or address.is_unspecified:
        return None
    return str(address)


def validate_command(action, params, platform='windows'):
    allowed = ANDROID_ACTIONS if platform == 'android' else WINDOWS_ACTIONS
    if action not in allowed:
        raise ValueError(f'Action {action} is not supported on {platform}')
    if not isinstance(params, dict):
        raise ValueError('params must be an object')
    if action in ('block_ip', 'unblock_ip'):
        address = valid_ip(params.get('ip'))
        if not address:
            raise ValueError('A valid, non-loopback IP address is required')
        minutes = params.get('minutes', 60)
        if not isinstance(minutes, int) or not 5 <= minutes <= 1440:
            raise ValueError('minutes must be between 5 and 1440')
        return {'ip': address, 'minutes': minutes}
    if action == 'kill_process':
        pid = params.get('pid')
        if not isinstance(pid, int) or pid <= 4:
            raise ValueError('A non-protected numeric PID is required')
        name = params.get('name')
        if name is not None and (not isinstance(name, str) or len(name) > 260):
            raise ValueError('Invalid process name')
        return {'pid': pid, 'name': name or ''}
    if action == 'quarantine_file':
        path = params.get('path')
        if not isinstance(path, str) or not 1 <= len(path) <= 1000:
            raise ValueError('A file path is required')
        return {'path': path}
    if action == 'isolate_network':
        minutes = params.get('minutes', 15)
        if not isinstance(minutes, int) or not 5 <= minutes <= 120:
            raise ValueError('minutes must be between 5 and 120')
        return {'minutes': minutes}
    return {}


def analyse(device, observation, agent_version):
    if not isinstance(observation, dict):
        raise ValueError('observation must be an object')
    stamp = now_iso()
    platform = 'android' if str(observation.get('platform', '')).lower() == 'android' else 'windows'
    android = observation.get('android') if isinstance(observation.get('android'), dict) else {}
    capabilities = [str(item) for item in (android.get('capabilities') or []) if str(item) in ACTIONS][:20]
    with connect() as db:
        device_row = db.execute('SELECT observations FROM devices WHERE device=?', (device,)).fetchone()
        seen = device_row['observations'] if device_row else 0
        counts = {(row['kind'], row['key']): row['count'] for row in
                  db.execute('SELECT kind, key, count FROM baseline WHERE device=?', (device,))}
        allow = {row['signature'] for row in
                 db.execute('SELECT signature FROM allowlist WHERE device=?', (device,))}
        findings, anomaly = detection.analyze(observation, counts, seen, allow)
        cutoff = (utcnow() - timedelta(hours=1)).isoformat()
        reported = []
        for finding in findings:
            existing = db.execute(
                'SELECT id FROM alerts WHERE device=? AND signature=? AND status!=\'resolved\' '
                'AND last_seen>=? ORDER BY last_seen DESC LIMIT 1',
                (device, finding.signature, cutoff),
            ).fetchone()
            if existing:
                db.execute(
                    'UPDATE alerts SET last_seen=?, count=count+1, severity=?, score=?, details=?, evidence=? WHERE id=?',
                    (stamp, finding.severity, finding.score, finding.details,
                     json.dumps(finding.evidence), existing['id']),
                )
                alert_id = existing['id']
            else:
                alert_id = secrets.token_hex(12)
                db.execute(
                    'INSERT INTO alerts (id, device, created, last_seen, signature, kind, title, '
                    'severity, score, details, evidence) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                    (alert_id, device, stamp, stamp, finding.signature, finding.kind, finding.title,
                     finding.severity, finding.score, finding.details, json.dumps(finding.evidence)),
                )
            reported.append({'id': alert_id, 'title': finding.title, 'severity': finding.severity})
        for kind, key in detection.identities(observation):
            db.execute(
                'INSERT INTO baseline (device, kind, key, count, first_seen, last_seen) VALUES (?, ?, ?, 1, ?, ?) '
                'ON CONFLICT(device, kind, key) DO UPDATE SET count=MIN(count+1, 1000000), '
                'last_seen=excluded.last_seen',
                (device, kind, key, stamp, stamp),
            )
        hostname = str(observation.get('hostname') or device)[:200]
        os_name = str(observation.get('os') or '')[:200]
        db.execute(
            'INSERT INTO devices (device, hostname, os, first_seen, last_seen, observations, anomaly, '
            'platform, capabilities) VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?) '
            'ON CONFLICT(device) DO UPDATE SET hostname=excluded.hostname, os=excluded.os, '
            'last_seen=excluded.last_seen, observations=observations+1, anomaly=excluded.anomaly, '
            'platform=excluded.platform, capabilities=excluded.capabilities',
            (device, hostname, os_name, stamp, stamp, anomaly, platform, json.dumps(capabilities)),
        )
        payload = json.dumps(observation)
        if len(payload) <= 3_000_000:
            db.execute('INSERT INTO observations (device, ts, data) VALUES (?, ?, ?)', (device, stamp, payload))
        db.execute(
            'DELETE FROM observations WHERE device=? AND id NOT IN '
            '(SELECT id FROM observations WHERE device=? ORDER BY id DESC LIMIT 10)',
            (device, device),
        )
        db.execute(
            'UPDATE commands SET status=\'pending\', dispatched=NULL WHERE device=? '
            'AND status=\'dispatched\' AND dispatched < ?',
            (device, (utcnow() - timedelta(minutes=5)).isoformat()),
        )
        commands = [dict(row) for row in db.execute(
            'SELECT id, action, params FROM commands WHERE device=? AND status=\'pending\' ORDER BY created LIMIT 10',
            (device,),
        )]
        if commands:
            marks = ','.join('?' for _ in commands)
            db.execute(f'UPDATE commands SET status=\'dispatched\', dispatched=? WHERE id IN ({marks})',
                       [stamp, *[c['id'] for c in commands]])
        db.commit()
    for command in commands:
        command['params'] = json.loads(command['params'])
    return {
        'anomaly': anomaly,
        'learning': seen < detection.WARMUP_OBSERVATIONS,
        'observations_seen': seen + 1,
        'alerts': reported[:10],
        'commands': commands,
    }


class Handler(BaseHTTPRequestHandler):
    server_version = 'DeviceWatch/0.3'

    def respond(self, status, data, content_type='application/json; charset=utf-8'):
        if not isinstance(data, bytes):
            data = json.dumps(data).encode('utf-8')
        self.send_response(status)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(data)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('X-Frame-Options', 'DENY')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header('Content-Security-Policy',
                         "default-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
        self.end_headers()
        self.wfile.write(data)

    def read_json(self, limit=MAX_BODY):
        length = int(self.headers.get('Content-Length', '0'))
        if not 0 < length <= limit:
            raise ValueError('Invalid request size')
        try:
            value = json.loads(self.rfile.read(length))
        except (json.JSONDecodeError, UnicodeDecodeError):
            raise ValueError('Invalid JSON')
        if not isinstance(value, dict):
            raise ValueError('Expected a JSON object')
        return value

    def is_dashboard(self):
        return check(bearer(self.headers.get('Authorization')), TOKEN)

    def is_agent(self):
        return check(bearer(self.headers.get('Authorization')), AGENT_TOKEN)

    def do_GET(self):
        path = urlsplit(self.path).path
        static = {
            '/': ('index.html', 'text/html; charset=utf-8'),
            '/app.js': ('app.js', 'text/javascript; charset=utf-8'),
            '/style.css': ('style.css', 'text/css; charset=utf-8'),
            '/manifest.webmanifest': ('manifest.webmanifest', 'application/manifest+json'),
            '/sw.js': ('sw.js', 'text/javascript; charset=utf-8'),
            '/icon.svg': ('icon.svg', 'image/svg+xml'),
        }
        if path in static:
            filename, mime = static[path]
            return self.respond(200, (ROOT / 'static' / filename).read_bytes(), mime)
        if not self.is_dashboard():
            return self.respond(401, {'error': 'Unauthorized'})
        if path == '/api/devices':
            rows = connect().execute(
                'SELECT d.*, (SELECT COUNT(*) FROM alerts a WHERE a.device=d.device AND a.status=\'open\') AS open_alerts '
                'FROM devices d ORDER BY d.last_seen DESC'
            ).fetchall()
        elif path == '/api/summary':
            db = connect()
            counts = {row['severity']: row['n'] for row in db.execute(
                'SELECT severity, COUNT(*) AS n FROM alerts WHERE status=\'open\' GROUP BY severity')}
            devices = db.execute('SELECT COUNT(*) AS n FROM devices').fetchone()['n']
            open_total = db.execute('SELECT COUNT(*) AS n FROM alerts WHERE status=\'open\'').fetchone()['n']
            return self.respond(200, {'devices': devices, 'open_alerts': open_total,
                                      'by_severity': counts, 'server_time': now_iso()})
        elif path == '/api/alerts':
            params = parse_qs(urlsplit(self.path).query)
            status = params.get('status', ['open'])[0]
            if status not in ('open', 'acked', 'all'):
                status = 'open'
            sql = ('SELECT a.*, d.hostname, d.platform FROM alerts a LEFT JOIN devices d ON d.device=a.device '
                   + ('' if status == 'all' else 'WHERE a.status=? ') +
                   'ORDER BY CASE a.severity WHEN \'critical\' THEN 0 WHEN \'high\' THEN 1 '
                   'WHEN \'medium\' THEN 2 ELSE 3 END, a.last_seen DESC LIMIT 200')
            rows = connect().execute(sql, () if status == 'all' else (status,)).fetchall()
            result = []
            for row in rows:
                item = dict(row)
                try:
                    item['evidence'] = json.loads(item['evidence'])
                except (TypeError, ValueError):
                    item['evidence'] = {}
                result.append(item)
            return self.respond(200, result)
        elif path == '/api/observations/latest':
            device = parse_qs(urlsplit(self.path).query).get('device', [''])[0]
            row = connect().execute(
                'SELECT ts, data FROM observations WHERE device=? ORDER BY id DESC LIMIT 1', (device,)
            ).fetchone()
            if not row:
                return self.respond(404, {'error': 'No observation for that device'})
            return self.respond(200, {'ts': row['ts'], 'observation': json.loads(row['data'])})
        elif path == '/api/commands':
            device = parse_qs(urlsplit(self.path).query).get('device', [''])[0]
            rows = connect().execute(
                'SELECT id, device, action, params, created, status, completed, result FROM commands '
                + ('WHERE device=? ' if device else '')
                + 'ORDER BY created DESC LIMIT 50', (device,) if device else ()
            ).fetchall()
            return self.respond(200, [dict(row) for row in rows])
        else:
            return self.respond(404, {'error': 'Not found'})
        return self.respond(200, [dict(row) for row in rows])

    def do_POST(self):
        path = urlsplit(self.path).path
        try:
            if path == '/api/agent/observations':
                if not self.is_agent():
                    return self.respond(401, {'error': 'Unauthorized agent'})
                body = self.read_json()
                device = body.get('device')
                if not isinstance(device, str) or not 1 <= len(device.strip()) <= 100:
                    raise ValueError('Invalid device name')
                result = analyse(device.strip(), body.get('observation'), str(body.get('agent_version') or ''))
                return self.respond(200, result)
            if path == '/api/agent/results':
                if not self.is_agent():
                    return self.respond(401, {'error': 'Unauthorized agent'})
                body = self.read_json(64 * 1024)
                command_id = body.get('command_id')
                device = body.get('device')
                status = body.get('status')
                result = body.get('result')
                if status not in ('completed', 'failed') or not isinstance(result, dict):
                    raise ValueError('Invalid command result')
                if not isinstance(command_id, str) or not isinstance(device, str):
                    raise ValueError('Invalid command result')
                with connect() as db:
                    row = db.execute('SELECT id FROM commands WHERE id=? AND device=?', (command_id, device)).fetchone()
                    if not row:
                        return self.respond(404, {'error': 'Unknown command'})
                    db.execute('UPDATE commands SET status=?, completed=?, result=? WHERE id=?',
                               (status, now_iso(), json.dumps(result), command_id))
                    db.commit()
                return self.respond(200, {'ok': True})
            if not self.is_dashboard():
                return self.respond(401, {'error': 'Unauthorized'})
            body = self.read_json(64 * 1024)
            if path == '/api/commands':
                device = body.get('device')
                action = body.get('action')
                if not isinstance(device, str) or not isinstance(action, str):
                    raise ValueError('device and action are required')
                with connect() as db:
                    device_row = db.execute('SELECT platform FROM devices WHERE device=?', (device,)).fetchone()
                    if not device_row:
                        return self.respond(404, {'error': 'Unknown device'})
                    params = validate_command(action, body.get('params') or {},
                                              device_row['platform'] or 'windows')
                    pending = db.execute(
                        'SELECT COUNT(*) AS n FROM commands WHERE device=? AND status=\'pending\'', (device,)
                    ).fetchone()['n']
                    if pending >= 20:
                        return self.respond(429, {'error': 'Too many queued commands'})
                    command_id = secrets.token_hex(12)
                    db.execute('INSERT INTO commands (id, device, action, params, created) VALUES (?, ?, ?, ?, ?)',
                               (command_id, device, action, json.dumps(params), now_iso()))
                    db.commit()
                return self.respond(201, {'id': command_id, 'status': 'pending'})
            if path.startswith('/api/alerts/') and path.endswith('/ack'):
                alert_id = path[len('/api/alerts/'):-len('/ack')]
                with connect() as db:
                    updated = db.execute('UPDATE alerts SET status=\'acked\' WHERE id=?', (alert_id,)).rowcount
                    db.commit()
                if not updated:
                    return self.respond(404, {'error': 'Unknown alert'})
                return self.respond(200, {'ok': True})
            if path.startswith('/api/alerts/') and path.endswith('/allow'):
                alert_id = path[len('/api/alerts/'):-len('/allow')]
                with connect() as db:
                    row = db.execute('SELECT device, signature FROM alerts WHERE id=?', (alert_id,)).fetchone()
                    if not row:
                        return self.respond(404, {'error': 'Unknown alert'})
                    db.execute('INSERT OR IGNORE INTO allowlist (device, signature, created) VALUES (?, ?, ?)',
                               (row['device'], row['signature'], now_iso()))
                    db.execute('UPDATE alerts SET status=\'acked\' WHERE id=?', (alert_id,))
                    db.commit()
                return self.respond(200, {'ok': True})
            return self.respond(404, {'error': 'Not found'})
        except ValueError as exc:
            return self.respond(400, {'error': str(exc)})


def main():
    if len(TOKEN) < 32:
        raise SystemExit('Set WATCH_TOKEN to a random secret of at least 32 characters.')
    init_db()
    host = os.environ.get('WATCH_HOST', '127.0.0.1')
    port = int(os.environ.get('WATCH_PORT', '8765'))
    print(f'Device Watch listening on http://{host}:{port}', flush=True)
    ThreadingHTTPServer((host, port), Handler).serve_forever()


if __name__ == '__main__':
    main()

