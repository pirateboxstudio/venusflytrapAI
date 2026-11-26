"""Minimal authenticated incident dashboard. Run behind HTTPS for remote access."""
import hmac
import json
import os
import secrets
import sqlite3
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent
DB = os.environ.get('WATCH_DB', str(ROOT / 'incidents.sqlite3'))
TOKEN = os.environ.get('WATCH_TOKEN', '')
MAX_BODY = 16384


def init_db():
    with sqlite3.connect(DB) as db:
        db.execute('CREATE TABLE IF NOT EXISTS incidents (id TEXT PRIMARY KEY, created TEXT NOT NULL, device TEXT NOT NULL, category TEXT NOT NULL, details TEXT NOT NULL)')


def guidance(category):
    return {
        'unknown_login': 'Change the account password from a trusted device, revoke active sessions, and enable multi-factor authentication.',
        'unknown_app': 'Disconnect the affected device from the network and run a trusted security scan. Preserve relevant logs before removing software.',
        'remote_access': 'Disconnect the affected device from the network. Review remote-access software and account sessions from a trusted device.',
        'other': 'Record what happened, preserve relevant logs, and contact a qualified incident responder if needed.',
    }[category]


class Handler(BaseHTTPRequestHandler):
    def respond(self, status, data, content_type='application/json; charset=utf-8'):
        if not isinstance(data, bytes):
            data = json.dumps(data).encode('utf-8')
        self.send_response(status)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(data)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Content-Security-Policy', "default-src 'self'; base-uri 'none'; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(data)

    def authorized(self):
        supplied = self.headers.get('Authorization', '')
        return bool(TOKEN) and hmac.compare_digest(supplied.encode('utf-8'), ('Bearer ' + TOKEN).encode('utf-8'))

    def do_GET(self):
        path = urlsplit(self.path).path
        if path in ('/', '/app.js', '/style.css'):
            filename = {'/': 'index.html', '/app.js': 'app.js', '/style.css': 'style.css'}[path]
            mime = {'/': 'text/html', '/app.js': 'text/javascript', '/style.css': 'text/css'}[path]
            return self.respond(200, (ROOT / 'static' / filename).read_bytes(), mime + '; charset=utf-8')
        if path != '/api/incidents':
            return self.respond(404, {'error': 'Not found'})
        if not self.authorized():
            return self.respond(401, {'error': 'Unauthorized'})
        with sqlite3.connect(DB) as db:
            rows = db.execute('SELECT id, created, device, category, details FROM incidents ORDER BY created DESC').fetchall()
        return self.respond(200, [{'id': r[0], 'created': r[1], 'device': r[2], 'category': r[3], 'details': r[4], 'guidance': guidance(r[3])} for r in rows])

    def do_POST(self):
        if urlsplit(self.path).path != '/api/incidents':
            return self.respond(404, {'error': 'Not found'})
        if not self.authorized():
            return self.respond(401, {'error': 'Unauthorized'})
        try:
            length = int(self.headers.get('Content-Length', '0'))
            if not 0 < length <= MAX_BODY:
                raise ValueError('Invalid request size')
            data = json.loads(self.rfile.read(length))
            if not isinstance(data, dict):
                raise ValueError('Expected an object')
            device, category, details = data.get('device'), data.get('category'), data.get('details')
            if not isinstance(device, str) or not 1 <= len(device.strip()) <= 100:
                raise ValueError('Device must be 1–100 characters')
            if category not in ('unknown_login', 'unknown_app', 'remote_access', 'other'):
                raise ValueError('Invalid category')
            if not isinstance(details, str) or not 1 <= len(details.strip()) <= 4000:
                raise ValueError('Details must be 1–4000 characters')
        except (ValueError, TypeError, UnicodeDecodeError):
            return self.respond(400, {'error': 'Invalid incident data'})
        incident_id = secrets.token_hex(16)
        created = datetime.now(timezone.utc).isoformat()
        with sqlite3.connect(DB) as db:
            db.execute('INSERT INTO incidents VALUES (?, ?, ?, ?, ?)', (incident_id, created, device.strip(), category, details.strip()))
        return self.respond(201, {'id': incident_id})


def main():
    if len(TOKEN) < 32:
        raise SystemExit('Set WATCH_TOKEN to a random secret of at least 32 characters.')
    init_db()
    host = os.environ.get('WATCH_HOST', '127.0.0.1')
    port = int(os.environ.get('WATCH_PORT', '8765'))
    print(f'Listening on http://{host}:{port}', flush=True)
    ThreadingHTTPServer((host, port), Handler).serve_forever()


if __name__ == '__main__':
    main()
