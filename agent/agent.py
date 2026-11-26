"""Device Watch endpoint agent.

Collects observations on Windows, sends them to the Device Watch server for
behavioural analysis, and executes only the containment actions queued through
the authenticated dashboard. It never initiates connections to a suspect's
device.
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import platform
import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone

VERSION = '0.2.0'
BASE = Path(__file__).resolve().parent.parent
COLLECT = Path(__file__).resolve().parent / 'collect.ps1'
ALLOWED_ACTIONS = {'block_ip', 'unblock_ip', 'kill_process', 'quarantine_file', 'collect_forensics'}


def utcnow():
    return datetime.now(timezone.utc)


def log(message):
    print(f'[{utcnow().strftime("%Y-%m-%d %H:%M:%S")}] {message}', flush=True)


class Agent:
    def __init__(self, server, token, device, interval, once=False, fixture=None,
                 evidence_dir=None, queue_file=None):
        self.server = server.rstrip('/')
        self.token = token
        self.device = device
        self.interval = max(5, interval)
        self.once = once
        self.fixture = Path(fixture) if fixture else None
        self.evidence_dir = Path(evidence_dir or BASE / 'evidence')
        self.queue_file = Path(queue_file or BASE / 'agent-queue.jsonl')
        self.blocks_file = self.evidence_dir / 'active_blocks.json'
        self.evidence_dir.mkdir(parents=True, exist_ok=True)

    # ---------------------------------------------------------------- transport
    def request(self, path, payload, timeout=90):
        data = json.dumps(payload).encode('utf-8')
        req = urllib.request.Request(
            self.server + path, data=data, method='POST',
            headers={'Authorization': f'Bearer {self.token}', 'Content-Type': 'application/json'},
        )
        with urllib.request.urlopen(req, timeout=timeout) as response:
            return json.loads(response.read().decode('utf-8'))

    # --------------------------------------------------------------- collection
    def collect(self):
        if self.fixture:
            return json.loads(self.fixture.read_text(encoding='utf-8'))
        if os.name != 'nt':
            raise SystemExit('Collection is implemented for Windows. Use --fixture for a replay test.')
        output = self.evidence_dir / f'.observation-{os.getpid()}.json'
        try:
            command = [
                'powershell', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
                '-File', str(COLLECT), '-OutputPath', str(output),
            ]
            result = subprocess.run(command, capture_output=True, text=True, timeout=120)
            if not output.exists():
                raise RuntimeError(f'Collector failed: {result.stderr.strip()[-500:]}')
            return json.loads(output.read_text(encoding='utf-8'))
        finally:
            output.unlink(missing_ok=True)

    # ------------------------------------------------------------------ evidence
    def save_evidence(self, name, document):
        stamp = utcnow().strftime('%Y%m%dT%H%M%SZ')
        target = self.evidence_dir / f'{stamp}-{name}.json'
        target.write_text(json.dumps(document, indent=2), encoding='utf-8')
        return str(target)


    # ------------------------------------------------------------------ commands
    def execute(self, command):
        action = command.get('action')
        params = command.get('params') or {}
        started = utcnow().isoformat()
        try:
            if action not in ALLOWED_ACTIONS:
                raise ValueError(f'Unsupported action: {action}')
            handler = getattr(self, f'action_{action}')
            result = handler(params)
            status = 'completed'
        except Exception as exc:  # reported to the dashboard, not raised
            result = {'error': str(exc)[:1000]}
            status = 'failed'
        record = {
            'command_id': command.get('id'), 'device': self.device, 'action': action,
            'status': status, 'result': result, 'started': started, 'finished': utcnow().isoformat(),
        }
        self.save_evidence(f'command-{action}', record)
        return record

    def action_block_ip(self, params):
        address = ipaddress.ip_address(str(params.get('ip', '')))
        if address.is_loopback or address.is_multicast or address.is_unspecified:
            raise ValueError('Refusing to block a loopback, multicast or unspecified address')
        minutes = min(max(int(params.get('minutes', 60)), 5), 1440)
        script = f'''
$name = "DeviceWatch Block {address}"
Get-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue | Remove-NetFirewallRule
New-NetFirewallRule -DisplayName $name -Direction Outbound -RemoteAddress {address} -Action Block -Profile Any | Out-Null
New-NetFirewallRule -DisplayName $name -Direction Inbound -RemoteAddress {address} -Action Block -Profile Any | Out-Null
'''
        self._powershell(script)
        blocks = self._load_blocks()
        blocks[str(address)] = (utcnow() + timedelta(minutes=minutes)).isoformat()
        self._save_blocks(blocks)
        return {'blocked': str(address), 'minutes': minutes, 'expires': blocks[str(address)],
                'note': 'Existing connections may stay open until the process is stopped.'}

    def action_unblock_ip(self, params):
        address = ipaddress.ip_address(str(params.get('ip', '')))
        script = f'Get-NetFirewallRule -DisplayName "DeviceWatch Block {address}" -ErrorAction SilentlyContinue | Remove-NetFirewallRule'
        self._powershell(script)
        blocks = self._load_blocks()
        blocks.pop(str(address), None)
        self._save_blocks(blocks)
        return {'unblocked': str(address)}

    def action_kill_process(self, params):
        pid = int(params.get('pid'))
        expected = str(params.get('name') or '')
        if pid <= 4:
            raise ValueError('Refusing to stop a protected system process')
        query = self._powershell(f'Get-CimInstance Win32_Process -Filter "ProcessId = {pid}" | Select-Object -ExpandProperty Name')
        lines = (query.stdout or '').strip().splitlines()
        actual = lines[0].strip() if lines else ''
        if not actual:
            return {'pid': pid, 'status': 'already_exited'}
        if expected and actual.lower() != expected.lower():
            raise ValueError(f'PID {pid} is now {actual}, expected {expected}; refusing to stop it')
        self._powershell(f'Stop-Process -Id {pid} -Force -ErrorAction Stop')
        return {'pid': pid, 'name': actual, 'status': 'stopped'}

    def action_quarantine_file(self, params):
        path = Path(str(params.get('path') or ''))
        if not path.is_file():
            raise ValueError('File does not exist')
        digest = hashlib.sha256()
        with path.open('rb') as source:
            for chunk in iter(lambda: source.read(1024 * 1024), b''):
                digest.update(chunk)
        target = self.evidence_dir / 'quarantine' / f'{digest.hexdigest()}_{path.name}'
        target.parent.mkdir(exist_ok=True)
        if not target.exists():
            shutil.copy2(path, target)
            os.chmod(target, 0o444)
        return {'source': str(path), 'quarantine_copy': str(target), 'sha256': digest.hexdigest(),
                'note': 'Original file was not deleted.'}

    def action_collect_forensics(self, params):
        observation = self.collect()
        document = {
            'collected': utcnow().isoformat(),
            'device': self.device,
            'platform': platform.platform(),
            'observation': observation,
        }
        path = self.save_evidence('forensics', document)
        return {'evidence': path, 'processes': len(observation.get('processes', [])),
                'connections': len(observation.get('connections', []))}

    # --------------------------------------------------------------- action utils
    @staticmethod
    def _powershell(script):
        result = subprocess.run(
            ['powershell', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', script],
            capture_output=True, text=True, timeout=90,
        )
        if result.returncode != 0:
            raise RuntimeError((result.stderr or result.stdout or 'PowerShell command failed').strip()[:800])
        return result

    def _load_blocks(self):
        try:
            return json.loads(self.blocks_file.read_text(encoding='utf-8'))
        except (OSError, ValueError):
            return {}

    def _save_blocks(self, blocks):
        self.blocks_file.write_text(json.dumps(blocks, indent=2), encoding='utf-8')

    def expire_blocks(self):
        if os.name != 'nt':
            return
        blocks = self._load_blocks()
        expired = [ip for ip, expiry in blocks.items() if _parse(expiry) <= utcnow()]
        for ip in expired:
            try:
                self.action_unblock_ip({'ip': ip})
                log(f'Expired firewall block removed for {ip}')
            except Exception as exc:
                log(f'Could not remove expired block for {ip}: {exc}')

    # --------------------------------------------------------------- main cycle
    def queue(self, observation):
        try:
            lines = self.queue_file.read_text(encoding='utf-8').splitlines() if self.queue_file.exists() else []
        except OSError:
            lines = []
        lines.append(json.dumps({'device': self.device, 'agent_version': VERSION, 'observation': observation}))
        self.queue_file.write_text('\n'.join(lines[-500:]) + '\n', encoding='utf-8')

    def flush_queue(self):
        if not self.queue_file.exists():
            return
        try:
            lines = self.queue_file.read_text(encoding='utf-8').splitlines()
        except OSError:
            return
        remaining = []
        for line in lines:
            try:
                self.request('/api/agent/observations', json.loads(line))
            except (OSError, ValueError, urllib.error.URLError):
                remaining.append(line)
        if remaining:
            self.queue_file.write_text('\n'.join(remaining) + '\n', encoding='utf-8')
        else:
            self.queue_file.unlink(missing_ok=True)

    def cycle(self):
        self.expire_blocks()
        observation = self.collect()
        observation.setdefault('hostname', self.device)
        payload = {'device': self.device, 'agent_version': VERSION, 'observation': observation}
        try:
            response = self.request('/api/agent/observations', payload)
        except (OSError, ValueError, urllib.error.URLError) as exc:
            self.queue(observation)
            log(f'Server unreachable ({exc}); observation queued locally')
            return
        self.flush_queue()
        alerts = response.get('alerts') or []
        log(f'Synced: anomaly={response.get("anomaly", 0)} alerts={len(alerts)}'
            + (' (learning baseline)' if response.get('learning') else ''))
        for alert in alerts[:10]:
            log(f'  {str(alert.get("severity", "")).upper():8} {alert.get("title")}')
        for command in response.get('commands') or []:
            log(f'Command {command.get("action")} ({command.get("id")})')
            result = self.execute(command)
            try:
                self.request('/api/agent/results', result)
            except (OSError, ValueError, urllib.error.URLError) as exc:
                log(f'Could not report command result: {exc}')
            log(f'  {result["status"]}: {result["result"]}')

    def run(self):
        log(f'Device Watch agent {VERSION} watching {self.device} every {self.interval}s')
        while True:
            try:
                self.cycle()
            except SystemExit:
                raise
            except Exception as exc:
                log(f'Cycle failed: {exc}')
            if self.once:
                return
            time.sleep(self.interval)


def _parse(value):
    try:
        parsed = datetime.fromisoformat(str(value).replace('Z', '+00:00'))
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    except ValueError:
        return utcnow()


def main():
    parser = argparse.ArgumentParser(description='Device Watch Windows monitoring agent')
    parser.add_argument('--server', default=os.environ.get('WATCH_SERVER', 'http://127.0.0.1:8765'))
    parser.add_argument('--token-file', default=str(BASE / 'token.txt'))
    parser.add_argument('--token', default=os.environ.get('WATCH_TOKEN', ''))
    parser.add_argument('--device', default=os.environ.get('WATCH_DEVICE', socket.gethostname()))
    parser.add_argument('--interval', type=int, default=15)
    parser.add_argument('--once', action='store_true')
    parser.add_argument('--fixture', help='Read observations from this JSON file instead of Windows')
    parser.add_argument('--evidence-dir', default=os.environ.get('WATCH_EVIDENCE_DIR'))
    args = parser.parse_args()
    token = args.token
    if not token:
        try:
            token = Path(args.token_file).read_text(encoding='utf-8').strip()
        except OSError:
            raise SystemExit('Provide --token or --token-file.')
    if len(token) < 32:
        raise SystemExit('Agent token must be at least 32 characters.')
    Agent(args.server, token, args.device, args.interval, args.once, args.fixture,
          args.evidence_dir).run()


if __name__ == '__main__':
    main()

