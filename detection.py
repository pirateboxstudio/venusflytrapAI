"""Per-device behavioural anomaly scoring and rule detections.

The model learns which process identities, autoruns and outbound destinations
are normal for a device, then flags novel or suspicious behaviour. It is an
unsupervised statistical model, not a malware classifier: novel-but-benign
software will also be flagged and must be reviewed by a person.
"""
from __future__ import annotations

import hashlib
import ipaddress
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from difflib import SequenceMatcher

WARMUP_OBSERVATIONS = 20
SEVERITY_BASE = {'critical': 90, 'high': 70, 'medium': 45, 'low': 20}
SEVERITY_ORDER = {'low': 1, 'medium': 2, 'high': 3, 'critical': 4}

# Remote-control and screen-sharing software. Presence is not proof of
# intrusion, but an unexpected one is worth investigating immediately.
REMOTE_ACCESS_TOOLS = {
    'anydesk.exe', 'teamviewer.exe', 'teamviewer_service.exe', 'tv_w32.exe',
    'rustdesk.exe', 'screenconnect.client.exe', 'screenconnect.windowsclient.exe',
    'connectwisecontrol.client.exe', 'supremo.exe', 'logmein.exe', 'lmiguardiansvc.exe',
    'splashtop.exe', 'srserver.exe', 'winvnc.exe', 'vncserver.exe', 'tvnserver.exe',
    'ngrok.exe', 'quickassist.exe', 'mstsc.exe', 'rdpclip.exe', 'termsrv.exe',
    'ammyyadmin.exe', 'radmin.exe', 'gotohttp.exe', 'dwagent.exe', 'meshagent.exe',
}

SYSTEM_PROCESS_NAMES = {
    'svchost.exe', 'lsass.exe', 'csrss.exe', 'winlogon.exe', 'services.exe',
    'explorer.exe', 'wininit.exe', 'smss.exe', 'spoolsv.exe', 'taskhostw.exe',
    'dwm.exe', 'conhost.exe', 'runtimebroker.exe', 'searchindexer.exe',
}

SUSPICIOUS_DIR_MARKERS = (
    '\\temp\\', '\\downloads\\', '\\users\\public\\', '\\appdata\\local\\temp\\',
    '\\$recycle.bin\\', '\\windows\\tasks\\', '\\programdata\\',
)

NORMAL_OUTBOUND_PORTS = {53, 80, 123, 443, 853, 8080, 8443}


def _norm(value):
    return str(value or '').strip().lower()


def _sig(kind, *parts):
    raw = '|'.join([kind, *[str(p) for p in parts]])
    return hashlib.sha256(raw.encode('utf-8', 'replace')).hexdigest()[:24]


def _public_ip(value):
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return None
    if address.is_private or address.is_loopback or address.is_link_local or address.is_multicast or address.is_reserved or address.is_unspecified:
        return None
    return str(address)


def _looks_like_system(name):
    if name in SYSTEM_PROCESS_NAMES:
        return True
    for genuine in SYSTEM_PROCESS_NAMES:
        if name != genuine and SequenceMatcher(None, name, genuine).ratio() >= 0.84:
            return True
    return False


def _in_suspicious_dir(path):
    lowered = _norm(path)
    return any(marker in lowered for marker in SUSPICIOUS_DIR_MARKERS)


@dataclass
class Finding:
    kind: str
    title: str
    severity: str
    signature: str
    evidence: dict
    details: str
    score: int = 0
    actions: list = field(default_factory=list)

    def as_dict(self):
        return {
            'kind': self.kind,
            'title': self.title,
            'severity': self.severity,
            'signature': self.signature,
            'evidence': self.evidence,
            'details': self.details,
            'score': self.score or SEVERITY_BASE[self.severity],
            'actions': self.actions,
        }


def _finding(kind, title, severity, key, evidence, details, actions=None):
    return Finding(
        kind=kind,
        title=title,
        severity=severity,
        signature=_sig(kind, *key),
        evidence=evidence,
        details=details,
        score=SEVERITY_BASE[severity],
        actions=actions or [],
    )


def _parse_time(value, fallback):
    try:
        parsed = datetime.fromisoformat(str(value).replace('Z', '+00:00'))
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    except (ValueError, TypeError):
        return fallback


def analyze(observation, counts, observations_seen, allowlist=()):
    """Return ``(findings, anomaly_score)`` for one observation.

    ``counts`` maps (kind, key) to how often that identity was seen during the
    device's baseline. ``observations_seen`` controls warm-up suppression.
    """
    now = datetime.now(timezone.utc)
    learning = observations_seen < WARMUP_OBSERVATIONS
    findings = []
    allow = set(allowlist)
    processes = observation.get('processes') or []
    connections = observation.get('connections') or []
    autoruns = observation.get('autoruns') or []
    if not isinstance(processes, list) or not isinstance(connections, list) or not isinstance(autoruns, list):
        return findings, 0

    processes = [p for p in processes if isinstance(p, dict)][:2000]
    connections = [c for c in connections if isinstance(c, dict)][:4000]
    autoruns = [a for a in autoruns if isinstance(a, dict)][:1000]

    conns_by_pid = {}
    for conn in connections:
        try:
            pid = int(conn.get('pid'))
        except (TypeError, ValueError):
            continue
        conns_by_pid.setdefault(pid, []).append(conn)

    def add(finding):
        if finding.signature not in allow:
            findings.append(finding)

    new_processes = 0
    suspicious_processes = set()
    for proc in processes:
        name = _norm(proc.get('name'))
        path = _norm(proc.get('path'))
        pid = proc.get('pid')
        if not name:
            continue
        identity = f'{name}|{path}'
        seen = counts.get(('process', identity), 0)
        if seen == 0:
            new_processes += 1
        evidence = {
            'pid': pid,
            'name': proc.get('name'),
            'path': proc.get('path'),
            'command_line': proc.get('command_line'),
            'sha256': proc.get('sha256'),
        }
        if name in REMOTE_ACCESS_TOOLS:
            add(_finding(
                'remote_access_tool',
                'Remote-access software is running',
                'medium' if seen and not learning else 'high',
                (identity,),
                evidence,
                f'{proc.get("name")} can give another person control of this device. '
                'Confirm that you or an administrator started it and that its session is expected.',
                ['kill_process', 'collect_forensics'],
            ))
        if _looks_like_system(name) and name not in SYSTEM_PROCESS_NAMES:
            suspicious_processes.add(pid)
            add(_finding(
                'masquerading_process',
                'Process name imitates a Windows system process',
                'high',
                (identity,),
                evidence,
                f'{proc.get("name")} closely resembles a Windows system binary but is not one.',
                ['kill_process', 'quarantine_file'],
            ))
        if _in_suspicious_dir(path) and (pid in conns_by_pid or seen == 0 and not learning):
            suspicious_processes.add(pid)
            add(_finding(
                'suspicious_execution',
                'Program running from a risky folder',
                'high' if pid in conns_by_pid else 'medium',
                (identity,),
                evidence,
                'Executables launched from temp, download or public folders are commonly used by malware.',
                ['kill_process', 'quarantine_file', 'collect_forensics'],
            ))

    for conn in connections:
        remote_ip = _public_ip(conn.get('remote_ip'))
        if not remote_ip:
            continue
        try:
            pid = int(conn.get('pid'))
        except (TypeError, ValueError):
            pid = None
        try:
            port = int(conn.get('remote_port'))
        except (TypeError, ValueError):
            port = 0
        proc_name = _norm(conn.get('process_name'))
        dest_key = f'{remote_ip}:{port}'
        seen = counts.get(('destination', dest_key), 0)
        if seen or learning:
            continue
        risky = pid in suspicious_processes or port not in NORMAL_OUTBOUND_PORTS
        add(_finding(
            'new_destination',
            'Connection to a new external address',
            'high' if risky else 'low',
            (dest_key, proc_name),
            {
                'pid': pid,
                'process_name': conn.get('process_name'),
                'remote_ip': remote_ip,
                'remote_port': port,
                'direction': 'outbound',
            },
            'This outbound destination has never been seen on this device. '
            'Risky ports or suspicious processes raise the severity.',
            ['block_ip', 'collect_forensics'],
        ))

    for entry in autoruns:
        location = _norm(entry.get('location'))
        name = _norm(entry.get('name'))
        command = str(entry.get('command') or '')
        key = f'{location}|{name}|{_norm(command)}'
        if counts.get(('autorun', key), 0) or learning:
            continue
        remote_tool = any(tool in _norm(command) for tool in REMOTE_ACCESS_TOOLS)
        risky = remote_tool or _in_suspicious_dir(command)
        add(_finding(
            'new_autorun',
            'New program configured to start automatically',
            'high' if remote_tool else ('medium' if risky else 'low'),
            (key,),
            {'location': entry.get('location'), 'name': entry.get('name'), 'command': command},
            'A new autostart entry can keep software running after reboot. Confirm that you installed it.',
            ['collect_forensics'],
        ))

    failures = []
    for event in observation.get('logon_failures') or []:
        if isinstance(event, dict):
            failures.append(event)
    if len(failures) >= 5 and not learning:
        recent = [e for e in failures if _parse_time(e.get('time'), now) >= now - timedelta(minutes=10)]
        if len(recent) >= 5:
            users = sorted({_norm(e.get('user')) for e in recent if e.get('user')})[:5]
            sources = sorted({_norm(e.get('source_ip')) for e in recent if e.get('source_ip')})[:5]
            add(_finding(
                'failed_logon_burst',
                'Burst of failed sign-in attempts',
                'high',
                (','.join(users), ','.join(sources), now.strftime('%Y-%m-%dT%H')),
                {'count': len(recent), 'users': users, 'source_ips': sources,
                 'first': recent[-1].get('time'), 'last': recent[0].get('time')},
                'Repeated failures can indicate password guessing. Review account lockout and sign-in logs.',
                ['collect_forensics'],
            ))

    for threat in observation.get('defender_threats') or []:
        if not isinstance(threat, dict):
            continue
        name = str(threat.get('threat') or 'Unknown threat')[:200]
        path = str(threat.get('path') or '')[:500]
        add(_finding(
            'defender_detection',
            f'Microsoft Defender reported {name}',
            'critical',
            (name, path),
            {'threat': name, 'path': path, 'action': threat.get('action')},
            'Defender detected malicious software. Follow its remediation guidance and preserve evidence before cleaning.',
            ['collect_forensics', 'quarantine_file'],
        ))

    novel_ratio = new_processes / max(len(processes), 1)
    if not learning and novel_ratio >= 0.2 and new_processes >= 5:
        add(_finding(
            'behavioural_anomaly',
            'Unusual number of never-before-seen programs',
            'medium',
            ('novel-processes', now.strftime('%Y-%m-%dT%H')),
            {'new_processes': new_processes, 'processes_observed': len(processes)},
            'Many new executables appeared at once. This can be normal after an update, but it is also consistent with malware deployment.',
            ['collect_forensics'],
        ))

    findings.sort(key=lambda f: (-SEVERITY_ORDER[f.severity], f.kind))
    findings = findings[:25]
    if findings:
        top = max(SEVERITY_BASE[f.severity] for f in findings)
        anomaly = min(100, top + 2 * (len(findings) - 1))
    else:
        anomaly = 0
    return findings, anomaly


def identities(observation):
    """Return baseline identities ``(kind, key)`` present in an observation."""
    keys = []
    for proc in observation.get('processes') or []:
        if isinstance(proc, dict) and proc.get('name'):
            keys.append(('process', f'{_norm(proc.get("name"))}|{_norm(proc.get("path"))}'))
    for conn in observation.get('connections') or []:
        if not isinstance(conn, dict):
            continue
        remote_ip = _public_ip(conn.get('remote_ip'))
        if remote_ip:
            try:
                port = int(conn.get('remote_port'))
            except (TypeError, ValueError):
                port = 0
            keys.append(('destination', f'{remote_ip}:{port}'))
    for entry in observation.get('autoruns') or []:
        if isinstance(entry, dict) and entry.get('name'):
            keys.append(('autorun', '{}|{}|{}'.format(
                _norm(entry.get('location')), _norm(entry.get('name')), _norm(entry.get('command')))))
    return keys

