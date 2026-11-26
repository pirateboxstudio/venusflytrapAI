import http.client
import json
import os
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer

import server

DASHBOARD = 'd' * 40
AGENT = 'a' * 40


def observation(**overrides):
    base = {
        'hostname': 'TEST-PC',
        'os': 'Windows 11',
        'processes': [{'pid': 100, 'name': 'explorer.exe', 'path': 'C:\\Windows\\explorer.exe'}],
        'connections': [],
        'autoruns': [],
        'logon_failures': [],
        'defender_threats': [],
    }
    base.update(overrides)
    return base


class ServerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        server.DB = os.path.join(cls.tmp.name, 'test.sqlite3')
        server.TOKEN = DASHBOARD
        server.AGENT_TOKEN = AGENT
        server.init_db()
        cls.http = ThreadingHTTPServer(('127.0.0.1', 0), server.Handler)
        cls.thread = threading.Thread(target=cls.http.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.http.shutdown()
        cls.thread.join()
        cls.http.server_close()
        cls.tmp.cleanup()

    def request(self, method, path, body=None, token=None):
        conn = http.client.HTTPConnection('127.0.0.1', self.http.server_port)
        headers = {'Content-Type': 'application/json'}
        if token:
            headers['Authorization'] = 'Bearer ' + token
        payload = json.dumps(body) if body is not None else None
        conn.request(method, path, payload, headers)
        response = conn.getresponse()
        raw = response.read()
        conn.close()
        try:
            data = json.loads(raw)
        except ValueError:
            data = raw
        return response.status, data

    def ingest(self, device, obs=None, token=AGENT):
        return self.request('POST', '/api/agent/observations',
                            {'device': device, 'agent_version': 'test', 'observation': obs or observation()}, token)

    def seed(self, device, count=20):
        for _ in range(count):
            status, _ = self.ingest(device)
            self.assertEqual(status, 200)

    def test_authentication_and_static_files(self):
        self.assertEqual(self.request('GET', '/api/devices')[0], 401)
        self.assertEqual(self.request('GET', '/api/alerts')[0], 401)
        self.assertEqual(self.request('GET', '/api/devices', token=AGENT)[0], 401)
        self.assertEqual(self.ingest('PC', token=DASHBOARD)[0], 401)
        for static_path in ('/', '/manifest.webmanifest', '/sw.js', '/icon.svg'):
            self.assertEqual(self.request('GET', static_path)[0], 200, static_path)
        self.assertEqual(self.request('GET', '/server.py', token=DASHBOARD)[0], 404)
        self.assertEqual(self.request('POST', '/api/agent/observations', {'device': 'x'}, AGENT)[0], 400)

    def test_ingest_alert_dedupe_and_ack(self):
        device = 'PC-ALERT'
        self.seed(device)
        malicious = observation(
            processes=[{'pid': 9, 'name': 'svch0st.exe',
                        'path': 'C:\\Users\\me\\AppData\\Local\\Temp\\svch0st.exe'}],
            connections=[{'pid': 9, 'process_name': 'svch0st.exe', 'remote_ip': '8.8.8.8', 'remote_port': 4444}],
        )
        status, result = self.ingest(device, malicious)
        self.assertEqual(status, 200)
        self.assertFalse(result['learning'])
        self.assertGreaterEqual(result['anomaly'], 70)
        self.assertGreaterEqual(len(result['alerts']), 2)

        status, alerts = self.request('GET', '/api/alerts', token=DASHBOARD)
        self.assertEqual(status, 200)
        matching = [a for a in alerts if a['device'] == device]
        self.assertGreaterEqual(len(matching), 2)
        self.assertTrue(all(a['evidence'] for a in matching))
        first = matching[0]

        status, second = self.ingest(device, malicious)
        self.assertEqual(status, 200)
        status, alerts_again = self.request('GET', '/api/alerts', token=DASHBOARD)
        same = [a for a in alerts_again if a['id'] == first['id']]
        self.assertEqual(len(same), 1)
        self.assertEqual(same[0]['count'], 2)

        self.assertEqual(self.request('POST', f'/api/alerts/{first["id"]}/ack', {}, DASHBOARD)[0], 200)
        status, open_alerts = self.request('GET', '/api/alerts?status=open', token=DASHBOARD)
        self.assertNotIn(first['id'], [a['id'] for a in open_alerts])

    def test_allowlist_and_summary(self):
        device = 'PC-ALLOW'
        self.seed(device)
        malicious = observation(processes=[
            {'pid': 7, 'name': 'AnyDesk.exe', 'path': 'C:\\Program Files\\AnyDesk\\AnyDesk.exe'}])
        _, result = self.ingest(device, malicious)
        self.assertTrue(result['alerts'])
        alert_id = result['alerts'][0]['id']
        self.assertEqual(self.request('POST', f'/api/alerts/{alert_id}/allow', {}, DASHBOARD)[0], 200)
        _, again = self.ingest(device, malicious)
        self.assertEqual(again['alerts'], [])
        status, summary = self.request('GET', '/api/summary', token=DASHBOARD)
        self.assertEqual(status, 200)
        self.assertIn('by_severity', summary)
        self.assertGreaterEqual(summary['devices'], 1)

    def test_command_queue_and_result(self):
        device = 'PC-COMMAND'
        self.seed(device, count=1)
        status, command = self.request('POST', '/api/commands', {
            'device': device, 'action': 'block_ip', 'params': {'ip': '8.8.8.8', 'minutes': 60}},
            DASHBOARD)
        self.assertEqual(status, 201)
        _, queued = self.request('GET', f'/api/commands?device={device}', token=DASHBOARD)
        self.assertEqual(queued[0]['status'], 'pending')

        _, result = self.ingest(device)
        self.assertEqual(result['commands'][0]['action'], 'block_ip')
        _, claimed = self.request('GET', f'/api/commands?device={device}', token=DASHBOARD)
        self.assertEqual(claimed[0]['status'], 'dispatched')

        status, _ = self.request('POST', '/api/agent/results', {
            'command_id': command['id'], 'device': device, 'status': 'completed',
            'result': {'blocked': '8.8.8.8'}}, AGENT)
        self.assertEqual(status, 200)
        _, completed = self.request('GET', f'/api/commands?device={device}', token=DASHBOARD)
        self.assertEqual(completed[0]['status'], 'completed')
        self.assertIn('blocked', completed[0]['result'])

        self.assertEqual(self.request('POST', '/api/commands', {
            'device': device, 'action': 'block_ip', 'params': {'ip': '127.0.0.1'}}, DASHBOARD)[0], 400)
        self.assertEqual(self.request('POST', '/api/commands', {
            'device': device, 'action': 'kill_process', 'params': {'pid': 4}}, DASHBOARD)[0], 400)
        self.assertEqual(self.request('POST', '/api/commands', {
            'device': device, 'action': 'format_disk', 'params': {}}, DASHBOARD)[0], 400)

    def test_defender_alert_during_learning(self):
        device = 'PC-DEFENDER'
        _, result = self.ingest(device, observation(defender_threats=[
            {'threat': 'Trojan:Win32/Test', 'path': 'C:\\bad.exe'}]))
        self.assertTrue(result['learning'])
        self.assertTrue(result['alerts'])
        status, alerts = self.request('GET', '/api/alerts', token=DASHBOARD)
        defenders = [a for a in alerts if a['device'] == device]
        self.assertEqual(len(defenders), 1)
        self.assertEqual(defenders[0]['severity'], 'critical')

    def test_android_platform_and_commands(self):
        device = 'ANDROID-TEST'
        obs = {
            'hostname': 'Pixel 8', 'os': 'Android 14', 'platform': 'android',
            'processes': [], 'connections': [], 'autoruns': [], 'logon_failures': [],
            'defender_threats': [],
            'android': {
                'apps': [{'package': 'com.anydesk.anydeskandroid', 'label': 'AnyDesk'}],
                'new_installs': [{'package': 'com.anydesk.anydeskandroid', 'label': 'AnyDesk',
                                  'installer': 'sideloaded', 'first_install': 1,
                                  'remote_access': True, 'sensitive_permissions': ['SYSTEM_ALERT_WINDOW']}],
                'remote_access_apps': ['com.anydesk.anydeskandroid'],
                'accessibility': ['com.anydesk.anydeskandroid/.Service'],
                'device_admins': [], 'notification_listeners': [],
                'security': {'adb_enabled': True, 'developer_options': False,
                             'unknown_sources': True, 'screen_lock': True,
                             'patch_age_days': 10, 'patch_level': '2026-01-01'},
                'usage': {'available': True, 'foreground_remote': False},
                'capabilities': ['collect_forensics', 'isolate_network', 'restore_network', 'lock_device'],
            },
        }
        status, result = self.ingest(device, obs)
        self.assertEqual(status, 200)
        self.assertTrue(result['alerts'])
        _, devices = self.request('GET', '/api/devices', token=DASHBOARD)
        android = [d for d in devices if d['device'] == device][0]
        self.assertEqual(android['platform'], 'android')
        self.assertIn('isolate_network', android['capabilities'])
        self.assertIn('lock_device', android['capabilities'])

        status, command = self.request('POST', '/api/commands', {
            'device': device, 'action': 'isolate_network', 'params': {'minutes': 15}}, DASHBOARD)
        self.assertEqual(status, 201)
        status, command2 = self.request('POST', '/api/commands', {
            'device': device, 'action': 'lock_device', 'params': {}}, DASHBOARD)
        self.assertEqual(status, 201)
        _, delivered = self.ingest(device, obs)
        actions = {c['action'] for c in delivered['commands']}
        self.assertIn('isolate_network', actions)
        self.assertIn('lock_device', actions)

        for action, params in [('block_ip', {'ip': '8.8.8.8'}),
                               ('kill_process', {'pid': 1234}),
                               ('quarantine_file', {'path': 'C:\\bad.exe'})]:
            self.assertEqual(self.request('POST', '/api/commands', {
                'device': device, 'action': action, 'params': params}, DASHBOARD)[0], 400, action)

        self.seed('WINDOWS-CMD', count=1)
        self.assertEqual(self.request('POST', '/api/commands', {
            'device': 'WINDOWS-CMD', 'action': 'isolate_network', 'params': {}}, DASHBOARD)[0], 400)


if __name__ == '__main__':
    unittest.main()
