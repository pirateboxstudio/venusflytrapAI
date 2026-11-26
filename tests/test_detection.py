import unittest
from datetime import datetime, timedelta, timezone

import detection


def observation(**overrides):
    base = {
        'processes': [{'pid': 100, 'name': 'explorer.exe', 'path': 'C:\\Windows\\explorer.exe'}],
        'connections': [],
        'autoruns': [],
        'logon_failures': [],
        'defender_threats': [],
    }
    base.update(overrides)
    return base


class DetectionTest(unittest.TestCase):
    def test_new_remote_access_tool_is_high(self):
        obs = observation(processes=[{'pid': 7, 'name': 'AnyDesk.exe', 'path': 'C:\\Program Files\\AnyDesk\\AnyDesk.exe'}])
        findings, score = detection.analyze(obs, {}, 100)
        tool = [f for f in findings if f.kind == 'remote_access_tool']
        self.assertEqual(len(tool), 1)
        self.assertEqual(tool[0].severity, 'high')
        self.assertGreaterEqual(score, 70)

    def test_known_remote_tool_is_medium_after_learning(self):
        obs = observation(processes=[{'pid': 7, 'name': 'AnyDesk.exe', 'path': 'C:\\AnyDesk.exe'}])
        counts = {('process', 'anydesk.exe|c:\\anydesk.exe'): 25}
        findings, _ = detection.analyze(obs, counts, 100)
        self.assertEqual([f.severity for f in findings if f.kind == 'remote_access_tool'], ['medium'])

    def test_masquerading_and_temp_execution(self):
        obs = observation(processes=[{
            'pid': 9, 'name': 'scvhost.exe',
            'path': 'C:\\Users\\me\\AppData\\Local\\Temp\\scvhost.exe',
            'command_line': 'scvhost.exe -k', 'sha256': 'abc'}])
        findings, _ = detection.analyze(obs, {}, 100)
        kinds = {f.kind for f in findings}
        self.assertIn('masquerading_process', kinds)
        self.assertIn('suspicious_execution', kinds)

    def test_connection_to_new_high_port_is_high(self):
        obs = observation(connections=[
            {'pid': 100, 'process_name': 'explorer.exe', 'remote_ip': '8.8.8.8', 'remote_port': 4444}])
        findings, _ = detection.analyze(obs, {}, 100)
        dest = [f for f in findings if f.kind == 'new_destination']
        self.assertEqual(len(dest), 1)
        self.assertEqual(dest[0].severity, 'high')
        self.assertEqual(dest[0].evidence['remote_ip'], '8.8.8.8')

    def test_private_and_known_destinations_ignored(self):
        obs = observation(connections=[
            {'pid': 100, 'process_name': 'explorer.exe', 'remote_ip': '192.168.1.4', 'remote_port': 445},
            {'pid': 100, 'process_name': 'explorer.exe', 'remote_ip': '1.1.1.1', 'remote_port': 443}])
        counts = {('destination', '1.1.1.1:443'): 30}
        findings, _ = detection.analyze(obs, counts, 100)
        self.assertFalse([f for f in findings if f.kind == 'new_destination'])

    def test_learning_suppresses_novelty(self):
        obs = observation(connections=[
            {'pid': 100, 'process_name': 'explorer.exe', 'remote_ip': '9.9.9.9', 'remote_port': 4444}],
            processes=[{'pid': 5, 'name': 'newapp.exe', 'path': 'C:\\Apps\\newapp.exe'}])
        findings, _ = detection.analyze(obs, {}, 3)
        self.assertFalse([f for f in findings if f.kind in ('new_destination', 'behavioural_anomaly')])

    def test_defender_detection_is_critical(self):
        obs = observation(defender_threats=[{'threat': 'Trojan:Win32/Test', 'path': 'C:\\bad.exe'}])
        findings, _ = detection.analyze(obs, {}, 100)
        self.assertEqual(findings[0].kind, 'defender_detection')
        self.assertEqual(findings[0].severity, 'critical')

    def test_failed_logon_burst(self):
        now = datetime.now(timezone.utc)
        failures = [{'time': (now - timedelta(minutes=i)).isoformat(), 'user': 'admin', 'source_ip': '8.8.4.4'}
                    for i in range(6)]
        findings, _ = detection.analyze(observation(logon_failures=failures), {}, 100)
        burst = [f for f in findings if f.kind == 'failed_logon_burst']
        self.assertEqual(len(burst), 1)
        self.assertEqual(burst[0].evidence['count'], 6)

    def test_allowlist_suppresses_signature(self):
        obs = observation(processes=[{'pid': 7, 'name': 'AnyDesk.exe', 'path': 'C:\\AnyDesk.exe'}])
        findings, _ = detection.analyze(obs, {}, 100)
        signature = findings[0].signature
        allowed, _ = detection.analyze(obs, {}, 100, allowlist={signature})
        self.assertFalse([f for f in allowed if f.kind == 'remote_access_tool'])

    def test_malformed_observation_is_safe(self):
        findings, score = detection.analyze({'processes': 'nope'}, {}, 100)
        self.assertEqual(findings, [])
        self.assertEqual(score, 0)


if __name__ == '__main__':
    unittest.main()
