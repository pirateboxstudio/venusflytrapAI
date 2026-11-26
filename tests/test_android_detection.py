import unittest

import detection


def android(**overrides):
    data = {
        'apps': [],
        'new_installs': [],
        'remote_access_apps': [],
        'accessibility': [],
        'device_admins': [],
        'notification_listeners': [],
        'security': {'adb_enabled': False, 'developer_options': False,
                     'unknown_sources': False, 'screen_lock': True,
                     'patch_age_days': 20, 'patch_level': '2026-01-01'},
        'usage': {'available': True, 'foreground_remote': False, 'foreground': ''},
        'capabilities': ['collect_forensics'],
    }
    data.update(overrides)
    return data


def observation(**android_overrides):
    return {
        'hostname': 'Pixel',
        'os': 'Android 14',
        'platform': 'android',
        'processes': [],
        'connections': [],
        'autoruns': [],
        'logon_failures': [],
        'defender_threats': [],
        'android': android(**android_overrides),
    }


class AndroidDetectionTest(unittest.TestCase):
    def test_sideloaded_new_app_with_sensitive_permissions_is_high(self):
        obs = observation(new_installs=[{
            'package': 'com.example.unknown', 'label': 'Unknown', 'installer': 'sideloaded',
            'first_install': 123, 'remote_access': False,
            'sensitive_permissions': ['SYSTEM_ALERT_WINDOW', 'READ_SMS'], 'age_hours': 1}])
        findings, _ = detection.analyze(obs, {}, 100)
        app = [f for f in findings if f.kind == 'android_new_app'][0]
        self.assertEqual(app.severity, 'high')

    def test_store_install_without_sensitive_permissions_is_low(self):
        obs = observation(new_installs=[{
            'package': 'com.example.game', 'label': 'Game', 'installer': 'com.android.vending',
            'first_install': 123, 'remote_access': False, 'sensitive_permissions': []}])
        findings, _ = detection.analyze(obs, {}, 100)
        app = [f for f in findings if f.kind == 'android_new_app'][0]
        self.assertEqual(app.severity, 'low')

    def test_remote_access_app_is_high(self):
        obs = observation(remote_access_apps=['com.anydesk.anydeskandroid'],
                          apps=[{'package': 'com.anydesk.anydeskandroid', 'label': 'AnyDesk'}])
        findings, _ = detection.analyze(obs, {}, 100)
        remote = [f for f in findings if f.kind == 'android_remote_app'][0]
        self.assertEqual(remote.severity, 'high')

    def test_new_accessibility_service_is_high(self):
        obs = observation(accessibility=['com.example.malware/.Service'])
        findings, _ = detection.analyze(obs, {}, 100)
        service = [f for f in findings if f.kind == 'android_accessibility'][0]
        self.assertEqual(service.severity, 'high')

    def test_known_accessibility_service_is_low(self):
        counts = {('autorun', 'accessibility|com.example.reader|com.example.reader'): 40}
        obs = observation(accessibility=['com.example.reader'])
        findings, _ = detection.analyze(obs, counts, 100)
        service = [f for f in findings if f.kind == 'android_accessibility'][0]
        self.assertEqual(service.severity, 'low')

    def test_adb_and_screen_lock_findings(self):
        obs = observation(security={'adb_enabled': True, 'developer_options': False,
                                    'unknown_sources': False, 'screen_lock': False,
                                    'patch_age_days': 20, 'patch_level': '2026-01-01'})
        findings, _ = detection.analyze(obs, {}, 100)
        kinds = [(f.kind, f.severity) for f in findings if f.kind == 'android_setting']
        self.assertIn(('android_setting', 'medium'), kinds)
        self.assertEqual(len(kinds), 2)

    def test_remote_app_in_foreground_is_high(self):
        obs = observation(usage={'available': True, 'foreground_remote': True,
                                 'foreground': 'com.teamviewer.remote',
                                 'foreground_label': 'TeamViewer'})
        findings, _ = detection.analyze(obs, {}, 100)
        active = [f for f in findings if f.kind == 'android_remote_active'][0]
        self.assertEqual(active.severity, 'high')

    def test_stale_patch_is_flagged(self):
        obs = observation(security={'adb_enabled': False, 'developer_options': False,
                                    'unknown_sources': False, 'screen_lock': True,
                                    'patch_age_days': 400, 'patch_level': '2025-01-01'})
        findings, _ = detection.analyze(obs, {}, 100)
        patch = [f for f in findings if f.kind == 'android_patch'][0]
        self.assertEqual(patch.severity, 'medium')


if __name__ == '__main__':
    unittest.main()
