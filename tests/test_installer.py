import importlib.util
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('installer', ROOT / 'installer' / 'install.py')
installer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(installer)


def free_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


class InstallerTest(unittest.TestCase):
    def test_install_layout_and_preservation(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / 'DeviceWatch'
            installer.install(dest)
            for name in ('server.py', 'launch.py', 'detection.py', 'token.txt',
                         'Start Device Watch.cmd', 'Start Device Watch Agent.cmd',
                         'Install Agent Autostart.cmd', 'Remove Agent Autostart.cmd',
                         'install_autostart.ps1'):
                self.assertTrue((dest / name).exists(), name)
            for name in ('agent.py', 'collect.ps1'):
                self.assertTrue((dest / 'agent' / name).exists(), name)
            for name in ('app.js', 'style.css', 'manifest.webmanifest', 'sw.js', 'icon.svg'):
                self.assertTrue((dest / 'static' / name).exists(), name)
            token = (dest / 'token.txt').read_text().strip()
            self.assertGreaterEqual(len(token), 32)

            (dest / 'watch.sqlite3').write_bytes(b'preserve')
            installer.install(dest)
            self.assertEqual((dest / 'token.txt').read_text().strip(), token)
            self.assertEqual((dest / 'watch.sqlite3').read_bytes(), b'preserve')

    def test_installed_server_accepts_observation(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / 'DeviceWatch'
            installer.install(dest)
            token = (dest / 'token.txt').read_text().strip()
            port = free_port()
            env = dict(os.environ, WATCH_TOKEN=token, WATCH_PORT=str(port), WATCH_HOST='127.0.0.1')
            proc = subprocess.Popen([sys.executable, '-u', 'server.py'], cwd=dest, env=env,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            try:
                for _ in range(50):
                    try:
                        with urllib.request.urlopen(f'http://127.0.0.1:{port}/', timeout=1) as response:
                            self.assertIn(b'Device Watch', response.read())
                            break
                    except OSError:
                        time.sleep(0.1)
                else:
                    self.fail('Server did not start')
                observation = {'hostname': 'INSTALLED', 'os': 'Windows', 'processes': [],
                               'connections': [], 'autoruns': [], 'logon_failures': [],
                               'defender_threats': []}
                body = json.dumps({'device': 'INSTALLED', 'observation': observation}).encode()
                request = urllib.request.Request(
                    f'http://127.0.0.1:{port}/api/agent/observations', data=body,
                    headers={'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json'})
                with urllib.request.urlopen(request, timeout=5) as response:
                    self.assertEqual(response.status, 200)
                request = urllib.request.Request(
                    f'http://127.0.0.1:{port}/api/devices',
                    headers={'Authorization': 'Bearer ' + token})
                with urllib.request.urlopen(request, timeout=5) as response:
                    devices = json.loads(response.read())
                self.assertEqual(devices[0]['device'], 'INSTALLED')
                self.assertTrue((dest / 'watch.sqlite3').exists())
            finally:
                proc.terminate()
                proc.communicate(timeout=5)


if __name__ == '__main__':
    unittest.main()
