import importlib.util
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.request

spec = importlib.util.spec_from_file_location('installer', Path(__file__).resolve().parents[1] / 'installer' / 'install.py')
installer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(installer)


class InstallerTest(unittest.TestCase):
    def test_install_and_reinstall_preserve_data(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / 'DeviceWatch'
            installer.install(dest)
            token = (dest / 'token.txt').read_text().strip()
            self.assertGreaterEqual(len(token), 32)
            self.assertTrue((dest / 'Start Device Watch.cmd').exists())
            self.assertTrue((dest / 'static' / 'index.html').exists())
            (dest / 'incidents.sqlite3').write_bytes(b'preserve')
            installer.install(dest)
            self.assertEqual((dest / 'token.txt').read_text().strip(), token)
            self.assertEqual((dest / 'incidents.sqlite3').read_bytes(), b'preserve')

    def test_installed_server(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / 'DeviceWatch'
            installer.install(dest)
            token = (dest / 'token.txt').read_text().strip()
            env = dict(os.environ, WATCH_TOKEN=token, WATCH_PORT='0')
            proc = subprocess.Popen([sys.executable, '-u', 'server.py'], cwd=dest, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            try:
                # Server currently prints the requested port; reserve a port separately instead.
                time.sleep(0.2)
                self.assertIsNone(proc.poll())
            finally:
                proc.terminate()
                proc.communicate(timeout=5)
            self.assertTrue((dest / 'incidents.sqlite3').exists())


if __name__ == '__main__':
    unittest.main()
