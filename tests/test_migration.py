import os
import sqlite3
import tempfile
import unittest

import server


class MigrationTest(unittest.TestCase):
    def test_old_devices_table_gains_platform_columns(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, 'old.sqlite3')
            old = sqlite3.connect(path)
            old.execute('CREATE TABLE devices (device TEXT PRIMARY KEY, hostname TEXT, os TEXT, '
                        'first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, '
                        'observations INTEGER NOT NULL DEFAULT 0, anomaly INTEGER NOT NULL DEFAULT 0)')
            old.execute("INSERT INTO devices VALUES ('OLD-PC','OLD-PC','Windows','2026-01-01','2026-01-01',5,0)")
            old.commit()
            old.close()
            original = server.DB
            server.DB = path
            try:
                server.init_db()
                db = server.connect()
                columns = {row['name'] for row in db.execute('PRAGMA table_info(devices)')}
                row = db.execute("SELECT platform, capabilities FROM devices WHERE device='OLD-PC'").fetchone()
                db.close()
            finally:
                server.DB = original
            self.assertIn('platform', columns)
            self.assertIn('capabilities', columns)
            self.assertEqual(row['platform'], 'windows')
            self.assertEqual(row['capabilities'], '[]')


if __name__ == '__main__':
    unittest.main()
