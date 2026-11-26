import http.client
import json
import os
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer

import server


class DashboardTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        server.DB = os.path.join(cls.tmp.name, 'test.sqlite3')
        server.TOKEN = 'x' * 32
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
        headers = {} if token is None else {'Authorization': 'Bearer ' + token}
        conn.request(method, path, body, headers)
        response = conn.getresponse()
        data = response.read()
        conn.close()
        return response.status, data

    def test_shared_incidents_and_authentication(self):
        self.assertEqual(self.request('GET', '/api/incidents')[0], 401)
        self.assertEqual(self.request('POST', '/api/incidents', '{}', 'wrong')[0], 401)
        self.assertEqual(self.request('POST', '/api/incidents', '{}', server.TOKEN)[0], 400)
        payload = json.dumps({'device': 'Android', 'category': 'remote_access', 'details': '<script>test</script>'})
        self.assertEqual(self.request('POST', '/api/incidents', payload, server.TOKEN)[0], 201)
        status, body = self.request('GET', '/api/incidents', token=server.TOKEN)
        self.assertEqual(status, 200)
        item = json.loads(body)[0]
        self.assertEqual(item['device'], 'Android')
        self.assertEqual(item['details'], '<script>test</script>')
        self.assertIn('Disconnect', item['guidance'])
        self.assertEqual(self.request('GET', '/')[0], 200)
        self.assertEqual(self.request('GET', '/server.py')[0], 404)


if __name__ == '__main__':
    unittest.main()
