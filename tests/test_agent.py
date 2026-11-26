import hashlib
import http.client
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'agent'))
import agent as agent_module
import server

DASHBOARD = 'd' * 40
AGENT = 'a' * 40


def observation():
    return {
        'hostname': 'AGENT-PC',
        'os': 'Windows 11',
        'processes': [{'pid': 100, 'name': 'explorer.exe', 'path': 'C:\\Windows\\explorer.exe'}],
        'connections': [], 'autoruns': [], 'logon_failures': [], 'defender_threats': [],
    }


class AgentTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.root = Path(cls.tmp.name)
        server.DB = str(cls.root / 'agent.sqlite3')
        server.TOKEN = DASHBOARD
        server.AGENT_TOKEN = AGENT
        server.init_db()
        cls.http = ThreadingHTTPServer(('127.0.0.1', 0), server.Handler)
        cls.thread = threading.Thread(target=cls.http.serve_forever, daemon=True)
        cls.thread.start()
        cls.fixture = cls.root / 'fixture.json'
        cls.fixture.write_text(json.dumps(observation()), encoding='utf-8')

    @classmethod
    def tearDownClass(cls):
        cls.http.shutdown()
        cls.thread.join()
        cls.http.server_close()
        cls.tmp.cleanup()

    def make_agent(self):
        return agent_module.Agent(
            f'http://127.0.0.1:{self.http.server_port}', AGENT, 'AGENT-PC', 5,
            once=True, fixture=str(self.fixture), evidence_dir=str(self.root / 'evidence'),
            queue_file=str(self.root / 'queue.jsonl'),
        )

    def request(self, method, path, body=None, token=DASHBOARD):
        conn = http.client.HTTPConnection('127.0.0.1', self.http.server_port)
        headers = {'Content-Type': 'application/json', 'Authorization': 'Bearer ' + token}
        conn.request(method, path, json.dumps(body) if body is not None else None, headers)
        response = conn.getresponse()
        data = json.loads(response.read())
        conn.close()
        return response.status, data

    def test_rejected_actions(self):
        agent = self.make_agent()
        for action, params in [('format_disk', {}), ('block_ip', {'ip': '127.0.0.1'}),
                               ('kill_process', {'pid': 4}), ('quarantine_file', {'path': '/missing'})]:
            result = agent.execute({'id': 'x', 'action': action, 'params': params})
            self.assertEqual(result['status'], 'failed', action)

    def test_quarantine_copies_and_hashes(self):
        agent = self.make_agent()
        sample = self.root / 'sample.bin'
        sample.write_bytes(b'malware test bytes')
        result = agent.execute({'id': 'q1', 'action': 'quarantine_file', 'params': {'path': str(sample)}})
        self.assertEqual(result['status'], 'completed')
        self.assertTrue(sample.exists(), 'original must not be deleted')
        copy = Path(result['result']['quarantine_copy'])
        self.assertTrue(copy.exists())
        self.assertEqual(result['result']['sha256'], hashlib.sha256(sample.read_bytes()).hexdigest())
        self.assertTrue(list((self.root / 'evidence').glob('*command-quarantine_file*.json')))

    def test_cycle_syncs_and_executes_command(self):
        agent = self.make_agent()
        agent.cycle()
        status, devices = self.request('GET', '/api/devices')
        self.assertEqual(status, 200)
        self.assertIn('AGENT-PC', [d['device'] for d in devices])

        status, queued = self.request('POST', '/api/commands', {
            'device': 'AGENT-PC', 'action': 'collect_forensics', 'params': {}})
        self.assertEqual(status, 201)
        agent.cycle()
        status, commands = self.request('GET', '/api/commands?device=AGENT-PC')
        command = [c for c in commands if c['id'] == queued['id']][0]
        self.assertEqual(command['status'], 'completed', command)
        result = json.loads(command['result'])
        self.assertIn('evidence', result)
        self.assertTrue(Path(result['evidence']).exists())

    def test_queue_when_server_unreachable(self):
        unreachable = agent_module.Agent('http://127.0.0.1:1', AGENT, 'AGENT-PC', 5, once=True,
                                         fixture=str(self.fixture), evidence_dir=str(self.root / 'evidence'),
                                         queue_file=str(self.root / 'offline.jsonl'))
        unreachable.cycle()
        self.assertTrue((self.root / 'offline.jsonl').exists())
        lines = (self.root / 'offline.jsonl').read_text().strip().splitlines()
        self.assertEqual(len(lines), 1)


if __name__ == '__main__':
    unittest.main()
