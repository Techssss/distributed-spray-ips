import json
import unittest
from http.client import HTTPConnection
from threading import Thread
from urllib.parse import urlencode

from dashboard import Monitor, make_dashboard
from detector import SprayDetector
from fixtures.loader import load_fixture
from server import Lab, TARGET, make_server


class DetectorTests(unittest.TestCase):
    def test_distinct_edges_and_expiry(self):
        now = 0
        detector = SprayDetector(clock=lambda: now)
        for record in load_fixture('distributed_spray'):
            detector.record_failure(record['ip'], record['account'], record['surface'])
        campaign, = detector.signals()['campaigns']
        self.assertEqual((campaign.linked_pairs, campaign.risk_score), (7, 100))
        detector.record_failure('192.0.2.10', TARGET, 'web')
        self.assertEqual(detector.signals()['campaigns'], [campaign])
        now = 60
        self.assertFalse(detector.signals()['campaigns'])

    def test_separate_components(self):
        detector = SprayDetector()
        for group in ('a', 'b'):
            for source in range(3):
                for account in range(3):
                    detector.record_failure(f'{group}{source}', f'{group}{account}', 'web')
        first, second = detector.signals()['campaigns']
        self.assertTrue(set(first.targets).isdisjoint(second.targets))
        self.assertEqual(first.risk_score, 54)
        self.assertEqual(first.linked_pairs, 3)


class DashboardTests(unittest.TestCase):
    def start(self, server):
        worker = Thread(target=server.serve_forever, args=(0.05,), daemon=True)
        worker.start()
        self.addCleanup(server.server_close)
        self.addCleanup(worker.join, 3)
        self.addCleanup(server.shutdown)
        return server.server_port

    def request(self, port, path, body=None, headers=None):
        conn = HTTPConnection('127.0.0.1', port, timeout=10)
        try:
            conn.request('GET' if body is None else 'POST', path, body, headers or {})
            response = conn.getresponse()
            return response.status, response.read().decode()
        finally:
            conn.close()

    def test_seeded_demo_marks_samples_and_expires(self):
        monitor = Monitor()
        lab = Lab(password='only-for-local-tests', audit=monitor.record)
        now = 100
        lab.detector.clock = lambda: now
        monitor.seed_demo(lab, 'spray')
        snapshot = monitor.snapshot(lab)
        self.assertEqual(sum(bool(e.get('synthetic')) for e in snapshot['events']), 21)
        self.assertEqual(len(snapshot['campaigns']), 1)
        with self.assertRaises(ValueError):
            monitor.seed_demo(lab, 'control')
        now += 60
        self.assertFalse(monitor.snapshot(lab)['campaigns'])

    def test_portal_contract_and_audit(self):
        monitor = Monitor()
        password = 'only-for-unit-tests'
        lab = Lab(password=password, audit=monitor.record)
        port = self.start(make_server(lab))
        headers = {'Content-Type': 'application/json'}
        for invalid in ('[]', '{"username":"a","username":"b","password":"c"}'):
            self.assertEqual(self.request(port, '/api/login', invalid, headers)[0], 400)
        self.assertEqual(self.request(port, '/web/login', 'username=a&username=b&password=c',
                                      {'Content-Type': 'application/x-www-form-urlencoded'})[0], 400)
        self.assertEqual(self.request(port, '/web/logout', '', {'Sec-Fetch-Site': 'cross-site'})[0], 403)
        self.assertFalse(monitor.events)
        creds = json.dumps({'username': TARGET, 'password': password})
        status, body = self.request(port, '/api/login', creds, headers)
        self.assertEqual(status, 200)
        token = json.loads(body)['session_token']
        auth = {'Authorization': 'Bearer ' + token}
        status, body = self.request(port, '/api/me', headers=auth)
        self.assertEqual(status, 200)
        status, html = self.request(port, '/profile', headers=auth)
        self.assertEqual(status, 200)
        for value in json.loads(body)['profile'].values():
            self.assertIn(value, html)
        self.assertEqual(self.request(port, '/api/me')[0], 401)
        audit = list(monitor.events)
        self.assertEqual([e['event'] for e in audit[-3:]],
                         ['profile_allowed', 'profile_allowed', 'profile_denied'])
        self.assertEqual([e['surface'] for e in audit[-3:]], ['api', 'web', 'api'])
        for value in (token, password):
            self.assertNotIn(value, json.dumps(audit))

    def test_replay_only(self):
        port = self.start(make_dashboard())
        self.assertEqual(self.request(port, '/api/live')[0], 404)
        config = json.loads(self.request(port, '/api/config')[1])
        self.assertEqual(config['attempts'], {'spray': 21, 'single': 6, 'control': 21,
                                              'gateway': 6, 'workstations': 9})

    def test_shared_live_policy_and_isolated_replay(self):
        monitor = Monitor()
        password = 'only-for-unit-tests'
        lab = Lab(password=password, audit=monitor.record)
        portal = self.start(make_server(lab))
        port = self.start(make_dashboard(0, lab, monitor, portal))
        self.assertEqual(self.request(port, '/api/live', headers={'Host': 'invalid.test'})[0], 403)
        self.assertEqual(self.request(port, '/api/live', headers={'Sec-Fetch-Site': 'cross-site'})[0], 403)
        headers = {'Content-Type': 'application/json'}
        _, output = self.request(port, '/api/run', json.dumps({'scenario': 'spray', 'enforce': True}), headers)
        events = [json.loads(line) for line in output.splitlines()]
        self.assertEqual(events[-1]['alert_ms'], 1750)
        self.assertFalse(json.loads(self.request(port, '/api/live')[1])['events'])

        credentials = {'username': TARGET, 'password': password}
        status, body = self.request(portal, '/api/login', json.dumps(credentials), headers)
        self.assertEqual(status, 200)
        token = json.loads(body)['session_token']
        for record in load_fixture('distributed_spray'):
            lab.detector.record_failure(record['ip'], record['account'], record['surface'])
        form = {'Content-Type': 'application/x-www-form-urlencoded'}
        status, body = self.request(portal, '/web/login', urlencode(credentials), form)
        self.assertEqual(status, 202)
        challenge = json.loads(body)['challenge_id']
        status, body = self.request(port, '/api/live')
        self.assertEqual(status, 200)
        live = json.loads(body)
        self.assertEqual([e['event'] for e in live['events']],
                         ['session_issued', 'campaign_detected', 'mfa_required'])
        self.assertEqual(live['campaigns'][0]['risk_score'], 100)
        self.assertIn(TARGET, live['campaigns'][0]['targets'])
        for secret in (password, challenge, token):
            self.assertNotIn(secret, body)
