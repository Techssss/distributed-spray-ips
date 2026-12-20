import json
import re
import unittest
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPConnection
from threading import Thread
from unittest.mock import patch
from urllib.parse import urlencode

from server import Lab, TARGET, make_server, totp_code

# RFC 6238 SHA-1 test key. Only used in tests.
KEY = b'12345678901234567890'
IP = '192.0.2.50'
PASSWORD = 'unit-test-only'
NOW = 1234567890
COUNTER = NOW // 30
CODE = '005924'  # last six digits of 89005924


class PolicyTests(unittest.TestCase):
    def setUp(self):
        self.events = []
        self.lab = Lab(password=PASSWORD, audit=self.events.append, target_totp_secret=KEY)
        for ip in ('192.0.2.1', '192.0.2.2', '192.0.2.3'):
            for account in (TARGET, 'user02', 'user03'):
                self.lab.detector.record_failure(ip, account, 'api')
        self.clock = self.enterContext(patch('server.time'))
        self.clock.time.return_value = NOW
        self.clock.monotonic.return_value = 0

    def challenge(self, surface='api'):
        status, result = self.lab.login(IP, surface, TARGET, PASSWORD)
        self.assertEqual(status, 202)
        self.assertNotIn('session_token', result)
        return result['challenge_id']

    def test_expired_future_and_previous_codes(self):
        challenge = self.challenge()
        for offset in (-2, 1):
            self.assertEqual(self.lab.verify_otp(IP, challenge, totp_code(KEY, COUNTER + offset))[0], 401)
        self.assertFalse(self.lab.sessions)
        self.assertEqual(self.lab.verify_otp(IP, challenge, totp_code(KEY, COUNTER - 1))[0], 200)

    def test_challenge_context_and_expiry(self):
        challenge = self.challenge()
        self.assertEqual(self.lab.verify_otp('192.0.2.51', challenge, CODE)[0], 401)
        self.assertEqual(self.lab.verify_otp(IP, challenge, CODE, surface='web')[0], 401)
        self.clock.monotonic.return_value = 90
        self.assertEqual(self.lab.verify_otp(IP, challenge, CODE)[0], 401)
        self.assertEqual(self.events[-1]['reason'], 'expired_challenge')
        self.assertFalse(self.lab.sessions)

    def test_concurrent_redemption_and_session_expiry(self):
        challenges = [self.challenge(), self.challenge()]
        with ThreadPoolExecutor(2) as pool:
            results = list(pool.map(lambda c: self.lab.verify_otp(IP, c, CODE), challenges))
        self.assertEqual(sorted(status for status, _ in results), [200, 401])
        self.assertEqual(self.events[-1]['reason'], 'replayed_code')
        token = next(data['session_token'] for status, data in results if status == 200)
        self.clock.monotonic.return_value = 299
        self.assertEqual(self.lab.session_account(token), TARGET)
        self.clock.monotonic.return_value = 300
        self.assertIsNone(self.lab.session_account(token))
        self.assertEqual(self.events[-1]['event'], 'session_expired')
        for value in [*challenges, token, PASSWORD, CODE, KEY.decode()]:
            self.assertNotIn(value, json.dumps(self.events))

    def test_attempt_budget_shared_between_channels(self):
        first = self.challenge()
        for remaining in (2, 1, 0):
            status, body = self.lab.verify_otp(IP, first, '000000')
            self.assertEqual((status, body['remaining_attempts']), (401, remaining))
        self.assertEqual(self.lab.verify_otp(IP, first, CODE)[1]['status'], 'invalid_challenge')
        second = self.challenge('web')
        for _ in range(2):
            self.assertEqual(self.lab.verify_otp(IP, second, '000000', surface='web')[0], 401)
        self.assertEqual(self.lab.verify_otp(IP, second, CODE, surface='web')[0], 429)
        self.assertFalse(self.lab.sessions)
        self.clock.monotonic.return_value = 60
        self.clock.time.return_value += 60
        self.assertEqual(self.lab.verify_otp(IP, second, totp_code(KEY, COUNTER + 2), surface='web')[0], 200)

    def start_http(self):
        server = make_server(self.lab)
        worker = Thread(target=server.serve_forever, args=(0.05,), daemon=True)
        worker.start()
        self.addCleanup(server.server_close)
        self.addCleanup(worker.join, 3)
        self.addCleanup(server.shutdown)
        self.port = server.server_port

    def request(self, path, fields=None, *, web=False, headers=None):
        headers = dict(headers or {})
        body = None
        if web:
            headers['Accept'] = 'text/html'
        if fields is not None:
            headers['Content-Type'] = 'application/x-www-form-urlencoded' if web else 'application/json'
            body = urlencode(fields) if web else json.dumps(fields)
        conn = HTTPConnection('127.0.0.1', self.port, timeout=5)
        try:
            conn.request('GET' if fields is None else 'POST', path, body, headers)
            response = conn.getresponse()
            return response.status, response.read().decode(), response.getheader('Set-Cookie')
        finally:
            conn.close()

    def test_browser_cookie_and_logout(self):
        self.start_http()
        status, html, cookie = self.request('/web/login', {'username': TARGET, 'password': PASSWORD}, web=True)
        self.assertEqual(status, 202)
        self.assertIsNone(cookie)
        challenge = re.search(r'name="challenge_id" value="([^"]+)"', html)[1]
        fields = {'challenge_id': challenge, 'code': totp_code(KEY, COUNTER - 2)}
        status, _, cookie = self.request('/web/otp', fields, web=True)
        self.assertEqual((status, cookie), (401, None))
        self.assertEqual(self.request('/profile')[0], 401)
        fields['code'] = CODE
        status, _, cookie = self.request('/web/otp', fields, web=True)
        self.assertEqual(status, 303)
        self.assertIn('HttpOnly', cookie)
        headers = {'Cookie': cookie.split(';')[0]}
        self.assertEqual(self.request('/profile', headers=headers)[0], 200)
        self.assertEqual(self.request('/web/logout', {}, web=True, headers=headers)[0], 303)
        self.assertEqual(self.request('/profile', headers=headers)[0], 401)
        self.assertEqual([e['event'] for e in self.events[-3:]],
                         ['profile_allowed', 'session_revoked', 'profile_denied'])

    def test_api_token_and_logout(self):
        self.start_http()
        status, body, _ = self.request('/api/login', {'username': TARGET, 'password': PASSWORD})
        self.assertEqual(status, 202)
        fields = {'challenge_id': json.loads(body)['challenge_id'], 'code': totp_code(KEY, COUNTER - 2)}
        self.assertEqual(self.request('/auth/otp', fields)[0], 401)
        self.assertEqual(self.request('/api/me')[0], 401)
        fields['code'] = CODE
        status, body, _ = self.request('/auth/otp', fields)
        self.assertEqual(status, 200)
        headers = {'Authorization': 'Bearer ' + json.loads(body)['session_token']}
        self.assertEqual(self.request('/api/me', headers=headers)[0], 200)
        self.assertEqual(self.request('/api/logout', {}, headers=headers)[0], 200)
        self.assertEqual(self.request('/api/me', headers=headers)[0], 401)
