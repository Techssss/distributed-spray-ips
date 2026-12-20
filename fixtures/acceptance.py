"""Offline detector replay followed by valid user checks on a temporary loopback portal."""
import json
import secrets
import time
from contextlib import closing
from http.client import HTTPConnection
from pathlib import Path
from threading import Thread
from urllib.parse import urlencode

from fixtures.loader import load_expected_outcomes, load_fixture, parse_iso_ms
from server import Lab, TARGET, make_server, totp_code


def request(port, path, fields=None, *, form=False, token=None):
    headers = {}
    body = None
    if fields is not None:
        headers['Content-Type'] = 'application/x-www-form-urlencoded' if form else 'application/json'
        body = urlencode(fields) if form else json.dumps(fields)
    if token:
        headers['Authorization'] = 'Bearer ' + token
    with closing(HTTPConnection('127.0.0.1', port, timeout=5)) as conn:
        conn.request('POST' if fields is not None else 'GET', path, body, headers)
        response = conn.getresponse()
        return response.status, json.loads(response.read())


def check_case(name, expected):
    # Only detector state is synthetic. No credential failures go over the network.
    records = load_fixture(name)
    password = secrets.token_urlsafe(24)
    lab = Lab(password=password)
    base = parse_iso_ms(records[0]['timestamp'])
    elapsed = 0
    lab.detector.clock = lambda: elapsed / 1000
    first = delay = None
    ip_alert = account_alert = False
    for index, event in enumerate(records, 1):
        elapsed = parse_iso_ms(event['timestamp']) - base
        lab.detector.record_failure(event['ip'], event['account'], event['surface'])
        signals = lab.detector.signals()
        ip_alert |= bool(signals['ip_threshold'])
        account_alert |= bool(signals['account_threshold'])
        if signals['campaigns'] and first is None:
            first, delay = index, elapsed
    observed = dict(events=len(records), ip_alert=ip_alert, account_alert=account_alert,
                    first_graph_alert_at=first, simulated_alert_ms=delay,
                    campaign_count=len(signals['campaigns']))
    if any(value != expected[key] for key, value in observed.items()):
        raise AssertionError(f'{name}: unexpected detector result {observed}')

    with make_server(lab) as portal:
        worker = Thread(target=portal.serve_forever, args=(0.05,), daemon=True)
        worker.start()
        try:
            port = portal.server_port
            credentials = {'username': TARGET, 'password': password}
            web, web_body = request(port, '/web/login', credentials, form=True)
            api, api_body = request(port, '/api/login', credentials)
            needs_otp = TARGET in expected.get('expected_targets', [])
            if web != api or api != (202 if needs_otp else 200):
                raise AssertionError(f'{name}: unexpected Web/API decision')
            for body in (web_body, api_body):
                if ('session_token' in body) == needs_otp:
                    raise AssertionError(f'{name}: unexpected session state')
            before, profile = request(port, '/api/me', token=api_body.get('session_token'))
            after = None
            if needs_otp:
                if before != 401:
                    raise AssertionError(f'{name}: access before TOTP')
                code = totp_code(lab.users[TARGET].totp_secret, int(time.time()) // 30)
                status, session = request(port, '/auth/otp',
                                          {'challenge_id': api_body['challenge_id'], 'code': code})
                if status != 200:
                    raise AssertionError(f'{name}: valid TOTP rejected')
                after, profile = request(port, '/api/me', token=session['session_token'])
            if (after if needs_otp else before) != 200 or profile.get('account') != TARGET:
                raise AssertionError(f'{name}: profile unavailable')
        finally:
            portal.shutdown()
            worker.join()
    return {'scenario': name, 'label': expected['label'], 'synthetic': observed,
            'loopback_http': {'web': web, 'api': api, 'profile_before_totp': before,
                              'profile_after_totp': after}}


def main():
    results = [check_case(name, expected) for name, expected in load_expected_outcomes().items()]
    output = Path(__file__).resolve().parents[1] / 'results' / 'lab-acceptance.json'
    output.parent.mkdir(exist_ok=True)
    output.write_text(json.dumps(results, indent=2) + chr(10), encoding='utf-8')
    print(f'Passed {len(results)} scenarios. Report: results/{output.name}')


if __name__ == '__main__':
    main()
