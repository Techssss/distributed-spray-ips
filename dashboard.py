import argparse
import json
import time
from collections import deque
from dataclasses import asdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Lock, Thread

from fixtures.loader import parse_iso_ms
from replay import PROBE_IP, TRACES, run_replay
from server import TARGET, configured_lab, make_server


UI = Path(__file__).resolve().parent / 'ui'
ASSETS = {
    '/': ('index.html', 'text/html; charset=utf-8'),
    '/dashboard.css': ('dashboard.css', 'text/css; charset=utf-8'),
    '/dashboard.js': ('dashboard.js', 'text/javascript; charset=utf-8'),
}


class Monitor:
    """Invoked under the Lab lock. Keep only display fields and bounded history."""

    def __init__(self):
        self.events = deque(maxlen=1024)

    def record(self, event):
        fields = ('event', 'timestamp', 'account', 'ip', 'surface', 'reason', 'method')
        self.events.append({key: event[key] for key in fields if key in event})

    def seed_demo(self, lab, scenario):
        # Startup only. Align the last synthetic record to now and let all records age normally.
        records = TRACES[scenario]
        end = parse_iso_ms(records[-1]['timestamp'])
        wall = time.time()
        with lab.lock:
            if lab.detector.failures or self.events:
                raise ValueError('Demo requires an empty lab')
            now = lab.detector.clock()
            for row in records:
                age = (end - parse_iso_ms(row['timestamp'])) / 1000
                lab.detector.record_failure(row['ip'], row['account'], row['surface'], at=now - age)
                self.events.append({**row, 'timestamp': wall - age, 'synthetic': True})
            lab._check_campaigns()

    def snapshot(self, lab):
        with lab.lock:
            signals = lab.detector.signals()
            now = time.time()
            recent = [e for e in self.events if e['timestamp'] > now - lab.detector.window]
            return {
                'now': now, 'window': lab.detector.window, 'events': recent,
                'truncated': len(recent) == self.events.maxlen,
                'failures': [asdict(f) for f in lab.detector.failures],
                'ip_alert': bool(signals['ip_threshold']),
                'account_alert': bool(signals['account_threshold']),
                'campaigns': [asdict(c) for c in signals['campaigns']],
            }


class DashboardHandler(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(15)

    def respond(self, status, content_type, body):
        self.send_response(status)
        self.send_header('Content-Type', content_type)
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def json_response(self, status, data):
        self.respond(status, 'application/json', json.dumps(data).encode('utf-8'))

    def do_GET(self):
        if self.path == '/api/live':
            if self.server.lab is None:
                return self.json_response(404, {'error': 'live_disabled'})
            port = self.server.server_port
            if self.headers.get('Host') not in (f'localhost:{port}', f'127.0.0.1:{port}') or (
                    self.headers.get('Sec-Fetch-Site', 'same-origin') != 'same-origin'):
                return self.json_response(403, {'error': 'forbidden'})
            return self.json_response(200, self.server.monitor.snapshot(self.server.lab))
        if self.path == '/api/config':
            return self.json_response(200, {
                'live_port': self.server.live_port, 'probe_ip': PROBE_IP, 'probe_account': TARGET,
                'attempts': {name: len(attempts) for name, attempts in TRACES.items()},
            })
        if self.path not in ASSETS:
            return self.send_error(404)
        filename, content_type = ASSETS[self.path]
        self.respond(200, content_type, (UI / filename).read_bytes())

    def do_POST(self):
        if self.path != '/api/run':
            return self.send_error(404)
        if self.headers.get_content_type() != 'application/json':
            return self.json_response(415, {'error': 'unsupported_content_type'})
        try:
            size = int(self.headers.get('Content-Length', '0'))
            if not 0 < size <= 256:
                raise ValueError('Invalid body length')
            options = json.loads(self.rfile.read(size))
            if not isinstance(options, dict):
                raise ValueError('Expected a JSON object')
            scenario = options.get('scenario')
            enforce = options.get('enforce')
            if not isinstance(scenario, str) or scenario not in TRACES or type(enforce) is not bool:
                raise ValueError('Invalid scenario or IPS mode')
        except (ValueError, TimeoutError, RecursionError):
            return self.json_response(400, {'error': 'invalid_request'})

        if not self.server.run_lock.acquire(blocking=False):
            return self.json_response(409, {'error': 'run_in_progress'})
        try:
            self.send_response(200)
            self.send_header('Content-Type', 'application/x-ndjson')
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            stream = run_replay(scenario, enforce)
            try:
                for event in stream:
                    self.wfile.write(json.dumps(event).encode('utf-8') + b'\n')
                    self.wfile.flush()
            except (ConnectionError, TimeoutError):
                pass
            finally:
                stream.close()
        finally:
            self.server.run_lock.release()


def make_dashboard(port=0, lab=None, monitor=None, live_port=None):
    server = ThreadingHTTPServer(('127.0.0.1', port), DashboardHandler)
    server.run_lock = Lock()
    server.lab = lab
    server.monitor = monitor
    server.live_port = live_port
    return server


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='Local IPS lab dashboard')
    parser.add_argument('--port', type=int, default=8080)
    parser.add_argument('--live-port', type=int, help='Start a local Web/API server with IPS enabled')
    parser.add_argument('--demo-fixture', choices=tuple(TRACES), help='Seed labeled local demo events at startup')
    args = parser.parse_args()
    if args.demo_fixture and args.live_port is None:
        parser.error('--demo-fixture requires --live-port')
    monitor = Monitor()
    try:
        lab = configured_lab(True, monitor.record) if args.live_port is not None else None
    except ValueError as exc:
        parser.error(str(exc))
    with make_dashboard(args.port, lab, monitor) as server:
        portal = make_server(lab, args.live_port) if lab else None
        if portal:
            if args.demo_fixture:
                monitor.seed_demo(lab, args.demo_fixture)
            server.live_port = portal.server_port
            Thread(target=portal.serve_forever, daemon=True).start()
            print(f'Web/API: http://127.0.0.1:{portal.server_port}', flush=True)
        print(f'IPS Lab: http://127.0.0.1:{server.server_port}', flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            if portal:
                portal.shutdown()
                portal.server_close()
