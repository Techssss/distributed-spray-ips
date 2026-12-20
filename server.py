import argparse
import base64
import binascii
import hashlib
import hmac
import json
import os
import re
import secrets
import time
from collections import defaultdict, deque
from dataclasses import asdict, dataclass
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Lock
from urllib.parse import parse_qs

from detector import SprayDetector
from portal import page, sample_profile, UI


TARGET = 'user01'
CHALLENGE_TTL = 90
SESSION_TTL = 300
OTP_PERIOD = 30
LOGIN_SURFACES = {'/web/login': 'web', '/api/login': 'api'}


def password_hash(password, salt):
    return hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, 200_000)


def totp_code(secret, counter):
    digest = hmac.digest(secret, counter.to_bytes(8, 'big'), 'sha1')
    offset = digest[-1] & 15
    number = int.from_bytes(digest[offset:offset + 4], 'big') & 0x7fffffff
    return f'{number % 1_000_000:06d}'


@dataclass
class Account:
    salt: bytes
    password_digest: bytes
    totp_secret: bytes
    last_used_counter: int = -1

    @classmethod
    def create(cls, password):
        salt = secrets.token_bytes(16)
        return cls(salt, password_hash(password, salt), secrets.token_bytes(20))


@dataclass
class Challenge:
    account: str
    ip: str
    surface: str
    expires_at: float
    remaining_attempts: int = 3


class Lab:
    def __init__(self, *, password, enforce=True, audit=None, target_totp_secret=None):
        self.enforce = enforce
        self.audit = audit or (lambda event: None)
        self.lock = Lock()
        self.detector = SprayDetector()
        self.active_campaigns = set()
        self.users = {f'user{i:02}': Account.create(secrets.token_urlsafe(24)) for i in range(2, 8)}
        self.users[TARGET] = Account.create(password)
        if target_totp_secret is not None:
            self.users[TARGET].totp_secret = target_totp_secret
        self.unknown = Account.create(secrets.token_urlsafe(24))
        self.challenges = {}
        self.sessions = {}
        self.otp_failures = defaultdict(deque)

    def login(self, ip, surface, username, password):
        if not isinstance(username, str) or not re.fullmatch(r'[A-Za-z0-9_.@-]{1,64}', username):
            return 400, {'status': 'invalid_request'}
        if not isinstance(password, str) or not password or len(password) > 256:
            return 400, {'status': 'invalid_request'}

        account = self.users.get(username, self.unknown)
        valid = hmac.compare_digest(password_hash(password, account.salt), account.password_digest)
        with self.lock:
            if not valid or account is self.unknown:
                self.detector.record_failure(ip, username, surface)
                self._emit('login_failed', ip=ip, account=username, surface=surface)
                if self.enforce:
                    self._check_campaigns()
                return 401, {'status': 'invalid_credentials'}

            now = time.monotonic()
            self._expire_tokens(now)
            campaigns = self._check_campaigns() if self.enforce else []
            for campaign in campaigns:
                if username in campaign.targets:
                    challenge_id = secrets.token_urlsafe(24)
                    self.challenges[challenge_id] = Challenge(username, ip, surface, now + CHALLENGE_TTL)
                    self._emit('mfa_required', ip=ip, account=username, surface=surface,
                               campaign=asdict(campaign))
                    return 202, {'status': 'mfa_required', 'challenge_id': challenge_id,
                                 'expires_in': CHALLENGE_TTL}

            return self._new_session(username, now, ip, surface, 'password')

    def verify_otp(self, ip, challenge_id, code, *, surface='api'):
        with self.lock:
            now = time.monotonic()
            challenge = self.challenges.get(challenge_id) if isinstance(challenge_id, str) else None
            self._expire_tokens(now)

            def deny(reason, status='invalid_challenge', http=401, **extra):
                self._emit('otp_denied', ip=ip, surface=surface, reason=reason,
                           account=challenge.account if challenge else None, **extra)
                return http, {'status': status, **extra}

            if not isinstance(challenge_id, str) or not isinstance(code, str) or not re.fullmatch(r'[0-9]{6}', code):
                return deny('invalid_request', 'invalid_request', 400)
            if challenge is None:
                return deny('unknown_challenge')
            if challenge.expires_at <= now:
                return deny('expired_challenge')
            if challenge.ip != ip or challenge.surface != surface:
                return deny('context_mismatch')

            failures = self.otp_failures[challenge.account]
            while failures and failures[0] <= now - 60:
                failures.popleft()
            if len(failures) >= 5:
                return deny('rate_limit', 'otp_rate_limited', 429)

            account = self.users[challenge.account]
            current_counter = int(time.time()) // OTP_PERIOD
            # Allow the previous period for submissions near a time boundary.
            reason = 'invalid_code'
            for counter in (current_counter, current_counter - 1):
                if not hmac.compare_digest(code, totp_code(account.totp_secret, counter)):
                    continue
                if counter <= account.last_used_counter:
                    reason = 'replayed_code'
                    break
                account.last_used_counter = counter
                del self.challenges[challenge_id]
                self._emit('otp_verified', ip=ip, account=challenge.account, surface=surface)
                return self._new_session(challenge.account, now, ip, surface, 'totp')

            failures.append(now)
            challenge.remaining_attempts -= 1
            if challenge.remaining_attempts == 0:
                del self.challenges[challenge_id]
            return deny(reason, 'invalid_otp', remaining_attempts=challenge.remaining_attempts)

    def _new_session(self, username, now, ip, surface, method):
        token = secrets.token_urlsafe(32)
        self.sessions[token] = (username, now + SESSION_TTL)
        self._emit('session_issued', account=username, ip=ip, surface=surface, method=method)
        return 200, {'status': 'authenticated', 'session_token': token, 'expires_in': SESSION_TTL}

    def _check_campaigns(self):
        campaigns = self.detector.signals()['campaigns']
        for campaign in campaigns:
            if campaign not in self.active_campaigns:
                self._emit('campaign_detected', **asdict(campaign))
        self.active_campaigns = set(campaigns)
        return campaigns

    def _emit(self, event, **details):
        self.audit({'event': event, 'timestamp': time.time(), **details})

    def _expire_tokens(self, now):
        self.challenges = {key: item for key, item in self.challenges.items() if item.expires_at > now}
        for token, (username, expiry) in list(self.sessions.items()):
            if expiry <= now:
                del self.sessions[token]
                self._emit('session_expired', account=username)

    def session_account(self, token, *, ip=None, surface=None):
        with self.lock:
            self._expire_tokens(time.monotonic())
            session = self.sessions.get(token)
            account = session[0] if session else None
            if surface:
                self._emit('profile_allowed' if account else 'profile_denied',
                           ip=ip, account=account, surface=surface)
            return account

    def end_session(self, token):
        with self.lock:
            self._expire_tokens(time.monotonic())
            session = self.sessions.pop(token, None)
            if session:
                self._emit('session_revoked', account=session[0])


def unique_fields(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError('duplicate fields')
    return fields


class Handler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        # Audit events are emitted by Lab without request bodies or tokens.
        pass

    def setup(self):
        super().setup()
        self.connection.settimeout(5)

    def do_GET(self):
        if self.path == '/':
            return self.html(200, 'login')
        if self.path == '/healthz':
            return self.reply(200, {'status': 'ok'})
        if self.path in ('/dashboard.css', '/portal.css'):
            return self.respond(200, (UI / self.path[1:]).read_bytes(), 'text/css; charset=utf-8')
        if self.path in ('/profile', '/api/me'):
            token = self.session_token(allow_cookie=self.path == '/profile')
            account = self.server.lab.session_account(
                token, ip=self.client_address[0], surface='web' if self.path == '/profile' else 'api'
            )
            if self.path == '/profile':
                return self.html(200, 'profile', account=account) if account else self.html(401, 'denied')
            if account is None:
                return self.reply(401, {'status': 'unauthenticated'})
            return self.reply(200, {'status': 'authenticated', 'account': account,
                                    'profile': sample_profile(account)})
        self.reply(404, {'status': 'not_found'})

    def do_POST(self):
        if self.headers.get('Sec-Fetch-Site') in ('cross-site', 'same-site'):
            return self.reply(403, {'status': 'cross_origin_denied'})
        if self.path == '/api/logout':
            self.server.lab.end_session(self.session_token())
            return self.reply(200, {'status': 'logged_out'})
        if self.path == '/web/logout':
            self.server.lab.end_session(self.session_token(allow_cookie=True))
            return self.redirect('/', self.session_cookie('', max_age=0))
        surface = LOGIN_SURFACES.get(self.path)
        if surface is None and self.path not in ('/auth/otp', '/web/otp'):
            return self.reply(404, {'status': 'not_found'})

        web_form = self.path in ('/web/login', '/web/otp')
        browser = web_form and 'text/html' in self.headers.get('Accept', '')

        try:
            length = int(self.headers.get('Content-Length', '0'))
            if not 0 < length <= 4096:
                raise ValueError('invalid body length')
            body = self.rfile.read(length).decode('utf-8')
            content_type = self.headers.get_content_type()
            if web_form and content_type == 'application/x-www-form-urlencoded':
                parsed = parse_qs(body, max_num_fields=8, keep_blank_values=True)
                if any(len(values) != 1 for values in parsed.values()):
                    raise ValueError('duplicate fields')
                fields = {key: values[0] for key, values in parsed.items()}
            elif not web_form and content_type == 'application/json':
                fields = json.loads(body, object_pairs_hook=unique_fields)
            else:
                return self.reply(415, {'status': 'unsupported_content_type'})
            expected = {'username', 'password'} if surface else {'challenge_id', 'code'}
            if not isinstance(fields, dict) or set(fields) != expected:
                raise ValueError('unexpected fields')
        except (ValueError, TimeoutError, RecursionError):
            return self.reply(400, {'status': 'invalid_request'})

        # Use the real peer address. Forwarding headers have no effect in this lab.
        ip = self.client_address[0]
        if surface is not None:
            result = self.server.lab.login(ip, surface, fields.get('username'), fields.get('password'))
        else:
            result = self.server.lab.verify_otp(ip, fields.get('challenge_id'), fields.get('code'),
                                                surface='web' if web_form else 'api')
        if browser:
            status, data = result
            if status == 200:
                return self.redirect('/profile', self.session_cookie(data['session_token']))
            if status == 202:
                return self.html(202, 'otp', challenge_id=data['challenge_id'])
            if data['status'] == 'invalid_otp':
                remaining = data['remaining_attempts']
                if not remaining:
                    return self.html(status, 'login', error='Đã hết lượt nhập mã. Hãy đăng nhập lại.')
                return self.html(status, 'otp', challenge_id=fields['challenge_id'],
                                 error=f'Mã không hợp lệ. Bạn còn {remaining} lượt thử.')
            errors = {
                'invalid_credentials': 'Tên tài khoản hoặc mật khẩu chưa đúng.',
                'invalid_challenge': 'Phiên xác thực đã hết hạn. Hãy đăng nhập lại.',
                'otp_rate_limited': 'Quá nhiều lần nhập mã. Hãy chờ một phút rồi thử lại.',
            }
            return self.html(status, 'login', error=errors.get(data['status'], 'Kiểm tra thông tin rồi thử lại.'))
        self.reply(*result)

    def session_token(self, allow_cookie=False):
        scheme, _, token = self.headers.get('Authorization', '').partition(' ')
        if scheme.lower() == 'bearer':
            return token
        if allow_cookie:
            try:
                cookie = SimpleCookie(self.headers.get('Cookie', '')).get('lab_session')
                return cookie.value if cookie else None
            except CookieError:
                return None
        return None

    def session_cookie(self, token, max_age=SESSION_TTL):
        return f'lab_session={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={max_age}'

    def redirect(self, location, cookie):
        self.respond(303, b'', 'text/plain; charset=utf-8', {'Location': location, 'Set-Cookie': cookie})

    def html(self, status, name, **values):
        self.respond(status, page(name, **values), 'text/html; charset=utf-8', {
            'Content-Security-Policy': "default-src 'none'; style-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
        })

    def reply(self, code, data):
        self.respond(code, json.dumps(data).encode('utf-8'), 'application/json')

    def respond(self, code, body, content_type, headers=None):
        self.send_response(code)
        self.send_header('Content-Type', content_type)
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Content-Length', str(len(body)))
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)


def make_server(lab, port=0, host='127.0.0.1'):
    server = ThreadingHTTPServer((host, port), Handler)
    server.lab = lab
    return server


def configured_lab(enforce, audit):
    password = os.getenv('IPS_LAB_PASSWORD', '')
    if not 12 <= len(password) <= 256:
        raise ValueError('Set IPS_LAB_PASSWORD to a lab password of 12–256 characters')
    secret = os.getenv('IPS_LAB_TOTP_SECRET', '').strip()
    try:
        target_secret = base64.b32decode(secret.upper() + '=' * (-len(secret) % 8)) if secret else None
    except (ValueError, binascii.Error):
        raise ValueError('IPS_LAB_TOTP_SECRET must be a Base32 key')
    if target_secret is not None and len(target_secret) < 16:
        raise ValueError('IPS_LAB_TOTP_SECRET must encode at least 16 bytes')
    return Lab(password=password, enforce=enforce, target_totp_secret=target_secret, audit=audit)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='Local authentication lab')
    parser.add_argument('--host', default='127.0.0.1')
    parser.add_argument('--port', type=int, default=8000)
    parser.add_argument('--ips', choices=('on', 'off'), default=os.getenv('IPS_LAB_MODE', 'on'))
    args = parser.parse_args()
    if args.ips not in ('on', 'off'):
        parser.error('IPS_LAB_MODE must be on or off')
    try:
        lab = configured_lab(args.ips == 'on', lambda event: print(json.dumps(event), flush=True))
    except ValueError as exc:
        parser.error(str(exc))
    with make_server(lab, args.port, args.host) as server:
        print(f'Listening on http://{args.host}:{server.server_port} (IPS {args.ips})', flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
