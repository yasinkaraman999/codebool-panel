#!/usr/bin/env python3
"""Local-only SMTP debug sink used to prove msmtp delivery without credentials.

Binds 127.0.0.1 only and never forwards. Two implementations:

  aiosmtpd   (preferred when importable) -- full ESMTP, no TLS/auth here
  builtin    (stdlib only)              -- EHLO/MAIL/RCPT/DATA plus optional
                                           AUTH PLAIN/LOGIN for msmtp auth tests

Every delivered message is stored as msg-<n>.eml in --outdir together with a
messages.jsonl record holding size and sha256 hashes of the raw message,
headers and body. Readiness is printed as one JSON line on stdout so a test
can use --port 0.

Example (one-liner, no venv):
  python3 ops/mail/debug-sink.py --port 1025 --count 1 --outdir /tmp/mailsink &
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import socket
import socketserver
import ssl
import sys
import threading
import time
from email import policy
from email.parser import BytesParser

MAX_SIZE = 33_554_432
LOOPBACK = {'127.0.0.1', '::1', 'localhost'}


class Store:
    def __init__(self, outdir: str, count: int, timeout: float):
        self.outdir = outdir
        self.count = count
        self.timeout = timeout
        self.received = 0
        self.lock = threading.Lock()
        self.done = threading.Event()
        os.makedirs(outdir, exist_ok=True)
        self.jsonl = os.path.join(outdir, 'messages.jsonl')

    def save(self, raw: bytes, peer, mail_from: str, rcpt: list[str],
             authenticated: bool) -> dict:
        with self.lock:
            self.received += 1
            seq = self.received
        headers, _, body = raw.partition(b'\r\n\r\n')
        if body == b'':
            headers, _, body = raw.partition(b'\n\n')
        subject = ''
        try:
            message = BytesParser(policy=policy.default).parsebytes(raw)
            subject = str(message.get('Subject', ''))[:200]
        except Exception:
            pass
        record = {
            'seq': seq,
            'peer': '%s:%s' % (peer[0], peer[1]),
            'mail_from': mail_from,
            'rcpt_to': rcpt,
            'authenticated': authenticated,
            'size': len(raw),
            'sha256': hashlib.sha256(raw).hexdigest(),
            'headers_sha256': hashlib.sha256(headers).hexdigest(),
            'body_sha256': hashlib.sha256(body).hexdigest(),
            'subject': subject,
            'file': 'msg-%d.eml' % seq,
        }
        path = os.path.join(self.outdir, record['file'])
        with open(path, 'wb') as handle:
            handle.write(raw)
        with open(self.jsonl, 'a', encoding='utf-8') as handle:
            handle.write(json.dumps(record, sort_keys=True) + '\n')
        print(json.dumps({'event': 'message', **record}), flush=True)
        if self.count and seq >= self.count:
            self.done.set()
        return record


class BuiltinHandler(socketserver.StreamRequestHandler):
    timeout = 120
    store: Store
    auth: tuple[str, str] | None = None

    def _send(self, line: str) -> None:
        self.wfile.write(line.encode('ascii', 'replace') + b'\r\n')
        self.wfile.flush()

    def handle(self) -> None:
        mail_from = ''
        rcpt: list[str] = []
        authenticated = False
        self._send('220 localhost ESMTP cloudpanel-debug-sink')
        while True:
            raw = self.rfile.readline(4096)
            if not raw:
                return
            line = raw.decode('latin-1').strip('\r\n')
            verb, _, rest = line.partition(' ')
            verb = verb.upper()
            if verb in ('EHLO', 'HELO'):
                self.wfile.write(b'250-localhost\r\n')
                self.wfile.write(b'250-SIZE %d\r\n' % MAX_SIZE)
                self.wfile.write(b'250-8BITMIME\r\n')
                self.wfile.write(b'250-PIPELINING\r\n')
                if self.auth:
                    self.wfile.write(b'250-AUTH PLAIN LOGIN\r\n')
                self.wfile.write(b'250 HELP\r\n')
                self.wfile.flush()
            elif verb == 'AUTH':
                self._auth(rest)
                authenticated = self.auth is None or self._authenticated
            elif verb == 'MAIL':
                mail_from = rest.split(':', 1)[-1].strip().strip('<>')
                rcpt = []
                self._send('250 2.1.0 Ok')
            elif verb == 'RCPT':
                address = rest.split(':', 1)[-1].strip().strip('<>')
                if self.auth and not authenticated:
                    self._send('530 5.7.0 Authentication required')
                    continue
                rcpt.append(address)
                self._send('250 2.1.5 Ok')
            elif verb == 'DATA':
                if not rcpt:
                    self._send('554 5.5.1 No valid recipients')
                    continue
                self._send('354 End data with <CR><LF>.<CR><LF>')
                body = self._read_data()
                self.store.save(body, self.client_address, mail_from, rcpt,
                                authenticated)
                self._send('250 2.0.0 Ok: queued')
            elif verb == 'RSET':
                mail_from, rcpt = '', []
                self._send('250 2.0.0 Ok')
            elif verb == 'NOOP':
                self._send('250 2.0.0 Ok')
            elif verb == 'QUIT':
                self._send('221 2.0.0 Bye')
                return
            elif verb == 'STARTTLS':
                self._send('502 5.5.1 STARTTLS not supported by the builtin sink')
            else:
                self._send('502 5.5.1 Command not implemented')

    _authenticated = False

    def _auth(self, rest: str) -> None:
        mechanism, _, payload = rest.partition(' ')
        mechanism = mechanism.upper()
        if self.auth is None:
            self._send('503 5.5.1 AUTH not enabled')
            return
        user, password = self.auth
        expected = ('%s\0%s\0%s' % (user, user, password)).encode()
        try:
            if mechanism == 'PLAIN':
                data = base64.b64decode(payload or '')
                self._authenticated = data == expected
            elif mechanism == 'LOGIN':
                self._send('334 VXNlcm5hbWU6')
                given_user = base64.b64decode(self.rfile.readline(4096).strip()).decode()
                self._send('334 UGFzc3dvcmQ6')
                given_pass = base64.b64decode(self.rfile.readline(4096).strip()).decode()
                self._authenticated = (given_user, given_pass) == (user, password)
            else:
                self._send('504 5.5.4 Unrecognized authentication type')
                return
        except Exception:
            self._authenticated = False
        if self._authenticated:
            self._send('235 2.7.0 Authentication successful')
        else:
            self._send('535 5.7.8 Authentication credentials invalid')

    def _read_data(self) -> bytes:
        chunks: list[bytes] = []
        size = 0
        while True:
            line = self.rfile.readline(65536)
            if not line:
                break
            if line in (b'.\r\n', b'.\n'):
                break
            if line.startswith(b'..'):
                line = line[1:]
            size += len(line)
            if size > MAX_SIZE:
                break
            chunks.append(line)
        return b''.join(chunks)


class BuiltinServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class AiosmtpdHandler:
    def __init__(self, store: Store, state: dict | None = None):
        self.store = store
        self.state = state or {}

    async def handle_DATA(self, server, session, envelope):
        authenticated = bool(getattr(session, 'cloudpanel_authenticated', False)) \
            or bool(self.state.get('authenticated'))
        self.store.save(bytes(envelope.original_content or b''),
                        session.peer, envelope.mail_from,
                        list(envelope.rcpt_tos), authenticated)
        return '250 Message accepted for delivery'


def start_builtin(store: Store, host: str, port: int, auth) -> BuiltinServer:
    handler = type('Handler', (BuiltinHandler,), {'store': store, 'auth': auth})
    return BuiltinServer((host, port), handler)


def _aiosmtpd_authenticator(user: str, password: str, state: dict):
    from aiosmtpd.smtp import AuthResult

    def authenticate(server, session, envelope, mechanism, auth_data):
        try:
            ok = (auth_data.login.decode() == user and
                  auth_data.password.decode() == password)
        except Exception:
            ok = False
        if ok:
            try:
                session.cloudpanel_authenticated = True
            except Exception:
                state['authenticated'] = True
        return AuthResult(success=ok)

    return authenticate


def start_aiosmtpd(store: Store, host: str, port: int, ssl_context=None,
                   auth=None):
    from aiosmtpd.controller import Controller

    kwargs = {}
    state: dict = {}
    if ssl_context is not None:
        # aiosmtpd exposes STARTTLS through tls_context (ssl_context would be
        # implicit TLS, which msmtp's tls_starttls does not use here).
        kwargs['tls_context'] = ssl_context
    if auth:
        kwargs['authenticator'] = _aiosmtpd_authenticator(*auth, state)
        kwargs['auth_require_tls'] = ssl_context is not None
    controller = Controller(AiosmtpdHandler(store, state), hostname=host,
                            port=port, **kwargs)
    controller.start()
    return controller


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--host', default='127.0.0.1')
    parser.add_argument('--port', type=int, default=1025)
    parser.add_argument('--outdir', required=True)
    parser.add_argument('--impl', default='auto', choices=('auto', 'aiosmtpd', 'builtin'))
    parser.add_argument('--count', type=int, default=1,
                        help='exit after N messages (0 = run forever)')
    parser.add_argument('--timeout', type=float, default=120.0,
                        help='exit after N seconds (0 = never)')
    parser.add_argument('--auth', default='', metavar='USER:PASS')
    parser.add_argument('--tls-cert', default='')
    parser.add_argument('--tls-key', default='')
    parser.add_argument('--allow-remote', action='store_true')
    args = parser.parse_args(argv)

    if args.host not in LOOPBACK and not args.allow_remote:
        print('debug-sink: refusing non-loopback host %s (use --allow-remote)'
              % args.host, file=sys.stderr)
        return 2

    auth = None
    if args.auth:
        user, _, password = args.auth.partition(':')
        auth = (user, password)

    if args.port == 0:
        # aiosmtpd's Controller cannot report a kernel-assigned port; reserve
        # one here and hand it to whichever implementation starts.
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            probe.bind((args.host, 0))
            args.port = probe.getsockname()[1]
        finally:
            probe.close()

    store = Store(args.outdir, args.count, args.timeout)
    impl = args.impl
    if impl == 'auto':
        try:
            import aiosmtpd  # noqa: F401
            impl = 'aiosmtpd'
        except ImportError:
            impl = 'builtin'

    ssl_context = None
    if args.tls_cert:
        if impl != 'aiosmtpd':
            print('debug-sink: STARTTLS needs the aiosmtpd implementation',
                  file=sys.stderr)
            return 2
        ssl_context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        ssl_context.load_cert_chain(args.tls_cert, args.tls_key or None)

    server = None
    controller = None
    if impl == 'aiosmtpd':
        controller = start_aiosmtpd(store, args.host, args.port,
                                    ssl_context=ssl_context, auth=auth)
        port = int(controller.server.sockets[0].getsockname()[1])
    else:
        server = start_builtin(store, args.host, args.port, auth)
        port = server.server_address[1]

    print(json.dumps({'status': 'listening', 'impl': impl, 'host': args.host,
                      'port': port, 'outdir': os.path.abspath(args.outdir)}),
          flush=True)

    def watchdog() -> None:
        if store.done.wait(None if not args.timeout else args.timeout):
            pass
        elif args.timeout:
            print(json.dumps({'event': 'timeout', 'messages': store.received}),
                  flush=True)
        if controller is not None:
            try:
                controller.stop()
            except Exception:
                pass
        elif server is not None:
            threading.Thread(target=server.shutdown, daemon=True).start()

    if args.count or args.timeout:
        threading.Thread(target=watchdog, daemon=True).start()

    try:
        if controller is not None:
            while not store.done.is_set():
                time.sleep(0.05)
        else:
            server.serve_forever(poll_interval=0.05)
    except KeyboardInterrupt:
        pass
    finally:
        if controller is not None:
            try:
                controller.stop()
            except Exception:
                pass
        elif server is not None:
            server.server_close()
    print(json.dumps({'status': 'stopped', 'messages': store.received}), flush=True)
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
