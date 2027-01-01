"""Threaded fake SMTP server for mail tests (stdlib only, no extra packages).

The server is deliberately dumb: it accepts one message per connection, or
several if the client sends them, and records the raw DATA payload so tests can
assert on UTF-8 encoding and header injection. Failure modes are injected via
constructor flags.
"""
from __future__ import annotations

import base64
import socketserver
import threading
import time


class _Handler(socketserver.StreamRequestHandler):
    def _reply(self, text):
        self.wfile.write(text.encode('ascii') + b'\r\n')
        self.wfile.flush()

    def handle(self):
        server = self.server
        server.sessions += 1
        if server.delay:
            time.sleep(server.delay)
        try:
            self._reply('220 fake.local ESMTP test')
        except OSError:
            return
        while True:
            line = self.rfile.readline()
            if not line:
                return
            text = line.decode('utf-8', 'replace').rstrip('\r\n')
            server.commands.append(text)
            upper = text.upper()
            if upper.startswith(('EHLO', 'HELO')):
                capabilities = ['250-fake.local', '250-SIZE 10485760',
                                '250-AUTH LOGIN PLAIN' if not server.no_auth else '250-HELP']
                if server.support_starttls:
                    capabilities.append('250-STARTTLS')
                capabilities.append('250 HELP')
                self.wfile.write(('\r\n'.join(capabilities) + '\r\n').encode('ascii'))
                self.wfile.flush()
            elif upper.startswith('AUTH LOGIN'):
                self._reply('334 VXNlcm5hbWU6')
                user = base64.b64decode(self.rfile.readline().strip() or b'').decode('utf-8', 'replace')
                self._reply('334 UGFzc3dvcmQ6')
                password = base64.b64decode(self.rfile.readline().strip() or b'').decode('utf-8', 'replace')
                server.credentials.append((user, password))
                if server.fail_auth:
                    self._reply('535 5.7.8 Authentication credentials invalid')
                    continue
                self._reply('235 2.7.0 Authentication successful')
            elif upper.startswith('AUTH PLAIN'):
                payload = text.split(' ', 2)
                try:
                    decoded = base64.b64decode(payload[2] if len(payload) > 2 else '').split(b'\x00')
                    server.credentials.append((decoded[1].decode(), decoded[2].decode()))
                except Exception:
                    server.credentials.append(('', ''))
                if server.fail_auth:
                    self._reply('535 5.7.8 Authentication credentials invalid')
                    continue
                self._reply('235 2.7.0 Authentication successful')
            elif upper.startswith('STARTTLS'):
                self._reply('502 5.5.1 STARTTLS not available')
            elif upper.startswith('MAIL FROM'):
                self._reply('250 2.1.0 Ok')
            elif upper.startswith('RCPT TO'):
                server.last_recipient = text.split(':', 1)[-1].strip().strip('<>')
                self._reply('250 2.1.5 Ok')
            elif upper == 'DATA':
                self._reply('354 End data with <CR><LF>.<CR><LF>')
                payload = bytearray()
                while True:
                    chunk = self.rfile.readline()
                    if not chunk:
                        break
                    if chunk in (b'.\r\n', b'.\n'):
                        break
                    payload.extend(chunk)
                if server.fail_data > 0:
                    server.fail_data -= 1
                    self._reply('451 4.3.0 Temporary failure')
                else:
                    server.messages.append(bytes(payload))
                    server.recipients.append(server.last_recipient)
                    self._reply('250 2.0.0 Queued')
            elif upper == 'RSET':
                self._reply('250 2.0.0 Ok')
            elif upper == 'QUIT':
                self._reply('221 2.0.0 Bye')
                return
            elif upper.startswith('RCPT'):
                self._reply('250 2.1.5 Ok')
            else:
                self._reply('250 2.0.0 Ok')


class FakeSMTPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, host='127.0.0.1', port=0, support_starttls=False,
                 fail_auth=False, fail_data=0, delay=0.0, no_auth=False):
        super().__init__((host, port), _Handler)
        self.support_starttls = support_starttls
        self.fail_auth = fail_auth
        self.fail_data = fail_data
        self.delay = delay
        self.no_auth = no_auth
        self.messages = []
        self.commands = []
        self.credentials = []
        self.recipients = []
        self.sessions = 0
        self.last_recipient = None
        self._thread = None

    def start(self):
        self._thread = threading.Thread(target=self.serve_forever, daemon=True)
        self._thread.start()
        return self

    def stop(self):
        self.shutdown()
        self.server_close()

    def __enter__(self):
        return self.start()

    def __exit__(self, *exc):
        self.stop()

    @property
    def port(self):
        return self.server_address[1]
