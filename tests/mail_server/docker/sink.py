#!/usr/bin/env python3
"""Minimal SMTP sink on 127.0.0.1:2525 used to prove Postfix relay delivery."""
import socketserver
import sys


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        self.wfile.write(b'220 sink.local ESMTP\r\n')
        data_mode = False
        buffer = []
        while True:
            line = self.rfile.readline()
            if not line:
                return
            if data_mode:
                if line in (b'.\r\n', b'.\n'):
                    with open('/tmp/relay.eml', 'ab') as fh:
                        fh.write(b''.join(buffer))
                    buffer = []
                    data_mode = False
                    self.wfile.write(b'250 2.0.0 queued\r\n')
                else:
                    buffer.append(line)
                continue
            upper = line.strip().upper()
            if upper.startswith(b'EHLO') or upper.startswith(b'HELO'):
                self.wfile.write(b'250-sink.local\r\n250 8BITMIME\r\n')
            elif upper.startswith(b'MAIL') or upper.startswith(b'RCPT') or upper.startswith(b'RSET'):
                self.wfile.write(b'250 2.1.0 ok\r\n')
            elif upper.startswith(b'DATA'):
                self.wfile.write(b'354 go ahead\r\n')
                data_mode = True
            elif upper.startswith(b'QUIT'):
                self.wfile.write(b'221 bye\r\n')
                return
            else:
                self.wfile.write(b'250 ok\r\n')


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == '__main__':
    with Server(('127.0.0.1', 2525), Handler) as server:
        server.serve_forever()
