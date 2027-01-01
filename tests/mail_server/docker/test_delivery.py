#!/usr/bin/env python3
"""Assert SMTP -> LMTP -> Maildir -> IMAP and relayhost delivery."""
import imaplib
import os
import smtplib
import sys
import time
from email.message import EmailMessage

DOMAIN = 'test.local'
USER = 'user@test.local'
PASSWORD = 'testpass'
MAILDIR = '/var/vmail/test.local/user/Maildir'


def wait_port(host, port, timeout=30):
    import socket
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection((host, port), timeout=1):
                return
        except OSError:
            time.sleep(0.2)
    raise RuntimeError('port %s:%s did not open' % (host, port))


def send(to, subject, body):
    msg = EmailMessage()
    msg['From'] = 'sender@test.local'
    msg['To'] = to
    msg['Subject'] = subject
    msg.set_content(body)
    with smtplib.SMTP('127.0.0.1', 25, timeout=10) as smtp:
        smtp.send_message(msg)


def main():
    wait_port('127.0.0.1', 25)
    wait_port('127.0.0.1', 143)

    subject = 'local-delivery-%d' % int(time.time())
    send(USER, subject, 'hello through lmtp')

    deadline = time.time() + 20
    fetched = None
    while time.time() < deadline:
        box = imaplib.IMAP4('127.0.0.1', 143)
        try:
            box.login(USER, PASSWORD)
            box.select('INBOX')
            typ, data = box.search(None, 'ALL')
            for num in data[0].split():
                typ, parts = box.fetch(num, '(RFC822)')
                raw = b''.join(part[1] for part in parts if isinstance(part, tuple))
                if subject.encode() in raw:
                    fetched = raw
                    break
        finally:
            try:
                box.logout()
            except Exception:
                pass
        if fetched:
            break
        time.sleep(0.5)
    if not fetched:
        print('FAIL imap: message not fetched')
        return 1
    print('PASS imap-login-and-fetch')
    print('PASS smtp-lmtp-maildir')

    files = []
    for root, _dirs, names in os.walk(MAILDIR):
        files.extend(os.path.join(root, name) for name in names)
    if not any(subject in open(name, 'rb').read().decode('utf-8', 'replace')
               for name in files):
        print('FAIL maildir: message not on disk')
        return 1
    print('PASS maildir-on-disk')

    relay_subject = 'relay-%s' % subject
    send('remote@example.net', relay_subject, 'relay path')
    deadline = time.time() + 20
    while time.time() < deadline:
        if os.path.exists('/tmp/relay.eml'):
            if relay_subject in open('/tmp/relay.eml', 'rb').read().decode('utf-8', 'replace'):
                print('PASS relayhost-delivery')
                return 0
        time.sleep(0.5)
    print('FAIL relay: sink did not receive the message')
    return 1


if __name__ == '__main__':
    sys.exit(main())
