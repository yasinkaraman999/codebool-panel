"""Why does this address not open? Four checks an operator would do by hand.

Used by both Docker screens. The hostname comes from the database and every
connection goes to 127.0.0.1, so nothing here can be pointed at another host.
Answers are codes; the browser writes the sentences.
"""
from __future__ import annotations

import http.client
import socket
import ssl

TIMEOUT = 5


def _get(connection):
    try:
        connection.request('GET', '/', headers={'User-Agent': 'panel-check'})
        return connection.getresponse().status
    finally:
        connection.close()


class _LocalTLS(http.client.HTTPSConnection):
    """HTTPS to this server's nginx, whatever the public DNS says."""

    def connect(self):
        raw = socket.create_connection(('127.0.0.1', 443), TIMEOUT)
        self.sock = self._context.wrap_socket(raw, server_hostname=self.host)


def check_app(port):
    try:
        return {'key': 'app', 'ok': True, 'value': str(_get(http.client.HTTPConnection('127.0.0.1', port, timeout=TIMEOUT)))}
    except http.client.BadStatusLine:
        return {'key': 'app', 'ok': False, 'value': 'closed'}
    except (ConnectionError, http.client.HTTPException):
        return {'key': 'app', 'ok': False, 'value': 'closed'}
    except OSError:
        return {'key': 'app', 'ok': False, 'value': 'timeout'}


def check_dns(hostname, public_ip):
    try:
        found = sorted({item[4][0] for item in socket.getaddrinfo(hostname, 443, type=socket.SOCK_STREAM)})
    except OSError:
        return {'key': 'dns', 'ok': False, 'value': ''}
    # Another address is not always wrong: a proxy such as Cloudflare answers with its own.
    return {'key': 'dns', 'ok': True if not public_ip or public_ip in found else None, 'value': ', '.join(found[:3])}


def check_tls(hostname):
    try:
        _get(_LocalTLS(hostname, timeout=TIMEOUT, context=ssl.create_default_context()))
        return {'key': 'tls', 'ok': True, 'value': ''}
    except ssl.SSLCertVerificationError as error:
        return {'key': 'tls', 'ok': False, 'value': str(error.verify_message)[:120]}
    except (OSError, http.client.HTTPException):
        return {'key': 'tls', 'ok': False, 'value': ''}


def check_site(hostname):
    try:
        status = _get(_LocalTLS(hostname, timeout=TIMEOUT, context=ssl._create_unverified_context()))  # noqa: S323
        return {'key': 'site', 'ok': status < 500, 'value': str(status)}
    except (OSError, http.client.HTTPException):
        return {'key': 'site', 'ok': False, 'value': ''}


def diagnose(hostname, port, public_ip):
    steps = [check_app(port)] if port else []
    if hostname:
        steps += [check_dns(hostname, public_ip), check_tls(hostname), check_site(hostname)]
    return steps
