"""Outlook autodiscover and the Apple profile: public, only names and ports."""
import plistlib
from contextlib import contextmanager
from xml.etree import ElementTree

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from mail_setup_api import OUTLOOK_NS, client_host, install_mail_setup


class DB:
    def __init__(self, names):
        self.names = names

    def execute(self, sql, params=()):
        row = ({'hostname': 'cp1.host.net'} if 'mail_hosting_settings' in sql else
               {'domain': 'a.com', 'tls_names': self.names} if params == ('a.com',) else None)
        return type('R', (), {'fetchone': lambda _self: row})()


def client(names=('mail.a.com',)):
    app = FastAPI()

    @contextmanager
    def connect():
        yield DB(list(names))
    install_mail_setup(app, connect)
    return TestClient(app)


def ask(address):
    return ('<?xml version="1.0"?><Autodiscover xmlns="http://schemas.microsoft.com/exchange/'
            'autodiscover/outlook/requestschema/2006"><Request><EMailAddress>%s</EMailAddress>'
            '</Request></Autodiscover>' % address)


@pytest.mark.parametrize('names, host', [(('mail.a.com',), 'mail.a.com'), ((), 'cp1.host.net')])
def test_outlook_gets_a_name_that_has_a_certificate(names, host):
    response = client(names).post('/mail-setup/autodiscover', content=ask('Ali@A.com'))
    assert response.status_code == 200 and response.headers['content-type'].startswith('text/xml')
    ns = {'o': OUTLOOK_NS}
    found = {item.find('o:Type', ns).text: (item.find('o:Server', ns).text, item.find('o:Port', ns).text,
                                            item.find('o:LoginName', ns).text)
             for item in ElementTree.fromstring(response.text).iter('{%s}Protocol' % OUTLOOK_NS)}
    assert found == {'IMAP': (host, '993', 'ali@a.com'), 'POP3': (host, '995', 'ali@a.com'),
                     'SMTP': (host, '465', 'ali@a.com')}


def test_foreign_domains_and_garbage_are_refused():
    api = client()
    assert api.post('/mail-setup/autodiscover', content=ask('x@other.com')).status_code == 404
    assert api.post('/mail-setup/autodiscover', content='<a/>').status_code == 422
    assert api.post('/mail-setup/autodiscover', content=ask('a&quot;@a.com')).status_code == 422
    assert api.post('/mail-setup/autodiscover', content='x' * 20000).status_code == 413


def test_apple_profile_holds_no_password():
    response = client().get('/mail-setup/apple', params={'email': 'ali@a.com'})
    assert response.headers['content-type'] == 'application/x-apple-aspen-config'
    account = plistlib.loads(response.content)['PayloadContent'][0]
    assert account['IncomingMailServerHostName'] == account['OutgoingMailServerHostName'] == 'mail.a.com'
    assert account['OutgoingMailServerPortNumber'] == 465
    assert 'IncomingPassword' not in account and 'OutgoingPassword' not in account


def test_client_host_without_any_row():
    assert client_host(None, 'cp1.host.net') == 'cp1.host.net'
