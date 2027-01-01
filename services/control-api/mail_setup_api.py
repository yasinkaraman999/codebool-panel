"""Public setup answers for mail apps: Outlook autodiscover, Apple profile.

No session: a mail app asks before it knows anything but the address. The
answer holds only server names and ports, the same for every address of a mail
domain, so it never tells whether a mailbox exists. Thunderbird's file is static
and served by nginx (``names_vhost`` in the mail helper), which also passes
``autodiscover.<domain>/autodiscover/autodiscover.xml`` on to this module.
"""
from __future__ import annotations

import plistlib
import re
import uuid
from xml.sax.saxutils import escape

from fastapi import HTTPException, Request
from fastapi.responses import Response

ADDRESS_RE = re.compile(r'\A[a-z0-9][a-z0-9._+-]{0,63}@((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63})\Z')
REQUEST_RE = re.compile(r'<(?:\w+:)?EMailAddress>\s*([^<\s]{3,320})\s*</', re.IGNORECASE)
MAX_BODY = 16384
RESPONSE_NS = 'http://schemas.microsoft.com/exchange/autodiscover/responseschema/2006'
OUTLOOK_NS = 'http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a'


def client_host(mail, main_host):
    """The customer's own ``mail.<domain>`` once its certificate is ready, else
    the server's name: a name without a certificate only brings a warning."""
    own = 'mail.' + str((mail or {}).get('domain') or '')
    return own if own in ((mail or {}).get('tls_names') or []) else str(main_host or own)


def autodiscover_xml(email, host):
    def protocol(kind, port):
        return ('<Protocol><Type>%s</Type><Server>%s</Server><Port>%d</Port>'
                '<DomainRequired>off</DomainRequired><LoginName>%s</LoginName>'
                '<SPA>off</SPA><SSL>on</SSL><AuthRequired>on</AuthRequired></Protocol>'
                % (kind, escape(host), port, escape(email)))
    return ('<?xml version="1.0" encoding="utf-8"?><Autodiscover xmlns="%s">'
            '<Response xmlns="%s"><User><DisplayName>%s</DisplayName></User>'
            '<Account><AccountType>email</AccountType><Action>settings</Action>'
            '%s%s%s</Account></Response></Autodiscover>'
            % (RESPONSE_NS, OUTLOOK_NS, escape(email), protocol('IMAP', 993),
               protocol('POP3', 995), protocol('SMTP', 465)))


def apple_profile(email, host):
    """iPhone, iPad and Mac: opens as "install profile" and asks the password."""
    def ident(part):
        return str(uuid.uuid5(uuid.NAMESPACE_URL, 'katman-mail:%s:%s' % (part, email))).upper()
    account = {
        'PayloadType': 'com.apple.mail.managed', 'PayloadVersion': 1,
        'PayloadIdentifier': 'katman.mail.account.' + ident('account'),
        'PayloadUUID': ident('account'), 'PayloadDisplayName': email,
        'EmailAccountDescription': email, 'EmailAccountName': email.split('@')[0],
        'EmailAccountType': 'EmailTypeIMAP', 'EmailAddress': email,
        'IncomingMailServerAuthentication': 'EmailAuthPassword',
        'IncomingMailServerHostName': host, 'IncomingMailServerPortNumber': 993,
        'IncomingMailServerUseSSL': True, 'IncomingMailServerUsername': email,
        'OutgoingMailServerAuthentication': 'EmailAuthPassword',
        'OutgoingMailServerHostName': host, 'OutgoingMailServerPortNumber': 465,
        'OutgoingMailServerUseSSL': True, 'OutgoingMailServerUsername': email,
        'OutgoingPasswordSameAsIncomingPassword': True,
    }
    return plistlib.dumps({
        'PayloadType': 'Configuration', 'PayloadVersion': 1,
        'PayloadIdentifier': 'katman.mail.' + ident('profile'),
        'PayloadUUID': ident('profile'), 'PayloadDisplayName': email,
        'PayloadDescription': email, 'PayloadContent': [account]})


def install_mail_setup(app, connect):
    def host_for(address):
        email = str(address or '').strip().lower()
        match = ADDRESS_RE.match(email)
        if not match:
            raise HTTPException(422, 'Geçerli bir e-posta adresi gerekir')
        with connect() as db:
            mail = db.execute('SELECT * FROM mail_domains WHERE domain=%s AND active',
                              (match.group(1),)).fetchone()
            settings = db.execute('SELECT hostname FROM mail_hosting_settings'
                                  ' WHERE id').fetchone()
        if not mail:
            raise HTTPException(404, 'Bu alan adının postası bu sunucuda değil')
        return email, client_host(mail, (settings or {}).get('hostname'))

    @app.post('/mail-setup/autodiscover', include_in_schema=False)
    async def autodiscover(request: Request):
        body = b''
        async for chunk in request.stream():
            body += chunk
            if len(body) > MAX_BODY:
                raise HTTPException(413, 'İstek çok büyük')
        match = REQUEST_RE.search(body.decode('utf-8', 'replace'))
        email, host = host_for(match.group(1) if match else '')
        return Response(autodiscover_xml(email, host), media_type='text/xml')

    @app.get('/mail-setup/apple', include_in_schema=False)
    def apple(email: str):
        email, host = host_for(email)
        return Response(
            apple_profile(email, host), media_type='application/x-apple-aspen-config',
            headers={'Content-Disposition': 'attachment; filename="mail.mobileconfig"'})
