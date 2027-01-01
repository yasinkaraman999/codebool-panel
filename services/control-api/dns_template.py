"""Server-wide DNS template (Plesk-style), rendered per domain.

A template row is ``label type content [priority] ttl service``:

* ``label`` is relative to the domain: ``@`` (apex), ``www``, ``_dmarc`` or
  ``<selector>._domainkey``.
* ``content`` may use placeholders, filled when a domain is provisioned:
  ``<domain>`` ``<ip>`` ``<ipv6>`` ``<mailhost>`` ``<selector>`` ``<dkim>``.
* ``service`` is ``web`` (always) or ``mail`` (only when the domain has mail).

A row whose placeholder has no value (no IPv6, no DKIM key yet) is skipped,
never written half-filled. NS and SOA are owned by the zone, not the template.
"""
import re

PLACEHOLDERS = ('<domain>', '<ip>', '<ipv6>', '<mailhost>', '<selector>', '<dkim>')
TYPES = ('A', 'AAAA', 'CNAME', 'MX', 'TXT', 'CAA', 'SRV')
SERVICES = ('web', 'mail')
LABEL_RE = re.compile(r'\A(?:@|\*|(?:\*\.)?(?:<selector>|[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?)'
                      r'(?:\.(?:<selector>|[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?))*)\Z')
PLACEHOLDER_RE = re.compile(r'<[a-z0-9]+>')

# Seeded by migrations 035 and 100, and used when the table is empty or missing.
DEFAULT_ROWS = [
    {'label': '@', 'type': 'A', 'content': '<ip>', 'priority': None,
     'ttl': 3600, 'service': 'web', 'enabled': True},
    {'label': 'www', 'type': 'CNAME', 'content': '<domain>', 'priority': None,
     'ttl': 3600, 'service': 'web', 'enabled': True},
    {'label': '@', 'type': 'CAA', 'content': '0 issue "letsencrypt.org"', 'priority': None,
     'ttl': 3600, 'service': 'web', 'enabled': False},
    {'label': '@', 'type': 'MX', 'content': '<mailhost>', 'priority': 10,
     'ttl': 3600, 'service': 'mail', 'enabled': True},
    {'label': 'webmail', 'type': 'A', 'content': '<ip>', 'priority': None,
     'ttl': 3600, 'service': 'mail', 'enabled': True},
    {'label': 'mail', 'type': 'A', 'content': '<ip>', 'priority': None,
     'ttl': 3600, 'service': 'mail', 'enabled': True},
    {'label': 'imap', 'type': 'A', 'content': '<ip>', 'priority': None,
     'ttl': 3600, 'service': 'mail', 'enabled': True},
    {'label': 'smtp', 'type': 'A', 'content': '<ip>', 'priority': None,
     'ttl': 3600, 'service': 'mail', 'enabled': True},
    {'label': 'pop', 'type': 'A', 'content': '<ip>', 'priority': None,
     'ttl': 3600, 'service': 'mail', 'enabled': True},
    {'label': 'autoconfig', 'type': 'A', 'content': '<ip>', 'priority': None,
     'ttl': 3600, 'service': 'mail', 'enabled': True},
    {'label': 'autodiscover', 'type': 'A', 'content': '<ip>', 'priority': None,
     'ttl': 3600, 'service': 'mail', 'enabled': True},
    {'label': '@', 'type': 'TXT', 'content': 'v=spf1 mx a ~all', 'priority': None,
     'ttl': 3600, 'service': 'mail', 'enabled': True},
    {'label': '<selector>._domainkey', 'type': 'TXT', 'content': 'v=DKIM1; k=rsa; p=<dkim>',
     'priority': None, 'ttl': 3600, 'service': 'mail', 'enabled': True},
    {'label': '_dmarc', 'type': 'TXT', 'content': 'v=DMARC1; p=quarantine',
     'priority': None, 'ttl': 3600, 'service': 'mail', 'enabled': True},
    # What a mail app looks up to set itself up.
    {'label': '_imaps._tcp', 'type': 'SRV', 'content': '1 993 mail.<domain>', 'priority': 0,
     'ttl': 3600, 'service': 'mail', 'enabled': True},
    {'label': '_pop3s._tcp', 'type': 'SRV', 'content': '1 995 mail.<domain>', 'priority': 10,
     'ttl': 3600, 'service': 'mail', 'enabled': True},
    {'label': '_submissions._tcp', 'type': 'SRV', 'content': '1 465 mail.<domain>', 'priority': 0,
     'ttl': 3600, 'service': 'mail', 'enabled': True},
    {'label': '_submission._tcp', 'type': 'SRV', 'content': '1 587 mail.<domain>', 'priority': 10,
     'ttl': 3600, 'service': 'mail', 'enabled': True},
    {'label': '_autodiscover._tcp', 'type': 'SRV', 'content': '1 443 autodiscover.<domain>', 'priority': 0,
     'ttl': 3600, 'service': 'mail', 'enabled': True},
]


class TemplateError(ValueError):
    pass


def validate_row(row):
    """Shape check for a stored/edited row; returns a normalized dict."""
    label = str(row.get('label') or '').strip().lower()
    rtype = str(row.get('type') or '').strip().upper()
    content = str(row.get('content') or '').strip()
    service = str(row.get('service') or 'web').strip().lower()
    if not LABEL_RE.match(label) or len(label) > 200:
        raise TemplateError('Geçersiz ad: %s' % (label or '(boş)'))
    if rtype not in TYPES:
        raise TemplateError('Desteklenmeyen tür: %s' % rtype)
    if not content or len(content) > 2048 or '\n' in content or '\r' in content:
        raise TemplateError('Geçersiz değer (%s %s)' % (label, rtype))
    unknown = [item for item in PLACEHOLDER_RE.findall(content) if item not in PLACEHOLDERS]
    if unknown:
        raise TemplateError('Bilinmeyen yer tutucu: %s' % ', '.join(sorted(set(unknown))))
    if service not in SERVICES:
        raise TemplateError('Servis web veya mail olmalı')
    priority = row.get('priority')
    if rtype in ('MX', 'SRV'):
        try:
            priority = int(priority if priority not in (None, '') else 10)
        except (TypeError, ValueError):
            raise TemplateError('Öncelik sayı olmalı') from None
        if not 0 <= priority <= 65535:
            raise TemplateError('Öncelik 0-65535 olmalı')
    else:
        priority = None
    try:
        ttl = int(row.get('ttl') or 3600)
    except (TypeError, ValueError):
        raise TemplateError('TTL sayı olmalı') from None
    if not 60 <= ttl <= 604800:
        raise TemplateError('TTL 60-604800 olmalı')
    if rtype == 'CNAME' and label == '@':
        raise TemplateError('Kök (@) CNAME olamaz')
    return {'label': label, 'type': rtype, 'content': content, 'priority': priority,
            'ttl': ttl, 'service': service, 'enabled': bool(row.get('enabled', True))}


def render(rows, hostname, values, include_mail):
    """Yield ``(owner, type, ttl, content, priority)`` for one domain.

    ``values`` maps placeholder names (without brackets) to strings; a row
    using a missing value is skipped.
    """
    hostname = str(hostname).lower().rstrip('.')
    values = dict(values or {})
    values['domain'] = hostname
    out = []
    for row in rows:
        if not row.get('enabled', True):
            continue
        if row.get('service') == 'mail' and not include_mail:
            continue
        missing = []

        def fill(text):
            def repl(match):
                value = values.get(match.group(0)[1:-1])
                if not value:
                    missing.append(match.group(0))
                    return ''
                return str(value)
            return PLACEHOLDER_RE.sub(repl, text)

        label = fill(row['label'])
        content = fill(row['content'])
        if missing:
            continue
        owner = hostname if label == '@' else label + '.' + hostname
        out.append((owner, row['type'], int(row['ttl']), content, row.get('priority')))
    return out
