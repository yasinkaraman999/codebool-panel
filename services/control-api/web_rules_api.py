"""Per-domain web rules: redirects, maintenance mode, served folder, URL rewriting, rate limit, IP deny list,
protected directories, error pages, hotlink.

The API validates and stores the desired state in ``domain_web_rules`` and asks
the root helper ``cloudpanel-web-rules apply`` to render it into the domain's
nginx vhost. Passwords of protected-directory users are turned into
SHA-512-crypt hashes here and never stored or returned; an existing user keeps
its hash when the request leaves its password empty.

Who may edit: the superadmin, the reseller of the subscription owner and the
owner customer (Plesk lets customers manage their own protected directories).
Alias domains share their parent's vhost and are edited there.
"""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import re
import secrets
import subprocess
from typing import Literal

from fastapi import Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field

import rewrite_rules
from auth_2fa import safe_record

HELPER = '/usr/local/sbin/cloudpanel-web-rules'
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8'}
UUID_RE = re.compile(r'\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z')
PATH_RE = re.compile(r'\A/(?:[A-Za-z0-9._~-]+(?:/[A-Za-z0-9._~-]+)*)?/?\Z')
USER_RE = re.compile(r'\A[A-Za-z0-9._-]{1,32}\Z')
REALM_RE = re.compile(r'\A[^"\\$;{}\x00-\x1f\x7f]{1,60}\Z')
REFERER_RE = re.compile(r'\A(?:\*\.)?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\Z')
HASH_RE = re.compile(r'\A\$6\$[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{86}\Z')
ERROR_CODES = ('400', '401', '403', '404', '500', '502', '503', '504')
EMPTY = {'ip_deny': [], 'protected': [], 'error_pages': {}, 'hotlink': {'enabled': False, 'allowed': []},
         'workdir': '', 'rewrite': '', 'rate_limit': {}, 'redirects': [], 'maintenance': {}}
WORKDIR_RE = re.compile(r'\A(?:/[A-Za-z0-9_-][A-Za-z0-9._-]{0,63}){1,5}\Z')

DOMAIN_SQL = (
    'SELECT d.id,d.hostname,d.kind,d.site_id,d.status,d.dns_mode,sub.owner_user_id,sub.reseller_id,'
    ' (SELECT s.kind FROM sites s WHERE s.id=d.site_id::text) AS site_kind,'
    ' u.reseller_id AS owner_reseller FROM domains d JOIN subscriptions sub ON sub.id=d.subscription_id'
    ' LEFT JOIN users u ON u.id=sub.owner_user_id WHERE d.id=%s AND d.status<>\'deleted\'')

# -- SHA-512-crypt ($6$), Drepper's specification; glibc/libxcrypt crypt() and
# so nginx auth_basic verify it. Pure Python so the API needs no crypt module.
_B64 = './0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz'
_ORDER = ((0, 21, 42), (22, 43, 1), (44, 2, 23), (3, 24, 45), (25, 46, 4), (47, 5, 26),
          (6, 27, 48), (28, 49, 7), (50, 8, 29), (9, 30, 51), (31, 52, 10), (53, 11, 32),
          (12, 33, 54), (34, 55, 13), (56, 14, 35), (15, 36, 57), (37, 58, 16), (59, 17, 38),
          (18, 39, 60), (40, 61, 19), (62, 20, 41))


def _b64(b2, b1, b0, n):
    value = (b2 << 16) | (b1 << 8) | b0
    out = ''
    for _ in range(n):
        out += _B64[value & 0x3f]
        value >>= 6
    return out


def sha512_crypt(password, salt=None, rounds=5000):
    key = password.encode('utf-8')
    if salt is None:
        salt = ''.join(secrets.choice(_B64) for _ in range(16))
    salt_b = salt[:16].encode('ascii')
    b = hashlib.sha512(key + salt_b + key).digest()
    a = hashlib.sha512(key + salt_b)
    length = len(key)
    while length > 64:
        a.update(b)
        length -= 64
    a.update(b[:length])
    length = len(key)
    while length:
        a.update(b if length & 1 else key)
        length >>= 1
    a = a.digest()
    dp = hashlib.sha512(key * len(key)).digest()
    p = (dp * (len(key) // 64 + 1))[:len(key)]
    ds = hashlib.sha512(salt_b * (16 + a[0])).digest()
    s = (ds * (len(salt_b) // 64 + 1))[:len(salt_b)]
    c = a
    for i in range(rounds):
        h = hashlib.sha512()
        h.update(p if i & 1 else c)
        if i % 3:
            h.update(s)
        if i % 7:
            h.update(p)
        h.update(c if i & 1 else p)
        c = h.digest()
    encoded = ''.join(_b64(c[x], c[y], c[z], 4) for x, y, z in _ORDER) + _b64(0, 0, c[63], 2)
    return '$6$%s$%s' % (salt_b.decode(), encoded)


# -- request models ---------------------------------------------------------

class Strict(BaseModel):
    model_config = ConfigDict(extra='forbid')


class ProtectedUser(Strict):
    name: str = Field(min_length=1, max_length=32)
    password: str | None = Field(default=None, max_length=128)


class ProtectedDir(Strict):
    path: str = Field(min_length=1, max_length=200)
    realm: str = Field(default='Korumalı alan', max_length=60)
    users: list[ProtectedUser] = Field(min_length=1, max_length=20)


class Hotlink(Strict):
    enabled: bool = False
    allowed: list[str] = Field(default_factory=list, max_length=20)


class RateLimit(Strict):
    rate: int = Field(default=0, ge=0, le=10000)       # requests a second, per visitor
    burst: int = Field(default=0, ge=0, le=20000)
    per_ip: int = Field(default=0, ge=0, le=10000)     # connections at once, per visitor
    total: int = Field(default=0, ge=0, le=100000)     # connections at once, whole site
    speed_kb: int = Field(default=0, ge=0, le=1048576)


class Redirect(Strict):
    kind: Literal['page', 'prefix', 'site', '404']
    source: str = Field(default='', alias='from', max_length=1000)
    to: str = Field(min_length=1, max_length=1000)
    code: Literal[301, 302] = 301
    keep: bool = False


class Redirects(Strict):
    redirects: list[Redirect] = Field(max_length=rewrite_rules.REDIRECT_MAX)


class Maintenance(Strict):
    enabled: bool
    title: str = Field(default='', max_length=100)
    message: str = Field(default='', max_length=2000)
    allow_ips: list[str] = Field(default_factory=list, max_length=20)


class Convert(Strict):
    text: str = Field(max_length=65536)


class WebRules(Strict):
    # None: the caller does not know the field; what is stored stays.
    workdir: str | None = Field(default=None, max_length=330)
    rewrite: str | None = Field(default=None, max_length=16384)
    rate_limit: RateLimit | None = None
    ip_deny: list[str] = Field(default_factory=list, max_length=200)
    protected: list[ProtectedDir] = Field(default_factory=list, max_length=20)
    error_pages: dict[str, str | None] = Field(default_factory=dict)
    hotlink: Hotlink = Field(default_factory=Hotlink)


def invoke_helper(action, domain, timeout=60):
    try:
        result = subprocess.run(['/usr/bin/sudo', '-n', HELPER, action],
                                input=json.dumps({'domain': domain}).encode(),
                                capture_output=True, timeout=timeout, check=False, env=ENV)
    except (OSError, subprocess.SubprocessError):
        return {'status': 'error', 'code': 'helper_unavailable', 'message': 'web rules helper unavailable'}
    try:
        data = json.loads(result.stdout or b'{}')
    except ValueError:
        data = None
    return data if isinstance(data, dict) else {'status': 'error', 'code': 'internal',
                                                'message': 'web rules helper returned an invalid payload'}


def validate(body, previous, site_kind='php'):
    """Canonical rules (with hashes) from a request and the stored rules."""
    workdir = previous.get('workdir') or ''
    if body.workdir is not None:
        workdir = body.workdir.strip().rstrip('/')
        if workdir and (site_kind != 'php' or not WORKDIR_RE.match(workdir)):
            raise HTTPException(422, 'Çalışma dizini listeden seçilmeli')
    rewrite = previous.get('rewrite') or ''
    if body.rewrite is not None:
        rewrite = body.rewrite.replace('\r\n', '\n')
        try:
            rewrite_rules.compile_rules(rewrite, site_kind != 'php')
        except rewrite_rules.RewriteError as error:
            raise HTTPException(422, 'URL yeniden yazma, ' + str(error)) from None
        rewrite = rewrite if rewrite.strip() else ''
    rate = previous.get('rate_limit') or {}
    if body.rate_limit is not None:
        rate = {key: value for key, value in body.rate_limit.model_dump().items() if value}
        if 'rate' not in rate:
            rate.pop('burst', None)
    deny = []
    for raw in body.ip_deny:
        try:
            net = ipaddress.ip_network(raw.strip(), strict=False)
        except ValueError:
            raise HTTPException(422, 'Geçersiz IP veya CIDR: %s' % raw[:60]) from None
        if net.prefixlen == 0:
            raise HTTPException(422, 'Tüm adresleri engelleyen bir kural eklenemez')
        value = str(net) if net.num_addresses > 1 else str(net.network_address)
        if value not in deny:
            deny.append(value)
    old_users = {}
    for item in previous.get('protected') or []:
        for user in item.get('users') or []:
            old_users[(item.get('path'), user.get('name'))] = user.get('hash')
    protected, paths = [], set()
    for item in body.protected:
        path = item.path.strip()
        if not PATH_RE.match(path) or '..' in path.split('/'):
            raise HTTPException(422, 'Dizin yolu / ile başlamalı; harf, rakam, . _ ~ - içerebilir: %s' % path[:60])
        path = path.rstrip('/') or '/'
        if path in paths:
            raise HTTPException(422, 'Aynı dizin iki kez eklenemez: %s' % path)
        paths.add(path)
        realm = item.realm.strip() or 'Korumalı alan'
        if not REALM_RE.match(realm):
            raise HTTPException(422, 'Başlık metni tırnak, $, ; ve süslü parantez içeremez')
        users, names = [], set()
        for user in item.users:
            if not USER_RE.match(user.name):
                raise HTTPException(422, 'Kullanıcı adı harf, rakam, . _ - içerebilir (en çok 32)')
            if user.name in names:
                raise HTTPException(422, 'Aynı kullanıcı iki kez eklenemez: %s' % user.name)
            names.add(user.name)
            if user.password:
                if len(user.password) < 8 or '\n' in user.password or ':' in user.password:
                    raise HTTPException(422, 'Şifre en az 8 karakter olmalı; satır sonu ve : içeremez')
                digest = sha512_crypt(user.password)
            else:
                digest = old_users.get((path, user.name))
                if not digest or not HASH_RE.match(digest):
                    raise HTTPException(422, '%s için şifre girin' % user.name)
            users.append({'name': user.name, 'hash': digest})
        protected.append({'path': path, 'realm': realm, 'users': users})
    pages = {}
    for code, html in body.error_pages.items():
        if code not in ERROR_CODES:
            raise HTTPException(422, 'Desteklenmeyen hata kodu: %s' % code[:5])
        if html is None or not html.strip():
            continue
        if len(html.encode('utf-8')) > 65536:
            raise HTTPException(422, 'Hata sayfası en çok 64 KB olabilir (%s)' % code)
        pages[code] = html
    allowed = []
    for host in body.hotlink.allowed:
        host = host.strip().lower()
        if not REFERER_RE.match(host):
            raise HTTPException(422, 'Geçersiz izinli alan adı: %s' % host[:60])
        if host not in allowed:
            allowed.append(host)
    return {'redirects': previous.get('redirects') or [], 'maintenance': previous.get('maintenance') or {},
            'workdir': workdir, 'rewrite': rewrite, 'rate_limit': rate,
            'ip_deny': deny, 'protected': protected, 'error_pages': pages,
            'hotlink': {'enabled': body.hotlink.enabled, 'allowed': allowed}}


def public_view(rules):
    """Stored rules without password hashes."""
    return {'ip_deny': rules['ip_deny'],
            'protected': [{'path': p['path'], 'realm': p['realm'],
                           'users': [u['name'] for u in p['users']]} for p in rules['protected']],
            'error_pages': rules['error_pages'], 'hotlink': rules['hotlink'],
            'workdir': rules['workdir'], 'rewrite': rules['rewrite'], 'rate_limit': rules['rate_limit']}


HELPER_HTTP = {'vhost_missing': 409, 'no_tls_vhost': 409, 'busy': 409, 'invalid_rules': 422,
               'nginx_rejected': 422, 'no_workdir': 422}


def install_web_rules(app, connect, authenticate, helper=None):
    call = helper or invoke_helper

    def load(db, user, domain_id, edit=False):
        if not UUID_RE.match(str(domain_id)):
            raise HTTPException(404, 'Domain not found')
        row = db.execute(DOMAIN_SQL, (str(domain_id),)).fetchone()
        allowed = row and (user['role'] == 'superadmin'
                           or (user['role'] == 'customer' and row['owner_user_id'] == user['id'])
                           or (user['role'] == 'reseller' and user['id'] in (row['reseller_id'], row['owner_reseller'])))
        if not allowed:
            raise HTTPException(404, 'Domain not found')
        if edit and user.get('legacy'):
            raise HTTPException(403, 'Operation unavailable for this account')
        if row['kind'] == 'alias':
            raise HTTPException(422, 'Takma adlar ana alan adının kurallarını kullanır')
        if not row['site_id']:
            raise HTTPException(422, 'Bu alan adının web sitesi yok')
        return row

    def stored(db, domain_id):
        row = db.execute('SELECT * FROM domain_web_rules WHERE domain_id=%s', (str(domain_id),)).fetchone()
        if not row:
            return dict(EMPTY), None
        rules = {'ip_deny': row['ip_deny'] or [], 'protected': row['protected'] or [],
                 'error_pages': row['error_pages'] or {},
                 'hotlink': row['hotlink'] or {'enabled': False, 'allowed': []},
                 'workdir': row['workdir'] or '', 'rewrite': row['rewrite'] or '',
                 'rate_limit': row['rate_limit'] or {},
                 'redirects': row['redirects'] or [], 'maintenance': row['maintenance'] or {}}
        return rules, row

    @app.get('/domains/{domain_id}/web-rules')
    def get_web_rules(domain_id: str, user=Depends(authenticate)):
        with connect() as db:
            row = load(db, user, domain_id)
            rules, meta = stored(db, row['id'])
        out = public_view(rules)
        out.update({'domain_id': str(row['id']), 'hostname': row['hostname'], 'site_kind': row['site_kind'],
                    'cloudflare_proxy': row['dns_mode'] == 'cloudflare',
                    'applied_at': meta['applied_at'].isoformat() if meta and meta['applied_at'] else None,
                    'last_error': meta['last_error'] if meta else None,
                    'error_codes': list(ERROR_CODES)})
        return out

    @app.get('/domains/{domain_id}/web-rules/folders')
    def web_rules_folders(domain_id: str, user=Depends(authenticate)):
        with connect() as db:
            row = load(db, user, domain_id)
        data = call('folders', row['hostname'])
        if data.get('status') != 'ok':
            raise HTTPException(HELPER_HTTP.get(data.get('code'), 502), 'Klasörler okunamadı')
        return {'supported': bool(data.get('supported')), 'folders': data.get('folders') or []}

    @app.post('/domains/{domain_id}/web-rules/convert')
    def convert_htaccess(domain_id: str, body: Convert, user=Depends(authenticate)):
        """Apache .htaccess to the rules this page takes; nothing is saved."""
        with connect() as db:
            row = load(db, user, domain_id)
        rules, notes = rewrite_rules.from_htaccess(body.text)
        try:
            rewrite_rules.compile_rules(rules, row['site_kind'] != 'php')
        except rewrite_rules.RewriteError as error:
            notes.append('Çevrilen kuralı düzeltmeniz gerekiyor: ' + str(error))
        return {'rewrite': rules, 'notes': notes}

    @app.put('/domains/{domain_id}/web-rules')
    def put_web_rules(domain_id: str, body: WebRules, request: Request, user=Depends(authenticate)):
        with connect() as db:
            row = load(db, user, domain_id, edit=True)
            previous, meta = stored(db, row['id'])
        out = public_view(commit(row, previous, meta, validate(body, previous, row['site_kind']), request, user))
        out.update({'domain_id': str(row['id']), 'hostname': row['hostname'], 'applied': True})
        return out

    def commit(row, previous, meta, rules, request, user):
        """Store, apply, and take back what nginx refused."""
        def save(db, value, applied, error):
            db.execute(
                'INSERT INTO domain_web_rules(domain_id,ip_deny,protected,error_pages,hotlink,workdir,rewrite,'
                'rate_limit,redirects,maintenance,updated_at,updated_by,applied_at,last_error)'
                ' VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,now(),%s,'
                'CASE WHEN %s THEN now() END,%s) ON CONFLICT (domain_id) DO UPDATE SET ip_deny=EXCLUDED.ip_deny,'
                'protected=EXCLUDED.protected,error_pages=EXCLUDED.error_pages,hotlink=EXCLUDED.hotlink,'
                'workdir=EXCLUDED.workdir,rewrite=EXCLUDED.rewrite,rate_limit=EXCLUDED.rate_limit,'
                'redirects=EXCLUDED.redirects,maintenance=EXCLUDED.maintenance,'
                'updated_at=now(),updated_by=EXCLUDED.updated_by,'
                'applied_at=coalesce(EXCLUDED.applied_at,domain_web_rules.applied_at),last_error=EXCLUDED.last_error',
                (str(row['id']), json.dumps(value['ip_deny']), json.dumps(value['protected']),
                 json.dumps(value['error_pages']), json.dumps(value['hotlink']),
                 value['workdir'], value['rewrite'], json.dumps(value['rate_limit']),
                 json.dumps(value['redirects']), json.dumps(value['maintenance']),
                 str(user['id']) if user.get('id') else None, applied, error))

        with connect() as db:
            save(db, rules, False, None)
        outcome = call('apply', row['hostname'])
        if outcome.get('status') != 'ok':
            code = outcome.get('code') or 'internal'
            message = str(outcome.get('message') or 'web rules apply failed')[:300]
            # Keep the table equal to what is live: restore the previous rules.
            with connect() as db:
                if meta is None:
                    db.execute('DELETE FROM domain_web_rules WHERE domain_id=%s', (str(row['id']),))
                else:
                    save(db, previous, False, message)
            if code == 'nginx_rejected' and 'nginx failed: ' in message:
                # e.g. a broken regular expression: nginx names it best.
                found = re.search(r'\[emerg\][^:]*: (.*?)(?: in /etc/nginx/\S+)?(?:\n|$)', message)
                message = 'nginx kabul etmedi: ' + (found[1] if found else message)
            raise HTTPException(HELPER_HTTP.get(code, 502), 'Kurallar uygulanamadı: ' + message)
        with connect() as db:
            save(db, rules, True, None)
            safe_record(db, request, 'domain_web_rules', user=user,
                        meta={'domain': row['hostname'], 'ip_deny': len(rules['ip_deny']),
                              'protected': len(rules['protected']),
                              'error_pages': sorted(rules['error_pages']),
                              'hotlink': rules['hotlink']['enabled'], 'workdir': rules['workdir'],
                              'rewrite': bool(rules['rewrite']), 'rate_limit': rules['rate_limit'],
                              'redirects': len(rules['redirects']),
                              'maintenance': bool(rules['maintenance'].get('enabled'))})
        return rules

    def serve_folder(domain_id, folder, user):
        """Another part of the panel sets the folder that is served (Laravel: /public)."""
        with connect() as db:
            row = load(db, user, domain_id, edit=True)
            previous, meta = stored(db, row['id'])
        commit(row, previous, meta, dict(previous, workdir=folder), None, user)

    app.state.serve_folder = serve_folder

    # Redirects and maintenance have their own page; the rest stays as stored.
    def own_names(db, row):
        aliases = db.execute("SELECT hostname FROM domains WHERE parent_domain_id=%s AND kind='alias'"
                             " AND status<>'deleted' ORDER BY hostname", (str(row['id']),)).fetchall()
        return [str(row['hostname'])] + [str(item['hostname']) for item in aliases]

    @app.get('/domains/{domain_id}/redirects')
    def get_redirects(domain_id: str, request: Request, user=Depends(authenticate)):
        with connect() as db:
            row = load(db, user, domain_id)
            rules, meta = stored(db, row['id'])
            names = own_names(db, row)
        return {'hostname': row['hostname'], 'aliases': names[1:], 'site_kind': row['site_kind'],
                'redirects': rules['redirects'], 'maintenance': rules['maintenance'],
                'your_ip': request.client.host if request.client else None,
                'last_error': meta['last_error'] if meta else None}

    @app.put('/domains/{domain_id}/redirects')
    def put_redirects(domain_id: str, body: Redirects, request: Request, user=Depends(authenticate)):
        with connect() as db:
            row = load(db, user, domain_id, edit=True)
            previous, meta = stored(db, row['id'])
            names = own_names(db, row)
        items = [item.model_dump(by_alias=True) for item in body.redirects]
        if row['site_kind'] != 'php' and any(item['kind'] == '404' for item in items):
            raise HTTPException(422, '404 yönlendirmesi yalnız PHP sitelerinde var; bu sitede uygulamanın içinden yapın')
        try:
            items = rewrite_rules.clean_redirects(items, names + ['www.' + name for name in names])
        except rewrite_rules.RewriteError as error:
            raise HTTPException(422, str(error)) from None
        commit(row, previous, meta, dict(previous, redirects=items), request, user)
        return {'redirects': items}

    @app.put('/domains/{domain_id}/maintenance')
    def put_maintenance(domain_id: str, body: Maintenance, request: Request, user=Depends(authenticate)):
        with connect() as db:
            row = load(db, user, domain_id, edit=True)
            previous, meta = stored(db, row['id'])
        allow = []
        for item in body.allow_ips:
            try:
                net = ipaddress.ip_network(item.strip(), strict=False)
            except ValueError:
                raise HTTPException(422, 'Geçersiz IP adresi: %s' % item[:60]) from None
            value = str(net) if net.num_addresses > 1 else str(net.network_address)
            if value not in allow:
                allow.append(value)
        value = {'enabled': body.enabled, 'title': body.title.strip(), 'message': body.message.strip(), 'allow_ips': allow}
        commit(row, previous, meta, dict(previous, maintenance=value), request, user)
        return {'maintenance': value}
