"""SFTP accounts of a PHP site (docs/sftp.md).

``sftp_accounts`` holds the desired state; the root helper ``cloudpanel-sftp
apply`` makes the host match it. A password is generated here, returned once
and kept only as a SHA-512-crypt hash.

Closed by default: ``max_ftp_users`` is 0 until a plan or subscription allows
some. The limit binds customers and resellers; the superadmin may always add
one (the same rule as Docker's public ports).
"""
from __future__ import annotations

import base64
import ipaddress
import json
import re
import secrets
import string
import subprocess

from fastapi import Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field

from auth_2fa import safe_record
from dns_api import load_dns_config
from limits_core import effective_limits, limit_value
from subscription_api import RUNTIMES
from web_rules_api import sha512_crypt

HELPER = '/usr/local/sbin/cloudpanel-sftp'
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8'}
UUID_RE = re.compile(r'\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z')
KEY_TYPES = ('ssh-ed25519', 'ssh-rsa', 'ecdsa-sha2-nistp256', 'ecdsa-sha2-nistp384', 'ecdsa-sha2-nistp521',
             'sk-ssh-ed25519@openssh.com')
SITE_LIMIT = 10

DOMAIN_SQL = (
    'SELECT d.id,d.hostname,d.kind,d.site_id::text AS site_id,s.kind AS site_kind,s.domain AS site_domain,'
    ' sub.id AS subscription_id,sub.status AS subscription_status,sub.limits,sub.addon_limits,'
    ' sub.owner_user_id,sub.reseller_id,u.reseller_id AS owner_reseller'
    ' FROM domains d JOIN subscriptions sub ON sub.id=d.subscription_id'
    ' LEFT JOIN sites s ON s.id=d.site_id::text LEFT JOIN users u ON u.id=sub.owner_user_id'
    " WHERE d.id=%s AND d.status<>'deleted'")


class Strict(BaseModel):
    model_config = ConfigDict(extra='forbid')


class NewAccount(Strict):
    name: str = Field(min_length=2, max_length=12, pattern=r'^[a-z0-9]+$')
    public_key: str = Field(default='', max_length=3000)
    allow_from: list[str] = Field(default_factory=list, max_length=20)
    days: int | None = Field(default=None, ge=1, le=3650)


class ChangeAccount(Strict):
    enabled: bool | None = None
    public_key: str | None = Field(default=None, max_length=3000)
    allow_from: list[str] | None = Field(default=None, max_length=20)
    # 0 = no end date
    days: int | None = Field(default=None, ge=0, le=3650)


def invoke(verb, payload=None):
    try:
        result = subprocess.run(['/usr/bin/sudo', '-n', HELPER, verb], input=json.dumps(payload or {}).encode(),
                                capture_output=True, timeout=110, check=False, env=ENV)
        data = json.loads(result.stdout or b'{}')
    except (OSError, ValueError, subprocess.SubprocessError):
        data = None
    return data if isinstance(data, dict) else {'status': 'error', 'code': 'helper_unavailable'}


def clean_key(text):
    """'type base64' of one public key; options and comment are dropped."""
    text = text.strip()
    if not text:
        return []
    if 'PRIVATE KEY' in text:
        raise HTTPException(422, 'Bu özel anahtar; kimseyle paylaşmayın. .pub dosyasının içeriğini yapıştırın')
    parts = text.split()
    if len(text.splitlines()) != 1 or len(parts) < 2 or parts[0] not in KEY_TYPES:
        raise HTTPException(422, 'Açık anahtar okunamadı; ssh-ed25519 ya da ssh-rsa ile başlayan tek satır olmalı')
    try:
        raw = base64.b64decode(parts[1], validate=True)
        size = int.from_bytes(raw[:4], 'big')
        good = raw[4:4 + size].decode('ascii') == parts[0]
    except (ValueError, UnicodeDecodeError):
        good = False
    if not good:
        raise HTTPException(422, 'Açık anahtar bozuk; eksik kopyalanmış olabilir')
    return [parts[0] + ' ' + parts[1]]


def clean_addresses(items):
    out = []
    for item in items:
        try:
            net = ipaddress.ip_network(item.strip(), strict=False)
        except ValueError:
            raise HTTPException(422, 'Geçersiz IP adresi: %s' % item[:60]) from None
        value = str(net) if net.num_addresses > 1 else str(net.network_address)
        if value not in out:
            out.append(value)
    return out


def account_name(domain, name):
    """acmehost_ajans: the site is visible in the name, and no system account
    looks like that."""
    slug = re.sub(r'[^a-z0-9]', '', domain.lower().split('.')[0])[:14] or 'site'
    return ('s' + slug if slug[0].isdigit() else slug) + '_' + name


def new_password():
    alphabet = string.ascii_letters + string.digits
    return ''.join(secrets.choice(alphabet) for _ in range(20))


def install_sftp(app, connect, authenticate, helper=None):
    app.state.sftp_helper = helper

    def call(verb, payload=None):
        return (app.state.sftp_helper or invoke)(verb, payload)

    def load(db, user, domain_id, write=False):
        row = db.execute(DOMAIN_SQL, (str(domain_id),)).fetchone() if UUID_RE.match(str(domain_id)) else None
        if not row or not (user['role'] == 'superadmin'
                           or (user['role'] == 'customer' and row['owner_user_id'] == user['id'])
                           or (user['role'] == 'reseller' and user['id'] in (row['reseller_id'], row['owner_reseller']))):
            raise HTTPException(404, 'Alan adı bulunamadı')
        if write:
            if user.get('legacy'):
                raise HTTPException(403, 'Yetki yok')
            if row['kind'] == 'alias' or row['site_kind'] not in RUNTIMES:
                raise HTTPException(422, 'SFTP yalnız PHP sitelerinde açılabilir')
        return row

    def account(db, row, account_id):
        found = db.execute('SELECT * FROM sftp_accounts WHERE id=%s AND site_id=%s FOR UPDATE',
                           (str(account_id), row['site_id'])).fetchone() if UUID_RE.match(str(account_id)) else None
        if not found:
            raise HTTPException(404, 'SFTP hesabı bulunamadı')
        return found

    def out(item):
        return {'id': str(item['id']), 'name': item['name'], 'enabled': item['enabled'],
                'has_password': bool(item['password_hash']), 'has_key': bool(item['public_keys']),
                'allow_from': item['allow_from'], 'expired': bool(item['expired']),
                'expires_at': item['expires_at'].isoformat() if item['expires_at'] else None,
                'last_login_at': item['last_login_at'].isoformat() if item['last_login_at'] else None,
                'last_login_ip': item['last_login_ip']}

    def apply(name=None):
        """(True, None) or (False, reason) for this account."""
        data = call('apply')
        if data.get('status') != 'ok':
            return False
        return not any(item.get('name') == name for item in data.get('failed') or [])

    def record(request, user, row, action, name):
        with connect() as db:
            safe_record(db, request, 'sftp_account', user=user,
                        meta={'domain': row['hostname'], 'action': action, 'account': name})

    @app.get('/domains/{domain_id}/sftp')
    def list_accounts(domain_id: str, user=Depends(authenticate)):
        with connect() as db:
            row = load(db, user, domain_id)
            supported = row['kind'] != 'alias' and row['site_kind'] in RUNTIMES
            rows = db.execute('SELECT *,(expires_at IS NOT NULL AND expires_at<=now()) AS expired'
                              ' FROM sftp_accounts WHERE site_id=%s ORDER BY name',
                              (row['site_id'],)).fetchall() if supported else []
            used = db.execute('SELECT count(*)::int AS n FROM sftp_accounts a JOIN sites s ON s.id=a.site_id'
                              ' WHERE s.subscription_id=%s', (str(row['subscription_id']),)).fetchone()['n']
        limit = limit_value(effective_limits(row['limits'], row['addon_limits']), 'max_ftp_users')
        log = call('log', {'names': [item['name'] for item in rows]}) if rows else {}
        return {'supported': supported, 'hostname': row['hostname'], 'folder': row['site_domain'],
                'server': load_dns_config().get('public_ip'), 'port': 2222,
                'fingerprint': log.get('fingerprint'), 'limit': limit, 'used': used,
                'can_add': supported and (user['role'] == 'superadmin' or limit is None or used < limit),
                'name_prefix': account_name(row['site_domain'], '') if supported else '',
                'accounts': [out(item) for item in rows], 'log': log.get('entries') or []}

    @app.post('/domains/{domain_id}/sftp', status_code=201)
    def add_account(domain_id: str, body: NewAccount, request: Request, user=Depends(authenticate)):
        from subscription_api import enforce_count_limit
        keys, allow = clean_key(body.public_key), clean_addresses(body.allow_from)
        password = None if keys else new_password()
        with connect() as db:
            row = load(db, user, domain_id, write=True)
            db.execute('SELECT 1 FROM subscriptions WHERE id=%s FOR UPDATE', (str(row['subscription_id']),))
            if row['subscription_status'] != 'active':
                raise HTTPException(409, 'Abonelik askıda; önce etkinleştirin')
            if user['role'] != 'superadmin':
                enforce_count_limit(db, row['subscription_id'], 'ftp_users')
            if db.execute('SELECT count(*)::int AS n FROM sftp_accounts WHERE site_id=%s',
                          (row['site_id'],)).fetchone()['n'] >= SITE_LIMIT:
                raise HTTPException(409, 'Bir sitede en çok %d SFTP hesabı olabilir' % SITE_LIMIT)
            name = account_name(row['site_domain'], body.name)
            made = db.execute(
                'INSERT INTO sftp_accounts(site_id,name,password_hash,public_keys,allow_from,expires_at)'
                ' VALUES(%s,%s,%s,%s,%s,now()+make_interval(days=>%s)) ON CONFLICT (name) DO NOTHING RETURNING id',
                (row['site_id'], name, sha512_crypt(password) if password else None, json.dumps(keys),
                 json.dumps(allow), body.days)).fetchone()
            if not made:
                raise HTTPException(409, 'Bu ad kullanılıyor: %s' % name)
        if not apply(name):
            with connect() as db:
                db.execute('DELETE FROM sftp_accounts WHERE id=%s', (made['id'],))
            call('apply')
            raise HTTPException(502, 'SFTP hesabı sunucuda açılamadı; hesap eklenmedi')
        record(request, user, row, 'add', name)
        return {'id': str(made['id']), 'name': name, 'password': password}

    @app.patch('/domains/{domain_id}/sftp/{account_id}')
    def change_account(domain_id: str, account_id: str, body: ChangeAccount, request: Request,
                       user=Depends(authenticate)):
        with connect() as db:
            row = load(db, user, domain_id, write=True)
            item = account(db, row, account_id)
            keys = item['public_keys'] if body.public_key is None else clean_key(body.public_key)
            if not keys and not item['password_hash']:
                raise HTTPException(422, 'Hesabın parolası yok; anahtarı kaldırmadan önce yeni parola üretin')
            allow = item['allow_from'] if body.allow_from is None else clean_addresses(body.allow_from)
            db.execute('UPDATE sftp_accounts SET enabled=%s,public_keys=%s,allow_from=%s WHERE id=%s',
                       (item['enabled'] if body.enabled is None else body.enabled, json.dumps(keys),
                        json.dumps(allow), item['id']))
            if body.days is not None:
                db.execute('UPDATE sftp_accounts SET expires_at=now()+make_interval(days=>%s) WHERE id=%s',
                           (body.days or None, item['id']))
        return finish(request, user, row, 'change', item['name'])

    @app.post('/domains/{domain_id}/sftp/{account_id}/password')
    def renew_password(domain_id: str, account_id: str, request: Request, user=Depends(authenticate)):
        password = new_password()
        with connect() as db:
            row = load(db, user, domain_id, write=True)
            item = account(db, row, account_id)
            db.execute('UPDATE sftp_accounts SET password_hash=%s WHERE id=%s', (sha512_crypt(password), item['id']))
        finish(request, user, row, 'password', item['name'])
        return {'name': item['name'], 'password': password}

    @app.delete('/domains/{domain_id}/sftp/{account_id}')
    def delete_account(domain_id: str, account_id: str, request: Request, user=Depends(authenticate)):
        with connect() as db:
            row = load(db, user, domain_id, write=True)
            item = account(db, row, account_id)
            db.execute('DELETE FROM sftp_accounts WHERE id=%s', (item['id'],))
        return finish(request, user, row, 'delete', item['name'])

    def finish(request, user, row, action, name):
        done = apply(name)
        record(request, user, row, action, name)
        if not done:
            # The table is right and the timer tries again within a minute.
            raise HTTPException(502, 'Değişiklik kaydedildi ama sunucuya henüz uygulanamadı; bir dakika içinde yeniden denenecek')
        return {'status': 'ok'}
