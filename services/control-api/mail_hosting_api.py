"""Panel-side mail hosting surface (domains, mailboxes, aliases, services).

The panel never edits Postfix/Dovecot files. Every stack change goes through the
root-owned ``cloudpanel-mail-helper`` with a JSON document on **stdin**; secrets
and hashes are never placed in argv. This module only owns PostgreSQL rows,
validation, scoping and a thin CLI wrapper.

Contract notes:

* ``mail_hosting_settings`` is the hosting singleton. Migration 017 already owns
  ``mail_settings`` for the outbound platform mailer, so the two concerns do not
  share a table.
* The audit trail is the shared ``mail_events`` table (017 + nullable hosting
  links added by migration 018).
* Passwords are hashed to Dovecot ``{SHA512-CRYPT}`` before they reach any row,
  response (except the one-time creation/reset response) or log line.
"""
from __future__ import annotations

import ipaddress
import json
import logging
import re
import secrets
import subprocess
from typing import Literal
from fastapi import Depends, HTTPException
from psycopg.errors import UniqueViolation
from pydantic import BaseModel, ConfigDict, Field

from limits_core import limit_value, row_limits

HELPER = '/usr/local/sbin/cloudpanel-mail-helper'
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8'}
SERVICES = ('stack', 'postfix', 'dovecot', 'opendkim')
SUB_SERVICES = ('postfix', 'dovecot', 'opendkim')
ACTUALS = ('active', 'inactive', 'failed', 'unknown')
HOSTED_EVENTS = {
    'domain-create', 'domain-update', 'domain-delete',
    'mailbox-create', 'mailbox-update', 'mailbox-password', 'mailbox-delete',
    'alias-create', 'alias-update', 'alias-delete', 'settings', 'service',
    'dkim', 'sync',
}
DOMAIN_RE = re.compile(
    r'^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?'
    r'(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$')
LOCAL_RE = re.compile(r'^[a-z0-9](?:[a-z0-9._-]{0,62}[a-z0-9])?$')
EMAIL_RE = re.compile(
    r'^[a-z0-9._%+-]{1,64}@[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?'
    r'(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$')
HOST_RE = re.compile(
    r'^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?'
    r'(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$')
SELECTOR_RE = re.compile(r'^[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?$')
MIN_PASSWORD = 12
MAX_QUOTA = 102400

log = logging.getLogger('cloudpanel.mail_hosting')


class StrictModel(BaseModel):
    model_config = ConfigDict(extra='forbid')


class Confirm(StrictModel):
    confirm: str = Field(min_length=1, max_length=253)


class SettingsIn(StrictModel):
    mode: Literal['dev', 'public']
    bind_address: str = Field(min_length=2, max_length=45)
    relayhost: str = Field(default='', max_length=253)
    relay_port: int = Field(default=587, ge=1, le=65535)
    relay_tls: Literal['starttls', 'ssl', 'none'] = 'starttls'
    hostname: str = Field(min_length=3, max_length=253)
    message_size_limit_mb: int = Field(default=25, ge=1, le=1024)
    max_connections: int = Field(default=50, ge=1, le=10000)
    confirm: str = Field(default='', max_length=32)


class ServiceToggle(StrictModel):
    on: bool
    confirm: str = Field(default='', max_length=32)


class DomainIn(StrictModel):
    domain: str = Field(min_length=3, max_length=253)
    site_id: str | None = Field(default=None, max_length=64)
    dkim_selector: str = Field(default='mail', max_length=32)
    active: bool = True


class DomainPatch(StrictModel):
    active: bool | None = None
    dkim_selector: str | None = Field(default=None, max_length=32)


class MailboxIn(StrictModel):
    domain_id: int = Field(ge=1)
    local_part: str = Field(min_length=1, max_length=64)
    quota_mb: int = Field(default=1024, ge=0, le=MAX_QUOTA)
    password: str | None = Field(default=None, min_length=MIN_PASSWORD,
                                 max_length=256, repr=False)


class MailboxPatch(StrictModel):
    quota_mb: int | None = Field(default=None, ge=0, le=MAX_QUOTA)
    active: bool | None = None


class PasswordIn(StrictModel):
    password: str | None = Field(default=None, min_length=MIN_PASSWORD,
                                 max_length=256, repr=False)


class AliasIn(StrictModel):
    domain_id: int = Field(ge=1)
    source_local: str = Field(min_length=1, max_length=64)
    destination: str = Field(min_length=3, max_length=254)
    active: bool = True


class AliasPatch(StrictModel):
    active: bool


def invoke_helper(action, payload, timeout=60):
    """One exact helper verb with a JSON payload on stdin (never argv)."""
    try:
        result = subprocess.run(
            ['/usr/bin/sudo', '-n', HELPER, action],
            input=json.dumps(payload).encode(),
            capture_output=True, timeout=timeout, check=False, env=ENV)
    except (OSError, subprocess.SubprocessError):
        raise RuntimeError('mail helper unavailable') from None
    if result.returncode:
        # Helper stderr can contain host paths; it never crosses this boundary.
        raise RuntimeError('mail helper failed')
    try:
        data = json.loads(result.stdout or b'{}')
    except (ValueError, TypeError):
        raise RuntimeError('mail helper returned an invalid payload') from None
    if not isinstance(data, dict):
        raise RuntimeError('mail helper returned an invalid payload')
    return data


def hash_password(password):
    """Dovecot ``{SHA512-CRYPT}`` from ``openssl passwd -6`` (stdin only).

    ``doveadm pw`` ignores a piped stdin and hashed the empty string, so the
    first production run produced unusable hashes. ``openssl passwd -6 -stdin``
    reads the secret from stdin (never argv) and emits a raw ``$6$`` crypt that
    Dovecot verifies under ``{SHA512-CRYPT}``.
    """
    try:
        result = subprocess.run(['/usr/bin/openssl', 'passwd', '-6', '-stdin'],
                                input=password.encode(), capture_output=True,
                                timeout=10, check=False, env=ENV)
        if result.returncode == 0:
            value = result.stdout.decode().strip()
            if re.fullmatch(r'\$6\$[^$]{1,32}\$[./A-Za-z0-9]{16,128}', value):
                return '{SHA512-CRYPT}' + value
    except (OSError, subprocess.SubprocessError):
        pass
    try:
        import crypt  # noqa: PLC0415 - optional on newer Python releases
        salt = crypt.mksalt(crypt.METHOD_SHA512)
        value = crypt.crypt(password, salt)
        if value and value.startswith('$6$'):
            return '{SHA512-CRYPT}' + value
    except Exception:  # noqa: BLE001 - crypt is optional
        pass
    raise RuntimeError('password hashing unavailable')


def normalize_domain(value):
    domain = str(value or '').strip().lower().rstrip('.')
    if not DOMAIN_RE.fullmatch(domain):
        raise HTTPException(422, 'Geçersiz alan adı')
    return domain


def normalize_local(value):
    local = str(value or '').strip().lower()
    if not LOCAL_RE.fullmatch(local):
        raise HTTPException(422, 'Geçersiz yerel bölüm (a-z, 0-9, ., _, -)')
    return local


def normalize_destination(value):
    destination = str(value or '').strip().lower()
    if not EMAIL_RE.fullmatch(destination):
        raise HTTPException(422, 'Geçersiz hedef adres')
    return destination


def normalize_selector(value):
    selector = str(value or 'mail').strip().lower()
    if not SELECTOR_RE.fullmatch(selector):
        raise HTTPException(422, 'Geçersiz DKIM seçici')
    return selector


def normalize_host(value, required=True):
    host = str(value or '').strip().lower()
    if not host:
        if required:
            raise HTTPException(422, 'Sunucu adı gerekli')
        return ''
    if len(host) > 253 or not HOST_RE.fullmatch(host):
        raise HTTPException(422, 'Geçersiz sunucu adı')
    return host


def normalize_bind(value):
    try:
        return str(ipaddress.ip_address(str(value or '').strip()))
    except ValueError:
        raise HTTPException(422, 'Geçersiz bağlanma adresi') from None


def clamp_quota(value):
    if not isinstance(value, int) or not 0 <= value <= MAX_QUOTA:
        raise HTTPException(422, 'Kota 0-102400 MB arasında olmalı')
    return value


def new_password():
    return secrets.token_urlsafe(18)


def settings_payload(row):
    return {key: row[key] for key in (
        'mode', 'bind_address', 'relayhost', 'relay_port', 'relay_tls',
        'hostname', 'message_size_limit_mb', 'max_connections')}


def public_settings(row):
    payload = settings_payload(row)
    updated = row.get('updated_at')
    payload['updated_at'] = updated.isoformat().replace('+00:00', 'Z') if updated else None
    return payload


def subscription_mailbox_count(db, subscription_id):
    """The one mailbox count of a subscription (plan key ``max_mailboxes``).

    Inactive boxes count: they keep their mail and can be switched on again. A
    mail domain belongs to the subscription by hostname or, for a name that is
    not a panel domain of its own, by its site."""
    return db.execute(
        'SELECT count(*)::int AS n FROM mailboxes mb'
        ' JOIN mail_domains md ON md.id=mb.domain_id'
        ' WHERE md.domain IN (SELECT hostname::text FROM domains'
        "                     WHERE subscription_id=%s AND status<>'deleted')"
        ' OR md.site_id IN (SELECT id FROM sites WHERE subscription_id=%s)',
        (str(subscription_id), str(subscription_id))).fetchone()['n']


def reserve_mailbox(db, subscription_id):
    """Admit one more mailbox or raise 422. The subscription row stays locked
    until the caller's transaction ends, so parallel creates count each other.
    NO KEY: rows that only reference the subscription are not blocked."""
    row = db.execute("SELECT * FROM subscriptions WHERE id=%s AND status<>'deleted'"
                     ' FOR NO KEY UPDATE', (str(subscription_id),)).fetchone()
    if not row:
        return
    maximum = limit_value(row_limits(row), 'max_mailboxes') or 0
    used = subscription_mailbox_count(db, subscription_id)
    if used + 1 > maximum:
        raise HTTPException(422, 'Plan limiti aşıldı: max_mailboxes (%s/%s)'
                                 % (used, maximum))


def install_mail_hosting(app, connect, authenticate, superadmin, helper=None,
                         hasher=None):
    helper = helper or invoke_helper
    hasher = hasher or hash_password

    def call(action, payload, timeout=60):
        try:
            return helper(action, payload)
        except HTTPException:
            raise
        except Exception:  # noqa: BLE001 - helper failures are opaque
            raise HTTPException(
                503, 'Posta yardımcısı başarısız; sunucuyu yönetici kontrol etmeli') from None

    def hash_or_503(plain):
        try:
            encoded = hasher(plain)
        except Exception:  # noqa: BLE001 - hashing is infrastructure
            raise HTTPException(503, 'Parola özeti üretilemedi') from None
        if not isinstance(encoded, str) or not encoded.startswith('{SHA512-CRYPT}$6$'):
            raise HTTPException(503, 'Parola özeti üretilemedi')
        return encoded

    def settings_row(db):
        row = db.execute('SELECT * FROM mail_hosting_settings WHERE id').fetchone()
        if not row:
            raise HTTPException(503, 'Posta ayarları bulunamadı')
        return row

    def stack_enabled(db):
        row = db.execute(
            "SELECT desired FROM mail_service_state WHERE service='stack'").fetchone()
        return bool(row and row['desired'])

    def require_stack(db):
        if not stack_enabled(db):
            raise HTTPException(503, 'Posta yığını kapalı; önce etkinleştirin')

    def manage(user):
        if user['role'] == 'customer':
            raise HTTPException(403, 'Posta kayıtları salt okunur')
        return user['role'] in ('superadmin', 'reseller')

    def scoped_domains(db, user):
        base = ('SELECT d.*,s.owner_id,u.reseller_id AS site_reseller'
                ' FROM mail_domains d'
                ' LEFT JOIN sites s ON s.id=d.site_id'
                ' LEFT JOIN users u ON u.id=s.owner_id')
        if user['role'] == 'superadmin':
            return db.execute(base + ' ORDER BY d.domain').fetchall()
        if user['role'] == 'customer':
            return db.execute(base + ' WHERE s.owner_id=%s ORDER BY d.domain',
                              (user['id'],)).fetchall()
        return db.execute(base + ' WHERE u.reseller_id=%s ORDER BY d.domain',
                          (user['id'],)).fetchall()

    def find_domain(db, user, domain_id, for_write=False):
        row = next((item for item in scoped_domains(db, user)
                    if item['id'] == domain_id), None)
        if not row:
            raise HTTPException(404, 'Alan adı bulunamadı')
        if for_write:
            manage(user)
        return row

    def find_mailbox(db, user, mailbox_id, for_write=False):
        row = db.execute(
            'SELECT m.id,m.domain_id,m.local_part,m.quota_mb,m.active,m.created_at,'
            'm.last_login_at,d.domain FROM mailboxes m'
            ' JOIN mail_domains d ON d.id=m.domain_id WHERE m.id=%s',
            (mailbox_id,)).fetchone()
        if not row:
            raise HTTPException(404, 'Posta kutusu bulunamadı')
        domain = find_domain(db, user, row['domain_id'], for_write)
        row['domain'] = domain['domain']
        return row

    def find_alias(db, user, alias_id, for_write=False):
        row = db.execute(
            'SELECT a.id,a.domain_id,a.source_local,a.destination,a.active,d.domain'
            ' FROM mail_aliases a JOIN mail_domains d ON d.id=a.domain_id'
            ' WHERE a.id=%s', (alias_id,)).fetchone()
        if not row:
            raise HTTPException(404, 'Takma ad bulunamadı')
        find_domain(db, user, row['domain_id'], for_write)
        return row

    def audit(db, event, user, domain_id=None, detail=None):
        if event not in HOSTED_EVENTS:
            raise RuntimeError('unknown mail audit event')
        actor = None if user.get('legacy') else user.get('id')
        db.execute(
            'INSERT INTO mail_events(event,domain_id,actor_id,detail)'
            ' VALUES(%s,%s,%s,%s::jsonb)',
            (event, domain_id, actor, json.dumps(detail or {})))

    def mailbox_rows(db, domain_id):
        return db.execute(
            'SELECT id,domain_id,local_part,quota_mb,active,created_at,last_login_at'
            ' FROM mailboxes WHERE domain_id=%s ORDER BY local_part',
            (domain_id,)).fetchall()

    def alias_rows(db, domain_id):
        return db.execute(
            'SELECT id,domain_id,source_local,destination,active'
            ' FROM mail_aliases WHERE domain_id=%s ORDER BY source_local,destination',
            (domain_id,)).fetchall()

    def remote_status():
        try:
            payload = helper('status', {})
        except Exception:  # noqa: BLE001 - status is best effort
            return None
        return payload if isinstance(payload, dict) else None

    def remote_usage(remote):
        if not remote:
            return {}
        usage = remote.get('mailboxes')
        return usage if isinstance(usage, dict) else {}

    def domain_payload(db, row, used=None):
        boxes, aliases = mailbox_rows(db, row['id']), alias_rows(db, row['id'])
        used = used or {}
        return {
            'id': row['id'],
            'site_id': row['site_id'],
            'domain': row['domain'],
            'active': row['active'],
            'dkim_selector': row['dkim_selector'],
            'created_at': row['created_at'].isoformat().replace('+00:00', 'Z'),
            'quota_mb': sum(int(item['quota_mb']) for item in boxes),
            'mailboxes': [{
                'id': item['id'],
                'local_part': item['local_part'],
                'email': item['local_part'] + '@' + row['domain'],
                'quota_mb': item['quota_mb'],
                'used_mb': (used.get(item['local_part'] + '@' + row['domain'])
                            or {}).get('used_mb'),
                'active': item['active'],
                'created_at': item['created_at'].isoformat().replace('+00:00', 'Z'),
                'last_login_at': item['last_login_at'].isoformat().replace('+00:00', 'Z')
                if item['last_login_at'] else None,
            } for item in boxes],
            'aliases': aliases,
        }

    def domain_usage(db, rows, remote):
        usage = remote_usage(remote)
        result = []
        for row in rows:
            result.append(domain_payload(db, row, usage))
        return result

    def inventory(db):
        domains = db.execute(
            'SELECT id,domain,active,dkim_selector FROM mail_domains ORDER BY domain'
        ).fetchall()
        boxes = db.execute(
            'SELECT m.local_part,m.quota_mb,m.active,m.password_crypt,d.domain,'
            'd.dkim_selector FROM mailboxes m'
            ' JOIN mail_domains d ON d.id=m.domain_id ORDER BY d.domain,m.local_part'
        ).fetchall()
        aliases = db.execute(
            'SELECT a.source_local,a.destination,a.active,d.domain FROM mail_aliases a'
            ' JOIN mail_domains d ON d.id=a.domain_id ORDER BY d.domain,a.source_local'
        ).fetchall()
        return {
            'domains': [dict(row) for row in domains],
            'mailboxes': [dict(row) for row in boxes],
            'aliases': [dict(row) for row in aliases],
        }

    def sync_maps(db):
        call('sync-maps', inventory(db))

    def refuse_loop(db, domain, source, destination):
        """Refuse only a loop through this very address; one that already
        exists somewhere else is not this caller's problem."""
        from mail_domain_api import forward_graph, forward_loop
        if forward_loop(forward_graph(db), source + '@' + domain, [destination]):
            raise HTTPException(422, 'Takma ad döngüsü tespit edildi')

    def service_rows(db):
        return db.execute(
            'SELECT service,desired,actual,last_error,updated_at'
            ' FROM mail_service_state'
            " ORDER BY CASE service WHEN 'stack' THEN 0 WHEN 'postfix' THEN 1"
            " WHEN 'dovecot' THEN 2 ELSE 3 END").fetchall()

    # ----------------------------------------------------------------- settings
    @app.get('/admin/mail/hosting/settings')
    def get_settings(user=Depends(authenticate)):
        superadmin(user)
        with connect() as db:
            return {'settings': public_settings(settings_row(db))}

    @app.put('/admin/mail/hosting/settings')
    def put_settings(body: SettingsIn, user=Depends(authenticate)):
        superadmin(user)
        mode = body.mode
        bind_address = normalize_bind(body.bind_address)
        relayhost = normalize_host(body.relayhost, required=False)
        hostname = normalize_host(body.hostname)
        if mode == 'dev' and bind_address not in ('127.0.0.1', '::1'):
            raise HTTPException(422, 'Geliştirme modu yalnızca yerel adrese bağlanabilir')
        with connect() as db:
            current = settings_row(db)
            if mode != current['mode'] and body.confirm.strip().lower() != mode:
                raise HTTPException(422, 'Mod değişikliği için mod adını onaylayın')
            values = {
                'mode': mode,
                'bind_address': bind_address,
                'relayhost': relayhost,
                'relay_port': body.relay_port,
                'relay_tls': body.relay_tls,
                'hostname': hostname,
                'message_size_limit_mb': body.message_size_limit_mb,
                'max_connections': body.max_connections,
            }
            if stack_enabled(db):
                call('apply-config', values)
            row = db.execute(
                'UPDATE mail_hosting_settings SET mode=%s,bind_address=%s,relayhost=%s,'
                'relay_port=%s,relay_tls=%s,hostname=%s,message_size_limit_mb=%s,'
                'max_connections=%s,updated_at=now() WHERE id RETURNING *',
                (mode, bind_address, relayhost, body.relay_port, body.relay_tls,
                 hostname, body.message_size_limit_mb, body.max_connections)).fetchone()
            audit(db, 'settings', user, None, {'mode': mode})
        log.info('mail_hosting.settings user=%s mode=%s', user.get('id'), mode)
        return {'settings': public_settings(row)}

    # ------------------------------------------------------------------ services
    @app.get('/admin/mail/status')
    def mail_status(user=Depends(authenticate)):
        superadmin(user)
        with connect() as db:
            settings = public_settings(settings_row(db))
            rows = service_rows(db)
        remote = remote_status()
        by_name = {}
        if remote:
            services = remote.get('services') or {}
            if isinstance(services, dict):
                by_name = services
        result = []
        for row in rows:
            remote_row = by_name.get(row['service']) if isinstance(by_name, dict) else None
            actual = row['actual']
            last_error = row['last_error']
            if isinstance(remote_row, dict):
                if remote_row.get('actual') in ACTUALS:
                    actual = remote_row['actual']
                if remote_row.get('last_error'):
                    last_error = str(remote_row['last_error'])[:300]
            result.append({
                'service': row['service'],
                'desired': row['desired'],
                'actual': actual,
                'last_error': last_error or None,
                'updated_at': row['updated_at'].isoformat().replace('+00:00', 'Z'),
            })
        stack = next(item for item in result if item['service'] == 'stack')
        sub = [item for item in result if item['service'] != 'stack']
        healthy = bool(stack['desired'] and all(item['actual'] == 'active' for item in sub))
        if not stack['desired']:
            detail = 'Posta yığını kapalı'
        elif healthy:
            detail = 'Tüm servisler etkin'
        else:
            detail = 'Bazı servisler etkin değil'
        return {
            'mode': settings['mode'],
            'settings': settings,
            'services': result,
            'stack': {'desired': stack['desired'], 'actual': stack['actual'],
                      'healthy': healthy, 'detail': detail},
            'helper': {'available': remote is not None},
        }

    @app.post('/admin/mail/services/{name}')
    def set_service(name: str, body: ServiceToggle, user=Depends(authenticate)):
        superadmin(user)
        if name not in SERVICES:
            raise HTTPException(404, 'Bilinmeyen posta servisi')
        if body.on and body.confirm.strip().lower() not in ('etkinleştir', 'on', 'aç'):
            raise HTTPException(422, 'Etkinleştirmek için "etkinleştir" yazın')
        with connect() as db:
            row = db.execute(
                'SELECT * FROM mail_service_state WHERE service=%s', (name,)).fetchone()
            if not row:
                raise HTTPException(404, 'Bilinmeyen posta servisi')
            if name != 'stack' and body.on and not stack_enabled(db):
                raise HTTPException(409, 'Önce posta yığınını etkinleştirin')
            previous_desired = bool(row['desired'])
        actual, last_error, failure, results = 'unknown', None, None, {}
        try:
            if name == 'stack' and not body.on:
                for service in SUB_SERVICES:
                    call('service-state', {'service': service, 'desired': False})
            result = call('service-state', {'service': name, 'desired': bool(body.on)})
            results = result.get('results') or {}
            if result.get('actual') in ACTUALS:
                actual = result['actual']
            else:
                actual = 'active' if body.on else 'inactive'
            if result.get('status') == 'degraded':
                last_error = str(result.get('error') or 'degraded')[:300]
                failure = HTTPException(503, last_error)
            if not body.on and name == 'stack':
                actual = 'inactive'
            if body.on and name == 'stack' and failure is None:
                with connect() as db:
                    config = settings_payload(settings_row(db))
                call('apply-config', config)
                with connect() as db:
                    sync_maps(db)
        except HTTPException as error:
            failure = error
        # Persist the outcome in a fresh transaction so a failed helper is not
        # rolled back together with the error bookkeeping.
        with connect() as db:
            if failure is not None:
                # The helper reverted what it started; keep the pre-call desired
                # state and surface the fault instead of claiming body.on.
                db.execute(
                    'UPDATE mail_service_state SET desired=%s,last_error=%s,'
                    'updated_at=now() WHERE service=%s',
                    (previous_desired, str(failure.detail)[:300], name))
                if name == 'stack':
                    # The helper reported what it actually reached before it
                    # reverted. Record that per service so a degraded stack is
                    # visible in the panel; desired stays at the pre-call value.
                    for service in SUB_SERVICES:
                        sub = results.get(service) or {}
                        sub_actual = sub.get('actual')
                        if sub_actual not in ACTUALS:
                            continue
                        db.execute(
                            'UPDATE mail_service_state SET actual=%s,'
                            'last_error=%s,updated_at=now() WHERE service=%s',
                            (sub_actual, (sub.get('error') or None), service))
                audit(db, 'service', user, None,
                      {'service': name, 'desired': bool(body.on), 'error': True})
            else:
                db.execute(
                    'UPDATE mail_service_state SET desired=%s,actual=%s,last_error=%s,'
                    'updated_at=now() WHERE service=%s',
                    (bool(body.on), actual, last_error, name))
                if name == 'stack':
                    # Copy what the helper actually reached; never hardcode
                    # every subservice to active.
                    for service in SUB_SERVICES:
                        sub = results.get(service) or {}
                        sub_actual = sub.get('actual')
                        if sub_actual not in ACTUALS:
                            sub_actual = 'unknown'
                        db.execute(
                            'UPDATE mail_service_state SET desired=%s,actual=%s,'
                            'last_error=%s,updated_at=now() WHERE service=%s',
                            (bool(body.on), sub_actual,
                             (sub.get('error') or None), service))
                audit(db, 'service', user, None,
                      {'service': name, 'desired': bool(body.on)})
        if failure is not None:
            raise failure
        log.info('mail_hosting.service user=%s service=%s desired=%s',
                 user.get('id'), name, bool(body.on))
        return {'status': 'changed', 'service': name,
                'desired': bool(body.on), 'actual': actual}

    @app.get('/admin/mail/usage')
    def mail_usage(user=Depends(authenticate)):
        superadmin(user)
        with connect() as db:
            domains = db.execute(
                'SELECT count(*)::int AS total,'
                ' count(*) FILTER (WHERE active)::int AS active FROM mail_domains'
            ).fetchone()
            boxes = db.execute(
                'SELECT count(*)::int AS total,'
                ' count(*) FILTER (WHERE active)::int AS active,'
                ' coalesce(sum(quota_mb),0)::bigint AS quota_mb FROM mailboxes'
            ).fetchone()
            aliases = db.execute(
                'SELECT count(*)::int AS total FROM mail_aliases').fetchone()
        remote = remote_status() or {}
        disk = remote.get('disk') if isinstance(remote.get('disk'), dict) else None
        return {
            'domains': domains,
            'mailboxes': boxes,
            'aliases': aliases,
            'disk': disk,
            'helper': {'available': bool(remote)},
        }

    @app.post('/admin/mail/sync')
    def mail_sync(user=Depends(authenticate)):
        superadmin(user)
        with connect() as db:
            require_stack(db)
            sync_maps(db)
            audit(db, 'sync', user, None, {})
        return {'status': 'synced'}

    # ------------------------------------------------------------------- domains
    @app.get('/admin/mail/domains')
    def list_domains(user=Depends(authenticate)):
        with connect() as db:
            rows = scoped_domains(db, user)
            usage = remote_usage(remote_status())
            return {'domains': [domain_payload(db, row, usage) for row in rows]}

    @app.post('/admin/mail/domains', status_code=201)
    def create_domain(body: DomainIn, user=Depends(authenticate)):
        manage(user)
        domain = normalize_domain(body.domain)
        selector = normalize_selector(body.dkim_selector)
        with connect() as db:
            require_stack(db)
            site = None
            if body.site_id:
                site = db.execute(
                    'SELECT s.id,s.domain,s.owner_id,u.reseller_id FROM sites s'
                    ' LEFT JOIN users u ON u.id=s.owner_id WHERE s.id=%s',
                    (body.site_id,)).fetchone()
                if not site:
                    raise HTTPException(404, 'Site bulunamadı')
            if user['role'] == 'reseller':
                if not site or site['reseller_id'] != user['id']:
                    raise HTTPException(404, 'Site bulunamadı')
            if user['role'] != 'superadmin':
                if site is None:
                    raise HTTPException(422, 'Bayi alan adı için site gerekli')
                if domain != site['domain'] and not domain.endswith('.' + site['domain']):
                    raise HTTPException(422, 'Alan adı seçilen siteye ait değil')
            if db.execute('SELECT 1 FROM mail_domains WHERE domain=%s', (domain,)).fetchone():
                raise HTTPException(409, 'Alan adı zaten kayıtlı')
            call('domain-apply', {'domain': domain, 'dkim_selector': selector,
                                  'active': bool(body.active)})
            try:
                row = db.execute(
                    'INSERT INTO mail_domains(site_id,domain,active,dkim_selector)'
                    ' VALUES(%s,%s,%s,%s) RETURNING *',
                    (body.site_id, domain, bool(body.active), selector)).fetchone()
            except UniqueViolation:
                raise HTTPException(409, 'Alan adı zaten kayıtlı') from None
            audit(db, 'domain-create', user, row['id'], {'domain': domain})
            payload = domain_payload(db, row)
        log.info('mail_hosting.domain.create user=%s domain=%s', user.get('id'), domain)
        return payload

    @app.patch('/admin/mail/domains/{domain_id}')
    def patch_domain(domain_id: int, body: DomainPatch, user=Depends(authenticate)):
        manage(user)
        with connect() as db:
            row = find_domain(db, user, domain_id, for_write=True)
            require_stack(db)
            active = row['active'] if body.active is None else bool(body.active)
            selector = (row['dkim_selector'] if body.dkim_selector is None
                        else normalize_selector(body.dkim_selector))
            if (active, selector) != (row['active'], row['dkim_selector']):
                call('domain-apply', {'domain': row['domain'],
                                      'dkim_selector': selector, 'active': active})
                db.execute('UPDATE mail_domains SET active=%s,dkim_selector=%s'
                           ' WHERE id=%s', (active, selector, row['id']))
                audit(db, 'domain-update', user, row['id'],
                      {'domain': row['domain'], 'active': active,
                       'dkim_selector': selector})
            return domain_payload(db, find_domain(db, user, domain_id))

    @app.delete('/admin/mail/domains/{domain_id}')
    def delete_domain(domain_id: int, body: Confirm, user=Depends(authenticate)):
        manage(user)
        with connect() as db:
            row = find_domain(db, user, domain_id, for_write=True)
            if body.confirm.strip().lower() != row['domain']:
                raise HTTPException(422, 'Onay metni alan adıyla birebir eşleşmeli')
            require_stack(db)
            # Rows first (uncommitted): the helper destroys mail for good, so
            # nothing may fail after it; its own failure rolls the rows back.
            db.execute('DELETE FROM mail_domains WHERE id=%s', (row['id'],))
            audit(db, 'domain-delete', user, None, {'domain': row['domain']})
            call('domain-delete', {'domain': row['domain'], 'purge': True})
        log.info('mail_hosting.domain.delete user=%s domain=%s',
                 user.get('id'), row['domain'])
        return {'status': 'deleted', 'domain': row['domain']}

    @app.post('/admin/mail/domains/{domain_id}/dkim')
    def generate_dkim(domain_id: int, user=Depends(authenticate)):
        superadmin(user)
        with connect() as db:
            row = find_domain(db, user, domain_id)
            require_stack(db)
            result = call('dkim-generate', {'domain': row['domain'],
                                            'selector': row['dkim_selector']})
            public_key = result.get('public_key') or result.get('p')
            if not public_key:
                raise HTTPException(503, 'DKIM anahtarı üretilemedi')
            record = 'v=DKIM1; k=rsa; p=' + str(public_key)
            audit(db, 'dkim', user, row['id'], {'domain': row['domain'],
                                                'selector': row['dkim_selector']})
        return {'domain': row['domain'], 'selector': row['dkim_selector'],
                'dns_name': row['dkim_selector'] + '._domainkey.' + row['domain'],
                'public_key': str(public_key), 'record': record}

    # ------------------------------------------------------------------ mailboxes
    @app.get('/admin/mail/mailboxes')
    def list_mailboxes(domain_id: int | None = None, user=Depends(authenticate)):
        with connect() as db:
            rows = scoped_domains(db, user)
            ids = [row['id'] for row in rows]
            if domain_id is not None:
                if domain_id not in ids:
                    raise HTTPException(404, 'Alan adı bulunamadı')
                ids = [domain_id]
            if not ids:
                return {'mailboxes': []}
            boxes = db.execute(
                'SELECT m.id,m.domain_id,m.local_part,m.quota_mb,m.active,m.created_at,'
                'm.last_login_at,d.domain FROM mailboxes m'
                ' JOIN mail_domains d ON d.id=m.domain_id'
                ' WHERE m.domain_id=ANY(%s) ORDER BY d.domain,m.local_part',
                (ids,)).fetchall()
        return {'mailboxes': [dict(row) for row in boxes]}

    @app.post('/admin/mail/mailboxes', status_code=201)
    def create_mailbox(body: MailboxIn, user=Depends(authenticate)):
        manage(user)
        local = normalize_local(body.local_part)
        quota = clamp_quota(body.quota_mb)
        plain = body.password or new_password()
        if len(plain) < MIN_PASSWORD:
            raise HTTPException(422, 'Parola en az 12 karakter olmalı')
        encoded = hash_or_503(plain)
        with connect() as db:
            domain = find_domain(db, user, body.domain_id, for_write=True)
            require_stack(db)
            if db.execute('SELECT 1 FROM mailboxes WHERE domain_id=%s AND local_part=%s',
                          (domain['id'], local)).fetchone():
                raise HTTPException(409, 'Posta kutusu zaten var')
            # Posta toplamı (max_mail_mb) of the owning subscription, if any.
            import resource_quota
            sub_id, sub_limits = resource_quota.subscription_for_mail_domain(db, domain['domain'])
            owner_sub = sub_id
            if owner_sub is None and domain['site_id']:
                site = db.execute('SELECT subscription_id FROM sites WHERE id=%s',
                                  (domain['site_id'],)).fetchone()
                owner_sub = site['subscription_id'] if site else None
            if owner_sub:
                reserve_mailbox(db, owner_sub)
            quota = resource_quota.mailbox_quota(db, sub_id, sub_limits, quota,
                                                 explicit='quota_mb' in body.model_fields_set)
            call('mailbox-set', {'domain': domain['domain'], 'local_part': local,
                                 'password_crypt': encoded, 'quota_mb': quota,
                                 'active': True})
            try:
                row = db.execute(
                    'INSERT INTO mailboxes(domain_id,local_part,password_crypt,quota_mb)'
                    ' VALUES(%s,%s,%s,%s)'
                    ' RETURNING id,domain_id,local_part,quota_mb,active,created_at,last_login_at',
                    (domain['id'], local, encoded, quota)).fetchone()
            except UniqueViolation:
                raise HTTPException(409, 'Posta kutusu zaten var') from None
            audit(db, 'mailbox-create', user, domain['id'],
                  {'local_part': local, 'quota_mb': quota})
        log.info('mail_hosting.mailbox.create user=%s domain=%s local=%s',
                 user.get('id'), domain['domain'], local)
        return {'mailbox': dict(row), 'email': local + '@' + domain['domain'],
                'password': plain, 'one_time': True}

    @app.patch('/admin/mail/mailboxes/{mailbox_id}')
    def patch_mailbox(mailbox_id: int, body: MailboxPatch, user=Depends(authenticate)):
        manage(user)
        with connect() as db:
            row = find_mailbox(db, user, mailbox_id, for_write=True)
            require_stack(db)
            quota = row['quota_mb'] if body.quota_mb is None else clamp_quota(body.quota_mb)
            if body.quota_mb is not None:
                import resource_quota
                sub_id, sub_limits = resource_quota.subscription_for_mail_domain(db, row['domain'])
                quota = resource_quota.mailbox_quota(db, sub_id, sub_limits, quota,
                                                     mailbox_id=row['id'], current=row['quota_mb'])
            active = row['active'] if body.active is None else bool(body.active)
            if (quota, active) != (row['quota_mb'], row['active']):
                stored = db.execute('SELECT password_crypt FROM mailboxes WHERE id=%s',
                                    (row['id'],)).fetchone()
                call('mailbox-set', {'domain': row['domain'],
                                     'local_part': row['local_part'],
                                     'password_crypt': stored['password_crypt'],
                                     'quota_mb': quota, 'active': active})
                db.execute('UPDATE mailboxes SET quota_mb=%s,active=%s WHERE id=%s',
                           (quota, active, row['id']))
                audit(db, 'mailbox-update', user, row['domain_id'],
                      {'local_part': row['local_part'], 'quota_mb': quota,
                       'active': active})
            updated = find_mailbox(db, user, mailbox_id)
        return {'mailbox': updated}

    @app.post('/admin/mail/mailboxes/{mailbox_id}/password')
    def reset_mailbox_password(mailbox_id: int, body: PasswordIn,
                               user=Depends(authenticate)):
        manage(user)
        plain = body.password or new_password()
        if len(plain) < MIN_PASSWORD:
            raise HTTPException(422, 'Parola en az 12 karakter olmalı')
        encoded = hash_or_503(plain)
        with connect() as db:
            row = find_mailbox(db, user, mailbox_id, for_write=True)
            require_stack(db)
            call('mailbox-set', {'domain': row['domain'],
                                 'local_part': row['local_part'],
                                 'password_crypt': encoded,
                                 'quota_mb': row['quota_mb'],
                                 'active': row['active']})
            db.execute('UPDATE mailboxes SET password_crypt=%s WHERE id=%s',
                       (encoded, row['id']))
            audit(db, 'mailbox-password', user, row['domain_id'],
                  {'local_part': row['local_part']})
        log.info('mail_hosting.mailbox.password user=%s mailbox=%s',
                 user.get('id'), row['id'])
        return {'id': row['id'], 'email': row['local_part'] + '@' + row['domain'],
                'password': plain, 'one_time': True}

    @app.delete('/admin/mail/mailboxes/{mailbox_id}')
    def delete_mailbox(mailbox_id: int, body: Confirm, user=Depends(authenticate)):
        manage(user)
        with connect() as db:
            row = find_mailbox(db, user, mailbox_id, for_write=True)
            if body.confirm.strip().lower() != row['local_part']:
                raise HTTPException(422, 'Onay metni yerel bölümle birebir eşleşmeli')
            require_stack(db)
            # Rows first, see delete_domain.
            db.execute('DELETE FROM mailboxes WHERE id=%s', (row['id'],))
            audit(db, 'mailbox-delete', user, row['domain_id'],
                  {'local_part': row['local_part']})
            call('mailbox-delete', {'domain': row['domain'],
                                    'local_part': row['local_part']})
        return {'status': 'deleted'}

    # -------------------------------------------------------------------- aliases
    @app.get('/admin/mail/aliases')
    def list_aliases(domain_id: int | None = None, user=Depends(authenticate)):
        with connect() as db:
            rows = scoped_domains(db, user)
            ids = [row['id'] for row in rows]
            if domain_id is not None:
                if domain_id not in ids:
                    raise HTTPException(404, 'Alan adı bulunamadı')
                ids = [domain_id]
            if not ids:
                return {'aliases': []}
            aliases = db.execute(
                'SELECT a.id,a.domain_id,a.source_local,a.destination,a.active,d.domain'
                ' FROM mail_aliases a JOIN mail_domains d ON d.id=a.domain_id'
                ' WHERE a.domain_id=ANY(%s) ORDER BY d.domain,a.source_local',
                (ids,)).fetchall()
        return {'aliases': [dict(row) for row in aliases]}

    @app.post('/admin/mail/aliases', status_code=201)
    def create_alias(body: AliasIn, user=Depends(authenticate)):
        manage(user)
        source = normalize_local(body.source_local)
        destination = normalize_destination(body.destination)
        with connect() as db:
            domain = find_domain(db, user, body.domain_id, for_write=True)
            require_stack(db)
            if destination == source + '@' + domain['domain']:
                raise HTTPException(422, 'Hedef kaynak adresle aynı olamaz')
            if body.active:
                refuse_loop(db, domain['domain'], source, destination)
            try:
                row = db.execute(
                    'INSERT INTO mail_aliases(domain_id,source_local,destination,active)'
                    ' VALUES(%s,%s,%s,%s)'
                    ' RETURNING id,domain_id,source_local,destination,active',
                    (domain['id'], source, destination, bool(body.active))).fetchone()
            except UniqueViolation:
                raise HTTPException(409, 'Takma ad zaten var') from None
            audit(db, 'alias-create', user, domain['id'],
                  {'source_local': source, 'destination': destination})
            sync_maps(db)
        return {'alias': dict(row)}

    @app.patch('/admin/mail/aliases/{alias_id}')
    def patch_alias(alias_id: int, body: AliasPatch, user=Depends(authenticate)):
        manage(user)
        with connect() as db:
            row = find_alias(db, user, alias_id, for_write=True)
            require_stack(db)
            if bool(body.active) != row['active']:
                if body.active:
                    refuse_loop(db, row['domain'], row['source_local'], row['destination'])
                db.execute('UPDATE mail_aliases SET active=%s WHERE id=%s',
                           (bool(body.active), row['id']))
                audit(db, 'alias-update', user, row['domain_id'],
                      {'source_local': row['source_local'], 'active': bool(body.active)})
                sync_maps(db)
            updated = find_alias(db, user, alias_id)
        return {'alias': updated}

    @app.delete('/admin/mail/aliases/{alias_id}')
    def delete_alias(alias_id: int, body: Confirm, user=Depends(authenticate)):
        manage(user)
        with connect() as db:
            row = find_alias(db, user, alias_id, for_write=True)
            if body.confirm.strip().lower() != row['source_local']:
                raise HTTPException(422, 'Onay metni kaynak adla birebir eşleşmeli')
            require_stack(db)
            db.execute('DELETE FROM mail_aliases WHERE id=%s', (row['id'],))
            audit(db, 'alias-delete', user, row['domain_id'],
                  {'source_local': row['source_local']})
            sync_maps(db)
        return {'status': 'deleted'}

    # ------------------------------------------------------------------------ DNS
    @app.get('/admin/mail/dns/{domain}')
    def dns_records(domain: str, user=Depends(authenticate)):
        normalized = normalize_domain(domain)
        with connect() as db:
            row = next((item for item in scoped_domains(db, user)
                        if item['domain'] == normalized), None)
            if not row:
                raise HTTPException(404, 'Alan adı bulunamadı')
            settings = settings_row(db)
            selector, mode = row['dkim_selector'], settings['mode']
        hostname = settings['hostname'] or 'mail.' + normalized
        remote = remote_status() or {}
        dkim = (remote.get('dkim') or {}).get(normalized) or {}
        public_key = dkim.get('public_key') or dkim.get('p')
        records = [
            {'type': 'MX', 'name': normalized, 'priority': 10,
             'value': hostname, 'ttl': 3600,
             'note': 'Tek MX; öncelik 10.'},
            {'type': 'SPF', 'name': normalized, 'priority': None,
             'value': 'v=spf1 mx ~all', 'ttl': 3600,
             'note': 'Yalnızca bu sunucunun MX hedefi gönderir.'},
            {'type': 'DKIM', 'name': selector + '._domainkey.' + normalized,
             'priority': None,
             'value': ('v=DKIM1; k=rsa; p=' + str(public_key)) if public_key else None,
             'ttl': 3600, 'generated': bool(public_key),
             'note': 'Anahtar yoksa alan adı kartından DKIM üretin.'},
            {'type': 'DMARC', 'name': '_dmarc.' + normalized, 'priority': None,
             'value': 'v=DMARC1; p=quarantine; rua=mailto:postmaster@'
                      + normalized + '; adkim=s; aspf=s',
             'ttl': 3600,
             'note': 's: katı hizalama; rapor postmaster adresine gider.'},
        ]
        guidance = {
            'dev': 'Geliştirme modu: yalnızca 127.0.0.1 dinlenir ve giden posta '
                   'relay üzerinden gider. Genel MX teslimi için public mod ve '
                   'statik IP + 25/465/587 portları gerekir.',
            'public': 'Genel mod: statik genel IP, 25/465/587 gelen portları ve '
                      'PTR kaydı gerekir. MX hedefi bu sunucuya yönlenmelidir.',
        }
        return {'domain': normalized, 'mode': mode, 'selector': selector,
                'records': records, 'guidance': guidance[mode]}
