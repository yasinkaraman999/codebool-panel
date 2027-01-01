"""Per-domain Mail tab API (subscription-scoped).

The admin mail hosting module (``mail_hosting_api.py``) owns the global stack,
all domains and every mailbox. This module is the *customer-facing* projection
of the same rows, addressed through the subscription domain authority
(``domains.id``), so a caller can only ever reach the mail of a domain that
belongs to a subscription it can see.

Design decisions:

* The subscription domain id is the only public identifier. A ``mail_domains``
  row is matched by hostname and created lazily by ``POST .../enable``; no new
  column or migration is needed.
* Helper contract is reused verbatim (JSON on stdin, never argv): a write first
  asks the root-owned helper, then commits PostgreSQL. A failed insert after a
  successful helper call is compensated with the matching helper verb.
* Passwords are hashed to Dovecot ``{SHA512-CRYPT}`` before they reach a row,
  a response (except the one-time create/reset payload) or a log line. Hashes
  are never selected into a response.
* RBAC: superadmin and the owning reseller manage everything. A customer may
  read their own domain and reset mailbox passwords (the mailbox has no
  separate owner identity, so the subscription owner is the closest honest
  principal). Customers cannot enable/disable, create/delete mailboxes or
  manage aliases.
* The installed ``cloudpanel-mail-helper`` has no forwarder/autoresponder
  verbs, so those routes answer ``501`` instead of pretending a field exists.
  Automatic DNS creation does not exist either; ``create_dns=true`` is ``501``.
"""
from __future__ import annotations

import json
import logging
import threading
import time
import re
from datetime import datetime, timedelta, timezone

from fastapi import Depends, HTTPException, Request

MAIL_LIMIT_SNAPSHOT = '/run/cloudpanel-metrics/mail-limit.json'
from psycopg.errors import UniqueViolation
from pydantic import BaseModel, ConfigDict, Field

from auth_2fa import safe_record
from limits_core import row_limits
import resource_quota

from mail_setup_api import client_host
from mail_hosting_api import (
    MAX_QUOTA,
    MIN_PASSWORD,
    clamp_quota,
    hash_password,
    invoke_helper,
    new_password,
    normalize_destination,
    normalize_local,
    reserve_mailbox,
    subscription_mailbox_count,
)

UUID_RE = re.compile(
    r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$')
SUBSERVICES = ('postfix', 'dovecot', 'opendkim')
ACTUALS = ('active', 'inactive', 'failed', 'unknown')
MAIL_HOSTING_KINDS = ('standard', 'mail_only')
DEFAULT_SELECTOR = 'mail'
MAX_CONFIRM = 253

log = logging.getLogger('cloudpanel.mail_domain')

EMAIL_RE = re.compile(
    r'^[a-z0-9._%+-]{1,64}@[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?'
    r'(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$')
SELECTOR_RE = re.compile(r'^[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?$')
MAX_FORWARD_DESTINATIONS = 20
RETIRE_DAYS = 30


def normalize_destinations(values, hostname, source_local):
    """Lower-case, de-duplicate and reject a self-loop. Returns a list."""
    if not isinstance(values, (list, tuple)):
        raise HTTPException(422, 'Hedef listesi gerekli')
    if not 1 <= len(values) <= MAX_FORWARD_DESTINATIONS:
        raise HTTPException(422, '1-%d hedef adres gerekli' % MAX_FORWARD_DESTINATIONS)
    source_address = source_local + '@' + str(hostname).lower()
    result = []
    for value in values:
        address = str(value or '').strip().lower()
        if not EMAIL_RE.fullmatch(address):
            raise HTTPException(422, 'Geçersiz hedef adres')
        if address == source_address:
            raise HTTPException(422, 'Hedef kaynak adresle aynı olamaz (döngü)')
        if address not in result:
            result.append(address)
    return result


def forward_loop(graph, source, destinations, max_depth=50):
    """True when ``source`` is reachable from itself through the alias graph."""
    source = str(source).lower()
    edges = {key: list(value) for key, value in (graph or {}).items()}
    edges.setdefault(source, [])
    for item in destinations:
        item = str(item).lower()
        if item not in edges[source]:
            edges[source].append(item)
    seen = set()
    stack = [(source, 0)]
    while stack:
        current, depth = stack.pop()
        if depth > max_depth:
            return True
        for target in edges.get(current, []):
            target = str(target).lower()
            if target == source:
                return True
            if target in seen:
                continue
            seen.add(target)
            if target in edges:
                stack.append((target, depth + 1))
    return False


def forward_graph(db):
    edges = {}
    try:
        rows = db.execute(
            "SELECT f.source_local||'@'||d.domain AS source, f.destination"
            ' AS destination FROM mail_forwarders f'
            ' JOIN mail_domains d ON d.id=f.domain_id'
            ' WHERE f.active AND d.active'
            ' UNION ALL '
            "SELECT a.source_local||'@'||d.domain, a.destination"
            ' FROM mail_aliases a JOIN mail_domains d ON d.id=a.domain_id'
            ' WHERE a.active AND d.active').fetchall()
    except Exception:  # noqa: BLE001 - table appears in migration 029
        return edges
    for item in rows:
        edges.setdefault(item['source'], []).append(item['destination'])
    return edges


def parse_iso(value, field='tarih'):
    if value in (None, ''):
        return None
    if isinstance(value, datetime):
        stamp = value
    else:
        text = str(value).strip()
        try:
            stamp = datetime.fromisoformat(text.replace('Z', '+00:00'))
        except ValueError:
            raise HTTPException(422, '%s ISO 8601 olmalı' % field) from None
    if stamp.tzinfo is None:
        stamp = stamp.replace(tzinfo=timezone.utc)
    return stamp


def next_selector(current):
    current = str(current or 'mail')
    match = re.fullmatch(r'mail(\d*)', current)
    if not match:
        return 'mail2'
    number = int(match.group(1) or '1') + 1
    return 'mail%d' % max(2, number)


def quota_summary(rows, domain=None):
    """Group quota rows into totals, top consumers and over-quota lists."""
    values = []
    for row in rows or []:
        email = str(row.get('email') or '')
        if '@' not in email:
            continue
        if domain and email.split('@', 1)[1] != domain:
            continue
        used = row.get('used_mb')
        quota = row.get('quota_mb')
        percent = None
        if used is not None and quota:
            percent = max(0, min(9999, round(used * 100 / quota)))
        values.append({
            'email': email,
            'domain': email.split('@', 1)[1],
            'used_mb': used,
            'quota_mb': quota,
            'percent': percent,
            'over_quota': bool(used is not None and quota is not None and used > quota),
        })
    values.sort(key=lambda item: (-(item['used_mb'] or 0), item['email']))
    totals = {'mailboxes': len(values),
              'used_mb': sum(item['used_mb'] or 0 for item in values),
              'quota_mb': sum(item['quota_mb'] or 0 for item in values)}
    totals['percent'] = (max(0, min(9999, round(totals['used_mb'] * 100
                                               / totals['quota_mb'])))
                         if totals['quota_mb'] else None)
    return {'mailboxes': values, 'top_consumers': values[:5],
            'over_quota': [item for item in values if item['over_quota']],
            'totals': totals}


class StrictModel(BaseModel):
    model_config = ConfigDict(extra='forbid')


class EnableIn(StrictModel):
    create_dns: bool = False


class DisableIn(StrictModel):
    confirm: str = Field(min_length=1, max_length=MAX_CONFIRM)


class ConfirmIn(StrictModel):
    confirm: str = Field(min_length=1, max_length=MAX_CONFIRM)


class MailboxIn(StrictModel):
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
    source_local: str = Field(min_length=1, max_length=64)
    destination: str = Field(min_length=3, max_length=254)
    active: bool = True


class AliasDeleteIn(ConfirmIn):
    id: int = Field(ge=1)


class CatchallIn(StrictModel):
    # null = off. Only a mailbox of the same domain; no external target.
    mailbox_id: int | None = Field(default=None, ge=1)


class MailLimitIn(BaseModel):
    model_config = ConfigDict(extra='forbid')
    per_hour: int | None = Field(default=None, ge=1, le=100000)


class ForwarderIn(StrictModel):
    source_local: str = Field(min_length=1, max_length=64)
    destinations: list[str] = Field(min_length=1, max_length=MAX_FORWARD_DESTINATIONS)
    keep_copy: bool = False
    active: bool = True


class ForwarderPatch(StrictModel):
    active: bool


class AutoresponderIn(StrictModel):
    enabled: bool = True
    subject: str = Field(default='Otomatik yanıt', min_length=1, max_length=200)
    body: str = Field(default='Şu anda ulaşamıyorum; en kısa sürede döneceğim.',
                      min_length=1, max_length=8192)
    starts_at: str | None = Field(default=None, max_length=40)
    ends_at: str | None = Field(default=None, max_length=40)
    interval_days: int = Field(default=1, ge=1, le=365)


class WebmailIn(StrictModel):
    enabled: bool
    global_scope: bool = False


class SpamIn(StrictModel):
    enabled: bool | None = None
    global_scope: bool = False
    spam_threshold: float | None = Field(default=None, ge=1, le=30)
    reject_threshold: float | None = Field(default=None, ge=2, le=50)
    greylist: bool | None = None
    clamav: bool | None = None
    quarantine: bool | None = None


class DkimRotateIn(StrictModel):
    action: str = Field(default='stage', pattern='^(stage|verify|activate|cleanup)$')
    selector: str | None = Field(default=None, max_length=32)
    dry_run: bool = False
    confirm: str = Field(default='', max_length=MAX_CONFIRM)
    expected_public_key: str | None = Field(default=None, max_length=2048)


def _iso(value):
    return value.isoformat().replace('+00:00', 'Z') if value else None


def _limit_int(limits, key):
    try:
        return int((limits or {}).get(key) or 0)
    except (TypeError, ValueError):
        return 0


def dns_record_set(hostname, selector, mail_hostname, public_key=None):
    """Pure MX/SPF/DKIM/DMARC rows; ``copy`` is the exact value to paste."""
    dkim_value = ('v=DKIM1; k=rsa; p=' + str(public_key)) if public_key else None
    rows = [
        {'type': 'MX', 'name': hostname, 'priority': 10, 'ttl': 3600,
         'value': mail_hostname,
         'note': 'Tek MX; öncelik 10.'},
        {'type': 'SPF', 'name': hostname, 'priority': None, 'ttl': 3600,
         'value': 'v=spf1 mx ~all',
         'note': 'Yalnızca bu sunucunun MX hedefi gönderir.'},
        {'type': 'DKIM', 'name': selector + '._domainkey.' + hostname,
         'priority': None, 'ttl': 3600, 'value': dkim_value,
         'generated': bool(public_key),
         'note': 'Anahtar yoksa alan adında DKIM üretin.'},
        {'type': 'DMARC', 'name': '_dmarc.' + hostname, 'priority': None,
         'ttl': 3600,
         'value': 'v=DMARC1; p=quarantine; rua=mailto:postmaster@'
                  + hostname + '; adkim=s; aspf=s',
         'note': 's: katı hizalama; rapor postmaster adresine gider.'},
    ]
    # Own names for the mail apps, and the records they set themselves up from.
    rows += [{'type': 'CNAME', 'name': label + '.' + hostname, 'priority': None,
              'ttl': 3600, 'value': mail_hostname,
              'note': 'Posta uygulamalarında kendi alan adınızı kullanmak için.'}
             for label in ('mail', 'imap', 'smtp', 'pop', 'autoconfig', 'autodiscover')]
    rows += [{'type': 'SRV', 'name': label + '._tcp.' + hostname, 'priority': priority,
              'ttl': 3600, 'value': '1 %d %s' % (port, mail_hostname),
              'note': 'Posta uygulamaları ayarları kendiliğinden bulur.'}
             for label, priority, port in (('_imaps', 0, 993), ('_pop3s', 10, 995),
                                           ('_submissions', 0, 465), ('_submission', 10, 587))]
    for row in rows:
        row['copy'] = row['value']
    return rows


def client_settings(host):
    """Mail client connection info; mirrors the rendered Dovecot/Postfix
    listeners (IMAP 993/143, POP3 995/110, submission 587, smtps 465). The
    STARTTLS ports refuse authentication before TLS."""
    return {
        'host': host,
        'username': 'full_address',
        'imap': {'port': 993, 'security': 'ssl', 'starttls_port': 143},
        'pop3': {'port': 995, 'security': 'ssl', 'starttls_port': 110},
        'smtp': {'port': 587, 'security': 'starttls', 'ssl_port': 465},
    }


def catchall_payload(mail, boxes, hostname):
    """``mail_domains.catchall_mailbox_id`` (migration 070) as a payload."""
    mailbox_id = (mail or {}).get('catchall_mailbox_id') if mail else None
    target = next((item for item in boxes if item['id'] == mailbox_id), None)
    return {
        'enabled': bool(target),
        'mailbox_id': target['id'] if target else None,
        'address': (target['local_part'] + '@' + str(hostname)) if target else None,
        'target_active': bool(target and target['active']),
    }


def guidance(mode):
    if mode == 'public':
        return ('Genel mod: statik genel IP, 25/465/587 gelen portları ve PTR '
                'kaydı gerekir. MX hedefi bu sunucuya yönlenmelidir.')
    return ('Geliştirme modu: yalnızca 127.0.0.1 dinlenir ve giden posta relay '
            'üzerinden gider. Genel MX teslimi için public mod ve statik IP + '
            '25/465/587 portları gerekir.')


STATUS_CACHE_SECONDS = 15.0


def cached_status_helper(helper, ttl=STATUS_CACHE_SECONDS, clock=time.monotonic):
    """Share one ``status`` snapshot between requests.

    The root helper needs ~1.7 s per status and the Mail tab asks for it from
    four endpoints at once. Concurrent callers wait for a single run; any other
    action except the read-only quota report drops the snapshot, also when it
    fails half-way.
    """
    lock = threading.Lock()
    guard = threading.Lock()
    state = {'at': None, 'value': None, 'generation': 0}

    def forget():
        with guard:
            state['generation'] += 1
            state['at'] = None

    def fresh():
        with guard:
            if state['at'] is not None and clock() - state['at'] < ttl:
                return state['value']
        return None

    def call(action, payload):
        if action == 'quota-report':
            return helper(action, payload)
        if action != 'status':
            forget()
            try:
                return helper(action, payload)
            finally:
                forget()
        value = fresh()
        if value is not None:
            return value
        with lock:
            value = fresh()
            if value is not None:
                return value
            with guard:
                generation = state['generation']
            value = helper(action, payload)
            with guard:
                # A change that ran meanwhile makes this snapshot stale.
                if (generation == state['generation'] and isinstance(value, dict)
                        and value.get('status') != 'error'):
                    state.update(at=clock(), value=value)
            return value

    return call


def install_mail_domains(app, connect, authenticate, helper=None, hasher=None):
    """Mount the per-domain Mail surface on an existing FastAPI app."""
    # Injected helpers (tests) stay uncached.
    helper = helper or cached_status_helper(invoke_helper)
    hasher = hasher or hash_password

    # ------------------------------------------------------------------ plumbing
    def call(action, payload, timeout=60):
        try:
            data = helper(action, payload)
        except HTTPException:
            raise
        except Exception:  # noqa: BLE001 - helper faults are opaque to callers
            raise HTTPException(
                503, 'Posta yardımcısı başarısız; sunucuyu yönetici kontrol etmeli') from None
        if not isinstance(data, dict):
            raise HTTPException(503, 'Posta yardımcısı geçersiz yanıt verdi')
        if data.get('status') == 'error':
            raise HTTPException(
                503, 'Posta yardımcısı işlemi reddetti; sunucuyu yönetici kontrol etmeli')
        return data

    def hash_or_503(plain):
        try:
            encoded = hasher(plain)
        except Exception:  # noqa: BLE001 - hashing is infrastructure
            raise HTTPException(503, 'Parola özeti üretilemedi') from None
        if not isinstance(encoded, str) or not encoded.startswith('{SHA512-CRYPT}$6$'):
            raise HTTPException(503, 'Parola özeti üretilemedi')
        return encoded

    def scope(user):
        if user.get('role') == 'superadmin' or user.get('legacy'):
            return 'TRUE', ()
        if user['role'] == 'reseller':
            return 'sub.reseller_id=%s', (user['id'],)
        return 'sub.owner_user_id=%s', (user['id'],)

    def load_domain(db, user, domain_id):
        if not UUID_RE.match(str(domain_id)):
            raise HTTPException(404, 'Alan adı bulunamadı')
        where, params = scope(user)
        row = db.execute(
            'SELECT d.id,d.subscription_id,d.hostname,d.kind,d.site_id,'
            ' d.mail_enabled,d.status,sub.owner_user_id,sub.reseller_id,'
            ' sub.status AS subscription_status,sub.hosting_kind,sub.plan_key,'
            ' sub.limits,sub.addon_limits FROM domains d'
            ' JOIN subscriptions sub ON sub.id=d.subscription_id'
            ' WHERE d.id=%s AND d.status<>\'deleted\' AND sub.status<>\'deleted\''
            ' AND (' + where + ')', (str(domain_id), *params)).fetchone()
        if not row:
            raise HTTPException(404, 'Alan adı bulunamadı')
        return row

    def require_active(row):
        if row['subscription_status'] != 'active':
            raise HTTPException(409, 'Abonelik etkin değil')

    def require_manage(user):
        if user['role'] == 'customer':
            raise HTTPException(403, 'Posta kayıtları salt okunur')

    def can_reset(user, row):
        return user.get('legacy') or user['role'] in ('superadmin', 'reseller') \
            or row['owner_user_id'] == user['id']

    def ensure_mail_kind(row):
        if row['hosting_kind'] == 'dns_only':
            raise HTTPException(422, 'Bu abonelik türü posta barındırmaz')
        kinds = (row['limits'] or {}).get('hosting_kinds')
        if isinstance(kinds, list) and kinds and not (set(kinds) & set(MAIL_HOSTING_KINDS)):
            raise HTTPException(422, 'Plan posta barındırmaya izin vermiyor')

    def settings_row(db):
        row = db.execute('SELECT * FROM mail_hosting_settings WHERE id').fetchone()
        if not row:
            raise HTTPException(503, 'Posta ayarları bulunamadı')
        return row

    def stack_state(db):
        rows = db.execute(
            'SELECT service,desired,actual,last_error FROM mail_service_state').fetchall()
        return {row['service']: row for row in rows}

    def require_stack(db):
        row = stack_state(db).get('stack')
        if not row or not row['desired']:
            raise HTTPException(503, 'Posta yığını kapalı; önce yönetici etkinleştirmeli')

    def remote_status():
        try:
            payload = helper('status', {})
        except Exception:  # noqa: BLE001 - status is best effort
            return None
        return payload if isinstance(payload, dict) else None

    def spam_active(remote):
        """Actual systemd state; ``None`` when the helper reports nothing."""
        if not isinstance(remote, dict):
            return None
        spam = remote.get('spam')
        if not isinstance(spam, dict) or 'active' not in spam:
            return None
        return bool(spam.get('active'))

    def mail_row(db, hostname):
        return db.execute('SELECT * FROM mail_domains WHERE domain=%s',
                          (str(hostname),)).fetchone()

    def mailbox_rows(db, mail_domain_id):
        if not mail_domain_id:
            return []
        return db.execute(
            'SELECT id,domain_id,local_part,quota_mb,active,created_at,last_login_at'
            ' FROM mailboxes WHERE domain_id=%s ORDER BY local_part',
            (mail_domain_id,)).fetchall()

    def alias_rows(db, mail_domain_id):
        if not mail_domain_id:
            return []
        return db.execute(
            'SELECT id,domain_id,source_local,destination,active'
            ' FROM mail_aliases WHERE domain_id=%s ORDER BY source_local,destination',
            (mail_domain_id,)).fetchall()

    def mailbox_limits(row, used):
        maximum = _limit_int(row_limits(row), 'max_mailboxes')
        return {'max_mailboxes': maximum, 'used': used,
                'remaining': max(0, maximum - used),
                'can_add': used < maximum}

    def find_mailbox(db, mail_domain_id, mailbox_id):
        row = db.execute(
            'SELECT id,domain_id,local_part,quota_mb,active,created_at,last_login_at'
            ' FROM mailboxes WHERE id=%s AND domain_id=%s',
            (mailbox_id, mail_domain_id)).fetchone()
        if not row:
            raise HTTPException(404, 'Posta kutusu bulunamadı')
        return row

    def find_alias(db, mail_domain_id, alias_id):
        row = db.execute(
            'SELECT id,domain_id,source_local,destination,active FROM mail_aliases'
            ' WHERE id=%s AND domain_id=%s', (alias_id, mail_domain_id)).fetchone()
        if not row:
            raise HTTPException(404, 'Takma ad bulunamadı')
        return row

    def active_mail(db, row):
        mail = mail_row(db, str(row['hostname']))
        if not mail or not mail['active']:
            raise HTTPException(409, 'Alan adı için posta etkin değil')
        return mail

    def forwarder_rows(db, mail_domain_id):
        return db.execute(
            'SELECT id,domain_id,source_local,destination,keep_copy,active,created_at'
            ' FROM mail_forwarders WHERE domain_id=%s'
            ' ORDER BY source_local,destination', (mail_domain_id,)).fetchall()

    def forwarders_payload(db, mail_domain_id, hostname):
        grouped = {}
        for item in forwarder_rows(db, mail_domain_id):
            entry = grouped.setdefault(item['source_local'], {
                'source_local': item['source_local'],
                'address': item['source_local'] + '@' + str(hostname),
                'destinations': [], 'ids': [], 'active': True,
                'keep_copy': bool(item['keep_copy']), 'created_at': None})
            entry['destinations'].append(item['destination'])
            entry['ids'].append(item['id'])
            entry['active'] = entry['active'] and bool(item['active'])
            entry['keep_copy'] = entry['keep_copy'] or bool(item['keep_copy'])
            entry['created_at'] = entry['created_at'] or _iso(item['created_at'])
        return list(grouped.values())

    def autoresponder_payload(item, hostname):
        if not item:
            return None
        return {
            'id': item['id'],
            'mailbox_id': item['mailbox_id'],
            'local_part': item['local_part'],
            'email': item['local_part'] + '@' + str(hostname),
            'enabled': bool(item['enabled']),
            'subject': item['subject'],
            'body': item['body'],
            'starts_at': _iso(item['starts_at']),
            'ends_at': _iso(item['ends_at']),
            'interval_days': item['interval_days'],
            'updated_at': _iso(item['updated_at']),
        }

    def autoresponder_row(db, mailbox_id):
        return db.execute(
            'SELECT a.id,a.mailbox_id,a.enabled,a.subject,a.body,a.starts_at,'
            ' a.ends_at,a.interval_days,a.updated_at,m.local_part'
            ' FROM mail_autoresponders a JOIN mailboxes m ON m.id=a.mailbox_id'
            ' WHERE a.mailbox_id=%s', (mailbox_id,)).fetchone()

    def webmail_row(db):
        row = db.execute('SELECT * FROM mail_webmail_settings WHERE id').fetchone()
        return row

    def spam_row(db):
        return db.execute('SELECT * FROM mail_spam_settings WHERE id').fetchone()

    def audit(db, event, user, mail_domain_id, detail):
        if event not in (
                'domain-create', 'domain-update', 'mailbox-create',
                'mailbox-update', 'mailbox-password', 'mailbox-delete',
                'alias-create', 'alias-update', 'alias-delete',
                'forwarder-create', 'forwarder-update', 'forwarder-delete',
                'autoresponder-update', 'autoresponder-delete',
                'webmail-update', 'spam-update', 'dkim-rotate', 'quota'):
            raise RuntimeError('unknown mail audit event')
        actor = None if user.get('legacy') else user.get('id')
        db.execute(
            'INSERT INTO mail_events(event,domain_id,actor_id,detail)'
            ' VALUES(%s,%s,%s,%s::jsonb)',
            (event, mail_domain_id, actor, json.dumps(detail)))

    def used_map(remote):
        values = (remote or {}).get('mailboxes')
        return values if isinstance(values, dict) else {}

    def mailbox_payload(item, hostname, remote):
        email = item['local_part'] + '@' + str(hostname)
        raw = (used_map(remote).get(email) or {}).get('used_mb')
        used = int(raw) if isinstance(raw, (int, float)) else None
        quota = int(item['quota_mb'])
        percent = None
        if used is not None and quota > 0:
            percent = max(0, min(100, round(used * 100 / quota)))
        return {
            'id': item['id'],
            'local_part': item['local_part'],
            'email': email,
            'quota_mb': quota,
            'used_mb': used,
            'percent': percent,
            'active': item['active'],
            'created_at': _iso(item['created_at']),
            'last_login_at': _iso(item['last_login_at']),
        }

    def stack_payload(states, remote):
        remote_services = (remote or {}).get('services')
        remote_services = remote_services if isinstance(remote_services, dict) else {}
        resolved = {}
        for name in SUBSERVICES:
            local = states.get(name)
            actual = local['actual'] if local else 'unknown'
            item = remote_services.get(name)
            if isinstance(item, dict) and item.get('actual') in ACTUALS:
                actual = item['actual']
            resolved[name] = actual
        stack_row = states.get('stack')
        desired = bool(stack_row and stack_row['desired'])
        healthy = bool(desired and all(value == 'active'
                                       for value in resolved.values()))
        if not desired:
            detail = 'Posta yığını kapalı'
        elif healthy:
            detail = 'Tüm servisler etkin'
        else:
            detail = 'Bazı servisler etkin değil'
        return {'desired': desired, 'actual': stack_row['actual'] if stack_row else 'unknown',
                'healthy': healthy, 'detail': detail, 'services': resolved}

    def status_payload(db, row, remote=None):
        remote = remote if remote is not None else remote_status()
        settings = settings_row(db)
        hostname = str(row['hostname'])
        mail = mail_row(db, hostname)
        selector = mail['dkim_selector'] if mail else DEFAULT_SELECTOR
        mail_id = mail['id'] if mail else None
        boxes = mailbox_rows(db, mail_id)
        aliases = alias_rows(db, mail_id)
        boxes_out = [mailbox_payload(item, hostname, remote) for item in boxes]
        used_values = [item['used_mb'] for item in boxes_out
                       if item['used_mb'] is not None]
        dkim = ((remote or {}).get('dkim') or {}).get(hostname) or {}
        public_key = dkim.get('public_key') or dkim.get('p')
        mail_hostname = settings['hostname'] or ('mail.' + hostname)
        used = subscription_mailbox_count(db, row['subscription_id'])
        mode = settings['mode']
        return {
            'domain': {
                'id': str(row['id']),
                'subscription_id': str(row['subscription_id']),
                'hostname': hostname,
                'kind': row['kind'],
                'site_id': row['site_id'],
                'subscription_status': row['subscription_status'],
                'hosting_kind': row['hosting_kind'],
                'plan_key': row['plan_key'],
                'mail_enabled': bool(row['mail_enabled']),
            },
            'enabled': bool(mail and mail['active']),
            'mail_domain': ({
                'id': mail['id'],
                'active': mail['active'],
                'selector': mail['dkim_selector'],
                'created_at': _iso(mail['created_at']),
            } if mail else None),
            'mail_hostname': mail_hostname,
            'catchall': catchall_payload(mail, boxes, hostname),
            'client': client_settings(client_host(mail, mail_hostname)),
            'mode': mode,
            'counts': {
                'mailboxes': len(boxes),
                'active_mailboxes': sum(1 for item in boxes if item['active']),
                'aliases': len(aliases),
                'active_aliases': sum(1 for item in aliases if item['active']),
                'forwarders': (db.execute(
                    'SELECT count(DISTINCT source_local)::int AS n FROM mail_forwarders'
                    ' WHERE domain_id=%s', (mail_id,)).fetchone()['n']
                    if mail_id else 0),
                'autoresponders': (db.execute(
                    'SELECT count(*)::int AS n FROM mail_autoresponders'
                    ' WHERE domain_id=%s AND enabled', (mail_id,)).fetchone()['n']
                    if mail_id else 0),
            },
            'quota': {
                'allocated_mb': sum(int(item['quota_mb']) for item in boxes),
                'used_mb': sum(used_values) if used_values else None,
                'mailboxes': len(boxes),
            },
            'limits': mailbox_limits(row, used),
            'mailboxes': boxes_out,
            'aliases': [{
                'id': item['id'],
                'source_local': item['source_local'],
                'address': item['source_local'] + '@' + hostname,
                'destination': item['destination'],
                'active': item['active'],
            } for item in aliases],
            'dkim': {
                'selector': selector,
                'dns_name': selector + '._domainkey.' + hostname,
                'present': bool(public_key),
                'public_key': public_key,
                'record': ('v=DKIM1; k=rsa; p=' + str(public_key))
                if public_key else None,
            },
            'dns': {
                'records': dns_record_set(hostname, selector, mail_hostname,
                                          public_key),
                'guidance': guidance(mode),
            },
            'stack': stack_payload(stack_state(db), remote),
            'helper': {'available': remote is not None},
            'webmail': {
                'enabled': bool(webmail_row(db) and webmail_row(db)['enabled']),
                'url': 'https://webmail.' + hostname,
                'remote': (remote or {}).get('webmail'),
            },
            'spam': {
                'enabled': bool(spam_row(db) and spam_row(db)['enabled']
                                and spam_active(remote) is not False),
                'global_enabled': bool(spam_row(db) and spam_row(db)['enabled']),
                'active': spam_active(remote),
                'remote': (remote or {}).get('spam'),
            },
            'capabilities': {'forwarder': True, 'autoresponder': True,
                             'create_dns': False, 'webmail': True,
                             'spam': True, 'dkim_rotation': True,
                             'quota_report': True, 'catchall': True,
                             'pop3': True, 'spam_folder': True},
        }

    def payload_for(db, row, user, remote=None):
        data = status_payload(db, row, remote)
        data['permissions'] = {
            'manage': user['role'] != 'customer',
            'reset_password': can_reset(user, row),
        }
        return data

    # --------------------------------------------------------------------- read
    @app.get('/domains/{domain_id}/mail')
    def domain_mail(domain_id: str, user=Depends(authenticate)):
        with connect() as db:
            row = load_domain(db, user, domain_id)
            return payload_for(db, row, user)

    @app.get('/domains/{domain_id}/mail/capabilities')
    def domain_mail_capabilities(domain_id: str, user=Depends(authenticate)):
        with connect() as db:
            row = load_domain(db, user, domain_id)
            try:
                host = client_host(mail_row(db, row['hostname']),
                                   settings_row(db)['hostname'])
            except HTTPException:
                host = None
        return {'forwarder': True, 'autoresponder': True, 'create_dns': False,
                'webmail': True, 'spam': True, 'dkim_rotation': True,
                'quota_report': True, 'catchall': True, 'pop3': True,
                'spam_folder': True,
                'client': client_settings(
                    str(host) if host else 'mail.' + str(row['hostname'])),
                'detail': 'Yönlendirme, otomatik yanıt, webmail, spam ve DKIM '
                          'rotasyonu etkin; otomatik DNS yalnızca Cloudflare '
                          'aracı ile --confirm altında yapılır.'}

    # ------------------------------------------------------------- enable/disable
    def enable_mail(row, user):
        """Activate mail for a loaded domain row (idempotent); returns True if changed."""
        require_active(row)
        ensure_mail_kind(row)
        hostname = str(row['hostname'])
        with connect() as db:
            existing = mail_row(db, hostname)
            if existing and existing['active'] and row['mail_enabled']:
                return False
            require_stack(db)
        selector = existing['dkim_selector'] if existing else DEFAULT_SELECTOR
        call('domain-apply', {'domain': hostname, 'dkim_selector': selector,
                              'active': True})
        with connect() as db:
            try:
                inserted = db.execute(
                    'INSERT INTO mail_domains(site_id,domain,active,dkim_selector)'
                    ' VALUES(%s,%s,true,%s)'
                    ' ON CONFLICT (domain) DO UPDATE SET active=true,'
                    ' site_id=COALESCE(EXCLUDED.site_id,mail_domains.site_id)'
                    ' RETURNING id',
                    (row['site_id'], hostname, selector)).fetchone()
                mail_id = inserted['id']
                event = 'domain-update' if existing else 'domain-create'
            except Exception:  # noqa: BLE001 - compensate the helper call
                if not existing:
                    # Stop serving it, but never destroy: domain-delete would
                    # erase mail if a parallel request did get its row.
                    try:
                        call('domain-apply', {'domain': hostname,
                                              'dkim_selector': selector,
                                              'active': False})
                    except HTTPException:
                        pass
                raise HTTPException(503, 'Posta alan adı kaydı yazılamadı') from None
            db.execute('UPDATE domains SET mail_enabled=true,updated_at=now()'
                       ' WHERE id=%s', (str(row['id']),))
            audit(db, event, user, mail_id,
                  {'domain': hostname, 'action': 'enable'})
        log.info('mail_domain.enable user=%s domain=%s', user.get('id'), hostname)
        return True

    def after_enable(domain_id):
        """Best effort: mail records into the builtin zone, webmail vhost/cert."""
        result = {}
        bootstrap = getattr(app.state, 'dns_bootstrap', None)
        if bootstrap is not None:
            result['dns'] = bootstrap(domain_id)
        try:
            with connect() as db:
                webmail = webmail_row(db)
            if webmail and webmail['enabled']:
                call('webmail-apply', {}, timeout=600)
                result['webmail'] = 'applied'
        except Exception:  # noqa: BLE001 - webmail must not fail mail enable
            result['webmail'] = 'failed'
        sync_names(result)
        return result

    def sync_names(result):
        """Certificates of mail/imap/smtp/pop.<domain>: started, not awaited; the
        hourly job picks up what DNS does not answer yet."""
        try:
            call('names-apply', {'background': True})
            result['names'] = 'started'
        except HTTPException:
            result['names'] = 'failed'

    dkim_cache = {'at': 0.0, 'keys': {}}

    def mail_dns_values(hostname):
        """MX host, DKIM selector and public key for the DNS template."""
        with connect() as db:
            mail = mail_row(db, str(hostname))
            settings = db.execute('SELECT hostname FROM mail_hosting_settings'
                                  ' WHERE id').fetchone()
        if not mail or not mail['active']:
            return {}
        now = time.monotonic()
        if dkim_cache['at'] + 30 < now or str(hostname) not in dkim_cache['keys']:
            remote = remote_status() or {}
            dkim_cache['keys'] = remote.get('dkim') or {}
            dkim_cache['at'] = now
        remote = {'dkim': dkim_cache['keys']}
        dkim = (remote.get('dkim') or {}).get(str(hostname)) or {}
        return {'mail_host': (settings or {}).get('hostname'),
                'selector': mail['dkim_selector'],
                'public_key': dkim.get('public_key') or dkim.get('p')}

    def enable_mail_system(domain_id):
        """Domain-create hook: mail on by default (Plesk). Never raises."""
        system = {'role': 'superadmin', 'id': None, 'legacy': True}
        try:
            with connect() as db:
                row = load_domain(db, system, domain_id)
            if row['kind'] not in ('primary', 'addon'):
                return {'status': 'skipped', 'reason': 'kind'}
            enable_mail(row, system)
            return {'status': 'ok', **after_enable(domain_id)}
        except Exception as error:  # noqa: BLE001 - reported; the flag keeps the intent
            return {'status': 'failed',
                    'reason': str(getattr(error, 'detail', '') or 'error')[:200]}

    def destroy_mail(hostname):
        """Domain removed from the panel: mailboxes, maildirs, DKIM keys, maps,
        mail rows and the webmail vhost go too (no archive, by decision)."""
        with connect() as db:
            mail = mail_row(db, str(hostname))
        if not mail:
            return {'status': 'skipped', 'reason': 'no_mail_domain'}
        call('domain-delete', {'domain': str(hostname), 'purge': True}, timeout=300)
        with connect() as db:
            db.execute('DELETE FROM mail_domains WHERE id=%s', (mail['id'],))
            webmail = webmail_row(db)
        result = {'status': 'ok', 'mail_domain': str(hostname)}
        if webmail and webmail['enabled']:
            try:
                call('webmail-apply', {}, timeout=600)
                result['webmail'] = 'applied'
            except HTTPException:
                result['webmail'] = 'failed'
        sync_names(result)
        log.info('mail_domain.destroy domain=%s', hostname)
        return result

    app.state.mail_destroy = destroy_mail
    app.state.mail_dns_values = mail_dns_values
    app.state.mail_enable_system = enable_mail_system

    @app.post('/domains/{domain_id}/mail/enable')
    def enable_domain_mail(domain_id: str, body: EnableIn | None = None,
                           user=Depends(authenticate)):
        require_manage(user)
        if body and body.create_dns:
            raise HTTPException(
                501, 'DNS kayıtları otomatik oluşturulamıyor; değerleri kopyalayıp '
                     'DNS sağlayıcınıza ekleyin')
        with connect() as db:
            row = load_domain(db, user, domain_id)
        changed = enable_mail(row, user)
        extra = after_enable(domain_id) if changed else {}
        with connect() as db:
            data = payload_for(db, load_domain(db, user, domain_id), user)
        if extra:
            data['provisioning'] = extra
        return data

    @app.post('/domains/{domain_id}/mail/disable')
    def disable_domain_mail(domain_id: str, body: DisableIn,
                            user=Depends(authenticate)):
        require_manage(user)
        with connect() as db:
            row = load_domain(db, user, domain_id)
            require_active(row)
            hostname = str(row['hostname'])
            if body.confirm.strip().lower().rstrip('.') != hostname.lower():
                raise HTTPException(422, 'Onay metni alan adıyla birebir eşleşmeli')
            existing = mail_row(db, hostname)
            if existing and existing['active']:
                call('domain-apply', {'domain': hostname,
                                      'dkim_selector': existing['dkim_selector'],
                                      'active': False})
                db.execute('UPDATE mail_domains SET active=false WHERE id=%s',
                           (existing['id'],))
                audit(db, 'domain-update', user, existing['id'],
                      {'domain': hostname, 'action': 'disable'})
            if row['mail_enabled']:
                db.execute('UPDATE domains SET mail_enabled=false,updated_at=now()'
                           ' WHERE id=%s', (str(row['id']),))
            row = load_domain(db, user, domain_id)
        log.info('mail_domain.disable user=%s domain=%s',
                 user.get('id'), str(row['hostname']))
        with connect() as db:
            return payload_for(db, load_domain(db, user, domain_id), user)

    # ------------------------------------------------------------------ mailboxes
    @app.get('/domains/{domain_id}/mail/mailboxes')
    def list_domain_mailboxes(domain_id: str, user=Depends(authenticate)):
        with connect() as db:
            row = load_domain(db, user, domain_id)
            remote = remote_status()
            mail = mail_row(db, str(row['hostname']))
            boxes = [mailbox_payload(item, row['hostname'], remote)
                     for item in mailbox_rows(db, mail['id'] if mail else None)]
            used = subscription_mailbox_count(db, row['subscription_id'])
        return {'mailboxes': boxes, 'limits': mailbox_limits(row, used),
                'domain_id': str(row['id'])}

    @app.post('/domains/{domain_id}/mail/mailboxes', status_code=201)
    def create_domain_mailbox(domain_id: str, body: MailboxIn,
                              user=Depends(authenticate)):
        require_manage(user)
        local = normalize_local(body.local_part)
        quota = clamp_quota(body.quota_mb)
        plain = body.password or new_password()
        with connect() as db:
            row = load_domain(db, user, domain_id)
            require_active(row)
            require_stack(db)
            mail = mail_row(db, str(row['hostname']))
            if not mail or not mail['active']:
                raise HTTPException(409, 'Alan adı için posta etkin değil')
            if db.execute('SELECT 1 FROM mailboxes WHERE domain_id=%s AND local_part=%s',
                          (mail['id'], local)).fetchone():
                raise HTTPException(409, 'Posta kutusu zaten var')
            reserve_mailbox(db, row['subscription_id'])
            # Posta toplamı (max_mail_mb): the quota must fit the remaining pool.
            quota = resource_quota.mailbox_quota(
                db, row['subscription_id'], row_limits(row), quota,
                explicit='quota_mb' in body.model_fields_set)
            encoded = hash_or_503(plain)
            call('mailbox-set', {'domain': str(row['hostname']), 'local_part': local,
                                 'password_crypt': encoded, 'quota_mb': quota,
                                 'active': True})
            try:
                item = db.execute(
                    'INSERT INTO mailboxes(domain_id,local_part,password_crypt,quota_mb)'
                    ' VALUES(%s,%s,%s,%s)'
                    ' RETURNING id,domain_id,local_part,quota_mb,active,created_at,'
                    ' last_login_at',
                    (mail['id'], local, encoded, quota)).fetchone()
            except UniqueViolation:
                # Another request created this very mailbox: its maildir (and
                # any mail in it) is not ours to delete.
                raise HTTPException(409, 'Posta kutusu zaten var') from None
            audit(db, 'mailbox-create', user, mail['id'],
                  {'local_part': local, 'quota_mb': quota})
        log.info('mail_domain.mailbox.create user=%s domain=%s local=%s',
                 user.get('id'), str(row['hostname']), local)
        return {'mailbox': mailbox_payload(item, row['hostname'], None),
                'email': local + '@' + str(row['hostname']),
                'password': plain, 'one_time': True}

    @app.patch('/domains/{domain_id}/mail/mailboxes/{mailbox_id}')
    def patch_domain_mailbox(domain_id: str, mailbox_id: int, body: MailboxPatch,
                             user=Depends(authenticate)):
        require_manage(user)
        with connect() as db:
            row = load_domain(db, user, domain_id)
            require_active(row)
            mail = mail_row(db, str(row['hostname']))
            if not mail:
                raise HTTPException(404, 'Posta kutusu bulunamadı')
            item = find_mailbox(db, mail['id'], mailbox_id)
            require_stack(db)
            quota = item['quota_mb'] if body.quota_mb is None else clamp_quota(body.quota_mb)
            if body.quota_mb is not None:
                quota = resource_quota.mailbox_quota(
                    db, row['subscription_id'], row_limits(row), quota,
                    mailbox_id=item['id'], current=item['quota_mb'])
            active = item['active'] if body.active is None else bool(body.active)
            if (quota, active) != (item['quota_mb'], item['active']):
                stored = db.execute('SELECT password_crypt FROM mailboxes WHERE id=%s',
                                    (item['id'],)).fetchone()
                call('mailbox-set', {'domain': str(row['hostname']),
                                     'local_part': item['local_part'],
                                     'password_crypt': stored['password_crypt'],
                                     'quota_mb': quota, 'active': active})
                db.execute('UPDATE mailboxes SET quota_mb=%s,active=%s WHERE id=%s',
                           (quota, active, item['id']))
                audit(db, 'mailbox-update', user, mail['id'],
                      {'local_part': item['local_part'], 'quota_mb': quota,
                       'active': active})
            item = find_mailbox(db, mail['id'], mailbox_id)
        return {'mailbox': mailbox_payload(item, row['hostname'], None)}

    @app.post('/domains/{domain_id}/mail/mailboxes/{mailbox_id}/password')
    def reset_domain_mailbox_password(domain_id: str, mailbox_id: int,
                                      body: PasswordIn,
                                      user=Depends(authenticate)):
        plain = body.password or new_password()
        with connect() as db:
            row = load_domain(db, user, domain_id)
            if not can_reset(user, row):
                raise HTTPException(403, 'Bu posta kutusunun parolasını değiştiremezsiniz')
            require_active(row)
            mail = mail_row(db, str(row['hostname']))
            if not mail:
                raise HTTPException(404, 'Posta kutusu bulunamadı')
            item = find_mailbox(db, mail['id'], mailbox_id)
            require_stack(db)
            encoded = hash_or_503(plain)
            call('mailbox-set', {'domain': str(row['hostname']),
                                 'local_part': item['local_part'],
                                 'password_crypt': encoded,
                                 'quota_mb': item['quota_mb'],
                                 'active': item['active']})
            db.execute('UPDATE mailboxes SET password_crypt=%s WHERE id=%s',
                       (encoded, item['id']))
            audit(db, 'mailbox-password', user, mail['id'],
                  {'local_part': item['local_part']})
        log.info('mail_domain.mailbox.password user=%s mailbox=%s',
                 user.get('id'), item['id'])
        return {'id': item['id'],
                'email': item['local_part'] + '@' + str(row['hostname']),
                'password': plain, 'one_time': True}

    @app.delete('/domains/{domain_id}/mail/mailboxes/{mailbox_id}')
    def delete_domain_mailbox(domain_id: str, mailbox_id: int, body: ConfirmIn,
                              user=Depends(authenticate)):
        require_manage(user)
        with connect() as db:
            row = load_domain(db, user, domain_id)
            require_active(row)
            mail = mail_row(db, str(row['hostname']))
            if not mail:
                raise HTTPException(404, 'Posta kutusu bulunamadı')
            item = find_mailbox(db, mail['id'], mailbox_id)
            if body.confirm.strip().lower() != item['local_part']:
                raise HTTPException(422, 'Onay metni yerel bölümle birebir eşleşmeli')
            require_stack(db)
            # Rows first (uncommitted): the helper destroys the mail for good,
            # so nothing may fail after it; its failure rolls the rows back.
            db.execute('DELETE FROM mailboxes WHERE id=%s', (item['id'],))
            audit(db, 'mailbox-delete', user, mail['id'],
                  {'local_part': item['local_part']})
            call('mailbox-delete', {'domain': str(row['hostname']),
                                    'local_part': item['local_part']})
        return {'status': 'deleted'}

    # -------------------------------------------------------------------- aliases
    @app.get('/domains/{domain_id}/mail/aliases')
    def list_domain_aliases(domain_id: str, user=Depends(authenticate)):
        with connect() as db:
            row = load_domain(db, user, domain_id)
            mail = mail_row(db, str(row['hostname']))
            aliases = [{
                'id': item['id'],
                'source_local': item['source_local'],
                'address': item['source_local'] + '@' + str(row['hostname']),
                'destination': item['destination'],
                'active': item['active'],
            } for item in alias_rows(db, mail['id'] if mail else None)]
        return {'aliases': aliases, 'domain_id': str(row['id'])}

    @app.post('/domains/{domain_id}/mail/aliases', status_code=201)
    def create_domain_alias(domain_id: str, body: AliasIn,
                            user=Depends(authenticate)):
        require_manage(user)
        source = normalize_local(body.source_local)
        destination = normalize_destination(body.destination)
        with connect() as db:
            row = load_domain(db, user, domain_id)
            require_active(row)
            mail = mail_row(db, str(row['hostname']))
            if not mail or not mail['active']:
                raise HTTPException(409, 'Alan adı için posta etkin değil')
            require_stack(db)
            address = source + '@' + str(row['hostname'])
            if destination == address:
                raise HTTPException(422, 'Hedef kaynak adresle aynı olamaz')
            if forward_loop(forward_graph(db), address, [destination]):
                raise HTTPException(422, 'Takma ad döngüsü tespit edildi')
            try:
                item = db.execute(
                    'INSERT INTO mail_aliases(domain_id,source_local,destination,active)'
                    ' VALUES(%s,%s,%s,%s)'
                    ' RETURNING id,domain_id,source_local,destination,active',
                    (mail['id'], source, destination, bool(body.active))).fetchone()
            except UniqueViolation:
                raise HTTPException(409, 'Takma ad zaten var') from None
            # The helper reads PostgreSQL on its own connection, so the row must
            # be visible before sync-maps. Compensate if the sync fails.
            db.commit()
            try:
                call('sync-maps', {})
            except HTTPException:
                db.execute('DELETE FROM mail_aliases WHERE id=%s', (item['id'],))
                db.commit()
                raise
            audit(db, 'alias-create', user, mail['id'],
                  {'source_local': source, 'destination': destination})
            db.commit()
        return {'alias': {
            'id': item['id'], 'source_local': item['source_local'],
            'address': item['source_local'] + '@' + str(row['hostname']),
            'destination': item['destination'], 'active': item['active'],
        }}

    def remove_alias(domain_id, alias_id, confirm, user):
        require_manage(user)
        with connect() as db:
            row = load_domain(db, user, domain_id)
            require_active(row)
            mail = mail_row(db, str(row['hostname']))
            if not mail:
                raise HTTPException(404, 'Takma ad bulunamadı')
            item = find_alias(db, mail['id'], alias_id)
            if confirm.strip().lower() != item['source_local']:
                raise HTTPException(422, 'Onay metni kaynak adla birebir eşleşmeli')
            require_stack(db)
            db.execute('DELETE FROM mail_aliases WHERE id=%s', (item['id'],))
            # Same visibility rule as create: commit, then sync. A failed sync
            # restores the row so the caller sees an honest 503, not a half write.
            db.commit()
            try:
                call('sync-maps', {})
            except HTTPException:
                db.execute(
                    'INSERT INTO mail_aliases(id,domain_id,source_local,destination,active)'
                    ' VALUES(%s,%s,%s,%s,%s)',
                    (item['id'], item['domain_id'], item['source_local'],
                     item['destination'], item['active']))
                db.commit()
                raise
            audit(db, 'alias-delete', user, mail['id'],
                  {'source_local': item['source_local']})
            db.commit()
        return {'status': 'deleted'}

    @app.delete('/domains/{domain_id}/mail/aliases/{alias_id}')
    def delete_domain_alias(domain_id: str, alias_id: int, body: ConfirmIn,
                            user=Depends(authenticate)):
        return remove_alias(domain_id, alias_id, body.confirm, user)

    @app.delete('/domains/{domain_id}/mail/aliases')
    def delete_domain_alias_by_body(domain_id: str, body: AliasDeleteIn,
                                    user=Depends(authenticate)):
        return remove_alias(domain_id, body.id, body.confirm, user)

    # ------------------------------------------------------------------ catch-all
    # Unknown local parts of the domain go to one mailbox of the same domain.
    # Explicit mailboxes, aliases and forwarders keep winning (helper map).
    # Same role rules as aliases: customers read, staff/owning reseller write.
    def catchall_out(db, row, mail, user):
        boxes = mailbox_rows(db, mail['id'] if mail else None)
        data = catchall_payload(mail, boxes, str(row['hostname']))
        data['domain_id'] = str(row['id'])
        data['mailboxes'] = [{
            'id': item['id'],
            'email': item['local_part'] + '@' + str(row['hostname']),
            'active': item['active'],
        } for item in boxes]
        data['permissions'] = {'manage': user['role'] != 'customer'}
        return data

    @app.get('/domains/{domain_id}/mail/catchall')
    def get_domain_catchall(domain_id: str, user=Depends(authenticate)):
        with connect() as db:
            row = load_domain(db, user, domain_id)
            mail = mail_row(db, str(row['hostname']))
            return catchall_out(db, row, mail, user)

    @app.put('/domains/{domain_id}/mail/catchall')
    def set_domain_catchall(domain_id: str, body: CatchallIn,
                            user=Depends(authenticate)):
        require_manage(user)
        with connect() as db:
            row = load_domain(db, user, domain_id)
            require_active(row)
            mail = active_mail(db, row)
            require_stack(db)
            target = None
            if body.mailbox_id is not None:
                # 404 for another domain's id: never route across domains.
                target = find_mailbox(db, mail['id'], body.mailbox_id)
                if not target['active']:
                    raise HTTPException(
                        422, 'Tümünü yakala hedefi etkin bir posta kutusu olmalı')
            previous = mail.get('catchall_mailbox_id')
            new_id = target['id'] if target else None
            if previous != new_id:
                db.execute('UPDATE mail_domains SET catchall_mailbox_id=%s'
                           ' WHERE id=%s', (new_id, mail['id']))
                # The helper reads PostgreSQL on its own connection (aliases).
                db.commit()
                try:
                    call('sync-maps', {})
                except HTTPException:
                    db.execute('UPDATE mail_domains SET catchall_mailbox_id=%s'
                               ' WHERE id=%s', (previous, mail['id']))
                    db.commit()
                    raise
                audit(db, 'domain-update', user, mail['id'], {
                    'action': 'catchall',
                    'catchall': (target['local_part'] if target else None)})
                db.commit()
            mail = mail_row(db, str(row['hostname']))
            return catchall_out(db, row, mail, user)

    # ----------------------------------------------------------------- forwarders
    def create_forwarder(domain_id, body, user):
        require_manage(user)
        with connect() as db:
            row = load_domain(db, user, domain_id)
            require_active(row)
            mail = active_mail(db, row)
            require_stack(db)
            hostname = str(row['hostname'])
            source = normalize_local(body.source_local)
            destinations = normalize_destinations(
                body.destinations, hostname, source)
            graph = forward_graph(db)
            if forward_loop(graph, source + '@' + hostname, destinations):
                raise HTTPException(422, 'Yönlendirme döngüsü tespit edildi')
            keep_copy = bool(body.keep_copy)
            if keep_copy and not db.execute(
                    'SELECT 1 FROM mailboxes WHERE domain_id=%s AND local_part=%s',
                    (mail['id'], source)).fetchone():
                raise HTTPException(
                    422, 'Kopya tutmak için kaynakta bir posta kutusu olmalı')
            previous = db.execute(
                'SELECT id,source_local,destination,keep_copy,active'
                ' FROM mail_forwarders WHERE domain_id=%s AND source_local=%s',
                (mail['id'], source)).fetchall()
            inserted = []
            try:
                for destination in destinations:
                    item = db.execute(
                        'INSERT INTO mail_forwarders'
                        '(domain_id,source_local,destination,keep_copy,active)'
                        ' VALUES(%s,%s,%s,%s,%s)'
                        ' ON CONFLICT (domain_id,source_local,destination)'
                        ' DO UPDATE SET keep_copy=EXCLUDED.keep_copy,'
                        ' active=EXCLUDED.active RETURNING id',
                        (mail['id'], source, destination, keep_copy,
                         bool(body.active))).fetchone()
                    inserted.append(item['id'])
                db.commit()
                try:
                    call('forwarder-apply', {
                        'domain': hostname, 'source_local': source,
                        'destinations': destinations, 'active': bool(body.active),
                        'keep_copy': keep_copy})
                except HTTPException:
                    db.execute('DELETE FROM mail_forwarders WHERE domain_id=%s'
                               ' AND source_local=%s', (mail['id'], source))
                    for row_prev in previous:
                        db.execute(
                            'INSERT INTO mail_forwarders'
                            '(id,domain_id,source_local,destination,keep_copy,active)'
                            ' VALUES(%s,%s,%s,%s,%s,%s)',
                            (row_prev['id'], mail['id'], row_prev['source_local'],
                             row_prev['destination'], row_prev['keep_copy'],
                             row_prev['active']))
                    db.commit()
                    raise
                audit(db, 'forwarder-create', user, mail['id'],
                      {'source_local': source, 'destinations': destinations,
                       'keep_copy': keep_copy, 'active': bool(body.active)})
                db.commit()
            except HTTPException:
                raise
            except Exception:  # noqa: BLE001 - row write is infrastructure
                raise HTTPException(503, 'Yönlendirme kaydı yazılamadı') from None
            created = [item for item in forwarders_payload(
                db, mail['id'], hostname) if item['source_local'] == source]
        log.info('mail_domain.forwarder.create user=%s domain=%s source=%s',
                 user.get('id'), hostname, source)
        return {'forwarder': created[0] if created else None}

    @app.get('/domains/{domain_id}/mail/forwarders')
    def list_domain_forwarders(domain_id: str, user=Depends(authenticate)):
        with connect() as db:
            row = load_domain(db, user, domain_id)
            mail = mail_row(db, str(row['hostname']))
            items = (forwarders_payload(db, mail['id'], row['hostname'])
                     if mail else [])
        return {'forwarders': items, 'domain_id': str(row['id'])}

    @app.post('/domains/{domain_id}/mail/forwarders', status_code=201)
    def create_domain_forwarder(domain_id: str, body: ForwarderIn,
                                user=Depends(authenticate)):
        return create_forwarder(domain_id, body, user)

    @app.patch('/domains/{domain_id}/mail/forwarders/{forwarder_id}')
    def patch_domain_forwarder(domain_id: str, forwarder_id: int,
                               body: ForwarderPatch,
                               user=Depends(authenticate)):
        require_manage(user)
        with connect() as db:
            row = load_domain(db, user, domain_id)
            require_active(row)
            mail = active_mail(db, row)
            require_stack(db)
            item = db.execute(
                'SELECT id,source_local FROM mail_forwarders'
                ' WHERE id=%s AND domain_id=%s',
                (forwarder_id, mail['id'])).fetchone()
            if not item:
                raise HTTPException(404, 'Yönlendirme bulunamadı')
            if body.active:
                destinations = [entry['destination'] for entry in forwarder_rows(db, mail['id'])
                                if entry['source_local'] == item['source_local']]
                address = item['source_local'] + '@' + str(row['hostname'])
                if forward_loop(forward_graph(db), address, destinations):
                    raise HTTPException(422, 'Yönlendirme döngüsü tespit edildi')
            db.execute('UPDATE mail_forwarders SET active=%s'
                       ' WHERE domain_id=%s AND source_local=%s',
                       (bool(body.active), mail['id'], item['source_local']))
            db.commit()
            try:
                call('sync-maps', {})
            except HTTPException:
                db.execute('UPDATE mail_forwarders SET active=%s'
                           ' WHERE domain_id=%s AND source_local=%s',
                           (not bool(body.active), mail['id'],
                            item['source_local']))
                db.commit()
                raise
            audit(db, 'forwarder-update', user, mail['id'],
                  {'source_local': item['source_local'],
                   'active': bool(body.active)})
            db.commit()
        return {'status': 'ok', 'active': bool(body.active)}

    @app.delete('/domains/{domain_id}/mail/forwarders/{forwarder_id}')
    def delete_domain_forwarder(domain_id: str, forwarder_id: int,
                                body: ConfirmIn, user=Depends(authenticate)):
        require_manage(user)
        with connect() as db:
            row = load_domain(db, user, domain_id)
            require_active(row)
            mail = active_mail(db, row)
            item = db.execute(
                'SELECT id,source_local,destination,keep_copy,active'
                ' FROM mail_forwarders WHERE id=%s AND domain_id=%s',
                (forwarder_id, mail['id'])).fetchone()
            if not item:
                raise HTTPException(404, 'Yönlendirme bulunamadı')
            if body.confirm.strip().lower() != item['source_local']:
                raise HTTPException(
                    422, 'Onay metni kaynak yerel bölümle birebir eşleşmeli')
            require_stack(db)
            rows = db.execute(
                'SELECT id,source_local,destination,keep_copy,active'
                ' FROM mail_forwarders WHERE domain_id=%s AND source_local=%s',
                (mail['id'], item['source_local'])).fetchall()
            db.execute('DELETE FROM mail_forwarders WHERE domain_id=%s'
                       ' AND source_local=%s',
                       (mail['id'], item['source_local']))
            db.commit()
            try:
                call('sync-maps', {})
            except HTTPException:
                for previous in rows:
                    db.execute(
                        'INSERT INTO mail_forwarders'
                        '(id,domain_id,source_local,destination,keep_copy,active)'
                        ' VALUES(%s,%s,%s,%s,%s,%s)',
                        (previous['id'], mail['id'], previous['source_local'],
                         previous['destination'], previous['keep_copy'],
                         previous['active']))
                db.commit()
                raise
            audit(db, 'forwarder-delete', user, mail['id'],
                  {'source_local': item['source_local']})
            db.commit()
        return {'status': 'deleted'}

    # -------------------------------------------------------------- autoresponders
    def set_autoresponder(domain_id, mailbox_id, body, user):
        require_manage(user)
        starts = parse_iso(body.starts_at, 'Başlangıç')
        ends = parse_iso(body.ends_at, 'Bitiş')
        if ends and starts and ends <= starts:
            raise HTTPException(422, 'Bitiş tarihi başlangıçtan sonra olmalı')
        if re.search(r'[\r\n]', body.subject):
            raise HTTPException(422, 'Konu satır sonu içeremez')
        with connect() as db:
            row = load_domain(db, user, domain_id)
            require_active(row)
            mail = active_mail(db, row)
            item = find_mailbox(db, mail['id'], mailbox_id)
            if not item['active']:
                raise HTTPException(409, 'Posta kutusu kapalı')
            require_stack(db)
            hostname = str(row['hostname'])
            previous = autoresponder_row(db, mailbox_id)
            db.execute(
                'INSERT INTO mail_autoresponders'
                '(domain_id,mailbox_id,enabled,subject,body,starts_at,ends_at,'
                ' interval_days,updated_at)'
                ' VALUES(%s,%s,%s,%s,%s,%s,%s,%s,now())'
                ' ON CONFLICT (mailbox_id) DO UPDATE SET'
                ' enabled=EXCLUDED.enabled,subject=EXCLUDED.subject,'
                ' body=EXCLUDED.body,starts_at=EXCLUDED.starts_at,'
                ' ends_at=EXCLUDED.ends_at,interval_days=EXCLUDED.interval_days,'
                ' updated_at=now()',
                (mail['id'], mailbox_id, bool(body.enabled), body.subject,
                 body.body, starts, ends, body.interval_days))
            db.commit()
            payload = {
                'domain': hostname, 'local_part': item['local_part'],
                'enabled': bool(body.enabled), 'subject': body.subject,
                'body': body.body, 'interval_days': body.interval_days,
                'starts_at': starts.isoformat() if starts else None,
                'ends_at': ends.isoformat() if ends else None,
            }
            try:
                verb = 'autoresponder-apply' if body.enabled else 'autoresponder-delete'
                call(verb, payload)
            except HTTPException:
                if previous:
                    db.execute(
                        'UPDATE mail_autoresponders SET enabled=%s,subject=%s,'
                        ' body=%s,starts_at=%s,ends_at=%s,interval_days=%s'
                        ' WHERE mailbox_id=%s',
                        (previous['enabled'], previous['subject'],
                         previous['body'], previous['starts_at'],
                         previous['ends_at'], previous['interval_days'],
                         mailbox_id))
                else:
                    db.execute('DELETE FROM mail_autoresponders WHERE mailbox_id=%s',
                               (mailbox_id,))
                db.commit()
                raise
            audit(db, 'autoresponder-update', user, mail['id'],
                  {'local_part': item['local_part'],
                   'enabled': bool(body.enabled)})
            db.commit()
            saved = autoresponder_row(db, mailbox_id)
        return {'autoresponder': autoresponder_payload(saved, hostname)}

    @app.get('/domains/{domain_id}/mail/autoresponders')
    def list_domain_autoresponders(domain_id: str, user=Depends(authenticate)):
        with connect() as db:
            row = load_domain(db, user, domain_id)
            mail = mail_row(db, str(row['hostname']))
            rows = db.execute(
                'SELECT a.id,a.mailbox_id,a.enabled,a.subject,a.body,a.starts_at,'
                ' a.ends_at,a.interval_days,a.updated_at,m.local_part'
                ' FROM mail_autoresponders a JOIN mailboxes m ON m.id=a.mailbox_id'
                ' WHERE a.domain_id=%s ORDER BY m.local_part',
                (mail['id'],)).fetchall() if mail else []
            items = [autoresponder_payload(item, row['hostname'])
                     for item in rows]
        return {'autoresponders': items, 'domain_id': str(row['id'])}

    @app.get('/domains/{domain_id}/mail/mailboxes/{mailbox_id}/autoresponder')
    def get_domain_autoresponder(domain_id: str, mailbox_id: int,
                                 user=Depends(authenticate)):
        with connect() as db:
            row = load_domain(db, user, domain_id)
            mail = mail_row(db, str(row['hostname']))
            if not mail:
                raise HTTPException(404, 'Posta kutusu bulunamadı')
            find_mailbox(db, mail['id'], mailbox_id)
            item = autoresponder_row(db, mailbox_id)
        return {'autoresponder': autoresponder_payload(item, row['hostname'])}

    @app.put('/domains/{domain_id}/mail/mailboxes/{mailbox_id}/autoresponder')
    def put_domain_autoresponder(domain_id: str, mailbox_id: int,
                                 body: AutoresponderIn,
                                 user=Depends(authenticate)):
        return set_autoresponder(domain_id, mailbox_id, body, user)

    @app.delete('/domains/{domain_id}/mail/mailboxes/{mailbox_id}/autoresponder')
    def delete_domain_autoresponder(domain_id: str, mailbox_id: int,
                                    body: ConfirmIn,
                                    user=Depends(authenticate)):
        require_manage(user)
        with connect() as db:
            row = load_domain(db, user, domain_id)
            require_active(row)
            mail = active_mail(db, row)
            item = find_mailbox(db, mail['id'], mailbox_id)
            if body.confirm.strip().lower() != item['local_part']:
                raise HTTPException(
                    422, 'Onay metni yerel bölümle birebir eşleşmeli')
            require_stack(db)
            call('autoresponder-delete', {'domain': str(row['hostname']),
                                          'local_part': item['local_part'],
                                          'enabled': False})
            db.execute('DELETE FROM mail_autoresponders WHERE mailbox_id=%s',
                       (mailbox_id,))
            audit(db, 'autoresponder-delete', user, mail['id'],
                  {'local_part': item['local_part']})
            db.commit()
        return {'status': 'deleted'}

    # --------------------------------------------------------------------- webmail
    # --------------------------------------------------- subscription summary
    def outgoing_limits(site_users):
        """Read-only view of cloudpanel-mail-limit's world-readable snapshot."""
        try:
            with open(MAIL_LIMIT_SNAPSHOT, 'rb') as handle:
                snap = json.loads(handle.read(65536).decode('utf-8'))
        except (OSError, ValueError):
            return {'available': False}
        if not isinstance(snap, dict):
            return {'available': False}
        quarantine = snap.get('quarantine') if isinstance(snap.get('quarantine'), dict) else {}
        held = {}
        for name in site_users:
            item = quarantine.get(name)
            if isinstance(item, dict) and isinstance(item.get('count'), int):
                held[name] = {'count': item['count'],
                              'oldest': int(item['oldest']) if isinstance(item.get('oldest'), (int, float)) else None}
        num = lambda key: snap.get(key) if isinstance(snap.get(key), int) else None  # noqa: E731
        return {'available': True, 'enabled': bool(snap.get('enabled')), 'ok': bool(snap.get('ok')),
                'per_hour': num('per_hour'), 'burst': num('burst'),
                'sasl_per_hour': num('sasl_per_hour'),
                'collected_at': num('collected_at'), 'quarantine': held}

    MAIL_LIMIT = '/usr/local/sbin/cloudpanel-mail-limit'
    SITE_USER_RE = re.compile(r'\Aks[0-9a-f]{18}\Z')

    def mail_limit(*args):
        runner = getattr(app.state, 'mail_limit_runner', None)
        if runner is not None:
            return runner(*args)
        import subprocess
        try:
            out = subprocess.run(['/usr/bin/sudo', '-n', MAIL_LIMIT, *args], capture_output=True,
                                 timeout=120, check=False,
                                 env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8'})
        except Exception:  # noqa: BLE001
            return None
        if out.returncode != 0:
            return None
        try:
            return json.loads(out.stdout.decode() or '{}')
        except ValueError:
            return {}

    def staff_subscription(db, user, subscription_id, admin_only=False):
        if user.get('legacy') or user['role'] not in (('superadmin',) if admin_only
                                                     else ('superadmin', 'reseller')):
            raise HTTPException(403, 'Yetki yok')
        if not UUID_RE.match(str(subscription_id)):
            raise HTTPException(404, 'Abonelik bulunamadı')
        where, params = scope(user)
        row = db.execute('SELECT sub.id,sub.mail_per_hour FROM subscriptions sub WHERE sub.id=%s'
                         " AND sub.status<>'deleted' AND (" + where + ')',
                         (str(subscription_id), *params)).fetchone()
        if not row:
            raise HTTPException(404, 'Abonelik bulunamadı')
        return row

    @app.put('/subscriptions/{subscription_id}/mail/limit')
    def set_mail_limit(subscription_id: str, body: MailLimitIn, request: Request,
                       user=Depends(authenticate)):
        """Per-subscription hourly limit for site scripts (null = server default)."""
        with connect() as db:
            staff_subscription(db, user, subscription_id, admin_only=True)
            db.execute('UPDATE subscriptions SET mail_per_hour=%s WHERE id=%s',
                       (body.per_hour, str(subscription_id)))
            safe_record(db, request, 'mail_limit_set', user=user,
                        meta={'subscription_id': str(subscription_id), 'per_hour': body.per_hour})
        result = mail_limit('apply')
        return {'per_hour': body.per_hour, 'applied': result is not None}

    @app.post('/subscriptions/{subscription_id}/mail/quarantine/{site_user}/{action}')
    def quarantine_action(subscription_id: str, site_user: str, action: str, request: Request,
                          user=Depends(authenticate)):
        """Release (back through the limit) or purge one site's quarantined mail."""
        if action not in ('release', 'purge') or not SITE_USER_RE.match(site_user):
            raise HTTPException(404, 'Bulunamadı')
        with connect() as db:
            staff_subscription(db, user, subscription_id)
            sites = db.execute('SELECT id FROM sites WHERE subscription_id=%s',
                               (str(subscription_id),)).fetchall()
            owned = {'ks' + str(r['id']).replace('-', '')[:18] for r in sites}
            if site_user not in owned:
                raise HTTPException(404, 'Bu abonelikte böyle bir site yok')
            safe_record(db, request, 'mail_quarantine_' + action, user=user,
                        meta={'subscription_id': str(subscription_id), 'site_user': site_user})
        result = mail_limit(action, '--user', site_user)
        if result is None:
            raise HTTPException(502, 'Posta sınırlayıcı yanıt vermedi')
        return {'status': action, 'count': int(result.get('count') or 0)}

    @app.get('/subscriptions/{subscription_id}/mail')
    def subscription_mail(subscription_id: str, user=Depends(authenticate)):
        """Plesk 'Posta' tab: every domain of the subscription with its mail
        state, mailboxes (usage, forwards) and the outgoing limit. One helper
        status call for the whole page."""
        if not UUID_RE.match(str(subscription_id)):
            raise HTTPException(404, 'Abonelik bulunamadı')
        where, params = scope(user)
        with connect() as db:
            sub = db.execute(
                'SELECT sub.id,sub.mail_per_hour FROM subscriptions sub WHERE sub.id=%s'
                " AND sub.status<>'deleted' AND (" + where + ')',
                (str(subscription_id), *params)).fetchone()
            if not sub:
                raise HTTPException(404, 'Abonelik bulunamadı')
            domains = db.execute(
                'SELECT d.id,d.hostname,d.kind,d.site_id,d.mail_enabled FROM domains d'
                " WHERE d.subscription_id=%s AND d.status<>'deleted'"
                " ORDER BY CASE d.kind WHEN 'primary' THEN 0 WHEN 'addon' THEN 1"
                " WHEN 'subdomain' THEN 2 ELSE 3 END,d.hostname",
                (str(subscription_id),)).fetchall()
            remote = remote_status()
            try:
                hosting = settings_row(db)
            except HTTPException:
                hosting = None
            web = webmail_row(db)
            public = bool(hosting and hosting.get('mode') == 'public')
            port = 443 if public else int(web['public_port']) if web else 8444
            out, site_users = [], []
            for d in domains:
                hostname = str(d['hostname'])
                if d['site_id'] and UUID_RE.match(str(d['site_id'])):
                    site_users.append('ks' + str(d['site_id']).replace('-', '')[:18])
                mail = mail_row(db, hostname) if d['kind'] != 'alias' else None
                boxes, forwards, webmail_on = [], {}, False
                if mail:
                    for f in forwarders_payload(db, mail['id'], hostname):
                        forwards[f['source_local']] = f['destinations']
                    for item in mailbox_rows(db, mail['id']):
                        box = mailbox_payload(item, hostname, remote)
                        box['forwards_to'] = forwards.get(item['local_part'], [])
                        boxes.append(box)
                    row = db.execute('SELECT enabled FROM mail_webmail_domains WHERE domain_id=%s',
                                     (mail['id'],)).fetchone()
                    webmail_on = bool(web and web['enabled'] and (row is None or row['enabled']))
                state = ('alias' if d['kind'] == 'alias' else
                         'on' if mail and mail['active'] and d['mail_enabled'] else
                         'off' if mail else 'none')
                out.append({
                    'id': str(d['id']), 'hostname': hostname, 'kind': d['kind'],
                    'mail_state': state, 'mail_enabled': bool(d['mail_enabled']),
                    'mailboxes': boxes,
                    'client_host': (client_host(mail, (hosting or {}).get('hostname'))
                                    if mail else None),
                    'own_names': [str(name) for name in (mail or {}).get('tls_names') or []],
                    'webmail': ({'url': 'https://webmail.' + hostname + ('' if port == 443 else ':%d' % port),
                                 'engine': ('snappymail' if web and 'snappymail' in str(web['image'])
                                            else 'roundcube')} if webmail_on else None),
                    'unknown_recipient': 'reject',
                })
        return {
            'subscription_id': str(subscription_id),
            'domains': out,
            'client': {'host': str(hosting['hostname']) if hosting else None,
                       # Matches templates: dovecot imap 993 + pop3 995/110
                       # (STARTTLS), postfix submission 587 and smtps 465.
                       'imap_port': 993, 'smtp_port': 587, 'smtps_port': 465,
                       'pop3_port': 995, 'pop3_starttls_port': 110},
            'outgoing': dict(outgoing_limits(sorted(set(site_users))),
                             subscription_per_hour=sub['mail_per_hour']),
            'permissions': {'manage': user['role'] != 'customer'},
        }

    @app.get('/domains/{domain_id}/mail/webmail')
    def get_domain_webmail(domain_id: str, user=Depends(authenticate)):
        with connect() as db:
            row = load_domain(db, user, domain_id)
            mail = mail_row(db, str(row['hostname']))
            settings = webmail_row(db)
            domain_row = db.execute(
                'SELECT enabled FROM mail_webmail_domains WHERE domain_id=%s',
                (mail['id'],)).fetchone() if mail else None
            remote = remote_status() or {}
            hostname = str(row['hostname'])
            try:
                hosting = settings_row(db)
            except HTTPException:
                hosting = None
        public = bool(hosting and hosting.get('mode') == 'public')
        port = 443 if public else int(settings['public_port']) if settings else 8444
        domain_enabled = bool(mail and (domain_row is None or
                                        domain_row['enabled']))
        enabled = bool(settings and settings['enabled'] and domain_enabled)
        return {
            'domain_id': str(row['id']),
            'hostname': 'webmail.' + hostname,
            'url': 'https://webmail.' + hostname + ('' if port == 443 else ':%d' % port),
            'mail_host': str(hosting['hostname']) if hosting else None,
            'client': (client_settings(str(hosting['hostname']))
                       if hosting and hosting.get('hostname') else None),
            'engine': ('snappymail' if settings and 'snappymail' in str(settings['image'])
                       else 'roundcube'),
            'enabled': enabled,
            'global_enabled': bool(settings and settings['enabled']),
            'domain_enabled': domain_enabled,
            'image': settings['image'] if settings else None,
            'remote': remote.get('webmail'),
            'permissions': {'admin': user['role'] == 'superadmin' or
                            bool(user.get('legacy')),
                            'manage': user['role'] != 'customer'},
        }

    @app.post('/domains/{domain_id}/mail/webmail')
    def set_domain_webmail(domain_id: str, body: WebmailIn,
                           user=Depends(authenticate)):
        require_manage(user)
        is_admin = user['role'] == 'superadmin' or bool(user.get('legacy'))
        if body.global_scope and not is_admin:
            raise HTTPException(403, 'Yalnızca yönetici genel webmail anahtarını değiştirir')
        with connect() as db:
            row = load_domain(db, user, domain_id)
            mail = active_mail(db, row)
            settings = webmail_row(db)
            previous_global = settings['enabled'] if settings else False
            if not body.global_scope and body.enabled and not previous_global:
                raise HTTPException(409, 'Önce genel webmail anahtarı açılmalı')
            previous_domain = None
            if body.global_scope:
                db.execute('UPDATE mail_webmail_settings SET enabled=%s,'
                           ' updated_at=now() WHERE id', (bool(body.enabled),))
            else:
                existing = db.execute(
                    'SELECT enabled FROM mail_webmail_domains WHERE domain_id=%s',
                    (mail['id'],)).fetchone()
                previous_domain = existing['enabled'] if existing else None
                db.execute(
                    'INSERT INTO mail_webmail_domains(domain_id,enabled)'
                    ' VALUES(%s,%s) ON CONFLICT (domain_id) DO UPDATE SET'
                    ' enabled=EXCLUDED.enabled,updated_at=now()',
                    (mail['id'], bool(body.enabled)))
            db.commit()
            payload = {'domain': str(row['hostname'])}
            if body.global_scope:
                payload['enabled'] = bool(body.enabled)
            try:
                result = call('webmail-apply', payload)
            except HTTPException:
                if body.global_scope:
                    db.execute('UPDATE mail_webmail_settings SET enabled=%s'
                               ' WHERE id', (previous_global,))
                elif previous_domain is None:
                    db.execute('DELETE FROM mail_webmail_domains WHERE domain_id=%s',
                               (mail['id'],))
                else:
                    db.execute('UPDATE mail_webmail_domains SET enabled=%s'
                               ' WHERE domain_id=%s',
                               (previous_domain, mail['id']))
                db.commit()
                raise
            audit(db, 'webmail-update', user, mail['id'],
                  {'global': body.global_scope,
                   'enabled': bool(body.enabled)})
            db.commit()
        return {'status': 'ok', 'result': result}

    # ------------------------------------------------------------------------ spam
    @app.get('/domains/{domain_id}/mail/spam')
    def get_domain_spam(domain_id: str, user=Depends(authenticate)):
        with connect() as db:
            row = load_domain(db, user, domain_id)
            mail = mail_row(db, str(row['hostname']))
            settings = spam_row(db)
            domain_row = db.execute(
                'SELECT enabled FROM mail_spam_domains WHERE domain_id=%s',
                (mail['id'],)).fetchone() if mail else None
            remote = remote_status() or {}
        domain_enabled = bool(mail and (domain_row is None or
                                        domain_row['enabled']))
        global_enabled = bool(settings and settings['enabled'])
        actual = spam_active(remote)
        running = global_enabled if actual is None else (global_enabled and actual)
        return {
            'domain_id': str(row['id']),
            'enabled': bool(running and domain_enabled),
            'global_enabled': global_enabled,
            'global_active': actual,
            'domain_enabled': domain_enabled,
            'settings': ({key: settings[key] for key in (
                'spam_threshold', 'reject_threshold', 'greylist', 'clamav',
                'quarantine')} if settings else {}),
            'remote': remote.get('spam'),
            'permissions': {'admin': user['role'] == 'superadmin' or
                            bool(user.get('legacy')),
                            'manage': user['role'] != 'customer'},
        }

    @app.post('/domains/{domain_id}/mail/spam')
    def set_domain_spam(domain_id: str, body: SpamIn,
                        user=Depends(authenticate)):
        require_manage(user)
        is_admin = user['role'] == 'superadmin' or bool(user.get('legacy'))
        if body.global_scope and not is_admin:
            raise HTTPException(403, 'Yalnızca yönetici spam ayarlarını değiştirir')
        with connect() as db:
            row = load_domain(db, user, domain_id)
            mail = active_mail(db, row)
            settings = spam_row(db)
            previous = dict(settings) if settings else None
            if (not body.global_scope and body.enabled is True and
                    not (previous or {}).get('enabled')):
                raise HTTPException(409, 'Önce genel spam anahtarı açılmalı')
            previous_domain = None
            if body.global_scope:
                values = {
                    'enabled': (previous or {}).get('enabled', False)
                    if body.enabled is None else bool(body.enabled),
                    'spam_threshold': (body.spam_threshold if body.spam_threshold is not None
                                       else (previous or {}).get('spam_threshold', 6)),
                    'reject_threshold': (body.reject_threshold if body.reject_threshold is not None
                                         else (previous or {}).get('reject_threshold', 15)),
                    'greylist': (body.greylist if body.greylist is not None
                                 else (previous or {}).get('greylist', False)),
                    'clamav': (body.clamav if body.clamav is not None
                               else (previous or {}).get('clamav', False)),
                    'quarantine': (body.quarantine if body.quarantine is not None
                                   else (previous or {}).get('quarantine', True)),
                }
                if float(values['reject_threshold']) <= float(values['spam_threshold']):
                    raise HTTPException(422, 'Red eşiği spam eşiğinden büyük olmalı')
                db.execute(
                    'UPDATE mail_spam_settings SET enabled=%s,spam_threshold=%s,'
                    ' reject_threshold=%s,greylist=%s,clamav=%s,quarantine=%s,'
                    ' updated_at=now() WHERE id',
                    (values['enabled'], values['spam_threshold'],
                     values['reject_threshold'], values['greylist'],
                     values['clamav'], values['quarantine']))
            else:
                if body.enabled is None:
                    raise HTTPException(422, 'Alan adı için enabled gerekli')
                existing = db.execute(
                    'SELECT enabled FROM mail_spam_domains WHERE domain_id=%s',
                    (mail['id'],)).fetchone()
                previous_domain = existing['enabled'] if existing else None
                db.execute(
                    'INSERT INTO mail_spam_domains(domain_id,enabled)'
                    ' VALUES(%s,%s) ON CONFLICT (domain_id) DO UPDATE SET'
                    ' enabled=EXCLUDED.enabled,updated_at=now()',
                    (mail['id'], bool(body.enabled)))
            db.commit()
            payload = {}
            if body.global_scope:
                # Only the global switch may start/stop the shared rspamd
                # instance. A domain toggle is persisted above and the helper
                # re-reads mail_spam_domains to render the per-domain map.
                payload = {'global_scope': True,
                           'enabled': bool(values['enabled'])}
            try:
                result = call('spam-apply', payload)
            except HTTPException:
                if body.global_scope and previous:
                    db.execute(
                        'UPDATE mail_spam_settings SET enabled=%s,spam_threshold=%s,'
                        ' reject_threshold=%s,greylist=%s,clamav=%s,quarantine=%s'
                        ' WHERE id',
                        (previous['enabled'], previous['spam_threshold'],
                         previous['reject_threshold'], previous['greylist'],
                         previous['clamav'], previous['quarantine']))
                elif not body.global_scope:
                    if previous_domain is None:
                        db.execute('DELETE FROM mail_spam_domains WHERE domain_id=%s',
                                   (mail['id'],))
                    else:
                        db.execute('UPDATE mail_spam_domains SET enabled=%s'
                                   ' WHERE domain_id=%s',
                                   (previous_domain, mail['id']))
                db.commit()
                raise
            audit(db, 'spam-update', user, mail['id'],
                  {'global': body.global_scope,
                   'enabled': bool(body.enabled) if body.enabled is not None else None})
            db.commit()
        return {'status': 'ok', 'result': result}

    # ------------------------------------------------------------------ DKIM rotate
    def selector_rows(db, mail_domain_id):
        return db.execute(
            'SELECT id,selector,state,public_key,created_at,published_at,'
            ' activated_at,expires_at FROM mail_dkim_selectors'
            ' WHERE domain_id=%s ORDER BY created_at DESC',
            (mail_domain_id,)).fetchall()

    @app.get('/domains/{domain_id}/mail/dkim/selectors')
    def get_dkim_selectors(domain_id: str, user=Depends(authenticate)):
        with connect() as db:
            row = load_domain(db, user, domain_id)
            mail = mail_row(db, str(row['hostname']))
            hostname = str(row['hostname'])
            items = selector_rows(db, mail['id']) if mail else []
            current = mail['dkim_selector'] if mail else DEFAULT_SELECTOR
            now = datetime.now(timezone.utc)
            out = []
            for item in items:
                expires = item['expires_at']
                out.append({
                    'id': item['id'], 'selector': item['selector'],
                    'state': item['state'],
                    'current': item['selector'] == current,
                    'dns_name': item['selector'] + '._domainkey.' + hostname,
                    'record': ('v=DKIM1; k=rsa; p=' + item['public_key'])
                    if item['public_key'] else None,
                    'created_at': _iso(item['created_at']),
                    'published_at': _iso(item['published_at']),
                    'activated_at': _iso(item['activated_at']),
                    'expires_at': _iso(expires),
                    'expires_in_days': (max(0, (expires - now).days)
                                        if expires else None),
                })
        return {'selectors': out, 'current': current, 'domain_id': str(row['id'])}

    @app.post('/domains/{domain_id}/mail/dkim/rotate')
    def rotate_dkim(domain_id: str, body: DkimRotateIn,
                    user=Depends(authenticate)):
        require_manage(user)
        with connect() as db:
            row = load_domain(db, user, domain_id)
            require_active(row)
            mail = active_mail(db, row)
            require_stack(db)
            hostname = str(row['hostname'])
            current = mail['dkim_selector']
            selector = (body.selector or next_selector(current)).strip().lower()
            if not SELECTOR_RE.fullmatch(selector):
                raise HTTPException(422, 'Geçersiz DKIM seçici')
            if body.action in ('stage', 'verify', 'activate') and selector == current:
                raise HTTPException(422, 'Yeni seçici aktif seçiciden farklı olmalı')
            item = db.execute(
                'SELECT * FROM mail_dkim_selectors WHERE domain_id=%s AND selector=%s',
                (mail['id'], selector)).fetchone()
            if body.action == 'stage':
                if item and item['state'] in ('staged', 'published', 'active'):
                    raise HTTPException(409, 'Bu seçici zaten hazırlanmış')
                plan = {'action': 'stage', 'selector': selector,
                        'dns_name': selector + '._domainkey.' + hostname,
                        'current': current}
                if body.dry_run:
                    return {'dry_run': True, 'plan': plan}
                result = call('dkim-rotate', {'action': 'stage', 'domain': hostname,
                                              'selector': selector})
                public_key = str(result.get('public_key') or '')
                if not public_key:
                    raise HTTPException(503, 'DKIM açık anahtarı üretilemedi')
                saved = db.execute(
                    "INSERT INTO mail_dkim_selectors"
                    "(domain_id,selector,state,public_key)"
                    " VALUES(%s,%s,'staged',%s)"
                    " ON CONFLICT (domain_id,selector) DO UPDATE SET"
                    " state='staged',public_key=EXCLUDED.public_key,"
                    " created_at=now(),published_at=NULL,activated_at=NULL,"
                    " expires_at=NULL RETURNING *",
                    (mail['id'], selector, public_key)).fetchone()
                audit(db, 'dkim-rotate', user, mail['id'],
                      {'action': 'stage', 'selector': selector})
                db.commit()
                return {'dry_run': False, 'selector': saved['selector'],
                        'state': saved['state'], 'public_key': public_key,
                        'dns_name': selector + '._domainkey.' + hostname,
                        'dns_value': result.get('dns_value'),
                        'record': 'v=DKIM1; k=rsa; p=' + public_key}
            if body.action in ('verify', 'activate'):
                if not item:
                    raise HTTPException(404, 'Seçici bulunamadı; önce hazırlayın')
                expected = body.expected_public_key or item['public_key']
                check = call('dkim-rotate', {'action': 'check', 'domain': hostname,
                                             'selector': selector,
                                             'expected_public_key': expected})
                if not check.get('ok'):
                    reason = check.get('reason') or 'dns_mismatch'
                    raise HTTPException(
                        409, 'DKIM TXT kaydı henüz doğrulanmadı (%s)' % reason)
                if body.action == 'verify':
                    db.execute("UPDATE mail_dkim_selectors SET state='published',"
                               " published_at=now() WHERE id=%s"
                               " AND state='staged'", (item['id'],))
                    audit(db, 'dkim-rotate', user, mail['id'],
                          {'action': 'verify', 'selector': selector})
                    db.commit()
                    return {'verified': True, 'selector': selector}
                if body.confirm.strip().lower().rstrip('.') != hostname.lower():
                    raise HTTPException(
                        422, 'Onay metni alan adıyla birebir eşleşmeli')
                plan = {'action': 'activate', 'selector': selector,
                        'current': current,
                        'old_expires_in_days': RETIRE_DAYS}
                if body.dry_run:
                    return {'dry_run': True, 'plan': plan}
                call('dkim-rotate', {'action': 'activate', 'domain': hostname,
                                     'selector': selector})
                expires = datetime.now(timezone.utc) + timedelta(days=RETIRE_DAYS)
                db.execute("UPDATE mail_dkim_selectors SET state='retired',"
                           " expires_at=%s WHERE domain_id=%s AND selector<>%s"
                           " AND state IN ('active','published')",
                           (expires, mail['id'], selector))
                db.execute("UPDATE mail_dkim_selectors SET state='active',"
                           " activated_at=now(),expires_at=NULL WHERE id=%s",
                           (item['id'],))
                db.execute('UPDATE mail_domains SET dkim_selector=%s WHERE id=%s',
                           (selector, mail['id']))
                audit(db, 'dkim-rotate', user, mail['id'],
                      {'action': 'activate', 'selector': selector,
                       'previous': current})
                db.commit()
                return {'activated': True, 'selector': selector,
                        'previous': current,
                        'old_expires_at': expires.isoformat()}
            if body.action == 'cleanup':
                stale = db.execute(
                    "SELECT * FROM mail_dkim_selectors WHERE domain_id=%s"
                    " AND state='retired' AND expires_at IS NOT NULL"
                    " AND expires_at<=now()", (mail['id'],)).fetchall()
                plan = [{'selector': value['selector']} for value in stale]
                if body.dry_run:
                    return {'dry_run': True, 'plan': plan}
                removed = []
                for value in stale:
                    result = call('dkim-rotate', {
                        'action': 'cleanup', 'domain': hostname,
                        'selector': value['selector']})
                    db.execute("UPDATE mail_dkim_selectors SET state='expired'"
                               " WHERE id=%s", (value['id'],))
                    removed.extend(result.get('removed') or [])
                audit(db, 'dkim-rotate', user, mail['id'],
                      {'action': 'cleanup', 'selectors': plan})
                db.commit()
                return {'removed': removed, 'plan': plan}
        raise HTTPException(422, 'Geçersiz DKIM işlemi')

    # --------------------------------------------------------------------- quota
    @app.get('/domains/{domain_id}/mail/quota')
    def get_domain_quota(domain_id: str, user=Depends(authenticate)):
        with connect() as db:
            row = load_domain(db, user, domain_id)
            mail = mail_row(db, str(row['hostname']))
            hostname = str(row['hostname'])
            boxes = mailbox_rows(db, mail['id'] if mail else None)
            fallback = []
            remote = remote_status()
            usage = used_map(remote)
            for item in boxes:
                email = item['local_part'] + '@' + hostname
                raw = (usage.get(email) or {}).get('used_mb')
                fallback.append({'email': email,
                                 'used_mb': int(raw) if isinstance(raw, (int, float)) else None,
                                 'quota_mb': int(item['quota_mb'])})
            source = 'db'
            try:
                report = call('quota-report', {'domain': hostname})
                rows = report.get('mailboxes') if isinstance(report, dict) else None
                if isinstance(rows, list):
                    source = str(report.get('source') or 'doveadm')
                    fallback = rows
            except HTTPException:
                source = 'db'
            summary = quota_summary(fallback, hostname)
        return {'domain': hostname, 'source': source, **summary,
                'top_consumers': summary['top_consumers'],
                'over_quota': summary['over_quota']}

    # ----------------------------------------------------- legacy mailbox wrappers
    @app.post('/domains/{domain_id}/mail/mailboxes/{mailbox_id}/forward')
    def mailbox_forward(domain_id: str, mailbox_id: int,
                        payload: dict | None = None,
                        user=Depends(authenticate)):
        payload = payload or {}
        destinations = payload.get('destinations')
        if not destinations and payload.get('destination'):
            destinations = [payload['destination']]
        with connect() as db:
            row = load_domain(db, user, domain_id)
            mail = mail_row(db, str(row['hostname']))
            if not mail:
                raise HTTPException(404, 'Posta kutusu bulunamadı')
            item = find_mailbox(db, mail['id'], mailbox_id)
        body = ForwarderIn(source_local=item['local_part'],
                           destinations=destinations or [],
                           keep_copy=bool(payload.get('keep_copy', False)),
                           active=True)
        return create_forwarder(domain_id, body, user)

    @app.post('/domains/{domain_id}/mail/mailboxes/{mailbox_id}/autoresponder')
    def mailbox_autoresponder(domain_id: str, mailbox_id: int,
                              payload: dict | None = None,
                              user=Depends(authenticate)):
        payload = payload or {}
        body = AutoresponderIn(**payload)
        return set_autoresponder(domain_id, mailbox_id, body, user)

    return app


install_mail_domain = install_mail_domains
