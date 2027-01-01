"""Subscriptions, service plans and domains (M1).

A subscription is the billable unit; a plan describes what it may contain; the
``domains`` table is the single hostname authority (primary, addon, subdomain,
alias). Limits are snapshotted into the subscription at creation and only move
on an explicit ``sync-plan`` (or an explicit plan change), so editing a plan can
never silently change a sold subscription.

Runtime domains (primary/addon/subdomain for a standard subscription) reuse the
existing site admission path in ``app.py``: this module never inserts a ``sites``
row itself. Alias rows call the root-owned ``cloudpanel-domain-alias`` helper and
fail with 503 when it is not installed; a fake success is never written.

Design: docs/subscription-domain-model.md, API: docs/control-api.md.
"""
from __future__ import annotations

import json
import logging
import os
import re
import subprocess
import threading
import time
from datetime import datetime, timezone
from typing import Literal
from uuid import UUID, uuid4

from fastapi import Depends, HTTPException, Query
from psycopg.errors import UniqueViolation
from pydantic import BaseModel, ConfigDict, Field, field_validator

import php_apps_api
import php_version_api
import dotnet_rules
import python_rules
import quota
import resource_quota
from database import serialize
from limits_core import (NULLABLE_COUNT_KEYS, addon_totals, effective_limits, limit_message, limit_value,
                         row_limits)
from php_hardening_core import defaults_for
from provisioning import PROFILES, admission_limits, normalize_domain
from provisioning import (PROFILE_BOUNDS, PROFILE_KEYS, clamp_php_settings, container_limits,
                          php_settings, plan_profile_values, profile_template,
                          profile_templates, reservation, subscription_profile,
                          template_of, validate_plan_profile)

HELPER = '/usr/local/sbin/cloudpanel-domain-alias'
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8'}
UUID_RE = re.compile(r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$')
HOSTNAME_RE = re.compile(
    r'^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?'
    r'(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$')

LIMIT_KEYS = ('max_sites', 'max_domains', 'max_addon', 'max_subdomains',
              'max_aliases', 'max_disk_mb', 'max_mailboxes', 'max_databases')
# Optional limits: absent means 0 = unlimited (plans created before them stay valid).
# max_traffic_gb is monthly HTTP traffic; exceeding it warns, it does not suspend.
# max_db_mb / max_mail_mb (2026-12-16, resource_quota.py): total size of the
# subscription's MariaDB databases / of its mailbox quotas; 0 = unlimited.
# max_docker_ram_mb: summed memory limit of the Docker applications.
OPTIONAL_LIMIT_KEYS = ('max_traffic_gb', 'max_db_mb', 'max_mail_mb', 'max_docker_ram_mb')
# Count limits (2026-12-16, migration 067): absent/null = unlimited, 0 = none.
# max_ftp_users has no account API yet; the gate (count_limit_error) is ready.
COUNT_LIMIT_KEYS = NULLABLE_COUNT_KEYS
COUNT_RESOURCES = {'max_cron': 'cron', 'max_ftp_users': 'ftp_users', 'max_apps': 'apps',
                   'max_containers': 'containers', 'max_public_ports': 'public_ports'}
COUNT_LABELS = {'cron': 'zamanlanmış görev', 'ftp_users': 'FTP/SFTP hesabı',
                'apps': 'uygulama (Node.js/Python/.NET)', 'containers': 'Docker uygulaması',
                'public_ports': 'internete açık Docker portu'}
HOSTING_KINDS = ('standard', 'mail_only', 'dns_only')
RUNTIMES = ('php', 'node', 'python', 'dotnet')
APP_RUNTIMES = ('node', 'python', 'dotnet')   # run by cloudpanel-node; what max_apps counts
APP_TITLES = {'node': 'Node.js', 'python': 'Python', 'dotnet': '.NET'}
NODE_VERSIONS = '/opt/katman-node/nvm/versions/node'
SITE_BUSY_MESSAGE = 'Site hâlâ kuruluyor ya da bir işlem sürüyor; bitince yeniden deneyin'
RUNNING_JOBS = ('queued', 'running', 'pending', 'provisioning')
# Development-host admission envelope, identical to app.py's admit_site. A
# domain addon reserves a whole runtime (RAM + CPU); an alias reserves nothing.
# Admission envelope now comes from provisioning.admission_limits() (host
# resources x overcommit, env override); see ensure_host_capacity.

# Canonical navigation contract. Keys and labels mirror static/app.js UI_MENU
# exactly; the static contract test parses that map and fails on drift. Paths are
# hash routes on the SPA root, because /ui/<asset> serves assets, not screens.
# `roles` and `count` are server-only rendering hints.
MENU_TREE = (
    {'key': 'home', 'label': 'Anasayfa', 'items': (
        {'key': 'dashboard', 'label': 'Anasayfa'},
        # Site alerts of the caller's own sites (site_alerts_api.py).
        {'key': 'alerts', 'label': 'Uyarılar', 'count': 'site_alerts',
         'roles': ('customer', 'reseller')},
        # RAM/CPU of the caller's own sites (GET /resources, 2026-12-16).
        {'key': 'usage', 'label': 'Kaynak kullanımı',
         'roles': ('customer', 'reseller')},)},
    # Customers see their own subscriptions and domains here (2026-11-23).
    {'key': 'hosting', 'label': 'Barındırma Hizmetleri', 'items': (
        {'key': 'customers', 'label': 'Müşteriler', 'count': 'customers',
         'roles': ('superadmin', 'reseller')},
        {'key': 'resellers', 'label': 'Bayiler', 'count': 'resellers',
         'roles': ('superadmin',)},
        {'key': 'domains', 'label': 'Alan Adları', 'count': 'domains'},
        {'key': 'subscriptions', 'label': 'Abonelikler',
         'count': 'subscriptions'},
        {'key': 'plans', 'label': 'Servis Planları',
         'roles': ('superadmin', 'reseller')},
        # Invoices: superadmin manages, reseller/customer read their own scope.
        {'key': 'billing', 'label': 'Ödemeler'},)},
    {'key': 'services', 'label': 'Servis Bağlantıları',
     'roles': ('superadmin', 'reseller'), 'items': (
        {'key': 'jobs', 'label': 'İşlem Listesi', 'count': 'jobs_open'},)},
    {'key': 'server', 'label': 'Sunucu Yönetimi', 'items': (
        {'key': 'settings', 'label': 'Araçlar ve Ayarlar',
         'roles': ('superadmin',)},
        {'key': 'metrics', 'label': 'İstatistikler',
         'roles': ('superadmin',)},
        {'key': 'extensions', 'label': 'Uzantılar',
         'roles': ('superadmin',)},
        {'key': 'wordpress', 'label': 'WordPress',
         'roles': ('superadmin',)},
        {'key': 'health', 'label': 'Monitoring',
         'roles': ('superadmin',)},
        {'key': 'security-overview', 'label': 'Güvenlik Özeti',
         'roles': ('superadmin',)},
        {'key': 'firewall', 'label': 'Güvenlik Duvarı',
         'roles': ('superadmin',)},
        {'key': 'host-services', 'label': 'Servisler',
         'roles': ('superadmin',)},
        {'key': 'updates', 'label': 'Güvenlik ve Güncellemeler',
         'roles': ('superadmin',)},
        {'key': 'email-notifications', 'label': 'E-posta Bildirimleri',
         'roles': ('superadmin',)},
        {'key': 'nodejs', 'label': 'Node.js',
         'roles': ('superadmin', 'reseller')},
        {'key': 'python', 'label': 'Python',
         'roles': ('superadmin', 'reseller')},
        {'key': 'dotnet', 'label': '.NET',
         'roles': ('superadmin', 'reseller')},
        {'key': 'docker', 'label': 'Docker',
         'roles': ('superadmin',)},
        {'key': 'files', 'label': 'Dosya Yöneticisi',
         'roles': ('superadmin',)},)},
    {'key': 'profile', 'label': 'Profilim', 'items': (
        {'key': 'profile', 'label': 'Profil ve Tercihler'},
        {'key': 'password', 'label': 'Şifre Değiştir'},)},
)


class StrictModel(BaseModel):
    model_config = ConfigDict(extra='forbid')


class PlanIn(StrictModel):
    key: str | None = Field(default=None, min_length=2, max_length=41)
    name: str = Field(min_length=1, max_length=80)
    limits: dict
    # Per-site RAM/CPU profile of the plan; omitted means micro.
    profile: Literal['micro', 'small'] | None = None
    # Hand-edited per-site values (provisioning.PROFILE_KEYS); omitted = the
    # `profile` template's values.
    profile_values: dict | None = None
    is_default: bool = False


class PlanPatch(StrictModel):
    name: str | None = Field(default=None, min_length=1, max_length=80)
    limits: dict | None = None
    profile: Literal['micro', 'small'] | None = None
    profile_values: dict | None = None
    is_default: bool | None = None


VERSION_PATTERN = r'^[0-9]{1,2}(\.[0-9]{1,2})?$'


class SubscriptionIn(StrictModel):
    hostname: str = Field(min_length=3, max_length=253)
    plan_key: str = Field(min_length=2, max_length=41)
    owner_user_id: str = Field(min_length=1, max_length=64)
    reseller_id: str | None = Field(default=None, max_length=64)
    hosting_kind: Literal['standard', 'mail_only', 'dns_only'] = 'standard'
    # Plesk default: a new domain gets mail and DNS from the server template.
    mail_enabled: bool = True
    dns_enabled: bool = False
    runtime: Literal['php', 'node', 'python', 'dotnet'] = 'php'
    version: str | None = Field(default=None, pattern=VERSION_PATTERN)
    # WordPress or Laravel into the new PHP site (php_apps_api).
    app: php_apps_api.PhpAppIn | None = None

    @field_validator('hostname')
    @classmethod
    def hostname_policy(cls, value):
        return domain_value(value)


class SubscriptionPatch(StrictModel):
    plan_key: str | None = Field(default=None, min_length=2, max_length=41)
    status: Literal['active', 'suspended'] | None = None
    limits_override: dict | None = None
    traffic_policy: Literal['allow', 'suspend'] | None = None
    # Downgrade below current usage: refused with the overage list unless the
    # superadmin forces it (nothing is deleted; new additions stay blocked).
    force: bool = False


class AddonIn(StrictModel):
    key: str | None = Field(default=None, min_length=2, max_length=41)
    name: str = Field(min_length=1, max_length=80)
    limits: dict
    price: float | str | None = None
    currency: str | None = Field(default=None, min_length=3, max_length=3)
    active: bool = True


class AddonPatch(StrictModel):
    name: str | None = Field(default=None, min_length=1, max_length=80)
    limits: dict | None = None
    price: float | str | None = None
    currency: str | None = Field(default=None, min_length=3, max_length=3)
    active: bool | None = None


class SubscriptionAddonIn(StrictModel):
    addon_key: str = Field(min_length=2, max_length=41)
    quantity: int = Field(default=1, ge=1, le=1000)
    force: bool = False


class SyncPlanIn(StrictModel):
    dry_run: bool = False
    force: bool = False
    confirm: str | None = Field(default=None, max_length=253)


class DomainIn(StrictModel):
    hostname: str = Field(min_length=3, max_length=253)
    kind: Literal['addon', 'subdomain', 'alias']
    parent_id: UUID | None = None
    docroot: str | None = Field(default=None, max_length=255)
    mail_enabled: bool = True
    runtime: Literal['php', 'node', 'python', 'dotnet'] = 'php'
    version: str | None = Field(default=None, pattern=VERSION_PATTERN)
    app: php_apps_api.PhpAppIn | None = None

    @field_validator('hostname')
    @classmethod
    def hostname_policy(cls, value):
        return domain_value(value)


log = logging.getLogger('cloudpanel.subscriptions')
# 'thread' (default) | 'sync' | 'off'. The test suite turns it off and tests
# the hook explicitly.
BOOTSTRAP_MODE = os.environ.get('CONTROL_DOMAIN_BOOTSTRAP', 'thread')


def bootstrap_domain_services(app, domain_id, mail, mode=None):
    """After a primary/addon domain is committed: builtin DNS zone from the
    server template, then mail (which adds the mail records and the webmail
    vhost). Runs in a background thread so the request returns at once; every
    step is best effort and only logged/audited."""
    def run():
        result = {}
        dns = getattr(app.state, 'dns_bootstrap', None)
        if dns is not None:
            result['dns'] = dns(domain_id)
        enable = getattr(app.state, 'mail_enable_system', None)
        if mail and enable is not None:
            result['mail'] = enable(domain_id)
        log.info('domain.bootstrap domain=%s result=%s', domain_id,
                 json.dumps(result, sort_keys=True, default=str)[:800])
        return result
    mode = mode or BOOTSTRAP_MODE
    if mode == 'off':
        return None
    if mode == 'sync':
        return run()
    threading.Thread(target=run, name='domain-bootstrap', daemon=True).start()
    return {'status': 'started'}


SITE_HELPER = '/usr/local/sbin/cloudpanel-site-helper'
DB_HELPER = '/usr/local/sbin/cloudpanel-db-helper'


def default_site_destroyer(action, site_id, name=None):
    """Root side of a site removal: one database, or the whole runtime."""
    if action == 'db-delete':
        argv = [DB_HELPER, 'delete', site_id, name]
        timeout = 120
    elif action == 'destroy-site':
        argv = [SITE_HELPER, 'destroy-site', site_id]
        timeout = 600
    else:
        raise ValueError('unknown destroy action')
    result = subprocess.run(['/usr/bin/sudo', '-n', *argv], capture_output=True,
                            text=True, timeout=timeout, check=False)
    try:
        data = json.loads((result.stdout or '{}').strip().splitlines()[-1])
    except (ValueError, IndexError):
        data = {}
    if result.returncode != 0 or data.get('status') not in ('ok', 'deleted', None):
        stage = data.get('stage') or data.get('error') or 'unknown'
        raise HTTPException(502, 'Site kaldırılamadı (%s: %s)' % (action, str(stage)[:80]))
    return data


DISK_MODE = os.environ.get('CONTROL_DISK_MEASURE', 'thread')
DISK_STALE_SECONDS = 6 * 3600
DISK_MAX = 1 << 60


def default_disk_measurer(site_id):
    """Root side: real disk use of one site (home, runtime, mail, databases)."""
    result = subprocess.run(['/usr/bin/sudo', '-n', SITE_HELPER, 'measure-site', site_id],
                            capture_output=True, text=True, timeout=120, check=False)
    try:
        data = json.loads((result.stdout or '{}').strip().splitlines()[-1])
    except (ValueError, IndexError):
        data = {}
    if result.returncode != 0 or data.get('status') != 'ok':
        raise RuntimeError('measure-site failed')
    return data


SUSPEND_HELPER = '/usr/local/sbin/cloudpanel-suspend-nginx'
CRON_HELPER = '/usr/local/sbin/cloudpanel-cron'


def sync_cron():
    """Rebuild the crontab: suspended subscriptions leave it, resumed ones return."""
    try:
        result = subprocess.run(['/usr/bin/sudo', '-n', CRON_HELPER, 'sync'],
                                capture_output=True, timeout=90, check=False,
                                env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8'})
        ok = result.returncode == 0
    except Exception:  # noqa: BLE001
        ok = False
    if not ok:
        logging.getLogger(__name__).error('cron sync after a suspension change failed')
    return ok


def default_suspend_apply():
    """Rebuild the nginx suspension map (root helper); returns True on success."""
    if os.environ.get('CONTROL_SUSPEND_APPLY') == 'off':
        return None
    sync_cron()
    try:  # stops/starts Docker applications now; the minute timer is the safety net
        threading.Thread(target=subprocess.run, daemon=True, kwargs={
            'args': ['/usr/bin/sudo', '-n', '/usr/local/sbin/cloudpanel-apps', 'reconcile'],
            'capture_output': True, 'timeout': 300}).start()
    except RuntimeError:
        pass
    try:
        result = subprocess.run(['/usr/bin/sudo', '-n', SUSPEND_HELPER, 'apply'],
                                capture_output=True, timeout=90, check=False,
                                env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8'})
    except Exception:  # noqa: BLE001
        return False
    return result.returncode == 0


def save_site_disk(db, site_id, data):
    values = []
    # logs/backups are optional so an older helper's report still saves.
    for key, required in (('web', True), ('mail', True), ('databases', True), ('total', True),
                          ('logs', False), ('backups', False)):
        value = data.get(key, None if required else 0)
        if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value <= DISK_MAX:
            raise ValueError('invalid disk measurement')
        values.append(value)
    db.execute(
        'INSERT INTO site_disk(site_id,web_bytes,mail_bytes,db_bytes,total_bytes,logs_bytes,'
        'backups_bytes,truncated,measured_at)'
        ' VALUES(%s,%s,%s,%s,%s,%s,%s,%s,now()) ON CONFLICT (site_id) DO UPDATE SET'
        ' web_bytes=EXCLUDED.web_bytes,mail_bytes=EXCLUDED.mail_bytes,db_bytes=EXCLUDED.db_bytes,'
        ' total_bytes=EXCLUDED.total_bytes,logs_bytes=EXCLUDED.logs_bytes,'
        ' backups_bytes=EXCLUDED.backups_bytes,truncated=EXCLUDED.truncated,measured_at=now()',
        (site_id, *values, bool(data.get('truncated'))))


def purge_site_rows(db, site_id):
    """Delete a destroyed site's rows; FKs without ON DELETE are cleared first."""
    db.execute('UPDATE sites SET active_release=NULL WHERE id=%s', (site_id,))
    db.execute('UPDATE jobs SET release_id=NULL WHERE site_id=%s', (site_id,))
    db.execute('UPDATE releases SET target_id=NULL WHERE site_id=%s', (site_id,))
    db.execute('DELETE FROM jobs WHERE site_id=%s', (site_id,))
    db.execute('DELETE FROM releases WHERE site_id=%s', (site_id,))
    db.execute('DELETE FROM site_network WHERE site_id=%s', (site_id,))
    db.execute('UPDATE domains SET site_id=NULL WHERE site_id=%s', (site_id,))
    db.execute('DELETE FROM sites WHERE id=%s', (site_id,))


def domain_value(value):
    try:
        return normalize_domain(value)
    except ValueError as error:
        raise ValueError(str(error)) from None


HOSTNAME_OVERLAP_MESSAGE = ('Bu alan adı başka bir aboneliğe ait bir alan adının '
                            'altında veya üstünde.')
HOSTNAME_RESERVED_MESSAGE = ('Bu alan adı panel veya posta sunucusu için ayrılmış; '
                             'kullanılamaz.')


def _plain_host(value):
    return str(value or '').strip().lower().rstrip('.')


def hosts_overlap(first, second):
    """True when the names are equal or one is a subdomain of the other."""
    a, b = _plain_host(first), _plain_host(second)
    if not a or not b:
        return False
    return a == b or a.endswith('.' + b) or b.endswith('.' + a)


def panel_hostnames(environ=None):
    """The panel's own FQDN(s): the https origins the API unit is started with
    (CONTROL_BROWSER_ORIGINS, written by ops/bootstrap-server.sh from
    PANEL_DOMAIN) plus KATMAN_PANEL_HOST when it is set."""
    from urllib.parse import urlsplit
    env = os.environ if environ is None else environ
    names = set()
    for origin in str(env.get('CONTROL_BROWSER_ORIGINS') or '').split(','):
        try:
            host = urlsplit(origin.strip()).hostname
        except ValueError:
            host = None
        if host:
            names.add(_plain_host(host))
    extra = _plain_host(env.get('KATMAN_PANEL_HOST'))
    if extra:
        names.add(extra)
    return {name for name in names if name}


def reserved_hostnames(db=None, environ=None):
    """Panel FQDN(s) plus the mail server hostname (mail_hosting_settings)."""
    names = panel_hostnames(environ)
    if db is not None:
        try:
            row = db.execute('SELECT hostname FROM mail_hosting_settings'
                             ' WHERE id').fetchone()
        except Exception:  # noqa: BLE001 - mail hosting is optional
            row = None
        if row and row.get('hostname'):
            names.add(_plain_host(row['hostname']))
    return {name for name in names if name}


def reserved_conflict(hostname, reserved):
    """A reserved name itself or anything below it is refused; a parent is
    allowed (the panel host may live under a hosted customer domain)."""
    host = _plain_host(hostname)
    return any(host == name or host.endswith('.' + name) for name in reserved)


def hostname_conflict(db, hostname, subscription_id=None, check_reserved=True):
    """Return a refusal message, or None when ``hostname`` may be created for
    ``subscription_id`` (None = a subscription that does not exist yet).

    Refused: the panel/mail hostnames (and their subdomains), and any name that
    equals, is under or is above a live domain of a *different* subscription.
    Nesting inside the caller's own subscription is left to the callers.
    """
    host = _plain_host(hostname)
    if check_reserved and reserved_conflict(host, reserved_hostnames(db)):
        return HOSTNAME_RESERVED_MESSAGE
    row = db.execute(
        "SELECT 1 AS hit FROM domains WHERE status<>'deleted'"
        ' AND subscription_id::text IS DISTINCT FROM %s::text'
        ' AND (lower(hostname::text)=%s'
        "      OR right(%s, length(hostname::text)+1)='.'||lower(hostname::text)"
        "      OR right(lower(hostname::text), length(%s)+1)='.'||%s)"
        ' LIMIT 1',
        (str(subscription_id) if subscription_id else None,
         host, host, host, host)).fetchone()
    if row:
        return HOSTNAME_OVERLAP_MESSAGE
    return None


def require_hostname_free_of_others(db, hostname, subscription_id=None):
    message = hostname_conflict(db, hostname, subscription_id)
    if message:
        raise HTTPException(409, message)


def plan_limits(value):
    """Validate and normalize a plan/override limits document."""
    if not isinstance(value, dict):
        raise HTTPException(422, 'Limits must be an object')
    unknown = (set(value) - set(LIMIT_KEYS) - set(OPTIONAL_LIMIT_KEYS)
               - set(COUNT_LIMIT_KEYS) - {'hosting_kinds'})
    if unknown:
        raise HTTPException(422, 'Unknown limit keys: ' + ', '.join(sorted(unknown)))
    result = {}
    # Count keys: absent stays absent and null stays null (both unlimited; an
    # explicit null on a plan makes "Planı eşitle" clear an override), 0 = none.
    for key in COUNT_LIMIT_KEYS:
        if key not in value:
            continue
        item = value[key]
        if item is not None and (isinstance(item, bool) or not isinstance(item, int)
                                 or not 0 <= item <= 1000000):
            raise HTTPException(422, 'Limit must be empty or a non-negative integer: ' + key)
        result[key] = item
    for key in OPTIONAL_LIMIT_KEYS:
        item = value.get(key, 0)
        if isinstance(item, bool) or not isinstance(item, int) or not 0 <= item <= 1000000:
            raise HTTPException(422, 'Limit must be a non-negative integer: ' + key)
        result[key] = item
    for key in LIMIT_KEYS:
        if key not in value:
            raise HTTPException(422, 'Limit is required: ' + key)
        item = value[key]
        if isinstance(item, bool) or not isinstance(item, int) or not 0 <= item <= 1000000:
            raise HTTPException(422, 'Limit must be a non-negative integer: ' + key)
        result[key] = item
    kinds = value.get('hosting_kinds', list(HOSTING_KINDS))
    if (not isinstance(kinds, list) or not kinds
            or any(kind not in HOSTING_KINDS for kind in kinds)):
        raise HTTPException(422, 'hosting_kinds must be a non-empty subset of '
                                 + ', '.join(HOSTING_KINDS))
    result['hosting_kinds'] = list(dict.fromkeys(kinds))
    if result['max_addon'] + result['max_subdomains'] + result['max_aliases'] + 1 \
            > result['max_domains']:
        raise HTTPException(422, 'max_domains must cover the primary domain and every kind')
    return result


def domain_kind_checks(usage, kind):
    """(limit key, usage key, current) tuples a new domain of `kind` must pass.
    Shared by the admission gate and the wizard's capacity preview."""
    return {
        'addon': (('max_addon', 'addon', usage['addon']),
                  ('max_sites', 'sites', usage['sites']),
                  ('max_domains', 'domains', usage['domains'])),
        'subdomain': (('max_subdomains', 'subdomains', usage['subdomains']),
                      ('max_sites', 'sites', usage['sites']),
                      ('max_domains', 'domains', usage['domains'])),
        'alias': (('max_aliases', 'aliases', usage['aliases']),
                  ('max_domains', 'domains', usage['domains'])),
    }[kind]


def capacity_preview(db, sub):
    """What the domain wizard may still add: plan slots per kind (same rule as
    enforce: limit 0 means none allowed) and the host runtime envelope."""
    usage = _usage(db, str(sub['id']))
    limits = row_limits(sub)
    kinds = {}
    for kind in ('addon', 'subdomain', 'alias'):
        checks = [{'key': key, 'used': int(current),
                   'limit': limit_int(limits, key),
                   'remaining': max(0, limit_int(limits, key) - int(current))}
                  for key, _resource, current in domain_kind_checks(usage, kind)]
        blocked = [item['key'] for item in checks if item['used'] + 1 > item['limit']]
        kinds[kind] = {'allowed': not blocked, 'blocked_by': blocked,
                       'remaining': min(item['remaining'] for item in checks),
                       'checks': checks}
    disk_limit = limit_int(limits, 'max_disk_mb') * 1048576
    # max_disk_mb 0 = unlimited (nothing to exceed, no kernel limit either).
    disk_over = disk_limit > 0 and usage['disk_bytes'] > disk_limit
    if disk_over:
        for item in kinds.values():
            item['allowed'] = False
            item['blocked_by'].append('max_disk_mb')
    profile = plan_profile(db, sub.get('plan_key'))
    # The subscription's own profile snapshot (migration 065), not the template.
    requested_ram, requested_cpu = reservation(subscription_profile(db, sub['id'], profile))
    used_ram, used_cpu = host_reservation(db)
    limit_ram, limit_cpu = admission_limits()
    host = {
        'profile': profile,
        'requested': {'ram_mb': requested_ram, 'cpu_millis': requested_cpu},
        'used': {'ram_mb': used_ram, 'cpu_millis': used_cpu},
        'limits': {'ram_mb': limit_ram, 'cpu_millis': limit_cpu},
        'remaining': {'ram_mb': max(0, limit_ram - used_ram),
                      'cpu_millis': max(0, limit_cpu - used_cpu)},
        'fits': (used_ram + requested_ram <= limit_ram
                 and used_cpu + requested_cpu <= limit_cpu),
        'runtimes_left': max(0, min((limit_ram - used_ram) // requested_ram,
                                    (limit_cpu - used_cpu) // requested_cpu)),
    }
    # Cron/FTP/app counts (null limit = unlimited); `apps` gates a Node/Python/.NET runtime.
    counts = {}
    for key, resource in COUNT_RESOURCES.items():
        maximum = limit_value(limits, key)
        used = int(usage.get(resource, 0))
        counts[resource] = {'key': key, 'used': used, 'limit': maximum,
                            'unlimited': maximum is None,
                            'remaining': None if maximum is None else max(0, maximum - used),
                            'allowed': maximum is None or used + 1 <= maximum}
    return {'subscription_id': str(sub['id']), 'kinds': kinds, 'host': host,
            'counts': counts,
            'disk': {'used_bytes': usage['disk_bytes'], 'limit_bytes': disk_limit,
                     'over': disk_over, 'unlimited': disk_limit == 0,
                     'source': usage.get('disk_source')}}


def site_user(site_id):
    return 'ks' + site_id.replace('-', '')[:18]


def default_docroot(site_id, hostname):
    return '/home/' + site_user(str(site_id)) + '/htdocs/' + hostname


def host_reservation(db):
    """Current RAM/CPU reserved by every runtime on this development host."""
    row = db.execute(
        'SELECT coalesce(sum(ram_mb),0)::int AS ram,'
        ' coalesce(sum(cpu_millis),0)::int AS cpu FROM sites'
        ' WHERE kind IS NOT NULL').fetchone()
    from docker_apps_api import reserved
    docker_ram, docker_cpu = reserved(db)
    return int(row['ram']) + docker_ram, int(row['cpu']) + docker_cpu


def ensure_host_capacity(db, runtime, profile, values=None):
    """Pre-check the 512 MiB / 1000 milliCPU envelope with a clear 422.

    ``admit`` performs the authoritative check inside the same serialized
    transaction, but it answers 409 without naming capacity. Callers get the
    same decision with the documented ``capacity_runtime`` code so the UI can
    explain that the plan is valid but the host is full.
    """
    # ``values``: the subscription's resource profile; None = fixed template.
    requested_ram, requested_cpu = (reservation(values) if values is not None
                                    else PROFILES[runtime][profile])
    used_ram, used_cpu = host_reservation(db)
    CAPACITY_RAM_MB, CAPACITY_CPU_MILLIS = admission_limits()
    if (used_ram + requested_ram > CAPACITY_RAM_MB
            or used_cpu + requested_cpu > CAPACITY_CPU_MILLIS):
        raise HTTPException(422, {
            'message': 'Host capacity full: %s MiB / %s milliCPU admission '
                       'envelope is exhausted' % (CAPACITY_RAM_MB,
                                                  CAPACITY_CPU_MILLIS),
            'code': 'capacity_runtime',
            'requested': {'ram_mb': requested_ram, 'cpu_millis': requested_cpu},
            'used': {'ram_mb': used_ram, 'cpu_millis': used_cpu},
            'limits': {'ram_mb': CAPACITY_RAM_MB,
                       'cpu_millis': CAPACITY_CPU_MILLIS}})


def node_majors():
    """Installed Node.js majors, newest first (the shared NVM folder)."""
    try:
        names = os.listdir(NODE_VERSIONS)
    except OSError:
        return []
    found = {int(match[1]) for match in (re.fullmatch(r'v(\d{2})\.\d+\.\d+', name) for name in names) if match}
    return sorted(found, reverse=True)


def python_versions():
    """Installed Python versions, newest first."""
    return sorted(python_rules.installed(), key=python_rules.order, reverse=True)


def site_types(limits, apps_used):
    """What a new site may be under these plan limits, for the wizards' picker."""
    full = count_limit_error(limits, 'apps', apps_used, 1)
    php = [version for version in reversed(php_version_api.installed_versions())
           if php_version_api.plan_allows(limits, version)]
    wanted = str(limits.get('php_version') or limits.get('php_version_default') or php_version_api.DEFAULT_VERSION)
    versions = {'node': [str(major) for major in node_majors()], 'python': python_versions(), 'dotnet': dotnet_rules.installed()}
    out = [{'value': 'php', 'versions': php, 'default': wanted if wanted in php else None, 'reason': None}]
    for kind in APP_RUNTIMES:
        have = versions[kind]
        reason = full or (None if have else 'Sunucuda kurulu %s sürümü yok' % APP_TITLES[kind])
        have = [] if kind == 'dotnet' else have             # a .NET project says itself which one it needs
        out.append({'value': kind, 'versions': have, 'default': have[0] if have else None, 'reason': reason})
    return [dict(item, allowed=item['reason'] is None) for item in out]


def set_version(db, site_id, runtime, version, limits):
    """Version chosen in the wizard; None keeps the plan's or server's default."""
    if not version:
        return
    if runtime == 'php':
        if version not in php_version_api.installed_versions() \
                or not php_version_api.plan_allows(limits, version):
            raise HTTPException(422, 'PHP %s bu planda ya da sunucuda yok' % version)
        db.execute('UPDATE site_php_settings SET php_version=%s WHERE site_id=%s', (version, site_id))
    elif runtime in ('node', 'python'):
        if version not in ({str(major) for major in node_majors()} if runtime == 'node' else python_versions()):
            raise HTTPException(422, '%s %s sunucuda kurulu değil' % (APP_TITLES[runtime], version))
        db.execute('UPDATE sites SET runtime_version=%s WHERE id=%s', (version, site_id))
    else:
        raise HTTPException(422, '.NET sürümü seçilmez; projenin istediği sürüm kullanılır')


def limit_int(limits, key):
    try:
        return int(limits.get(key) or 0)
    except (TypeError, ValueError):
        return 0


def database_limit(limits):
    """The plan's max_databases as an int, or None when the snapshot has none."""
    value = (limits or {}).get('max_databases')
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value


def database_quota_error(limits, used):
    """None when one more database fits the plan, else a Turkish message.

    max_databases is a per-subscription total (same counter as _usage and
    _violations). The panel DB API and the installers both use this, so
    zero/limit semantics cannot drift. An unknown allowance (no key) is not an
    error here: callers keep their own legacy cap or validate later."""
    maximum = database_limit(limits)
    if maximum is None:
        return None
    if maximum < 1:
        return 'Planınızda veritabanı hakkı yok; planı yükseltin.'
    if used >= maximum:
        return ('Veritabanı sınırına ulaşıldı: planınız en fazla %d veritabanına '
                'izin veriyor (kullanılan: %d).' % (maximum, used))
    return None


def count_limit_error(limits, resource, used, amount=1):
    """None when `amount` more of a count resource (cron, ftp_users, apps) fits
    the effective limits, else the Turkish refusal. Null limit = unlimited."""
    key = {value: key for key, value in COUNT_RESOURCES.items()}[resource]
    maximum = limit_value(limits, key)
    if maximum is None:
        return None
    label = COUNT_LABELS[resource]
    if maximum < 1:
        return 'Aboneliğinizde %s hakkı yok; planı yükseltin ya da ek paket alın.' % label
    if used + amount > maximum:
        return ('%s sınırına ulaşıldı (kullanılan: %d, sınır: %d). Planı yükseltin '
                'ya da ek paket alın.' % (label[0].upper() + label[1:], used, maximum))
    return None


def count_usage(db, subscription_id, resource):
    """Live count of one count resource of a subscription."""
    if resource == 'cron':
        return int(db.execute(
            'SELECT count(*)::int AS n FROM site_cron_jobs j JOIN sites s ON s.id=j.site_id'
            ' WHERE s.subscription_id=%s', (str(subscription_id),)).fetchone()['n'])
    if resource == 'apps':
        return int(db.execute(
            'SELECT count(*)::int AS n FROM sites WHERE subscription_id=%s AND kind = ANY(%s)',
            (str(subscription_id), list(APP_RUNTIMES))).fetchone()['n'])
    if resource == 'containers':
        return int(db.execute('SELECT count(*)::int AS n FROM docker_apps WHERE subscription_id=%s',
                              (str(subscription_id),)).fetchone()['n'])
    if resource == 'public_ports':
        return int(db.execute(
            "SELECT count(*)::int AS n FROM docker_apps a, jsonb_array_elements(a.ports) p"
            " WHERE a.subscription_id=%s AND (p->>'public')::boolean", (str(subscription_id),)).fetchone()['n'])
    if resource == 'ftp_users':
        return int(db.execute('SELECT count(*)::int AS n FROM sftp_accounts a JOIN sites s ON s.id=a.site_id'
                              ' WHERE s.subscription_id=%s', (str(subscription_id),)).fetchone()['n'])
    raise ValueError('unknown count resource')


def enforce_count_limit(db, subscription_id, resource, amount=1):
    """409 with a Turkish message when the subscription cannot take `amount`
    more of `resource`. Call inside the creating transaction. No subscription
    (legacy site) = no plan gate."""
    if not subscription_id:
        return None
    sub = db.execute('SELECT limits,addon_limits FROM subscriptions WHERE id=%s',
                     (str(subscription_id),)).fetchone()
    if not sub:
        return None
    used = count_usage(db, subscription_id, resource)
    message = count_limit_error(row_limits(sub), resource, used, amount)
    if message:
        raise HTTPException(409, message)
    return used


def invoke_alias_helper(action, payload, timeout=60):
    """One exact helper command; the action and hostnames travel on stdin.

    sudoers pins the wrapper with no arguments, so argv never carries user
    input and the helper reads exactly one JSON document from stdin.
    """
    try:
        result = subprocess.run(
            ['/usr/bin/sudo', '-n', HELPER], input=json.dumps(payload).encode(),
            capture_output=True, timeout=timeout, check=False, env=ENV)
    except (OSError, subprocess.SubprocessError):
        raise RuntimeError('domain alias helper unavailable') from None
    try:
        data = json.loads(result.stdout or b'{}')
    except (ValueError, TypeError):
        raise RuntimeError('domain alias helper returned an invalid payload') from None
    if not isinstance(data, dict):
        raise RuntimeError('domain alias helper returned an invalid payload')
    return data


def _scope(user, prefix='sub'):
    """(SQL fragment, params) restricting subscriptions to the caller."""
    if user['role'] == 'superadmin' or user.get('legacy'):
        return 'TRUE', ()
    if user['role'] == 'reseller':
        return prefix + '.reseller_id = %s', (user['id'],)
    return prefix + '.owner_user_id = %s', (user['id'],)


def _iso(value):
    return value.isoformat() if hasattr(value, 'isoformat') else value


def _public_ip():
    try:
        from dns_api import load_dns_config
        return load_dns_config().get('public_ip')
    except Exception:  # noqa: BLE001 - informational only
        return None


def _domain_out(row):
    return {
        'id': str(row['id']),
        'subscription_id': str(row['subscription_id']),
        'hostname': str(row['hostname']),
        'kind': row['kind'],
        'parent_id': str(row['parent_domain_id']) if row.get('parent_domain_id') else None,
        'suspended_self': bool(row.get('suspended_self')),
        'docker_mode': bool(row.get('docker_mode')),
        'site_id': row.get('site_id'),
        'docroot': row.get('docroot'),
        'dns_enabled': row.get('dns_enabled', False),
        'mail_enabled': row.get('mail_enabled', False),
        'ssl_enabled': row.get('ssl_enabled', False),
        'status': row['status'],
        'created_at': _iso(row.get('created_at')),
        'updated_at': _iso(row.get('updated_at')),
    }


PLAN_PROFILES = ('micro', 'small')


def reseller_plan_keys(db, reseller_id):
    """Plans a reseller may use: the superadmin's list, or (no list) every plan
    except the hidden 'legacy' plan, which a reseller never gets."""
    rows = db.execute('SELECT plan_key FROM reseller_plans WHERE reseller_id=%s',
                      (reseller_id,)).fetchall()
    if rows:
        return {row['plan_key'] for row in rows} - {'legacy'}
    return {row['key'] for row in db.execute(
        "SELECT key FROM service_plans WHERE key <> 'legacy'").fetchall()}


def resolve_profile(profile, plan_key=None):
    """The plan's own profile; only a missing/unknown value falls back (legacy
    rows from before the column: key 'small' is small, anything else micro)."""
    if profile in PLAN_PROFILES:
        return profile
    return 'small' if plan_key == 'small' else 'micro'


def plan_profile(db, plan_key):
    """Runtime profile every site of a plan gets (service_plans.profile)."""
    row = db.execute('SELECT profile FROM service_plans WHERE key=%s',
                     (plan_key,)).fetchone()
    return resolve_profile(row and row.get('profile'), plan_key)


def plan_runtime(plan_key, profile=None, values=None):
    """What one site of this plan is given: ceilings, not reservations.
    ``values`` is the plan's resource profile (None = the template)."""
    profile = resolve_profile(profile, plan_key)
    if values is None:
        values = profile_template(profile)
    php = php_settings(values)
    ram, cpu = reservation(values)
    container_ram, container_cpu = container_limits(values)
    return {
        'profile': profile,
        'template': template_of(values),
        'values': dict(values),
        'reserve_ram_mb': ram, 'reserve_cpu_millis': cpu,
        'php': {key: php[key] for key in (
            'memory_max_mb', 'cpu_millis', 'max_children', 'memory_limit_mb',
            'upload_max_filesize_mb', 'post_max_size_mb', 'max_execution_time',
            'request_terminate_timeout', 'tasks_max')},
        'container': {'ram_mb': container_ram, 'cpu_millis': container_cpu},
    }


def plan_profile_input(profile, values, current=None):
    """``(template name, values)`` for a plan write, 422 in Turkish on error.

    Hand-edited ``values`` win; a template name alone fills its values
    (choosing Micro/Small in the form); neither keeps ``current``."""
    if values is not None:
        try:
            values = validate_plan_profile(values)
        except ValueError as error:
            raise HTTPException(422, str(error)) from None
        name = profile or (template_of(values) if template_of(values) != 'custom' else None)
        return name, values
    if profile is not None:
        return profile, profile_template(profile)
    return None, current


def _plan_out(row):
    return {
        'key': row['key'],
        'name': row['name'],
        'limits': row['limits'],
        'profile': resolve_profile(row.get('profile'), row['key']),
        'profile_values': plan_profile_values(row),
        'profile_template': template_of(plan_profile_values(row)),
        'runtime': plan_runtime(row['key'], row.get('profile'), plan_profile_values(row)),
        'is_default': row['is_default'],
        'created_at': _iso(row.get('created_at')),
        'updated_at': _iso(row.get('updated_at')),
    }


def _usage(db, subscription_id):
    """Count live resources. Disk comes from the project-quota report when the
    host enforces it (exact, whole site trees); otherwise it is the old
    per-site measurement and the flag stays approximate."""
    site_ids = [row['id'] for row in db.execute(
        'SELECT id FROM sites WHERE subscription_id=%s', (subscription_id,)).fetchall()]
    site_ids = site_ids or ['']
    domains = db.execute(
        'SELECT kind,count(*)::int AS n FROM domains'
        ' WHERE subscription_id=%s AND status <> %s GROUP BY kind',
        (subscription_id, 'deleted')).fetchall()
    kinds = {row['kind']: row['n'] for row in domains}
    databases = db.execute(
        'SELECT count(*)::int AS n FROM site_databases'
        ' WHERE site_id = ANY(%s) AND status <> %s',
        (site_ids, 'deleted')).fetchone()['n']
    hostnames = [str(row['hostname']) for row in db.execute(
        'SELECT hostname FROM domains WHERE subscription_id=%s AND status <> %s',
        (subscription_id, 'deleted')).fetchall()] or ['']
    mailboxes = db.execute(
        'SELECT count(*)::int AS n FROM mailboxes mb'
        ' JOIN mail_domains md ON md.id=mb.domain_id'
        ' WHERE (md.site_id = ANY(%s) OR md.domain = ANY(%s))',
        (site_ids, hostnames)).fetchone()['n']
    # Whole site trees from the kernel project-quota accounting when the host
    # enforces it; the old per-site measurement sum otherwise (databases and
    # mail are never part of the disk pool).
    disk_bytes, disk_source = quota.disk_usage(db, subscription_id)
    # Database and mail size pools (max_db_mb / max_mail_mb): the last 5-minute
    # measurement cached on the row by resource_quota.cycle (migration 066).
    sizes = db.execute('SELECT db_used_bytes,mail_used_bytes,db_write_locked'
                       ' FROM subscriptions WHERE id=%s', (subscription_id,)).fetchone() or {}
    return {
        'sites': len(site_ids) if site_ids != [''] else 0,
        'domains': sum(kinds.values()),
        'addon': kinds.get('addon', 0),
        'subdomains': kinds.get('subdomain', 0),
        'aliases': kinds.get('alias', 0),
        'databases': databases,
        'mailboxes': mailboxes,
        'disk_bytes': int(disk_bytes),
        'disk_source': disk_source,
        'approximate': disk_source != 'quota',
        'docker_ram_mb': int(db.execute(
            'SELECT coalesce(sum(memory_mb),0)::int AS n FROM docker_apps WHERE subscription_id=%s',
            (subscription_id,)).fetchone()['n']),
        'db_bytes': int(sizes.get('db_used_bytes') or 0),
        'mail_bytes': int(sizes.get('mail_used_bytes') or 0),
        'db_write_locked': bool(sizes.get('db_write_locked')),
        # Count limits (migration 067).
        **{resource: count_usage(db, subscription_id, resource)
           for resource in COUNT_RESOURCES.values()},
    }


def _save_usage(db, subscription_id):
    usage = _usage(db, subscription_id)
    db.execute('UPDATE subscriptions SET usage=%s,updated_at=now() WHERE id=%s',
               (json.dumps(usage), subscription_id))
    return usage


def _audit(db, user, event, subscription_id=None, domain_id=None, detail=None):
    db.execute(
        'INSERT INTO subscription_events(subscription_id,domain_id,actor_id,event,detail)'
        ' VALUES(%s,%s,%s,%s,%s)',
        (subscription_id, domain_id, (user or {}).get('id'), event,
         json.dumps(detail or {})))


def suspend_rows(db, subscription_id, source, reason=None):
    """Suspend an active subscription and its live domains. Returns False when
    the row was not active (already suspended keeps its original source)."""
    row = db.execute(
        "UPDATE subscriptions SET status='suspended',suspended_at=now(),"
        "suspend_reason=coalesce(%s,suspend_reason),suspend_source=%s"
        " WHERE id=%s AND status='active' RETURNING id,suspended_at",
        (reason, source, str(subscription_id))).fetchone()
    if not row:
        return False
    db.execute("UPDATE domains SET status='suspended',updated_at=now()"
               " WHERE subscription_id=%s AND status IN ('active','pending')",
               (str(subscription_id),))
    import notifications
    notifications.subscription_changed(db, subscription_id, 'suspend', source, reason,
                                       row.get('suspended_at'))
    return True


def resume_rows(db, subscription_id):
    """Resume a suspended subscription. A domain suspended on its own stays
    suspended (migration 041)."""
    row = db.execute(
        "UPDATE subscriptions SET status='active',suspended_at=NULL,"
        "suspend_reason=NULL,suspend_source=NULL"
        " WHERE id=%s AND status='suspended' RETURNING id,now() AS resumed_at",
        (str(subscription_id),)).fetchone()
    if not row:
        return False
    db.execute("UPDATE domains SET status='active',updated_at=now()"
               " WHERE subscription_id=%s AND status='suspended' AND NOT suspended_self",
               (str(subscription_id),))
    import notifications
    notifications.subscription_changed(db, subscription_id, 'resume', stamp=row.get('resumed_at'))
    return True


def _violations(usage, limits):
    checks = (
        ('max_sites', 'sites', usage['sites']),
        ('max_domains', 'domains', usage['domains']),
        ('max_addon', 'addon', usage['addon']),
        ('max_subdomains', 'subdomains', usage['subdomains']),
        ('max_aliases', 'aliases', usage['aliases']),
        ('max_databases', 'databases', usage['databases']),
        ('max_mailboxes', 'mailboxes', usage['mailboxes']),
        ('max_disk_mb', 'disk_mb', (usage['disk_bytes'] + 1048575) // 1048576),
    )
    found = [{'limit': key, 'resource': resource, 'current': current,
              'max': limit_int(limits, key)}
             for key, resource, current in checks
             if current > limit_int(limits, key)
             and not (key == 'max_disk_mb' and limit_int(limits, key) == 0)]
    # Size pools (0 = unlimited), measured usage against the plan value.
    for key, resource, used in (('max_db_mb', 'db_mb', usage.get('db_bytes', 0)),
                                ('max_mail_mb', 'mail_mb', usage.get('mail_bytes', 0)),
                                ('max_docker_ram_mb', 'docker_ram_mb',
                                 usage.get('docker_ram_mb', 0) * 1048576)):
        maximum = limit_int(limits, key)
        current = (int(used or 0) + 1048575) // 1048576
        if maximum > 0 and current > maximum:
            found.append({'limit': key, 'resource': resource, 'current': current,
                          'max': maximum})
    # Count keys (migration 067): null/absent = unlimited, 0 = none.
    for key, resource in COUNT_RESOURCES.items():
        maximum = limit_value(limits, key)
        current = int(usage.get(resource, 0))
        if maximum is not None and current > maximum:
            found.append({'limit': key, 'resource': resource, 'current': current,
                          'max': maximum})
    return found


RESOURCE_LIMITS = {'sites': 'max_sites', 'domains': 'max_domains',
                   'addon': 'max_addon', 'subdomains': 'max_subdomains',
                   'aliases': 'max_aliases', 'databases': 'max_databases',
                   'mailboxes': 'max_mailboxes'}


def enforce_resource_limit(db, site_id, resource, amount=1):
    """Reusable admission gate for modules that create mailbox/DB resources.

    The mailbox and database APIs predate subscriptions and keep their own
    checks; this function lets them (or a later integration) enforce the owning
    subscription without importing private helpers. It raises 422 on overage.
    """
    site = db.execute('SELECT subscription_id FROM sites WHERE id=%s',
                      (str(site_id),)).fetchone()
    if not site or not site['subscription_id']:
        return None
    sub = db.execute('SELECT * FROM subscriptions WHERE id=%s',
                     (str(site['subscription_id']),)).fetchone()
    if not sub or sub['status'] != 'active':
        raise HTTPException(409, 'Subscription is not active')
    usage = _usage(db, str(sub['id']))
    limits = row_limits(sub)
    if resource == 'disk_bytes':
        disk_limit = limit_int(limits, 'max_disk_mb') * 1048576
        if disk_limit and usage['disk_bytes'] + int(amount) > disk_limit:
            raise HTTPException(422, 'Bu işlem plan disk sınırını aşar; yer açın ya da planı yükseltin')
        return usage
    key = RESOURCE_LIMITS.get(resource)
    if key is None:
        raise HTTPException(422, 'Unknown subscription resource')
    current = usage.get(resource, 0)
    if current + int(amount) > limit_int(limits, key):
        raise HTTPException(422, limit_message(key, current, limit_int(limits, key)))
    return usage


def ensure_default_subscription(db, owner, site_id, hostname, actor_id=None, kind=None):
    """Dual-write for the legacy `POST /sites` path.

    The site keeps its response shape; the row additionally gets a subscription
    and a primary domain so the model has no orphan runtimes. Runs inside the
    caller's serialized transaction.
    """
    plan = db.execute('SELECT * FROM service_plans WHERE key=%s', ('micro',)).fetchone()
    if not plan:
        return None
    # A brand-new subscription: any live domain at, below or above this name
    # belongs to someone else (the caller's transaction rolls the site back).
    require_hostname_free_of_others(db, hostname)
    sub_id, domain_id = str(uuid4()), str(uuid4())
    limits = dict(plan['limits'])
    db.execute(
        'INSERT INTO subscriptions(id,owner_user_id,reseller_id,plan_key,limits,usage,'
        ' hosting_kind,status) VALUES(%s,%s,%s,%s,%s,%s,%s,%s)',
        (sub_id, owner.get('id'), owner.get('reseller_id'), 'micro', json.dumps(limits),
         '{}', 'standard', 'active'))
    # Profile snapshot = what the site was admitted with (its fixed template).
    site = db.execute('SELECT profile FROM sites WHERE id=%s', (site_id,)).fetchone()
    db.execute('UPDATE subscriptions SET profile_values=%s WHERE id=%s',
               (json.dumps(profile_template((site or {}).get('profile') or 'micro')), sub_id))
    db.execute(
        'INSERT INTO domains(id,subscription_id,hostname,kind,site_id,docroot,'
        ' dns_enabled,mail_enabled,ssl_enabled,status)'
        ' VALUES(%s,%s,%s,%s,%s,%s,false,false,true,%s)',
        (domain_id, sub_id, hostname, 'primary', site_id,
         default_docroot(site_id, hostname), 'pending'))
    db.execute('UPDATE sites SET subscription_id=%s WHERE id=%s', (sub_id, site_id))
    db.execute('UPDATE subscriptions SET primary_domain_id=%s WHERE id=%s',
               (domain_id, sub_id))
    _audit(db, {'id': actor_id}, 'subscription.create', sub_id, domain_id,
           {'source': 'legacy-site', 'hostname': hostname})
    _save_usage(db, sub_id)
    return sub_id


PHP_PROFILE_COLUMNS = ('max_children', 'memory_limit_mb', 'max_requests', 'max_execution_time',
                       'request_terminate_timeout', 'upload_max_filesize_mb',
                       'post_max_size_mb', 'tasks_max', 'cpu_millis', 'memory_max_mb')


def default_php_profile_call(verb, site_id):
    from php_hardening import invoke_php_helper
    return invoke_php_helper(verb, site_id)


def profile_diff(current, target):
    return {key: {'from': current.get(key), 'to': target.get(key)}
            for key in PROFILE_KEYS if current.get(key) != target.get(key)}


def _write_php_row(db, site_id, values):
    db.execute('UPDATE site_php_settings SET ' + ','.join(k + '=%s' for k in PHP_PROFILE_COLUMNS)
               + ',updated_at=now() WHERE site_id=%s',
               (*[values[k] for k in PHP_PROFILE_COLUMNS], site_id))


def apply_profile_to_sites(connect, subscription_id, values, php_call=None):
    """Bring every site of a subscription to its resource profile snapshot.

    Called by "Planı eşitle" and a plan change after the snapshot is stored.
    * reservation: ``sites.ram_mb/cpu_millis`` (admission counter only);
    * PHP: ``site_php_settings`` (seeded rows take the new values, overridden
      rows keep what is under the new ceiling and are clamped above it), then
      the hardening helper re-renders pool + slice from that row; a failed
      apply restores the previous row, as PUT /sites/{id}/php does;
    * Node/Python/.NET: ``sites.container_ram_mb/cpu_millis``, the ceiling
      cloudpanel-node gives the application.
    Only ready sites are touched on the host; pending ones read the new rows.
    """
    php_call = php_call or default_php_profile_call
    reserve_ram, reserve_cpu = reservation(values)
    target_ram, target_cpu = container_limits(values)
    report, php_jobs = [], []
    with connect() as db:
        serialize(db)
        rows = db.execute(
            'SELECT s.id,s.domain,s.kind,s.state,s.profile,s.ram_mb,s.cpu_millis,'
            ' s.container_ram_mb,s.container_cpu_millis,p.site_id AS php_row,'
            ' p.max_children,p.memory_limit_mb,p.max_requests,p.max_execution_time,'
            ' p.request_terminate_timeout,p.upload_max_filesize_mb,p.post_max_size_mb,'
            ' p.tasks_max,p.cpu_millis AS php_cpu_millis,p.memory_max_mb,p.overridden_by'
            ' FROM sites s LEFT JOIN site_php_settings p ON p.site_id=s.id'
            " WHERE s.subscription_id=%s AND s.kind IS NOT NULL AND s.state<>'deleting'"
            ' ORDER BY s.domain', (str(subscription_id),)).fetchall()
        for row in rows:
            site_id = str(row['id'])
            entry = {'site_id': site_id, 'domain': row['domain'], 'kind': row['kind'],
                     'state': row['state']}
            if (row['ram_mb'], row['cpu_millis']) != (reserve_ram, reserve_cpu):
                db.execute('UPDATE sites SET ram_mb=%s,cpu_millis=%s WHERE id=%s',
                           (reserve_ram, reserve_cpu, site_id))
                entry['reserve'] = {'from': [row['ram_mb'], row['cpu_millis']],
                                    'to': [reserve_ram, reserve_cpu]}
            if row['kind'] == 'php':
                if row['php_row'] is None:
                    target = php_settings(values)
                    db.execute(
                        'INSERT INTO site_php_settings(site_id,' + ','.join(PHP_PROFILE_COLUMNS)
                        + ') VALUES(%s' + ',%s' * len(PHP_PROFILE_COLUMNS) + ')'
                        ' ON CONFLICT (site_id) DO NOTHING',
                        (site_id, *[target[k] for k in PHP_PROFILE_COLUMNS]))
                    current = None
                else:
                    current = {k: row[k] for k in PHP_PROFILE_COLUMNS if k != 'cpu_millis'}
                    current['cpu_millis'] = row['php_cpu_millis']
                    target = clamp_php_settings(current, values, bool(row['overridden_by']))
                    if target != current:
                        _write_php_row(db, site_id, target)
                if current != target:
                    entry['php'] = {'status': 'saved', 'to': target}
                    if current is not None and row['overridden_by']:
                        entry['php']['clamped'] = sorted(
                            k for k in PHP_PROFILE_COLUMNS if target[k] < current[k])
                    if row['state'] == 'ready':
                        php_jobs.append((entry, site_id, current))
            else:
                default_ram, default_cpu = PROFILES.get(row['kind'], PROFILES['node']).get(
                    row['profile'] or 'micro', PROFILES['node']['micro'])
                live = (row['container_ram_mb'] or default_ram,
                        row['container_cpu_millis'] or default_cpu)
                if (row['container_ram_mb'], row['container_cpu_millis']) != (target_ram, target_cpu):
                    db.execute('UPDATE sites SET container_ram_mb=%s,container_cpu_millis=%s'
                               ' WHERE id=%s', (target_ram, target_cpu, site_id))
                    if live != (target_ram, target_cpu):
                        entry['container'] = {'from': list(live), 'to': [target_ram, target_cpu],
                                              'status': 'saved'}
            report.append(entry)
    for entry, site_id, previous in php_jobs:
        try:
            php_call('apply', site_id)
            entry['php']['status'] = 'applied'
        except Exception:  # noqa: BLE001 - keep the DB and the live pool in step
            if previous is not None:
                with connect() as db:
                    _write_php_row(db, site_id, previous)
                try:
                    php_call('apply', site_id)
                except Exception:  # noqa: BLE001
                    pass
            entry['php']['status'] = 'failed'
            entry['php']['error'] = 'PHP sınırları uygulanamadı; önceki ayarlar korundu'
    failed = [entry['site_id'] for entry in report
              if (entry.get('php') or {}).get('status') == 'failed']
    return {'sites': report, 'failed': failed,
            'changed': any(len(entry) > 4 for entry in report)}


def install_subscriptions(app, connect, authenticate, superadmin, admit, start,
                          alias_helper=None, plan_limits_fn=None):
    """Mount the M1 subscription/domain surface.

    ``admit`` and ``start`` are the existing site admission seams from
    ``app.py``: admit inserts the site + php settings + job in the current
    transaction, start schedules the same provisioner after commit.
    """
    limits_fn = plan_limits_fn or plan_limits
    call_alias = alias_helper or invoke_alias_helper

    def run_profile_apply(subscription_id, values, user, reason):
        """Resource profile snapshot -> existing sites (after the commit)."""
        result = apply_profile_to_sites(
            connect, subscription_id, values,
            getattr(app.state, 'profile_php_helper', None))
        try:
            with connect() as db:
                _audit(db, user, 'subscription.profile-apply', subscription_id,
                       detail={'reason': reason, 'changed': result['changed'],
                               'failed': result['failed']})
        except Exception:  # noqa: BLE001 - the audit row must not fail the change
            pass
        return result

    def call_domain_alias(action, hostname, target):
        try:
            data = call_alias(action, {'action': action, 'hostname': hostname,
                                       'target_domain': target})
        except HTTPException:
            raise
        except Exception:  # noqa: BLE001 - helper failures are opaque
            raise HTTPException(
                503, 'Domain alias helper is not installed or failed; '
                     'an administrator must run ops/cloudpanel-domain-alias') from None
        if not isinstance(data, dict):
            raise HTTPException(503, 'Domain alias helper returned an invalid payload')
        if data.get('status') not in (None, 'ok'):
            # The installed helper reports {"status":"error","error":"code: text"}.
            raw = str(data.get('error') or data.get('message')
                      or 'Domain alias operation failed')[:300]
            code = str(data.get('code') or raw.split(':', 1)[0])
            message = raw.split(':', 1)[1].strip() if ':' in raw else raw
            if code in ('hostname_in_use', 'taken', 'conflict', 'in_use'):
                raise HTTPException(409, message)
            if code in ('target_vhost_missing', 'not_found', 'site'):
                raise HTTPException(404, message)
            if code in ('alias_is_target', 'apex_of_zone', 'invalid_hostname',
                        'invalid_request', 'invalid_action', 'invalid',
                        'confirm', 'unsupported', 'sans_limit', 'sans_empty'):
                raise HTTPException(422, message)
            raise HTTPException(503, message)
        return data

    def load_subscription(db, user, subscription_id):
        if not UUID_RE.match(str(subscription_id)):
            raise HTTPException(404, 'Subscription not found')
        where, params = _scope(user, 'sub')
        row = db.execute(
            'SELECT sub.*,p.name AS plan_name,d.hostname AS primary_hostname,'
            ' u.username AS owner_username'
            ' FROM subscriptions sub'
            ' LEFT JOIN service_plans p ON p.key=sub.plan_key'
            ' LEFT JOIN domains d ON d.id=sub.primary_domain_id'
            ' LEFT JOIN users u ON u.id=sub.owner_user_id'
            ' WHERE sub.id=%s AND (' + where + ')', (str(subscription_id), *params)).fetchone()
        if not row or row['status'] == 'deleted':
            raise HTTPException(404, 'Subscription not found')
        return row

    def load_domain(db, user, domain_id):
        if not UUID_RE.match(str(domain_id)):
            raise HTTPException(404, 'Domain not found')
        where, params = _scope(user, 'sub')
        row = db.execute(
            'SELECT d.*,sub.owner_user_id,sub.reseller_id,sub.status AS subscription_status,'
            ' sub.hosting_kind,sub.plan_key,sub.limits,sub.addon_limits,sub.primary_domain_id,'
            ' sub.owner_user_id AS subscription_owner,pd.hostname AS primary_hostname,'
            ' p.name AS plan_name,u.username AS owner_username'
            ' FROM domains d JOIN subscriptions sub ON sub.id=d.subscription_id'
            ' LEFT JOIN domains pd ON pd.id=sub.primary_domain_id'
            ' LEFT JOIN service_plans p ON p.key=sub.plan_key'
            ' LEFT JOIN users u ON u.id=sub.owner_user_id'
            ' WHERE d.id=%s AND (' + where + ')', (str(domain_id), *params)).fetchone()
        if not row or row['status'] == 'deleted' or row['subscription_status'] == 'deleted':
            raise HTTPException(404, 'Domain not found')
        return row

    def subscription_out(row, usage=None):
        return {
            'id': str(row['id']),
            'owner_user_id': row['owner_user_id'],
            'owner_username': row.get('owner_username'),
            'reseller_id': row['reseller_id'],
            'plan_key': row['plan_key'],
            'plan_name': row.get('plan_name'),
            # Effective limits (plan snapshot + override + add-ons, limits_core);
            # base_limits is the editable snapshot, addon_limits the add-on sum.
            'limits': row_limits(row),
            'base_limits': row['limits'],
            'addon_limits': row.get('addon_limits') or {},
            'usage': usage if usage is not None else row['usage'],
            'hosting_kind': row['hosting_kind'],
            'primary_domain_id': str(row['primary_domain_id']) if row.get('primary_domain_id') else None,
            'primary_hostname': str(row['primary_hostname']) if row.get('primary_hostname') else None,
            'status': row['status'],
            'created_at': _iso(row.get('created_at')),
            'updated_at': _iso(row.get('updated_at')),
            'suspended_at': _iso(row.get('suspended_at')),
            'suspend_reason': row.get('suspend_reason'),
            'suspend_source': row.get('suspend_source'),
            'billing_enabled': bool(row.get('billing_enabled')),
            'traffic_policy': row.get('traffic_policy') or 'allow',
            # Resource profile snapshot (null = follows the plan's values).
            'profile_values': row.get('profile_values'),
        }

    def require_mutation(user):
        if user['role'] == 'customer':
            raise HTTPException(403, 'Subscription changes require an administrator or reseller')
        if user.get('legacy'):
            raise HTTPException(403, 'A user session is required')

    def active_subscription(row):
        if row['status'] != 'active':
            raise HTTPException(409, 'Subscription is not active')

    def require_standard(row):
        if row['hosting_kind'] != 'standard':
            raise HTTPException(422, 'This hosting kind does not support runtime domains')

    def hostname_free(db, hostname, ignore=None):
        # Deleted rows are retained for audit, so they must not reserve a name.
        # Migration 022 makes the unique index partial on the same predicate.
        row = db.execute(
            "SELECT id FROM domains WHERE hostname=%s AND status<>'deleted'",
            (hostname,)).fetchone()
        if row and str(row['id']) != str(ignore or ''):
            raise HTTPException(409, 'Hostname is already assigned')
        # A retained runtime keeps sites.domain reserved even after its domain
        # row is deleted; an operator must run `clpctl site:delete` first. This
        # check is intentionally independent of the domain row's status.
        site = db.execute('SELECT id FROM sites WHERE domain=%s', (hostname,)).fetchone()
        if site and not row:
            raise HTTPException(409, 'Hostname is already assigned to a site')

    def enforce(db, sub, kind, amount=1):
        limits = row_limits(sub)
        usage = _usage(db, str(sub['id']))
        for key, resource, current in domain_kind_checks(usage, kind):
            if current + amount > limit_int(limits, key):
                raise HTTPException(
                    422, limit_message(key, current, limit_int(limits, key)))
        disk_limit = limit_int(limits, 'max_disk_mb') * 1048576
        if disk_limit and usage['disk_bytes'] > disk_limit:
            raise HTTPException(422, 'Plan disk sınırı dolu; yer açın ya da planı yükseltin')

    # ------------------------------------------------------------------ plans
    @app.get('/service-plans')
    def list_plans(user=Depends(authenticate)):
        with connect() as db:
            rows = db.execute(
                'SELECT p.*,count(sub.id)::int AS subscriptions FROM service_plans p'
                ' LEFT JOIN subscriptions sub ON sub.plan_key=p.key'
                ' AND sub.status <> %s WHERE (%s OR p.key <> %s)'
                ' GROUP BY p.key ORDER BY p.key',
                ('deleted', user['role'] == 'superadmin', 'legacy')).fetchall()
            used_ram, used_cpu = host_reservation(db)
            if user['role'] == 'reseller':
                allowed = reseller_plan_keys(db, user['id'])
                rows = [row for row in rows if row['key'] in allowed]
        limit_ram, limit_cpu = admission_limits()
        return {'plans': [{**_plan_out(row), 'subscriptions': row['subscriptions']}
                          for row in rows],
                'capacity': {'ram_mb': used_ram, 'ram_limit_mb': limit_ram,
                             'cpu_millis': used_cpu, 'cpu_limit_millis': limit_cpu},
                # Plan form: the ready-made templates and the value bounds.
                'profile_templates': profile_templates(),
                'profile_bounds': {key: list(PROFILE_BOUNDS[key]) for key in PROFILE_KEYS}}

    @app.post('/service-plans', status_code=201)
    def create_plan(body: PlanIn, user=Depends(authenticate)):
        superadmin(user)
        limits = limits_fn(body.limits)
        template, values = plan_profile_input(body.profile, body.profile_values,
                                              profile_template(body.profile or 'micro'))
        with connect() as db:
            serialize(db)
            try:
                if body.is_default:
                    db.execute('UPDATE service_plans SET is_default=false WHERE is_default')
                row = db.execute(
                    'INSERT INTO service_plans(key,name,limits,profile,is_default)'
                    ' VALUES(%s,%s,%s,%s,%s) RETURNING *',
                    (body.key or plan_key_from_name(body.name), body.name,
                     json.dumps(limits), body.profile or 'micro',
                     body.is_default)).fetchone()
            except UniqueViolation:
                raise HTTPException(409, 'Plan key already exists') from None
            row = db.execute(
                'UPDATE service_plans SET profile=%s,profile_values=%s WHERE key=%s RETURNING *',
                (template or row['profile'], json.dumps(values), row['key'])).fetchone()
            _audit(db, user, 'plan.create', detail={'plan_key': row['key']})
        return _plan_out(row)

    @app.patch('/service-plans/{key}')
    def patch_plan(key: str, body: PlanPatch, user=Depends(authenticate)):
        superadmin(user)
        with connect() as db:
            serialize(db)
            current = db.execute('SELECT * FROM service_plans WHERE key=%s', (key,)).fetchone()
            if not current:
                raise HTTPException(404, 'Plan not found')
            limits = limits_fn(body.limits) if body.limits is not None else current['limits']
            name = body.name if body.name is not None else current['name']
            is_default = body.is_default if body.is_default is not None else current['is_default']
            profile = body.profile or resolve_profile(current.get('profile'), key)
            if is_default:
                db.execute('UPDATE service_plans SET is_default=false WHERE is_default AND key<>%s',
                           (key,))
            template, values = plan_profile_input(body.profile, body.profile_values,
                                                  plan_profile_values(current))
            row = db.execute(
                'UPDATE service_plans SET name=%s,limits=%s,profile=%s,is_default=%s,'
                ' updated_at=now() WHERE key=%s RETURNING *',
                (name, json.dumps(limits), template or profile, is_default, key)).fetchone()
            # Existing subscriptions keep their snapshot until "Planı eşitle".
            row = db.execute('UPDATE service_plans SET profile_values=%s WHERE key=%s RETURNING *',
                             (json.dumps(values), key)).fetchone()
            _audit(db, user, 'plan.update', detail={'plan_key': key})
        return _plan_out(row)

    # ---------------------------------------------------------------- add-ons
    # Plesk-style add-on packages (migration 067, docs/service-plans.md §11).
    # Superadmin defines and attaches them; effective limits are resolved only
    # by limits_core.effective_limits(limits, addon_limits).
    def addon_limit_keys():
        return set(LIMIT_KEYS) | set(OPTIONAL_LIMIT_KEYS) | set(COUNT_LIMIT_KEYS)

    def addon_limits_doc(value):
        if not isinstance(value, dict) or not value:
            raise HTTPException(422, 'Ek paket en az bir sınır eklemeli')
        unknown = set(value) - addon_limit_keys()
        if unknown:
            raise HTTPException(422, 'Unknown limit keys: ' + ', '.join(sorted(unknown)))
        for key, item in value.items():
            if isinstance(item, bool) or not isinstance(item, int) or not 1 <= item <= 1000000:
                raise HTTPException(422, 'Ek paket değeri pozitif bir tam sayı olmalı: ' + key)
        return dict(value)

    def addon_price(db, price, currency):
        if price in (None, ''):
            return None, None
        import billing_core
        try:
            amount = billing_core.money(price)
        except ValueError:
            raise HTTPException(422, 'Geçersiz fiyat') from None
        if amount < 0:
            raise HTTPException(422, 'Geçersiz fiyat')
        code = str(currency or '').upper()
        if not db.execute('SELECT 1 FROM billing_currencies WHERE code=%s', (code,)).fetchone():
            raise HTTPException(422, 'Fiyat için geçerli bir para birimi seçin')
        return amount, code

    def addon_out(row):
        price = row.get('price')
        return {'key': row['key'], 'name': row['name'], 'limits': row['limits'] or {},
                'price': None if price is None else '%.2f' % price,
                'currency': row.get('currency'), 'active': bool(row['active']),
                'subscriptions': int(row.get('subscriptions') or 0),
                'created_at': _iso(row.get('created_at')),
                'updated_at': _iso(row.get('updated_at'))}

    def addon_sum(db, subscription_id, replace=None):
        """Summed add-on limits of a subscription; ``replace`` = {addon_key:
        quantity or 0} previews an attach/detach without writing."""
        rows = db.execute(
            'SELECT sa.addon_key,sa.quantity,a.limits FROM subscription_addons sa'
            ' JOIN service_addons a ON a.key=sa.addon_key WHERE sa.subscription_id=%s',
            (str(subscription_id),)).fetchall()
        items = {row['addon_key']: [row['limits'], row['quantity']] for row in rows}
        for key, quantity in (replace or {}).items():
            if quantity:
                limits = items.get(key, [None])[0]
                if limits is None:
                    limits = db.execute('SELECT limits FROM service_addons WHERE key=%s',
                                        (key,)).fetchone()['limits']
                items[key] = [limits, quantity]
            else:
                items.pop(key, None)
        return addon_totals(items.values())

    def store_addon_sum(db, subscription_id):
        total = addon_sum(db, subscription_id)
        db.execute('UPDATE subscriptions SET addon_limits=%s,updated_at=now() WHERE id=%s',
                   (json.dumps(total), str(subscription_id)))
        return total

    def sub_addons_out(db, subscription_id):
        rows = db.execute(
            'SELECT sa.addon_key,sa.quantity,sa.created_at,a.name,a.limits,a.price,a.currency,a.active'
            ' FROM subscription_addons sa JOIN service_addons a ON a.key=sa.addon_key'
            ' WHERE sa.subscription_id=%s ORDER BY a.name', (str(subscription_id),)).fetchall()
        return [{'addon_key': row['addon_key'], 'name': row['name'], 'quantity': row['quantity'],
                 'limits': row['limits'] or {}, 'active': bool(row['active']),
                 'price': None if row['price'] is None else '%.2f' % row['price'],
                 'currency': row['currency'], 'created_at': _iso(row['created_at'])}
                for row in rows]

    @app.get('/service-addons')
    def list_addons(user=Depends(authenticate)):
        if user['role'] not in ('superadmin', 'reseller') or user.get('legacy'):
            raise HTTPException(403, 'Ek paketleri yönetici veya bayi görür')
        with connect() as db:
            rows = db.execute(
                'SELECT a.*,(SELECT count(*) FROM subscription_addons sa'
                ' JOIN subscriptions s ON s.id=sa.subscription_id'
                " WHERE sa.addon_key=a.key AND s.status<>'deleted')::int AS subscriptions"
                ' FROM service_addons a WHERE (%s OR a.active) ORDER BY a.name',
                (user['role'] == 'superadmin',)).fetchall()
        return {'addons': [addon_out(row) for row in rows]}

    @app.post('/service-addons', status_code=201)
    def create_addon(body: AddonIn, user=Depends(authenticate)):
        superadmin(user)
        limits = addon_limits_doc(body.limits)
        with connect() as db:
            serialize(db)
            price, currency = addon_price(db, body.price, body.currency)
            try:
                row = db.execute(
                    'INSERT INTO service_addons(key,name,limits,price,currency,active)'
                    ' VALUES(%s,%s,%s,%s,%s,%s) RETURNING *',
                    (body.key or plan_key_from_name(body.name), body.name, json.dumps(limits),
                     price, currency, body.active)).fetchone()
            except UniqueViolation:
                raise HTTPException(409, 'Bu anahtarla bir ek paket zaten var') from None
            _audit(db, user, 'addon.create', detail={'addon_key': row['key'], 'limits': limits})
        return addon_out(row)

    @app.patch('/service-addons/{key}')
    def patch_addon(key: str, body: AddonPatch, force: bool = Query(default=False),
                    user=Depends(authenticate)):
        """Editing the amounts re-sums every subscription using the add-on; a
        smaller package that would put one below its usage follows the
        downgrade rule (409 with the list, or force)."""
        superadmin(user)
        sent = body.model_dump(exclude_unset=True)
        disk_changed = []
        with connect() as db:
            serialize(db)
            current = db.execute('SELECT * FROM service_addons WHERE key=%s', (key,)).fetchone()
            if not current:
                raise HTTPException(404, 'Ek paket bulunamadı')
            limits = addon_limits_doc(body.limits) if body.limits is not None else current['limits']
            price, currency = current['price'], current['currency']
            if 'price' in sent or 'currency' in sent:
                price, currency = addon_price(db, sent.get('price', current['price']),
                                              sent.get('currency', current['currency']))
            db.execute('UPDATE service_addons SET name=%s,limits=%s,price=%s,currency=%s,'
                       'active=%s,updated_at=now() WHERE key=%s',
                       (body.name or current['name'], json.dumps(limits), price, currency,
                        current['active'] if body.active is None else body.active, key))
            if body.limits is not None and limits != current['limits']:
                subs = db.execute(
                    "SELECT s.* FROM subscriptions s JOIN subscription_addons sa"
                    " ON sa.subscription_id=s.id WHERE sa.addon_key=%s AND s.status<>'deleted'",
                    (key,)).fetchall()
                over = []
                for sub in subs:
                    total = addon_sum(db, sub['id'])
                    blocked = _violations(_usage(db, str(sub['id'])),
                                          effective_limits(sub['limits'], total))
                    if blocked:
                        over.append({'subscription_id': str(sub['id']), 'violations': blocked})
                if over and not force:
                    raise HTTPException(409, {
                        'message': 'Bu değişiklik bazı aboneliklerin kullanımını sınırın üzerine çıkarır.',
                        'code': 'usage_over_limits', 'subscriptions': over,
                        'force_allowed': True})
                for sub in subs:
                    before = row_limits(sub).get('max_disk_mb')
                    store_addon_sum(db, sub['id'])
                    fresh = db.execute('SELECT limits,addon_limits FROM subscriptions WHERE id=%s',
                                       (str(sub['id']),)).fetchone()
                    if row_limits(fresh).get('max_disk_mb') != before:
                        disk_changed.append(str(sub['id']))
                for item in over:
                    _audit(db, user, 'subscription.limits-forced', item['subscription_id'],
                           detail={'reason': 'addon-edit', 'addon_key': key,
                                   'violations': item['violations'][:20]})
            _audit(db, user, 'addon.update', detail={'addon_key': key, 'fields': sorted(sent)})
            row = db.execute('SELECT * FROM service_addons WHERE key=%s', (key,)).fetchone()
        for subscription_id in disk_changed:
            quota.apply_subscription(connect, subscription_id, actor_id=user.get('id'),
                                     reason='addon-change', retag=False)
        return addon_out(row)

    @app.delete('/service-addons/{key}', status_code=204)
    def delete_addon(key: str, user=Depends(authenticate)):
        superadmin(user)
        with connect() as db:
            serialize(db)
            if db.execute('SELECT 1 FROM subscription_addons WHERE addon_key=%s LIMIT 1',
                          (key,)).fetchone():
                raise HTTPException(409, 'Ek paket aboneliklere bağlı; önce aboneliklerden '
                                         'kaldırın ya da pasif yapın')
            if not db.execute('DELETE FROM service_addons WHERE key=%s RETURNING key',
                              (key,)).fetchone():
                raise HTTPException(404, 'Ek paket bulunamadı')
            _audit(db, user, 'addon.delete', detail={'addon_key': key})

    @app.get('/subscriptions/{subscription_id}/addons')
    def list_subscription_addons(subscription_id: str, user=Depends(authenticate)):
        with connect() as db:
            row = load_subscription(db, user, subscription_id)
            return {'addons': sub_addons_out(db, row['id']),
                    'base_limits': row['limits'], 'addon_limits': row.get('addon_limits') or {},
                    'limits': row_limits(row)}

    def change_subscription_addon(subscription_id, addon_key, quantity, force, user):
        """quantity 0 = detach. Lowering effective limits under usage follows
        the downgrade rule; the kernel disk limit follows the new value."""
        superadmin(user)
        with connect() as db:
            serialize(db)
            row = load_subscription(db, user, subscription_id)
            addon = db.execute('SELECT * FROM service_addons WHERE key=%s',
                               (addon_key,)).fetchone()
            if not addon:
                raise HTTPException(404, 'Ek paket bulunamadı')
            existing = db.execute(
                'SELECT quantity FROM subscription_addons WHERE subscription_id=%s AND addon_key=%s',
                (str(row['id']), addon_key)).fetchone()
            if quantity and not addon['active'] and not existing:
                raise HTTPException(409, 'Pasif ek paket yeni aboneliğe eklenemez')
            if not quantity and not existing:
                raise HTTPException(404, 'Ek paket bu abonelikte yok')
            total = addon_sum(db, row['id'], {addon_key: quantity})
            previous = existing['quantity'] if existing else 0
            if quantity < previous:
                downgrade_check(db, user, row, row['limits'], total, force, 'addon-' + (
                    'detach' if not quantity else 'reduce'))
            if quantity:
                db.execute(
                    'INSERT INTO subscription_addons(subscription_id,addon_key,quantity,created_by)'
                    ' VALUES(%s,%s,%s,%s) ON CONFLICT (subscription_id,addon_key) DO UPDATE'
                    ' SET quantity=EXCLUDED.quantity,updated_at=now()',
                    (str(row['id']), addon_key, quantity, user.get('id')))
            else:
                db.execute('DELETE FROM subscription_addons WHERE subscription_id=%s'
                           ' AND addon_key=%s', (str(row['id']), addon_key))
            before = row_limits(row)
            stored = store_addon_sum(db, row['id'])
            after = effective_limits(row['limits'], stored)
            _audit(db, user, 'subscription.addon-' + ('attach' if quantity else 'detach'),
                   str(row['id']), detail={'addon_key': addon_key, 'quantity': quantity,
                                           'previous': previous})
            _save_usage(db, str(row['id']))
            addons = sub_addons_out(db, row['id'])
        out = {'addons': addons, 'base_limits': row['limits'], 'addon_limits': stored,
               'limits': after}
        if before.get('max_disk_mb') != after.get('max_disk_mb'):
            out['quota'] = quota.apply_subscription(
                connect, str(row['id']), actor_id=user.get('id'), reason='addon-change',
                retag=False)
        return out

    @app.post('/subscriptions/{subscription_id}/addons')
    def attach_subscription_addon(subscription_id: str, body: SubscriptionAddonIn,
                                  user=Depends(authenticate)):
        """Attach an add-on or set its quantity."""
        return change_subscription_addon(subscription_id, body.addon_key, body.quantity,
                                         body.force, user)

    @app.delete('/subscriptions/{subscription_id}/addons/{addon_key}')
    def detach_subscription_addon(subscription_id: str, addon_key: str,
                                  force: bool = Query(default=False),
                                  user=Depends(authenticate)):
        return change_subscription_addon(subscription_id, addon_key, 0, force, user)

    # ------------------------------------------------------ near-quota report
    def percent_used(used, maximum):
        if maximum is None:
            return None
        if maximum <= 0:
            return 1000.0 if used > 0 else None
        return round(used * 100.0 / maximum, 1)

    def subscription_pressure(db, sub, threshold):
        """Resources of one subscription at or above `threshold` % of the
        effective limits; unlimited ones never appear."""
        limits = row_limits(sub)
        usage = _usage(db, str(sub['id']))
        found = []
        for key, resource, used in (
                ('max_sites', 'sites', usage['sites']),
                ('max_domains', 'domains', usage['domains']),
                ('max_addon', 'addon', usage['addon']),
                ('max_subdomains', 'subdomains', usage['subdomains']),
                ('max_aliases', 'aliases', usage['aliases']),
                ('max_databases', 'databases', usage['databases']),
                ('max_mailboxes', 'mailboxes', usage['mailboxes']),
                *((key, resource, usage.get(resource, 0))
                  for key, resource in COUNT_RESOURCES.items())):
            maximum = limit_value(limits, key)
            if maximum == 0 and not used:
                continue
            pct = percent_used(int(used), maximum)
            if pct is not None and pct >= threshold:
                found.append({'limit': key, 'resource': resource, 'used': int(used),
                              'max': maximum, 'percent': pct})
        disk_mb = limit_value(limits, 'max_disk_mb')
        pct = percent_used(int(usage['disk_bytes']), disk_mb * 1048576 if disk_mb else None)
        if pct is not None and pct >= threshold:
            found.append({'limit': 'max_disk_mb', 'resource': 'disk_mb',
                          'used': (int(usage['disk_bytes']) + 1048575) // 1048576,
                          'max': disk_mb, 'percent': pct})
        # Size keys measured elsewhere (database/mail, migration 066) when present.
        for key, column in (('max_db_mb', 'db_used_bytes'), ('max_mail_mb', 'mail_used_bytes')):
            maximum = limit_value(limits, key)
            used_bytes = sub.get(column)
            if maximum and used_bytes is not None:
                pct = percent_used(int(used_bytes), maximum * 1048576)
                if pct >= threshold:
                    found.append({'limit': key, 'resource': key[4:], 'used':
                                  (int(used_bytes) + 1048575) // 1048576,
                                  'max': maximum, 'percent': pct})
        return sorted(found, key=lambda item: -item['percent'])

    @app.get('/subscription-reports/near-quota')
    def near_quota(threshold: int = Query(default=80, ge=1, le=100),
                   user=Depends(authenticate)):
        """"Kotaya yaklaşan abonelikler": superadmin sees all, a reseller only
        its own customers' subscriptions. Sorted by the worst percentage."""
        if user['role'] not in ('superadmin', 'reseller') or user.get('legacy'):
            raise HTTPException(403, 'Bu rapor yönetici veya bayi içindir')
        where, params = _scope(user, 'sub')
        out = []
        with connect() as db:
            rows = db.execute(
                'SELECT sub.*,p.name AS plan_name,d.hostname AS primary_hostname,'
                ' u.username AS owner_username FROM subscriptions sub'
                ' LEFT JOIN service_plans p ON p.key=sub.plan_key'
                ' LEFT JOIN domains d ON d.id=sub.primary_domain_id'
                ' LEFT JOIN users u ON u.id=sub.owner_user_id'
                " WHERE sub.status<>'deleted' AND (" + where + ')'
                ' ORDER BY sub.created_at LIMIT 2000', params).fetchall()
            for sub in rows:
                items = subscription_pressure(db, sub, threshold)
                if items:
                    out.append({'subscription_id': str(sub['id']),
                                'primary_hostname': str(sub['primary_hostname'])
                                if sub.get('primary_hostname') else None,
                                'owner_username': sub.get('owner_username'),
                                'plan_key': sub['plan_key'], 'plan_name': sub.get('plan_name'),
                                'status': sub['status'], 'worst_percent': items[0]['percent'],
                                'resources': items})
        out.sort(key=lambda item: (-item['worst_percent'], item['primary_hostname'] or ''))
        return {'threshold': threshold, 'subscriptions': out, 'total': len(out)}

    # ------------------------------------------------------------ menu/counts
    def counts_for(db, user):
        where, params = _scope(user, 'sub')
        if user['role'] == 'superadmin':
            site_filter, site_params = 'TRUE', ()
        elif user['role'] == 'reseller':
            site_filter, site_params = 's.owner_id IN (SELECT id FROM users WHERE reseller_id=%s)', (user['id'],)
        else:
            site_filter, site_params = 's.owner_id=%s', (user['id'],)
        sites = db.execute('SELECT count(*)::int AS n FROM sites s WHERE ' + site_filter,
                           site_params).fetchone()['n']
        domains = db.execute(
            'SELECT count(*)::int AS n FROM domains d JOIN subscriptions sub'
            ' ON sub.id=d.subscription_id WHERE d.status<>%s AND (' + where + ')',
            ('deleted', *params)).fetchone()['n']
        aliases = db.execute(
            'SELECT count(*)::int AS n FROM domains d JOIN subscriptions sub'
            ' ON sub.id=d.subscription_id WHERE d.kind=%s AND d.status<>%s AND ('
            + where + ')', ('alias', 'deleted', *params)).fetchone()['n']
        customers = db.execute(
            "SELECT count(*)::int AS n FROM users WHERE role='customer' AND deleted_at IS NULL AND (%s OR reseller_id=%s)",
            (user['role'] == 'superadmin', user['id'])).fetchone()['n']
        resellers = db.execute(
            "SELECT count(*)::int AS n FROM users WHERE role='reseller' AND deleted_at IS NULL AND %s",
            (user['role'] == 'superadmin',)).fetchone()['n']
        subscriptions = db.execute(
            'SELECT count(*)::int AS n FROM subscriptions sub WHERE sub.status<>%s AND ('
            + where + ')', ('deleted', *params)).fetchone()['n']
        mailboxes = db.execute(
            'SELECT count(*)::int AS n FROM mailboxes mb'
            ' JOIN mail_domains md ON md.id=mb.domain_id'
            ' WHERE (md.site_id IN (SELECT s.id FROM sites s WHERE '
            + site_filter + ')'
            ' OR md.domain IN (SELECT d.hostname::text FROM domains d'
            ' JOIN subscriptions sub ON sub.id=d.subscription_id'
            ' WHERE d.status<>%s AND (' + where + ')))',
            (*site_params, 'deleted', *params)).fetchone()['n']
        databases = db.execute(
            'SELECT count(*)::int AS n FROM site_databases sd JOIN sites s'
            ' ON s.id=sd.site_id WHERE sd.status<>%s AND ' + site_filter,
            ('deleted', *site_params)).fetchone()['n']
        # Site alerts resolve their owner from detail (domain/account/container/
        # subscription), so non-admin counts go through the same resolver as /alerts.
        from site_alerts_api import open_count
        site_alerts = open_count(db, user)
        open_alerts = (db.execute("SELECT count(*)::int AS n FROM alerts WHERE status='open'").fetchone()['n']
                       if user['role'] == 'superadmin' else site_alerts)
        jobs_open = db.execute(
            'SELECT count(*)::int AS n FROM jobs j WHERE j.status = ANY(%s) AND ('
            + ('TRUE' if user['role'] == 'superadmin' else
               'j.site_id IN (SELECT s.id FROM sites s WHERE ' + site_filter + ')') + ')',
            (list(RUNNING_JOBS), *(() if user['role'] == 'superadmin' else site_params))
        ).fetchone()['n']
        return {'sites': sites, 'domains': domains, 'customers': customers,
                'resellers': resellers, 'subscriptions': subscriptions,
                'mailboxes': mailboxes, 'databases': databases, 'aliases': aliases,
                'open_alerts': open_alerts, 'site_alerts': site_alerts, 'jobs_open': jobs_open}

    @app.get('/ui/counts')
    def ui_counts(user=Depends(authenticate)):
        with connect() as db:
            return counts_for(db, user)

    @app.get('/ui/menu')
    def ui_menu(user=Depends(authenticate)):
        with connect() as db:
            counts = counts_for(db, user)

        groups = []
        for group in MENU_TREE:
            roles = group.get('roles')
            if roles and user['role'] not in roles:
                continue
            items = []
            for item in group['items']:
                item_roles = item.get('roles')
                if item_roles and user['role'] not in item_roles:
                    continue
                count = counts.get(item['count']) if item.get('count') else None
                status = 'ok'
                if item['key'] == 'jobs' and counts['jobs_open']:
                    status = 'attention'
                elif item['key'] == 'health' and counts['open_alerts']:
                    status = 'attention'
                elif item['key'] == 'alerts' and counts['site_alerts']:
                    status = 'attention'
                items.append({'key': item['key'], 'label': item['label'],
                              'path': '/#' + group['key'] + '/' + item['key'],
                              'count': count, 'status': status,
                              'disabled': bool(item.get('disabled')),
                              'tooltip': item.get('tooltip')})
            if items:
                groups.append({'key': group['key'], 'label': group['label'],
                               'items': items})
        return {'role': user['role'], 'groups': groups}

    # ---------------------------------------------------------- subscriptions
    @app.get('/subscriptions')
    def list_subscriptions(status: str | None = Query(default=None, max_length=16),
                           owner: str | None = Query(default=None, max_length=64),
                           q: str | None = Query(default=None, max_length=64),
                           page: int = Query(default=1, ge=1),
                           page_size: int = Query(default=25, ge=1, le=100),
                           user=Depends(authenticate)):
        where, params = _scope(user, 'sub')
        clauses, values = [where], list(params)
        if status:
            if status not in ('active', 'suspended', 'deleted'):
                raise HTTPException(422, 'Unknown subscription status')
            clauses.append('sub.status=%s')
            values.append(status)
        else:
            # Deleted subscriptions no longer exist on the server; the
            # administrator sees them only through ?status=deleted.
            clauses.append("sub.status <> 'deleted'")
        if status == 'deleted' and user['role'] != 'superadmin':
            clauses.append('FALSE')
        if owner:
            clauses.append('(sub.owner_user_id=%s OR u.username ILIKE %s)')
            values.extend((owner, '%' + owner + '%'))
        if q:
            clauses.append('(d.hostname::text ILIKE %s OR u.username ILIKE %s)')
            values.extend(('%' + q + '%', '%' + q + '%'))
        where_sql = ' AND '.join('(' + clause + ')' for clause in clauses)
        with connect() as db:
            total = db.execute(
                'SELECT count(*)::int AS n FROM subscriptions sub'
                ' LEFT JOIN domains d ON d.id=sub.primary_domain_id'
                ' LEFT JOIN users u ON u.id=sub.owner_user_id WHERE ' + where_sql,
                values).fetchone()['n']
            rows = db.execute(
                'SELECT sub.*,p.name AS plan_name,d.hostname AS primary_hostname,'
                ' u.username AS owner_username FROM subscriptions sub'
                ' LEFT JOIN service_plans p ON p.key=sub.plan_key'
                ' LEFT JOIN domains d ON d.id=sub.primary_domain_id'
                ' LEFT JOIN users u ON u.id=sub.owner_user_id WHERE ' + where_sql +
                ' ORDER BY sub.created_at DESC,sub.id LIMIT %s OFFSET %s',
                (*values, page_size, (page - 1) * page_size)).fetchall()
        return {'subscriptions': [subscription_out(row) for row in rows],
                'page': page, 'page_size': page_size, 'total': total,
                'pages': max(1, (total + page_size - 1) // page_size)}

    @app.post('/subscriptions', status_code=201)
    def create_subscription(body: SubscriptionIn, user=Depends(authenticate)):
        require_mutation(user)
        if body.hosting_kind != 'standard' and (body.runtime != 'php' or body.version or body.app):
            raise HTTPException(422, 'Site türü yalnız standart barındırmada seçilir')
        with connect() as db:
            serialize(db)
            plan = db.execute('SELECT * FROM service_plans WHERE key=%s',
                              (body.plan_key,)).fetchone()
            if not plan:
                raise HTTPException(422, 'Unknown plan')
            if user['role'] == 'reseller' and plan['key'] not in reseller_plan_keys(db, user['id']):
                raise HTTPException(403, 'Bu servis planı bayiniz için açık değil.')
            if body.hosting_kind not in (plan['limits'].get('hosting_kinds') or []):
                raise HTTPException(422, 'Plan does not allow this hosting kind')
            if body.hosting_kind == 'standard' and limit_int(plan['limits'], 'max_sites') < 1:
                raise HTTPException(422, 'Plan has no runtime slot for a standard subscription')
            owner = db.execute(
                "SELECT u.*,r.enabled AS parent_enabled FROM users u"
                " LEFT JOIN users r ON r.id=u.reseller_id"
                " WHERE u.id=%s AND u.role='customer' AND u.enabled", (body.owner_user_id,)).fetchone()
            if not owner or (owner['reseller_id'] and not owner['parent_enabled']):
                raise HTTPException(404, 'Active customer not found')
            if user['role'] == 'reseller' and owner['reseller_id'] != user['id']:
                raise HTTPException(404, 'Active customer not found')
            reseller_id = owner['reseller_id']
            if body.reseller_id and body.reseller_id != reseller_id:
                raise HTTPException(422, 'Reseller does not own this customer')
            hostname_free(db, body.hostname)
            require_hostname_free_of_others(db, body.hostname)
            sub_id, domain_id = str(uuid4()), str(uuid4())
            limits = dict(plan['limits'])
            db.execute(
                'INSERT INTO subscriptions(id,owner_user_id,reseller_id,plan_key,limits,'
                ' usage,hosting_kind,status) VALUES(%s,%s,%s,%s,%s,%s,%s,%s)',
                (sub_id, owner['id'], reseller_id, plan['key'], json.dumps(limits),
                 '{}', body.hosting_kind, 'active'))
            # Resource profile snapshot, same model as limits (migration 065).
            db.execute('UPDATE subscriptions SET profile_values=%s WHERE id=%s',
                       (json.dumps(plan_profile_values(plan)), sub_id))
            site_id = job_id = None
            if body.hosting_kind == 'standard':
                profile = resolve_profile(plan.get('profile'), plan['key'])
                site_id, job_id = admit(db, owner, body.hostname, body.runtime, profile,
                                        user['id'], sub_id)
                set_version(db, site_id, body.runtime, body.version, limits)
                if body.app:
                    php_apps_api.queue(db, site_id, sub_id, body.app, user.get('id'))
            mail_enabled = {'mail_only': True, 'dns_only': False}.get(body.hosting_kind,
                                                                    body.mail_enabled)
            dns_enabled = True if body.hosting_kind == 'dns_only' else body.dns_enabled
            docroot = default_docroot(site_id, body.hostname) if site_id else None
            db.execute(
                'INSERT INTO domains(id,subscription_id,hostname,kind,site_id,docroot,'
                ' dns_enabled,mail_enabled,ssl_enabled,status)'
                ' VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)',
                (domain_id, sub_id, body.hostname, 'primary', site_id, docroot,
                 dns_enabled, mail_enabled, body.hosting_kind == 'standard',
                 'pending' if site_id else 'active'))
            db.execute('UPDATE subscriptions SET primary_domain_id=%s WHERE id=%s',
                       (domain_id, sub_id))
            _audit(db, user, 'subscription.create', sub_id, domain_id,
                   {'hostname': body.hostname, 'hosting_kind': body.hosting_kind,
                    'plan_key': plan['key'], 'runtime': body.runtime if site_id else None})
            _save_usage(db, sub_id)
            row = db.execute(
                'SELECT sub.*,p.name AS plan_name,d.hostname AS primary_hostname,'
                ' u.username AS owner_username FROM subscriptions sub'
                ' LEFT JOIN service_plans p ON p.key=sub.plan_key'
                ' LEFT JOIN domains d ON d.id=sub.primary_domain_id'
                ' LEFT JOIN users u ON u.id=sub.owner_user_id WHERE sub.id=%s',
                (sub_id,)).fetchone()
        if job_id:
            start(job_id, site_id)
        if body.app:
            app.state.php_app_start(site_id)
        provisioning = bootstrap_domain_services(
            app, domain_id, mail_enabled and body.hosting_kind != 'dns_only')
        return {**subscription_out(row), 'site_id': site_id, 'job_id': job_id, 'app': body.app.app if body.app else None,
                'state': 'pending' if job_id else 'active',
                'provisioning': provisioning}

    @app.get('/subscriptions/{subscription_id}')
    def get_subscription(subscription_id: str, user=Depends(authenticate)):
        with connect() as db:
            row = load_subscription(db, user, subscription_id)
            usage = _usage(db, str(row['id']))
            counts = db.execute(
                'SELECT kind,count(*)::int AS n FROM domains WHERE subscription_id=%s'
                ' AND status<>%s GROUP BY kind', (str(row['id']), 'deleted')).fetchall()
            owner = db.execute(
                'SELECT contact_name,company,email FROM users WHERE id=%s',
                (row['owner_user_id'],)).fetchone() if row.get('owner_user_id') else None
            primary_site = db.execute(
                'SELECT site_id FROM domains WHERE id=%s', (row['primary_domain_id'],)
            ).fetchone() if row.get('primary_domain_id') else None
        data = subscription_out(row, usage)
        data['domain_counts'] = {item['kind']: item['n'] for item in counts}
        data['owner_contact'] = dict(owner) if owner else None
        site_id = primary_site['site_id'] if primary_site else None
        with connect() as db:
            disk = db.execute(
                'SELECT count(s.id)::int AS sites,count(sd.site_id)::int AS measured,'
                ' coalesce(sum(sd.web_bytes),0)::bigint AS web,coalesce(sum(sd.mail_bytes),0)::bigint AS mail,'
                ' coalesce(sum(sd.db_bytes),0)::bigint AS databases,bool_or(sd.truncated) AS truncated,'
                ' coalesce(sum(sd.logs_bytes),0)::bigint AS logs,coalesce(sum(sd.backups_bytes),0)::bigint AS backups,'
                ' min(sd.measured_at) AS oldest FROM sites s LEFT JOIN site_disk sd ON sd.site_id=s.id'
                ' WHERE s.subscription_id=%s', (str(row['id']),)).fetchone()
            # This calendar month (UTC) and the previous one, from the log parser.
            traffic = db.execute(
                "SELECT coalesce(sum(h.bytes) FILTER (WHERE h.hour>=m.start),0)::bigint AS month_bytes,"
                " coalesce(sum(h.requests) FILTER (WHERE h.hour>=m.start),0)::bigint AS month_requests,"
                " coalesce(sum(h.bytes) FILTER (WHERE h.hour<m.start),0)::bigint AS prev_bytes"
                " FROM (SELECT date_trunc('month', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC' AS start) m"
                " LEFT JOIN domains d ON d.subscription_id=%s AND d.status<>'deleted'"
                " LEFT JOIN domain_stats_hourly h ON h.domain_id=d.id"
                "  AND h.hour>=m.start - interval '1 month'", (str(row['id']),)).fetchone()
        with connect() as db:
            try:
                mail = db.execute(
                    "SELECT coalesce(sum(m.smtp_in),0)::bigint AS smtp_in,"
                    " coalesce(sum(m.smtp_out),0)::bigint AS smtp_out,"
                    " coalesce(sum(m.imap),0)::bigint AS imap"
                    " FROM mail_stats_hourly m WHERE m.hour>=date_trunc('month', now() AT TIME ZONE 'UTC')"
                    " AT TIME ZONE 'UTC' AND m.domain IN (SELECT lower(d.hostname::text) FROM domains d"
                    " WHERE d.subscription_id=%s AND d.status<>'deleted')",
                    (str(row['id']),)).fetchone()
            except Exception:  # noqa: BLE001 - table absent before migration 044
                mail = {'smtp_in': 0, 'smtp_out': 0, 'imap': 0}
        quota_gb = limit_int(row_limits(row), 'max_traffic_gb')
        http = int(traffic['month_bytes'])
        mail_total = int(mail['smtp_in']) + int(mail['smtp_out']) + int(mail['imap'])
        data['traffic'] = {'month_bytes': http + mail_total,
                           'http_bytes': http,
                           'smtp_in_bytes': int(mail['smtp_in']),
                           'smtp_out_bytes': int(mail['smtp_out']),
                           'imap_bytes': int(mail['imap']),
                           'month_requests': int(traffic['month_requests']),
                           'previous_month_bytes': int(traffic['prev_bytes']),
                           'limit_gb': quota_gb or None,
                           'over': bool(quota_gb) and http + mail_total > quota_gb * 1024 ** 3}
        try:
            with connect() as db:
                pool = quota.pool_state(db, str(row['id']))
        except Exception:  # noqa: BLE001 - the detail page must render without it
            pool = None
        data['disk_pool'] = pool
        try:
            with connect() as db:
                data['size_pools'] = resource_quota.size_pools(db, str(row['id']))
        except Exception:  # noqa: BLE001 - the detail page must render without it
            data['size_pools'] = None
        data['disk'] = {'web': int(disk['web']), 'mail': int(disk['mail']),
                        'logs': int(disk['logs']), 'backups': int(disk['backups']),
                        'databases': int(disk['databases']), 'truncated': bool(disk['truncated']),
                        'measured_at': _iso(disk['oldest']),
                        'complete': disk['sites'] == disk['measured']}
        stale = disk['sites'] and (disk['measured'] < disk['sites'] or disk['oldest'] is None or
                                   (datetime.now(timezone.utc) - disk['oldest']).total_seconds() > DISK_STALE_SECONDS)
        data['disk']['refreshing'] = bool(stale) and refresh_disk_async(str(row['id']))
        data['hosting'] = {
            'public_ip': _public_ip(),
            # Must match site_helper.provision() / php_hardening_core.site_user().
            'system_user': ('ks' + str(site_id).replace('-', '')[:18]) if site_id else None,
        }
        return data

    def downgrade_check(db, user, row, base_limits, addon_limits, force, reason):
        """Downgrade rule (docs/service-plans.md §12): when the new effective
        limits are below current usage, refuse with the overage list (409)
        unless a superadmin forces it. Forcing deletes nothing; it only blocks
        new additions, and is logged as subscription.limits-forced. Returns
        the forced violation list ([] when nothing was over)."""
        usage = _usage(db, str(row['id']))
        # Only overages this change creates or deepens count: an earlier forced
        # overage must not block an unrelated edit (e.g. the traffic quota).
        before = {item['limit']: item['max'] for item in _violations(usage, row_limits(row))}
        blocked = [item for item in _violations(usage, effective_limits(base_limits, addon_limits))
                   if item['limit'] not in before or item['max'] < before[item['limit']]]
        if not blocked:
            return []
        if not force:
            raise HTTPException(409, {
                'message': 'Mevcut kullanım yeni sınırların üzerinde; değişiklik uygulanmadı.',
                'code': 'usage_over_limits', 'violations': blocked,
                'force_allowed': user.get('role') == 'superadmin'})
        if user.get('role') != 'superadmin':
            raise HTTPException(403, 'Sınır altına zorla geçiş yalnız süper yönetici içindir')
        _audit(db, user, 'subscription.limits-forced', str(row['id']),
               detail={'reason': reason, 'violations': blocked[:20]})
        return blocked

    @app.patch('/subscriptions/{subscription_id}')
    def patch_subscription(subscription_id: str, body: SubscriptionPatch,
                           user=Depends(authenticate)):
        superadmin(user)
        with connect() as db:
            serialize(db)
            row = load_subscription(db, user, subscription_id)
            updates, params, detail = [], [], {}
            limits = dict(row['limits'])
            plan_key = row['plan_key']
            if body.plan_key is not None and body.plan_key != plan_key:
                plan = db.execute('SELECT * FROM service_plans WHERE key=%s',
                                  (body.plan_key,)).fetchone()
                if not plan:
                    raise HTTPException(422, 'Unknown plan')
                if row['hosting_kind'] not in (plan['limits'].get('hosting_kinds') or []):
                    raise HTTPException(422, 'Plan does not allow this hosting kind')
                candidate = limits_fn(plan['limits'])
                plan_key, limits = plan['key'], candidate
                detail['plan_key'] = plan_key
                new_profile = plan_profile_values(plan)
            if body.limits_override is not None:
                merged = dict(limits)
                for key, value in body.limits_override.items():
                    if key not in LIMIT_KEYS and key not in OPTIONAL_LIMIT_KEYS \
                            and key not in COUNT_LIMIT_KEYS:
                        raise HTTPException(422, 'Unknown limit key: ' + str(key))
                    if value is None and key in COUNT_LIMIT_KEYS:
                        merged[key] = None  # empty = unlimited
                        continue
                    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                        raise HTTPException(422, 'Limit must be a non-negative integer')
                    merged[key] = value
                limits = limits_fn(merged)
                detail['limits_override'] = body.limits_override
            if 'plan_key' in detail or 'limits_override' in detail:
                # Effective limits after the change (add-ons included) vs usage.
                forced = downgrade_check(db, user, row, limits, row.get('addon_limits'),
                                         body.force, 'plan-change' if 'plan_key' in detail
                                         else 'override')
                if forced:
                    detail['forced'] = True
            if body.status is not None and body.status != row['status']:
                # Same path as POST suspend/resume: the source must be 'manual',
                # or the billing/traffic loop could resume it.
                if body.status == 'suspended':
                    suspend_rows(db, row['id'], 'manual')
                else:
                    resume_rows(db, row['id'])
                detail['status'] = body.status
            if body.traffic_policy is not None:
                db.execute('UPDATE subscriptions SET traffic_policy=%s WHERE id=%s',
                           (body.traffic_policy, str(row['id'])))
                detail['traffic_policy'] = body.traffic_policy
            if not detail:
                raise HTTPException(422, 'No supported field supplied')
            db.execute('UPDATE subscriptions SET plan_key=%s,limits=%s,updated_at=now()'
                       ' WHERE id=%s', (plan_key, json.dumps(limits), str(row['id'])))
            proration = None
            if 'plan_key' in detail:
                # A plan change takes the new plan's resource profile too.
                db.execute('UPDATE subscriptions SET profile_values=%s WHERE id=%s',
                           (json.dumps(new_profile), str(row['id'])))
                # Payment notices: price difference for the rest of the billed
                # period (billing_ledger.plan_change); same transaction, never
                # fails the plan change.
                hook = getattr(app.state, 'billing_plan_change', None)
                if hook:
                    proration = hook(db, str(row['id']), row['plan_key'], plan_key, user)
            _audit(db, user, 'subscription.update', str(row['id']), detail=detail)
            _save_usage(db, str(row['id']))
            row = load_subscription(db, user, subscription_id)
        out = subscription_out(row)
        if proration is not None:
            out['proration'] = proration
        if 'status' in detail:
            out['web_enforced'] = suspend_apply()
        if 'plan_key' in detail or 'limits_override' in detail:
            # A new max_disk_mb moves the kernel limit; trees are already tagged.
            out['quota'] = quota.apply_subscription(
                connect, str(out['id']), actor_id=user.get('id'), reason='plan-change',
                retag=False)
            out['db_quota'] = size_limit_changed(str(out['id']), user, 'plan-change')
        if 'plan_key' in detail:
            out['profile'] = run_profile_apply(str(out['id']), new_profile, user, 'plan-change')
        return out

    def set_status(subscription_id, user, target):
        superadmin(user)
        with connect() as db:
            serialize(db)
            row = load_subscription(db, user, subscription_id)
            if row['status'] == target:
                raise HTTPException(409, 'Subscription is already ' + target)
            if target == 'suspended':
                suspend_rows(db, row['id'], 'manual')
            else:
                resume_rows(db, row['id'])
            _audit(db, user, 'subscription.' + target, str(row['id']),
                   detail={'previous_source': row.get('suspend_source')} if target == 'active' else None)
            _save_usage(db, str(row['id']))
            row = load_subscription(db, user, subscription_id)
        out = subscription_out(row)
        out['web_enforced'] = suspend_apply()
        return out

    def suspend_apply():
        return (getattr(app.state, 'suspend_apply', None) or default_suspend_apply)()

    def set_domain_status(domain_id, user, target):
        if user.get('legacy') or user['role'] not in ('superadmin', 'reseller'):
            raise HTTPException(403, 'Alan adını askıya almak için yönetici veya bayi yetkisi gerekir')
        with connect() as db:
            serialize(db)
            row = load_domain(db, user, domain_id)
            if row['subscription_status'] == 'suspended' and target == 'active':
                raise HTTPException(409, 'Abonelik askıda; önce aboneliği etkinleştirin')
            if target == 'suspended':
                if row['status'] == 'suspended' and row.get('suspended_self'):
                    raise HTTPException(409, 'Alan adı zaten askıda')
                if row['status'] not in ('active', 'pending', 'suspended'):
                    raise HTTPException(409, 'Bu durumdaki alan adı askıya alınamaz')
                # The domain and the aliases that point at it.
                db.execute("UPDATE domains SET status='suspended',suspended_self=true,updated_at=now()"
                           " WHERE (id=%s OR (parent_domain_id=%s AND kind='alias'))"
                           " AND status IN ('active','pending','suspended')",
                           (str(row['id']), str(row['id'])))
            else:
                if row['status'] != 'suspended':
                    raise HTTPException(409, 'Alan adı askıda değil')
                db.execute("UPDATE domains SET status='active',suspended_self=false,updated_at=now()"
                           " WHERE (id=%s OR (parent_domain_id=%s AND kind='alias'))"
                           " AND status='suspended'", (str(row['id']), str(row['id'])))
            _audit(db, user, 'domain.' + ('suspend' if target == 'suspended' else 'resume'),
                   str(row['subscription_id']), str(row['id']))
            fresh = db.execute('SELECT id,hostname,status,suspended_self FROM domains WHERE id=%s',
                               (str(row['id']),)).fetchone()
        return {'id': str(fresh['id']), 'hostname': str(fresh['hostname']),
                'status': fresh['status'], 'suspended_self': bool(fresh['suspended_self']),
                'web_enforced': suspend_apply()}

    def check_overuse():
        """Suspend subscriptions whose policy is 'suspend' and whose monthly
        traffic (HTTP + mail) exceeds max_traffic_gb. Returns suspended ids."""
        suspended = []
        with connect() as db:
            rows = db.execute(
                "SELECT s.id,s.limits,s.addon_limits,"
                " (SELECT coalesce(sum(h.bytes),0) FROM domain_stats_hourly h JOIN domains d ON d.id=h.domain_id"
                "   WHERE d.subscription_id=s.id AND h.hour>=date_trunc('month', now() AT TIME ZONE 'UTC')"
                "   AT TIME ZONE 'UTC') AS http,"
                " (SELECT coalesce(sum(m.smtp_in+m.smtp_out+m.imap),0) FROM mail_stats_hourly m"
                "   WHERE m.hour>=date_trunc('month', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'"
                "   AND m.domain IN (SELECT lower(d.hostname::text) FROM domains d"
                "   WHERE d.subscription_id=s.id AND d.status<>'deleted')) AS mail"
                " FROM subscriptions s WHERE s.status='active' AND s.traffic_policy='suspend'"
                " AND coalesce((s.limits->>'max_traffic_gb')::bigint,0)>0").fetchall()
            for row in rows:
                # Effective quota (add-ons included; a 0 base stays unlimited).
                row = {**row, 'gb': limit_int(row_limits(row), 'max_traffic_gb')}
                if not row['gb'] or int(row['http']) + int(row['mail']) <= int(row['gb']) * 1024 ** 3:
                    continue
                serialize(db)
                if not suspend_rows(db, row['id'], 'traffic', 'Aylık trafik kotası aşıldı'):
                    continue
                db.execute('INSERT INTO subscription_events(subscription_id,actor_id,event,detail)'
                           ' VALUES(%s,NULL,%s,%s)',
                           (str(row['id']), 'subscription.overuse-suspend',
                            json.dumps({'limit_gb': int(row['gb']),
                                        'used_bytes': int(row['http']) + int(row['mail'])})))
                suspended.append(str(row['id']))
        if suspended:
            suspend_apply()
        return suspended

    app.state.check_overuse = check_overuse

    def overuse_loop():
        while True:
            time.sleep(600)
            try:
                check_overuse()
            except Exception:  # noqa: BLE001 - retried on the next tick
                logging.getLogger(__name__).warning('overuse check failed', exc_info=True)

    if os.environ.get('CONTROL_OVERUSE_CHECK', 'thread') == 'thread':
        threading.Thread(target=overuse_loop, name='overuse-check', daemon=True).start()

    @app.post('/domains/{domain_id}/suspend')
    def suspend_domain(domain_id: str, user=Depends(authenticate)):
        return set_domain_status(domain_id, user, 'suspended')

    @app.post('/domains/{domain_id}/resume')
    def resume_domain(domain_id: str, user=Depends(authenticate)):
        return set_domain_status(domain_id, user, 'active')

    @app.post('/subscriptions/{subscription_id}/suspend')
    def suspend_subscription(subscription_id: str, user=Depends(authenticate)):
        return set_status(subscription_id, user, 'suspended')

    @app.post('/subscriptions/{subscription_id}/resume')
    def resume_subscription(subscription_id: str, user=Depends(authenticate)):
        return set_status(subscription_id, user, 'active')

    def destroyer():
        return getattr(app.state, 'site_destroyer', None) or default_site_destroyer

    def refuse_busy(db, where, params):
        """409 before anything is removed when one of these sites is working."""
        if db.execute(
                "SELECT 1 FROM sites s WHERE (" + where + ")"
                " AND (s.state IN ('pending','provisioning') OR EXISTS (SELECT 1 FROM jobs j"
                " WHERE j.site_id=s.id AND j.status = ANY(%s))) LIMIT 1",
                (*params, list(RUNNING_JOBS))).fetchone():
            raise HTTPException(409, SITE_BUSY_MESSAGE)

    def destroy_site(site_id):
        """Databases, then the runtime (root helper), then the rows."""
        with connect() as db:
            site = db.execute('SELECT id,state FROM sites WHERE id=%s',
                              (site_id,)).fetchone()
            if not site:
                return {'site': 'absent'}
            refuse_busy(db, 's.id=%s', (site_id,))
            databases = db.execute(
                "SELECT name FROM site_databases WHERE site_id=%s AND status<>'deleted'",
                (site_id,)).fetchall()
            db.execute("UPDATE sites SET state='deleting',detail='Siliniyor' WHERE id=%s",
                       (site_id,))
        run = destroyer()
        try:
            for item in databases:
                run('db-delete', site_id, item['name'])
            run('destroy-site', site_id)
        except Exception:
            with connect() as db:
                db.execute("UPDATE sites SET state='failed',detail=%s WHERE id=%s",
                           ('Silme tamamlanamadı; yeniden deneyin', site_id))
            raise
        with connect() as db:
            purge_site_rows(db, site_id)
        return {'site': 'destroyed', 'databases': len(databases)}

    def destroy_domain(row, user):
        """Remove everything one domain owns: aliases and subdomains under it,
        mail, DNS, the site runtime; then mark the row deleted."""
        report = {'hostname': str(row['hostname']), 'kind': row['kind']}
        with connect() as db:
            children = db.execute(
                "SELECT * FROM domains WHERE parent_domain_id=%s AND status<>'deleted'"
                " ORDER BY CASE kind WHEN 'alias' THEN 0 ELSE 1 END",
                (str(row['id']),)).fetchall()
        for child in children:
            report.setdefault('children', []).append(destroy_domain(child, user))
        if row['kind'] == 'alias':
            with connect() as db:
                target = db.execute('SELECT hostname FROM domains WHERE id=%s',
                                    (str(row['parent_domain_id']),)).fetchone()
            call_domain_alias('remove', str(row['hostname']),
                              str(target['hostname']) if target else '')
        else:
            mail = getattr(app.state, 'mail_destroy', None)
            if mail is not None:
                report['mail'] = mail(str(row['hostname']))
            dns = getattr(app.state, 'dns_destroy', None)
            if dns is not None:
                try:
                    report['dns'] = dns(str(row['id']))
                except Exception as error:  # noqa: BLE001 - DNS must not block removal
                    report['dns'] = {'status': 'failed',
                                     'reason': str(getattr(error, 'detail', error))[:200]}
            if row.get('site_id'):
                report.update(destroy_site(str(row['site_id'])))
        with connect() as db:
            db.execute('UPDATE docker_apps SET domain_id=NULL,updated_at=now() WHERE domain_id=%s',
                       (str(row['id']),))
            db.execute("UPDATE domains SET status='deleted',deleted_at=now(),updated_at=now(),"
                       " site_id=NULL WHERE id=%s", (str(row['id']),))
            _audit(db, user, 'domain.destroy', str(row['subscription_id']), str(row['id']),
                   {k: v for k, v in report.items() if k != 'children'})
        return report

    @app.delete('/subscriptions/{subscription_id}')
    def delete_subscription(subscription_id: str, confirm: str = Query(min_length=1, max_length=253),
                            user=Depends(authenticate)):
        """Plesk semantics: the subscription and everything it owns is removed
        from the server (sites, databases, mail, DNS). No archive by decision."""
        superadmin(user)
        with connect() as db:
            row = load_subscription(db, user, subscription_id)
            if confirm.strip().lower().rstrip('.') != str(row['primary_hostname'] or ''):
                raise HTTPException(422, 'Confirmation must match the primary hostname')
        reports = destroy_subscription(row, user)
        return {'status': 'deleted', 'id': str(subscription_id), 'runtime': 'destroyed',
                'domains': reports}

    def destroy_subscription(row, user):
        """Remove a subscription and everything it owns; returns domain reports.

        Shared by the subscription and customer delete endpoints. The caller
        checks permissions and republishes the sleep hosts afterwards."""
        with connect() as db:
            refuse_busy(db, 's.subscription_id=%s OR s.id IN (SELECT d.site_id FROM domains d'
                            " WHERE d.subscription_id=%s AND d.status<>'deleted')",
                        (str(row['id']), str(row['id'])))
            domains = db.execute(
                "SELECT * FROM domains WHERE subscription_id=%s AND status<>'deleted'"
                " AND parent_domain_id IS NULL"
                " ORDER BY CASE kind WHEN 'primary' THEN 1 ELSE 0 END, hostname",
                (str(row['id']),)).fetchall()
        docker_destroy = getattr(app.state, 'docker_apps_destroy', None)
        if docker_destroy is not None:
            docker_destroy(str(row['id']))
        reports = [destroy_domain(item, user) for item in domains]
        with connect() as db:
            orphans = db.execute(
                "SELECT * FROM domains WHERE subscription_id=%s AND status<>'deleted'",
                (str(row['id']),)).fetchall()
        reports += [destroy_domain(item, user) for item in orphans]
        with connect() as db:
            # Runtimes attached only through the subscription (legacy /sites path).
            leftovers = db.execute('SELECT id FROM sites WHERE subscription_id=%s',
                                   (str(row['id']),)).fetchall()
        for item in leftovers:
            destroy_site(str(item['id']))
        with connect() as db:
            # CHECK (021): suspended_at is set only while status='suspended'.
            db.execute("UPDATE subscriptions SET status='deleted',deleted_at=now(),"
                       " suspended_at=NULL,suspend_reason=NULL,suspend_source=NULL,"
                       " usage='{}',updated_at=now() WHERE id=%s", (str(row['id']),))
            _audit(db, user, 'subscription.delete', str(row['id']),
                   detail={'domains': [item['hostname'] for item in reports]})
        # A suspended hostname must not keep answering 503 when it is reused.
        suspend_apply()
        # Trees are gone; drop the project's limit and its open disk alert.
        quota.clear_subscription(connect, str(row['id']), actor_id=user.get('id'))
        try:
            with connect() as db:
                db.execute("UPDATE alerts SET status='resolved',resolved_at=now(),last_seen=now()"
                           " WHERE fingerprint=%s AND status<>'resolved'",
                           (quota.alert_fingerprint(str(row['id'])),))
        except Exception:  # noqa: BLE001
            pass
        return reports

    disk_running = set()
    disk_attempts = {}
    disk_lock = threading.Lock()

    def measure_subscription_disk(subscription_id, min_age=60):
        measurer = getattr(app.state, 'disk_measurer', None) or default_disk_measurer
        with connect() as db:
            rows = db.execute(
                'SELECT s.id FROM sites s LEFT JOIN site_disk sd ON sd.site_id=s.id'
                " WHERE s.subscription_id=%s AND s.state IN ('ready','failed')"
                ' AND (sd.measured_at IS NULL OR sd.measured_at < now() - make_interval(secs => %s))',
                (subscription_id, min_age)).fetchall()
        measured, failed = 0, 0
        for item in rows:
            try:
                data = measurer(str(item['id']))
                with connect() as db:
                    save_site_disk(db, str(item['id']), data)
                measured += 1
            except Exception:  # noqa: BLE001 - one bad site must not stop the rest
                failed += 1
        with connect() as db:
            _save_usage(db, subscription_id)
        return {'measured': measured, 'failed': failed}

    def refresh_disk_async(subscription_id):
        if DISK_MODE == 'off':
            return False
        with disk_lock:
            if subscription_id in disk_running:
                return True
            # At most one background attempt per subscription every 5 minutes,
            # so a site that cannot be measured is not retried on every view.
            last = disk_attempts.get(subscription_id, 0)
            if time.monotonic() - last < 300:
                return False
            disk_attempts[subscription_id] = time.monotonic()
            disk_running.add(subscription_id)

        def run():
            try:
                measure_subscription_disk(subscription_id, min_age=300)
            finally:
                with disk_lock:
                    disk_running.discard(subscription_id)
        threading.Thread(target=run, name='disk-' + subscription_id[:8], daemon=True).start()
        return True

    @app.post('/subscriptions/{subscription_id}/disk/measure')
    def measure_disk(subscription_id: str, user=Depends(authenticate)):
        with connect() as db:
            row = load_subscription(db, user, subscription_id)
        result = measure_subscription_disk(str(row['id']))
        if result['failed'] and not result['measured']:
            raise HTTPException(502, 'Disk ölçümü alınamadı')
        return {'status': 'ok', **result}

    app.state.subscription_destroy = destroy_subscription
    app.state.site_destroy = destroy_site

    @app.post('/subscriptions/{subscription_id}/sync-plan')
    def sync_plan(subscription_id: str, body: SyncPlanIn, user=Depends(authenticate)):
        superadmin(user)
        with connect() as db:
            serialize(db)
            row = load_subscription(db, user, subscription_id)
            plan = db.execute('SELECT * FROM service_plans WHERE key=%s',
                              (row['plan_key'],)).fetchone()
            if not plan:
                raise HTTPException(422, 'Plan not found')
            current = dict(row['limits'])
            next_limits = limits_fn(plan['limits'])
            # A plan that does not define an optional limit (e.g. the traffic
            # quota) keeps the subscription's own value instead of resetting it.
            # Count keys (067) follow the same rule: absent on the plan keeps the
            # subscription's value; an explicit null on the plan clears it.
            for key in (*OPTIONAL_LIMIT_KEYS, *COUNT_LIMIT_KEYS):
                if key not in (plan['limits'] or {}) and key in current:
                    next_limits[key] = current[key]
            usage = _usage(db, str(row['id']))
            # Effective limits (add-ons included) decide the overage.
            blocked = _violations(usage, effective_limits(next_limits, row.get('addon_limits')))
            diff = {key: {'from': current.get(key), 'to': next_limits.get(key)}
                    for key in set(current) | set(next_limits)
                    if current.get(key) != next_limits.get(key)}
            # Resource profile snapshot (migration 065): applied to the sites too.
            profile_current = subscription_profile(db, row['id'])
            profile_next = plan_profile_values(plan)
            profile_changes = profile_diff(profile_current, profile_next)
            if body.dry_run:
                return {'applied': False, 'plan_key': row['plan_key'],
                        'current': current, 'next': next_limits, 'diff': diff,
                        'usage': usage, 'violations': blocked,
                        'force_required': bool(blocked),
                        'profile': {'current': profile_current, 'next': profile_next,
                                    'diff': profile_changes}}
            if blocked:
                if not body.force:
                    raise HTTPException(409, {'message': 'Usage exceeds the plan snapshot',
                                              'violations': blocked, 'diff': diff})
                if body.confirm is None or \
                        body.confirm.strip().lower().rstrip('.') != str(row['primary_hostname'] or ''):
                    raise HTTPException(422, 'force requires the primary hostname as confirm')
            db.execute('UPDATE subscriptions SET limits=%s,updated_at=now() WHERE id=%s',
                       (json.dumps(next_limits), str(row['id'])))
            db.execute('UPDATE subscriptions SET profile_values=%s WHERE id=%s',
                       (json.dumps(profile_next), str(row['id'])))
            _audit(db, user, 'subscription.sync-plan', str(row['id']),
                   detail={'forced': bool(body.force and blocked)})
            if body.force and blocked:
                _audit(db, user, 'subscription.limits-forced', str(row['id']),
                       detail={'reason': 'sync-plan', 'violations': blocked[:20]})
            usage = _save_usage(db, str(row['id']))
        result = {'applied': True, 'plan_key': row['plan_key'], 'current': current,
                  'next': next_limits, 'diff': diff, 'usage': usage,
                  'violations': blocked, 'forced': bool(body.force and blocked)}
        if 'max_disk_mb' in diff:
            result['quota'] = quota.apply_subscription(
                connect, str(row['id']), actor_id=user.get('id'), reason='sync-plan',
                retag=False)
        if 'max_db_mb' in diff:
            result['db_quota'] = size_limit_changed(str(row['id']), user, 'sync-plan')
        # Always converge the sites: a no-op when they already match.
        result['profile'] = {'current': profile_current, 'next': profile_next,
                             'diff': profile_changes,
                             **run_profile_apply(str(row['id']), profile_next, user,
                                                 'sync-plan')}
        return result

    # ------------------------------------------------------------------ quota
    @app.get('/admin/quota/status')
    def quota_status(user=Depends(authenticate)):
        superadmin(user)
        with connect() as db:
            row = db.execute(
                "SELECT count(*)::int AS total,"
                " count(*) FILTER (WHERE quota_applied_at IS NOT NULL AND quota_error IS NULL)::int AS applied,"
                " count(*) FILTER (WHERE quota_error IS NOT NULL)::int AS failed"
                " FROM subscriptions WHERE status<>'deleted'").fetchone()
        return {'active': quota.status(), 'enabled': quota.enabled(),
                'headroom': quota.HEADROOM, 'subscriptions': dict(row)}

    @app.post('/admin/quota/reconcile')
    def quota_reconcile(user=Depends(authenticate)):
        """Re-apply tags and limits for every live subscription (superadmin)."""
        superadmin(user)
        return {'status': 'ok', **quota.reconcile(connect, actor_id=user.get('id')),
                **resource_quota.cycle(connect)}

    app.state.quota_reconcile = lambda: quota.reconcile(connect)

    def size_limit_changed(subscription_id, user, reason):
        """A new max_db_mb locks/unlocks right away (cached usage) instead of
        waiting for the next cycle. Never fails the request."""
        try:
            return resource_quota.enforce_subscription(
                connect, subscription_id, actor_id=(user or {}).get('id'), reason=reason)
        except Exception:  # noqa: BLE001 - the 5-minute cycle retries
            logging.getLogger(__name__).warning('db quota enforce failed', exc_info=True)
            return {'status': 'failed'}

    quota_stop = threading.Event()

    def quota_loop():
        if quota_stop.wait(60):
            return
        while True:
            try:
                quota.reconcile(connect, only_failed=True)
            except Exception:  # noqa: BLE001 - retried on the next tick
                logging.getLogger(__name__).warning('quota tick failed', exc_info=True)
            # Database/mail size pools: measure, lock/unlock, 80/90/100 % alerts.
            resource_quota.cycle(connect)
            if quota_stop.wait(300):
                return

    def start_quota_loop():
        """Called from the app lifespan: retry failed applies, refresh usage and
        evaluate the 80/90/100 % alerts every five minutes."""
        if not (quota.enabled() or resource_quota.enabled()) \
                or os.environ.get('CONTROL_QUOTA_TICK', 'thread') != 'thread':
            return None
        quota_stop.clear()
        thread = threading.Thread(target=quota_loop, name='quota-tick', daemon=True)
        thread.start()
        return thread

    app.state.start_quota_loop = start_quota_loop
    app.state.stop_quota_loop = quota_stop.set

    # ---------------------------------------------------------------- domains
    @app.get('/domains')
    def list_all_domains(q: str | None = Query(default=None, max_length=64),
                         kind: str | None = Query(default=None, max_length=16),
                         subscription_id: str | None = Query(default=None, max_length=64),
                         page: int = Query(default=1, ge=1),
                         page_size: int = Query(default=50, ge=1, le=200),
                         user=Depends(authenticate)):
        """Role-scoped paginated domain list for the domains screen.

        One joined query replaces the previous UI fan-out (a 404 plus one
        /subscriptions/{id}/domains call per subscription). Deleted domains and
        deleted subscriptions are never listed.
        """
        if kind and kind not in ('primary', 'addon', 'subdomain', 'alias'):
            raise HTTPException(422, 'Unknown domain kind')
        if subscription_id and not UUID_RE.match(str(subscription_id)):
            return {'domains': [], 'page': page, 'page_size': page_size,
                    'total': 0, 'pages': 1}
        where, params = _scope(user, 'sub')
        clauses = ["d.status <> 'deleted'", "sub.status <> 'deleted'", where]
        values = list(params)
        if kind:
            clauses.append('d.kind=%s')
            values.append(kind)
        if subscription_id:
            clauses.append('sub.id=%s')
            values.append(str(subscription_id))
        if q:
            like = '%' + q + '%'
            clauses.append('(d.hostname::text ILIKE %s OR pd.hostname::text ILIKE %s'
                           ' OR u.username ILIKE %s OR s.domain ILIKE %s)')
            values.extend((like, like, like, like))
        where_sql = ' AND '.join('(' + clause + ')' for clause in clauses)
        base = (
            ' FROM domains d JOIN subscriptions sub ON sub.id=d.subscription_id'
            ' LEFT JOIN domains pd ON pd.id=sub.primary_domain_id'
            ' LEFT JOIN service_plans p ON p.key=sub.plan_key'
            ' LEFT JOIN users u ON u.id=sub.owner_user_id'
            ' LEFT JOIN sites s ON s.id=d.site_id'
            ' LEFT JOIN site_storage st ON st.site_id=d.site_id'
            ' LEFT JOIN site_disk sd ON sd.site_id=d.site_id'
            ' WHERE ' + where_sql)
        with connect() as db:
            total = db.execute('SELECT count(*)::int AS n' + base,
                               values).fetchone()['n']
            rows = db.execute(
                'SELECT d.*,sub.owner_user_id,sub.reseller_id,'
                ' sub.status AS subscription_status,sub.hosting_kind,'
                ' sub.plan_key,sub.limits,sub.addon_limits,sub.primary_domain_id,'
                ' pd.hostname AS primary_hostname,p.name AS plan_name,'
                ' u.username AS owner_username,s.id AS site_row_id,'
                ' s.domain AS site_domain,s.state AS site_state,'
                ' s.kind AS site_kind,s.profile AS site_profile,'
                ' s.active_release AS site_release,'
                ' (SELECT a.name FROM docker_apps a WHERE a.domain_id=d.id) AS docker_app,'
                ' (SELECT a.id::text FROM docker_apps a WHERE a.domain_id=d.id) AS docker_app_id,'
                ' coalesce(sd.total_bytes,st.bytes) AS disk_bytes,'
                " (SELECT coalesce(sum(h.bytes),0) FROM domain_stats_hourly h"
                "   WHERE h.domain_id=d.id AND h.hour>=date_trunc('month', now() AT TIME ZONE 'UTC')"
                "   AT TIME ZONE 'UTC') AS traffic_month_bytes" + base +
                ' ORDER BY d.hostname LIMIT %s OFFSET %s',
                (*values, page_size, (page - 1) * page_size)).fetchall()
        out = []
        for row in rows:
            site = None
            if row.get('site_row_id'):
                site = {'id': row['site_row_id'], 'domain': row['site_domain'],
                        'state': row['site_state'], 'kind': row['site_kind'],
                        'profile': row['site_profile'],
                        'active_release': row.get('site_release')}
            runtime = row['site_kind'] if row.get('site_kind') else (
                None if row['hosting_kind'] == 'standard' else row['hosting_kind'])
            out.append({
                **_domain_out(row),
                'subscription_name': str(row['primary_hostname'])
                if row.get('primary_hostname') else None,
                'primary_hostname': str(row['primary_hostname'])
                if row.get('primary_hostname') else None,
                'owner_username': row.get('owner_username'),
                'plan_key': row['plan_key'],
                'plan_name': row.get('plan_name'),
                'plan': {'key': row['plan_key'], 'name': row.get('plan_name'),
                         'limits': row_limits(row)},
                'limits': row_limits(row),
                'hosting_kind': row['hosting_kind'],
                'disk_bytes': int(row['disk_bytes']) if row.get('disk_bytes') is not None else None,
                'traffic_month_bytes': int(row.get('traffic_month_bytes') or 0),
                'runtime': runtime,
                'docker_app': row.get('docker_app'), 'docker_app_id': row.get('docker_app_id'),
                'site': site,
                'subscription': {
                    'id': str(row['subscription_id']),
                    'primary_hostname': str(row['primary_hostname'])
                    if row.get('primary_hostname') else None,
                    'owner_username': row.get('owner_username'),
                    'plan_key': row['plan_key'],
                    'plan_name': row.get('plan_name'),
                    'limits': row_limits(row),
                    'hosting_kind': row['hosting_kind'],
                    'status': row['subscription_status']},
            })
        return {'domains': out, 'page': page, 'page_size': page_size,
                'total': total, 'pages': max(1, (total + page_size - 1) // page_size)}

    @app.get('/site-types')
    def list_site_types(plan_key: str | None = Query(default=None, max_length=41),
                        subscription_id: UUID | None = None, user=Depends(authenticate)):
        """Types and versions for a new subscription (plan) or one more domain."""
        require_mutation(user)
        with connect() as db:
            if subscription_id is not None:
                sub = load_subscription(db, user, str(subscription_id))
                return {'types': site_types(row_limits(sub), count_usage(db, str(sub['id']), 'apps'))}
            plan = db.execute('SELECT * FROM service_plans WHERE key=%s', (plan_key,)).fetchone()
            if not plan or (user['role'] == 'reseller'
                            and plan['key'] not in reseller_plan_keys(db, user['id'])):
                raise HTTPException(404, 'Servis planı bulunamadı')
            return {'types': site_types(dict(plan['limits']), 0)}

    @app.get('/subscriptions/{subscription_id}/capacity')
    def subscription_capacity(subscription_id: str, user=Depends(authenticate)):
        with connect() as db:
            sub = load_subscription(db, user, subscription_id)
            return capacity_preview(db, sub)

    @app.get('/subscriptions/{subscription_id}/domains')
    def list_domains(subscription_id: str, user=Depends(authenticate)):
        with connect() as db:
            sub = load_subscription(db, user, subscription_id)
            rows = db.execute(
                'SELECT d.*,s.kind AS site_kind,s.active_release AS site_release,'
                ' (SELECT a.name FROM docker_apps a WHERE a.domain_id=d.id) AS docker_app,'
                ' (SELECT a.id::text FROM docker_apps a WHERE a.domain_id=d.id) AS docker_app_id,'
                ' php.php_version,coalesce(sd.total_bytes,st.bytes) AS disk_bytes,'
                ' coalesce(sd.measured_at,st.measured_at) AS disk_measured_at,'
                # This calendar month (UTC), from the nginx log parser.
                " (SELECT coalesce(sum(h.bytes),0) FROM domain_stats_hourly h"
                "   WHERE h.domain_id=d.id AND h.hour>=date_trunc('month', now() AT TIME ZONE 'UTC')"
                "   AT TIME ZONE 'UTC') AS traffic_month_bytes,"
                " (SELECT coalesce(sum(h.requests),0) FROM domain_stats_hourly h"
                "   WHERE h.domain_id=d.id AND h.hour>=date_trunc('month', now() AT TIME ZONE 'UTC')"
                "   AT TIME ZONE 'UTC') AS requests_month"
                ' FROM domains d LEFT JOIN sites s ON s.id=d.site_id'
                ' LEFT JOIN site_php_settings php ON php.site_id=d.site_id'
                ' LEFT JOIN site_storage st ON st.site_id=d.site_id'
                ' LEFT JOIN site_disk sd ON sd.site_id=d.site_id'
                ' WHERE d.subscription_id=%s AND d.status<>%s'
                ' ORDER BY CASE d.kind WHEN %s THEN 0 WHEN %s THEN 1 WHEN %s THEN 2'
                ' ELSE 3 END,d.hostname',
                (str(sub['id']), 'deleted', 'primary', 'addon', 'subdomain')).fetchall()
        out = []
        for row in rows:
            runtime = row.get('site_kind')
            out.append({**_domain_out(row), 'runtime': runtime, 'docker_app': row.get('docker_app'),
                        'docker_app_id': row.get('docker_app_id'),
                        'php_version': row.get('php_version') if runtime == 'php' else None,
                        'disk_bytes': int(row['disk_bytes']) if row.get('disk_bytes') is not None else None,
                        'disk_measured_at': _iso(row.get('disk_measured_at')),
                        'traffic_month_bytes': int(row.get('traffic_month_bytes') or 0),
                        'requests_month': int(row.get('requests_month') or 0)})
        return {'domains': out, 'total': len(out)}

    @app.post('/subscriptions/{subscription_id}/domains', status_code=201)
    def create_domain(subscription_id: str, body: DomainIn,
                      user=Depends(authenticate)):
        require_mutation(user)
        # A container addon/subdomain is a separate runtime (own container, IP,
        # vhost and release journal). An alias never creates a runtime, so a
        # non-PHP runtime on an alias is a caller error, not a silent downgrade.
        if body.kind == 'alias' and body.app:
            raise HTTPException(422, 'Takma ad kendi sitesi olmadığı için kurulum yapılamaz')
        if body.kind == 'alias' and body.runtime != 'php':
            raise HTTPException(422, 'An alias does not create a runtime; '
                                     'runtime must be php')
        site_id = job_id = parent_id = None
        with connect() as db:
            serialize(db)
            sub = load_subscription(db, user, subscription_id)
            active_subscription(sub)
            require_standard(sub)
            hostname_free(db, body.hostname)
            parent = None
            if body.kind == 'subdomain':
                if body.parent_id is None:
                    raise HTTPException(422, 'A subdomain requires parent_id')
                parent = db.execute('SELECT * FROM domains WHERE id=%s',
                                    (str(body.parent_id),)).fetchone()
                if not parent or parent['subscription_id'] != sub['id'] \
                        or parent['status'] == 'deleted':
                    raise HTTPException(404, 'Parent domain not found')
                if parent['kind'] in ('subdomain', 'alias'):
                    raise HTTPException(422, 'Nested or alias parent is not supported in M1')
                if not str(body.hostname).endswith('.' + str(parent['hostname'])):
                    raise HTTPException(422, 'Subdomain must be under its parent domain')
                label = str(body.hostname)[:-len(str(parent['hostname'])) - 1]
                if '.' in label:
                    raise HTTPException(422, 'Nested subdomain depth is not supported in M1')
                parent_id = parent['id']
            elif body.parent_id is not None and body.kind != 'alias':
                raise HTTPException(422, 'Only a subdomain or alias takes parent_id')
            if body.kind == 'addon':
                suffix = db.execute(
                    'SELECT hostname::text AS hostname FROM domains'
                    ' WHERE subscription_id=%s AND status<>%s AND kind IN'
                    " ('primary','addon')", (sub['id'], 'deleted')).fetchall()
                for row in suffix:
                    if str(body.hostname).endswith('.' + row['hostname']):
                        raise HTTPException(422, 'Nested zone is not supported in M1')
            # Any kind (alias included): never at, under or above a live domain
            # of another subscription, nor a reserved panel/mail hostname.
            require_hostname_free_of_others(db, body.hostname, sub['id'])
            enforce(db, sub, body.kind)
            if body.kind != 'alias' and body.runtime in APP_RUNTIMES:
                enforce_count_limit(db, sub['id'], 'apps')  # max_apps (067)
            if body.kind == 'alias':
                if body.parent_id is None:
                    raise HTTPException(422, 'An alias requires parent_id (the target site)')
                target = db.execute('SELECT * FROM domains WHERE id=%s',
                                    (str(body.parent_id),)).fetchone()
                if not target or target['subscription_id'] != sub['id'] \
                        or target['status'] == 'deleted':
                    raise HTTPException(404, 'Alias target not found')
                if target['kind'] == 'alias' or target['site_id'] is None:
                    raise HTTPException(422, 'An alias must point at a runtime domain')
                if target['status'] == 'suspended':
                    # The alias would serve the suspended site under a new name.
                    raise HTTPException(409, 'Hedef alan adı askıda; önce onu etkinleştirin')
                if body.hostname in (str(target['hostname']),
                                     'www.' + str(target['hostname'])):
                    raise HTTPException(422, 'Alias hostname conflicts with the target')
                call_domain_alias('add', body.hostname, str(target['hostname']))
                domain_id = str(uuid4())
                db.execute(
                    'INSERT INTO domains(id,subscription_id,hostname,kind,'
                    ' parent_domain_id,site_id,docroot,dns_enabled,mail_enabled,'
                    ' ssl_enabled,status) VALUES(%s,%s,%s,%s,%s,%s,NULL,false,false,'
                    ' false,%s)',
                    (domain_id, str(sub['id']), body.hostname, 'alias',
                     str(target['id']), target['site_id'], 'active'))
                _audit(db, user, 'domain.create', str(sub['id']), domain_id,
                       {'kind': 'alias', 'hostname': body.hostname,
                        'target': str(target['hostname'])})
                usage = _save_usage(db, str(sub['id']))
                row = db.execute('SELECT * FROM domains WHERE id=%s', (domain_id,)).fetchone()
                return {**_domain_out(row), 'usage': usage, 'site_id': None,
                        'job_id': None, 'runtime': None}
            if body.docroot is not None:
                raise HTTPException(422, 'Custom docroot is not supported for runtime domains in M1')
            profile = plan_profile(db, sub['plan_key'])
            # Reserve capacity before admit inserts anything. enforce() above
            # already proved the plan slot; this proves the host slot.
            ensure_host_capacity(db, body.runtime, profile,
                                 subscription_profile(db, sub['id'], profile))
            site_id, job_id = admit(db, db.execute('SELECT * FROM users WHERE id=%s',
                                                   (sub['owner_user_id'],)).fetchone(),
                                    body.hostname, body.runtime, profile, user['id'],
                                    str(sub['id']))
            set_version(db, site_id, body.runtime, body.version, row_limits(sub))
            if body.app:
                php_apps_api.queue(db, site_id, sub['id'], body.app, user.get('id'))
            domain_id = str(uuid4())
            docroot = default_docroot(site_id, body.hostname)
            db.execute(
                'INSERT INTO domains(id,subscription_id,hostname,kind,parent_domain_id,'
                ' site_id,docroot,dns_enabled,mail_enabled,ssl_enabled,status)'
                ' VALUES(%s,%s,%s,%s,%s,%s,%s,false,%s,true,%s)',
                (domain_id, str(sub['id']), body.hostname, body.kind, parent_id, site_id,
                 docroot, body.mail_enabled and body.kind == 'addon', 'pending'))
            _audit(db, user, 'domain.create', str(sub['id']), domain_id,
                   {'kind': body.kind, 'hostname': body.hostname,
                    'runtime': body.runtime})
            usage = _save_usage(db, str(sub['id']))
            row = db.execute('SELECT * FROM domains WHERE id=%s', (domain_id,)).fetchone()
        # The transaction is committed; a scheduled provisioner/health failure
        # cannot roll back the domain.
        start(job_id, site_id)
        if body.app:
            app.state.php_app_start(site_id)
        # A subdomain lives in its parent's zone: add its A record there so the
        # site resolves without a manual DNS step (builtin or Cloudflare).
        dns_status = None
        ensure = getattr(app.state, 'dns_ensure_host', None)
        if body.kind == 'subdomain' and parent_id and ensure is not None:
            dns_status = ensure(parent_id, body.hostname)
        provisioning = None
        if body.kind == 'addon':
            provisioning = bootstrap_domain_services(app, domain_id, body.mail_enabled)
        return {**_domain_out(row), 'usage': usage, 'site_id': site_id, 'dns_record': dns_status,
                  'provisioning': provisioning,
                  'job_id': job_id, 'runtime': body.runtime, 'app': body.app.app if body.app else None, 'state': 'pending',
                'provision_state': 'pending'}

    @app.get('/domains/{domain_id}')
    def get_domain(domain_id: str, user=Depends(authenticate)):
        with connect() as db:
            row = load_domain(db, user, domain_id)
            target = None
            if row.get('parent_domain_id'):
                parent = db.execute('SELECT hostname,kind FROM domains WHERE id=%s',
                                    (str(row['parent_domain_id']),)).fetchone()
                target = {'hostname': str(parent['hostname']), 'kind': parent['kind']} \
                    if parent else None
            site = None
            if row.get('site_id'):
                site = db.execute(
                    'SELECT id,domain,state,kind,profile,active_release FROM sites'
                    ' WHERE id=%s', (row['site_id'],)).fetchone()
        site_data = dict(site) if site else None
        runtime = site_data['kind'] if site_data else (
            None if row['hosting_kind'] == 'standard' else row['hosting_kind'])
        return {**_domain_out(row), 'parent': target,
                'site': site_data,
                'runtime': runtime,
                'subscription_name': str(row['primary_hostname'])
                if row.get('primary_hostname') else None,
                'primary_hostname': str(row['primary_hostname'])
                if row.get('primary_hostname') else None,
                'owner_username': row.get('owner_username'),
                'plan_key': row['plan_key'],
                'plan_name': row.get('plan_name'),
                'plan': {'key': row['plan_key'], 'name': row.get('plan_name'),
                         'limits': row_limits(row)},
                'limits': row_limits(row),
                'hosting_kind': row['hosting_kind'],
                'subscription': {'id': str(row['subscription_id']),
                                 'hosting_kind': row['hosting_kind'],
                                 'status': row['subscription_status'],
                                 'plan_key': row['plan_key'],
                                 'plan_name': row.get('plan_name'),
                                 'limits': row_limits(row),
                                 'primary_hostname': str(row['primary_hostname'])
                                 if row.get('primary_hostname') else None,
                                 'owner_username': row.get('owner_username')}}

    @app.delete('/domains/{domain_id}')
    def delete_domain(domain_id: str, confirm: str = Query(min_length=1, max_length=253),
                      user=Depends(authenticate)):
        require_mutation(user)
        with connect() as db:
            row = load_domain(db, user, domain_id)
            if row['kind'] == 'primary':
                raise HTTPException(409, 'The primary domain cannot be deleted; '
                                         'promote another domain or delete the subscription')
            if confirm.strip().lower().rstrip('.') != str(row['hostname']):
                raise HTTPException(422, 'Confirmation must match the hostname')
            subscription_id = str(row['subscription_id'])
            # The whole tree (subdomains included); an alias has no runtime of its own.
            refuse_busy(db, 's.id IN (WITH RECURSIVE tree AS ('
                            'SELECT id,site_id,kind FROM domains WHERE id=%s'
                            ' UNION SELECT d.id,d.site_id,d.kind FROM domains d'
                            ' JOIN tree t ON d.parent_domain_id=t.id'
                            " WHERE d.status<>'deleted')"
                            " SELECT site_id FROM tree WHERE kind<>'alias')", (str(row['id']),))
            # Folders of a Docker application may live in this site's storage.
            holder = db.execute(
                'WITH RECURSIVE tree AS (SELECT id,site_id,kind FROM domains WHERE id=%s'
                ' UNION SELECT d.id,d.site_id,d.kind FROM domains d JOIN tree t ON d.parent_domain_id=t.id'
                " WHERE d.status<>'deleted')"
                ' SELECT a.name FROM docker_apps a JOIN tree t ON t.site_id::text=a.data_site'
                " WHERE t.kind<>'alias' ORDER BY a.name LIMIT 1", (str(row['id']),)).fetchone()
            if holder:
                raise HTTPException(409, 'Bu sitenin Depolama alanındaki dosyaları “%s” Docker uygulaması kullanıyor. '
                                         'Önce uygulamayı silin ya da dosyalarını başka siteye taşıyıp yerini değiştirin.'
                                         % holder['name'])
        report = destroy_domain(row, user)
        # A suspended hostname must not keep answering 503 when it is reused.
        suspend_apply()
        with connect() as db:
            _save_usage(db, subscription_id)
        return {'status': 'deleted', 'id': str(domain_id),
                'hostname': str(row['hostname']),
                'runtime': 'destroyed' if row.get('site_id') and row['kind'] != 'alias'
                else 'not_applicable', 'report': report}

    @app.post('/domains/{domain_id}/promote')
    def promote_domain(domain_id: str, user=Depends(authenticate)):
        superadmin(user)
        with connect() as db:
            serialize(db)
            row = load_domain(db, user, domain_id)
            if row['kind'] == 'primary':
                raise HTTPException(409, 'Domain is already primary')
            if row['kind'] != 'addon':
                raise HTTPException(409, 'Only an addon domain can become primary')
            if not row.get('site_id'):
                raise HTTPException(409, 'The addon has no runtime to promote')
            if row['subscription_status'] != 'active':
                raise HTTPException(409, 'Subscription is not active')
            if db.execute('SELECT 1 FROM jobs WHERE status = ANY(%s)'
                          ' AND site_id IN (SELECT id FROM sites WHERE subscription_id=%s)',
                          (list(RUNNING_JOBS), str(row['subscription_id']))).fetchone():
                raise HTTPException(409, 'Wait for infrastructure jobs before promoting')
            old = db.execute('SELECT * FROM domains WHERE subscription_id=%s'
                             ' AND kind=%s AND status<>%s FOR UPDATE',
                             (str(row['subscription_id']), 'primary', 'deleted')).fetchone()
            if old:
                db.execute("UPDATE domains SET kind='addon',updated_at=now() WHERE id=%s",
                           (str(old['id']),))
            db.execute("UPDATE domains SET kind='primary',parent_domain_id=NULL,"
                       " updated_at=now() WHERE id=%s", (str(row['id']),))
            db.execute('UPDATE subscriptions SET primary_domain_id=%s,updated_at=now()'
                       ' WHERE id=%s', (str(row['id']), str(row['subscription_id'])))
            _audit(db, user, 'domain.promote', str(row['subscription_id']), str(row['id']),
                   {'previous_primary': str(old['id']) if old else None})
            _save_usage(db, str(row['subscription_id']))
            promoted = db.execute('SELECT * FROM domains WHERE id=%s',
                                  (str(row['id']),)).fetchone()
        return _domain_out(promoted)


def plan_key_from_name(name):
    key = re.sub(r'[^a-z0-9]+', '-', name.strip().lower()).strip('-')
    if not re.fullmatch(r'[a-z][a-z0-9-]{1,40}', key):
        raise HTTPException(422, 'Plan name must produce a key like "starter"')
    return key
