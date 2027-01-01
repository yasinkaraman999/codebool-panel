"""WordPress toolkit API (M1) for per-domain PHP sites.

The API owns browser-facing policy and durable bookkeeping. It never runs
WordPress, PHP or a shell: every privileged action is one exact verb on the
root-owned ``/usr/local/sbin/cloudpanel-wp`` helper, with a JSON object on
stdin. The helper derives the site user/docroot from the site id and refuses
legacy non-UUID sites, so a request cannot point WP-CLI at another user's tree.

RBAC decision (documented in docs/wordpress.md):

* superadmin and the owning reseller: read, install, update core/plugins/themes,
  scan, backup, clone a staging site;
* customer (domain owner): read, scan, backup and update **plugins/themes**
  only. Every customer update forces ``create_backup`` and can never touch
  core. Install and staging clone require the reseller/superadmin.

No password is persisted or logged. The install administrator password and the
staging basic-auth password leave the helper/API exactly once, in the response
to the request that created them.

The installer is intentionally *not* wired into app.py by this change; see the
deployment checklist in docs/wordpress.md.
"""
from __future__ import annotations

import datetime
import json
import re
import secrets
import string
import subprocess
from uuid import uuid4

from fastapi import Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from database import serialize
from limits_core import row_limits
from provisioning import admission_limits, php_settings, reservation, subscription_profile

HELPER = '/usr/local/sbin/cloudpanel-wp'
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8'}
PROVISION_HELPER = '/usr/local/sbin/cloudpanel-site-helper'
UUID_RE = re.compile(r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$')
LOCALE_RE = re.compile(r'^[a-z]{2,3}(?:_[A-Z]{2})?$')
EMAIL_RE = re.compile(r'^[^@\s<>]{1,64}@[^@\s<>]{1,190}\.[A-Za-z]{2,24}$')
ADMIN_RE = re.compile(r'^[A-Za-z0-9._@-]{1,60}$')
SLUG_RE = re.compile(r'^[a-z0-9][a-z0-9._-]{0,99}$')
SUBDOMAIN_RE = re.compile(r'^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$')
HOSTNAME_RE = re.compile(r'^[a-z0-9](?:[a-z0-9.-]{1,251})[a-z0-9]$')
PASSWORD_ALPHABET = string.ascii_letters + string.digits
HELPER_TIMEOUTS = {'detect': 60, 'status': 120, 'password': 90, 'update': 1200,
                   'scan': 300, 'backup': 1200, 'restore': 1200,
                   'clone-staging': 1800, 'health': 30}
# `staging` itself is allowed: it is the documented default prefix. Names that
# the platform or DNS already owns are refused.
PROTECTED_SUBDOMAINS = frozenset({'www', 'mail', 'webmail', 'autoconfig',
                                  'autodiscover', 'cpanel', 'ftp', 'ns1', 'ns2',
                                  'localhost', 'panel', 'admin', 'api', 'smtp',
                                  'imap', 'pop', 'dns'})
MAX_SLUGS = 50
# The release that is installed: cloudpanel-wp downloads exactly this file and
# compares its sha256 before it unpacks it. WordPress updates itself afterwards.
WORDPRESS_CORE = {'version': '7.2', 'url': 'https://wordpress.org/wordpress-7.2.tar.gz',
                  'sha256': 'acacf7a3a824549863e0815ad0f6b2733af8e57483957d44144bf1ba0fa8fc40'}

ERROR_HTTP = {'not_found': 404, 'unsupported': 422, 'invalid': 422,
              'conflict': 409, 'busy': 409, 'capacity': 422,
              'timeout': 504, 'failed': 502, 'internal': 502,
              'rolled_back': 502, 'already_installed': 409}
ERROR_TEXT = {
    'not_found': 'WordPress installation was not found.',
    'unsupported': 'WordPress is only available for managed PHP sites.',
    'invalid': 'The request was rejected by the WordPress helper.',
    'conflict': 'The site changed while the request was running.',
    'busy': 'Another WordPress operation is already running for this site.',
    'capacity': 'The plan or server capacity does not allow this operation.',
    'timeout': 'The WordPress operation timed out.',
    'failed': 'The WordPress operation failed; inspect the site as administrator.',
    'internal': 'The WordPress operation failed; inspect the site as administrator.',
    'rolled_back': 'The update failed the health check and was rolled back.',
    'already_installed': 'WordPress is already installed on this domain.',
}


class WpError(Exception):
    def __init__(self, code, report=None):
        self.code = code if code in ERROR_HTTP else 'internal'
        self.report = report or {}
        super().__init__(self.code)


class StrictModel(BaseModel):
    model_config = ConfigDict(extra='forbid')


class UpdateIn(StrictModel):
    targets: str = Field(default='all', pattern=r'^(core|plugins|themes|all)$')
    slugs: list[str] = Field(default_factory=list, max_length=MAX_SLUGS)
    dry_run: bool = False
    create_backup: bool = True


class CloneIn(StrictModel):
    subdomain: str = Field(min_length=1, max_length=63)


def generate_password(length=40):
    return ''.join(secrets.choice(PASSWORD_ALPHABET) for _ in range(length))


def _report(raw):
    try:
        value = json.loads(raw)
    except (ValueError, UnicodeError):
        return {}
    return value if isinstance(value, dict) else {}


def invoke_wp_helper(action, payload, timeout=None):
    """Run one exact helper verb; secrets travel only on stdin."""
    if action not in HELPER_TIMEOUTS:
        raise WpError('invalid')
    args = ['/usr/bin/sudo', '-n', HELPER, action]
    body = json.dumps(payload, separators=(',', ':')).encode('utf-8')
    try:
        result = subprocess.run(args, input=body, capture_output=True,
                                timeout=timeout or HELPER_TIMEOUTS[action],
                                check=False, env=ENV)
    except subprocess.TimeoutExpired:
        raise WpError('timeout') from None
    except OSError:
        raise WpError('internal') from None
    report = _report(result.stdout)
    if result.returncode == 0 and report.get('status') in ('ok', 'rolled_back'):
        return report
    raise WpError(report.get('code') or 'internal', report)


def invoke_provision_site(site_id):
    """Provision one PHP site through the reviewed site helper."""
    try:
        result = subprocess.run(
            ['/usr/bin/sudo', '-n', PROVISION_HELPER, 'provision-site', str(site_id)],
            capture_output=True, timeout=600, check=False, env=ENV)
    except subprocess.TimeoutExpired:
        raise WpError('timeout') from None
    report = _report(result.stdout)
    if result.returncode != 0 or report.get('status') != 'ready':
        raise WpError('failed', {'stage': report.get('stage')})
    return report


def _default_database_helper():
    from db_api import invoke_db_helper
    return invoke_db_helper


def _db_ok(outcome):
    if outcome is None:
        return True
    if isinstance(outcome, dict):
        return outcome.get('status') in ('ok', 'ready', 'created', 'success')
    return False


def _iso(value):
    if value is None:
        return None
    if isinstance(value, datetime.datetime):
        return value.isoformat().replace('+00:00', 'Z')
    return str(value)


def _json(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'))


class Repository:
    """PostgreSQL access for the WordPress tab.

    Tests inject a smaller object with the same method names; keeping SQL here
    means the route layer stays free of query strings.
    """

    DOMAIN_SQL = (
        "SELECT d.id AS domain_id,d.hostname,d.docroot,d.kind AS domain_kind,"
        " d.status AS domain_status,d.parent_domain_id,d.subscription_id,"
        " d.site_id,s.domain AS site_domain,s.kind,s.state,s.profile,"
        " s.owner_id,s.subscription_id AS site_subscription_id,"
        " u.reseller_id,sub.owner_user_id,sub.status AS subscription_status,"
        " sub.limits AS plan_limits,"
        " (SELECT p.hostname FROM domains p WHERE p.subscription_id=sub.id"
        "   AND p.kind='primary' AND p.status<>'deleted' LIMIT 1) AS primary_hostname,"
        " (SELECT p.id FROM domains p WHERE p.subscription_id=sub.id"
        "   AND p.kind='primary' AND p.status<>'deleted' LIMIT 1) AS primary_domain_id,"
        " (SELECT y.php_version FROM site_php_settings y WHERE y.site_id=s.id) AS php_version"
        " FROM domains d JOIN sites s ON s.id=d.site_id"
        " LEFT JOIN subscriptions sub ON sub.id=d.subscription_id"
        " LEFT JOIN users u ON u.id=s.owner_id"
        " WHERE d.id::text=%s AND d.status<>'deleted'")

    def __init__(self, connect):
        self.connect = connect

    def domain(self, domain_id, user):
        if not UUID_RE.match(str(domain_id or '')):
            return None
        with self.connect() as db:
            return db.execute(self.DOMAIN_SQL, (str(domain_id),)).fetchone()

    def wordpress(self, site_id):
        with self.connect() as db:
            return db.execute('SELECT * FROM site_wordpress WHERE site_id=%s',
                              (str(site_id),)).fetchone()

    def last_scan(self, site_id):
        with self.connect() as db:
            return db.execute(
                'SELECT score,findings,summary,created_at FROM wp_scan_results '
                'WHERE site_id=%s ORDER BY id DESC LIMIT 1', (str(site_id),)).fetchone()

    def save_wordpress(self, site_id, domain_id, *, detected, version, locale,
                       admin_url, last_scan=None):
        with self.connect() as db:
            db.execute(
                'INSERT INTO site_wordpress(site_id,domain_id,detected,version,locale,'
                'admin_url,last_scan,updated_at) VALUES(%s,%s,%s,%s,%s,%s,%s::jsonb,now())'
                ' ON CONFLICT (site_id) DO UPDATE SET domain_id=EXCLUDED.domain_id,'
                ' detected=EXCLUDED.detected,version=EXCLUDED.version,'
                ' locale=EXCLUDED.locale,admin_url=EXCLUDED.admin_url,'
                ' last_scan=COALESCE(EXCLUDED.last_scan,site_wordpress.last_scan),'
                ' updated_at=now()',
                (str(site_id), domain_id, bool(detected), version or None,
                 locale or None, admin_url or None,
                 _json(last_scan) if last_scan is not None else None))

    def save_scan(self, site_id, domain_id, score, findings, summary, actor):
        with self.connect() as db:
            db.execute(
                'INSERT INTO wp_scan_results(site_id,domain_id,score,findings,summary,'
                'created_by) VALUES(%s,%s,%s,%s::jsonb,%s::jsonb,%s)',
                (str(site_id), domain_id, int(score), _json(findings),
                 _json(summary), actor))

    def operation(self, site_id, domain_id, kind, status, actor, *, dry_run=False,
                  log_tail=None, detail=None):
        with self.connect() as db:
            row = db.execute(
                'INSERT INTO wp_operations(site_id,domain_id,type,status,dry_run,'
                'log_tail,detail,created_by,finished_at)'
                ' VALUES(%s,%s,%s,%s,%s,%s,%s::jsonb,%s,'
                " CASE WHEN %s='running' THEN NULL ELSE now() END) RETURNING id::text",
                (str(site_id), domain_id, kind, status, bool(dry_run),
                 (log_tail or '')[:4096] or None, _json(detail or {}), actor,
                 status)).fetchone()
        return (row or {}).get('id') if isinstance(row, dict) else None

    def databases(self, site_id):
        with self.connect() as db:
            return db.execute(
                "SELECT id,name,username,status FROM site_databases "
                "WHERE site_id=%s AND status<>'deleted' ORDER BY created_at",
                (str(site_id),)).fetchall()

    def database_error(self, subscription_id):
        """Plan database count / size pool refusal text, else None."""
        from resource_quota import new_database_error
        with self.connect() as db:
            return new_database_error(db, subscription_id)

    def staging_capacity(self, subscription_id):
        with self.connect() as db:
            return db.execute(
                'SELECT sub.limits,sub.addon_limits,sub.status,'
                ' u.role AS owner_role,u.enabled AS owner_enabled,'
                ' (u.reseller_id IS NULL OR r.enabled) AS reseller_enabled,'
                ' (SELECT count(*) FROM sites s WHERE s.subscription_id=sub.id'
                '   AND s.state<>%s) AS sites_used,'
                ' (SELECT count(*) FROM domains d WHERE d.subscription_id=sub.id'
                "   AND d.kind='subdomain' AND d.status<>'deleted') AS subdomains_used"
                ' FROM subscriptions sub'
                ' LEFT JOIN users u ON u.id=sub.owner_user_id'
                ' LEFT JOIN users r ON r.id=u.reseller_id'
                ' WHERE sub.id=%s',
                ('failed', str(subscription_id))).fetchone()

    def staging_reservation(self, subscription_id, profile):
        """Reservation of one more site of this subscription (plan profile)."""
        with self.connect() as db:
            return reservation(subscription_profile(db, subscription_id, profile or 'micro'))

    def host_capacity(self):
        """RAM/CPU every runtime on this host reserves (admission input)."""
        with self.connect() as db:
            return db.execute(
                "SELECT coalesce(sum(ram_mb),0)::int AS ram_mb,"
                ' coalesce(sum(cpu_millis),0)::int AS cpu_millis'
                ' FROM sites WHERE kind IS NOT NULL').fetchone()

    def bump_usage(self, subscription_id):
        """Recompute the subscription usage cache after a staging site lands."""
        with self.connect() as db:
            db.execute(
                'UPDATE subscriptions sub SET usage=sub.usage || jsonb_build_object('
                "'sites',(SELECT count(*) FROM sites s WHERE s.subscription_id=sub.id),"
                "'domains',(SELECT count(*) FROM domains d WHERE d.subscription_id=sub.id"
                " AND d.status<>'deleted'),"
                "'subdomains',(SELECT count(*) FROM domains d WHERE d.subscription_id=sub.id"
                " AND d.kind='subdomain' AND d.status<>'deleted'),"
                "'databases',(SELECT count(*) FROM site_databases sd JOIN sites s"
                ' ON s.id=sd.site_id WHERE s.subscription_id=sub.id'
                " AND sd.status<>'deleted'),"
                "'approximate',true),updated_at=now() WHERE sub.id=%s",
                (str(subscription_id),))

    def hostname_taken(self, hostname, subscription_id=None):
        """True for an exact live match; a refusal message when the name is
        reserved or nests with another subscription's domain; else False."""
        from subscription_api import hostname_conflict
        with self.connect() as db:
            if db.execute(
                    "SELECT 1 FROM domains WHERE hostname=%s AND status<>'deleted'",
                    (hostname,)).fetchone() is not None:
                return True
            return hostname_conflict(db, hostname, subscription_id) or False

    def create_staging(self, *, site_id, hostname, subscription_id,
                       parent_domain_id, owner_id, profile):
        # The root provisioning helper only admits a site whose owner is an
        # enabled customer under an enabled reseller (site_helper.manifest), so
        # the caller checks that before this insert. state must be
        # `provisioning`: the helper reads exactly that state.
        from resource_quota import admit_new_site
        from subscription_api import ensure_host_capacity
        with self.connect() as db:
            # Counted and inserted under the lock of every other site admission.
            serialize(db)
            # The subscription's resource profile (migration 065), like admit_site.
            values = subscription_profile(db, subscription_id, profile or 'micro')
            ram, cpu = reservation(values)
            ensure_host_capacity(db, 'php', profile or 'micro', values)
            admit_new_site(db, subscription_id, kind='subdomain', runtime='php', ram_mb=ram,
                           cpu_millis=cpu, database=True)
            db.execute(
                "INSERT INTO sites(id,domain,runtime,owner_id,ram_mb,cpu_millis,"
                "kind,profile,state,subscription_id) VALUES(%s,%s,'php-fpm',%s,%s,%s,"
                "'php',%s,'provisioning',%s)",
                (str(site_id), hostname, owner_id, ram, cpu,
                 profile or 'micro', str(subscription_id)))
            policy = php_settings(values)
            columns = ('max_children', 'memory_limit_mb', 'max_requests',
                       'max_execution_time', 'request_terminate_timeout',
                       'upload_max_filesize_mb', 'post_max_size_mb', 'tasks_max',
                       'cpu_millis', 'memory_max_mb')
            db.execute(
                'INSERT INTO site_php_settings(site_id,' + ','.join(columns) + ')'
                ' VALUES(%s' + ',%s' * len(columns) + ') ON CONFLICT (site_id) DO NOTHING',
                (str(site_id), *[policy[key] for key in columns]))
            storage = '/home/ks' + str(site_id).replace('-', '')[:18] + '/storage'
            db.execute(
                'INSERT INTO site_storage(site_id,path) VALUES(%s,%s)'
                ' ON CONFLICT (site_id) DO NOTHING',
                (str(site_id), storage))
            row = db.execute(
                "INSERT INTO domains(subscription_id,hostname,kind,parent_domain_id,"
                "site_id,status) VALUES(%s,%s,'subdomain',%s,%s,'provisioning')"
                " RETURNING id::text",
                (str(subscription_id), hostname, str(parent_domain_id),
                 str(site_id))).fetchone()
        return (row or {}).get('id') if isinstance(row, dict) else row

    def set_staging_status(self, site_id, domain_id, status, detail=None):
        # sites.state only admits pending/provisioning/ready/failed; a staging
        # site that finished provisioning is `ready` even though its domain is
        # `active`.
        site_state = 'ready' if status == 'active' else 'failed'
        domain_state = 'active' if status == 'active' else 'failed'
        with self.connect() as db:
            db.execute('UPDATE sites SET state=%s,detail=%s WHERE id=%s',
                       (site_state, detail, str(site_id)))
            if domain_id:
                db.execute('UPDATE domains SET status=%s,updated_at=now() WHERE id=%s',
                           (domain_state, str(domain_id)))


def _role(user):
    return (user or {}).get('role')


def is_superadmin(user):
    return _role(user) == 'superadmin' or bool((user or {}).get('legacy'))


def can_read(user, row):
    if is_superadmin(user):
        return True
    if not user or not row:
        return False
    if _role(user) == 'reseller':
        return str(row.get('reseller_id') or '') == str(user.get('id'))
    return str(row.get('owner_id') or row.get('owner_user_id') or '') == str(user.get('id'))


def can_manage(user, row):
    if is_superadmin(user):
        return True
    if not user or not row or _role(user) != 'reseller':
        return False
    return str(row.get('reseller_id') or '') == str(user.get('id'))


def _supported(row):
    return (row.get('kind') == 'php'
            and UUID_RE.match(str(row.get('site_id') or ''))
            and row.get('state') == 'ready'
            and row.get('domain_status') in (None, 'active'))


def _payload(row):
    return {'site_id': str(row['site_id']), 'domain': str(row['hostname'])}


def _capabilities(user, row, detected):
    supported = _supported(row)
    manage = can_manage(user, row)
    readable = can_read(user, row)
    customer = _role(user) == 'customer'
    return {
        'role': _role(user),
        'read': readable,
        'install': bool(manage and supported and not detected),
        'update': bool(readable and supported and detected),
        'update_core': bool(manage and supported and detected),
        'scan': bool(readable and supported and detected),
        'backup': bool(readable and supported and detected),
        'clone_staging': bool(manage and supported and detected),
        'customer_update_scope': 'plugins_themes' if customer else 'all',
    }


def _normalize_scan(row):
    if not row:
        return None
    summary = row.get('summary') if isinstance(row, dict) else None
    if not isinstance(summary, dict):
        summary = {'score': row.get('score')}
    summary = dict(summary)
    # Findings live in their own column (262 KiB) so the summary can stay small
    # and bounded; re-attach them for the UI.
    if not isinstance(summary.get('findings'), list):
        summary['findings'] = row.get('findings') or []
    if 'score' not in summary:
        summary['score'] = row.get('score')
    summary['checked_at'] = _iso(row.get('created_at') or summary.get('checked_at'))
    return summary


def _stored_version(stored):
    if not stored:
        return None
    return {
        'detected': bool(stored.get('detected')),
        'installed': bool(stored.get('detected')),
        'version': stored.get('version') or '',
        'locale': stored.get('locale') or 'en_US',
        'admin_url': stored.get('admin_url') or '',
    }


def install_wordpress(app, connect, authenticate, visible_site=None,
                      helper=invoke_wp_helper, database_helper=None,
                      provisioner=None, load_domain=None, audit=None,
                      repository=None, clock=None):
    """Mount ``/domains/{id}/wordpress``.

    ``helper``, ``database_helper``, ``provisioner``, ``load_domain``,
    ``audit`` and ``repository`` are injectable so the full route matrix runs without PostgreSQL, a real WP-CLI or root.
    """
    repo = repository or Repository(connect)
    database_helper = database_helper or _default_database_helper()
    provisioner = provisioner or invoke_provision_site
    now = clock or (lambda: datetime.datetime.now(datetime.UTC))

    def domain_for(domain_id, user):
        row = load_domain(domain_id, user) if load_domain is not None \
            else repo.domain(domain_id, user)
        if not row or row.get('domain_status') == 'deleted':
            raise HTTPException(404, 'Domain not found')
        site = {'id': row.get('site_id'), 'owner_id': row.get('owner_id'),
                'reseller_id': row.get('reseller_id')}
        if visible_site is not None:
            if not visible_site(user, site):
                raise HTTPException(404, 'Domain not found')
        elif not can_read(user, row):
            raise HTTPException(404, 'Domain not found')
        return row

    def require_manage(user, row):
        if not can_manage(user, row):
            raise HTTPException(403, 'Reseller or superadmin required')

    def require_ready(row):
        if not _supported(row):
            raise HTTPException(422, 'WordPress is only available for ready managed PHP sites')

    def record(row, kind, status, user, *, dry_run=False, log_tail=None, detail=None):
        try:
            repo.operation(str(row['site_id']), row.get('domain_id'), kind, status,
                           user.get('id') if not user.get('legacy') else None,
                           dry_run=dry_run, log_tail=log_tail, detail=detail)
        except Exception:
            pass
        if audit is not None:
            try:
                audit(row, user, 'wordpress.' + kind,
                      {'status': status, 'dry_run': bool(dry_run)})
            except Exception:
                pass

    def stored_or_probe(row):
        stored = repo.wordpress(str(row['site_id']))
        if stored and stored.get('detected'):
            return stored, None
        try:
            probe = helper('detect', _payload(row), timeout=HELPER_TIMEOUTS['detect'])
        except WpError as error:
            return stored, error
        if probe.get('detected') or probe.get('installed'):
            save(row, probe)
            return probe, None
        return stored, None

    def save(row, data):
        try:
            repo.save_wordpress(
                str(row['site_id']), row.get('domain_id'),
                detected=bool(data.get('detected') or data.get('installed')),
                version=data.get('version') or None,
                locale=data.get('locale') or None,
                admin_url=data.get('admin_url') or None,
                last_scan=data.get('last_scan'))
        except Exception:
            pass

    @app.get('/domains/{domain_id}/wordpress')
    def get_wordpress(domain_id: str, user=Depends(authenticate)):
        row = domain_for(domain_id, user)
        supported = _supported(row)
        stored = repo.wordpress(str(row['site_id'])) if supported else None
        scan = repo.last_scan(str(row['site_id'])) if supported else None
        live = None
        error = None
        if supported:
            try:
                live = helper('status', _payload(row), timeout=HELPER_TIMEOUTS['status'])
                save(row, live)
            except WpError as exc:
                error = exc.code
        fallback = _stored_version(stored)
        detected = bool((live or fallback or {}).get('detected'))
        version = (live or {}).get('version') or (fallback or {}).get('version') or ''
        data = {
            'domain_id': str(row.get('domain_id') or domain_id),
            'site_id': str(row.get('site_id') or ''),
            'hostname': row.get('hostname'),
            'supported': supported,
            'detected': detected,
            'installed': bool((live or {}).get('installed', detected)),
            'version': version,
            'locale': (live or {}).get('locale') or (fallback or {}).get('locale') or 'en_US',
            'admin_url': (live or {}).get('admin_url') or (fallback or {}).get('admin_url') or '',
            'site_url': (live or {}).get('site_url') or '',
            'docroot': (live or {}).get('docroot') or '',
            # The helper's own is the PHP that runs WP-CLI, not the site's.
            'php_version': row.get('php_version') or (live or {}).get('php_version') or '',
            'wpcli_version': (live or {}).get('wpcli_version') or '',
            'eol': (live or {}).get('eol'),
            'core': (live or {}).get('core') or {'update_available': False,
                                                  'update_version': ''},
            'plugins': (live or {}).get('plugins') or [],
            'themes': (live or {}).get('themes') or [],
            'db_size_bytes': int((live or {}).get('db_size_bytes') or 0),
            'last_scan': _normalize_scan(scan) or (stored or {}).get('last_scan'),
            'security': _normalize_scan(scan),
            'live': live is not None,
            'error': error if error not in (None, 'not_found') else None,
            'capabilities': _capabilities(user, row, detected),
            'generated_at': _iso(now()),
        }
        if not supported:
            data['reason'] = 'WordPress is only available for managed UUID PHP sites'
        return data

    def installed(domain_id, site_id, version, locale, database):
        """php_apps_api has put WordPress into this site."""
        row = {'site_id': site_id, 'domain_id': domain_id}
        with connect() as db:
            host = db.execute('SELECT hostname FROM domains WHERE id=%s', (str(domain_id),)).fetchone()['hostname']
        save(row, {'detected': True, 'version': version, 'locale': locale, 'admin_url': 'https://%s/wp-admin/' % host})
        record(row, 'install', 'ok', {}, detail={'database': database, 'version': version})

    app.state.wordpress_installed = installed

    @app.post('/domains/{domain_id}/wordpress/update')
    def update(domain_id: str, body: UpdateIn, user=Depends(authenticate)):
        row = domain_for(domain_id, user)
        require_ready(row)
        stored, _probe_error = stored_or_probe(row)
        if not (stored and stored.get('detected')):
            raise HTTPException(409, 'WordPress is not installed on this domain')
        customer = _role(user) == 'customer'
        if customer and body.targets in ('core', 'all'):
            raise HTTPException(403, 'Core updates require the reseller or superadmin')
        slugs = []
        for slug in body.slugs:
            if not SLUG_RE.match(slug):
                raise HTTPException(422, 'Invalid plugin/theme slug')
            slugs.append(slug)
        if slugs and body.targets not in ('plugins', 'themes'):
            raise HTTPException(422, 'Selected slugs require the plugins or themes target')
        dry_run = bool(body.dry_run)
        # A non-dry-run update is never allowed to skip the pre-update backup:
        # the constraint is "backup + health check before any update, fail
        # closed", so the request flag can only affect a dry run.
        create_backup = not dry_run
        payload = dict(_payload(row), targets=body.targets, slugs=slugs,
                       dry_run=dry_run, create_backup=create_backup)
        record(row, 'update', 'running', user, dry_run=dry_run,
               detail={'targets': body.targets, 'slugs': slugs})
        try:
            result = helper('update', payload, timeout=HELPER_TIMEOUTS['update'])
        except WpError as exc:
            status = 'rolled_back' if exc.code == 'rolled_back' else 'failed'
            record(row, 'update', status, user, dry_run=dry_run,
                   log_tail=ERROR_TEXT[exc.code], detail=exc.report or {})
            detail = {'code': exc.code, 'message': ERROR_TEXT[exc.code]}
            if isinstance(exc.report, dict):
                detail.update({key: exc.report.get(key) for key in
                               ('backup', 'health', 'rolled_back') if key in exc.report})
            raise HTTPException(ERROR_HTTP[exc.code], detail=detail) from None
        if result.get('status') == 'rolled_back':
            record(row, 'update', 'rolled_back', user, dry_run=dry_run,
                   detail={'backup': (result.get('backup') or {}).get('backup_id')})
            raise HTTPException(502, detail={
                'code': 'rolled_back', 'message': ERROR_TEXT['rolled_back'],
                'backup': (result.get('backup') or {}).get('backup_id'),
                'health': result.get('health')})
        after = result.get('after') or {}
        if after.get('version'):
            save(row, {'detected': True, 'version': after.get('version'),
                       'locale': (stored or {}).get('locale'),
                       'admin_url': (stored or {}).get('admin_url')})
        record(row, 'update', 'ok', user, dry_run=dry_run,
               detail={'backup': (result.get('backup') or {}).get('backup_id'),
                       'targets': body.targets})
        return result

    @app.post('/domains/{domain_id}/wordpress/scan')
    def scan(domain_id: str, user=Depends(authenticate)):
        row = domain_for(domain_id, user)
        require_ready(row)
        record(row, 'scan', 'running', user)
        try:
            result = helper('scan', _payload(row), timeout=HELPER_TIMEOUTS['scan'])
        except WpError as exc:
            record(row, 'scan', 'failed', user, log_tail=ERROR_TEXT[exc.code])
            raise HTTPException(ERROR_HTTP[exc.code], ERROR_TEXT[exc.code]) from None
        summary = result.get('summary') or {}
        findings = result.get('findings') or summary.get('findings') or []
        # Keep the persisted summary small: the findings array has its own
        # column and plugin/theme snapshots are fetched live.
        persisted = {key: summary.get(key) for key in
                     ('score', 'counts', 'version', 'eol', 'checked_at',
                      'admin_count', 'checksums_ok')
                     if summary.get(key) is not None}
        try:
            repo.save_scan(str(row['site_id']), row.get('domain_id'),
                           int(summary.get('score') or 0), findings, persisted,
                           user.get('id') if not user.get('legacy') else None)
        except Exception:
            pass
        # site_wordpress.last_scan is bounded (16 KiB) and exists for fast list
        # rendering; the full findings/plugin snapshot stays in wp_scan_results.
        compact = {key: summary.get(key) for key in
                   ('score', 'counts', 'version', 'eol', 'checked_at')
                   if summary.get(key) is not None}
        compact['finding_count'] = len(findings)
        save(row, {'detected': True, 'version': summary.get('version'),
                   'locale': (repo.wordpress(str(row['site_id'])) or {}).get('locale'),
                   'admin_url': (repo.wordpress(str(row['site_id'])) or {}).get('admin_url'),
                   'last_scan': compact})
        record(row, 'scan', 'ok', user,
               detail={'score': summary.get('score'), 'findings': len(findings)})
        return {'status': 'ok', 'domain_id': str(row.get('domain_id') or domain_id),
                'site_id': str(row['site_id']), 'score': summary.get('score'),
                'counts': summary.get('counts') or {}, 'findings': findings,
                'summary': summary}

    @app.post('/domains/{domain_id}/wordpress/backup')
    def backup(domain_id: str, user=Depends(authenticate)):
        row = domain_for(domain_id, user)
        require_ready(row)
        stored, _probe_error = stored_or_probe(row)
        if not (stored and stored.get('detected')):
            raise HTTPException(409, 'WordPress is not installed on this domain')
        record(row, 'backup', 'running', user)
        try:
            result = helper('backup', dict(_payload(row), tag='pre-wp'),
                            timeout=HELPER_TIMEOUTS['backup'])
        except WpError as exc:
            record(row, 'backup', 'failed', user, log_tail=ERROR_TEXT[exc.code])
            raise HTTPException(ERROR_HTTP[exc.code], ERROR_TEXT[exc.code]) from None
        record(row, 'backup', 'ok', user,
               detail={'backup_id': result.get('backup_id'), 'bytes': result.get('bytes')})
        return result

    @app.post('/domains/{domain_id}/wordpress/clone-staging', status_code=201)
    def clone_staging(domain_id: str, body: CloneIn, user=Depends(authenticate)):
        row = domain_for(domain_id, user)
        require_manage(user, row)
        require_ready(row)
        stored, _probe_error = stored_or_probe(row)
        if not (stored and stored.get('detected')):
            raise HTTPException(409, 'WordPress is not installed on this domain')
        subdomain = body.subdomain.strip().lower()
        if not SUBDOMAIN_RE.match(subdomain) or subdomain in PROTECTED_SUBDOMAINS:
            raise HTTPException(422, 'Invalid or reserved staging subdomain')
        primary = str(row.get('primary_hostname') or '').lower()
        if not HOSTNAME_RE.match(primary):
            raise HTTPException(422, 'The subscription has no usable primary domain')
        hostname = subdomain + '.' + primary
        if not HOSTNAME_RE.match(hostname):
            raise HTTPException(422, 'Invalid staging hostname')
        subscription_id = row.get('subscription_id') or row.get('site_subscription_id')
        if not subscription_id:
            raise HTTPException(422, 'The domain is not attached to a subscription')
        taken = repo.hostname_taken(hostname, str(subscription_id))
        if taken:
            raise HTTPException(409, taken if isinstance(taken, str)
                                else 'The staging hostname is already assigned')
        capacity = repo.staging_capacity(subscription_id) or {}
        limits = row_limits(capacity)  # effective (plan + override + add-ons)
        try:
            max_sites = int(limits.get('max_sites'))
            max_subdomains = int(limits.get('max_subdomains'))
            sites_used = int(capacity.get('sites_used') or 0)
            subdomains_used = int(capacity.get('subdomains_used') or 0)
        except (TypeError, ValueError):
            raise HTTPException(422, 'The plan capacity is unavailable') from None
        if sites_used >= max_sites:
            raise HTTPException(422, 'The plan site limit has been reached')
        if subdomains_used >= max_subdomains:
            raise HTTPException(422, 'The plan subdomain limit has been reached')
        # The root provisioning helper only admits a site owned by an enabled
        # customer whose reseller is enabled; there is no way to create a
        # runtime for a superadmin/reseller-owned subscription.
        if (capacity.get('owner_role') != 'customer'
                or capacity.get('owner_enabled') is not True
                or capacity.get('reseller_enabled') is not True):
            raise HTTPException(422, 'Staging requires a customer-owned subscription')
        profile = row.get('profile') or 'micro'
        host = repo.host_capacity() or {}
        requested = (256, 500) if profile == 'small' else (128, 250)
        if hasattr(repo, 'staging_reservation'):
            requested = repo.staging_reservation(subscription_id, profile)
        try:
            used = (int(host.get('ram_mb') or 0), int(host.get('cpu_millis') or 0))
        except (TypeError, ValueError):
            used = (0, 0)
        # Same envelope as every other runtime admission (host size x
        # overcommit), not the old fixed 512 MiB / 1000 milliCPU dev envelope.
        ram_limit, cpu_limit = admission_limits()
        if used[0] + requested[0] > ram_limit or used[1] + requested[1] > cpu_limit:
            raise HTTPException(422, 'The server capacity does not allow a staging site')
        # The copy is named under the primary domain, so that is its parent too:
        # deleting the source domain must not take the copy with it.
        parent_id = row.get('primary_domain_id') or row.get('domain_id')
        target_site = str(uuid4())
        record(row, 'clone-staging', 'running', user,
               detail={'target_site_id': target_site, 'hostname': hostname})
        try:
            target_domain = repo.create_staging(
                site_id=target_site, hostname=hostname,
                subscription_id=subscription_id,
                parent_domain_id=parent_id,
                owner_id=(row.get('owner_user_id') or row.get('owner_id')),
                profile=profile)
        except HTTPException:  # a plan, reseller or host limit: say which one
            record(row, 'clone-staging', 'refused', user, detail={'stage': 'limits'})
            raise
        except Exception:
            record(row, 'clone-staging', 'failed', user, detail={'stage': 'register'})
            raise HTTPException(409, 'The staging site could not be registered') from None
        # The database exists before provisioning so a provisioned runtime is
        # never left without its WordPress database; a failure deletes it.
        suffix = secrets.token_hex(4)
        db_name = ('wp' + target_site.replace('-', '')[:8] + suffix)[:30]
        db_password = generate_password()
        try:
            outcome = database_helper('create', target_site, db_name, db_name,
                                      db_password)
        except Exception:
            outcome = 'internal'
        if not _db_ok(outcome):
            repo.set_staging_status(target_site, target_domain, 'failed', 'database')
            record(row, 'clone-staging', 'failed', user, detail={'stage': 'database'})
            raise HTTPException(502, 'The staging database could not be created')
        try:
            provisioner(target_site)
        except Exception:
            try:
                database_helper('delete', target_site, db_name)
            except Exception:
                pass
            repo.set_staging_status(target_site, target_domain, 'failed', 'provisioning')
            record(row, 'clone-staging', 'failed', user, detail={'stage': 'provisioning'})
            raise HTTPException(502, 'The staging site could not be provisioned') from None
        payload = dict(_payload(row), target_site_id=target_site,
                       target_domain=hostname, db_name=db_name, db_user=db_name,
                       db_host='localhost', db_password=db_password)
        try:
            result = helper('clone-staging', payload,
                            timeout=HELPER_TIMEOUTS['clone-staging'])
        except WpError as exc:
            try:
                database_helper('delete', target_site, db_name)
            except Exception:
                pass
            repo.set_staging_status(target_site, target_domain, 'failed', exc.code)
            record(row, 'clone-staging', 'failed', user, log_tail=ERROR_TEXT[exc.code],
                   detail={'stage': 'clone', 'target_site_id': target_site})
            raise HTTPException(ERROR_HTTP[exc.code], ERROR_TEXT[exc.code]) from None
        repo.set_staging_status(target_site, target_domain, 'active')
        # Like every new subdomain: an A record in the parent's zone (never raises).
        ensure = getattr(app.state, 'dns_ensure_host', None)
        dns_status = ensure(parent_id, hostname) if ensure is not None else None
        # The staging site joins the subscription's disk pool (never raises).
        try:
            import quota
            quota.apply_site(repo.connect, target_site, reason='staging-ready')
        except Exception:  # noqa: BLE001
            pass
        try:
            repo.bump_usage(subscription_id)
        except Exception:
            pass
        try:
            repo.save_wordpress(target_site, target_domain, detected=True,
                                version=(result.get('version') or ''),
                                locale=(stored_version(row) or {}).get('locale'),
                                admin_url=result.get('admin_url'))
        except Exception:
            pass
        record(row, 'clone-staging', 'ok', user,
               detail={'target_site_id': target_site, 'hostname': hostname})
        return {
            'status': 'ready',
            'source': {'site_id': str(row['site_id']), 'hostname': row.get('hostname')},
            'target': {'site_id': target_site, 'domain_id': target_domain,
                       'hostname': hostname},
            'url': result.get('url') or ('https://' + hostname),
            'admin_url': result.get('admin_url') or ('https://' + hostname + '/wp-admin/'),
            'basic_auth': result.get('basic_auth') or {},
            'database': {'name': db_name, 'user': db_name},
            'health': result.get('health'),
            'dns_record': dns_status,
            'password_notice': 'The staging basic-auth password is shown once and is not stored.',
        }

    def stored_version(row):
        return repo.wordpress(str(row['site_id']))

    return app


def install_wordpress_routes(app, connect, authenticate, visible_site=None, **kwargs):
    """Backward-compatible alias used by deployment notes."""
    return install_wordpress(app, connect, authenticate, visible_site, **kwargs)
