"""Per-site database lifecycle: durable jobs, quota admission and one-shot secrets.

Route/executor wiring belongs to app.py, mirroring local_network.py and
release_api.py. The privileged helper is authoritative for the MariaDB objects
and for the site_databases registry row (it reserves, then transitions it), so
this module never pre-inserts a row: it allocates the reviewed name/account,
admits the durable job and reconciles the job afterwards.

The generated password leaves the API exactly once, in the create response. It
is handed to the helper on stdin and is never persisted, journaled, logged or
returned again; helper stdout/stderr is never forwarded because it can echo
identifiers or secrets.
"""
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import string
import subprocess
import threading
import time
from uuid import UUID, uuid4

from fastapi import Depends, File, HTTPException, Query, Request, UploadFile
from psycopg.errors import UniqueViolation
from pydantic import BaseModel, ConfigDict, Field

from auth_2fa import safe_record
from database import serialize
from limits_core import row_limits
from subscription_api import database_limit, database_quota_error
import resource_quota

# Database capacity comes from the subscription plan (max_databases, a
# per-subscription total, same rule as the installers). This per-site
# cap only applies to a site without a subscription or a plan without the key;
# it is independent of reseller_quotas.
MAX_DATABASES_PER_SITE = 3
NAME_PATTERN = r'^[a-z][a-z0-9-]{2,30}$'
NAME_RE = re.compile(NAME_PATTERN)
PASSWORD_LENGTH = 40
PASSWORD_ALPHABET = string.ascii_letters + string.digits
HELPER = '/usr/local/sbin/cloudpanel-db-helper'
# One-shot dump files written by `cloudpanel-db-helper export` (root:controlapi 0770).
EXPORT_DIR = '/var/lib/cloudpanel-db-export'
EXPORT_FILE = re.compile(r'\A[0-9a-f]{32}\.sql\.gz\Z')
# Uploads for `cloudpanel-db-helper import` (controlapi-owned 0700 spool).
IMPORT_DIR = '/var/lib/cloudpanel-db-import'
IMPORT_MAX_UPLOAD = 256 * 1024 * 1024  # panel vhost allows 260m on the import path only
ACTIVE_JOB = "SELECT 1 FROM jobs WHERE site_id=%s AND status IN ('queued','running','pending','provisioning')"
COUNTED = "('provisioning','ready','deleting','rotating')"
# Migration 008 replaces the hard UNIQUE on name/username with partial unique
# indexes over this predicate, so every API-side pre-check uses the same rule.
LIVE = "status<>'deleted'"
# Reconcile is read-only but still bounded: a request inspects at most LIMIT
# sites and at most RECONCILE_MAX_ROWS rows per site, and pages by site id.
RECONCILE_CATEGORIES = ('missing_db', 'missing_user', 'extra_db', 'orphan_row',
                       'status_mismatch')
RECONCILE_DEFAULT_LIMIT = 25
RECONCILE_MAX_LIMIT = 100
RECONCILE_MAX_ROWS = 50
# Database web UI (Adminer, /dbadmin/): a one-time token in the URL is redeemed
# over loopback within WEB_REDEEM_SECONDS; the MariaDB web account is locked by
# the sweeper after WEB_SESSION_SECONDS.
WEB_CONFIG = '/etc/cloudpanel-control/dbadmin.json'
WEB_HOST_RE = re.compile(r'\A(?=.{4,253}\Z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\Z')
WEB_SESSION_SECONDS = 2 * 3600
WEB_REDEEM_SECONDS = 120
WEB_SWEEP_SECONDS = 60
WEB_USER_RE = re.compile(r'\Akw-[0-9a-f]{16}\Z')

# Helper failures are mapped to reviewed static text. Nothing the helper prints
# (stdout, stderr or exit diagnostics) is ever stored or returned.
HELPER_ERRORS = {
    'not_found': 'Database is not present in the server inventory.',
    'invalid': 'Database name or account was rejected by the server.',
    'conflict': 'Database name or account already exists on the server.',
    'internal': 'Database operation failed; inspect locally as administrator.',
}
# db_helper.py reports a machine label on stderr and a distinct exit code; the
# JSON label is authoritative and the exit code is a fallback.
HELPER_CODES = {'not_found': 'not_found', 'invalid_input': 'invalid',
                'conflict': 'conflict', 'internal': 'internal'}
EXIT_CODES = {1: 'internal', 2: 'invalid', 3: 'not_found', 4: 'conflict'}
SUCCESS_STATUSES = {'ok', 'ready', 'created', 'rotated', 'deleted', 'success'}
# A helper outcome is actionable, so verify surfaces it instead of a generic
# server error: absent is 404, a grant/state mismatch is 409, bad input is 422
# and anything unexpected fails closed as a bad gateway. The detail stays the
# reviewed static text the UI already localizes; helper output is never exposed.
HELPER_HTTP = {'not_found': 404, 'invalid': 422, 'conflict': 409, 'internal': 502}


def _report(raw):
    try:
        value = json.loads(raw)
    except (ValueError, UnicodeError):
        return {}
    return value if isinstance(value, dict) else {}


def invoke_db_helper(action, site_id, name=None, username=None, password=None):
    """Run the reviewed helper; return its parsed report on success or an error kind.

    Success returns the one-line JSON object the helper printed (never stdout
    text), because the read-only reconciler needs `list`/`verify` payloads.
    Every caller normalises it with helper_failure()/verify_state(), so a
    success payload is never mistaken for a failure code. The callable contract
    (also used by tests) is deliberately narrow so a fake needs no subprocess
    knowledge.
    """
    args = ['/usr/bin/sudo', '-n', HELPER, action, site_id]
    if name is not None:
        args.append(name)
    if username is not None:
        args.append(username)
    payload = json.dumps({'password': password}).encode('utf-8') if password is not None else b''
    result = subprocess.run(args, input=payload, capture_output=True,
                            timeout=960 if action == 'import' else 180, check=False,
                            env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8'})
    stdout, stderr = _report(result.stdout), _report(result.stderr)
    if result.returncode == 0 and stdout.get('status') in SUCCESS_STATUSES:
        return stdout
    if action == 'import' and stderr.get('code'):
        # The API keeps only a reviewed shape of this detail (error number/line).
        return {'status': 'error', 'code': stderr.get('code'), 'detail': str(stderr.get('detail', ''))[:300]}
    for report in (stdout, stderr):
        code = HELPER_CODES.get(report.get('code'))
        if code:
            return code
    # `verify` reports an inconsistent state with exit 4 but still prints the
    # detailed database/user flags the reconciler needs to split missing_db
    # from missing_user. Error envelopes always carry `code` and were handled
    # above, so only a real report reaches this branch.
    if 'consistent' in stdout or 'database' in stdout:
        return stdout
    return EXIT_CODES.get(result.returncode, 'internal')


def helper_failure(outcome):
    """Reviewed failure kind for any helper return shape, or None on success.

    Real helpers return a dict (`status: ok`); injected fakes in tests return
    None on success and a kind string on failure. Both are accepted.
    """
    if outcome is None:
        return None
    if isinstance(outcome, dict):
        if outcome.get('status') in SUCCESS_STATUSES:
            return None
        if outcome.get('status') == 'inconsistent' or outcome.get('consistent') is False:
            return 'conflict'
        return HELPER_CODES.get(outcome.get('code'), 'internal')
    if isinstance(outcome, str):
        return outcome if outcome in HELPER_ERRORS else 'internal'
    return 'internal'


def listed_databases(outcome):
    """Database names from a helper `list` payload, ignoring anything malformed."""
    if isinstance(outcome, dict):
        entries = outcome.get('databases')
    else:
        entries = outcome if isinstance(outcome, list) else None
    names = []
    for entry in entries if isinstance(entries, list) else []:
        name = entry.get('name') if isinstance(entry, dict) else entry
        if isinstance(name, str) and NAME_RE.match(name):
            names.append(name)
    return names


def inventory_scan(outcome):
    """Split one helper inventory outcome into `(listed, failure_kind)`.

    A failure arrives as a kind string (or an error report), and listed_databases()
    would read either as "no databases" — silently hiding drift. Checking the
    failure first keeps the two cases distinct: `(names, None)` on success,
    `([], kind)` on failure.
    """
    if isinstance(outcome, list):
        return listed_databases(outcome), None
    if outcome == 'ok':
        return [], None
    kind = helper_failure(outcome)
    if kind is not None:
        return [], kind
    return listed_databases(outcome), None


def verify_state(outcome):
    """Classify a helper `verify` result: ok, missing_db, missing_user,
    mismatch or error.

    The reviewed contract is a bare `ok`/`not_found`/`conflict` label, while
    db_helper's detailed report exposes `database`/`user`/`consistent`. Both
    are accepted so the reconciler works against either implementation.
    """
    if outcome is None:
        return 'ok'
    if isinstance(outcome, str):
        if outcome == 'ok':
            return 'ok'
        if outcome == 'not_found':
            return 'missing_db'
        if outcome == 'conflict':
            return 'mismatch'
        return 'error'
    if not isinstance(outcome, dict):
        return 'error'
    status = outcome.get('status')
    if status in SUCCESS_STATUSES and outcome.get('consistent', True):
        return 'ok'
    if outcome.get('database') is False:
        return 'missing_db'
    if outcome.get('user') is False:
        return 'missing_user'
    if outcome.get('consistent') is False or status == 'inconsistent':
        return 'mismatch'
    code = HELPER_CODES.get(outcome.get('code'))
    if code == 'not_found':
        return 'missing_db'
    if code == 'conflict':
        return 'mismatch'
    return 'error'


def helper_http_error(kind):
    """Reviewed HTTPException for a helper failure; unknown kinds fail closed."""
    kind = kind if kind in HELPER_HTTP else 'internal'
    return HTTPException(HELPER_HTTP[kind], HELPER_ERRORS[kind])


def remote_network(value, anywhere):
    """One allowed address or range of the remote access list, as text.

    Everyone else than the superadmin lists real internet addresses, at most a
    /16; private ones belong to this server's own containers."""
    text = str(value).strip()
    try:
        net = ipaddress.ip_network(text, strict=False)
    except ValueError:
        raise HTTPException(422, 'Geçerli bir IP adresi ya da aralık yazın (örnek: 203.0.113.7 ya da 203.0.113.0/24)') from None
    if net.version != 4:
        raise HTTPException(422, 'Bu sunucuya IPv4 ile bağlanılır; IPv4 adresinizi yazın')
    if net.prefixlen and (net.is_loopback or net.is_multicast or net.is_link_local):
        raise HTTPException(422, 'Bu adresten dışarıdan bağlanılamaz')
    if not anywhere:
        if net.prefixlen < 16:
            raise HTTPException(422, 'Aralık çok geniş; en geniş /16 yazılabilir')
        if not net.is_global:
            raise HTTPException(422, 'Bu bir iç ağ adresi; internete çıktığınız IP adresini yazın')
    return str(net.network_address) if net.prefixlen == 32 else str(net)


def panel_host(path=None):
    """The panel's own name: it points straight at this server, a site's name
    may point at Cloudflare."""
    try:
        with open(path or WEB_CONFIG, encoding='utf-8') as handle:
            host = json.load(handle).get('host')
    except (OSError, ValueError, AttributeError):
        return None
    return host if isinstance(host, str) and WEB_HOST_RE.match(host) else None


def web_path(path=None):
    """Panel path of the Adminer location (ops/cloudpanel-dbadmin), or None."""
    import db_api as _self
    try:
        with open(path or _self.WEB_CONFIG, encoding='utf-8') as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    host, where = data.get('host'), data.get('path')
    if not (isinstance(host, str) and WEB_HOST_RE.match(host)) or where != '/dbadmin/':
        return None
    return where


def generate_password():
    """32+ character [A-Za-z0-9] secret that satisfies common server policies."""
    while True:
        value = ''.join(secrets.choice(PASSWORD_ALPHABET) for _ in range(PASSWORD_LENGTH))
        if (any(c.islower() for c in value) and any(c.isupper() for c in value)
                and any(c.isdigit() for c in value)):
            return value


def canonical(value):
    try:
        value = str(UUID(str(value)))
    except (ValueError, AttributeError, TypeError):
        raise HTTPException(404, 'Not found') from None
    return value


class DatabaseCreate(BaseModel):
    model_config = ConfigDict(extra='forbid')
    name: str | None = Field(default=None, pattern=NAME_PATTERN)
    request_id: UUID | None = None


class DatabaseDelete(BaseModel):
    model_config = ConfigDict(extra='forbid')
    confirm: str = Field(min_length=1, max_length=64)
    request_id: UUID | None = None


class DatabaseRotate(BaseModel):
    model_config = ConfigDict(extra='forbid')
    request_id: UUID | None = None


class RemoteHost(BaseModel):
    model_config = ConfigDict(extra='forbid')
    network: str = Field(min_length=1, max_length=45)
    note: str = Field(default='', max_length=60)


class RemoteAccess(BaseModel):
    model_config = ConfigDict(extra='forbid')
    enabled: bool
    hosts: list[RemoteHost] = Field(default_factory=list, max_length=100)


class WebRedeem(BaseModel):
    model_config = ConfigDict(extra='forbid')
    token: str = Field(min_length=20, max_length=100, pattern=r'^[A-Za-z0-9_-]+$')


def install_databases(app, connect, authenticate, executor, helper=invoke_db_helper):
    completed = {}
    lock = threading.Lock()
    remote_lock = threading.Lock()

    def scoped(db, user, site_id, mutate=False):
        site_id = canonical(site_id)
        row = db.execute("SELECT s.*,u.reseller_id,u.enabled AS owner_enabled,(u.reseller_id IS NULL OR r.enabled) AS reseller_enabled FROM sites s LEFT JOIN users u ON u.id=s.owner_id LEFT JOIN users r ON r.id=u.reseller_id WHERE s.id=%s", (site_id,)).fetchone()
        allowed = row and (user['role'] == 'superadmin'
                           or (user['role'] == 'customer' and row['owner_id'] == user['id'])
                           or (user['role'] == 'reseller' and row['reseller_id'] == user['id']))
        if not allowed:
            raise HTTPException(404, 'Site not found')
        if not row['kind']:
            raise HTTPException(404, 'Managed site not found')
        if mutate and user.get('legacy'):
            raise HTTPException(403, 'Operation unavailable for this account')
        if not row['owner_enabled'] or not row['reseller_enabled']:
            raise HTTPException(409, 'Enabled owner and reseller required')
        return row

    def quota_state(db, site):
        """(used, limit, limits) the next database of this site is checked
        against: the plan total over all sites of the subscription, else the
        legacy per-site cap."""
        sub_id = site.get('subscription_id')
        limits = None
        if sub_id:
            sub = db.execute('SELECT limits,addon_limits FROM subscriptions WHERE id=%s',
                             (str(sub_id),)).fetchone()
            limits = row_limits(sub) if sub else None  # effective (add-ons)
        if database_limit(limits) is not None:
            used = db.execute(
                "SELECT count(*) AS n FROM site_databases d JOIN sites s ON s.id=d.site_id"
                " WHERE s.subscription_id=%s AND d.status IN " + COUNTED,
                (str(sub_id),)).fetchone()['n']
            return used, database_limit(limits), limits
        used = db.execute("SELECT count(*) AS n FROM site_databases WHERE site_id=%s AND status IN " + COUNTED,
                          (str(site['id']),)).fetchone()['n']
        return used, MAX_DATABASES_PER_SITE, None

    def require_db_capable(site):
        # PHP authenticates as localhost (socket), applications as 127.0.0.1.
        if site['kind'] not in {'php', 'node', 'python', 'dotnet'}:
            raise HTTPException(422, 'This site runtime cannot own a database')

    def active_job(db, site_id):
        return bool(db.execute(ACTIVE_JOB, (site_id,)).fetchone())

    def allocation(db, site_id, requested):
        """Deterministic server-side name plus a unique prefixed account name.

        Migration 008 keeps a partial UNIQUE over live rows only, so both the
        candidate scan and the caller's re-check ignore soft-deleted rows.
        """
        token = site_id.replace('-', '')[:6]
        stem = 'cp-' + token
        base = 'db-' + site_id.replace('-', '')[:8]
        if requested is None:
            for sequence in range(1, 64):
                candidate = '%s-%d' % (base, sequence)
                if not db.execute('SELECT 1 FROM site_databases WHERE name=%s AND ' + LIVE, (candidate,)).fetchone():
                    name = candidate
                    break
            else:
                raise HTTPException(409, 'No database name is available for this site')
        else:
            name = requested
        if not NAME_RE.match(name):
            raise HTTPException(422, 'Database name must match ^[a-z][a-z0-9-]{2,30}$')
        ordinal = db.execute('SELECT count(*) AS n FROM site_databases WHERE site_id=%s', (site_id,)).fetchone()['n'] + 1
        for attempt in range(ordinal, ordinal + 64):
            username = '%s-%d' % (stem, attempt)
            if not db.execute('SELECT 1 FROM site_databases WHERE username=%s AND ' + LIVE, (username,)).fetchone():
                return name, username
        raise HTTPException(409, 'No database account is available for this site')

    def flush():
        with lock:
            for job_id, (action, site_id, name, actor, kind) in list(completed.items()):
                with connect() as db:
                    serialize(db)
                    row = db.execute('SELECT id,account_host FROM site_databases WHERE site_id=%s AND name=%s AND ' + LIVE + ' ORDER BY created_at DESC,id DESC LIMIT 1', (site_id, name)).fetchone()
                    if actor is not None:
                        db.execute('UPDATE site_databases SET created_by=coalesce(created_by,%s) WHERE site_id=%s AND name=%s AND ' + LIVE, (actor, site_id, name))
                    if kind is None:
                        if action == 'create':
                            state = job_status = 'ready'
                            db.execute("UPDATE site_databases SET status='ready',last_error=NULL WHERE site_id=%s AND name=%s AND status IN ('provisioning','ready')", (site_id, name))
                        elif action == 'delete':
                            # Deletion is terminal: the result mirrors the
                            # registry row. jobs.status has no 'deleted' value
                            # in its CHECK constraint, so the job itself closes
                            # as 'succeeded' while the payload stays exact.
                            state, job_status = 'deleted', 'succeeded'
                            db.execute("UPDATE site_databases SET status='deleted',deleted_at=coalesce(deleted_at,now()),last_error=NULL WHERE site_id=%s AND name=%s AND status IN ('deleting','ready')", (site_id, name))
                        else:
                            # Rotation never changes row state; a success only
                            # clears the previous failure detail.
                            state, job_status = 'ready', 'succeeded'
                            db.execute("UPDATE site_databases SET last_error=NULL WHERE site_id=%s AND name=%s AND status='ready'", (site_id, name))
                    else:
                        state = job_status = 'failed'
                        if action == 'create':
                            db.execute("UPDATE site_databases SET status='failed',last_error=%s WHERE site_id=%s AND name=%s AND status='provisioning'", (HELPER_ERRORS.get(kind, HELPER_ERRORS['internal']), site_id, name))
                        elif action == 'delete':
                            db.execute("UPDATE site_databases SET status='failed',last_error=%s WHERE site_id=%s AND name=%s AND status='deleting'", (HELPER_ERRORS.get(kind, HELPER_ERRORS['internal']), site_id, name))
                        else:
                            # The database stays ready; only the reviewed
                            # failure text is recorded for the operator.
                            db.execute("UPDATE site_databases SET last_error=%s WHERE site_id=%s AND name=%s AND status='ready'", (HELPER_ERRORS.get(kind, HELPER_ERRORS['internal']), site_id, name))
                    result = {'status': state, 'site_id': site_id, 'name': name,
                              'database_id': str(row['id']) if row else None}
                    if state == 'failed':
                        result['error'] = HELPER_ERRORS.get(kind, HELPER_ERRORS['internal'])
                    db.execute('UPDATE jobs SET status=%s,result=%s,updated_at=now() WHERE id=%s', (job_status, json.dumps(result), job_id))
                del completed[job_id]

    def settle():
        for attempt in range(3):
            try:
                flush()
                break
            except Exception:
                time.sleep(.1 * (attempt + 1))

    def run_create(job_id, site_id, name, username, actor, password):
        kind = 'internal'
        try:
            with connect() as db:
                db.execute("UPDATE jobs SET status='provisioning',updated_at=now() WHERE id=%s", (job_id,))
            kind = helper_failure(helper('create', site_id, name, username, password))
        except Exception:
            kind = 'internal'
        finally:
            with lock:
                completed[job_id] = ('create', site_id, name, actor, kind)
            settle()

    def run_delete(job_id, site_id, name, actor):
        kind = 'internal'
        try:
            with connect() as db:
                db.execute("UPDATE jobs SET status='running',updated_at=now() WHERE id=%s", (job_id,))
            kind = helper_failure(helper('delete', site_id, name))
        except Exception:
            kind = 'internal'
        finally:
            with lock:
                completed[job_id] = ('delete', site_id, name, actor, kind)
            settle()

    def run_rotate(job_id, site_id, name, actor, password):
        kind = 'internal'
        try:
            with connect() as db:
                db.execute("UPDATE jobs SET status='running',updated_at=now() WHERE id=%s", (job_id,))
            # The secret is handed to the helper on stdin and dropped with this
            # frame: it is never written to the job row, the audit log or the
            # registry.
            kind = helper_failure(helper('rotate', site_id, name, None, password))
        except Exception:
            kind = 'internal'
        finally:
            with lock:
                completed[job_id] = ('rotate', site_id, name, actor, kind)
            settle()

    def recover():
        """Fail interrupted rows and jobs; never re-invoke a helper unreviewed."""
        detail = 'Service restarted before the database operation completed; retry.'
        with connect() as db:
            serialize(db)
            db.execute("UPDATE site_databases SET status='failed',last_error=%s WHERE status IN ('provisioning','deleting')", (detail,))
            # An interrupted rotation leaves a live database: keep it usable so
            # the password can be rotated again ('failed' refuses that).
            db.execute("UPDATE site_databases SET status='ready',last_error=%s WHERE status='rotating'", (detail,))
            db.execute("UPDATE jobs SET status='failed',result=%s,updated_at=now() WHERE operation IN ('create-database','delete-database','rotate-database') AND status IN ('queued','running','pending','provisioning')", (json.dumps({'error': detail}),))

    @app.get('/sites/{site_id}/databases')
    def list_databases(site_id: UUID, user=Depends(authenticate)):
        settle()
        with connect() as db:
            site = scoped(db, user, str(site_id))
            require_db_capable(site)
            rows = db.execute("SELECT id,name,username,charset,status,created_at,created_by,deleted_at,last_error,account_host FROM site_databases WHERE site_id=%s ORDER BY created_at,id", (str(site_id),)).fetchall()
            quota_used, quota_limit, _limits = quota_state(db, site)
        for row in rows:
            row['connection'] = '127.0.0.1:3306' if row.get('account_host') == '127.0.0.1' else 'unix socket'
        return {'databases': rows, 'limit': quota_limit, 'used': quota_used,
                'password_policy': 'The password is displayed once at creation and cannot be retrieved again'}

    @app.post('/sites/{site_id}/databases', status_code=202)
    def create_database(site_id: UUID, body: DatabaseCreate, user=Depends(authenticate)):
        site_key = str(site_id)
        request_id = str(body.request_id or uuid4())
        # Generated before admission; held only in this frame until the executor
        # receives it. Never written to the job row or the response of a replay.
        password = generate_password()
        try:
            with connect() as db:
                serialize(db)
                site = scoped(db, user, site_key, mutate=True)
                require_db_capable(site)
                if site['state'] != 'ready':
                    raise HTTPException(409, 'Site must be ready before creating databases')
                prior = db.execute('SELECT * FROM jobs WHERE actor_id IS NOT DISTINCT FROM %s AND request_id=%s', (user['id'], request_id)).fetchone()
                if prior:
                    if prior['site_id'] != site_key or prior['operation'] != 'create-database':
                        raise HTTPException(409, 'Request identifier conflict')
                    stored = _report(prior['result']) if prior['result'] else {}
                    if body.name is not None and stored.get('name') not in (None, body.name):
                        raise HTTPException(409, 'Request identifier conflict')
                    return {'id': prior['id'], 'name': stored.get('name'),
                            'database_id': stored.get('database_id'),
                            'status': prior['status'], 'replayed': True, 'password': None}
                quota_used, quota_limit, quota_limits = quota_state(db, site)
                if quota_limits is not None:
                    quota_error = database_quota_error(quota_limits, quota_used)
                    if quota_error:
                        raise HTTPException(409, quota_error)
                # Size pool (max_db_mb): no new database while it is full/locked.
                size_error = resource_quota.database_size_error(db, site.get('subscription_id'))
                if size_error:
                    raise HTTPException(409, size_error)
                elif quota_used >= quota_limit:
                    raise HTTPException(409, 'Veritabanı sınırına ulaşıldı: site başına en fazla %d veritabanı.' % quota_limit)
                if active_job(db, site_key):
                    raise HTTPException(409, "Wait for this site's current job")
                name, username = allocation(db, site_key, body.name)
                if db.execute('SELECT 1 FROM site_databases WHERE name=%s AND ' + LIVE, (name,)).fetchone():
                    raise HTTPException(409, 'Database name or account is already in use')
                job_id = str(uuid4())
                db.execute("INSERT INTO jobs(id,operation,status,actor_id,site_id,request_id) VALUES(%s,'create-database','pending',%s,%s,%s)", (job_id, user['id'], site_key, request_id))
        except UniqueViolation as error:
            # one_active_site_job is the durable one-job-per-site guard; the
            # other indexes mean a concurrent name/account claim won the race.
            if (error.diag.constraint_name or '') in {'one_active_site_job', 'jobs_actor_network_request', 'jobs_actor_request'}:
                raise HTTPException(409, "Wait for this site's current job") from None
            raise HTTPException(409, 'Database name or account is already in use') from None
        actor = UUID(str(user['id'])) if user['id'] else None
        executor.submit(run_create, job_id, site_key, name, username, actor, password)
        return {'id': job_id, 'name': name, 'username': username, 'password': password,
                'status': 'provisioning', 'url': '/jobs/' + job_id}

    @app.get('/sites/{site_id}/databases/{name}/verify')
    def verify_database(site_id: UUID, name: str, user=Depends(authenticate)):
        site_key = str(site_id)
        with connect() as db:
            scoped(db, user, site_key)
        if not NAME_RE.match(name):
            raise HTTPException(422, 'Database name must match ^[a-z][a-z0-9-]{2,30}$')
        outcome = helper('verify', site_key, name)
        kind = helper_failure(outcome)
        if kind is None:
            return {'status': 'ok', 'site_id': site_key, 'name': name}
        raise helper_http_error(kind)

    @app.delete('/sites/{site_id}/databases/{database_id}', status_code=202)
    def delete_database(site_id: UUID, database_id: UUID, body: DatabaseDelete, user=Depends(authenticate)):
        site_key, database_key = str(site_id), database_id
        request_id = str(body.request_id or uuid4())
        try:
            with connect() as db:
                serialize(db)
                site = scoped(db, user, site_key, mutate=True)
                require_db_capable(site)
                prior = db.execute('SELECT * FROM jobs WHERE actor_id IS NOT DISTINCT FROM %s AND request_id=%s', (user['id'], request_id)).fetchone()
                if prior:
                    if prior['site_id'] != site_key or prior['operation'] != 'delete-database':
                        raise HTTPException(409, 'Request identifier conflict')
                    return {'id': prior['id'], 'database_id': str(database_key), 'status': prior['status'], 'replayed': True}
                row = db.execute('SELECT * FROM site_databases WHERE id=%s AND site_id=%s', (database_key, site_key)).fetchone()
                if not row or row['status'] in ('deleted', 'deleting'):
                    raise HTTPException(404, 'Database not found')
                if not hmac.compare_digest(body.confirm.encode('utf-8'), row['name'].encode('utf-8')):
                    raise HTTPException(422, 'Confirmation must match the database name exactly')
                if row['status'] == 'provisioning':
                    raise HTTPException(409, 'Wait for database provisioning to finish')
                if active_job(db, site_key):
                    raise HTTPException(409, "Wait for this site's current job")
                job_id = str(uuid4())
                db.execute("UPDATE site_databases SET status='deleting',last_error=NULL WHERE id=%s", (database_key,))
                db.execute("INSERT INTO jobs(id,operation,status,actor_id,site_id,request_id) VALUES(%s,'delete-database','pending',%s,%s,%s)", (job_id, user['id'], site_key, request_id))
        except UniqueViolation as error:
            if (error.diag.constraint_name or '') in {'one_active_site_job', 'jobs_actor_network_request', 'jobs_actor_request'}:
                raise HTTPException(409, "Wait for this site's current job") from None
            raise HTTPException(409, 'Database name or account is already in use') from None
        actor = UUID(str(user['id'])) if user['id'] else None
        executor.submit(run_delete, job_id, site_key, row['name'], actor)
        return {'id': job_id, 'database_id': str(database_key), 'status': 'deleting', 'url': '/jobs/' + job_id}

    @app.post('/sites/{site_id}/databases/{database_id}/rotate', status_code=202)
    def rotate_database(site_id: UUID, database_id: UUID, body: DatabaseRotate, user=Depends(authenticate)):
        """Rotate one database password through the durable one-job-per-site path.

        The new secret is generated after admission and returned in this 202
        frame, mirroring create: the job row and its result never contain it,
        and a replayed request id returns no password at all.
        """
        site_key, database_key = str(site_id), database_id
        request_id = str(body.request_id or uuid4())
        try:
            with connect() as db:
                serialize(db)
                site = scoped(db, user, site_key, mutate=True)
                require_db_capable(site)
                if site['state'] != 'ready':
                    raise HTTPException(409, 'Site must be ready before rotating database passwords')
                prior = db.execute('SELECT * FROM jobs WHERE actor_id IS NOT DISTINCT FROM %s AND request_id=%s', (user['id'], request_id)).fetchone()
                if prior:
                    if prior['site_id'] != site_key or prior['operation'] != 'rotate-database':
                        raise HTTPException(409, 'Request identifier conflict')
                    return {'id': prior['id'], 'database_id': str(database_key),
                            'status': prior['status'], 'replayed': True, 'password': None}
                row = db.execute('SELECT * FROM site_databases WHERE id=%s AND site_id=%s', (database_key, site_key)).fetchone()
                if not row or row['status'] == 'deleted':
                    raise HTTPException(404, 'Database not found')
                if row['status'] != 'ready':
                    raise HTTPException(409, 'Database must be ready before rotating its password')
                if active_job(db, site_key):
                    raise HTTPException(409, "Wait for this site's current job")
                password = generate_password()
                job_id = str(uuid4())
                db.execute("INSERT INTO jobs(id,operation,status,actor_id,site_id,request_id) VALUES(%s,'rotate-database','pending',%s,%s,%s)", (job_id, user['id'], site_key, request_id))
        except UniqueViolation as error:
            if (error.diag.constraint_name or '') in {'one_active_site_job', 'jobs_actor_network_request', 'jobs_actor_request'}:
                raise HTTPException(409, "Wait for this site's current job") from None
            raise HTTPException(409, 'Database rotation is already in progress') from None
        actor = UUID(str(user['id'])) if user['id'] else None
        executor.submit(run_rotate, job_id, site_key, row['name'], actor, password)
        return {'id': job_id, 'database_id': str(database_key), 'name': row['name'],
                'status': 'provisioning', 'password': password, 'url': '/jobs/' + job_id}

    # ------------------------------------------------ Plesk-style subscription tab

    def ready_row(db, user, site_key, database_id, mutate=False):
        site = scoped(db, user, site_key, mutate=mutate)
        require_db_capable(site)
        row = db.execute('SELECT * FROM site_databases WHERE id=%s AND site_id=%s',
                         (str(database_id), site_key)).fetchone()
        if not row or row['status'] == 'deleted':
            raise HTTPException(404, 'Database not found')
        if row['status'] != 'ready':
            raise HTTPException(409, 'Database is not ready')
        return row

    @app.get('/subscriptions/{subscription_id}/databases')
    def subscription_databases(subscription_id: UUID, user=Depends(authenticate)):
        """Every database of the subscription's sites, scoped per site."""
        settle()
        out, sites_out = [], []
        with connect() as db:
            sites = db.execute(
                "SELECT s.id,s.kind,(SELECT d.hostname::text FROM domains d WHERE d.site_id=s.id"
                " AND d.kind<>'alias' AND d.status<>'deleted' ORDER BY CASE d.kind WHEN 'primary'"
                " THEN 0 WHEN 'addon' THEN 1 ELSE 2 END LIMIT 1) AS hostname"
                " FROM sites s WHERE s.subscription_id=%s ORDER BY s.created_at,s.id",
                (str(subscription_id),)).fetchall()
            visible = []
            for site in sites:
                try:
                    scoped(db, user, str(site['id']))
                except HTTPException as exc:
                    if exc.status_code == 404:
                        continue
                    raise
                visible.append(site)
            if sites and not visible:
                raise HTTPException(404, 'Subscription not found')
            for site in visible:
                capable = site['kind'] in {'php', 'node', 'python', 'dotnet'}
                rows = db.execute(
                    "SELECT id,name,username,status,created_at,last_error,remote_enabled,"
                    " (SELECT count(*)::int FROM database_remote_hosts h WHERE h.database_id=site_databases.id)"
                    " AS remote_hosts FROM site_databases"
                    " WHERE site_id=%s AND " + LIVE + " ORDER BY created_at,id",
                    (str(site['id']),)).fetchall() if capable else []
                count, quota_limit, _limits = quota_state(
                    db, {'id': site['id'], 'subscription_id': str(subscription_id)})
                sites_out.append({'site_id': str(site['id']), 'hostname': site['hostname'],
                                  'kind': site['kind'], 'capable': capable,
                                  'used': count, 'limit': quota_limit})
                for r in rows:
                    out.append({
                        'id': str(r['id']), 'name': r['name'], 'username': r['username'],
                        'status': r['status'], 'created_at': r['created_at'].isoformat() if r['created_at'] else None,
                        'last_error': r['last_error'],
                        'remote': r['remote_enabled'], 'remote_hosts': r['remote_hosts'],
                        'site_id': str(site['id']), 'hostname': site['hostname'], 'kind': site['kind'],
                        'engine': 'MariaDB',
                        'host': 'localhost' if site['kind'] == 'php' else '127.0.0.1',
                        'port': 3306,
                        'connection': ('127.0.0.1 · port 3306' if site['kind'] != 'php'
                                       else 'localhost (unix socket) · port 3306'),
                    })
        return {'databases': out, 'sites': sites_out,
                'password_policy': 'Şifre yalnızca oluşturulurken bir kez gösterilir; sonra yenilenebilir.'}

    @app.get('/sites/{site_id}/databases/{database_id}/stats')
    def database_stats(site_id: UUID, database_id: UUID, user=Depends(authenticate)):
        site_key = str(site_id)
        with connect() as db:
            row = ready_row(db, user, site_key, database_id)
        outcome = helper('stats', site_key, row['name'])
        kind = helper_failure(outcome)
        if kind is not None:
            raise helper_http_error(kind)
        return {'tables': int(outcome.get('tables') or 0) if isinstance(outcome, dict) else 0,
                'size_bytes': int(outcome.get('size_bytes') or 0) if isinstance(outcome, dict) else 0}

    @app.post('/sites/{site_id}/databases/{database_id}/check')
    def database_check(site_id: UUID, database_id: UUID, request: Request,
                       user=Depends(authenticate)):
        site_key = str(site_id)
        with connect() as db:
            row = ready_row(db, user, site_key, database_id, mutate=True)
            if active_job(db, site_key):
                raise HTTPException(409, "Wait for this site's current job")
            safe_record(db, request, 'database_check', user=user,
                        meta={'site_id': site_key, 'database': row['name']})
        outcome = helper('check', site_key, row['name'])
        kind = helper_failure(outcome)
        if kind is not None:
            raise helper_http_error(kind)
        data = outcome if isinstance(outcome, dict) else {}
        issues = [i for i in (data.get('issues') or []) if isinstance(i, dict)][:20]
        return {'tables': int(data.get('tables') or 0), 'ok': int(data.get('ok') or 0),
                'issues': [{'table': str(i.get('table', ''))[:64],
                            'detail': str(i.get('detail', ''))[:200]} for i in issues]}

    @app.get('/sites/{site_id}/databases/{database_id}/export')
    def database_export(site_id: UUID, database_id: UUID, request: Request,
                        user=Depends(authenticate)):
        """One-shot gzip dump; the file is removed as soon as it is streamed."""
        import os
        from datetime import datetime, timezone
        from fastapi.responses import FileResponse
        from starlette.background import BackgroundTask
        site_key = str(site_id)
        with connect() as db:
            row = ready_row(db, user, site_key, database_id, mutate=True)
            if active_job(db, site_key):
                raise HTTPException(409, "Wait for this site's current job")
            # A dump is the whole customer dataset leaving the server: always audited.
            safe_record(db, request, 'database_export', user=user,
                        meta={'site_id': site_key, 'database': row['name']})
        outcome = helper('export', site_key, row['name'])
        kind = helper_failure(outcome)
        if kind is not None:
            raise helper_http_error(kind)
        token = outcome.get('file') if isinstance(outcome, dict) else None
        if not isinstance(token, str) or not EXPORT_FILE.match(token):
            raise helper_http_error('internal')
        import db_api as _self
        path = os.path.join(_self.EXPORT_DIR, token)

        def cleanup():
            try:
                os.unlink(path)
            except OSError:
                pass
        stamp = datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')
        return FileResponse(path, media_type='application/gzip',
                            filename=row['name'] + '-' + stamp + '.sql.gz',
                            background=BackgroundTask(cleanup))

    @app.post('/sites/{site_id}/databases/{database_id}/import')
    async def database_import(site_id: UUID, database_id: UUID, request: Request,
                              file: UploadFile = File(...), user=Depends(authenticate)):
        """Load a .sql/.sql.gz dump through a throwaway db-scoped account."""
        import os
        import secrets as _secrets
        from starlette.concurrency import run_in_threadpool
        site_key = str(site_id)
        with connect() as db:
            row = ready_row(db, user, site_key, database_id, mutate=True)
            if active_job(db, site_key):
                raise HTTPException(409, "Wait for this site's current job")
            owner = db.execute('SELECT subscription_id FROM sites WHERE id=%s',
                               (site_key,)).fetchone()
            size_error = resource_quota.import_size_error(
                db, owner['subscription_id'] if owner else None)
            if size_error:
                raise HTTPException(409, size_error)
        lower = (file.filename or '').lower()
        suffix = '.sql.gz' if lower.endswith('.gz') else '.sql' if lower.endswith('.sql') else None
        if not suffix:
            raise HTTPException(422, 'Yalnız .sql veya .sql.gz dosyası yüklenebilir')
        import db_api as _self
        os.makedirs(_self.IMPORT_DIR, mode=0o700, exist_ok=True)
        token = _secrets.token_hex(16) + suffix
        path = os.path.join(_self.IMPORT_DIR, token)
        size = 0
        try:
            with open(path, 'xb') as out:
                os.chmod(path, 0o600)
                while True:
                    chunk = await file.read(1024 * 1024)
                    if not chunk:
                        break
                    size += len(chunk)
                    if size > _self.IMPORT_MAX_UPLOAD:
                        raise HTTPException(413, 'Dosya en çok 256 MB olabilir')
                    out.write(chunk)
        except BaseException:
            try:
                os.unlink(path)
            except OSError:
                pass
            raise
        with connect() as db:
            safe_record(db, request, 'database_import', user=user,
                        meta={'site_id': site_key, 'database': row['name'], 'bytes': size})
        try:
            outcome = await run_in_threadpool(helper, 'import', site_key, row['name'], token)
        finally:
            try:
                os.unlink(path)   # the helper removes it; this covers helper faults
            except OSError:
                pass
        kind = helper_failure(outcome)
        if kind is not None:
            detail = outcome.get('detail', '') if isinstance(outcome, dict) else ''
            match = re.search(r'MariaDB error (\d+) at line (\d+)', detail or '')
            if kind == 'conflict' and 'too large' in (detail or ''):
                raise HTTPException(413, 'Döküm açıldığında 2 GB sınırını aşıyor')
            if kind == 'invalid':
                raise HTTPException(422, 'Dosya geçerli bir .sql/.sql.gz dökümü değil')
            raise HTTPException(409 if kind == 'conflict' else 502,
                                'İçe aktarma başarısız' + (
                                    ': MariaDB hata %s, satır %s' % match.groups() if match else ''))
        data = outcome if isinstance(outcome, dict) else {}
        return {'status': 'ok', 'bytes': size, 'tables': int(data.get('tables') or 0),
                'size_bytes': int(data.get('size_bytes') or 0)}

    @app.get('/admin/reconcile')
    def reconcile(limit: int = Query(RECONCILE_DEFAULT_LIMIT, ge=1, le=RECONCILE_MAX_LIMIT),
                  offset: int = Query(0, ge=0), user=Depends(authenticate)):
        """Read-only drift report; never repairs, never exposes credentials.

        Work is bounded: at most `limit` sites and RECONCILE_MAX_ROWS live rows
        per site are inspected, and the caller pages with `offset`.
        """
        if user['role'] != 'superadmin':
            raise HTTPException(403, 'Superadmin required')
        settle()
        counts = {category: 0 for category in RECONCILE_CATEGORIES}
        items = []
        errors = 0

        def add(category, site_id, name=None, status=None, detail=None):
            counts[category] += 1
            items.append({'category': category, 'site_id': site_id, 'name': name,
                          'status': status, 'detail': detail})

        with connect() as db:
            total = db.execute('SELECT count(*) AS n FROM sites').fetchone()['n']
            sites = db.execute('SELECT id,kind FROM sites ORDER BY id LIMIT %s OFFSET %s', (limit, offset)).fetchall()
            for site in sites:
                site_id = site['id']
                live = db.execute("SELECT id,name,status FROM site_databases WHERE site_id=%s AND " + LIVE + " ORDER BY name LIMIT %s", (site_id, RECONCILE_MAX_ROWS)).fetchall()
                if not site.get('kind') and not live:
                    # Unmanaged/demo rows have no runtime and no registry; there
                    # is nothing a container helper could own. Managed sites are
                    # always probed, even with no rows, so extra_db is visible.
                    continue
                # Server inventory, not the registry, is the source for
                # extra_db: the helper lists MariaDB databases/accounts that
                # follow the platform naming convention for this site.
                kind = None
                listed = []
                try:
                    listed, kind = inventory_scan(helper('inventory', site_id))
                except Exception:
                    errors += 1
                    # Read-only drift report: a helper failure is surfaced as an
                    # item for the site, never as a 500, and counts keep their
                    # shape (the failure is only reflected in `errors`).
                    items.append({'category': 'inventory_error', 'site_id': site_id,
                                  'name': None, 'status': None,
                                  'detail': 'server inventory unavailable'})
                    listed = []
                if kind is not None:
                    errors += 1
                    items.append({'category': 'inventory_error', 'site_id': site_id,
                                  'name': None, 'status': None, 'detail': kind})
                known = {row['name'] for row in live}
                for name in listed:
                    if name not in known:
                        add('extra_db', site_id, name, detail='listed by helper with no registry row')
                for row in live:
                    try:
                        outcome = helper('verify', site_id, row['name'])
                    except Exception:
                        errors += 1
                        continue
                    state = verify_state(outcome)
                    if state == 'missing_db':
                        add('missing_db', site_id, row['name'], row['status'])
                    elif state == 'missing_user':
                        add('missing_user', site_id, row['name'], row['status'])
                    elif state == 'mismatch':
                        add('status_mismatch', site_id, row['name'], row['status'])
                    elif state == 'error':
                        errors += 1
            orphans = db.execute("SELECT d.site_id,d.name,d.status FROM site_databases d"
                                 " LEFT JOIN sites s ON s.id=d.site_id"
                                 " WHERE s.id IS NULL AND d." + LIVE + " ORDER BY d.site_id,d.name LIMIT %s",
                                 (RECONCILE_MAX_ROWS,)).fetchall()
        for row in orphans:
            add('orphan_row', row['site_id'], row['name'], row['status'])
        next_offset = offset + len(sites)
        return {'generated_at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
                'counts': counts, 'items': items, 'errors': errors,
                'sites': {'checked': len(sites), 'total': total, 'limit': limit,
                          'offset': offset, 'next_offset': next_offset,
                          'truncated': next_offset < total}}

    # -- remote access ------------------------------------------------------
    def remote_state(db, database_id):
        row = db.execute('SELECT remote_enabled FROM site_databases WHERE id=%s', (database_id,)).fetchone()
        hosts = db.execute('SELECT network::text AS network,note,created_by,created_at FROM database_remote_hosts'
                           ' WHERE database_id=%s ORDER BY created_at,network', (database_id,)).fetchall()
        return bool(row and row['remote_enabled']), hosts

    def remote_store(db, database_id, enabled, hosts):
        db.execute('UPDATE site_databases SET remote_enabled=%s WHERE id=%s', (enabled, database_id))
        db.execute('DELETE FROM database_remote_hosts WHERE database_id=%s', (database_id,))
        for host in hosts:
            db.execute('INSERT INTO database_remote_hosts(id,database_id,network,note,created_by,created_at)'
                       ' VALUES(%s,%s,%s,%s,%s,coalesce(%s,clock_timestamp()))',
                       (str(uuid4()), database_id, host['network'], host['note'], host['created_by'], host['created_at']))

    def short(network):
        return network[:-3] if network.endswith('/32') else network

    def remote_view(row, enabled, hosts, request, user):
        try:
            mine = ipaddress.ip_address(request.client.host if request.client else '')
        except ValueError:
            mine = None
        return {'enabled': enabled, 'name': row['name'], 'username': row['username'],
                'host': panel_host() or request.url.hostname, 'port': 3306,
                'hosts': [{'network': short(h['network']), 'note': h['note']} for h in hosts],
                'current_ip': str(mine) if mine and mine.version == 4 and mine.is_global else None,
                'can_everywhere': user['role'] == 'superadmin'}

    @app.get('/sites/{site_id}/databases/{database_id}/remote')
    def database_remote(site_id: UUID, database_id: UUID, request: Request, user=Depends(authenticate)):
        with connect() as db:
            row = ready_row(db, user, str(site_id), database_id)
            enabled, hosts = remote_state(db, str(row['id']))
        return remote_view(row, enabled, hosts, request, user)

    @app.put('/sites/{site_id}/databases/{database_id}/remote')
    def database_remote_save(site_id: UUID, database_id: UUID, body: RemoteAccess, request: Request,
                             user=Depends(authenticate)):
        """Replace the list. The helper reads it from the registry, so it is
        written first and put back when the server could not apply it."""
        site_key = str(site_id)
        with remote_lock:
            with connect() as db:
                row = ready_row(db, user, site_key, database_id, mutate=True)
                database_key = str(row['id'])
                old_enabled, old = remote_state(db, database_key)
                known = {h['network']: h for h in old}
                fresh = {}
                for item in body.hosts:
                    text = ' '.join(item.note.split())
                    try:
                        key = str(ipaddress.ip_network(item.network.strip(), strict=False))
                    except ValueError:
                        key = ''
                    # What the superadmin allowed stays when the owner edits the rest.
                    if key not in known:
                        key = str(ipaddress.ip_network(remote_network(item.network, user['role'] == 'superadmin')))
                    before = known.get(key)
                    fresh[key] = {'network': key, 'note': text,
                                  'created_by': before['created_by'] if before else str(user['id']) if user.get('id') else None,
                                  'created_at': before['created_at'] if before else None}
                remote_store(db, database_key, body.enabled, list(fresh.values()))
            try:
                kind = helper_failure(helper('remote-sync', site_key, row['name']))
            except Exception:
                kind = 'internal'
            if kind is not None:
                with connect() as db:
                    remote_store(db, database_key, old_enabled, old)
                try:
                    helper('remote-sync', site_key, row['name'])
                except Exception:
                    pass
                raise HTTPException(HELPER_HTTP.get(kind, 502), 'Uzaktan erişim uygulanamadı; önceki ayar geri yüklendi')
            with connect() as db:
                safe_record(db, request, 'database_remote_access', user=user,
                            meta={'site_id': site_key, 'database': row['name'], 'enabled': body.enabled,
                                  'networks': [short(key) for key in fresh][:20]})
                enabled, hosts = remote_state(db, database_key)
        return remote_view(row, enabled, hosts, request, user)

    # -- database web UI (Adminer) ------------------------------------------
    @app.post('/sites/{site_id}/databases/{database_id}/web-session')
    def database_web_session(site_id: UUID, database_id: UUID, request: Request,
                             user=Depends(authenticate)):
        """Arm the database's web account and return a one-time Adminer link.

        The password goes to the helper on stdin and sits in db_web_sessions
        only until Adminer redeems the token (at most WEB_REDEEM_SECONDS); it is
        never returned to the browser."""
        site_key = str(site_id)
        where = web_path()
        if where is None:
            raise HTTPException(503, 'Veritabanı web arayüzü bu sunucuda henüz yapılandırılmadı')
        with connect() as db:
            row = ready_row(db, user, site_key, database_id, mutate=True)
            if active_job(db, site_key):
                raise HTTPException(409, "Wait for this site's current job")
        password = generate_password()
        outcome = helper('web-grant', site_key, row['name'], None, password)
        kind = helper_failure(outcome)
        if kind is not None:
            raise helper_http_error(kind)
        web_user = outcome.get('username') if isinstance(outcome, dict) else None
        if not isinstance(web_user, str) or not WEB_USER_RE.match(web_user):
            raise helper_http_error('internal')
        token = secrets.token_urlsafe(32)
        with connect() as db:
            # The fresh password already ended any older session of this database.
            db.execute('UPDATE db_web_sessions SET revoked_at=now(),secret=NULL'
                       ' WHERE database_id=%s AND revoked_at IS NULL', (str(row['id']),))
            db.execute('INSERT INTO db_web_sessions(id,token_hash,site_id,database_id,db_name,web_user,'
                       'secret,created_by,redeem_by,expires_at) VALUES(%s,%s,%s,%s,%s,%s,%s,%s,'
                       "now()+make_interval(secs=>%s),now()+make_interval(secs=>%s))",
                       (str(uuid4()), hashlib.sha256(token.encode()).hexdigest(), site_key,
                        str(row['id']), row['name'], web_user, password,
                        str(user['id']) if user.get('id') else None,
                        WEB_REDEEM_SECONDS, WEB_SESSION_SECONDS))
            safe_record(db, request, 'database_web_session', user=user,
                        meta={'site_id': site_key, 'database': row['name']})
        return {'url': where + 'katman-signon.php?katman_token=' + token, 'database': row['name'],
                'username': web_user, 'expires_in': WEB_SESSION_SECONDS}

    @app.post('/internal/dbadmin/redeem', include_in_schema=False)
    def database_web_redeem(body: WebRedeem, request: Request):
        """Adminer (loopback FPM) trades the one-time token for the credentials.

        nginx answers /internal/ with 404 on the public vhost; a proxied request
        would also carry X-Real-IP, which the direct loopback call never sets."""
        if (request.client is None or request.client.host not in ('127.0.0.1', '::1')
                or request.headers.get('x-real-ip') or request.headers.get('x-forwarded-for')):
            raise HTTPException(404, 'Not found')
        digest = hashlib.sha256(body.token.encode()).hexdigest()
        with connect() as db:
            row = db.execute(
                'UPDATE db_web_sessions t SET redeemed_at=now(),secret=NULL'
                ' FROM (SELECT id,secret FROM db_web_sessions WHERE token_hash=%s AND redeemed_at IS NULL'
                ' AND revoked_at IS NULL AND redeem_by>now() AND secret IS NOT NULL FOR UPDATE) old'
                ' WHERE t.id=old.id RETURNING t.db_name,t.web_user,old.secret,'
                ' extract(epoch FROM t.expires_at)::bigint AS expires_at', (digest,)).fetchone()
        if not row:
            raise HTTPException(404, 'Not found')
        return {'username': row['web_user'], 'password': row['secret'],
                'database': row['db_name'], 'expires_at': int(row['expires_at'])}

    def web_sweep():
        """Clear unredeemed secrets, lock expired web accounts, drop old rows."""
        with connect() as db:
            db.execute('UPDATE db_web_sessions SET secret=NULL WHERE secret IS NOT NULL AND redeem_by<=now()')
            due = db.execute('SELECT id,site_id,db_name FROM db_web_sessions WHERE revoked_at IS NULL'
                             ' AND expires_at<=now() ORDER BY expires_at LIMIT 50').fetchall()
        closed = 0
        for item in due:
            outcome = helper('web-revoke', str(item['site_id']), item['db_name'])
            if helper_failure(outcome) in (None, 'not_found'):
                with connect() as db:
                    db.execute('UPDATE db_web_sessions SET revoked_at=now(),secret=NULL WHERE id=%s',
                               (str(item['id']),))
                closed += 1
        with connect() as db:
            db.execute("DELETE FROM db_web_sessions WHERE revoked_at < now() - interval '30 days'")
        return closed

    stop_web = threading.Event()

    def web_loop():
        while not stop_web.wait(WEB_SWEEP_SECONDS):
            try:
                web_sweep()
            except Exception:
                pass

    def start_web_sweeper():
        if os.getenv('PYTEST_CURRENT_TEST'):
            return  # tests call app.state.dbweb_sweep directly
        threading.Thread(target=web_loop, name='dbweb-sweeper', daemon=True).start()

    app.state.dbweb_sweep = web_sweep
    app.state.start_dbweb_sweeper = start_web_sweeper
    app.state.stop_dbweb_sweeper = stop_web.set

    return recover
