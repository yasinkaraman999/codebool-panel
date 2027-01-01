"""Git-based deployments (GitHub/GitLab) on top of the existing release pipeline.

Design rules:

* The control API is unprivileged. Repository fetching, build execution and
  artifact sealing happen in the root-owned ``cloudpanel-git`` helper, reached
  through one exact sudoers verb. Tokens and webhook secrets live in owner-only
  files; the database stores a reference, never the secret.
* A Git deployment is *not* a second deploy implementation. The helper writes
  the same canonical artifact the ZIP/GitHub path produces and this module then
  calls the unchanged ``cloudpanel-release-helper`` through ``invoke_release``.
  Staging, atomic swap, health check, active+2 retention and rollback are the
  release pipeline's job.
* Webhooks are unauthenticated by design, so the only accepted proof is an
  HMAC (GitHub) or a shared token (GitLab), compared in constant time, with
  branch filtering, delivery-id deduplication and a bounded in-memory rate
  limit. Authentication failures are always a bare 401.
* The UI is a domain tab. This module is wired by the integration change (see
  docs/git-deploy.md); the routes are installed by ``install_git_deploy``.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import stat
import subprocess
import threading
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal
from uuid import UUID, uuid4

from fastapi import Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict

try:
    from psycopg.errors import UniqueViolation
except Exception:  # pragma: no cover - keeps pure imports usable without psycopg
    class UniqueViolation(Exception):
        pass

try:  # shared with the release pipeline; no direct DB/root dependency
    from deployment import branch_ref
except Exception:  # pragma: no cover - fallback keeps the module importable alone
    def branch_ref(value):
        if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_./-]{0,99}', value) \
                or '..' in value or '//' in value or value.endswith(('/','.lock','.')):
            raise ValueError('Use a branch name, such as main')
        return value

HELPER = '/usr/local/sbin/cloudpanel-git'
NATIVE = ('node', 'python', 'dotnet')      # run by cloudpanel-node in the site's folder, no releases
SPOOL = Path('/var/lib/cloudpanel-control/sources')
SECRET_ROOT = Path(os.getenv('CLOUDPANEL_GIT_SECRET_ROOT',
                             '/var/lib/cloudpanel-control/git-secrets'))
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8'}
PROVIDERS = ('github', 'gitlab')
AUTH_MODES = ('none', 'token', 'deploy_key')
PROVIDER_HOST = {'github': 'github.com', 'gitlab': 'gitlab.com'}
BUILD_ALLOWED = frozenset({'npm', 'pnpm', 'yarn', 'composer', 'pip', 'dotnet'})
MAX_LOG = 65536
MAX_WEBHOOK = 1024 * 1024
MAX_DEPLOY_JOBS = 4
UUID_RE = re.compile(r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$')
SHA_RE = re.compile(r'^[0-9a-f]{7,40}$')
DIGEST_RE = re.compile(r'^[0-9a-f]{64}$')
WEBHOOK_TOKEN_RE = re.compile(r'^[A-Za-z0-9_-]{16,64}$')
DELIVERY_RE = re.compile(r'^[A-Za-z0-9_.:-]{1,128}$')
CHECKOUT_RE = re.compile(r'^[A-Za-z0-9_@%+=:,./-]{1,200}$')
TOKEN_RE = re.compile(r'^[A-Za-z0-9_+=./-]{8,512}$')
SEGMENT_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$')
FORBIDDEN_SEGMENTS = {'.', '..', '.git'}


# --------------------------------------------------------------------- errors

class GitError(Exception):
    """Bounded, non-secret failure detail safe to store and return."""


class HelperError(GitError):
    pass


# ------------------------------------------------------------ pure validation

def normalize_repo(provider, value):
    """Return the canonical https repository URL or raise ``ValueError``.

    Only the two providers are accepted, credentials/ports/query/fragment are
    rejected and the path is re-derived, so the stored value cannot smuggle a
    different host or an authenticated URL into logs.
    """
    if provider not in PROVIDERS:
        raise ValueError('Unsupported Git provider')
    if not isinstance(value, str):
        raise ValueError('Repository URL must be a string')
    value = value.strip()
    if not 10 <= len(value) <= 300 or any(ord(char) < 33 or ord(char) == 127 for char in value):
        raise ValueError('Repository URL is not valid')
    if '\\' in value or '%' in value or value.count('@') > 1:
        raise ValueError('Repository URL is not valid')
    from urllib.parse import urlsplit
    parts = urlsplit(value)
    host = PROVIDER_HOST[provider]
    if parts.scheme != 'https' or parts.netloc != host or parts.hostname != host:
        raise ValueError('Use an https://%s URL' % host)
    if parts.username or parts.password or parts.port or parts.query or parts.fragment:
        raise ValueError('Repository URL must not contain credentials, ports or parameters')
    path = parts.path.strip('/')
    if path.lower().endswith('.git'):
        path = path[:-4]
    segments = path.split('/') if path else []
    if provider == 'github':
        if len(segments) != 2:
            raise ValueError('Use https://github.com/owner/repository')
    else:
        if not 1 <= len(segments) <= 20 or len(path) > 200:
            raise ValueError('Use https://gitlab.com/group/repository')
    for segment in segments:
        if not SEGMENT_RE.fullmatch(segment) or segment in FORBIDDEN_SEGMENTS:
            raise ValueError('Repository path contains an unsupported segment')
    if not segments or segments[-1] in FORBIDDEN_SEGMENTS:
        raise ValueError('Repository path is invalid')
    return 'https://' + host + '/' + '/'.join(segments)


def normalize_ref(value):
    """Branch, tag or commit ref; the release pipeline's branch rule plus hex."""
    if not isinstance(value, str):
        raise ValueError('Use a branch name, such as main')
    value = value.strip()
    if SHA_RE.fullmatch(value):
        return value
    return branch_ref(value)


def validate_build_cmd(value):
    """A build command is an argv array, never a shell string.

    Only the documented package managers may lead the command. Arguments are
    restricted to a conservative character set, absolute paths and parent
    traversal are rejected, and no control character can reach the helper.
    """
    if value is None:
        return []
    if isinstance(value, (list, tuple)) and len(value) == 0:
        return []
    if not isinstance(value, (list, tuple)) or not 1 <= len(value) <= 32:
        raise ValueError('Build command must be a non-empty argv array')
    result = []
    for index, item in enumerate(value):
        if not isinstance(item, str) or not 1 <= len(item) <= 200:
            raise ValueError('Build command arguments must be short strings')
        if any(ord(char) < 32 or ord(char) == 127 for char in item):
            raise ValueError('Build command contains a control character')
        if item.startswith('/') or item.startswith('~') or '..' in item or '\\' in item:
            raise ValueError('Build command must not use absolute or parent paths')
        if not CHECKOUT_RE.fullmatch(item):
            raise ValueError('Build command contains an unsupported argument')
        result.append(item)
    if result[0] not in BUILD_ALLOWED:
        raise ValueError('Build command must start with one of: ' + ', '.join(sorted(BUILD_ALLOWED)))
    return result


def validate_token(value):
    if not isinstance(value, str):
        raise ValueError('Token must be a string')
    value = value.strip()
    if not 8 <= len(value) <= 512 or not TOKEN_RE.fullmatch(value):
        raise ValueError('Token format is not valid')
    return value


def redact(text):
    """Strip terminal escapes, control bytes and credential-shaped fragments."""
    value = str(text or '')
    value = re.sub(r'\x1b\[[0-9;]*[A-Za-z]', '', value)
    value = ''.join(char for char in value if char in '\n\t' or ord(char) >= 32)
    value = re.sub(r'https?://[^\s/@]+:[^\s/@]+@', 'https://[redacted]@', value)
    value = re.sub(r'(?i)(token|password|secret|authorization|private[_-]?key)[=: ]+[^\s]+',
                   r'\1=[redacted]', value)
    return value[:MAX_LOG]


def _mask(value):
    text = str(value or '')
    if len(text) <= 8:
        return '••••'
    return text[:4] + '…' + text[-4:]


def _iso(value):
    if isinstance(value, datetime):
        return (value if value.tzinfo else value.replace(tzinfo=timezone.utc)).isoformat().replace('+00:00', 'Z')
    return value


def _json_value(value, fallback):
    if value is None:
        return fallback
    if isinstance(value, str):
        try:
            return json.loads(value)
        except (TypeError, ValueError):
            return fallback
    return value


# --------------------------------------------------------------- secret store

class FileSecretStore:
    """One owner-only file per site and secret kind (never the database)."""

    def __init__(self, root=None):
        self.root = Path(root or SECRET_ROOT)

    def _site_dir(self, site_id):
        key = str(site_id or '')
        if not UUID_RE.fullmatch(key):
            raise ValueError('Invalid site identifier')
        return self.root / key

    def path(self, site_id, name):
        if name not in {'token', 'webhook', 'deploy_key'}:
            raise ValueError('Invalid secret name')
        return self._site_dir(site_id) / name

    def _ensure(self, site_id):
        directory = self._site_dir(site_id)
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        root_info = self.root.lstat()
        if stat.S_ISLNK(root_info.st_mode) or not stat.S_ISDIR(root_info.st_mode):
            raise ValueError('Secret root is not a directory')
        os.chmod(self.root, 0o700)
        directory.mkdir(mode=0o700, exist_ok=True)
        info = directory.lstat()
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise ValueError('Secret directory is not a directory')
        os.chmod(directory, 0o700)
        return directory

    def write(self, site_id, name, value):
        directory = self._ensure(site_id)
        target = self.path(site_id, name)
        temp = directory / ('.tmp-' + secrets.token_hex(12))
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            with os.fdopen(fd, 'w') as handle:
                handle.write(str(value))
                handle.flush()
                os.fsync(handle.fileno())
                os.fchmod(handle.fileno(), 0o600)
            os.replace(temp, target)
        finally:
            try:
                temp.unlink()
            except OSError:
                pass
        return str(target)

    def read(self, site_id, name):
        target = self.path(site_id, name)
        try:
            info = target.lstat()
        except OSError:
            return None
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077:
            return None
        try:
            return target.read_text()
        except OSError:
            return None

    def delete(self, site_id):
        directory = self._site_dir(site_id)
        for name in ('token', 'webhook', 'deploy_key'):
            try:
                (directory / name).unlink()
            except OSError:
                pass
        try:
            directory.rmdir()
        except OSError:
            pass


def generate_deploy_key():
    """Return ``(private_openssh, public_openssh)`` for an ed25519 deploy key."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    key = Ed25519PrivateKey.generate()
    private = key.private_bytes(serialization.Encoding.PEM,
                                serialization.PrivateFormat.OpenSSH,
                                serialization.NoEncryption()).decode()
    public = key.public_key().public_bytes(serialization.Encoding.OpenSSH,
                                           serialization.PublicFormat.OpenSSH).decode().strip()
    return private, public + ' cloudpanel-deploy'


# ----------------------------------------------------------------- rate limit

class RateLimiter:
    """Bounded per-key counter; enough to blunt webhook brute force/replay."""

    def __init__(self, limit=60, window=60, clock=None):
        self.limit = int(limit)
        self.window = float(window)
        self.clock = clock or time.monotonic
        self._events = {}
        self._lock = threading.Lock()

    def allow(self, key):
        now = self.clock()
        with self._lock:
            bucket = self._events.setdefault(str(key), deque())
            while bucket and now - bucket[0] > self.window:
                bucket.popleft()
            if len(bucket) >= self.limit:
                return False
            bucket.append(now)
            if len(self._events) > 4096:
                for name, events in list(self._events.items()):
                    if not events or now - events[-1] > self.window:
                        self._events.pop(name, None)
            return True


# ------------------------------------------------------------------ repository

class Repository:
    """Small SQL surface; injectable so route tests need no PostgreSQL."""

    def __init__(self, connect, serialize=None):
        self.connect = connect
        self.serialize = serialize

    def _tx(self):
        return self.connect()

    def site(self, site_id):
        with self._tx() as db:
            return db.execute(
                'SELECT s.id,s.domain,s.kind,s.state,s.owner_id,s.profile,'
                ' s.subscription_id,u.reseller_id,u.enabled AS owner_enabled,'
                ' (u.reseller_id IS NULL OR r.enabled) AS reseller_enabled,sub.limits,sub.status AS subscription_status'
                ' FROM sites s LEFT JOIN users u ON u.id=s.owner_id'
                ' LEFT JOIN users r ON r.id=u.reseller_id'
                ' LEFT JOIN subscriptions sub ON sub.id=s.subscription_id'
                ' WHERE s.id=%s', (str(site_id),)).fetchone()

    def connection(self, site_id):
        with self._tx() as db:
            return db.execute('SELECT * FROM git_connections WHERE site_id=%s',
                              (str(site_id),)).fetchone()

    def connection_by_token(self, token):
        with self._tx() as db:
            return db.execute('SELECT * FROM git_connections WHERE webhook_token=%s',
                              (str(token),)).fetchone()

    def create_connection(self, site_id, actor_id, provider, repo_url, branch,
                          auth, token_ref, deploy_public_key, webhook_token,
                          webhook_secret_ref, build_cmd):
        with self._tx() as db:
            if self.serialize:
                self.serialize(db)
            row = db.execute(
                'INSERT INTO git_connections(id,site_id,created_by,provider,repo_url,'
                ' branch,auth,token_ref,deploy_public_key,webhook_token,'
                ' webhook_secret_ref,build_cmd)'
                ' VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING *',
                (str(uuid4()), str(site_id), actor_id, provider, repo_url, branch,
                 auth, token_ref, deploy_public_key, webhook_token,
                 webhook_secret_ref, json.dumps(build_cmd))).fetchone()
        return row

    def update_connection(self, site_id, fields):
        allowed = {'branch', 'build_cmd', 'token_ref', 'deploy_public_key',
                   'webhook_token', 'webhook_secret_ref', 'auth'}
        changes = {key: value for key, value in fields.items() if key in allowed}
        if not changes:
            return self.connection(site_id)
        assignments = ','.join(key + ('=%s::jsonb' if key == 'build_cmd' else '=%s')
                               for key in changes)
        values = [json.dumps(value) if key == 'build_cmd' else value
                  for key, value in changes.items()]
        with self._tx() as db:
            if self.serialize:
                self.serialize(db)
            return db.execute(
                'UPDATE git_connections SET ' + assignments + ',updated_at=now()'
                ' WHERE site_id=%s RETURNING *', (*values, str(site_id))).fetchone()

    def delete_connection(self, site_id):
        with self._tx() as db:
            if self.serialize:
                self.serialize(db)
            db.execute('DELETE FROM git_connections WHERE site_id=%s', (str(site_id),))

    def active_job(self, site_id):
        with self._tx() as db:
            return db.execute(
                "SELECT 1 FROM jobs WHERE site_id=%s AND status IN"
                " ('pending','queued','running','provisioning') AND operation IN"
                " ('provision-site','deploy-release','rollback-release')",
                (str(site_id),)).fetchone()

    def enqueue(self, site, connection, actor_id, request_id, ref, trigger,
                delivery_id, branch):
        """Insert release + job + deployment in one serialized transaction."""
        rid, jid, dep_id = str(uuid4()), str(uuid4()), str(uuid4())
        config = {'repository': None, 'branch': branch, 'build': False,
                  'install': False, 'start': 'server', 'health_path': '/'}
        with self._tx() as db:
            if self.serialize:
                self.serialize(db)
            current = db.execute('SELECT state FROM sites WHERE id=%s', (site['id'],)).fetchone()
            if not current or current['state'] != 'ready':
                raise HTTPException(409, 'Site must be ready before deploying')
            busy = db.execute(
                "SELECT 1 FROM jobs WHERE site_id=%s AND status IN"
                " ('pending','queued','running','provisioning') AND operation IN"
                " ('provision-site','deploy-release','rollback-release')",
                (site['id'],)).fetchone()
            if busy:
                raise HTTPException(409, 'Wait for this site’s current job')
            if db.execute("SELECT count(*) AS n FROM jobs WHERE status IN"
                          " ('pending','queued','running','provisioning')").fetchone()['n'] >= MAX_DEPLOY_JOBS:
                raise HTTPException(429, 'Job capacity exceeded')
            # The release helper understands zip/github/rollback manifests and
            # reads a pre-sealed artifact for every non-rollback source. Git is
            # stored as the closest manifest kind; the artifact is produced by
            # cloudpanel-git, so this is not a second fetch path.
            db.execute(
                'INSERT INTO releases(id,site_id,actor_id,request_id,source,config)'
                ' VALUES(%s,%s,%s,%s,%s,%s)',
                (rid, site['id'], actor_id, request_id, 'github',
                 json.dumps(config, sort_keys=True)))
            db.execute(
                "INSERT INTO jobs(id,operation,status,actor_id,site_id,release_id)"
                " VALUES(%s,'deploy-release','pending',%s,%s,%s)",
                (jid, actor_id, site['id'], rid))
            db.execute(
                'INSERT INTO git_deployments(id,site_id,connection_id,release_id,'
                ' job_id,provider,branch,ref,trigger_kind,actor_id,delivery_id,status)'
                ' VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)',
                (dep_id, site['id'], connection.get('id'), rid, jid,
                 connection.get('provider'), branch, ref, trigger, actor_id,
                 delivery_id, 'queued'))
        return {'release_id': rid, 'job_id': jid, 'deployment_id': dep_id}

    def record_delivery(self, connection_id, delivery_id):
        with self._tx() as db:
            try:
                # A savepoint keeps a duplicate insert from aborting the outer
                # transaction; without it psycopg would fail the later commit.
                with db.transaction():
                    db.execute('INSERT INTO git_webhook_deliveries(connection_id,delivery_id)'
                               ' VALUES(%s,%s)', (str(connection_id), str(delivery_id)))
            except UniqueViolation:
                return False
            db.execute("DELETE FROM git_webhook_deliveries"
                       " WHERE created_at < now()-interval '30 days'")
            return True

    def forget_delivery(self, connection_id, delivery_id):
        with self._tx() as db:
            db.execute('DELETE FROM git_webhook_deliveries'
                       ' WHERE connection_id=%s AND delivery_id=%s',
                       (str(connection_id), str(delivery_id)))

    def mark_running(self, release_id, job_id, deployment_id):
        with self._tx() as db:
            db.execute("UPDATE releases SET state='running',stage='source' WHERE id=%s",
                       (release_id,))
            db.execute("UPDATE jobs SET status='running',updated_at=now() WHERE id=%s",
                       (job_id,))
            db.execute("UPDATE git_deployments SET status='running',stage='source'"
                       " WHERE id=%s", (deployment_id,))

    def set_digest(self, release_id, digest):
        with self._tx() as db:
            db.execute("UPDATE releases SET source_digest=%s,stage='snapshot' WHERE id=%s",
                       (digest, release_id))

    def fail_release(self, release_id, job_id, stage, logs):
        report = {'status': 'failed', 'stage': stage, 'logs': logs[:MAX_LOG]}
        with self._tx() as db:
            db.execute('UPDATE releases SET state=%s,stage=%s,logs=%s WHERE id=%s',
                       ('failed', stage, logs[:MAX_LOG], release_id))
            db.execute('UPDATE jobs SET status=%s,result=%s,updated_at=now() WHERE id=%s',
                       ('failed', json.dumps(report), job_id))

    def finish_deployment(self, deployment_id, status, stage, commit_sha,
                          commit_message, duration_ms, logs, release_id=None):
        with self._tx() as db:
            db.execute(
                'UPDATE git_deployments SET status=%s,stage=%s,commit_sha=%s,'
                ' commit_message=%s,duration_ms=%s,logs=%s,finished_at=now()'
                ' WHERE id=%s',
                (status, stage, commit_sha, (commit_message or '')[:500],
                 int(duration_ms), logs[:MAX_LOG], deployment_id))

    def deployments(self, site_id, limit=50):
        with self._tx() as db:
            return db.execute(
                'SELECT d.*,d.trigger_kind AS trigger,u.username AS actor_username'
                ' FROM git_deployments d LEFT JOIN users u ON u.id=d.actor_id'
                ' WHERE d.site_id=%s ORDER BY d.created_at DESC LIMIT %s',
                (str(site_id), int(limit))).fetchall()

    def deployment(self, site_id, deployment_id):
        with self._tx() as db:
            return db.execute(
                'SELECT d.*,d.trigger_kind AS trigger,u.username AS actor_username'
                ' FROM git_deployments d LEFT JOIN users u ON u.id=d.actor_id'
                ' WHERE d.id=%s AND d.site_id=%s',
                (str(deployment_id), str(site_id))).fetchone()

    def last_deployment(self, site_id):
        with self._tx() as db:
            return db.execute(
                'SELECT d.*,d.trigger_kind AS trigger FROM git_deployments d'
                ' WHERE d.site_id=%s ORDER BY d.created_at DESC LIMIT 1',
                (str(site_id),)).fetchone()

    def reconcile(self, site_id):
        with self._tx() as db:
            rows = db.execute(
                "SELECT d.id,r.state,r.stage,r.logs FROM git_deployments d"
                " JOIN releases r ON r.id=d.release_id"
                " WHERE d.site_id=%s AND d.status IN ('queued','running')"
                " AND r.state IN ('ready','failed')", (str(site_id),)).fetchall()
            for row in rows:
                status = 'ready' if row['state'] == 'ready' else 'failed'
                db.execute('UPDATE git_deployments SET status=%s,stage=%s,logs=%s,'
                           ' finished_at=COALESCE(finished_at,now()) WHERE id=%s',
                           (status, row['stage'], redact(row['logs'])[:MAX_LOG], row['id']))

    def audit(self, site, user, event, detail):
        if not site or not site.get('subscription_id'):
            return
        actor = None if not user or user.get('legacy') else user.get('id')
        try:
            with self._tx() as db:
                db.execute(
                    'INSERT INTO subscription_events(subscription_id,actor_id,event,detail)'
                    ' VALUES(%s,%s,%s,%s::jsonb)',
                    (site['subscription_id'], actor, event,
                     json.dumps(detail, sort_keys=True)[:4096]))
        except Exception:
            pass


# -------------------------------------------------------------- helper bridge

def invoke_helper(action, payload, timeout=600, helper=None):
    """One exact helper verb; JSON on stdin, JSON on stdout, no shell."""
    if action != 'fetch':
        raise GitError('Unsupported Git helper operation')
    release_id = str(payload.get('release_id') or '')
    if not UUID_RE.fullmatch(release_id):
        raise GitError('Invalid release id')
    # The sudoers rule is ^fetch <uuid>$, so the canonical release UUID is the
    # only argument; the rest of the request travels on stdin.
    try:
        result = subprocess.run(
            ['/usr/bin/sudo', '-n', helper or HELPER, action, release_id],
            input=json.dumps(payload, separators=(',', ':')).encode(),
            capture_output=True, timeout=timeout, check=False, env=ENV)
    except (OSError, subprocess.SubprocessError):
        raise HelperError('Git helper is unavailable') from None
    try:
        data = json.loads(result.stdout or b'{}')
    except (ValueError, TypeError):
        raise HelperError('Git helper returned an invalid response') from None
    if not isinstance(data, dict):
        raise HelperError('Git helper returned an invalid response')
    if result.returncode != 0 or data.get('status') != 'ok':
        message = redact(data.get('message') or 'Git fetch or build failed')
        raise HelperError(message[:500])
    return data


def node_runner(release_id, job_id, site_id, connect=None, call=None, pause=3, deadline=2400):
    """Put the fetched code into the site's folder, install, build and restart it
    (cloudpanel-node), then write the rows like the release pipeline does."""
    from node_api import invoke
    call = call or invoke
    report = {'status': 'failed', 'stage': 'publish', 'logs': ''}

    def look():
        return call('status', {'site': site_id})
    out = call('deploy', {'site': site_id})
    if out.get('status') != 'ok':
        report['logs'] = str(out.get('message') or 'Sunucu işlemi yapamadı')
    else:
        report['stage'], until = 'build', time.monotonic() + deadline
        while True:
            time.sleep(pause)
            now = look()
            run = now.get('run') or {}
            if run.get('status') != 'running' or time.monotonic() > until:
                break
        report['logs'] = str(run.get('output') or '')
        if run.get('status') == 'ok':
            report['stage'], until = 'health', time.monotonic() + 45
            while now.get('state') == 'starting' and time.monotonic() < until:
                time.sleep(pause)
                now = look()
            if now.get('state') in ('running', 'stopped'):
                report.update(status='ready', stage='ready')
            else:
                report['logs'] += '\n\nKod yüklendi ama uygulama açılmadı.\n' + str(now.get('tail') or '')
    report['logs'] = redact(report['logs'][-MAX_LOG:])
    if connect is not None:
        with connect() as db:
            db.execute('UPDATE releases SET state=%s,stage=%s,logs=%s WHERE id=%s',
                       (report['status'], report['stage'], report['logs'], release_id))
            db.execute('UPDATE jobs SET status=%s,result=%s,updated_at=now() WHERE id=%s',
                       (report['status'], json.dumps(report), job_id))
    return report


def default_release_runner(release_id, job_id, site_id, connect=None, serialize=None):
    """Run the unchanged release helper and write its rows like release_api."""
    from release_api import invoke_release
    report = invoke_release(release_id)
    if not isinstance(report, dict):
        report = {'status': 'failed', 'stage': 'publish', 'logs': ''}
    state = 'ready' if report.get('status') == 'ready' else 'failed'
    stage = report.get('stage') if report.get('stage') in {
        'queued', 'source', 'snapshot', 'build', 'publish', 'health', 'restore',
        'ready', 'failed', 'manifest', 'database', 'journal'} else 'failed'
    logs = redact(report.get('logs', ''))
    if connect is not None:
        with connect() as db:
            if serialize:
                serialize(db)
            db.execute('UPDATE releases SET state=%s,stage=%s,logs=%s WHERE id=%s',
                       (state, stage, logs, release_id))
            db.execute('UPDATE jobs SET status=%s,result=%s,updated_at=now() WHERE id=%s',
                       (state, json.dumps({**report, 'logs': logs}), job_id))
            if state == 'ready' or report.get('reconciled'):
                active = report.get('active_release')
                if active:
                    db.execute('UPDATE sites SET active_release=%s WHERE id=%s',
                               (active, site_id))
                retained = report.get('retained')
                if not isinstance(retained, list):
                    retained = []
                db.execute('UPDATE releases SET retained=(id=ANY(%s)) WHERE site_id=%s',
                           (retained, site_id))
    return {**report, 'logs': logs}


# --------------------------------------------------------------------- models

class ConnectRequest(BaseModel):
    model_config = ConfigDict(extra='forbid')
    provider: Literal['github', 'gitlab']
    repo_url: str
    branch: str = 'main'
    auth: Literal['none', 'token', 'deploy_key'] = 'none'
    token: str | None = None


class PatchRequest(BaseModel):
    model_config = ConfigDict(extra='forbid')
    branch: str | None = None
    build_cmd: list[str] | None = None


class DeployRequest(BaseModel):
    model_config = ConfigDict(extra='forbid')
    ref: str | None = None


class TokenRequest(BaseModel):
    model_config = ConfigDict(extra='forbid')
    token: str


# ------------------------------------------------------------------ installer

def install_git_deploy(app, connect, authenticate, visible_site,
                       site_rows=None, executor=None, helper=None,
                       release_runner=None, repository=None,
                       secret_store=None, clock=None, limiter=None,
                       keygen=None, node_release=None):
    """Mount Git deployment routes.

    Every external dependency is injectable. ``executor`` runs the blocking
    fetch/build/release work; ``release_runner`` is the unchanged release
    pipeline and is faked in tests. Wiring is intentionally out of scope for
    app.py; the integration change calls this installer (docs/git-deploy.md).
    """
    del site_rows
    repo = repository or Repository(connect)
    store = secret_store or FileSecretStore()
    app.state.git_secrets = store
    run_release = release_runner or (lambda rid, jid, sid: default_release_runner(
        rid, jid, sid, connect=connect))
    if callable(helper):
        call_helper = helper
    else:
        call_helper = lambda action, payload: invoke_helper(action, payload, helper=helper)
    make_key = keygen or generate_deploy_key
    now = clock or (lambda: datetime.now(timezone.utc))
    limiter = limiter or RateLimiter()

    run_node = node_release or (lambda rid, jid, sid: node_runner(rid, jid, sid, connect=connect))
    pool = executor or ThreadPoolExecutor(max_workers=2)
    # Installing packages takes minutes; other jobs of the panel do not wait for it.
    node_pool = ThreadPoolExecutor(max_workers=3)

    def is_admin(user):
        return bool(user) and (user.get('role') == 'superadmin' or user.get('legacy'))

    def site_for(site_id, user):
        key = str(site_id or '')
        if not UUID_RE.fullmatch(key):
            raise HTTPException(404, 'Deployable site not found')
        row = repo.site(key)
        if not row or not visible_site(user, row):
            raise HTTPException(404, 'Deployable site not found')
        return row

    def require_manage(user, site):
        if is_admin(user):
            return
        if user.get('role') == 'reseller' and str(site.get('reseller_id')) == str(user.get('id')):
            return
        raise HTTPException(403, 'Only an administrator or the owning reseller may manage Git')

    def plan_allows(site):
        limits = _json_value(site.get('limits'), {}) or {}
        return isinstance(limits, dict) and limits.get('git_deploy') is True

    def can_deploy(user, site):
        if is_admin(user):
            return True
        if user.get('role') == 'reseller' and str(site.get('reseller_id')) == str(user.get('id')):
            return True
        return (user.get('role') == 'customer'
                and str(site.get('owner_id')) == str(user.get('id'))
                and plan_allows(site))

    def require_deploy(user, site):
        if not can_deploy(user, site):
            raise HTTPException(403, 'Git deployment is not allowed for this account or plan')

    def normalize_site_row(row):
        site = dict(row)
        site['build_cmd'] = _json_value(site.get('build_cmd'), [])
        site['id'] = str(site.get('id'))
        return site

    def webhook_url(request, token):
        base = str(request.base_url).rstrip('/') if request is not None else ''
        return base + '/webhooks/git/' + token

    def connection_view(row, request=None, reveal=False):
        if not row:
            return None
        data = {
            'provider': row['provider'],
            'repo_url': row['repo_url'],
            'branch': row['branch'],
            'auth': row['auth'],
            'build_cmd': _json_value(row.get('build_cmd'), []),
            'created_at': _iso(row.get('created_at')),
            'updated_at': _iso(row.get('updated_at')),
            'deploy_public_key': row.get('deploy_public_key'),
        }
        token = row.get('webhook_token')
        data['webhook'] = {
            'url': webhook_url(request, token if reveal else _mask(token)),
            'secret_set': bool(row.get('webhook_secret_ref')),
        }
        return data

    def capabilities(user, site):
        manage = is_admin(user) or (user.get('role') == 'reseller'
                                    and str(site.get('reseller_id')) == str(user.get('id')))
        return {
            'role': user.get('role'),
            'can_manage': manage,
            'can_deploy': can_deploy(user, site),
            'plan_allows_customer_deploy': plan_allows(site),
        }

    def last_deploy_view(site_id):
        row = repo.last_deployment(site_id)
        if not row:
            return None
        return {
            'id': str(row['id']),
            'status': row['status'],
            'trigger': row['trigger'],
            'branch': row['branch'],
            'commit_sha': row.get('commit_sha'),
            'commit_message': row.get('commit_message'),
            'duration_ms': row.get('duration_ms'),
            'created_at': _iso(row.get('created_at')),
            'finished_at': _iso(row.get('finished_at')),
        }

    # ------------------------------------------------------------------ GET
    @app.get('/sites/{site_id}/git')
    def get_git(site_id: UUID, request: Request, user=Depends(authenticate)):
        site = site_for(str(site_id), user)
        try:
            repo.reconcile(site['id'])
        except Exception:
            pass
        row = repo.connection(site['id'])
        return {
            'connection': connection_view(row, request),
            'capabilities': capabilities(user, site),
            'last_deploy': last_deploy_view(site['id']),
            'secret_policy': 'Secrets are shown once on connect or rotation and never stored in the database.',
        }

    # -------------------------------------------------------------- connect
    @app.post('/sites/{site_id}/git/connect', status_code=201)
    def connect_git(site_id: UUID, body: ConnectRequest, request: Request,
                    user=Depends(authenticate)):
        site = site_for(str(site_id), user)
        require_manage(user, site)
        if repo.connection(site['id']):
            raise HTTPException(409, 'A Git connection already exists; disconnect it first')
        try:
            repo_url = normalize_repo(body.provider, body.repo_url)
        except ValueError as error:
            raise HTTPException(422, str(error)) from None
        try:
            branch = normalize_ref(body.branch or 'main')
        except ValueError:
            raise HTTPException(422, 'Use a branch name, such as main') from None
        token_value = None
        if body.auth == 'token':
            try:
                token_value = validate_token(body.token)
            except ValueError as error:
                raise HTTPException(422, str(error)) from None
        elif body.token:
            raise HTTPException(422, 'Token is only allowed with token authentication')

        deploy_public_key = None
        token_ref = None
        webhook_token = secrets.token_urlsafe(24)
        webhook_secret = secrets.token_hex(32)
        private_key = None
        if token_value is not None:
            token_ref = 'token'
        if body.auth == 'deploy_key':
            private_key, deploy_public_key = make_key()
        # The unique site_id in the database is the concurrency gate. Secrets
        # are written only after the row exists, so a racing connect can never
        # overwrite another connection's files.
        try:
            row = repo.create_connection(
                site['id'], None if user.get('legacy') else user.get('id'),
                body.provider, repo_url, branch, body.auth, token_ref,
                deploy_public_key, webhook_token, 'webhook', [])
        except UniqueViolation:
            raise HTTPException(409, 'A Git connection already exists') from None
        except Exception:
            raise HTTPException(500, 'Git connection could not be saved') from None
        try:
            if token_value is not None:
                store.write(site['id'], 'token', token_value)
            if private_key is not None:
                store.write(site['id'], 'deploy_key', private_key)
            store.write(site['id'], 'webhook', webhook_secret)
        except Exception:
            try:
                repo.delete_connection(site['id'])
            except Exception:
                pass
            store.delete(site['id'])
            raise HTTPException(500, 'Git connection secrets could not be stored') from None
        repo.audit(site, user, 'git.connect',
                   {'provider': body.provider, 'auth': body.auth, 'branch': branch})
        response = {
            'connection': connection_view(row, request, reveal=True),
            'webhook': {'url': webhook_url(request, webhook_token),
                        'secret': webhook_secret},
            'deploy_key': ({'public_key': deploy_public_key,
                            'algorithm': 'ed25519'} if deploy_public_key else None),
            'notice': 'Store the webhook secret and deploy key now; they are shown once.',
        }
        return response

    # ---------------------------------------------------------------- PATCH
    @app.patch('/sites/{site_id}/git')
    def patch_git(site_id: UUID, body: PatchRequest, request: Request,
                  user=Depends(authenticate)):
        site = site_for(str(site_id), user)
        require_manage(user, site)
        row = repo.connection(site['id'])
        if not row:
            raise HTTPException(404, 'Git connection not found')
        fields = {}
        if 'branch' in body.model_fields_set and body.branch is not None:
            try:
                fields['branch'] = normalize_ref(body.branch)
            except ValueError:
                raise HTTPException(422, 'Use a branch name, such as main') from None
        if 'build_cmd' in body.model_fields_set:
            try:
                fields['build_cmd'] = validate_build_cmd(body.build_cmd)
            except ValueError as error:
                raise HTTPException(422, str(error)) from None
        if not fields:
            raise HTTPException(422, 'Provide branch and/or build_cmd')
        updated = repo.update_connection(site['id'], fields)
        repo.audit(site, user, 'git.update', {'fields': sorted(fields)})
        return {'connection': connection_view(updated, request)}

    # ----------------------------------------------------------- disconnect
    @app.post('/sites/{site_id}/git/disconnect')
    def disconnect_git(site_id: UUID, user=Depends(authenticate)):
        site = site_for(str(site_id), user)
        require_manage(user, site)
        if repo.active_job(site['id']):
            raise HTTPException(409, 'Wait for this site’s current job')
        if not repo.connection(site['id']):
            raise HTTPException(404, 'Git connection not found')
        repo.delete_connection(site['id'])
        store.delete(site['id'])
        repo.audit(site, user, 'git.disconnect', {})
        return {'status': 'disconnected'}

    # ------------------------------------------------------------ deploy now
    def enqueue_and_submit(site, connection, ref, trigger, user, delivery_id=None,
                           provider_delivery=None):
        if site.get('kind') not in {'php', 'node', 'python', 'dotnet'}:
            raise HTTPException(409, 'Site runtime does not support deployments')
        actor_id = (site.get('owner_id') if trigger == 'webhook'
                    else (None if user.get('legacy') else user.get('id')))
        if not actor_id:
            raise HTTPException(409, 'Site owner is unavailable for deployment')
        request_id = ('webhook:' + delivery_id) if delivery_id else ('git:' + str(uuid4()))
        if site.get('subscription_status') not in (None, 'active'):
            raise HTTPException(409, 'Abonelik askıda; önce aboneliği etkinleştirin')
        ids = repo.enqueue(site, connection, actor_id, request_id, ref, trigger,
                           provider_delivery or delivery_id, connection['branch'])
        snapshot_site = {'id': site['id'], 'kind': site.get('kind'),
                         'owner_id': site.get('owner_id'),
                         'subscription_id': site.get('subscription_id'),
                         'actor_id': actor_id}
        snapshot_connection = {'provider': connection['provider'],
                               'repo_url': connection['repo_url'],
                               'branch': connection['branch'],
                               'auth': connection['auth'],
                               'build_cmd': _json_value(connection.get('build_cmd'), [])}
        (node_pool if site.get('kind') in NATIVE else pool).submit(
                    run_deployment, ids['release_id'], ids['job_id'],
                    ids['deployment_id'], snapshot_site, snapshot_connection,
                    ref, trigger)
        return ids

    deferred, deferred_lock = set(), threading.Lock()

    def defer_push(site_id, delivery, provider_delivery):
        """Queue one follow-up deploy behind the site's current job.

        The app executor is a single FIFO worker, so the task runs after that
        job. It deploys the branch head, so pushes that arrive meanwhile share it.
        """
        with deferred_lock:
            if site_id in deferred:
                return
            deferred.add(site_id)
        node = (repo.site(site_id) or {}).get('kind') in NATIVE
        (node_pool if node else pool).submit(run_deferred, site_id, delivery, provider_delivery, node)

    def run_deferred(site_id, delivery, provider_delivery, wait=False):
        until = time.monotonic() + 2400
        while wait and repo.active_job(site_id) and time.monotonic() < until:
            time.sleep(5)                            # Node.js deploys run side by side
        with deferred_lock:
            deferred.discard(site_id)
        site, connection = repo.site(site_id), repo.connection(site_id)
        if not site or not connection:
            return
        try:
            enqueue_and_submit(site, connection, connection['branch'], 'webhook',
                               {'role': 'system', 'id': None}, delivery_id=delivery,
                               provider_delivery=provider_delivery)
        except HTTPException:
            repo.forget_delivery(connection['id'], delivery)

    @app.post('/sites/{site_id}/git/deploy', status_code=202)
    def deploy_now(site_id: UUID, body: DeployRequest, user=Depends(authenticate)):
        site = site_for(str(site_id), user)
        require_deploy(user, site)
        connection = repo.connection(site['id'])
        if not connection:
            raise HTTPException(409, 'Connect a Git repository first')
        try:
            ref = normalize_ref(body.ref or connection['branch'])
        except ValueError:
            raise HTTPException(422, 'Use a branch name, such as main') from None
        ids = enqueue_and_submit(site, connection, ref, 'manual', user)
        return {'id': ids['job_id'], 'release_id': ids['release_id'],
                'deployment_id': ids['deployment_id'], 'status': 'queued'}

    # ------------------------------------------------------- history/detail
    @app.get('/sites/{site_id}/git/deployments')
    def deployment_history(site_id: UUID, limit: int = 50, user=Depends(authenticate)):
        site = site_for(str(site_id), user)
        try:
            repo.reconcile(site['id'])
        except Exception:
            pass
        rows = repo.deployments(site['id'], max(1, min(int(limit), 100)))
        return {
            'deployments': [{
                'id': str(row['id']),
                'branch': row['branch'],
                'ref': row.get('ref'),
                'commit_sha': row.get('commit_sha'),
                'commit_message': row.get('commit_message'),
                'status': row['status'],
                'stage': row.get('stage'),
                'trigger': row['trigger'],
                'duration_ms': row.get('duration_ms'),
                'actor': row.get('actor_username'),
                'release_id': row.get('release_id'),
                'created_at': _iso(row.get('created_at')),
                'finished_at': _iso(row.get('finished_at')),
                'logs_url': '/sites/' + site['id'] + '/git/deployments/' + str(row['id']),
            } for row in rows],
            'log_policy': 'Logs are bounded and credentials are redacted.',
        }

    @app.get('/sites/{site_id}/git/deployments/{deployment_id}')
    def deployment_detail(site_id: UUID, deployment_id: UUID, user=Depends(authenticate)):
        site = site_for(str(site_id), user)
        row = repo.deployment(site['id'], str(deployment_id))
        if not row:
            raise HTTPException(404, 'Deployment not found')
        return {
            'id': str(row['id']),
            'status': row['status'],
            'stage': row.get('stage'),
            'branch': row['branch'],
            'ref': row.get('ref'),
            'commit_sha': row.get('commit_sha'),
            'commit_message': row.get('commit_message'),
            'trigger': row['trigger'],
            'duration_ms': row.get('duration_ms'),
            'actor': row.get('actor_username'),
            'release_id': row.get('release_id'),
            'created_at': _iso(row.get('created_at')),
            'finished_at': _iso(row.get('finished_at')),
            'logs': redact(row.get('logs', '')),
        }

    # -------------------------------------------------------- token rotation
    @app.post('/sites/{site_id}/git/token')
    def rotate_token(site_id: UUID, body: TokenRequest, user=Depends(authenticate)):
        site = site_for(str(site_id), user)
        require_manage(user, site)
        row = repo.connection(site['id'])
        if not row:
            raise HTTPException(404, 'Git connection not found')
        if row['auth'] != 'token':
            raise HTTPException(409, 'This connection does not use a token')
        try:
            token_value = validate_token(body.token)
        except ValueError as error:
            raise HTTPException(422, str(error)) from None
        store.write(site['id'], 'token', token_value)
        repo.update_connection(site['id'], {'token_ref': 'token'})
        repo.audit(site, user, 'git.token.rotate', {})
        return {'status': 'rotated'}

    @app.post('/sites/{site_id}/git/webhook/rotate')
    def rotate_webhook(site_id: UUID, request: Request, user=Depends(authenticate)):
        site = site_for(str(site_id), user)
        require_manage(user, site)
        row = repo.connection(site['id'])
        if not row:
            raise HTTPException(404, 'Git connection not found')
        token = secrets.token_urlsafe(24)
        secret = secrets.token_hex(32)
        store.write(site['id'], 'webhook', secret)
        repo.update_connection(site['id'], {'webhook_token': token,
                                            'webhook_secret_ref': 'webhook'})
        repo.audit(site, user, 'git.webhook.rotate', {})
        return {'webhook': {'url': webhook_url(request, token), 'secret': secret},
                'notice': 'The previous webhook URL and secret are now invalid.'}

    # ------------------------------------------------------------- webhooks
    async def bounded_body(request):
        chunks = []
        total = 0
        async for chunk in request.stream():
            total += len(chunk)
            if total > MAX_WEBHOOK:
                raise HTTPException(413, 'Payload too large')
            chunks.append(chunk)
        return b''.join(chunks)

    def unauthorized():
        return HTTPException(401, 'Unauthorized')

    def verify_github(request, secret, body):
        header = request.headers.get('x-hub-signature-256', '')
        if not header.startswith('sha256='):
            raise unauthorized()
        expected = 'sha256=' + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, header):
            raise unauthorized()

    def verify_gitlab(request, secret):
        supplied = request.headers.get('x-gitlab-token', '')
        if not supplied or not hmac.compare_digest(secret, supplied):
            raise unauthorized()

    def delivery_header(request):
        """Informational provider delivery id; never the replay key."""
        for name in ('x-github-delivery', 'x-gitlab-event-uuid', 'x-request-id'):
            value = request.headers.get(name)
            if value and DELIVERY_RE.fullmatch(value):
                return value
        return None

    def delivery_key(provider, request, body):
        """Replay key derived from the HMAC-verified body and signature.

        A captured signed request replayed with a forged ``X-GitHub-Delivery``
        header still produces the same key, so the second delivery is a
        duplicate. The header is recorded for operators but is not trusted.
        """
        if provider == 'github':
            signature = request.headers.get('x-hub-signature-256', '')
        else:
            signature = request.headers.get('x-gitlab-token', '')
        digest = hashlib.sha256(
            b'cloudpanel-webhook-v1|' + provider.encode() + b'|' +
            signature.encode('utf-8', 'replace') + b'|' +
            hashlib.sha256(body or b'').digest()).hexdigest()
        return digest

    def webhook_ref(provider, payload):
        ref = payload.get('ref') or ''
        if provider == 'github':
            return ref
        return ref

    @app.post('/webhooks/git/{site_token}', status_code=202)
    async def git_webhook(site_token: str, request: Request):
        client = request.client.host if request.client else 'unknown'
        if not WEBHOOK_TOKEN_RE.fullmatch(site_token or ''):
            raise unauthorized()
        if not limiter.allow('webhook:' + client):
            raise HTTPException(429, 'Too many requests')
        connection = repo.connection_by_token(site_token)
        if not connection:
            raise unauthorized()
        if not limiter.allow('connection:' + str(connection['id']) + ':' + client):
            raise HTTPException(429, 'Too many requests')
        secret = store.read(connection['site_id'], 'webhook')
        if not secret:
            raise unauthorized()
        body = await bounded_body(request)
        provider = connection['provider']
        if provider == 'github':
            verify_github(request, secret, body)
            event = request.headers.get('x-github-event', '')
            if event == 'ping':
                return {'status': 'pong'}
            if event and event != 'push':
                return {'status': 'ignored', 'reason': 'event'}
        else:
            verify_gitlab(request, secret)
            event = request.headers.get('x-gitlab-event', '')
            if event and event != 'Push Hook':
                return {'status': 'ignored', 'reason': 'event'}
        try:
            payload = json.loads(body or b'{}')
        except (TypeError, ValueError):
            raise unauthorized() from None
        if not isinstance(payload, dict):
            raise unauthorized()
        ref = webhook_ref(provider, payload)
        if not ref or not str(ref).startswith('refs/'):
            return {'status': 'ignored', 'reason': 'ref'}
        expected = 'refs/heads/' + connection['branch']
        if ref != expected:
            return {'status': 'ignored', 'reason': 'branch'}
        delivery = delivery_key(provider, request, body)
        provider_delivery = delivery_header(request)
        if not repo.record_delivery(connection['id'], delivery):
            return {'status': 'duplicate'}
        site = repo.site(connection['site_id'])
        if not site or site.get('state') != 'ready':
            repo.forget_delivery(connection['id'], delivery)
            return {'status': 'ignored', 'reason': 'site'}
        if site.get('subscription_status') not in (None, 'active'):
            repo.forget_delivery(connection['id'], delivery)
            return {'status': 'ignored', 'reason': 'suspended'}
        try:
            ids = enqueue_and_submit(site, connection, connection['branch'],
                                     'webhook', {'role': 'system', 'id': None},
                                     delivery_id=delivery,
                                     provider_delivery=provider_delivery)
        except HTTPException as error:
            if error.status_code == 409:
                # The provider does not redeliver a push answered with 202.
                defer_push(str(site['id']), delivery, provider_delivery)
                return {'status': 'queued', 'reason': 'busy'}
            raise
        return {'status': 'accepted', 'deployment_id': ids['deployment_id'],
                'release_id': ids['release_id']}

    # --------------------------------------------------------- blocking work
    def run_deployment(release_id, job_id, deployment_id, site, connection, ref, trigger):
        started = time.monotonic()
        logs = ''
        stage = 'source'
        status = 'failed'
        sha = message = None
        try:
            repo.mark_running(release_id, job_id, deployment_id)
            payload = {
                'release_id': release_id,
                'site_id': site['id'],
                'kind': site.get('kind'),
                'provider': connection['provider'],
                'repo_url': connection['repo_url'],
                'branch': connection['branch'],
                'ref': ref,
                'auth': connection['auth'],
                'build_cmd': [] if site.get('kind') in NATIVE else validate_build_cmd(connection.get('build_cmd') or []),
            }
            if connection['auth'] == 'token':
                payload['token_path'] = str(store.path(site['id'], 'token'))
            elif connection['auth'] == 'deploy_key':
                payload['deploy_key_path'] = str(store.path(site['id'], 'deploy_key'))
            result = call_helper('fetch', payload)
            digest = str(result.get('digest') or '')
            if not DIGEST_RE.fullmatch(digest):
                raise GitError('Git helper returned an invalid source digest')
            sha = result.get('commit_sha')
            message = str(result.get('commit_message') or '')[:500]
            if sha is not None and not SHA_RE.fullmatch(str(sha)):
                sha = None
            logs = redact(result.get('logs', ''))
            repo.set_digest(release_id, digest)
            stage = 'snapshot'
            report = (run_node if site.get('kind') in NATIVE else run_release)(release_id, job_id, site['id'])
            status = 'ready' if report.get('status') == 'ready' else 'failed'
            stage = report.get('stage') or stage
            logs = redact((logs + '\n' + str(report.get('logs') or ''))[:MAX_LOG])
        except Exception as error:
            detail = str(error)[:300] if isinstance(error, GitError) else (
                'Git deployment failed; inspect the selected stage')
            logs = redact((logs + '\n' + detail)[:MAX_LOG])
            sha = sha if isinstance(sha, str) and SHA_RE.fullmatch(sha) else None
            try:
                repo.fail_release(release_id, job_id, stage, logs)
            except Exception:
                pass
        finally:
            duration = int((time.monotonic() - started) * 1000)
            try:
                repo.finish_deployment(deployment_id, status, stage, sha, message,
                                       duration, logs, release_id)
            except Exception:
                pass
            repo.audit(site, {'id': site.get('actor_id')}, 'git.deploy',
                       {'status': status, 'trigger': trigger,
                        'commit_sha': sha, 'duration_ms': duration})

    return {'helper': invoke_helper, 'repository': repo}
