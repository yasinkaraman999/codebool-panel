"""Superadmin backup timeline and queue admission.

The API never reads backup files, target credentials or helper output. It owns
two durable queues:

* `backup_runs` - the helper claims the oldest `queued` row and drives it to
  `succeeded`/`failed`; the partial unique index makes a double-run impossible.
* `jobs` - one mirrored row per API action. `backup-run`/`verify-backup` are
  executed by the helper's unit; the granular restore actions
  (`restore-site`, `restore-file`, `restore-db`, `backup-pull`) are executed by
  the reviewed root helper through the injected control executor and write
  their phases back into `result.phases`. A verify request is stored as
  `result={'run_id': ...}` and executed by the helper's `run` verb, because
  systemd cannot pass a stdin parameter to a unit. The helper drains every
  queued verify in one bounded pass (`drain_pending_verifies`), because
  concurrent starts coalesce into a single unit run; each job reaches a
  terminal state, so a restart cannot turn the backlog into a failure spike.
"""
from __future__ import annotations

import datetime
import json
import logging
import os
import re
import shutil
import stat
import subprocess
import time
from pathlib import Path
from uuid import UUID, uuid4
from zoneinfo import ZoneInfo

from fastapi import Depends, HTTPException, Query
from fastapi.responses import StreamingResponse
from psycopg.errors import UniqueViolation
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from database import serialize

ACTIVE = "status IN ('queued','running')"
TERMINAL = "('succeeded','verified','failed','pruned')"
STALE_HOURS = 26
BACKUP_HELPER = '/usr/local/sbin/cloudpanel-backup'
DEFAULT_LIMIT = 30
CONFIG_CACHE_SECONDS = 300
MAX_LIMIT = 100
SCHEDULE_UTC = (3, 40)

ARTIFACT_RE = re.compile(r'\A[a-z0-9][a-z0-9.-]{0,80}\Z')
# Customer self-service ("Şimdi yedek al"): per site, rolling 24 h.
CUSTOMER_DAILY_LIMIT = 3
CUSTOMER_KEEP = 3
# A run the unit never started (or a restart interrupted), or that the full
# server disk refused, does not use a slot.
CUSTOMER_COUNTED = ("AND NOT (status='failed' AND coalesce(error_code,'') "
                    "IN ('interrupted','insufficient_space'))")
DATABASE_RE = re.compile(r'\A[a-z][a-z0-9_-]{2,30}\Z')
SNAPSHOT_RE = re.compile(r'\A\d{8}T\d{6}Z\Z')


def cipher_of(value):
    """Return the cipher name for a stored artifact encryption value.

    Accepts the flat `backup_artifacts.encryption` text (already a cipher
    string), the manifest `{"enabled": bool, "cipher": str}` block and NULL.
    Legacy rows have no cipher at all, so they must render as unencrypted and
    must not be downloadable. A disabled block is not an encrypted artifact
    even though the dict itself is truthy.
    """
    if isinstance(value, dict):
        if value.get('enabled') is False:
            return None
        value = value.get('cipher')
    if isinstance(value, str):
        value = value.strip()
        return value[:120] if value else None
    return None
SITE_ID_RE = re.compile(r'\A[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}\Z')
REMOTE_PREFIX_RE = re.compile(r'\Aruns(?:/\d{8}T\d{6}Z)?\Z')
DOWNLOAD_ROOT = '/var/lib/cloudpanel-downloads'
MAX_DOWNLOAD_BYTES = 8 * 1024 * 1024 * 1024
RESTORE_OPERATIONS = ('restore-site', 'restore-file', 'restore-db')
RUN_RESTORE_OPERATION = 'restore-run'
PULL_OPERATION = 'backup-pull'
COMPLETED = ('succeeded', 'verified')
HELPER_TIMEOUT = 6 * 3600
HELPER_ERRORS = {
    'not_found': 'The requested backup item was not found.',
    'invalid_input': 'The request was rejected by the restore engine.',
    'busy': 'Another backup or restore operation is running.',
    'verify_failed': 'The selected artifact did not pass verification.',
    'restore_failed': 'Restore failed before completion; the previous state was kept.',
    'rollback_failed': 'Restore failed and the rollback also failed; inspect the server.',
    'health_failed': 'The restored site did not pass its health check; it was rolled back.',
    'no_site_files': 'This run does not contain files for the site.',
    'database_missing': 'The site database is missing from this run.',
    'config_invalid': 'Backup configuration or credentials are unavailable.',
    'remote_unavailable': 'The remote backup target is unavailable.',
    'remote_auth_failed': 'The remote backup target rejected its credentials.',
    'remote_bucket_missing': 'The remote backup bucket does not exist.',
    'remote_incomplete': 'The remote backup run is incomplete.',
    'insufficient_space': 'Not enough free space for the restore (server disk or subscription disk quota).',
    'has_dependents': 'Later incremental backups depend on the selection.',
    'delete_failed': 'Some backups could not be deleted.',
    'remote_only': 'Bu yedek yalnızca uzak depolamada; indirmek için sistem yöneticisinin yedeği sunucuya geri çekmesi gerekir.',
    'incremental_files': 'Artımlı yedeğin dosya bölümü yalnızca değişiklikleri içerir; dosyaları indirmek için tam yedek seçin.',
    'release_active': 'Bu site yayınlanmış bir sürümden çalışıyor; yedekteki dosyalar çalışan uygulamaya '
                      'ulaşmaz. Dağıtım bölümünden önceki sürüme dönün veya yedekteki dosyaları indirip '
                      'yeniden dağıtın.',
    'internal': 'The restore engine rejected the request.',
}
# PHP: only storage/ of a deployed site is used by the running application.
PHP_RELEASE_WARNING = ('Site yayınlanmış bir sürümden çalışıyor: yedekteki belge kökü dosyaları yayında '
                       'kullanılmaz, yalnız storage klasörü ve veritabanları etkili olur.')
HELPER_HTTP = {'not_found': 404, 'invalid_input': 422, 'busy': 409,
               'verify_failed': 409, 'restore_failed': 500,
               'rollback_failed': 500, 'health_failed': 500,
               'no_site_files': 404, 'database_missing': 409,
               'config_invalid': 503, 'remote_unavailable': 503,
               'remote_auth_failed': 503, 'remote_bucket_missing': 503,
               'remote_incomplete': 503, 'insufficient_space': 507,
               'has_dependents': 409, 'delete_failed': 502, 'remote_only': 409,
               'incremental_files': 409, 'release_active': 409, 'internal': 502}


def is_site_artifact(name):
    """Archive that holds site files: generation-1 `sites.tar.zst` or a
    generation-2 per-site `site-<unit>.tar.zst` / `sites-other.tar.zst`."""
    name = str(name or '')
    return name == 'sites.tar.zst' or (name.endswith('.tar.zst')
                                       and (name.startswith('site-') or name.startswith('sites-')))

# Only operations that can be repeated without changing infrastructure state
# are recovered. `backup-refresh`, restore and prune are intentionally absent:
# a restart during one of them must stay failed for an operator to inspect.
IDEMPOTENT_JOBS = ('verify-backup',)
MAX_RESTART_RECOVERIES = 2
RESTART_MARKERS = ('Service restarted', 'Interrupted verify')
log = logging.getLogger('cloudpanel.backup')


def _payload(value):
    try:
        parsed = json.loads(value) if value else {}
    except (TypeError, ValueError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _payload_list(value):
    """A jsonb array column (psycopg returns it parsed) as a bounded list of text."""
    if isinstance(value, (str, bytes)):
        try:
            value = json.loads(value)
        except ValueError:
            return []
    if not isinstance(value, list):
        return []
    return [_bounded(item, 300) for item in value[:50] if isinstance(item, str)]


def _json_object(value):
    if isinstance(value, dict):
        return value
    return _payload(value)


def _recovery_count(payload):
    try:
        return max(int(payload.get('recovery_count', payload.get('attempts', 0)) or 0), 0)
    except (TypeError, ValueError):
        return 0


AUDIT_PATH = '/var/log/cloudpanel-audit/backup-restore.jsonl'


def _bounded(value, limit=300):
    if isinstance(value, str):
        text = value
    elif value is None:
        text = ''
    else:
        try:
            text = json.dumps(value, ensure_ascii=True, separators=(',', ':'))
        except (TypeError, ValueError):
            text = str(value)
    return text[:limit]


def _audit_value(value, depth=0):
    if depth > 3:
        return None
    if isinstance(value, dict):
        return {str(key)[:64]: _audit_value(item, depth + 1)
                for key, item in list(value.items())[:32]}
    if isinstance(value, (list, tuple)):
        return [_audit_value(item, depth + 1) for item in value[:50]]
    if isinstance(value, str):
        return _bounded(value)
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return _bounded(str(value))


def write_audit(event, user, *, path=AUDIT_PATH, **fields):
    """Append one bounded JSONL audit line; never raise into a request."""
    if isinstance(user, dict) and user.get('legacy') and not user.get('id'):
        actor = 'legacy-token'
    elif isinstance(user, dict):
        actor = user.get('id') or user.get('username')
    else:
        actor = None
    payload = {'at': datetime.datetime.now(datetime.timezone.utc).isoformat().replace('+00:00', 'Z'),
               'event': _bounded(event, 80), 'actor': _bounded(actor, 64),
               'role': _bounded((user or {}).get('role') if isinstance(user, dict) else None, 20)}
    for key, value in fields.items():
        payload[_bounded(key, 40)] = _audit_value(value)
    try:
        directory = Path(path).parent
        directory.mkdir(parents=True, exist_ok=True, mode=0o750)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o640)
        try:
            os.fchmod(fd, 0o640)
        except OSError:
            pass
        with os.fdopen(fd, 'a') as stream:
            stream.write(json.dumps(payload, sort_keys=True, ensure_ascii=True) + '\n')
    except OSError:
        return


class BackupRepo:
    """Bounded data access for the restore surface.

    The legacy routes keep their inline SQL; the new routes go through this
    object so tests can inject a fake without a PostgreSQL driver and so every
    tenant boundary is one small, reviewable query.
    """

    def __init__(self, connect):
        self.connect = connect

    def run(self, run_id):
        with self.connect() as db:
            return db.execute(
                'SELECT id,status,trigger,target,snapshot,started_at,finished_at,bytes,'
                'raw_bytes,artifact_count,retention_class,pinned,pruned_at,verified_at,'
                'verify_detail,error_code,error_detail,actor_id,backup_type,storage '
                'FROM backup_runs WHERE id=%s',
                (run_id,)).fetchone()

    def artifacts(self, run_id):
        with self.connect() as db:
            return db.execute(
                'SELECT name,kind,source,bytes,raw_bytes,sha256,compression,encryption,verified '
                'FROM backup_artifacts WHERE run_id=%s ORDER BY name', (run_id,)).fetchall()

    def artifact(self, run_id, name):
        with self.connect() as db:
            return db.execute(
                'SELECT name,kind,source,bytes,raw_bytes,sha256,compression,encryption,verified '
                'FROM backup_artifacts WHERE run_id=%s AND name=%s', (run_id, name)).fetchone()

    def artifact_site_counts(self, run_id):
        with self.connect() as db:
            return db.execute(
                'SELECT artifact,count(DISTINCT site_id) AS sites FROM backup_site_coverage '
                'WHERE run_id=%s GROUP BY artifact', (run_id,)).fetchall()

    def coverage(self, run_id, site_id=None):
        with self.connect() as db:
            if site_id is None:
                return db.execute(
                    'SELECT run_id,site_id,artifact,files,bytes,truncated '
                    'FROM backup_site_coverage WHERE run_id=%s ORDER BY site_id,artifact',
                    (run_id,)).fetchall()
            return db.execute(
                'SELECT run_id,site_id,artifact,files,bytes,truncated '
                'FROM backup_site_coverage WHERE run_id=%s AND site_id=%s ORDER BY artifact',
                (run_id, site_id)).fetchall()

    def site_runs(self, site_id, limit=100):
        with self.connect() as db:
            return db.execute(
                'SELECT r.id,r.status,r.snapshot,r.started_at,r.finished_at,r.bytes AS run_bytes,'
                'r.verified_at,r.pruned_at,r.trigger,r.backup_type,r.storage,'
                'c.artifact,c.files,c.bytes,c.truncated '
                'FROM backup_site_coverage c JOIN backup_runs r ON r.id=c.run_id '
                'WHERE c.site_id=%s ORDER BY r.started_at DESC LIMIT %s',
                (site_id, limit)).fetchall()

    def site_databases(self, site_id):
        with self.connect() as db:
            return db.execute(
                "SELECT name,status FROM site_databases WHERE site_id=%s AND status<>'deleted' "
                "ORDER BY name", (site_id,)).fetchall()

    def site(self, site_id):
        with self.connect() as db:
            return db.execute(
                'SELECT s.id,s.domain,s.kind,s.state,s.owner_id,u.reseller_id AS owner_reseller_id,'
                's.active_release,s.subscription_id,sub.status AS subscription_status,'
                "EXISTS(SELECT 1 FROM domains d WHERE d.site_id=s.id AND d.hostname=s.domain "
                "AND d.status='suspended') AS domain_suspended,"
                'st.bytes AS storage_bytes,st.files AS storage_files '
                'FROM sites s LEFT JOIN users u ON u.id=s.owner_id '
                'LEFT JOIN subscriptions sub ON sub.id=s.subscription_id '
                'LEFT JOIN site_storage st ON st.site_id=s.id WHERE s.id=%s', (site_id,)).fetchone()

    def create_job(self, job_id, operation, site_id, actor_id, payload):
        with self.connect() as db:
            serialize(db)
            db.execute(
                "INSERT INTO jobs(id,operation,status,actor_id,site_id,result) "
                "VALUES(%s,%s,'queued',%s,%s,%s)",
                (job_id, operation, actor_id, site_id, json.dumps(payload)))

    def admit_restore(self, job_id, operation, site_id, actor_id, payload):
        """Serialise the one-active-restore-per-site admission with the insert."""
        with self.connect() as db:
            serialize(db)
            active = db.execute(
                "SELECT id FROM jobs WHERE site_id=%s AND operation = ANY(%s) "
                "AND status IN ('queued','running') LIMIT 1",
                (site_id, list(RESTORE_OPERATIONS))).fetchone()
            if active:
                return None
            db.execute(
                "INSERT INTO jobs(id,operation,status,actor_id,site_id,result) "
                "VALUES(%s,%s,'queued',%s,%s,%s)",
                (job_id, operation, actor_id, site_id, json.dumps(payload)))
            return job_id

    def admit_run_restore(self, job_id, actor_id, payload):
        """One backup-manager restore at a time (it may touch many sites)."""
        with self.connect() as db:
            serialize(db)
            active = db.execute(
                "SELECT id FROM jobs WHERE operation = ANY(%s) "
                "AND status IN ('queued','running') LIMIT 1",
                (list(RESTORE_OPERATIONS) + [RUN_RESTORE_OPERATION],)).fetchone()
            if active:
                return None
            db.execute(
                "INSERT INTO jobs(id,operation,status,actor_id,site_id,result) "
                "VALUES(%s,%s,'queued',%s,NULL,%s)",
                (job_id, RUN_RESTORE_OPERATION, actor_id, json.dumps(payload)))
            return job_id

    def customer_backups(self, site_id):
        """Self-service counters for one site: active run and 24 h usage."""
        with self.connect() as db:
            active = db.execute(
                "SELECT id FROM backup_runs WHERE trigger='customer' AND options->>'site_id'=%s "
                "AND status IN ('queued','running') LIMIT 1", (site_id,)).fetchone()
            used = db.execute(
                "SELECT count(*) AS n FROM backup_runs WHERE trigger='customer' "
                "AND options->>'site_id'=%s AND started_at > now()-interval '24 hours' "
                + CUSTOMER_COUNTED, (site_id,)).fetchone()
            last = db.execute(
                "SELECT status,error_code FROM backup_runs WHERE trigger='customer' "
                "AND options->>'site_id'=%s AND started_at > now()-interval '24 hours' "
                "ORDER BY started_at DESC LIMIT 1", (site_id,)).fetchone()
        failed = bool(last) and last['status'] == 'failed'
        return {'active': str(active['id']) if active else None,
                'used': int((used or {}).get('n') or 0),
                'failed': (last['error_code'] or 'interrupted') if failed else None}

    def admit_customer_run(self, run_id, site_id, actor_id, options, limit):
        """Serialised admission: 'ok' | 'site_active' | 'limit' | 'busy' | 'site_job'."""
        with self.connect() as db:
            serialize(db)
            if db.execute(
                    "SELECT id FROM backup_runs WHERE trigger='customer' AND options->>'site_id'=%s "
                    "AND status IN ('queued','running') LIMIT 1", (site_id,)).fetchone():
                return 'site_active'
            used = db.execute(
                "SELECT count(*) AS n FROM backup_runs WHERE trigger='customer' "
                "AND options->>'site_id'=%s AND started_at > now()-interval '24 hours' "
                + CUSTOMER_COUNTED, (site_id,)).fetchone()
            if int((used or {}).get('n') or 0) >= limit:
                return 'limit'
            if db.execute('SELECT id FROM backup_runs WHERE ' + ACTIVE + ' LIMIT 1').fetchone():
                return 'busy'
            if db.execute(
                    "SELECT id FROM jobs WHERE site_id=%s AND status IN "
                    "('queued','running','pending','provisioning') LIMIT 1", (site_id,)).fetchone():
                return 'site_job'
            db.execute(
                "INSERT INTO backup_runs(id,status,trigger,target,actor_id,backup_type,comment,"
                "storage,options) VALUES(%s,'queued','customer','local',%s,'full',%s,'local',%s)",
                (run_id, actor_id, options.get('comment') or None, json.dumps(options)))
            db.execute(
                "INSERT INTO jobs(id,operation,status,actor_id,site_id) "
                "VALUES(%s,'backup-run','queued',%s,%s)", (run_id, actor_id, site_id))
        return 'ok'

    def fail_customer_run(self, run_id, detail):
        with self.connect() as db:
            db.execute("UPDATE backup_runs SET status='failed',finished_at=now(),"
                       "error_code='interrupted',error_detail=%s WHERE id=%s", (detail, run_id))
            db.execute("UPDATE jobs SET status='failed',result=%s,updated_at=now() WHERE id=%s",
                       (json.dumps({'status': 'failed', 'error': detail}), run_id))

    def update_job(self, job_id, payload, status=None):
        with self.connect() as db:
            serialize(db)
            if status:
                db.execute("UPDATE jobs SET status=%s,result=%s,updated_at=now() WHERE id=%s",
                           (status, json.dumps(payload), job_id))
            else:
                db.execute("UPDATE jobs SET result=%s,updated_at=now() WHERE id=%s",
                           (json.dumps(payload), job_id))

    def job(self, job_id):
        with self.connect() as db:
            row = db.execute('SELECT * FROM jobs WHERE id=%s', (job_id,)).fetchone()
        if row and row.get('result'):
            row = dict(row)
            row['result'] = _payload(row['result'])
        return row

    def active_restore(self, site_id):
        with self.connect() as db:
            return db.execute(
                "SELECT id,operation FROM jobs WHERE site_id=%s AND operation = ANY(%s) "
                "AND status IN ('queued','running') ORDER BY created_at LIMIT 1",
                (site_id, list(RESTORE_OPERATIONS))).fetchone()

    def recent_restores(self, site_id=None, limit=30):
        with self.connect() as db:
            if site_id:
                rows = db.execute(
                    "SELECT id,operation,status,site_id,actor_id,created_at,updated_at,result "
                    "FROM jobs WHERE site_id=%s AND operation = ANY(%s) "
                    "ORDER BY created_at DESC LIMIT %s",
                    (site_id, list(RESTORE_OPERATIONS), limit)).fetchall()
            else:
                rows = db.execute(
                    "SELECT id,operation,status,site_id,actor_id,created_at,updated_at,result "
                    "FROM jobs WHERE operation = ANY(%s) ORDER BY created_at DESC LIMIT %s",
                    (list(RESTORE_OPERATIONS) + [PULL_OPERATION, RUN_RESTORE_OPERATION],
                     limit)).fetchall()
        result = []
        for row in rows:
            item = dict(row)
            item['result'] = _payload(item.pop('result', None))
            result.append(item)
        return result


def _repo_queue_manual_run(connect, run_id, actor_id, options, requested):
    """Insert the queued manual run + mirrored job; returns the replay row or None."""
    with connect() as db:
        serialize(db)
        if requested:
            prior = db.execute('SELECT * FROM backup_runs WHERE id=%s', (requested,)).fetchone()
            if prior:
                return prior
        if db.execute('SELECT id FROM backup_runs WHERE ' + ACTIVE + ' LIMIT 1').fetchone():
            raise HTTPException(409, 'A backup run is already queued or running')
        db.execute(
            "INSERT INTO backup_runs(id,status,trigger,target,actor_id,backup_type,comment,options) "
            "VALUES(%s,'queued','manual','local',%s,%s,nullif(%s,''),%s)",
            (run_id, actor_id, options['type'], options['comment'], json.dumps(options)))
        db.execute(
            "INSERT INTO jobs(id,operation,status,actor_id) VALUES(%s,'backup-run','queued',%s)",
            (run_id, actor_id))
    return None


def invoke_backup_verb(verb, payload, *, timeout=HELPER_TIMEOUT):
    """Run one anchored helper verb; return only its parsed result."""
    try:
        completed = subprocess.run(
            ['/usr/bin/sudo', '-n', BACKUP_HELPER, verb],
            input=json.dumps(payload).encode('utf-8'), capture_output=True,
            timeout=timeout, check=False,
            env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8'})
    except (OSError, subprocess.TimeoutExpired):
        return {'status': 'failed', 'error': 'internal'}
    report = _payload(completed.stdout)
    if completed.returncode == 0 and report.get('status') in ('ok', 'restored', 'pulled'):
        return report
    code = report.get('error') or report.get('error_code')
    if code not in HELPER_ERRORS:
        code = 'internal'
    failed = {'status': 'failed', 'error': code}
    if code == 'has_dependents':
        failed['dependents'] = [item for item in (report.get('dependents') or [])[:500]
                                if isinstance(item, str) and SNAPSHOT_RE.match(item)]
    if verb == 'restore-run' and isinstance(report.get('parts'), list):
        failed['parts'] = report['parts'][:200]
    if verb == 'config-set' and code == 'invalid_input':
        failed['detail'] = str(report.get('detail') or '')[:200]
    return failed


def invoke_encryption_verb(verb, payload):
    """Like invoke_backup_verb but keeps the helper's short detail, which the
    API maps to fixed Turkish messages (it is never echoed verbatim)."""
    try:
        completed = subprocess.run(
            ['/usr/bin/sudo', '-n', BACKUP_HELPER, verb],
            input=json.dumps(payload).encode('utf-8'), capture_output=True,
            timeout=120, check=False,
            env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8'})
    except (OSError, subprocess.TimeoutExpired):
        return {'status': 'failed', 'error': 'internal'}
    report = _payload(completed.stdout)
    if completed.returncode == 0 and report.get('status') == 'ok':
        return report
    return {'status': 'failed',
            'error': report.get('error') or report.get('error_code') or 'internal',
            'detail': str(report.get('detail') or '')[:200]}


ENCRYPTION_FIELDS = ('enabled', 'key_present', 'key_id', 'passphrase', 'remote_target',
                     'cipher', 'changed')


def encryption_error(report):
    """(status, Turkish message) for a failed helper report."""
    code, detail = report.get('error'), report.get('detail') or ''
    if code == 'busy':
        return 409, 'Şu an yedek alınıyor; bittiğinde tekrar deneyin.'
    if code == 'invalid_input' and 'remote' in detail:
        return 422, 'Sunucu dışı yedek hedefi tanımlıyken şifreleme kapatılamaz.'
    if code == 'invalid_input' and 'passphrase is required' in detail:
        return 422, 'Şifrelemeyi ilk kez açarken bir parola belirleyin.'
    if code == 'invalid_input' and 'passphrase must be' in detail:
        return 422, 'Parola 12–256 karakter olmalı.'
    return 502, 'Yedek şifreleme ayarı uygulanamadı.'


class EncryptionRequest(BaseModel):
    model_config = ConfigDict(extra='forbid')
    enabled: bool
    passphrase: str | None = Field(None, min_length=12, max_length=256)
    passphrase_confirm: str | None = Field(None, max_length=256)


def _safe_result(value):
    allowed = {'status', 'error', 'detail', 'phase', 'phases', 'run_id', 'snapshot',
               'site_id', 'scope', 'files', 'databases', 'health', 'warnings',
               'rollback', 'safety', 'path', 'bytes', 'artifact_count', 'artifacts',
               'database', 'existing', 'parts', 'domain', 'target'}
    if not isinstance(value, dict):
        return {}
    result = {}
    for key in allowed:
        if key not in value:
            continue
        item = value[key]
        if key == 'detail':
            result[key] = _bounded(item, 300)
        elif key == 'path':
            result[key] = _bounded(item, 512)
        else:
            result[key] = _audit_value(item)
    return result


def _helper_payload_error(result):
    code = result.get('error') if isinstance(result, dict) else None
    return code if code in HELPER_ERRORS else 'internal'


class RestoreRequest(BaseModel):
    model_config = ConfigDict(extra='forbid')
    run_id: UUID
    files: bool = True
    db: bool = True
    confirm: str = Field(min_length=1, max_length=253)


class PreflightRequest(BaseModel):
    model_config = ConfigDict(extra='forbid')
    run_id: UUID
    files: bool = True
    db: bool = True


class RestoreFileRequest(BaseModel):
    model_config = ConfigDict(extra='forbid')
    run_id: UUID
    path: str = Field(min_length=1, max_length=512)
    confirm: str = Field(min_length=1, max_length=253)


class RestoreDbRequest(BaseModel):
    model_config = ConfigDict(extra='forbid')
    run_id: UUID
    database: str = Field(min_length=3, max_length=31, pattern=r'^[a-z][a-z0-9_-]{2,30}$')
    confirm: str = Field(min_length=1, max_length=253)


class PullRequest(BaseModel):
    model_config = ConfigDict(extra='forbid')
    run_id: str = Field(min_length=14, max_length=64,
                        pattern=r'^([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|\d{8}T\d{6}Z)$')


def _set_failed(db, job_id, old_result, payload):
    db.execute("UPDATE jobs SET status='failed',result=%s,updated_at=now() "
               "WHERE id=%s AND result IS NOT DISTINCT FROM %s",
               (json.dumps(payload), job_id, old_result))


def requeue_restart_jobs(db, *, limit=MAX_RESTART_RECOVERIES, logger=log):
    """Requeue idempotent jobs that a restart left terminally failed.

    A job is eligible only when its stored result still carries a restart
    marker, so a second startup (or a queued job the helper is still draining)
    is never requeued twice. Each attempt increments `recovery_count`/`attempts`
    in the job payload; at `limit` the job stays failed with an explicit reason
    instead of looping. Non-idempotent operations are never touched.
    """
    counts = {'requeued': 0, 'exhausted': 0, 'skipped': 0}
    rows = db.execute(
        "SELECT id,operation,status,result FROM jobs "
        "WHERE operation = ANY(%s) AND (result LIKE %s OR result LIKE %s) "
        "ORDER BY created_at, id",
        (list(IDEMPOTENT_JOBS), '%' + RESTART_MARKERS[0] + '%',
         '%' + RESTART_MARKERS[1] + '%')).fetchall()
    for row in rows:
        payload = _payload(row['result'])
        run_id = payload.get('run_id')
        recovered = _recovery_count(payload)
        if not run_id:
            counts['skipped'] += 1
            logger.warning('restart recovery skipped job=%s operation=%s: '
                           'payload has no run_id; run scripts/requeue-verify-jobs.py',
                           row['id'], row['operation'])
            continue
        if recovered >= limit:
            _set_failed(db, row['id'], row['result'], {
                'status': 'failed', 'run_id': run_id,
                'recovery_count': recovered, 'attempts': recovered,
                'error': 'Restart recovery limit (%d) reached; inspect the backup '
                         'run and retry manually' % limit,
            })
            counts['exhausted'] += 1
            logger.error('restart recovery exhausted job=%s run=%s recovery_count=%d',
                         row['id'], run_id, recovered)
            continue
        run = db.execute("SELECT id,status,verified_at FROM backup_runs WHERE id=%s",
                         (run_id,)).fetchone()
        if not run:
            _set_failed(db, row['id'], row['result'], {
                'status': 'failed', 'run_id': run_id,
                'recovery_count': recovered, 'attempts': recovered,
                'error': 'Backup run no longer exists; verification was not requeued',
            })
            counts['skipped'] += 1
            logger.warning('restart recovery skipped job=%s: run=%s is missing',
                           row['id'], run_id)
            continue
        if run['verified_at'] is not None:
            db.execute("UPDATE jobs SET status='succeeded',result=%s,updated_at=now() "
                       "WHERE id=%s AND result IS NOT DISTINCT FROM %s",
                       (json.dumps({'status': 'succeeded', 'run_id': run_id,
                                    'detail': 'already verified; no duplicate verify scheduled',
                                    'recovery_count': recovered, 'attempts': recovered}),
                        row['id'], row['result']))
            counts['skipped'] += 1
            logger.info('restart recovery job=%s run=%s already verified', row['id'], run_id)
            continue
        if run['status'] not in ('succeeded', 'verified'):
            _set_failed(db, row['id'], row['result'], {
                'status': 'failed', 'run_id': run_id,
                'recovery_count': recovered, 'attempts': recovered,
                'error': 'Backup run is %s; only a completed backup can be verified'
                         % run['status'],
            })
            counts['skipped'] += 1
            continue
        duplicate = db.execute(
            "SELECT id FROM jobs WHERE id<>%s AND operation='verify-backup' "
            "AND status IN ('queued','running') AND result LIKE %s LIMIT 1",
            (row['id'], '%' + run_id + '%')).fetchone()
        if duplicate:
            db.execute("UPDATE jobs SET status='succeeded',result=%s,updated_at=now() "
                       "WHERE id=%s AND result IS NOT DISTINCT FROM %s",
                       (json.dumps({'status': 'succeeded', 'run_id': run_id,
                                    'detail': 'deduplicated; verification already queued',
                                    'recovery_count': recovered, 'attempts': recovered}),
                        row['id'], row['result']))
            counts['skipped'] += 1
            logger.info('restart recovery job=%s deduplicated onto job=%s for run=%s',
                        row['id'], duplicate['id'], run_id)
            continue
        attempt = recovered + 1
        new_payload = {
            'run_id': run_id,
            'recovery_count': attempt,
            'attempts': attempt,
            'recovered_from': 'restart',
        }
        cursor = db.execute(
            "UPDATE jobs SET status='queued',result=%s,updated_at=now() "
            "WHERE id=%s AND status=%s AND result IS NOT DISTINCT FROM %s",
            (json.dumps(new_payload), row['id'], row['status'], row['result']))
        if cursor.rowcount:
            counts['requeued'] += 1
            logger.warning('restart recovery requeued job=%s operation=%s run=%s '
                           'recovery_count=%d', row['id'], row['operation'], run_id, attempt)
        else:
            counts['skipped'] += 1
    return counts


def requeue_orphaned_verifies(db, *, limit=MAX_RESTART_RECOVERIES, logger=log):
    """One-off: pair restart-failed verify jobs that lost `run_id` with runs.

    Older builds overwrote the job payload with only the restart error, so the
    run id cannot be recovered from the row. This command maps each such job to
    the oldest unverified, completed run not already targeted by another
    queued/running verify, one run per job, and then requeues through the same
    bounded counter. It never verifies anything itself and never touches a run
    that already has `verified_at`.
    """
    counts = {'requeued': 0, 'exhausted': 0, 'skipped': 0}
    rows = db.execute(
        "SELECT id,status,result FROM jobs WHERE operation='verify-backup' "
        "AND status='failed' AND result LIKE %s ORDER BY created_at, id",
        ('%' + RESTART_MARKERS[0] + '%',)).fetchall()
    jobs = [row for row in rows
            if not _payload(row['result']).get('run_id')
            and _recovery_count(_payload(row['result'])) < limit]
    if not jobs:
        return counts
    targets = db.execute(
        "SELECT id FROM backup_runs WHERE status IN ('succeeded','verified') "
        "AND verified_at IS NULL AND id NOT IN ("
        "  SELECT (result::json->>'run_id')::uuid FROM jobs "
        "  WHERE operation='verify-backup' AND status IN ('queued','running') "
        "  AND result LIKE '%\"run_id\": \"%') "
        "ORDER BY finished_at, id").fetchall()
    for row, target in zip(jobs, targets):
        payload = _payload(row['result'])
        recovered = _recovery_count(payload)
        if recovered >= limit:
            counts['exhausted'] += 1
            continue
        attempt = recovered + 1
        new_payload = {
            'run_id': str(target['id']),
            'recovery_count': attempt,
            'attempts': attempt,
            'recovered_from': 'restart-orphaned-payload',
        }
        cursor = db.execute(
            "UPDATE jobs SET status='queued',result=%s,updated_at=now() "
            "WHERE id=%s AND status='failed' AND result IS NOT DISTINCT FROM %s",
            (json.dumps(new_payload), row['id'], row['result']))
        if cursor.rowcount:
            counts['requeued'] += 1
            logger.warning('orphaned verify requeued job=%s run=%s recovery_count=%d',
                           row['id'], target['id'], attempt)
        else:
            counts['skipped'] += 1
    counts['unmatched'] = max(len(jobs) - len(targets), 0)
    return counts


MAX_EXCLUDE_PATTERNS = 50
MAX_COMMENT = 200
STORAGE = Literal['local', 'remote', 'both']


def validate_exclude_patterns(values):
    """Same rules as the root helper: bounded, relative globs, no option injection."""
    out = []
    for raw in values or []:
        if not isinstance(raw, str):
            raise HTTPException(422, 'Hariç tutma kalıpları metin olmalı.')
        value = raw.strip()
        if not value or len(value) > 200:
            raise HTTPException(422, 'Hariç tutma kalıbı 1–200 karakter olmalı.')
        if any(ord(char) < 32 or ord(char) == 127 for char in value) or '\\' in value:
            raise HTTPException(422, 'Hariç tutma kalıbında kontrol karakteri veya ters bölü olamaz.')
        if value.startswith('-') or value.startswith('/'):
            raise HTTPException(422, 'Hariç tutma kalıbı - veya / ile başlayamaz.')
        if '..' in value.split('/'):
            raise HTTPException(422, 'Hariç tutma kalıbında .. olamaz.')
        if value not in out:
            out.append(value)
    if len(out) > MAX_EXCLUDE_PATTERNS:
        raise HTTPException(422, 'En fazla %d hariç tutma kalıbı girilebilir.' % MAX_EXCLUDE_PATTERNS)
    return out


def validate_comment(value):
    value = (value or '').strip()
    if len(value) > MAX_COMMENT or any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise HTTPException(422, 'Açıklama en fazla 200 karakter olmalı ve kontrol karakteri içermemeli.')
    return value


class ContentModel(BaseModel):
    """Yapılandırma, Posta mesajları, Kullanıcı dosyaları, Veritabanları."""
    model_config = ConfigDict(extra='forbid')
    config: bool = True
    mail: bool = True
    sites: bool = True
    databases: bool = True


def content_dict(content):
    value = (content or ContentModel()).model_dump()
    if not any(value.values()):
        raise HTTPException(422, 'En az bir içerik türü seçin.')
    return value


class RunRequest(BaseModel):
    model_config = ConfigDict(extra='forbid')
    request_id: UUID | None = None
    content: ContentModel | None = None
    type: Literal['full', 'incremental'] = 'full'
    comment: str = Field('', max_length=MAX_COMMENT)
    exclude_logs: bool = False
    exclude_patterns: list[str] = Field(default_factory=list, max_length=200)
    storage: STORAGE | None = None


class ScheduleRequest(BaseModel):
    model_config = ConfigDict(extra='forbid')
    enabled: bool = True
    frequency: Literal['daily', 'weekly', 'monthly'] = 'daily'
    time: str = Field('03:40', pattern=r'^([01][0-9]|2[0-3]):[0-5][0-9]$')
    weekday: int = Field(7, ge=1, le=7)
    monthday: int = Field(1, ge=1, le=28)
    incremental: bool = False
    full_every: Literal['weekly', 'monthly'] = 'weekly'
    content: ContentModel | None = None
    exclude_logs: bool = False
    exclude_patterns: list[str] = Field(default_factory=list, max_length=200)
    storage: STORAGE | None = None
    max_full_backups: int | None = Field(None, ge=1, le=100)


class SettingsRequest(BaseModel):
    model_config = ConfigDict(extra='forbid')
    compression: Literal['none', 'fastest', 'fast', 'normal', 'max'] = 'fast'
    low_priority: bool = False
    keep_local_on_remote_failure: bool = True
    min_free_mb: int = Field(2048, ge=0, le=10 * 1024 * 1024)


class RetentionPolicy(BaseModel):
    model_config = ConfigDict(extra='forbid')
    mode: Literal['count', 'gfs'] = 'gfs'
    daily: int = Field(7, ge=0, le=3650)
    weekly: int = Field(4, ge=0, le=520)
    monthly: int = Field(3, ge=0, le=120)
    max_full: int | None = Field(None, ge=1, le=100)

    @model_validator(mode='after')
    def count_needs_number(self):
        if self.mode == 'count' and not self.max_full:
            raise ValueError('max_full is required when mode is count')
        if self.mode == 'gfs' and self.daily + self.weekly + self.monthly == 0:
            raise ValueError('keep at least one daily, weekly or monthly backup')
        return self


class RetentionRequest(BaseModel):
    model_config = ConfigDict(extra='forbid')
    local: RetentionPolicy
    remote: RetentionPolicy
    max_local_gb: int | None = Field(None, ge=0, le=100000)


class DeleteRequest(BaseModel):
    model_config = ConfigDict(extra='forbid')
    run_ids: list[UUID] = Field(min_length=1, max_length=200)
    include_dependents: bool = False


class RunRestoreRequest(BaseModel):
    model_config = ConfigDict(extra='forbid')
    scope: Literal['all', 'subscription', 'site', 'database', 'mail']
    target: str | None = Field(None, max_length=253)
    files: bool = True
    db: bool = True
    confirm: str = Field(min_length=1, max_length=253)


SCHEDULE_FIELDS = ('enabled', 'frequency', 'time', 'timezone', 'weekday', 'monthday',
                   'incremental', 'full_every', 'content', 'exclude_logs',
                   'exclude_patterns', 'storage', 'max_full_backups')
SETTINGS_FIELDS = ('compression', 'low_priority', 'keep_local_on_remote_failure', 'min_free_mb')
LEGACY_SCHEDULE = {'enabled': True, 'frequency': 'daily', 'time': '%02d:%02d' % SCHEDULE_UTC,
                   'timezone': 'UTC', 'daily_at': '%02d:%02d' % SCHEDULE_UTC}


def trigger_default():
    """Ask systemd to start the reviewed oneshot unit; never run the engine here."""
    result = subprocess.run(
        ['/usr/bin/sudo', '-n', '/usr/bin/systemctl', '--no-block', 'start',
         'cloudpanel-backup.service'],
        capture_output=True, timeout=30, check=False,
        env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8'})
    if result.returncode:
        raise RuntimeError('backup unit could not be started')


def _as_utc(value):
    if value is None:
        return None
    if isinstance(value, datetime.datetime):
        return value if value.tzinfo else value.replace(tzinfo=datetime.timezone.utc)
    try:
        parsed = datetime.datetime.fromisoformat(str(value).replace('Z', '+00:00'))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=datetime.timezone.utc)


def freshness(runs, *, now=None, stale_hours=STALE_HOURS):
    """Data the monitoring API reads; also embedded in GET /admin/backups.

    `runs` items need `status` and `finished_at`; extra fields are ignored.
    """
    now = now or datetime.datetime.now(datetime.timezone.utc)
    successes = []
    for row in runs or []:
        finished = _as_utc(row.get('finished_at'))
        if row.get('status') in ('succeeded', 'verified') and finished:
            successes.append(finished)
    last = max(successes) if successes else None
    age = int((now - last).total_seconds()) if last else None
    last_row = None
    for row in runs or []:
        if row.get('status') in ('succeeded', 'verified', 'failed'):
            last_row = row
            break
    return {
        'last_success_at': last.isoformat().replace('+00:00', 'Z') if last else None,
        'age_seconds': age,
        'stale': age is None or age > int(stale_hours) * 3600,
        'stale_hours': int(stale_hours),
        'last_status': (last_row or {}).get('status'),
        'last_error_code': (last_row or {}).get('error_code'),
        'checked_at': now.isoformat().replace('+00:00', 'Z'),
    }


def _next_run(now=None, schedule=None):
    """Next start of the backup timer (its random delay is not included)."""
    now = now or datetime.datetime.now(datetime.timezone.utc)
    schedule = schedule or LEGACY_SCHEDULE
    if schedule.get('enabled') is False:
        return None
    try:
        zone = ZoneInfo(str(schedule.get('timezone') or 'UTC'))
        hour, minute = (int(part) for part in str(
            schedule.get('time') or schedule.get('daily_at')).split(':'))
        local = now.astimezone(zone)
        frequency = schedule.get('frequency') or 'daily'
        for offset in range(0, 63):
            day = local.date() + datetime.timedelta(days=offset)
            if frequency == 'weekly' and day.isoweekday() != int(schedule.get('weekday') or 7):
                continue
            if frequency == 'monthly' and day.day != int(schedule.get('monthday') or 1):
                continue
            candidate = datetime.datetime.combine(
                day, datetime.time(hour, minute), tzinfo=zone).astimezone(datetime.timezone.utc)
            if candidate > now:
                return candidate.isoformat().replace('+00:00', 'Z')
    except (ValueError, TypeError, KeyError):
        pass
    return None


def _disk_free():
    for root in ('/var/backups/cloudpanel', '/'):
        try:
            return shutil.disk_usage(root).free
        except OSError:
            continue
    return 0


def install_backups(app, connect, authenticate, executor, trigger=None,
                    disk_free=None, clock=None, repo=None, restore_runner=None,
                    remote_runner=None, artifact_preparer=None, audit=None,
                    download_root=None, audit_path=AUDIT_PATH, encryption_runner=None,
                    config_runner=None, delete_runner=None, site_artifact_preparer=None):
    """Register routes; return the lifespan recovery hook.

    `trigger`, `disk_free`, `repo`, the helper callables and `audit` are
    injected by tests. Production defaults never read a backup file in this
    process: restore/download/remote work is delegated to the root helper.
    """
    trigger = trigger or trigger_default
    disk_free = disk_free or _disk_free
    clock = clock or (lambda: datetime.datetime.now(datetime.timezone.utc))
    repo = repo or BackupRepo(connect)
    restore_runner = restore_runner or (lambda operation, payload:
                                        invoke_backup_verb(operation, payload))
    remote_lister = ((lambda prefix: remote_runner({'prefix': prefix}))
                     if remote_runner is not None else
                     (lambda prefix: invoke_backup_verb('remote-list', {'prefix': prefix}, timeout=120)))
    remote_puller = (remote_runner if remote_runner is not None else
                     (lambda payload: invoke_backup_verb('remote-pull', payload)))
    artifact_preparer = artifact_preparer or (lambda payload:
                                              invoke_backup_verb('artifact-copy', payload))
    site_artifact_preparer = site_artifact_preparer or (
        lambda payload: invoke_backup_verb('site-artifact-copy', payload, timeout=3600))
    download_root = os.path.realpath(str(download_root or DOWNLOAD_ROOT))
    encryption_runner = encryption_runner or invoke_encryption_verb
    config_runner = config_runner or (lambda verb, payload:
                                      invoke_backup_verb(verb, payload, timeout=120))
    delete_runner = delete_runner or (lambda payload:
                                      invoke_backup_verb('delete-runs', payload, timeout=1800))

    config_cache = {'at': None, 'value': None}

    def cached_backup_config():
        """For the polled run list: the helper call costs ~150 ms of CPU.
        The settings page and every change read through and refresh it."""
        if config_cache['at'] is not None and time.monotonic() - config_cache['at'] < CONFIG_CACHE_SECONDS:
            return config_cache['value']
        return backup_config()

    def backup_config():
        value = read_backup_config()
        # An unreadable config is never remembered.
        config_cache.update(at=time.monotonic() if value is not None else None, value=value)
        return value

    def read_backup_config():
        """Schedule + settings from the root helper (None when unavailable)."""
        try:
            report = config_runner('config-get', {})
        except Exception:
            return None
        if not isinstance(report, dict) or report.get('status') != 'ok':
            return None
        schedule = report.get('schedule') if isinstance(report.get('schedule'), dict) else {}
        settings = report.get('settings') if isinstance(report.get('settings'), dict) else {}
        encryption = report.get('encryption') if isinstance(report.get('encryption'), dict) else {}
        return {
            'schedule': {key: schedule.get(key) for key in SCHEDULE_FIELDS if key in schedule},
            'settings': {key: settings.get(key) for key in SETTINGS_FIELDS if key in settings},
            'remote_configured': bool(report.get('remote_configured')),
            'target': _bounded(report.get('target'), 40),
            'oncalendar': _bounded(report.get('oncalendar'), 80),
            'encryption': {'enabled': bool(encryption.get('enabled')),
                           'key_present': bool(encryption.get('key_present'))},
        }

    def record(event, user, **fields):
        if callable(audit):
            try:
                audit(_audit_value({'event': event, 'actor': (user or {}).get('id'),
                                    'role': (user or {}).get('role'), **fields}))
            except Exception:
                pass
            return
        write_audit(event, user, path=audit_path, **fields)

    def superadmin(user):
        if user.get('role') != 'superadmin':
            raise HTTPException(403, 'Superadmin required')

    def mutable(user):
        superadmin(user)
        if user.get('legacy'):
            raise HTTPException(403, 'A user session is required')

    def visible_site(user, site):
        if user.get('role') == 'superadmin':
            return True
        if user.get('role') == 'customer':
            return site.get('owner_id') == user.get('id')
        return site.get('owner_reseller_id') == user.get('id')

    def site_row(site_id):
        if not SITE_ID_RE.match(str(site_id or '')):
            raise HTTPException(404, 'Site not found')
        row = repo.site(str(site_id))
        if not row:
            raise HTTPException(404, 'Site not found')
        return row

    def site_visible(user, site_id):
        site = site_row(site_id)
        if not visible_site(user, site):
            raise HTTPException(404, 'Site not found')
        return site

    def operator(user):
        if user.get('legacy'):
            raise HTTPException(403, 'A user session is required')
        if user.get('role') not in ('superadmin', 'reseller'):
            raise HTTPException(403, 'Reseller or superadmin required')

    def site_suspended(site):
        return (site.get('subscription_status') == 'suspended'
                or bool(site.get('domain_suspended')))

    def customer_allowed(user, site):
        """Self-service gate for an owning customer (visibility already checked)."""
        if site_suspended(site):
            raise HTTPException(403, 'Abonelik veya site askıda olduğu için yedek işlemleri kapalı.')
        if site.get('state') in ('deleting', 'pending', 'provisioning'):
            raise HTTPException(409, 'Site şu an hazır değil; yedek işlemleri kullanılamıyor.')

    def site_self_service(user, site_id):
        """Restore/download/backup-now gate: operators as before (reseller only
        for their own customers), plus a customer on a site they own. Legacy
        tokens stay excluded."""
        if user.get('legacy'):
            raise HTTPException(403, 'A user session is required')
        if user.get('role') not in ('superadmin', 'reseller', 'customer'):
            raise HTTPException(403, 'Reseller or superadmin required')
        site = site_visible(user, site_id)
        if user.get('role') == 'customer':
            customer_allowed(user, site)
        return site

    def can_self_service(user, site):
        if user.get('legacy') or user.get('role') not in ('superadmin', 'reseller', 'customer'):
            return False
        if not visible_site(user, site):
            return False
        if user.get('role') == 'customer':
            return not site_suspended(site) and site.get('state') not in (
                'deleting', 'pending', 'provisioning')
        return True

    def run_or_404(run_id):
        try:
            identifier = str(UUID(str(run_id)))
        except (ValueError, AttributeError, TypeError):
            raise HTTPException(404, 'Backup run not found') from None
        row = repo.run(identifier)
        if not row:
            raise HTTPException(404, 'Backup run not found')
        return row

    def restoreable(run):
        return run.get('status') in COMPLETED and not run.get('pruned_at') and bool(run.get('snapshot'))

    def check_run(run):
        if not restoreable(run):
            raise HTTPException(409, 'This backup run cannot be restored')

    def helper_failure(result):
        code = _helper_payload_error(result)
        raise HTTPException(HELPER_HTTP.get(code, 502), HELPER_ERRORS[code])

    def submit_job(job_id, operation, payload, runner):
        def work():
            try:
                result = runner(operation, payload)
            except Exception:
                result = {'status': 'failed', 'error': 'internal'}
            status = 'succeeded' if result.get('status') in ('ok', 'restored', 'pulled') else 'failed'
            if status == 'failed':
                result = _safe_result(result)
                result.setdefault('error', _helper_payload_error(result))
            else:
                result = _safe_result(result)
            try:
                repo.update_job(job_id, result, status)
            except Exception:
                return
        try:
            executor.submit(work)
        except Exception:
            try:
                repo.update_job(job_id, {'status': 'failed', 'error': 'internal'}, 'failed')
            except Exception:
                pass

    def validate_relative_path(value):
        if not isinstance(value, str) or not value or len(value) > 512:
            raise HTTPException(422, 'Invalid path')
        if value.startswith('/') or '\\' in value or '\x00' in value:
            raise HTTPException(422, 'Path must be relative')
        if any(ord(char) < 32 for char in value):
            raise HTTPException(422, 'Invalid path')
        if any(part in ('', '.', '..') for part in value.split('/')):
            raise HTTPException(422, 'Path may not contain ., .. or empty components')
        return value

    def site_runs_payload(site, user, limit=50):
        rows = repo.site_runs(str(site['id']), limit)
        grouped = {}
        for row in rows:
            identifier = str(row['id'])
            record = grouped.setdefault(identifier, {
                'id': identifier, 'status': row['status'], 'snapshot': row['snapshot'],
                'started_at': row['started_at'], 'finished_at': row['finished_at'],
                'bytes': (row['run_bytes'] if user.get('role') == 'superadmin' else 0),
                'verified_at': row['verified_at'],
                'pruned_at': row['pruned_at'], 'restoreable': False,
                'trigger': row.get('trigger') or 'schedule',
                'backup_type': row.get('backup_type') or 'full',
                'storage': row.get('storage') or 'local',
                'artifacts': [], 'files': 0, 'site_bytes': 0,
            })
            record['artifacts'].append({'name': row['artifact'], 'files': row['files'],
                                        'bytes': row['bytes'], 'truncated': row['truncated']})
            record['files'] += int(row['files'] or 0)
            record['site_bytes'] += int(row['bytes'] or 0)
            record['truncated'] = bool(record.get('truncated') or row['truncated'])
        databases = [dict(row) for row in repo.site_databases(str(site['id']))]
        owned = {row['name'] for row in databases}
        allowed = can_self_service(user, site)
        runs = []
        for record in grouped.values():
            record['restoreable'] = (record['status'] in COMPLETED
                                     and not record['pruned_at'] and bool(record['snapshot']))
            record['customer'] = record['trigger'] == 'customer'
            record['incremental'] = record['backup_type'] == 'incremental'
            record['remote_only'] = record['storage'] == 'remote'
            names = [item['name'] for item in record['artifacts']]
            local = allowed and record['restoreable'] and not record['remote_only']
            record['download'] = {
                'files': bool(local and not record['incremental']
                              and any(own_files_artifact(name) for name in names)),
                'databases': sorted(name[len('mariadb-'):-len('.sql.zst')] for name in names
                                    if local and name.startswith('mariadb-')
                                    and name.endswith('.sql.zst')
                                    and name[len('mariadb-'):-len('.sql.zst')] in owned),
            }
            runs.append(record)
        active = repo.active_restore(str(site['id']))
        self_service = None
        if allowed:
            stats = repo.customer_backups(str(site['id']))
            self_service = {'limit': CUSTOMER_DAILY_LIMIT, 'keep': CUSTOMER_KEEP,
                            'used': stats['used'],
                            'remaining': max(CUSTOMER_DAILY_LIMIT - stats['used'], 0),
                            'active': bool(stats['active']), 'failed': stats.get('failed')}
        return {
            'site': {key: site.get(key) for key in ('id', 'domain', 'kind', 'state')},
            'runs': runs,
            'databases': databases,
            'can_restore': allowed,
            'can_download': allowed,
            'suspended': site_suspended(site),
            'self_service': self_service,
            'active_restore': dict(active) if active else None,
            'history': repo.recent_restores(str(site['id']), 10),
        }

    def own_files_artifact(name):
        """A per-site files unit (never the shared generation-1 sites.tar.zst
        or sites-other.tar.zst)."""
        name = str(name or '')
        return name.startswith('site-') and name.endswith('.tar.zst') and bool(ARTIFACT_RE.match(name))

    def parse_run_id(value):
        try:
            return str(UUID(str(value)))
        except (ValueError, AttributeError, TypeError):
            raise HTTPException(404, 'Backup run not found') from None

    def run_row(db, run_id):
        return db.execute('SELECT * FROM backup_runs WHERE id=%s', (run_id,)).fetchone()

    def active(db, run_id=None):
        if run_id:
            return db.execute('SELECT id,status FROM backup_runs WHERE id=%s AND ' + ACTIVE,
                              (run_id,)).fetchone()
        return db.execute('SELECT id,status FROM backup_runs WHERE ' + ACTIVE + ' LIMIT 1').fetchone()

    @app.get('/admin/backups')
    def backups(limit: int = Query(DEFAULT_LIMIT, ge=1, le=MAX_LIMIT),
                user=Depends(authenticate)):
        superadmin(user)
        with connect() as db:
            rows = db.execute(
                'SELECT id,status,trigger,target,snapshot,started_at,finished_at,'
                'duration_ms,bytes,raw_bytes,artifact_count,retention_class,pinned,'
                'pruned_at,verified_at,verify_detail,error_code,error_detail,actor_id,'
                'backup_type,chain_id,parent_snapshot,comment,storage,warnings,content '
                'FROM backup_runs ORDER BY started_at DESC LIMIT %s', (limit,)).fetchall()
            totals = db.execute(
                "SELECT count(*) AS count,coalesce(sum(bytes),0) AS bytes FROM backup_runs "
                "WHERE status IN ('succeeded','verified') AND pruned_at IS NULL").fetchone()
            classes = {row['retention_class']: 0 for row in rows if row['retention_class']}
            counts = {}
            if rows:
                try:
                    counts = {str(item['run_id']): int(item['sites'] or 0) for item in db.execute(
                        'SELECT run_id,count(DISTINCT site_id) AS sites '
                        'FROM backup_site_coverage WHERE run_id = ANY(%s) GROUP BY run_id',
                        ([row['id'] for row in rows],)).fetchall()}
                except Exception:
                    counts = {}
        runs = []
        for row in rows:
            item = dict(row, id=str(row['id']), site_count=counts.get(str(row['id']), 0))
            item['warnings'] = _payload_list(item.get('warnings'))
            item['content'] = _json_object(item.get('content')) if item.get('content') else None
            item['backup_type'] = item.get('backup_type') or 'full'
            item['storage'] = item.get('storage') or 'local'
            runs.append(item)
        current = clock()
        config = cached_backup_config()
        schedule = (config or {}).get('schedule') or dict(LEGACY_SCHEDULE)
        return {
            'runs': runs,
            'backup_freshness': freshness(runs, now=current),
            'status': freshness(runs, now=current),
            'disk_free_bytes': int(disk_free() or 0),
            'target': (config or {}).get('target') or 'local',
            'remote_configured': bool((config or {}).get('remote_configured')),
            'schedule': schedule,
            'next_run': _next_run(current, (config or {}).get('schedule')),
            'oncalendar': (config or {}).get('oncalendar'),
            'retention': {'classes': classes},
            'totals': {'count': int((totals or {}).get('count') or 0),
                       'bytes': int((totals or {}).get('bytes') or 0)},
        }

    @app.get('/admin/backups/config')
    def backups_config(user=Depends(authenticate)):
        superadmin(user)
        config = backup_config()
        if config is None:
            raise HTTPException(503, 'Yedekleme ayarları okunamadı.')
        return config

    def apply_config(user, payload, event):
        config_cache.update(at=None, value=None)
        report = config_runner('config-set', payload)
        if not isinstance(report, dict) or report.get('status') != 'ok':
            code = _helper_payload_error(report)
            if code == 'invalid_input':
                detail = str((report or {}).get('detail') or '')
                if 'remote' in detail:
                    raise HTTPException(422, 'Uzak depolama seçmek için önce uzak yedek hedefi tanımlanmalı.')
                raise HTTPException(422, 'Ayar geçersiz.')
            if code == 'busy':
                raise HTTPException(409, 'Ayarlar şu an başka bir işlem tarafından değiştiriliyor.')
            raise HTTPException(502, 'Ayar uygulanamadı.')
        record(event, user, **{key: value for key, value in payload.items()
                               if key in ('schedule', 'settings', 'retention')})
        return backup_config() or {}

    @app.put('/admin/backups/schedule')
    def backups_schedule(body: ScheduleRequest, user=Depends(authenticate)):
        mutable(user)
        schedule = body.model_dump()
        schedule['content'] = content_dict(body.content)
        schedule['exclude_patterns'] = validate_exclude_patterns(body.exclude_patterns)
        schedule['timezone'] = 'Europe/Istanbul'
        return apply_config(user, {'schedule': schedule}, 'backup.schedule')

    @app.put('/admin/backups/settings')
    def backups_settings(body: SettingsRequest, user=Depends(authenticate)):
        mutable(user)
        return apply_config(user, {'settings': body.model_dump()}, 'backup.settings')

    @app.put('/admin/backups/retention')
    def backups_retention(body: RetentionRequest, user=Depends(authenticate)):
        mutable(user)
        payload = body.model_dump()
        for policy in (payload['local'], payload['remote']):
            if policy['mode'] == 'gfs':
                policy.pop('max_full', None)
        return apply_config(user, {'retention': payload}, 'backup.retention')

    def chain_dependents(db, rows):
        """Kept runs that a deletion would orphan (later members of the same chain)."""
        dependents = {}
        for row in rows:
            if not row.get('chain_id') or not row.get('snapshot'):
                continue
            for item in db.execute(
                    "SELECT id,snapshot,started_at,comment,backup_type FROM backup_runs "
                    "WHERE chain_id=%s AND snapshot > %s AND pruned_at IS NULL "
                    "AND status IN ('succeeded','verified') ORDER BY snapshot",
                    (row['chain_id'], row['snapshot'])).fetchall():
                dependents[str(item['id'])] = dict(item, id=str(item['id']))
        return dependents

    @app.get('/admin/backups/{run_id}/dependents')
    def backup_dependents(run_id: str, user=Depends(authenticate)):
        superadmin(user)
        identifier = parse_run_id(run_id)
        with connect() as db:
            row = run_row(db, identifier)
            if not row:
                raise HTTPException(404, 'Backup run not found')
            found = chain_dependents(db, [row])
        return {'id': identifier, 'dependents': list(found.values())}

    @app.post('/admin/backups/delete')
    def backups_delete(body: DeleteRequest, user=Depends(authenticate)):
        mutable(user)
        identifiers = sorted({str(item) for item in body.run_ids})
        with connect() as db:
            rows = [run_row(db, identifier) for identifier in identifiers]
            if any(row is None for row in rows):
                raise HTTPException(404, 'Backup run not found')
            if any(row['status'] in ('queued', 'running') for row in rows):
                raise HTTPException(409, 'Sürmekte olan bir yedek silinemez.')
            dependents = chain_dependents(db, rows)
        for identifier in identifiers:
            dependents.pop(identifier, None)
        if dependents and not body.include_dependents:
            raise HTTPException(409, {
                'message': 'Bu yedeklere bağlı artımlı yedekler var; önce onları silin '
                           'ya da onlarla birlikte silin.',
                'dependents': [{'id': item['id'], 'snapshot': item['snapshot'],
                                'started_at': item['started_at'],
                                'comment': item.get('comment')} for item in dependents.values()]})
        snapshots = sorted({row['snapshot'] for row in rows if row.get('snapshot')})
        deleted = []
        if snapshots:
            result = delete_runner({'snapshots': snapshots,
                                    'include_dependents': body.include_dependents})
            if result.get('status') != 'ok':
                code = _helper_payload_error(result)
                if code == 'has_dependents':
                    raise HTTPException(409, {
                        'message': 'Bu yedeklere bağlı artımlı yedekler var.',
                        'dependents': [{'snapshot': item}
                                       for item in result.get('dependents') or []]})
                raise HTTPException(HELPER_HTTP.get(code, 502), HELPER_ERRORS[code])
            deleted = [item for item in result.get('deleted') or []
                       if isinstance(item, str) and SNAPSHOT_RE.match(item)]
        with connect() as db:
            # Runs without a snapshot (failed before commit) only exist as rows.
            for row in rows:
                if not row.get('snapshot') and row['status'] not in ('queued', 'running'):
                    db.execute("UPDATE backup_runs SET status='pruned',pruned_at=now(),"
                               "verify_detail='deleted by superadmin' WHERE id=%s", (row['id'],))
        record('backup.delete', user, run_ids=identifiers, snapshots=deleted,
               include_dependents=body.include_dependents)
        return {'deleted': deleted, 'count': len(identifiers)}

    @app.get('/admin/backups/encryption')
    def encryption_status(user=Depends(authenticate)):
        superadmin(user)
        report = encryption_runner('encryption-status', {})
        if report.get('status') != 'ok':
            raise HTTPException(*encryption_error(report))
        return {key: report.get(key) for key in ENCRYPTION_FIELDS if key != 'changed'}

    @app.put('/admin/backups/encryption')
    def encryption_update(body: EncryptionRequest, user=Depends(authenticate)):
        mutable(user)
        if body.passphrase is not None and body.passphrase != body.passphrase_confirm:
            raise HTTPException(422, 'Parolalar eşleşmiyor.')
        if not body.enabled and body.passphrase is not None:
            raise HTTPException(422, 'Şifreleme kapatılırken parola gönderilmez.')
        payload = {'enabled': body.enabled}
        if body.passphrase is not None:
            payload['passphrase'] = body.passphrase
        report = encryption_runner('encryption-set', payload)
        if report.get('status') != 'ok':
            raise HTTPException(*encryption_error(report))
        # Never the passphrase: only what changed and the resulting key id.
        record('backup.encryption', user, enabled=body.enabled,
               new_passphrase=body.passphrase is not None, key_id=report.get('key_id'))
        return {key: report.get(key) for key in ENCRYPTION_FIELDS}

    @app.post('/admin/backups/run', status_code=202)
    def start_run(body: RunRequest | None = None, user=Depends(authenticate)):
        mutable(user)
        body = body or RunRequest()
        requested = str(body.request_id) if body.request_id else None
        run_id = requested or str(uuid4())
        # Yedekle: the helper re-validates these options before using them.
        options = {'content': content_dict(body.content), 'type': body.type,
                   'comment': validate_comment(body.comment),
                   'exclude_logs': body.exclude_logs,
                   'exclude_patterns': validate_exclude_patterns(body.exclude_patterns),
                   'storage': body.storage}
        try:
            prior = _repo_queue_manual_run(connect, run_id, user['id'], options, requested)
        except UniqueViolation:
            raise HTTPException(409, 'A backup run is already queued or running') from None
        if prior:
            if prior['actor_id'] != user['id']:
                raise HTTPException(409, 'Request ID is already in use')
            return {'id': str(prior['id']), 'status': prior['status'], 'replayed': True}
        try:
            trigger()
        except Exception:
            with connect() as db:
                db.execute("UPDATE backup_runs SET status='failed',finished_at=now(),"
                           "error_code='interrupted',error_detail=%s WHERE id=%s",
                           ('Backup unit could not be started', run_id))
                db.execute("UPDATE jobs SET status='failed',result=%s,updated_at=now() WHERE id=%s",
                           (json.dumps({'status': 'failed', 'error': 'Backup unit could not be started'}), run_id))
            raise HTTPException(503, 'Backup unit could not be started') from None
        record('backup.run', user, run_id=run_id, type=body.type, storage=body.storage,
               content=options['content'])
        return {'id': run_id, 'status': 'queued', 'type': body.type}

    @app.get('/admin/backups/remote')
    def backups_remote(prefix: str = Query('runs', max_length=64),
                       user=Depends(authenticate)):
        superadmin(user)
        if prefix and not REMOTE_PREFIX_RE.match(prefix):
            raise HTTPException(422, 'Invalid remote prefix')
        result = remote_lister(prefix)
        if result.get('status') != 'ok':
            helper_failure(result)
        runs = []
        for row in (result.get('runs') or [])[:200]:
            if not isinstance(row, dict) or not SNAPSHOT_RE.match(str(row.get('snapshot') or '')):
                continue
            artifacts = []
            for item in (row.get('artifacts') or [])[:500]:
                if isinstance(item, dict) and ARTIFACT_RE.match(str(item.get('name') or '')):
                    artifacts.append({'name': item.get('name'),
                                      'bytes': int(item.get('bytes') or 0),
                                      'mtime': _bounded(item.get('mtime'), 40)})
            runs.append({'snapshot': row.get('snapshot'),
                         'bytes': int(row.get('bytes') or 0),
                         'complete': bool(row.get('complete')),
                         'artifact_count': len(artifacts),
                         'artifacts': artifacts})
        return {'configured': bool(result.get('configured')),
                'target': _bounded(result.get('target'), 40),
                'runs': runs, 'truncated': bool(result.get('truncated'))}

    @app.get('/admin/backups/restores')
    def all_restores(limit: int = Query(30, ge=1, le=MAX_LIMIT),
                     user=Depends(authenticate)):
        superadmin(user)
        return {'jobs': repo.recent_restores(None, limit)}

    @app.get('/admin/backups/{run_id}')
    def backup(run_id: str, user=Depends(authenticate)):
        superadmin(user)
        identifier = parse_run_id(run_id)
        with connect() as db:
            row = run_row(db, identifier)
            if not row:
                raise HTTPException(404, 'Backup run not found')
            artifacts = db.execute(
                'SELECT name,kind,source,bytes,raw_bytes,sha256,compression,encryption,verified '
                'FROM backup_artifacts WHERE run_id=%s ORDER BY name', (identifier,)).fetchall()
        result = dict(row, id=str(row['id']))
        normalised = []
        for item in artifacts:
            entry = dict(item)
            entry['encryption'] = cipher_of(item.get('encryption'))
            normalised.append(entry)
        result['artifacts'] = normalised
        return result

    @app.post('/admin/backups/{run_id}/verify', status_code=202)
    def verify(run_id: str, user=Depends(authenticate)):
        mutable(user)
        identifier = parse_run_id(run_id)
        with connect() as db:
            serialize(db)
            row = run_row(db, identifier)
            if not row:
                raise HTTPException(404, 'Backup run not found')
            if row['status'] in ('queued', 'running'):
                raise HTTPException(409, 'Wait for the backup run to finish')
            if row['status'] in ('failed', 'pruned'):
                raise HTTPException(409, 'Only a completed backup can be verified')
            pending = db.execute(
                "SELECT id FROM jobs WHERE operation='verify-backup' AND "
                "status IN ('queued','running') AND result LIKE %s",
                ('%"run_id": "' + identifier + '"%',)).fetchone()
            if pending:
                raise HTTPException(409, 'A verification is already queued')
            job_id = str(uuid4())
            db.execute("INSERT INTO jobs(id,operation,status,actor_id,result) "
                       "VALUES(%s,'verify-backup','queued',%s,%s)",
                       (job_id, user['id'], json.dumps({'run_id': identifier})))
        # The 2-minute cloudpanel-backup-verify-queue timer drains the queue.
        # Starting cloudpanel-backup.service here would take a full backup.
        return {'id': job_id, 'run_id': identifier, 'status': 'queued'}

    @app.get('/admin/backups/{run_id}/contents')
    def backup_contents(run_id: str, user=Depends(authenticate)):
        """What a run can restore: sites, subscriptions, databases, mail domains."""
        superadmin(user)
        run = run_or_404(run_id)
        identifier = str(run['id'])
        site_ids = sorted({str(row['site_id']) for row in repo.coverage(identifier)})
        sites, subscriptions = [], {}
        for site_id in site_ids[:2000]:
            row = repo.site(site_id)
            if not row:
                continue
            item = {'id': str(row['id']), 'domain': row.get('domain'),
                    'subscription_id': str(row['subscription_id']) if row.get('subscription_id') else None}
            sites.append(item)
            if item['subscription_id']:
                subscriptions.setdefault(item['subscription_id'], []).append(item['domain'] or item['id'])
        databases, mail = [], []
        for artifact in repo.artifacts(identifier):
            name = str(artifact.get('name') or '')
            if name.startswith('mariadb-') and name.endswith('.sql.zst') and name != 'mariadb-grants.sql.zst':
                databases.append(name[len('mariadb-'):-len('.sql.zst')])
            source = str(artifact.get('source') or '')
            if name.startswith('mail-') and source.startswith('var/vmail/'):
                domain = source[len('var/vmail/'):]
                if re.fullmatch(r'[a-z0-9.-]{1,253}', domain):
                    mail.append(domain)
        return {'id': identifier, 'snapshot': run.get('snapshot'), 'restoreable': restoreable(run),
                'sites': sorted(sites, key=lambda item: str(item['domain'] or '')),
                'subscriptions': [{'id': key, 'label': ', '.join(sorted(value))[:200]}
                                  for key, value in sorted(subscriptions.items(),
                                                           key=lambda pair: sorted(pair[1])[0])],
                'databases': sorted(databases), 'mail': sorted(mail)}

    @app.post('/admin/backups/{run_id}/restore', status_code=202)
    def backup_restore_run(run_id: str, body: RunRestoreRequest, user=Depends(authenticate)):
        """Geri yükle: everything, one subscription, site, database or mail domain."""
        mutable(user)
        run = run_or_404(run_id)
        check_run(run)
        identifier = str(run['id'])
        target = (body.target or '').strip() or None
        if body.scope != 'all' and not target:
            raise HTTPException(422, 'Geri yüklenecek öğeyi seçin.')
        if body.scope in ('site', 'subscription'):
            try:
                target = str(UUID(target)) if body.scope == 'subscription' else target
            except ValueError:
                raise HTTPException(422, 'Geçersiz abonelik.') from None
            if body.scope == 'site':
                site = site_row(target)
                if body.confirm != site.get('domain'):
                    raise HTTPException(422, 'Onay, sitenin alan adıyla aynı olmalı.')
        elif body.scope in ('database', 'mail'):
            if body.confirm != target:
                raise HTTPException(422, 'Onay, seçilen öğenin adıyla aynı olmalı.')
        elif body.confirm != run.get('snapshot'):
            raise HTTPException(422, 'Onay için yedek kimliğini yazın.')
        if not body.files and not body.db and body.scope in ('all', 'subscription', 'site'):
            raise HTTPException(422, 'Dosyalar, veritabanları ya da ikisini seçin.')
        job_id = str(uuid4())
        payload = {'status': 'queued', 'run_id': identifier, 'scope': body.scope,
                   'target': target, 'phases': []}
        if not repo.admit_run_restore(job_id, user['id'], payload):
            raise HTTPException(409, 'Başka bir geri yükleme sürüyor.')
        submit_job(job_id, RUN_RESTORE_OPERATION, {
            'job_id': job_id, 'run_id': identifier, 'snapshot': run.get('snapshot'),
            'scope': body.scope, 'target': target, 'files': body.files, 'db': body.db,
            'confirm': body.confirm,
        }, restore_runner)
        record('backup.restore.run', user, run_id=identifier, scope=body.scope,
               target=target, job_id=job_id)
        return {'id': job_id, 'status': 'queued', 'url': '/jobs/' + job_id}

    @app.get('/admin/backups/{run_id}/artifacts')
    def backup_artifacts(run_id: str, user=Depends(authenticate)):
        superadmin(user)
        run = run_or_404(run_id)
        counts = {row['artifact']: int(row['sites'] or 0)
                  for row in repo.artifact_site_counts(str(run['id']))}
        items = []
        for row in repo.artifacts(str(run['id'])):
            item = dict(row)
            item['site_count'] = counts.get(item['name'], 0)
            cipher = cipher_of(item.get('encryption'))
            item['encryption'] = cipher
            item['encrypted'] = bool(cipher)
            item['verified'] = bool(item.get('verified') or run.get('verified_at'))
            item['downloadable'] = bool(cipher and restoreable(run))
            items.append(item)
        summary = {key: run.get(key) for key in
                   ('id', 'status', 'snapshot', 'started_at', 'finished_at', 'bytes',
                    'artifact_count', 'verified_at', 'pruned_at')}
        summary['id'] = str(run['id'])
        return {'run': summary, 'artifacts': items}

    @app.get('/admin/backups/{run_id}/download/{artifact}')
    def backup_download(run_id: str, artifact: str, user=Depends(authenticate)):
        superadmin(user)
        if not ARTIFACT_RE.match(artifact):
            raise HTTPException(404, 'Artifact not found')
        run = run_or_404(run_id)
        if not restoreable(run):
            raise HTTPException(409, 'This backup run cannot be downloaded')
        item = repo.artifact(str(run['id']), artifact)
        if not item:
            raise HTTPException(404, 'Artifact not found')
        # The root helper is the authority on whether the artifact is
        # encrypted: it reads the signed manifest and refuses a plaintext
        # artifact, so an older row with a missing cipher column cannot cause
        # a plaintext download here.
        result = artifact_preparer({'run_id': str(run['id']), 'artifact': artifact})
        if result.get('status') != 'ok':
            if _helper_payload_error(result) == 'invalid_input':
                raise HTTPException(409, 'Only encrypted artifacts can be downloaded')
            helper_failure(result)
        if not result.get('encryption'):
            raise HTTPException(409, 'Only encrypted artifacts can be downloaded')
        path, size = spooled_file(result)
        snapshot = str(run.get('snapshot') or 'run')
        record('backup.artifact.download', user, run_id=str(run['id']),
               artifact=artifact, bytes=size, sha256=item.get('sha256'))
        filename = 'cloudpanel-%s-%s' % (snapshot, artifact)
        return spool_response(path, size, filename)

    def spooled_file(result):
        """(path, size) of a helper-prepared spool file, or an HTTP error."""
        path = os.path.realpath(str(result.get('path') or ''))
        if not path.startswith(download_root + os.sep):
            raise HTTPException(502, 'Download preparation failed')
        try:
            info = os.lstat(path)
        except OSError:
            raise HTTPException(502, 'Download preparation failed') from None
        # The spool must contain a fresh regular file, never a symlink or a
        # hard link that could point at a host file outside the download root.
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise HTTPException(502, 'Download preparation failed')
        size = info.st_size
        if size <= 0 or size > MAX_DOWNLOAD_BYTES:
            try:
                os.unlink(path)
            except OSError:
                pass
            raise HTTPException(413, 'Artifact exceeds the download cap')
        return path, size

    def spool_response(path, size, filename):
        def stream():
            try:
                with open(path, 'rb') as source:
                    while True:
                        block = source.read(1024 * 1024)
                        if not block:
                            break
                        yield block
            finally:
                try:
                    os.unlink(path)
                except OSError:
                    pass
        return StreamingResponse(
            stream(), media_type='application/octet-stream',
            headers={'Content-Disposition': 'attachment; filename="%s"' % filename,
                     'Content-Length': str(size), 'Cache-Control': 'no-store',
                     'X-Content-Type-Options': 'nosniff', 'X-Accel-Buffering': 'no'})

    @app.post('/admin/backups/remote/pull', status_code=202)
    def backups_remote_pull(body: PullRequest, user=Depends(authenticate)):
        mutable(user)
        job_id = str(uuid4())
        payload = {'status': 'queued', 'run_id': body.run_id, 'phases': []}
        repo.create_job(job_id, PULL_OPERATION, None, user['id'], payload)
        submit_job(job_id, PULL_OPERATION,
                   {'run_id': body.run_id, 'job_id': job_id},
                   lambda _operation, data: remote_puller(data))
        record('backup.remote.pull', user, run_id=body.run_id, job_id=job_id)
        return {'id': job_id, 'run_id': body.run_id, 'status': 'queued',
                'url': '/jobs/' + job_id}

    @app.get('/sites/{site_id}/backups')
    def site_backups(site_id: str, limit: int = Query(50, ge=1, le=MAX_LIMIT),
                     user=Depends(authenticate)):
        site = site_visible(user, site_id)
        return site_runs_payload(site, user, limit)

    @app.get('/sites/{site_id}/restores')
    def site_restores(site_id: str, limit: int = Query(20, ge=1, le=MAX_LIMIT),
                      user=Depends(authenticate)):
        site_visible(user, site_id)
        return {'jobs': repo.recent_restores(str(site_id), limit)}

    @app.post('/sites/{site_id}/backups', status_code=202)
    def site_backup_now(site_id: str, user=Depends(authenticate)):
        """Şimdi yedek al: a standalone full backup of this site only (its files
        unit + its databases), stored locally, at most CUSTOMER_DAILY_LIMIT per
        site per rolling 24 h and one queued/running per site."""
        site = site_self_service(user, site_id)
        identifier = str(site['id'])
        run_id = str(uuid4())
        options = {'site_id': identifier, 'content': {'config': False, 'mail': False,
                                                      'sites': True, 'databases': True},
                   'type': 'full', 'comment': 'Müşteri yedeği', 'exclude_logs': False,
                   'exclude_patterns': [], 'storage': 'local'}
        try:
            outcome = repo.admit_customer_run(run_id, identifier, user['id'], options,
                                              CUSTOMER_DAILY_LIMIT)
        except UniqueViolation:
            outcome = 'site_job'
        if outcome == 'site_job':
            raise HTTPException(409, 'Bu sitede şu an başka bir işlem sürüyor; '
                                     'bitince yeniden deneyin.')
        if outcome == 'site_active':
            raise HTTPException(409, 'Bu site için bir yedek zaten sırada veya çalışıyor.')
        if outcome == 'limit':
            raise HTTPException(429, 'Bu site için son 24 saatte en fazla %d yedek alınabilir; '
                                     'daha sonra yeniden deneyin.' % CUSTOMER_DAILY_LIMIT)
        if outcome == 'busy':
            raise HTTPException(409, 'Sunucuda şu an başka bir yedekleme sürüyor; '
                                     'birkaç dakika sonra yeniden deneyin.')
        try:
            trigger()
        except Exception:
            try:
                repo.fail_customer_run(run_id, 'Backup unit could not be started')
            except Exception:
                pass
            raise HTTPException(503, 'Yedekleme başlatılamadı; daha sonra yeniden deneyin.') from None
        record('backup.site.run', user, site_id=identifier, run_id=run_id)
        return {'id': run_id, 'status': 'queued', 'site_id': identifier, 'url': '/jobs/' + run_id}

    @app.get('/sites/{site_id}/backups/{run_id}/download')
    def site_backup_download(site_id: str, run_id: str,
                             part: str = Query(..., min_length=5, max_length=40),
                             user=Depends(authenticate)):
        """Plaintext (still zstd) copy of one of this site's own artifacts."""
        site = site_self_service(user, site_id)
        identifier = str(site['id'])
        if part == 'files':
            database = None
        elif part.startswith('db:') and DATABASE_RE.match(part[3:]):
            database = part[3:]
        else:
            raise HTTPException(422, 'part, files ya da db:<ad> olmalı.')
        run = run_or_404(run_id)
        if not restoreable(run):
            raise HTTPException(409, 'Bu yedek indirilemez.')
        coverage = {row['artifact'] for row in repo.coverage(str(run['id']), identifier)}
        if not coverage:
            raise HTTPException(404, 'Bu yedekte site bulunmuyor.')
        if database is None:
            if (run.get('backup_type') or 'full') == 'incremental':
                raise HTTPException(409, HELPER_ERRORS['incremental_files'])
            artifact = next((name for name in sorted(coverage) if own_files_artifact(name)), None)
            if not artifact:
                raise HTTPException(404, 'Bu yedekte sitenin kendi dosya arşivi yok.')
            shared = {row['artifact']: int(row['sites'] or 0)
                      for row in repo.artifact_site_counts(str(run['id']))}
            if shared.get(artifact, 0) != 1:
                raise HTTPException(409, 'Bu arşiv başka sitelerle ortak; indirilemez.')
        else:
            owned = {row['name'] for row in repo.site_databases(identifier)}
            artifact = 'mariadb-%s.sql.zst' % database
            if database not in owned:
                raise HTTPException(404, 'Veritabanı bu siteye ait değil.')
        if not repo.artifact(str(run['id']), artifact):
            raise HTTPException(404, 'Bu yedekte istenen bölüm bulunmuyor.')
        result = site_artifact_preparer({'run_id': str(run['id']), 'site_id': identifier,
                                         'part': part, 'artifact': artifact})
        if not isinstance(result, dict) or result.get('status') != 'ok':
            helper_failure(result if isinstance(result, dict) else {})
        if not result.get('plaintext') or result.get('name') != artifact:
            raise HTTPException(502, 'Download preparation failed')
        path, size = spooled_file(result)
        domain = re.sub(r'[^a-z0-9.-]', '', str(site.get('domain') or 'site').lower())[:120] or 'site'
        snapshot = str(run.get('snapshot') or 'run')
        filename = ('%s-%s-files.tar.zst' % (domain, snapshot) if database is None
                    else '%s-%s-db-%s.sql.zst' % (domain, snapshot, database))
        record('backup.site.download', user, site_id=identifier, run_id=str(run['id']),
               artifact=artifact, bytes=size)
        return spool_response(path, size, filename)

    @app.post('/sites/{site_id}/restore/preflight')
    def restore_preflight(site_id: str, body: PreflightRequest,
                          user=Depends(authenticate)):
        site = site_visible(user, site_id)
        if not body.files and not body.db:
            raise HTTPException(422, 'Select files, db or both')
        run = run_or_404(body.run_id)
        identifier = str(run['id'])
        coverage = [dict(row) for row in repo.coverage(identifier, str(site_id))]
        artifacts = [dict(row) for row in repo.artifacts(identifier)]
        by_name = {item['name']: item for item in artifacts}
        databases = [dict(row) for row in repo.site_databases(str(site_id))]
        file_cov = next((row for row in coverage if is_site_artifact(row['artifact'])), None)
        db_rows = []
        warnings = []
        for database in databases:
            name = 'mariadb-%s.sql.zst' % database['name']
            item = by_name.get(name)
            db_rows.append({'name': database['name'], 'status': database.get('status'),
                            'artifact': name if item else None,
                            'bytes': int(item.get('bytes') or 0) if item else 0,
                            'available': bool(item)})
            if not item:
                warnings.append('database_dump_missing:%s' % database['name'])
        if not coverage:
            warnings.append('run_does_not_include_site')
        if body.files and file_cov is None:
            warnings.append('run_does_not_include_site_files')
        if any(row.get('truncated') for row in coverage):
            warnings.append('coverage_truncated')
        if body.files and site.get('active_release') and site.get('kind') == 'php':
            warnings.append(PHP_RELEASE_WARNING)
        return {
            'site': {key: site.get(key) for key in ('id', 'domain', 'kind', 'state')},
            'run': {'id': identifier, 'snapshot': run.get('snapshot'),
                    'status': run.get('status'), 'started_at': run.get('started_at'),
                    'verified_at': run.get('verified_at'), 'restoreable': restoreable(run)},
            'scope': ('files+db' if body.files and body.db else
                      'files' if body.files else 'db'),
            'confirm_required': site.get('domain'),
            'files': {'available': file_cov is not None,
                      'files': int(file_cov['files'] or 0) if file_cov else 0,
                      'bytes': int(file_cov['bytes'] or 0) if file_cov else 0,
                      'truncated': bool(file_cov['truncated']) if file_cov else False},
            'databases': db_rows,
            'current': {'storage_bytes': int(site.get('storage_bytes') or 0),
                        'storage_files': int(site.get('storage_files') or 0)},
            'warnings': warnings,
        }

    @app.post('/sites/{site_id}/restore', status_code=202)
    def restore_site(site_id: str, body: RestoreRequest, user=Depends(authenticate)):
        site = site_self_service(user, site_id)
        if not body.files and not body.db:
            raise HTTPException(422, 'Select files, db or both')
        if body.confirm != site.get('domain'):
            raise HTTPException(422, 'Confirmation must match the site domain')
        run = run_or_404(body.run_id)
        check_run(run)
        identifier = str(run['id'])
        coverage = [dict(row) for row in repo.coverage(identifier, str(site_id))]
        if not coverage:
            raise HTTPException(409, 'This run does not contain the site')
        if body.files and not any(is_site_artifact(row['artifact']) for row in coverage):
            raise HTTPException(409, 'This run does not contain site files')
        if body.db:
            artifacts = {item['name'] for item in repo.artifacts(identifier)}
            databases = repo.site_databases(str(site_id))
            if databases and not any('mariadb-%s.sql.zst' % row['name'] in artifacts
                                     for row in databases):
                raise HTTPException(409, 'This run does not contain site databases')
        job_id = str(uuid4())
        scope = 'files+db' if body.files and body.db else 'files' if body.files else 'db'
        payload = {'status': 'queued', 'site_id': str(site_id), 'run_id': identifier,
                   'scope': scope, 'phases': []}
        if not repo.admit_restore(job_id, 'restore-site', str(site_id), user['id'], payload):
            raise HTTPException(409, 'A restore is already queued or running for this site')
        submit_job(job_id, 'restore-site', {
            'job_id': job_id, 'site_id': str(site_id), 'run_id': identifier,
            'files': body.files, 'db': body.db, 'confirm': body.confirm,
        }, restore_runner)
        record('backup.restore.requested', user, site_id=str(site_id),
               run_id=identifier, scope=scope, job_id=job_id)
        return {'id': job_id, 'status': 'queued', 'site_id': str(site_id),
                'url': '/jobs/' + job_id}

    @app.post('/sites/{site_id}/restore/file', status_code=202)
    def restore_single_file(site_id: str, body: RestoreFileRequest,
                            user=Depends(authenticate)):
        site = site_self_service(user, site_id)
        if body.confirm != site.get('domain'):
            raise HTTPException(422, 'Confirmation must match the site domain')
        path = validate_relative_path(body.path)
        run = run_or_404(body.run_id)
        check_run(run)
        identifier = str(run['id'])
        coverage = {row['artifact'] for row in repo.coverage(identifier, str(site_id))}
        if not any(is_site_artifact(name) for name in coverage):
            raise HTTPException(409, 'This run does not contain site files')
        job_id = str(uuid4())
        payload = {'status': 'queued', 'site_id': str(site_id), 'run_id': identifier,
                   'scope': 'file', 'path': path, 'phases': []}
        if not repo.admit_restore(job_id, 'restore-file', str(site_id), user['id'], payload):
            raise HTTPException(409, 'A restore is already queued or running for this site')
        submit_job(job_id, 'restore-file', {
            'job_id': job_id, 'site_id': str(site_id), 'run_id': identifier,
            'path': path, 'confirm': body.confirm,
        }, restore_runner)
        record('backup.restore.file', user, site_id=str(site_id),
               run_id=identifier, file_path=path, job_id=job_id)
        return {'id': job_id, 'status': 'queued', 'site_id': str(site_id),
                'url': '/jobs/' + job_id}

    @app.post('/sites/{site_id}/restore/db', status_code=202)
    def restore_single_database(site_id: str, body: RestoreDbRequest,
                                user=Depends(authenticate)):
        site = site_self_service(user, site_id)
        # Typed confirmation: the database name (the site domain is accepted
        # too, as older clients sent it).
        if body.confirm not in (body.database, site.get('domain')):
            raise HTTPException(422, 'Onay, veritabanı adıyla aynı olmalı.')
        run = run_or_404(body.run_id)
        check_run(run)
        identifier = str(run['id'])
        databases = {row['name'] for row in repo.site_databases(str(site_id))}
        if body.database not in databases:
            raise HTTPException(422, 'Database does not belong to this site')
        artifacts = {item['name'] for item in repo.artifacts(identifier)}
        if 'mariadb-%s.sql.zst' % body.database not in artifacts:
            raise HTTPException(404, 'This run has no dump for the database')
        job_id = str(uuid4())
        payload = {'status': 'queued', 'site_id': str(site_id), 'run_id': identifier,
                   'scope': 'db', 'database': body.database, 'phases': []}
        if not repo.admit_restore(job_id, 'restore-db', str(site_id), user['id'], payload):
            raise HTTPException(409, 'A restore is already queued or running for this site')
        submit_job(job_id, 'restore-db', {
            'job_id': job_id, 'site_id': str(site_id), 'run_id': identifier,
            'database': body.database, 'confirm': body.confirm,
        }, restore_runner)
        record('backup.restore.db', user, site_id=str(site_id),
               run_id=identifier, database=body.database, job_id=job_id)
        return {'id': job_id, 'status': 'queued', 'site_id': str(site_id),
                'url': '/jobs/' + job_id}

    def recover():
        """Recover idempotent verify work after a service restart.

        Only rows that already carry the restart marker are requeued, at most
        twice (`recovery_count`/`attempts` in the payload); a destructive or
        unknown operation is never requeued. A queued verify is left for
        `cloudpanel-backup drain`; a verify that stayed *running* for more than
        two hours is treated as abandoned and follows the same bounded requeue
        instead of becoming a terminal failure.
        """
        try:
            with connect() as db:
                serialize(db)
                summary = requeue_restart_jobs(db)
                if summary['requeued'] or summary['exhausted']:
                    log.warning('backup restart recovery: %s', summary)
                db.execute("UPDATE backup_runs SET status='failed',finished_at=now(),"
                           "error_code='interrupted',error_detail='Service restarted while the run was active' "
                           "WHERE status='running' AND started_at < now()-interval '2 hours'")
                db.execute("UPDATE backup_runs SET status='failed',finished_at=now(),"
                           "error_code='interrupted',error_detail='Queued run was never started' "
                           "WHERE status='queued' AND started_at < now()-interval '10 minutes'")
                db.execute("UPDATE jobs SET status='failed',result=%s,updated_at=now() "
                           "WHERE operation='backup-run' AND "
                           "status IN ('queued','running') AND updated_at < now()-interval '2 hours'",
                           (json.dumps({'status': 'failed', 'error': 'Service restarted'}),))
            with connect() as db:
                serialize(db)
                stale = db.execute(
                    "SELECT id,operation,status,result FROM jobs "
                    "WHERE operation='verify-backup' AND status='running' "
                    "AND updated_at < now()-interval '2 hours'").fetchall()
                for row in stale:
                    payload = _payload(row['result'])
                    recovered = _recovery_count(payload)
                    if recovered >= MAX_RESTART_RECOVERIES:
                        _set_failed(db, row['id'], row['result'], {
                            'status': 'failed', 'run_id': payload.get('run_id'),
                            'recovery_count': recovered, 'attempts': recovered,
                            'error': 'Restart recovery limit (%d) reached after an '
                                     'interrupted verify; inspect and retry manually'
                                     % MAX_RESTART_RECOVERIES,
                        })
                        log.error('stale verify exhausted job=%s', row['id'])
                        continue
                    attempt = recovered + 1
                    db.execute(
                        "UPDATE jobs SET status='queued',result=%s,updated_at=now() "
                        "WHERE id=%s AND status='running' AND result IS NOT DISTINCT FROM %s",
                        (json.dumps({'run_id': payload.get('run_id'),
                                     'recovery_count': attempt, 'attempts': attempt,
                                     'recovered_from': 'stale-running'}),
                         row['id'], row['result']))
                    log.warning('stale verify requeued job=%s recovery_count=%d',
                                row['id'], attempt)
        except Exception:
            return False
        return True

    return recover
