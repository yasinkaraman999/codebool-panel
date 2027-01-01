#!/usr/bin/python3 -I
"""Root backup engine for the CloudPanel control plane.

Exact argv: the only accepted form is `cloudpanel-backup <verb>` with a verb
from VERBS. Every parameter arrives as one JSON object on stdin, so no secret,
path or identifier is ever visible in `ps`, shell history or a unit ExecStart.

Verbs
  run      take a scheduled/manual queued run, stage artifacts, commit + prune
  restore  verified per-artifact restore into PG / MariaDB / files
  list     read-only run index (target directory, no database needed)
  verify   hash + zstd + archive integrity check of one run (+ chain check)
  config-get / config-set   schedule (Çizelge) and settings (Ayarlar)
  schedule-apply            regenerate the timer OnCalendar drop-in
  delete-runs               chain-aware manual delete
  restore-run               backup-manager restore (all/subscription/site/db/mail)
  restore-mailbox           merge one mailbox's Maildir from a run (never deletes)

Backup model (generation 2): every managed site root and every mail domain is
its own `site-<unit>.tar.zst` / `mail-<domain>.tar.zst` artifact, written with
GNU tar `--listed-incremental`. A FULL run starts a chain (level 0); an
INCREMENTAL run continues the chain from the per-unit snapshot files in
/var/lib/cloudpanel-backup/snar. Databases, configs, secrets and the API tree
are full in every run. Old runs (one `sites.tar.zst`) are full chains of one.

The engine uses only the standard library plus `cryptography` (for AES-256-GCM
payload encryption and the keyed manifest MAC; legacy CBC runs still use the
openssl CLI). Privileged state changes are written through
`runuser -u postgres -- psql --file=- --set=...` (the db_helper pattern); no
SQL is ever passed with `-c`, and helper output is never returned verbatim.
"""
from __future__ import annotations

import datetime
import errno
import fcntl
import fnmatch
import grp
import hashlib
import hmac
import json
import os
import posixpath
import pwd
import re
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import uuid
from pathlib import Path

SERVICE_DIR = Path(__file__).resolve().parent
for candidate in (SERVICE_DIR, Path('/opt/cloudpanel-control/api')):
    if (candidate / 'backup_targets').is_dir() and str(candidate) not in sys.path:
        sys.path.insert(0, str(candidate))

from backup_targets import LocalTarget, TargetError, make_target  # noqa: E402
from backup_targets.base import fsync_directory, sha256_file  # noqa: E402

CONFIG_DEFAULT = Path('/etc/cloudpanel-control/backup.json')
LOCK_DEFAULT = Path('/run/lock/cloudpanel-backup.lock')
RESTORE_LOCK = Path('/run/lock/cloudpanel-restore.lock')
PG_DATABASE = 'cloudpanel_control'
MAX_STDIN = 65536
MAX_DETAIL = 300
STALE_RUN_HOURS = 26
SNAPSHOT_RE = re.compile(r'\A\d{8}T\d{6}Z\Z')
ARTIFACT_RE = re.compile(r'\A[a-z0-9][a-z0-9.-]{0,80}\Z')
SHA_RE = re.compile(r'\A[0-9a-f]{64}\Z')
UUID_RE = re.compile(r'\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z')
IDENT_RE = re.compile(r'\A[a-z][a-z0-9_-]{2,30}\Z')
TABLE_RE = re.compile(r'\A[A-Za-z0-9_]{1,64}\Z')
MAX_TREE_FILES = 5000
MAX_TREE_BYTES = 256 * 1024 * 1024
MIN_RUN_AGE_SECONDS = 26 * 3600

# Granular restore. Every limit is enforced twice: once while streaming the
# archive and once against the manifest/coverage row, so a forged tar header
# cannot make the root helper write an unbounded amount of data.
RESTORE_SPOOL = Path('/var/lib/cloudpanel-restore')
DOWNLOAD_SPOOL = Path('/var/lib/cloudpanel-downloads')
RESTORE_MAX_FILE_BYTES = 64 * 1024 * 1024
RESTORE_MAX_TOTAL_BYTES = 4 * 1024 * 1024 * 1024
RESTORE_MAX_FILES = 50000
RESTORE_MAX_PATH = 1024
RESTORE_SAFETY_KEEP = 3
DOWNLOAD_MAX_BYTES = 8 * 1024 * 1024 * 1024
CONTROL_USER = 'controlapi'
RESTORE_SCOPE_FILES = 'files'
RESTORE_SCOPE_DB = 'db'
RESTORE_SCOPE_ALL = 'files+db'
SITE_ID_RE = re.compile(r'\A[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}\Z')
SITE_USER_RE = re.compile(r'\Aks[0-9a-f]{18}\Z')
LEGACY_ROOTS = {
    'php-demo': ('home/demophp/htdocs',),
    'node-demo': ('home/demonode/htdocs',),
}

VERBS = ('run', 'drain', 'restore', 'list', 'verify', 'prune',
         'restore-site', 'restore-file', 'restore-db', 'artifact-copy',
         'remote-list', 'remote-pull', 'backfill',
         'encryption-status', 'encryption-set', 'key-restore',
         'config-get', 'config-set', 'schedule-apply', 'delete-runs', 'restore-run',
         'site-artifact-copy', 'restore-mailbox')
# Verbs that can run without any JSON on stdin (they fall back to the host
# config or an explicit path). Every other verb needs the payload, and on a TTY
# that payload will never arrive, so read_stdin() must not block on it.
INPUT_OPTIONAL_VERBS = ('list', 'verify', 'drain', 'backfill', 'encryption-status',
                        'config-get', 'schedule-apply')
EXIT_OK, EXIT_FAILED, EXIT_INVALID, EXIT_NOT_FOUND, EXIT_BUSY = 0, 1, 2, 3, 4
ERROR_CODES = {'insufficient_space', 'target_unwritable', 'dump_failed',
               'verify_failed', 'interrupted', 'config_invalid',
               'remote_incomplete', 'remote_auth_failed',
               'remote_bucket_missing', 'remote_unavailable'}

# Generation-2 model: per-unit incremental chains, content selection, schedule.
STATE_DIR_DEFAULT = Path('/var/lib/cloudpanel-backup')
CONFIG_LOCK = Path('/run/lock/cloudpanel-backup-config.lock')
TIMER_DROPIN = Path('/etc/systemd/system/cloudpanel-backup.timer.d/schedule.conf')
SYSTEMCTL = '/usr/bin/systemctl'
IONICE = 'ionice'
SERVER_TIMEZONE = 'Europe/Istanbul'
TIMEZONES = ('UTC', SERVER_TIMEZONE)
CONTENT_KEYS = ('config', 'mail', 'sites', 'databases')
INCREMENTAL_CONTENT = ('sites', 'mail')
STORAGE_TARGETS = ('local', 'remote', 'both')
BACKUP_TYPES = ('full', 'incremental')
FREQUENCIES = ('daily', 'weekly', 'monthly')
FULL_EVERY = ('weekly', 'monthly')
WEEKDAY_NAMES = {1: 'Mon', 2: 'Tue', 3: 'Wed', 4: 'Thu', 5: 'Fri', 6: 'Sat', 7: 'Sun'}
# zstd levels behind the Turkish settings (Sıkıştırma yok / En hızlı / Hızlı /
# Normal / En fazla). zstd has no store mode; "none" keeps the zstd container
# (so verify/restore stay uniform) at its fastest negative level.
COMPRESSION_LEVELS = {'none': ['--fast=100'], 'fastest': ['-1'], 'fast': ['-3'],
                      'normal': ['-9'], 'max': ['-19']}
COMPRESSION_LABELS = {'none': 'zstd-none', 'fastest': 'zstd-1', 'fast': 'zstd-3',
                      'normal': 'zstd-9', 'max': 'zstd-19'}
LOG_EXCLUDES = ('*.log', '*/logs/*')
MAX_EXCLUDE_PATTERNS = 50
MAX_EXCLUDE_PATTERN_LEN = 200
MAX_COMMENT = 200
MAX_CHAIN_LENGTH = 400
SITE_UNIT_RE = re.compile(r'\A[a-z0-9][a-z0-9-]{0,63}\Z')
UNIT_ARTIFACT_RE = re.compile(r'\A(?:site|mail)-[a-z0-9][a-z0-9.-]{0,70}\.tar\.zst\Z')
VMAIL_ROOT = 'var/vmail'
GNUTYPE_DUMPDIR = b'D'
DUMPDIR_MAX = 16 * 1024 * 1024
REMOTE_ONLY_MARK = 'remote-only.json'
MAIL_RESTORE_MAX_FILES = 1_000_000
MAIL_RESTORE_MAX_BYTES = 64 * 1024 * 1024 * 1024

ZSTD = 'zstd'
TAR = 'tar'
OPENSSL = 'openssl'
# Artifact payloads are encrypted after compression, so the manifest hashes and
# restore/verify paths always see the stored ciphertext bytes.
#
# v2 uses an authenticated cipher (AES-256-GCM). The key file is expanded with
# HKDF-SHA256 into two independent keys: one for payload encryption and one for
# the keyed manifest MAC (explicit key separation). Legacy CBC runs stay
# readable because decryption dispatches on the per-artifact `cipher` field.
ENCRYPTION_CIPHER = 'aes-256-gcm+hkdf-sha256-v2'
LEGACY_CIPHERS = ('aes-256-cbc+pbkdf2-sha256-200000',)
ENCRYPTION_ITERATIONS = '200000'
GCM_MAGIC = b'CPGCM1\x00\x00'
GCM_NONCE_BYTES = 12
KDF_SALT = b'cloudpanel-backup-v2'
KDF_INFO_ENCRYPTION = b'payload:aes-256-gcm'
KDF_INFO_MANIFEST = b'manifest:hmac-sha256'
SQLITE3 = 'sqlite3'
PG_DUMP = 'pg_dump'
PG_RESTORE = 'pg_restore'
PSQL = 'psql'
QUOTA_HELPER = '/usr/local/sbin/cloudpanel-quota'
MARIADB = 'mariadb'
MARIADB_DUMP = 'mariadb-dump'
RUNUSER = '/usr/sbin/runuser'
ZSTD_LEVEL = ['-3', '-T2', '-q']
EXCLUDES = ('etc/nginx/geoip', 'opt/cloudpanel-control/venv',
            'home/clp/htdocs/app/files', 'home/clp/backups', 'var/backups')
PG_TABLES_FALLBACK = ('users', 'reseller_quotas', 'sessions', 'login_limits',
                      'sites', 'jobs', 'releases', 'site_network',
                      'site_databases', 'sleep_events')
SYSTEM_DATABASES = {'information_schema', 'performance_schema', 'mysql', 'sys'}
# MariaDB >= 10.4 keeps accounts and password hashes in `global_priv`
# (`user` is a view and mariadb-dump skips it): without it a restored host
# had grants for users that did not exist (2026-12-13 DR drill).
GRANT_TABLES = ('user', 'global_priv', 'roles_mapping', 'db', 'tables_priv', 'columns_priv',
                'procs_priv', 'proxies_priv', 'role_edges', 'default_roles')


class BackupError(Exception):
    def __init__(self, code, detail=''):
        super().__init__(code)
        self.code = code
        self.detail = scrub(detail)


class Busy(BackupError):
    def __init__(self):
        super().__init__('busy', 'another backup or restore is in progress')


class ArtifactError(BackupError):
    def __init__(self, code, name, detail=''):
        super().__init__(code, detail)
        self.name = name


SENSITIVE_RE = re.compile(
    r'(?i)(token|password|passwd|secret|authorization|private[_-]?key|api[_-]?key)'
    r'(\s*[=:]\s*)[^\s,;]+')


def scrub(value):
    """Bounded, redacted, control-byte-free text; never lets helper output into the API."""
    text = str(value or '')
    text = SENSITIVE_RE.sub(lambda match: match.group(1) + match.group(2) + '<redacted>', text)
    text = re.sub(r'(://)[^/@\s]+@', r'\1<redacted>@', text)
    text = re.sub(r'[\x00-\x1f\x7f]+', ' ', text)
    return text.strip()[:MAX_DETAIL]


def utcnow():
    return datetime.datetime.now(datetime.timezone.utc)


def stamp(moment):
    return moment.astimezone(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ')


def iso(moment):
    return moment.astimezone(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def parse_stamp(value):
    return datetime.datetime.strptime(value, '%Y%m%dT%H%M%SZ').replace(tzinfo=datetime.timezone.utc)


def human_bytes(count):
    value = float(count or 0)
    for unit in ('B', 'KiB', 'MiB', 'GiB', 'TiB'):
        if value < 1024 or unit == 'TiB':
            return ('%.1f %s' % (value, unit)) if unit != 'B' else ('%d B' % value)
        value /= 1024
    return '0 B'


# --------------------------------------------------------------------------- config

TOP_KEYS = {'schema', 'root', 'target', 'schedule', 'retention', 'guards',
            'encrypt', 'encrypt_key', 'encrypt_kdf', 'artifacts', 'exclude', 'alerts',
            'source_root', 'mariadb_cnf', 'post_run_hook', 's3',
            'keep_remote', 'encrypt_upload', 'verify_remote_after_upload',
            'prune_remote', 'settings'}
ARTIFACT_KEYS = {'sites', 'docker_volumes', 'secrets', 'api_code', 'control_db',
                 'mariadb', 'sqlite', 'pdns', 'configs', 'mail', 'accounts'}
# `daily_at`/`timezone` are the generation-1 keys; still accepted (legacy
# configs keep working and mean: enabled, daily, full, UTC).
SCHEDULE_KEYS = {'enabled', 'frequency', 'time', 'weekday', 'monthday', 'incremental',
                 'full_every', 'content', 'exclude_logs', 'exclude_patterns', 'storage',
                 'max_full_backups', 'timezone', 'daily_at'}
SETTINGS_KEYS = {'compression', 'low_priority', 'keep_local_on_remote_failure'}
RETENTION_KEYS = {'daily', 'weekly', 'monthly', 'keep_last', 'min_runs', 'max_full'}
GUARD_KEYS = {'min_free_bytes', 'min_free_pct', 'max_local_bytes'}
ALERT_KEYS = {'webhook_file', 'stale_hours'}
RCLONE_KEYS = {'remote', 'path', 'bucket', 'endpoint', 'region', 'path_style',
               'config', 'rclone_bin', 'bandwidth', 'transfers', 'retries',
               'retry_delay', 'timeout', 'verify_upload', 'dry_run',
               'min_free_bytes', 'storage_class'}
TARGET_KEYS = {
    'local': {'name', 'root', 'min_free_bytes', 'verify_upload'},
    'rclone': set(RCLONE_KEYS) | {'name'},
    's3': set(RCLONE_KEYS) | {'name', 'access_key_file', 'secret_key_file',
                               'rclone_remote'},
    'ftp': {'name', 'host', 'port', 'tls', 'user_file', 'password_file', 'path'},
    'gdrive': {'name', 'rclone_remote', 'folder_id', 'token_file', 'path',
               'config', 'remote'},
}
S3_KEYS = {'endpoint', 'bucket', 'region', 'path_style', 'remote', 'path',
           'config', 'bandwidth', 'rclone_bin'}
REMOTE_NAMES = {'rclone', 's3', 'ftp', 'gdrive'}


def validate_retention(policy, where):
    """One retention policy: GFS counts plus an optional chain count (max_full)."""
    _reject_keys(policy, RETENTION_KEYS, where)
    for key, default, limit in (('daily', 7, 3650), ('weekly', 4, 520),
                                ('monthly', 3, 120), ('keep_last', 2, 100),
                                ('min_runs', 2, 100)):
        _int(policy.get(key, default), where + '.' + key, 0, limit)
    if policy.get('min_runs', 2) > policy.get('keep_last', 2):
        raise BackupError('config_invalid', '%s.min_runs cannot exceed keep_last' % where)
    if policy.get('max_full') is not None:
        _int(policy['max_full'], where + '.max_full', 1, 100)
    return policy


def policy_max_full(policy, schedule):
    """Chain count for one storage: its own ``max_full``, else the legacy
    ``schedule.max_full_backups`` that used to apply to both storages."""
    value = (policy or {}).get('max_full')
    if value:
        return int(value)
    return (schedule or {}).get('max_full_backups') or None


class Config:
    def __init__(self, raw, path=None):
        self.raw = raw
        self.path = Path(path) if path else None
        self.schema = raw['schema']
        self.root = Path(raw.get('root') or '/var/backups/cloudpanel')
        self.source_root = Path(raw.get('source_root') or '/')
        self.target = dict(raw['target'])
        self.retention = dict(raw.get('retention') or {})
        self.guards = dict(raw.get('guards') or {})
        self.artifacts = dict(raw.get('artifacts') or {})
        self.exclude = tuple(raw['exclude'] if 'exclude' in raw else EXCLUDES)
        self.alerts = dict(raw.get('alerts') or {})
        self.encrypt = bool(raw.get('encrypt', False))
        self.encrypt_key = raw.get('encrypt_key')
        self.post_run_hook = raw.get('post_run_hook')
        self.s3 = dict(raw.get('s3') or {})
        self.keep_remote = dict(raw.get('keep_remote') or self.retention)
        self.encrypt_upload = bool(raw.get('encrypt_upload', True))
        self.verify_remote_after_upload = bool(raw.get('verify_remote_after_upload', True))
        self.prune_remote = bool(raw.get('prune_remote', True))
        self.schedule = normalize_schedule(raw.get('schedule') or {})
        self.settings = normalize_settings(raw.get('settings') or {})

    @property
    def compression(self):
        return self.settings['compression']

    def zstd_level(self):
        return list(COMPRESSION_LEVELS[self.compression])

    def compression_label(self):
        return COMPRESSION_LABELS[self.compression]

    @property
    def target_name(self):
        return self.target['name']

    @property
    def is_remote(self):
        return self.target_name != 'local'

    def target_config(self):
        """Merge top-level `s3` settings into the target object for rclone."""
        merged = dict(self.target)
        if merged.get('name') == 's3':
            for key, value in self.s3.items():
                merged.setdefault(key, value)
        return merged

    def artifact_enabled(self, key):
        return bool(self.artifacts.get(key, True))


def _reject_keys(value, allowed, where):
    if not isinstance(value, dict):
        raise BackupError('config_invalid', '%s must be an object' % where)
    unknown = set(value) - set(allowed)
    if unknown:
        raise BackupError('config_invalid', '%s has unknown keys: %s' % (where, ', '.join(sorted(unknown))))


def _int(value, where, minimum, maximum):
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        raise BackupError('config_invalid', '%s must be an integer between %d and %d' % (where, minimum, maximum))
    return value


def _bool(value, where, default=None):
    if value is None and default is not None:
        return default
    if not isinstance(value, bool):
        raise BackupError('config_invalid', '%s must be boolean' % where)
    return value


def validate_exclude_patterns(value, where='exclude_patterns'):
    """Glob patterns for `tar --exclude` (Plesk: "Belirli dosyaları hariç tut").

    Each pattern is passed as one `--exclude=<pattern>` argv element, never
    through a shell; still, only printable, relative, bounded patterns are
    accepted so a pattern can never look like an option or climb out of a tree.
    """
    if value is None:
        return []
    if not isinstance(value, list):
        raise BackupError('invalid_input', '%s must be a list' % where)
    if len(value) > MAX_EXCLUDE_PATTERNS:
        raise BackupError('invalid_input', '%s accepts at most %d entries'
                          % (where, MAX_EXCLUDE_PATTERNS))
    patterns = []
    for item in value:
        if not isinstance(item, str):
            raise BackupError('invalid_input', '%s entries must be strings' % where)
        text = item.strip()
        if not text or len(text) > MAX_EXCLUDE_PATTERN_LEN:
            raise BackupError('invalid_input', '%s entries must be 1..%d characters'
                              % (where, MAX_EXCLUDE_PATTERN_LEN))
        if any(ord(char) < 32 or ord(char) == 127 for char in text) or '\\' in text:
            raise BackupError('invalid_input', '%s entries may not contain control bytes or backslashes' % where)
        if text.startswith('-') or text.startswith('/'):
            raise BackupError('invalid_input', '%s entries must be relative patterns' % where)
        if '..' in text.split('/'):
            raise BackupError('invalid_input', '%s entries may not contain ..' % where)
        if text not in patterns:
            patterns.append(text)
    return patterns


def validate_comment(value):
    if value is None:
        return ''
    if not isinstance(value, str):
        raise BackupError('invalid_input', 'comment must be a string')
    text = value.strip()
    if len(text) > MAX_COMMENT:
        raise BackupError('invalid_input', 'comment must be at most %d characters' % MAX_COMMENT)
    if any(ord(char) < 32 or ord(char) == 127 for char in text):
        raise BackupError('invalid_input', 'comment may not contain control bytes')
    return text


def validate_content(value, where='content'):
    """Plesk content selection; omitted keys default to selected."""
    if value is None:
        return {key: True for key in CONTENT_KEYS}
    if not isinstance(value, dict):
        raise BackupError('invalid_input', '%s must be an object' % where)
    unknown = set(value) - set(CONTENT_KEYS)
    if unknown:
        raise BackupError('invalid_input', '%s has unknown keys: %s' % (where, ', '.join(sorted(unknown))))
    content = {}
    for key in CONTENT_KEYS:
        item = value.get(key, True)
        if not isinstance(item, bool):
            raise BackupError('invalid_input', '%s.%s must be boolean' % (where, key))
        content[key] = item
    if not any(content.values()):
        raise BackupError('invalid_input', 'select at least one content type')
    return content


def _hhmm(value, where):
    if not isinstance(value, str) or not re.fullmatch(r'([01][0-9]|2[0-3]):[0-5][0-9]', value):
        raise BackupError('config_invalid', '%s must be HH:MM' % where)
    return value


def normalize_schedule(value):
    """Validated schedule with defaults (Çizelge).

    A generation-1 schedule (`daily_at` + `timezone`) means: enabled, daily,
    full only, at that time in that timezone; nothing else changes.
    """
    if not isinstance(value, dict):
        raise BackupError('config_invalid', 'schedule must be an object')
    _reject_keys(value, SCHEDULE_KEYS, 'schedule')
    legacy = 'daily_at' in value and 'time' not in value
    timezone = value.get('timezone') or ('UTC' if legacy else SERVER_TIMEZONE)
    if timezone not in TIMEZONES:
        raise BackupError('config_invalid', 'schedule.timezone must be UTC or %s' % SERVER_TIMEZONE)
    when = _hhmm(value.get('time') or value.get('daily_at') or '03:40', 'schedule.time')
    if value.get('daily_at') is not None:
        _hhmm(value['daily_at'], 'schedule.daily_at')
    frequency = value.get('frequency', 'daily')
    if frequency not in FREQUENCIES:
        raise BackupError('config_invalid', 'schedule.frequency must be daily, weekly or monthly')
    full_every = value.get('full_every', 'weekly')
    if full_every not in FULL_EVERY:
        raise BackupError('config_invalid', 'schedule.full_every must be weekly or monthly')
    storage = value.get('storage')
    if storage is not None and storage not in STORAGE_TARGETS:
        raise BackupError('config_invalid', 'schedule.storage must be local, remote or both')
    max_full = value.get('max_full_backups')
    if max_full is not None:
        _int(max_full, 'schedule.max_full_backups', 1, 100)
    try:
        content = validate_content(value.get('content'), 'schedule.content')
        patterns = validate_exclude_patterns(value.get('exclude_patterns'),
                                             'schedule.exclude_patterns')
    except BackupError as error:
        raise BackupError('config_invalid', error.detail) from None
    return {
        'enabled': _bool(value.get('enabled'), 'schedule.enabled', True),
        'frequency': frequency,
        'time': when,
        'timezone': timezone,
        'weekday': _int(value.get('weekday', 7), 'schedule.weekday', 1, 7),
        'monthday': _int(value.get('monthday', 1), 'schedule.monthday', 1, 28),
        'incremental': _bool(value.get('incremental'), 'schedule.incremental', False),
        'full_every': full_every,
        'content': content,
        'exclude_logs': _bool(value.get('exclude_logs'), 'schedule.exclude_logs', False),
        'exclude_patterns': patterns,
        'storage': storage,
        'max_full_backups': max_full,
    }


def normalize_settings(value):
    """Validated settings with defaults (Ayarlar); default level = zstd -3."""
    if not isinstance(value, dict):
        raise BackupError('config_invalid', 'settings must be an object')
    _reject_keys(value, SETTINGS_KEYS, 'settings')
    compression = value.get('compression', 'fast')
    if compression not in COMPRESSION_LEVELS:
        raise BackupError('config_invalid', 'settings.compression must be one of %s'
                          % ', '.join(COMPRESSION_LEVELS))
    return {
        'compression': compression,
        'low_priority': _bool(value.get('low_priority'), 'settings.low_priority', False),
        'keep_local_on_remote_failure': _bool(value.get('keep_local_on_remote_failure'),
                                              'settings.keep_local_on_remote_failure', True),
    }


def validate_run_options(value):
    """Per-run options of a manual run (Yedekle) or the schedule defaults.

    `type` is the requested type; the engine may still promote an incremental
    to full when no valid chain exists (recorded in the manifest).
    """
    value = dict(value or {})
    allowed = {'content', 'type', 'comment', 'exclude_logs', 'exclude_patterns', 'storage'}
    unknown = set(value) - allowed
    if unknown:
        raise BackupError('invalid_input', 'unknown run options: %s' % ', '.join(sorted(unknown)))
    kind = value.get('type') or 'full'
    if kind not in BACKUP_TYPES:
        raise BackupError('invalid_input', 'type must be full or incremental')
    storage = value.get('storage')
    if storage is not None and storage not in STORAGE_TARGETS:
        raise BackupError('invalid_input', 'storage must be local, remote or both')
    exclude_logs = value.get('exclude_logs', False)
    if not isinstance(exclude_logs, bool):
        raise BackupError('invalid_input', 'exclude_logs must be boolean')
    return {'content': validate_content(value.get('content')), 'type': kind,
            'comment': validate_comment(value.get('comment')),
            'exclude_logs': exclude_logs,
            'exclude_patterns': validate_exclude_patterns(value.get('exclude_patterns')),
            'storage': storage}


CUSTOMER_TRIGGER = 'customer'
CUSTOMER_KEEP = 3
CUSTOMER_CONTENT = {'config': False, 'mail': False, 'sites': True, 'databases': True}
CUSTOMER_OPTION_KEYS = {'site_id', 'content', 'type', 'comment', 'exclude_logs',
                        'exclude_patterns', 'storage'}


def customer_run_options(value):
    """Options of a customer self-service run ("Şimdi yedek al").

    Always one site (files unit + its databases), a full backup, stored
    locally. Whatever else the row carries is ignored, never widened: the API
    writes these exact values and the helper re-derives the unit and database
    names from the site row, so a tampered option cannot reach another site.
    """
    value = dict(value or {})
    unknown = set(value) - CUSTOMER_OPTION_KEYS
    if unknown:
        raise BackupError('invalid_input', 'unknown run options: %s' % ', '.join(sorted(unknown)))
    site_id = str(value.get('site_id') or '')
    if not SITE_ID_RE.match(site_id):
        raise BackupError('invalid_input', 'customer run needs a valid site id')
    return {'content': dict(CUSTOMER_CONTENT), 'type': 'full',
            'comment': validate_comment(value.get('comment')),
            'exclude_logs': False, 'exclude_patterns': [], 'storage': 'local',
            'site_id': site_id}


def schedule_run_options(config):
    schedule = config.schedule
    return {'content': dict(schedule['content']),
            'type': 'incremental' if schedule['incremental'] else 'full',
            'comment': '', 'exclude_logs': schedule['exclude_logs'],
            'exclude_patterns': list(schedule['exclude_patterns']),
            'storage': schedule['storage']}


def _validate_rclone_target(target, s3, name):
    """Validate the rclone transport keys without ever reading a credential."""
    merged = dict(target)
    if name == 's3':
        for key, value in (s3 or {}).items():
            merged.setdefault(key, value)
    remote = str(merged.get('remote') or merged.get('rclone_remote') or ('s3' if name == 's3' else ''))
    if not re.match(r'\A[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z', remote or ''):
        raise BackupError('config_invalid', 'target.remote must name an rclone remote')
    path = str(merged.get('path') or 'cloudpanel').strip('/')
    if path and not re.match(r'\A[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*\Z', path):
        raise BackupError('config_invalid', 'target.path must be a safe relative path')
    for key in ('config', 'rclone_bin'):
        value = merged.get(key)
        if value is not None and (not isinstance(value, str) or not value.startswith('/')):
            raise BackupError('config_invalid', 'target.%s must be an absolute path' % key)
    if merged.get('path_style') is not None and not isinstance(merged['path_style'], bool):
        raise BackupError('config_invalid', 'target.path_style must be boolean')
    if merged.get('dry_run') is not None and not isinstance(merged['dry_run'], bool):
        raise BackupError('config_invalid', 'target.dry_run must be boolean')
    if merged.get('verify_upload') is not None and not isinstance(merged['verify_upload'], bool):
        raise BackupError('config_invalid', 'target.verify_upload must be boolean')
    bandwidth = merged.get('bandwidth')
    if bandwidth and not isinstance(bandwidth, str):
        raise BackupError('config_invalid', 'target.bandwidth must be a string')
    for key, low, high in (('retries', 0, 20), ('transfers', 1, 32),
                           ('timeout', 5, 7200)):
        if key in merged:
            _int(merged[key], 'target.' + key, low, high)


def load_config(path=None, secure=True):
    path = Path(path or os.getenv('CLOUDPANEL_BACKUP_CONFIG') or CONFIG_DEFAULT)
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0))
    except OSError as error:
        raise BackupError('config_invalid', 'backup configuration is not readable: %s' % error.strerror) from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise BackupError('config_invalid', 'backup configuration must be a regular file')
        if secure:
            if stat.S_IMODE(info.st_mode) & 0o077:
                raise BackupError('config_invalid', 'backup configuration must be mode 0600')
            if info.st_uid not in (0, os.geteuid()):
                raise BackupError('config_invalid', 'backup configuration must be owned by root')
        with os.fdopen(fd, 'rb') as stream:
            raw = json.loads(stream.read(MAX_STDIN).decode('utf-8'))
    except (ValueError, UnicodeError):
        raise BackupError('config_invalid', 'backup configuration is not valid JSON') from None
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
    if not isinstance(raw, dict):
        raise BackupError('config_invalid', 'backup configuration must be an object')
    _reject_keys(raw, TOP_KEYS, 'config')
    if raw.get('schema') != 1:
        raise BackupError('config_invalid', 'unsupported configuration schema')
    if not isinstance(raw.get('root', '/var/backups/cloudpanel'), str) or not raw.get('root', '/var/backups/cloudpanel').startswith('/'):
        raise BackupError('config_invalid', 'root must be an absolute path')
    if not isinstance(raw.get('source_root', '/'), str) or not raw.get('source_root', '/').startswith('/'):
        raise BackupError('config_invalid', 'source_root must be an absolute path')
    target = raw.get('target') or {}
    name = target.get('name') if isinstance(target, dict) else None
    if name not in TARGET_KEYS:
        raise BackupError('config_invalid', 'target.name must be local, rclone, s3, ftp or gdrive')
    _reject_keys(target, TARGET_KEYS[name], 'target')
    if name == 'local':
        if not (target.get('root') or raw.get('root')):
            raise BackupError('config_invalid', 'local target requires root')
        if target.get('root') and not str(target['root']).startswith('/'):
            raise BackupError('config_invalid', 'target.root must be an absolute path')
        if target.get('min_free_bytes') is not None:
            _int(target['min_free_bytes'], 'target.min_free_bytes', 0, 1 << 50)
        if not isinstance(target.get('verify_upload', False), bool):
            raise BackupError('config_invalid', 'target.verify_upload must be boolean')
    else:
        _validate_rclone_target(target, raw.get('s3') or {}, name)
    s3 = raw.get('s3') or {}
    if not isinstance(s3, dict):
        raise BackupError('config_invalid', 's3 must be an object')
    _reject_keys(s3, S3_KEYS, 's3')
    for key in ('endpoint', 'bucket', 'region', 'remote', 'path', 'config', 'rclone_bin'):
        if key in s3 and not isinstance(s3[key], str):
            raise BackupError('config_invalid', 's3.%s must be a string' % key)
    if 'path_style' in s3 and not isinstance(s3['path_style'], bool):
        raise BackupError('config_invalid', 's3.path_style must be boolean')
    encrypt = raw.get('encrypt', False)
    if not isinstance(encrypt, bool):
        raise BackupError('config_invalid', 'encrypt must be boolean')
    if name != 'local' and not encrypt:
        raise BackupError('config_invalid', 'remote targets require encrypt=true')
    if encrypt and not raw.get('encrypt_key'):
        raise BackupError('config_invalid', 'encrypt=true requires encrypt_key')
    if raw.get('encrypt_key') is not None:
        key = raw.get('encrypt_key')
        if not isinstance(key, str) or not key.startswith('/'):
            raise BackupError('config_invalid', 'encrypt_key must be an absolute path')
    if raw.get('encrypt_kdf') is not None:
        validate_kdf(raw['encrypt_kdf'])
    for key in ('encrypt_upload', 'verify_remote_after_upload', 'prune_remote'):
        if key in raw and not isinstance(raw[key], bool):
            raise BackupError('config_invalid', '%s must be boolean' % key)
    if name != 'local' and raw.get('encrypt_upload', True) is False:
        raise BackupError('config_invalid', 'remote targets require encrypt_upload=true')
    retention = raw.get('retention') or {}
    validate_retention(retention, 'retention')
    validate_retention(raw.get('keep_remote') or retention, 'keep_remote')
    guards = raw.get('guards') or {}
    _reject_keys(guards, GUARD_KEYS, 'guards')
    _int(guards.get('min_free_bytes', 2 * 1024 ** 3), 'guards.min_free_bytes', 0, 1 << 50)
    _int(guards.get('min_free_pct', 15), 'guards.min_free_pct', 0, 100)
    if guards.get('max_local_bytes') is not None:
        _int(guards['max_local_bytes'], 'guards.max_local_bytes', 0, 1 << 50)
    artifacts = raw.get('artifacts') or {}
    _reject_keys(artifacts, ARTIFACT_KEYS, 'artifacts')
    for key, value in artifacts.items():
        if not isinstance(value, bool):
            raise BackupError('config_invalid', 'artifacts.%s must be boolean' % key)
    alerts = raw.get('alerts') or {}
    _reject_keys(alerts, ALERT_KEYS, 'alerts')
    _int(alerts.get('stale_hours', STALE_RUN_HOURS), 'alerts.stale_hours', 1, 720)
    exclude = raw['exclude'] if 'exclude' in raw else list(EXCLUDES)
    if not isinstance(exclude, list) or not all(isinstance(item, str) and item for item in exclude):
        raise BackupError('config_invalid', 'exclude must be a list of paths')
    if raw.get('schedule') is not None:
        schedule = normalize_schedule(raw['schedule'])
        if schedule['storage'] in ('remote', 'both') and name == 'local':
            raise BackupError('config_invalid', 'schedule.storage=%s requires a remote target'
                              % schedule['storage'])
    if raw.get('settings') is not None:
        normalize_settings(raw['settings'])
    if raw.get('mariadb_cnf') is not None and not str(raw['mariadb_cnf']).startswith('/'):
        raise BackupError('config_invalid', 'mariadb_cnf must be an absolute path')
    hook = raw.get('post_run_hook')
    if hook is not None:
        # The offsite hook is operator-supplied but never operator-typed at run
        # time: one absolute path, root-owned, not writable by group/other. The
        # helper execs it without a shell and with a minimal environment.
        if not isinstance(hook, str) or not hook.startswith('/'):
            raise BackupError('config_invalid', 'post_run_hook must be an absolute path')
    return Config(raw, path)


def encryption_material(config):
    """Validate the at-rest key and return metadata safe for the manifest.

    The key file is raw HKDF input (at least 32 bytes); it must be root-owned, a
    single regular file and not group/other readable. Only its fingerprint and
    path are recorded, never its contents.
    """
    if not getattr(config, 'encrypt', False):
        return None
    path = Path(str(config.encrypt_key or ''))
    fd = None
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or info.st_uid not in (0, os.geteuid()) or info.st_mode & 0o077):
            raise BackupError('config_invalid', 'encryption key must be a root-owned regular file with mode 0600')
        raw = os.read(fd, 4096)
    except OSError as error:
        raise BackupError('config_invalid', 'encryption key is not readable: %s' % error.strerror) from None
    finally:
        if fd is not None:
            os.close(fd)
    if len(raw) < 32:
        raise BackupError('config_invalid', 'encryption key must contain at least 32 bytes')
    return {'cipher': ENCRYPTION_CIPHER, 'key_id': 'sha256:' + hashlib.sha256(raw).hexdigest()[:16],
            'key_file': str(path)}


def default_config(root=None):
    """Minimal in-memory config used by offline tools and tests."""
    return Config({
        'schema': 1,
        'root': str(root or '/var/backups/cloudpanel'),
        'target': {'name': 'local', 'root': str(root or '/var/backups/cloudpanel')},
        'retention': {'daily': 7, 'weekly': 4, 'monthly': 3, 'keep_last': 2, 'min_runs': 2},
        'guards': {'min_free_bytes': 0, 'min_free_pct': 0},
        'artifacts': {key: False for key in ARTIFACT_KEYS},
        'exclude': list(EXCLUDES),
        'alerts': {'stale_hours': STALE_RUN_HOURS},
    })



# --------------------------------------------------------------------------- passphrase keys
# Encryption is optional (default off). When the superadmin turns it on with a
# passphrase, the key is scrypt(passphrase, random salt) written as 64 hex
# characters to its own file named by key id; the passphrase is never stored.
# The salt and cost parameters are public and go into every manifest, so on a
# new host `key-restore` re-derives the exact key from the passphrase alone.
# Old key files are never deleted: runs made before a passphrase change keep
# pointing at (and stay readable with) their own key file.
KEY_DIR = Path('/etc/cloudpanel-control/backup-keys')
SCRYPT_N, SCRYPT_R, SCRYPT_P = 2 ** 15, 8, 1
SCRYPT_MAXMEM = 128 * 1024 * 1024
PASSPHRASE_MIN, PASSPHRASE_MAX = 12, 256


def validate_kdf(kdf):
    if not isinstance(kdf, dict) or set(kdf) - {'algorithm', 'salt', 'n', 'r', 'p', 'key_id'}:
        raise BackupError('config_invalid', 'encrypt_kdf has unknown keys')
    if kdf.get('algorithm') != 'scrypt' or not re.fullmatch(r'[0-9a-f]{32}', str(kdf.get('salt') or '')):
        raise BackupError('config_invalid', 'encrypt_kdf must be scrypt with a 16-byte hex salt')
    for key, low, high in (('n', 2 ** 14, 2 ** 20), ('r', 1, 32), ('p', 1, 16)):
        value = kdf.get(key)
        if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
            raise BackupError('config_invalid', 'encrypt_kdf.%s is out of range' % key)
    if not re.fullmatch(r'sha256:[0-9a-f]{16}', str(kdf.get('key_id') or '')):
        raise BackupError('config_invalid', 'encrypt_kdf.key_id is invalid')
    return kdf


def _passphrase(value):
    if not isinstance(value, str) or not PASSPHRASE_MIN <= len(value) <= PASSPHRASE_MAX:
        raise BackupError('invalid_input', 'passphrase must be %d..%d characters'
                          % (PASSPHRASE_MIN, PASSPHRASE_MAX))
    return value


def passphrase_key(passphrase, salt_hex, n=None, r=None, p=None):
    """Key file bytes (64 lowercase hex) for a passphrase and public salt."""
    n, r, p = n or SCRYPT_N, r or SCRYPT_R, p or SCRYPT_P
    raw = hashlib.scrypt(_passphrase(passphrase).encode('utf-8'), salt=bytes.fromhex(salt_hex),
                         n=n, r=r, p=p, maxmem=SCRYPT_MAXMEM, dklen=32)
    return raw.hex().encode('ascii')


def key_id_for(material):
    return 'sha256:' + hashlib.sha256(material).hexdigest()[:16]


def manifest_kdf(config, material):
    kdf = (getattr(config, 'raw', None) or {}).get('encrypt_kdf')
    if isinstance(kdf, dict) and kdf.get('key_id') == material.get('key_id'):
        return {'kdf': {key: kdf[key] for key in ('algorithm', 'salt', 'n', 'r', 'p')}}
    return {}


def _write_key(path, material, key_dir=None):
    key_dir = Path(key_dir or KEY_DIR)
    path = Path(path)
    if path.parent != key_dir:
        raise BackupError('invalid_input', 'key file must live in %s' % key_dir)
    key_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(key_dir, 0o700)
    if path.exists():
        if path.read_bytes() == material:
            return path
        raise BackupError('invalid_input', 'a different key file already exists at %s' % path)
    fd, tmp = tempfile.mkstemp(prefix='.key.', dir=str(key_dir))
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, material)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)
    fsync_directory(key_dir)
    return path


def _write_config(raw, path=None):
    """Atomically replace the host config after validating the new content."""
    path = Path(path or os.getenv('CLOUDPANEL_BACKUP_CONFIG') or CONFIG_DEFAULT)
    fd, tmp = tempfile.mkstemp(prefix='.backup.', suffix='.json', dir=str(path.parent))
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, (json.dumps(raw, indent=2, sort_keys=False) + '\n').encode('utf-8'))
        os.fsync(fd)
        os.close(fd)
        fd = None
        load_config(tmp)
        os.replace(tmp, path)
    except BaseException:
        if fd is not None:
            os.close(fd)
        Path(tmp).unlink(missing_ok=True)
        raise
    return load_config(path)


def encryption_status(config):
    raw = config.raw
    kdf = raw.get('encrypt_kdf') if isinstance(raw.get('encrypt_kdf'), dict) else None
    key_id = None
    key_ok = False
    if raw.get('encrypt_key'):
        try:
            probe = Config(dict(raw, encrypt=True), config.path)
            key_id = encryption_material(probe)['key_id']
            key_ok = True
        except BackupError:
            key_ok = False
    return {'status': 'ok', 'enabled': bool(config.encrypt), 'key_present': key_ok,
            'key_id': key_id, 'passphrase': bool(kdf and kdf.get('key_id') == key_id),
            'remote_target': config.target_name != 'local', 'cipher': ENCRYPTION_CIPHER}


def encryption_set(options, config_path=None, key_dir=None):
    enabled = options.get('enabled')
    if not isinstance(enabled, bool):
        raise BackupError('invalid_input', 'enabled must be boolean')
    config = load_config(config_path)
    raw = dict(config.raw)
    if not enabled:
        if config.target_name != 'local':
            raise BackupError('invalid_input', 'remote targets require encryption')
        raw['encrypt'] = False
        # The key path and KDF stay: older encrypted runs still need them.
        return dict(encryption_status(_write_config(raw, config_path)), changed=config.encrypt)
    passphrase = options.get('passphrase')
    if passphrase is None:
        status = encryption_status(config)
        if not status['key_present']:
            raise BackupError('invalid_input', 'a passphrase is required to enable encryption')
        raw['encrypt'] = True
        return dict(encryption_status(_write_config(raw, config_path)), changed=not config.encrypt)
    salt = os.urandom(16).hex()
    material = passphrase_key(passphrase, salt, SCRYPT_N, SCRYPT_R, SCRYPT_P)
    key_id = key_id_for(material)
    path = Path(key_dir or KEY_DIR) / (key_id.split(':', 1)[1] + '.key')
    _write_key(path, material, key_dir)
    raw.update(encrypt=True, encrypt_key=str(path),
               encrypt_kdf={'algorithm': 'scrypt', 'salt': salt, 'n': SCRYPT_N,
                            'r': SCRYPT_R, 'p': SCRYPT_P, 'key_id': key_id})
    return dict(encryption_status(_write_config(raw, config_path)), changed=True)


def key_restore(options, root=None, key_dir=None):
    """New host: re-create a run's key file from the passphrase (CLI only)."""
    root = Path(options.get('root') or root or '/var/backups/cloudpanel')
    run_dir = resolve_run(root, options.get('run') or 'latest')
    # The manifest MAC needs the very key being restored: read it with only the
    # sha256 integrity check first, then require the MAC once the key exists.
    payload = (Path(run_dir) / 'manifest.json').read_bytes()
    try:
        expected = (Path(run_dir) / 'manifest.json.sha256').read_text().split()[0]
    except (OSError, IndexError):
        raise BackupError('verify_failed', 'manifest.json.sha256 is missing') from None
    if hashlib.sha256(payload).hexdigest() != expected:
        raise BackupError('verify_failed', 'manifest hash does not match')
    manifest = json.loads(payload.decode('utf-8'))
    encryption = manifest.get('encryption') or {}
    if not encryption.get('enabled'):
        return {'status': 'ok', 'restored': False, 'detail': 'this run is not encrypted'}
    kdf = encryption.get('kdf')
    if not isinstance(kdf, dict):
        raise BackupError('invalid_input', 'this run uses a key file, not a passphrase; copy the key file instead')
    material = passphrase_key(options.get('passphrase'), kdf.get('salt', ''),
                              int(kdf.get('n', SCRYPT_N)), int(kdf.get('r', SCRYPT_R)),
                              int(kdf.get('p', SCRYPT_P)))
    if key_id_for(material) != encryption.get('key_id'):
        raise BackupError('invalid_input', 'passphrase does not match this backup')
    existed = Path(encryption.get('key_file') or '').exists()
    path = _write_key(encryption.get('key_file') or '', material, key_dir)
    try:
        read_manifest(run_dir)
    except BackupError:
        if not existed:
            path.unlink(missing_ok=True)
        raise
    return {'status': 'ok', 'restored': True, 'key_id': encryption['key_id'], 'key_file': str(path)}


# --------------------------------------------------------------------------- executor

class Completed:
    def __init__(self, returncode, stdout=b'', stderr=b''):
        self.returncode = returncode
        self.stdout = stdout or b''
        self.stderr = stderr or b''


def _key_material(key_path):
    """Read the raw key file, stripping only a trailing newline."""
    # Only a trailing newline is structural; binary key bytes are kept intact.
    raw = Path(key_path).read_bytes().rstrip(b'\r\n')
    if len(raw) < 32:
        raise ValueError('key material is too short')
    return raw


def _derive_key(key_path, info, length=32):
    """HKDF-SHA256 with a fixed domain salt and per-purpose info label."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=KDF_SALT, info=info).derive(
        _key_material(key_path))


def aes_gcm_encrypt(key_path, source, dest, chunk=1024 * 1024):
    """Stream-encrypt source to dest with AES-256-GCM.

    Same container as before (``magic || nonce || ciphertext || tag``, the
    AESGCM.encrypt layout), but in bounded memory: a multi-GB site archive must
    not be read into RAM under the unit's MemoryMax.
    """
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    key = _derive_key(key_path, KDF_INFO_ENCRYPTION)
    nonce = os.urandom(GCM_NONCE_BYTES)
    encryptor = Cipher(algorithms.AES(key), modes.GCM(nonce)).encryptor()
    encryptor.authenticate_additional_data(GCM_MAGIC)
    fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    try:
        with open(source, 'rb') as stream, os.fdopen(fd, 'wb') as output:
            output.write(GCM_MAGIC + nonce)
            while True:
                block = stream.read(chunk)
                if not block:
                    break
                output.write(encryptor.update(block))
            output.write(encryptor.finalize())
            output.write(encryptor.tag)
            output.flush()
            os.fsync(output.fileno())
    except BaseException:
        Path(dest).unlink(missing_ok=True)
        raise
    os.chmod(dest, 0o600)


def aes_gcm_decrypt(key_path, source, dest):
    """Decrypt a v2 container; raises ValueError on tamper or truncation."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    payload = Path(source).read_bytes()
    if not payload.startswith(GCM_MAGIC):
        raise ValueError('not a GCM container')
    body = payload[len(GCM_MAGIC):]
    if len(body) <= GCM_NONCE_BYTES:
        raise ValueError('truncated GCM container')
    nonce, sealed = body[:GCM_NONCE_BYTES], body[GCM_NONCE_BYTES:]
    plaintext = AESGCM(_derive_key(key_path, KDF_INFO_ENCRYPTION)).decrypt(nonce, sealed, GCM_MAGIC)
    Path(dest).write_bytes(plaintext)


def aes_gcm_decrypt_stream(key_path, source, dest, chunk=1024 * 1024):
    """Stream-decrypt a v2 container and verify the tag without buffering it.

    The container is ``magic || nonce(12) || ciphertext || tag(16)``. The tag is
    read from the tail first, then ciphertext is fed to the decryptor in chunks;
    finalize() raises on tamper and the partial destination is removed.
    """
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    key = _derive_key(key_path, KDF_INFO_ENCRYPTION)
    source, dest = Path(source), Path(dest)
    size = source.stat().st_size
    if size < len(GCM_MAGIC) + GCM_NONCE_BYTES + 16:
        raise ValueError('truncated GCM container')
    with open(source, 'rb') as stream:
        if stream.read(len(GCM_MAGIC)) != GCM_MAGIC:
            raise ValueError('not a GCM container')
        nonce = stream.read(GCM_NONCE_BYTES)
        stream.seek(size - 16)
        tag = stream.read(16)
        stream.seek(len(GCM_MAGIC) + GCM_NONCE_BYTES)
        decryptor = Cipher(algorithms.AES(key), modes.GCM(nonce, tag)).decryptor()
        decryptor.authenticate_additional_data(GCM_MAGIC)
        remaining = size - len(GCM_MAGIC) - GCM_NONCE_BYTES - 16
        try:
            with open(dest, 'wb') as output:
                while remaining > 0:
                    block = stream.read(min(chunk, remaining))
                    if not block:
                        raise ValueError('truncated GCM container')
                    remaining -= len(block)
                    output.write(decryptor.update(block))
                output.write(decryptor.finalize())
                output.flush()
                os.fsync(output.fileno())
        except InvalidTag:
            dest.unlink(missing_ok=True)
            raise ValueError('gcm authentication failed') from None
        except BaseException:
            dest.unlink(missing_ok=True)
            raise
    return dest


def manifest_mac(key_path, payload):
    """Keyed manifest MAC, independent of the payload key."""
    import hmac as _hmac
    return _hmac.new(_derive_key(key_path, KDF_INFO_MANIFEST), payload, hashlib.sha256).hexdigest()


class SystemExecutor:
    """Subprocess boundary. All argv construction lives above this class."""
    timeout = 3600

    def env(self):
        path = os.environ.get('PATH') or '/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin'
        return {'PATH': path, 'LANG': 'C.UTF-8', 'HOME': '/root',
                'PYTHONDONTWRITEBYTECODE': '1'}

    def capture(self, argv, *, stdin=None, timeout=None):
        try:
            result = subprocess.run(argv, input=stdin, capture_output=True, timeout=timeout or self.timeout,
                                    check=False, env=self.env())
        except FileNotFoundError:
            return Completed(127, b'', ('missing command: %s' % argv[0]).encode())
        return Completed(result.returncode, result.stdout, result.stderr)

    def pipeline(self, argv_first, argv_second, dest=None, *, timeout=None):
        """Run `argv_first | argv_second`; returns Completed, never raises on exit status."""
        first = second = None
        try:
            first = subprocess.Popen(argv_first, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=self.env())
            second = subprocess.Popen(argv_second, stdin=first.stdout, stdout=subprocess.PIPE,
                                      stderr=subprocess.PIPE, env=self.env())
            first.stdout.close()
            out, err = second.communicate(timeout=timeout or self.timeout)
            first_err = first.stderr.read()
            first.wait(timeout=30)
        except FileNotFoundError:
            return Completed(127, b'', ('missing command: %s' % argv_first[0]).encode())
        finally:
            for process in (first, second):
                if process and process.poll() is None:
                    process.kill()
        if dest is not None:
            Path(dest).write_bytes(out)
        # A producer that only emitted SIGPIPE because the consumer finished
        # reading (pg_restore -l reads the TOC, not the whole archive) did not
        # fail: the pipeline is judged by the consumer. A real producer failure
        # (corrupt input, missing tool) still surfaces when the consumer fails,
        # or through the producer's own non-SIGPIPE exit status.
        first_rc = 0 if second.returncode == 0 and first.returncode == -signal.SIGPIPE \
            else first.returncode
        completed = Completed(first_rc or second.returncode, out, first_err + err)
        completed.first_rc, completed.second_rc = first_rc, second.returncode
        return completed

    def capture_pipeline(self, argv_first, argv_second, *, timeout=None):
        return self.pipeline(argv_first, argv_second, dest=None, timeout=timeout)

    def open_stream(self, argv):
        """Start a producer and expose its stdout for streaming consumers."""
        try:
            return subprocess.Popen(argv, stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE, env=self.env())
        except FileNotFoundError:
            raise BackupError('verify_failed', 'missing command: %s' % argv[0]) from None

    def compress(self, source, dest, level=None):
        result = self.capture([ZSTD] + list(level or ['-3']) + ['-T2', '-q', '-f', '-o', str(dest), str(source)])
        if Path(dest).is_file():
            os.chmod(dest, 0o600)
        return result

    def decompress(self, source, dest):
        return self.capture([ZSTD, '-d', '-f', '-q', '-o', str(dest), str(source)])

    def encrypt(self, source, dest, key_path):
        try:
            aes_gcm_encrypt(key_path, source, dest)
        except Exception as error:  # boundary: report, never raise into the run loop
            return Completed(1, b'', ('gcm encryption failed: %s' % type(error).__name__).encode())
        return Completed(0, b'', b'')

    def decrypt(self, source, dest, key_path, cipher=None):
        cipher = cipher or ENCRYPTION_CIPHER
        if cipher in LEGACY_CIPHERS:
            return self.capture([OPENSSL, 'enc', '-d', '-aes-256-cbc', '-pbkdf2',
                                 '-iter', ENCRYPTION_ITERATIONS, '-md', 'sha256',
                                 '-in', str(source), '-out', str(dest),
                                 '-pass', 'file:' + str(key_path)])
        try:
            aes_gcm_decrypt_stream(key_path, source, dest)
        except Exception as error:  # InvalidTag on tamper, ValueError on truncation
            return Completed(1, b'', ('gcm decryption failed: %s' % type(error).__name__).encode())
        return Completed(0, b'', b'')


class RecordingExecutor(SystemExecutor):
    """Test executor: deterministic artifact bytes, injectable failures."""

    def __init__(self, *, fail=None, content=None):
        self.calls = []
        self.fail = set(fail or ())
        self.content = content or {}
        self.dirs = []

    def _payload(self, argv):
        name = Path(argv[0]).name
        return self.content.get(name, ('fake:%s' % name).encode())

    def capture(self, argv, *, stdin=None, timeout=None):
        self.calls.append(('capture', tuple(argv), stdin))
        name = Path(argv[0]).name
        if name in self.fail or 'capture' in self.fail:
            return Completed(1, b'', b'injected capture failure')
        if name == PSQL and stdin:
            return Completed(0, b'sites|2\nusers|2\n', b'')
        if name in (MARIADB,):
            return Completed(0, b'appdb\n', b'')
        return Completed(0, self.content.get(name + ':stdout', b''), b'')

    def pipeline(self, argv_first, argv_second, dest=None, *, timeout=None):
        self.calls.append(('pipeline', tuple(argv_first), tuple(argv_second)))
        names = {Path(argv_first[0]).name, Path(argv_second[0]).name}
        if names & self.fail:
            return Completed(1, b'', b'injected pipeline failure')
        payload = self.content.get(Path(argv_second[0]).name,
                                   (b'fake:' + Path(argv_first[0]).name.encode()) * 64)
        # GNU tar writes the listed-incremental snapshot as a side effect.
        for item in argv_first:
            if str(item).startswith('--listed-incremental='):
                snar = Path(str(item).split('=', 1)[1])
                if str(snar) != '/dev/null':
                    previous = snar.read_bytes() if snar.is_file() else b''
                    snar.write_bytes(previous + b'fake-snar\n')
        if dest is not None:
            Path(dest).write_bytes(payload)
        if '-o' in argv_second:
            output = Path(argv_second[argv_second.index('-o') + 1])
            output.write_bytes(self.content.get('artifact', b'fake:compressed' * 32))
            payload = b''
        return Completed(0, payload, b'')

    def compress(self, source, dest, level=None):
        self.calls.append(('compress', str(source), str(dest)))
        Path(dest).write_bytes(self.content.get('artifact', b'fake:compressed' * 32))
        return Completed(0, b'', b'')

    def decompress(self, source, dest):
        self.calls.append(('decompress', str(source), str(dest)))
        Path(dest).write_bytes(self.content.get('extracted', b'fake:extracted' * 32))
        return Completed(0, b'', b'')

    def encrypt(self, source, dest, key_path):
        self.calls.append(('encrypt', str(source), str(dest), str(key_path)))
        Path(dest).write_bytes(b'ENC:' + Path(source).read_bytes())
        os.chmod(dest, 0o600)
        return Completed(0, b'', b'')

    def decrypt(self, source, dest, key_path, cipher=None):
        self.calls.append(('decrypt', str(source), str(dest), str(key_path), cipher))
        data = Path(source).read_bytes()
        Path(dest).write_bytes(data[4:] if data.startswith(b'ENC:') else data)
        return Completed(0, b'', b'')


# --------------------------------------------------------------------------- retention

class RunInfo:
    __slots__ = ('snapshot', 'started', 'bytes', 'pinned', 'run_id', 'manual',
                 'chain_id', 'backup_type', 'parent_run', 'storage', 'trigger', 'kinds')

    def __init__(self, snapshot, started=None, bytes=0, pinned=False, run_id=None, manual=False,
                 chain_id=None, backup_type='full', parent_run=None, storage=None, trigger=None,
                 kinds=None):
        self.snapshot = snapshot
        self.started = started or parse_stamp(snapshot)
        self.bytes = int(bytes)
        self.pinned = bool(pinned)
        self.run_id = run_id
        self.manual = bool(manual)
        # Old runs carry no chain fields: each is a full chain of length one.
        self.chain_id = chain_id or snapshot
        self.backup_type = backup_type if backup_type in BACKUP_TYPES else 'full'
        self.parent_run = parent_run
        self.storage = storage
        # 'schedule' | 'manual' | 'customer' (None when unknown, e.g. a bare scan).
        self.trigger = trigger
        # Content kinds the run really holds (CONTENT_KEYS); None = unknown.
        self.kinds = kinds


def _global_prune_candidates(infos):
    """Runs the global (GFS / max-full) retention may count and prune.

    Customer self-service runs are standalone per-site backups with their own
    keep-newest-3 rule (prune_customer_runs); they must neither consume the
    schedule's slots nor be pruned by it.
    """
    return [info for info in infos if getattr(info, 'trigger', None) != CUSTOMER_TRIGGER]


def select_prune(runs, retention, *, now=None, min_age=MIN_RUN_AGE_SECONDS):
    """GFS retention. Returns (prune_snapshots, classes_by_snapshot).

    Never prunes pinned runs, the newest `keep_last`, a run younger than
    `min_age`, or anything that would take the surviving count below
    `min_runs`. Non-pinned survivors are classified daily/weekly/monthly.
    """
    now = now or utcnow()
    daily = retention.get('daily', 7)
    weekly = retention.get('weekly', 4)
    monthly = retention.get('monthly', 3)
    keep_last = retention.get('keep_last', 2)
    min_runs = retention.get('min_runs', 2)
    ordered = sorted(runs, key=lambda item: item.started, reverse=True)
    keep, classes = set(), {}
    for item in ordered[:keep_last]:
        keep.add(item.snapshot)
    for item in ordered[:max(min_runs, 1)]:
        keep.add(item.snapshot)
    for item in ordered:
        if (now - item.started).total_seconds() < min_age:
            keep.add(item.snapshot)
        if item.pinned:
            keep.add(item.snapshot)
            classes.setdefault(item.snapshot, 'manual')
    # Daily: newest run per UTC date for the most recent `daily` dates.
    seen_dates, daily_dates = set(), []
    for item in ordered:
        day = item.started.date()
        if day in seen_dates:
            continue
        if len(seen_dates) >= daily:
            break
        seen_dates.add(day)
        daily_dates.append(day)
        keep.add(item.snapshot)
        classes.setdefault(item.snapshot, 'manual' if item.manual else 'daily')
    oldest_daily = min(daily_dates) if daily_dates else None
    # Weekly: newest run per ISO week older than the daily window.
    seen_weeks, weekly_weeks = set(), []
    for item in ordered:
        if oldest_daily is not None and item.started.date() >= oldest_daily:
            continue
        week = item.started.isocalendar()[:2]
        if week in seen_weeks:
            continue
        if len(seen_weeks) >= weekly:
            break
        seen_weeks.add(week)
        weekly_weeks.append(week)
        keep.add(item.snapshot)
        classes.setdefault(item.snapshot, 'manual' if item.manual else 'weekly')
    oldest_week = min(weekly_weeks) if weekly_weeks else None
    # Monthly: newest run per calendar month older than the weekly window.
    seen_months = set()
    for item in ordered:
        if oldest_week is not None:
            if (item.started.isocalendar()[:2]) >= oldest_week:
                continue
        month = (item.started.year, item.started.month)
        if month in seen_months:
            continue
        if len(seen_months) >= monthly:
            break
        seen_months.add(month)
        keep.add(item.snapshot)
        classes.setdefault(item.snapshot, 'manual' if item.manual else 'monthly')
    pruned = [item.snapshot for item in ordered if item.snapshot not in keep]
    survivors = len(ordered) - len(pruned)
    if survivors < min_runs:
        for snapshot in list(reversed(pruned)):
            if survivors >= min_runs:
                break
            pruned.remove(snapshot)
            survivors += 1
    for snapshot in keep:
        classes.setdefault(snapshot, 'daily')
    return pruned, classes


def _chains(runs):
    chains = {}
    for item in runs:
        chains.setdefault(item.chain_id or item.snapshot, []).append(item)
    for members in chains.values():
        members.sort(key=lambda item: item.started)
    return chains


def close_over_dependencies(runs, keep):
    """Add every chain ancestor of a kept run to ``keep``.

    An incremental run is restorable only with every earlier run of its chain
    (full + each incremental in order), so a kept run pins its whole prefix.
    Deleting a chain's *tail* is always safe; deleting its head never is.
    """
    keep = set(keep)
    for members in _chains(runs).values():
        newest = -1
        for index, item in enumerate(members):
            if item.snapshot in keep:
                newest = index
        for item in members[:newest + 1]:
            keep.add(item.snapshot)
    return keep


def chain_dependents(runs, snapshots):
    """Runs that depend on any of ``snapshots`` (later members of the chain)."""
    wanted = set(snapshots)
    dependents = set()
    for members in _chains(runs).values():
        hit = False
        for item in members:
            if hit and item.snapshot not in wanted:
                dependents.add(item.snapshot)
            if item.snapshot in wanted:
                hit = True
    return dependents


def _chains_by_kind(runs):
    """[(kind or None, [chain key])]: the chains that hold each content kind.

    A run with unknown content counts for every kind another run is known to
    hold; None collects the chains without any kind.
    """
    chains = _chains(runs)
    present = set().union(*(item.kinds for item in runs if item.kinds))
    held = {key: set().union(*(present if item.kinds is None else item.kinds for item in members))
            for key, members in chains.items()}
    grouped = [(kind, [key for key in chains if (kind in held[key] if kind else not held[key])])
               for kind in CONTENT_KEYS + (None,)]
    return [(kind, keys) for kind, keys in grouped if keys]


def select_prune_chains(runs, retention, *, max_full=None, now=None, min_age=MIN_RUN_AGE_SECONDS):
    """Retention per content kind. Returns (prune_snapshots, classes_by_snapshot).

    The policy is applied separately to the chains holding site files, mail,
    databases and configs, and a run survives if any of them keeps it. A
    database-only run can therefore never use up the slots of the chains that
    hold files. Each group keeps at least what one common pass would keep.
    """
    now = now or utcnow()
    runs = list(runs)
    keep, classes = set(), {}
    chains = _chains(runs)
    for _kind, keys in _chains_by_kind(runs):
        group = [item for key in keys for item in chains[key]]
        pruned, group_classes = _select_prune_group(group, retention, max_full=max_full,
                                                    now=now, min_age=min_age)
        keep |= {item.snapshot for item in group} - set(pruned)
        for snapshot, value in group_classes.items():
            classes.setdefault(snapshot, value)
    ordered = sorted(runs, key=lambda item: item.started, reverse=True)
    return [item.snapshot for item in ordered if item.snapshot not in keep], classes


def _select_prune_group(runs, retention, *, max_full=None, now=None, min_age=MIN_RUN_AGE_SECONDS):
    """Chain-aware retention of one group. Returns (prune_snapshots, classes_by_snapshot).

    With ``max_full`` (schedule.max_full_backups) retention counts whole
    chains: the newest ``max_full`` chains are kept and older chains go as a
    unit. Without it the GFS policy picks runs as before. In both modes the
    safety rules (pinned, younger than ``min_age``, newest ``keep_last`` and
    ``min_runs``) apply, and the result is closed over chain dependencies, so
    no kept incremental ever loses its full or an earlier incremental.
    """
    now = now or utcnow()
    runs = list(runs)
    ordered = sorted(runs, key=lambda item: item.started, reverse=True)
    if not max_full:
        pruned, classes = select_prune(runs, retention, now=now, min_age=min_age)
        keep = close_over_dependencies(runs, {item.snapshot for item in runs} - set(pruned))
    else:
        keep_last = retention.get('keep_last', 2)
        min_runs = retention.get('min_runs', 2)
        chains = _chains(runs)
        order = sorted(chains, key=lambda key: chains[key][0].started, reverse=True)
        kept_chains = set(order[:int(max_full)])
        protected = {item.snapshot for item in ordered[:keep_last]}
        protected |= {item.snapshot for item in ordered[:max(min_runs, 1)]}
        for item in ordered:
            if item.pinned or (now - item.started).total_seconds() < min_age:
                protected.add(item.snapshot)
        for key, members in chains.items():
            if any(item.snapshot in protected for item in members):
                kept_chains.add(key)
        keep = {item.snapshot for key in kept_chains for item in chains[key]}
        classes = {}
        for item in ordered:
            if item.snapshot in keep:
                classes[item.snapshot] = 'manual' if (item.pinned or item.manual) else 'daily'
        keep = close_over_dependencies(runs, keep)
    for snapshot in keep:
        classes.setdefault(snapshot, 'daily')
    pruned = [item.snapshot for item in ordered if item.snapshot not in keep]
    return pruned, classes


# --------------------------------------------------------------------------- state

class NullState:
    """No-database state used by offline tools and unit tests."""

    def claim(self, run_id=None, trigger='schedule', actor_id=None, create=True):
        if not run_id and not create:
            return None, None
        return run_id or str(uuid.uuid4()), trigger

    def run_options(self, run_id):
        return {}

    def finish(self, run_id, *, snapshot, started, finished, artifacts, raw_bytes, classes,
               coverage=None, meta=None):
        return None

    def subscription_sites(self, subscription_id):
        return []

    def database_owner(self, database):
        return None

    def backfill_artifact_encryption(self, run_id, artifacts, *, default=None, limit=1000):
        return 0

    def fail(self, run_id, code, detail=''):
        return None

    def mark_pruned(self, snapshot):
        return None

    def mark_deleted(self, snapshot):
        return None

    def mark_verified(self, run_id, detail, failed):
        return None

    def runs(self):
        return []

    def failed_runs(self):
        return []

    def has_running(self):
        return False

    def close_interrupted(self, keep=None):
        return []

    def chain_corrupt(self, chain_id):
        return False

    def last_success_bytes(self):
        return 0

    def pending_verify(self):
        return None

    def verify_done(self, job_id, status, detail):
        return None

    def sites(self):
        return []

    def site(self, site_id):
        raise BackupError('not_found', 'no database state available')

    def site_databases(self, site_id):
        return []

    def site_databases_map(self):
        return {}

    def record_coverage(self, run_id, rows, *, limit=5000):
        return 0

    def update_job(self, job_id, payload, status=None):
        return None

    def import_remote_run(self, manifest, snapshot, *, actor_id=None, verified=True):
        return {'run_id': manifest.get('run_id'), 'snapshot': snapshot, 'existing': False}


class PgState:
    """Writes run state as postgres, using psql stdin variables only."""

    def __init__(self, executor, database=PG_DATABASE):
        self.executor = executor
        self.database = database

    def _prefix(self):
        if os.geteuid() == 0 and Path(RUNUSER).exists():
            return [RUNUSER, '-u', 'postgres', '--']
        return []

    def _run(self, sql, variables=None):
        argv = self._prefix() + [PSQL, '-X', '-q', '-A', '-t', '-v', 'ON_ERROR_STOP=1', '-d', self.database]
        for key, value in (variables or {}).items():
            argv.extend(['--set', '%s=%s' % (key, value)])
        argv.append('--file=-')
        result = self.executor.capture(argv, stdin=sql.encode('utf-8'))
        if result.returncode:
            raise BackupError('dump_failed', 'state write failed: %s' % scrub(result.stderr.decode('utf-8', 'replace')))
        return result.stdout.decode('utf-8', 'replace')

    def claim(self, run_id=None, trigger='schedule', actor_id=None, create=True):
        if trigger not in ('schedule', 'manual', CUSTOMER_TRIGGER):
            raise BackupError('config_invalid', 'invalid trigger')
        if run_id:
            if not UUID_RE.match(str(run_id)):
                raise BackupError('config_invalid', 'invalid run id')
            sql = (
                "UPDATE backup_runs SET status='running',started_at=now() "
                "WHERE id=:'run_id'::uuid AND status IN ('queued','running') RETURNING id,trigger;")
            out = self._run(sql, {'run_id': run_id})
            if not out.strip():
                raise BackupError('run_exists', 'queued run was not found or already finished')
            self._run("UPDATE jobs SET status='running',updated_at=now() WHERE id=:'run_id';",
                      {'run_id': run_id})
            # The row's own trigger wins: a queued customer run must be taken
            # as one (site-only, standalone) whoever started the unit.
            stored = out.strip().splitlines()[0].split('|')
            if len(stored) == 2 and stored[1] in ('schedule', 'manual', CUSTOMER_TRIGGER):
                return run_id, stored[1]
            return run_id, trigger
        sql = (
            "WITH candidate AS (SELECT id FROM backup_runs WHERE status='queued' "
            "ORDER BY started_at FOR UPDATE SKIP LOCKED LIMIT 1) "
            "UPDATE backup_runs r SET status='running',started_at=now() FROM candidate c "
            "WHERE r.id=c.id RETURNING r.id,r.trigger;")
        out = self._run(sql)
        line = out.strip().splitlines()[0] if out.strip() else ''
        if line:
            chosen = line.split('|')
            self._run("UPDATE jobs SET status='running',updated_at=now() WHERE id=:'run_id';",
                      {'run_id': chosen[0]})
            return chosen[0], chosen[1]
        if not create:
            return None, None
        new_id = str(uuid.uuid4())
        self._run(
            "INSERT INTO backup_runs(id,status,trigger,target,started_at) "
            "VALUES(:'run_id'::uuid,'running',:'trigger','local',now());",
            {'run_id': new_id, 'trigger': trigger})
        return new_id, trigger

    def run_options(self, run_id):
        """Options a superadmin chose for a queued manual run (migration 053)."""
        if not run_id or not UUID_RE.match(str(run_id)):
            return {}
        out = self._run("SELECT coalesce(options::text,'') FROM backup_runs WHERE id=:'run_id'::uuid;",
                        {'run_id': run_id})
        try:
            value = json.loads(out.strip() or '{}')
        except ValueError:
            return {}
        return value if isinstance(value, dict) else {}

    def subscription_sites(self, subscription_id):
        if not subscription_id or not UUID_RE.match(str(subscription_id)):
            raise BackupError('invalid_input', 'invalid subscription id')
        out = self._run("SELECT id,kind,domain FROM sites WHERE subscription_id=:'sub'::uuid "
                        "ORDER BY domain;", {'sub': subscription_id})
        rows = []
        for line in out.strip().splitlines():
            parts = line.split('|')
            if len(parts) == 3 and SITE_ID_RE.match(parts[0]):
                rows.append({'id': parts[0], 'kind': parts[1], 'domain': parts[2]})
        return rows

    def database_owner(self, database):
        if not isinstance(database, str) or not IDENT_RE.match(database):
            return None
        out = self._run("SELECT site_id FROM site_databases WHERE name=:'name' "
                        "AND status <> 'deleted' ORDER BY site_id LIMIT 1;", {'name': database})
        value = out.strip()
        return value if SITE_ID_RE.match(value) else None

    def finish(self, run_id, *, snapshot, started, finished, artifacts, raw_bytes, classes,
               coverage=None, meta=None):
        meta = dict(meta or {})
        variables = {
            'run_id': run_id, 'snapshot': snapshot,
            'duration': int((finished - started).total_seconds() * 1000),
            'bytes': sum(item['bytes'] for item in artifacts),
            'raw_bytes': int(raw_bytes or 0),
            'artifact_count': len(artifacts),
            'retention_class': classes.get(snapshot) or 'daily',
            'btype': meta.get('type') if meta.get('type') in BACKUP_TYPES else 'full',
            'chain': str(meta.get('chain_id') or ''),
            'parent': str(meta.get('parent_run') or ''),
            'comment': validate_comment(meta.get('comment') or ''),
            'location': meta.get('location') if meta.get('location') in STORAGE_TARGETS else 'local',
            'warnings': json.dumps([scrub(item) for item in (meta.get('warnings') or [])][:50]),
            'content': json.dumps(meta.get('content') or {}),
        }
        statements = ["UPDATE backup_runs SET status='succeeded',snapshot=:'snapshot',"
                      "finished_at=now(),duration_ms=:'duration',bytes=:'bytes',"
                      "raw_bytes=:'raw_bytes',artifact_count=:'artifact_count',"
                      "retention_class=:'retention_class',error_code=NULL,error_detail=NULL,"
                      "backup_type=:'btype',chain_id=nullif(:'chain',''),"
                      "parent_snapshot=nullif(:'parent',''),comment=nullif(:'comment',''),"
                      "storage=:'location',warnings=:'warnings'::jsonb,content=:'content'::jsonb "
                      "WHERE id=:'run_id';"]
        for index, item in enumerate(artifacts):
            variables['a%d_name' % index] = item['name']
            variables['a%d_kind' % index] = item['kind']
            variables['a%d_source' % index] = item['source']
            variables['a%d_bytes' % index] = int(item['bytes'])
            variables['a%d_raw' % index] = int(item.get('raw_bytes') or 0)
            variables['a%d_sha' % index] = item['sha256']
            variables['a%d_comp' % index] = item.get('compression') or ''
            variables['a%d_enc' % index] = (item.get('encryption') or {}).get('cipher') or ''
            statements.append(
                "INSERT INTO backup_artifacts(run_id,name,kind,source,bytes,raw_bytes,sha256,compression,encryption) "
                "VALUES(:'run_id'::uuid,:'a%d_name',:'a%d_kind',:'a%d_source',:'a%d_bytes',:'a%d_raw',"
                ":'a%d_sha',nullif(:'a%d_comp',''),nullif(:'a%d_enc','')) ON CONFLICT (run_id,name) DO UPDATE SET "
                "bytes=excluded.bytes,raw_bytes=excluded.raw_bytes,sha256=excluded.sha256,"
                "encryption=excluded.encryption;"
                % (index, index, index, index, index, index, index, index))
        # Coverage is derived from the same manifest, so committing it in this
        # transaction (below) is what guarantees a visible run always answers
        # "which sites does it contain?" without a post-commit race.
        for index, row in enumerate(list(coverage or [])[:5000]):
            if not isinstance(row, dict):
                continue
            site_id = str(row.get('site_id') or '')
            artifact = str(row.get('artifact') or '')
            if not SITE_ID_RE.match(site_id) or not ARTIFACT_RE.match(artifact):
                continue
            variables['c%d_site' % index] = site_id
            variables['c%d_artifact' % index] = artifact
            variables['c%d_files' % index] = max(int(row.get('files') or 0), 0)
            variables['c%d_bytes' % index] = max(int(row.get('bytes') or 0), 0)
            statements.append(
                "INSERT INTO backup_site_coverage(run_id,site_id,artifact,files,bytes,truncated) "
                "VALUES(:'run_id'::uuid,:'c%d_site',:'c%d_artifact',:'c%d_files',:'c%d_bytes',%s) "
                "ON CONFLICT (run_id,site_id,artifact) DO UPDATE SET files=excluded.files,"
                "bytes=excluded.bytes,truncated=excluded.truncated;"
                % (index, index, index, index, 'true' if row.get('truncated') else 'false'))
        statements.append("UPDATE jobs SET status='succeeded',result='{\"status\":\"succeeded\"}',"
                          "updated_at=now() WHERE id=:'run_id';")
        # One transaction: a partially-written coverage index must never make a
        # committed run look like it lacks the site.
        self._run('BEGIN;\n' + '\n'.join(statements) + '\nCOMMIT;', variables)

    def backfill_artifact_encryption(self, run_id, artifacts, *, default=None, limit=1000):
        """Fill a missing artifact cipher from the manifest (idempotent)."""
        if not run_id or not UUID_RE.match(str(run_id)) or not artifacts:
            return 0
        fallback = _artifact_encryption_cipher(default)
        statements = []
        variables = {'run_id': run_id}
        for index, item in enumerate(list(artifacts)[:limit]):
            if not isinstance(item, dict):
                continue
            name = str(item.get('name') or '')
            cipher = _artifact_encryption_cipher(item.get('encryption')) or fallback
            if not ARTIFACT_RE.match(name) or not cipher:
                continue
            variables['e%d_name' % index] = name
            variables['e%d_cipher' % index] = cipher
            statements.append(
                "UPDATE backup_artifacts SET encryption=:'e%d_cipher' "
                "WHERE run_id=:'run_id'::uuid AND name=:'e%d_name' "
                "AND (encryption IS NULL OR encryption='');" % (index, index))
        if not statements:
            return 0
        self._run('BEGIN;\n' + '\n'.join(statements) + '\nCOMMIT;', variables)
        return len(statements)

    def fail(self, run_id, code, detail=''):
        code = code if code in ERROR_CODES else 'interrupted'
        self._run(
            "UPDATE backup_runs SET status='failed',finished_at=now(),error_code=:'code',"
            "error_detail=:'detail' WHERE id=:'run_id'::uuid;"
            "UPDATE jobs SET status='failed',result='{\"status\":\"failed\"}',updated_at=now() "
            "WHERE id=:'run_id';",
            {'run_id': run_id, 'code': code, 'detail': scrub(detail)})

    def mark_pruned(self, snapshot, run_id=None):
        self._run(
            "UPDATE backup_runs SET status='pruned',pruned_at=now() "
            "WHERE snapshot=:'snapshot' AND status IN ('succeeded','verified');"
            # A failed run keeps its failure on record; only its files are gone.
            "UPDATE backup_runs SET pruned_at=now() "
            "WHERE snapshot=:'snapshot' AND status='failed';",
            {'snapshot': snapshot})

    def unverified_snapshots(self):
        """Succeeded runs with a local copy that were never verified, oldest
        first (the daily drill works the backlog down)."""
        out = self._run(
            "SELECT snapshot FROM backup_runs WHERE status='succeeded' AND verified_at IS NULL"
            " AND snapshot IS NOT NULL AND coalesce(storage,'local') IN ('local','both')"
            " ORDER BY finished_at;")
        return [line.strip() for line in out.splitlines() if SNAPSHOT_RE.match(line.strip())]

    def mark_verified(self, run_id, detail, failed, job_id=None):
        target = job_id or run_id
        self._run(
            "UPDATE backup_runs SET verified_at=now(),verify_detail=:'detail'"
            + (",status='failed',error_code='verify_failed'" if failed else ",status='verified',error_code=NULL")
            + " WHERE id=:'run_id'::uuid;"
            # Later incrementals were verified on top of this link: they must
            # be proven again (the daily drill does it), not stay "verified".
            + ("UPDATE backup_runs d SET status='succeeded',verified_at=NULL,"
               "verify_detail='an earlier backup of the chain failed verification' "
               "FROM backup_runs p WHERE p.id=:'run_id'::uuid AND d.chain_id=p.chain_id "
               "AND d.snapshot>p.snapshot AND d.status='verified';" if failed else "")
            + ("UPDATE jobs SET status='failed',updated_at=now() WHERE id=:'job_id';" if failed else
               "UPDATE jobs SET status='succeeded',updated_at=now() WHERE id=:'job_id';"),
            {'run_id': run_id, 'job_id': target, 'detail': scrub(detail)})

    def mark_deleted(self, snapshot):
        """A superadmin delete: same terminal state as retention, with a note."""
        self._run(
            "UPDATE backup_runs SET status='pruned',pruned_at=now(),"
            "verify_detail=coalesce(verify_detail,'deleted by superadmin') "
            "WHERE snapshot=:'snapshot' AND status IN ('succeeded','verified','failed');",
            {'snapshot': snapshot})

    def runs(self):
        out = self._run("SELECT id,snapshot,started_at,pinned,bytes,trigger FROM backup_runs "
                        "WHERE snapshot IS NOT NULL AND status IN ('succeeded','verified') "
                        "ORDER BY started_at DESC;")
        rows = []
        for line in out.strip().splitlines():
            parts = line.split('|')
            if len(parts) != 6 or not parts[1]:
                continue
            rows.append(RunInfo(parts[1], bytes=int(parts[4] or 0),
                                pinned=parts[3] == 't', run_id=parts[0],
                                trigger=parts[5] or None))
        return rows

    def failed_runs(self):
        """(run id, snapshot or '', pinned) of runs whose files may still be on
        disk although ``runs()`` no longer lists them."""
        out = self._run("SELECT id,coalesce(snapshot,''),pinned FROM backup_runs "
                        "WHERE status IN ('failed','pruned');")
        rows = [line.split('|') for line in out.strip().splitlines()]
        return [(parts[0], parts[1], parts[2] == 't') for parts in rows if len(parts) == 3]

    def has_running(self):
        return bool(self._run("SELECT 1 FROM backup_runs WHERE status='running' LIMIT 1;").strip())

    def close_interrupted(self, keep=None):
        """Close `running` rows left by a killed process. The caller holds the
        backup lock, so no live run can own one; ``keep`` is the row about to
        be claimed. Queued rows are untouched."""
        keep = str(keep) if keep and UUID_RE.match(str(keep)) else ''
        out = self._run(
            "WITH closed AS (UPDATE backup_runs SET status='failed',finished_at=now(),"
            "error_code='interrupted',error_detail='The backup process stopped before it finished' "
            "WHERE status='running' AND id::text<>:'keep' RETURNING id), "
            "job AS (UPDATE jobs SET status='failed',"
            "result='{\"status\":\"failed\",\"error\":\"interrupted\"}',updated_at=now() "
            "WHERE operation='backup-run' AND status IN ('queued','running') "
            "AND id IN (SELECT id::text FROM closed) RETURNING id) SELECT id FROM closed;",
            {'keep': keep})
        return [line.strip() for line in out.splitlines() if UUID_RE.match(line.strip())]

    def chain_corrupt(self, chain_id):
        """A run of this chain failed verification: never build on it again."""
        if not SNAPSHOT_RE.match(str(chain_id or '')):
            return False
        return bool(self._run(
            "SELECT 1 FROM backup_runs WHERE chain_id=:'chain' AND status='failed' "
            "AND error_code='verify_failed' LIMIT 1;", {'chain': chain_id}).strip())

    def last_success_bytes(self):
        out = self._run("SELECT coalesce(bytes,0) FROM backup_runs WHERE status IN ('succeeded','verified') "
                        "ORDER BY finished_at DESC NULLS LAST LIMIT 1;")
        try:
            return int(out.strip() or 0)
        except ValueError:
            return 0

    def pending_verify(self):
        out = self._run("SELECT id,result FROM jobs WHERE operation='verify-backup' AND status='queued' "
                        "ORDER BY created_at LIMIT 1;")
        line = out.strip().splitlines()[0] if out.strip() else ''
        if not line:
            return None
        job_id, _, payload = line.partition('|')
        try:
            return job_id, json.loads(payload or '{}').get('run_id')
        except ValueError:
            return job_id, None

    def snapshot_for(self, run_id):
        """Map a backup_runs UUID (jobs payload) to its on-disk snapshot name."""
        if not run_id or not UUID_RE.match(str(run_id)):
            return ''
        out = self._run("SELECT coalesce(snapshot,'') FROM backup_runs WHERE id=:'run_id'::uuid;",
                        {'run_id': run_id})
        return out.strip()

    def verify_done(self, job_id, status, detail):
        self._run("UPDATE jobs SET status=:'status',result=:'result',updated_at=now() WHERE id=:'id';",
                  {'id': job_id, 'status': status,
                   'result': json.dumps({'status': status, 'detail': scrub(detail)})})

    def sites(self):
        """Index rows the backup uses to attribute archive members to a site."""
        out = self._run("SELECT id,kind,domain FROM sites ORDER BY id;")
        rows = []
        for line in out.strip().splitlines():
            parts = line.split('|')
            if len(parts) != 3 or not parts[0]:
                continue
            rows.append({'id': parts[0], 'kind': parts[1], 'domain': parts[2]})
        return rows

    def site(self, site_id):
        if not site_id or not SITE_ID_RE.match(str(site_id)):
            raise BackupError('invalid_input', 'invalid site id')
        out = self._run(
            "SELECT id,kind,domain,state FROM sites WHERE id=:'site_id';",
            {'site_id': site_id})
        line = out.strip().splitlines()[0] if out.strip() else ''
        parts = line.split('|')
        if len(parts) != 4 or not parts[0]:
            raise BackupError('not_found', 'site not found')
        return {'id': parts[0], 'kind': parts[1], 'domain': parts[2], 'state': parts[3]}

    def site_quota(self, site_id):
        """Disk-pool facts of the site's subscription: project id and plan MB."""
        if not site_id or not SITE_ID_RE.match(str(site_id)):
            raise BackupError('invalid_input', 'invalid site id')
        out = self._run(
            "SELECT coalesce(sub.quota_project::text,'')||'|'||"
            # Effective max_disk_mb (limits_core rule: 0 = unlimited stays 0,
            # else plan/override + add-on sum; migration 067 addon_limits).
            "coalesce((CASE WHEN coalesce(sub.limits->>'max_disk_mb','0')::bigint > 0"
            " THEN (sub.limits->>'max_disk_mb')::bigint"
            " + coalesce((sub.addon_limits->>'max_disk_mb')::bigint,0)"
            " ELSE 0 END)::text,'') FROM sites si "
            "JOIN subscriptions sub ON sub.id=si.subscription_id "
            "WHERE si.id=:'site_id';", {'site_id': site_id})
        line = out.strip().splitlines()[0] if out.strip() else ''
        parts = line.split('|')
        if len(parts) != 2 or not parts[0].isdigit() or not parts[1].isdigit():
            return None
        return {'project': int(parts[0]), 'max_disk_mb': int(parts[1])}

    def site_databases(self, site_id):
        if not site_id or not SITE_ID_RE.match(str(site_id)):
            raise BackupError('invalid_input', 'invalid site id')
        out = self._run(
            "SELECT name FROM site_databases WHERE site_id=:'site_id' AND status <> 'deleted' "
            "ORDER BY name;", {'site_id': site_id})
        return [line.strip() for line in out.strip().splitlines()
                if IDENT_RE.match(line.strip())]

    def site_databases_map(self):
        out = self._run("SELECT site_id,name FROM site_databases "
                        "WHERE status <> 'deleted' ORDER BY site_id,name;")
        mapping = {}
        for line in out.strip().splitlines():
            parts = line.split('|')
            if len(parts) != 2 or not SITE_ID_RE.match(parts[0]):
                continue
            if IDENT_RE.match(parts[1]):
                mapping.setdefault(parts[0], []).append(parts[1])
        return mapping

    def record_coverage(self, run_id, rows, *, limit=5000):
        """Persist manifest-derived per-site coverage after a committed run."""
        if not run_id or not UUID_RE.match(str(run_id)) or not rows:
            return 0
        statements = []
        variables = {'run_id': run_id}
        for index, row in enumerate(list(rows)[:limit]):
            site_id = str(row.get('site_id') or '')
            artifact = str(row.get('artifact') or '')
            if not SITE_ID_RE.match(site_id) or not ARTIFACT_RE.match(artifact):
                continue
            variables['c%d_site' % index] = site_id
            variables['c%d_artifact' % index] = artifact
            variables['c%d_files' % index] = int(row.get('files') or 0)
            variables['c%d_bytes' % index] = int(row.get('bytes') or 0)
            statements.append(
                "INSERT INTO backup_site_coverage(run_id,site_id,artifact,files,bytes,truncated) "
                "VALUES(:'run_id'::uuid,:'c%d_site',:'c%d_artifact',:'c%d_files',:'c%d_bytes',%s) "
                "ON CONFLICT (run_id,site_id,artifact) DO UPDATE SET files=excluded.files,"
                "bytes=excluded.bytes,truncated=excluded.truncated;"
                % (index, index, index, index, 'true' if row.get('truncated') else 'false'))
        if not statements:
            return 0
        self._run('\n'.join(statements), variables)
        return len(statements)

    def update_job(self, job_id, payload, status=None):
        """Write bounded phase/result JSON to the mirrored job row."""
        if not job_id or not UUID_RE.match(str(job_id)):
            return
        data = json.dumps(payload, sort_keys=True)
        if len(data) > 8000:
            # Never cut JSON mid-object: /jobs parses this column.
            data = json.dumps({
                'status': payload.get('status'), 'phase': payload.get('phase'),
                'phases': (payload.get('phases') or [])[-8:],
                'error': payload.get('error'),
                'rollback': payload.get('rollback'), 'truncated': True,
            }, sort_keys=True)[:8000]
        site_id = str(payload.get('site_id') or '')
        guard = (" AND site_id=:'site_id' AND operation IN "
                 "('restore-site','restore-file','restore-db')") if SITE_ID_RE.match(site_id) else ''
        variables = {'job_id': job_id, 'payload': data}
        if guard:
            variables['site_id'] = site_id
        if status:
            if status not in ('queued', 'running', 'succeeded', 'failed'):
                raise BackupError('invalid_input', 'invalid job status')
            variables['status'] = status
            self._run(
                "UPDATE jobs SET status=:'status',result=:'payload',updated_at=now() "
                "WHERE id=:'job_id'::uuid" + guard + ";", variables)
        else:
            self._run(
                "UPDATE jobs SET result=:'payload',updated_at=now() "
                "WHERE id=:'job_id'::uuid" + guard + ";", variables)

    def import_remote_run(self, manifest, snapshot, *, actor_id=None, verified=True):
        """Adopt a pulled remote run into the local index without re-uploading.

        The run is on this server again, so an existing row (typically
        `pruned`) becomes a completed, restorable one. ``verified=False``: its
        own files are intact but its incremental chain is not complete.
        """
        run_id = str(manifest.get('run_id') or '')
        if not UUID_RE.match(run_id) or not SNAPSHOT_RE.match(str(snapshot or '')):
            raise BackupError('verify_failed', 'remote manifest identity is invalid')
        out = self._run(
            "SELECT id FROM backup_runs WHERE id=:'run_id'::uuid OR snapshot=:'snapshot' LIMIT 1;",
            {'run_id': run_id, 'snapshot': snapshot})
        line = out.strip().splitlines()[0] if out.strip() else ''
        chosen = line.strip()
        if chosen and chosen != run_id:
            existing = self._run(
                "SELECT coalesce(snapshot,'') FROM backup_runs WHERE id=:'run_id'::uuid;",
                {'run_id': chosen})
            if existing.strip() != snapshot:
                raise BackupError('run_exists', 'run id or snapshot is already in use')
        artifacts = [item for item in manifest.get('artifacts') or []
                     if item.get('status') == 'ok'
                     and ARTIFACT_RE.match(str(item.get('name') or ''))
                     and SHA_RE.match(str(item.get('sha256') or ''))][:500]
        total = sum(int(item.get('bytes') or 0) for item in artifacts)
        started = str(manifest.get('started_at') or '')
        finished = str(manifest.get('finished_at') or '')
        if not chosen:
            self._run(
                "INSERT INTO backup_runs(id,status,trigger,target,snapshot,started_at,finished_at,"
                "bytes,raw_bytes,artifact_count,retention_class,verified_at,verify_detail,actor_id) "
                "VALUES(:'run_id'::uuid,'verified','manual','remote',:'snapshot',"
                "nullif(:'started','')::timestamptz,nullif(:'finished','')::timestamptz,"
                ":'bytes',0,:'count','manual',now(),'pulled from remote',nullif(:'actor','')::text);",
                {'run_id': run_id, 'snapshot': snapshot, 'started': started,
                 'finished': finished, 'bytes': total, 'count': len(artifacts),
                 'actor': actor_id or ''})
            chosen = run_id
        kind = manifest.get('type') if manifest.get('type') in BACKUP_TYPES else 'full'
        chain_id = str(manifest.get('chain_id') or '')
        parent = str(manifest.get('parent_run') or '')
        content = manifest.get('content')
        variables = {
            'run_id': chosen, 'snapshot': snapshot,
            'status': 'verified' if verified else 'succeeded',
            'verified_at': 'now' if verified else '',
            'detail': 'pulled from remote' if verified else
                      'pulled from remote; its incremental chain is incomplete',
            'btype': kind,
            'chain': chain_id if SNAPSHOT_RE.match(chain_id) else '',
            'parent': parent if SNAPSHOT_RE.match(parent) else '',
            'content': json.dumps(content) if isinstance(content, dict) else ''}
        statements = [
            "UPDATE backup_runs SET status=:'status',snapshot=:'snapshot',pruned_at=NULL,"
            "verified_at=nullif(:'verified_at','')::timestamptz,verify_detail=:'detail',"
            "error_code=NULL,error_detail=NULL,storage='both',backup_type=:'btype',"
            "chain_id=coalesce(nullif(:'chain',''),chain_id),"
            "parent_snapshot=coalesce(nullif(:'parent',''),parent_snapshot),"
            "content=coalesce(nullif(:'content','')::jsonb,content) "
            "WHERE id=:'run_id'::uuid AND status NOT IN ('queued','running');"]
        for index, item in enumerate(artifacts):
            variables['a%d_name' % index] = item['name']
            kind = item.get('kind') if item.get('kind') in (
                'pg_dump', 'mariadb', 'sqlite', 'tar', 'json') else 'tar'
            variables['a%d_kind' % index] = kind
            variables['a%d_source' % index] = item.get('source') or ''
            variables['a%d_bytes' % index] = int(item.get('bytes') or 0)
            variables['a%d_raw' % index] = int(item.get('raw_bytes') or 0)
            variables['a%d_sha' % index] = item.get('sha256') or ''
            variables['a%d_enc' % index] = (item.get('encryption') or {}).get('cipher') or ''
            statements.append(
                "INSERT INTO backup_artifacts(run_id,name,kind,source,bytes,raw_bytes,sha256,"
                "compression,encryption) VALUES(:'run_id'::uuid,:'a%d_name',:'a%d_kind',"
                ":'a%d_source',:'a%d_bytes',:'a%d_raw',:'a%d_sha','zstd-3',"
                "nullif(:'a%d_enc','')) ON CONFLICT (run_id,name) DO UPDATE SET "
                "bytes=excluded.bytes,sha256=excluded.sha256,encryption=excluded.encryption;"
                % (index, index, index, index, index, index, index))
        if statements:
            self._run('BEGIN;\n' + '\n'.join(statements) + '\nCOMMIT;', variables)
        return {'run_id': chosen, 'snapshot': snapshot, 'existing': bool(line.strip())}


# --------------------------------------------------------------------------- lock

class FileLock:
    def __init__(self, path):
        self.path = Path(path)
        self.fd = None

    def __enter__(self):
        parent = self.path.parent
        try:
            info = parent.stat()
        except OSError:
            raise BackupError('config_invalid', 'lock directory is missing') from None
        if info.st_uid not in (0, os.geteuid()):
            raise BackupError('config_invalid', 'untrusted lock directory')
        try:
            self.fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        except OSError as error:
            raise BackupError('config_invalid', 'lock file is not usable: %s' % error.strerror) from None
        info = os.fstat(self.fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_mode & 0o077:
            os.close(self.fd)
            raise BackupError('config_invalid', 'untrusted lock file')
        try:
            fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(self.fd)
            raise Busy() from None
        os.write(self.fd, ('%d\n' % os.getpid()).encode())
        os.fsync(self.fd)
        return self

    def __exit__(self, *exc):
        if self.fd is not None:
            try:
                fcntl.flock(self.fd, fcntl.LOCK_UN)
            finally:
                os.close(self.fd)
                self.fd = None
        return False


# --------------------------------------------------------------------------- artifacts

def _relative(path):
    return path.as_posix().lstrip('/')


def site_storage_paths(root='/home'):
    """Writable ``/home/ks<hex>/storage`` trees of managed PHP sites.

    Enumerated at run time; a new site is covered by the next backup without a
    configuration edit. Symlinks are never followed, so a tenant cannot make
    the backup read outside its own storage directory.
    """
    found = []
    try:
        with os.scandir(root) as entries:
            for entry in entries:
                if not entry.is_dir(follow_symlinks=False):
                    continue
                if not re.fullmatch(r'ks[0-9a-f]{18}', entry.name):
                    continue
                storage = Path(entry.path) / 'storage'
                try:
                    if storage.is_dir() and not storage.is_symlink():
                        found.append(_relative(storage))
                except OSError:
                    continue
    except OSError:
        pass
    return sorted(found)


def site_htdocs_paths(root='/home'):
    """Writable ``/home/ks<hex>/htdocs`` trees of managed PHP sites.

    Without this the archive would carry the per-site storage directory but
    not the document root, so a per-site restore could never put a PHP site
    back. Enumerated at run time exactly like ``site_storage_paths``: no
    configuration edit is needed when a site is added, and symlinks are never
    followed.
    """
    found = []
    try:
        with os.scandir(root) as entries:
            for entry in entries:
                if not entry.is_dir(follow_symlinks=False):
                    continue
                if not SITE_USER_RE.match(entry.name):
                    continue
                htdocs = Path(entry.path) / 'htdocs'
                try:
                    if htdocs.is_dir() and not htdocs.is_symlink():
                        found.append(_relative(htdocs))
                except OSError:
                    continue
    except OSError:
        pass
    return sorted(found)


# Artifact -> Plesk content type. Units (site-*/mail-*) are added separately.
ARTIFACT_CONTENT = {
    'control-db.dump.zst': 'config', 'cloudpanel-db.sq3.zst': 'config',
    'pdns.sqlite3.zst': 'config', 'configs.tar.zst': 'config',
    'secrets.tar.zst': 'config', 'api.tar.zst': 'config',
    'accounts.json.zst': 'config',
    'docker-volumes.tar.zst': 'sites', 'sites.tar.zst': 'sites',
}


def artifact_content(name):
    if name in ARTIFACT_CONTENT:
        return ARTIFACT_CONTENT[name]
    if name.startswith('site-') or name.startswith('sites-'):
        return 'sites'
    if name.startswith('mail-') and name.endswith('.tar.zst'):
        return 'mail'
    if name.startswith('mariadb-'):
        return 'databases'
    return 'config'


def _unit_artifact(prefix, name):
    """``<prefix>-<name>.tar.zst`` within ARTIFACT_RE; long names are hashed."""
    candidate = '%s-%s.tar.zst' % (prefix, name)
    if ARTIFACT_RE.match(candidate) and UNIT_ARTIFACT_RE.match(candidate):
        return candidate
    return '%s-h%s.tar.zst' % (prefix, hashlib.sha256(name.encode('utf-8')).hexdigest()[:24])


def _real_dir(path):
    try:
        return path.is_dir() and not path.is_symlink()
    except OSError:
        return False


def site_units(config):
    """One archive per managed site root, enumerated at run time.

    Same roots the generation-1 ``sites.tar.zst`` packed: ``/home/ks<hex>``
    (htdocs + storage), the legacy demo docroots and every
    ``/opt/cloudpanel-sites|releases/<site>`` directory (grouped by site).
    Symlinks are never followed. Names that are not safe artifact names go
    into one shared ``sites-other.tar.zst`` so nothing is silently skipped.
    """
    source = Path(config.source_root)
    units, other = {}, []
    home = source / 'home'
    try:
        users = sorted(os.scandir(home), key=lambda entry: entry.name)
    except OSError:
        users = []
    for entry in users:
        if not SITE_USER_RE.match(entry.name) or not entry.is_dir(follow_symlinks=False):
            continue
        paths = [_relative(Path('home') / entry.name / leaf) for leaf in ('htdocs', 'storage')
                 if _real_dir(home / entry.name / leaf)]
        if paths:
            units[_unit_artifact('site', entry.name)] = {'paths': paths, 'content': 'sites',
                                                         'key': entry.name}
    for demo in ('demophp', 'demonode'):
        if _real_dir(home / demo / 'htdocs'):
            units[_unit_artifact('site', demo)] = {'paths': ['home/%s/htdocs' % demo],
                                                   'content': 'sites', 'key': demo}
    for base in ('opt/cloudpanel-sites', 'opt/cloudpanel-releases'):
        try:
            entries = sorted(os.scandir(source / base), key=lambda entry: entry.name)
        except OSError:
            continue
        for entry in entries:
            if not entry.is_dir(follow_symlinks=False):
                continue
            relative = '%s/%s' % (base, entry.name)
            if SITE_UNIT_RE.match(entry.name):
                unit = units.setdefault(_unit_artifact('site', entry.name),
                                        {'paths': [], 'content': 'sites', 'key': entry.name})
                unit['paths'].append(relative)
            else:
                other.append(relative)
    # Persistent folders of subscription Docker applications (docs/docker-apps.md).
    try:
        entries = sorted(os.scandir(source / 'var/lib/katman-apps'), key=lambda entry: entry.name)
    except OSError:
        entries = []
    for entry in entries:
        if entry.is_dir(follow_symlinks=False) and UUID_RE.match(entry.name):
            units[_unit_artifact('site', 'apps-' + entry.name)] = {
                'paths': ['var/lib/katman-apps/' + entry.name], 'content': 'sites',
                'key': 'apps-' + entry.name}
    # The administrator's own containers (docs/docker-manager.md): definitions,
    # folders and named volumes. Exported images can be made again.
    for relative in ('etc/cloudpanel-docker', 'var/lib/katman-docker/files', 'var/lib/katman-docker/compose'):
        if (source / relative).is_dir():
            other.append(relative)
    try:
        other += sorted('var/lib/docker/volumes/' + entry.name for entry in os.scandir(source / 'var/lib/docker/volumes')
                        if entry.is_dir(follow_symlinks=False))
    except OSError:
        pass
    if other:
        units['sites-other.tar.zst'] = {'paths': sorted(other), 'content': 'sites',
                                        'key': 'other'}
    return units


def mail_units(config):
    """One archive per mail domain under /var/vmail/<domain> (dovecot maildirs)."""
    base = Path(config.source_root) / VMAIL_ROOT
    units = {}
    try:
        entries = sorted(os.scandir(base), key=lambda entry: entry.name)
    except OSError:
        return units
    for entry in entries:
        if not entry.is_dir(follow_symlinks=False) or not _safe_domain(entry.name):
            continue
        units[_unit_artifact('mail', entry.name)] = {
            'paths': ['%s/%s' % (VMAIL_ROOT, entry.name)], 'content': 'mail', 'key': entry.name}
    return units


def mail_unit_artifact(domain):
    domain = _safe_domain(domain)
    if not domain:
        raise BackupError('invalid_input', 'invalid mail domain')
    return _unit_artifact('mail', domain)


def site_unit_artifact(site):
    """Generation-2 archive name that holds a site's files."""
    identifier = str(site.get('id') or '')
    if identifier == 'php-demo':
        return _unit_artifact('site', 'demophp')
    if identifier == 'node-demo':
        return _unit_artifact('site', 'demonode')
    if not UUID_RE.match(identifier):
        return None
    return _unit_artifact('site', site_user(identifier))


def source_paths(config, content=None):
    """Always-full artifacts (configs, databases dumps, docker volumes).

    Site files and mail are per-unit incremental archives (site_units /
    mail_units); MariaDB dumps are enumerated by take_run.
    """
    enabled = config.artifact_enabled
    selected = content or {key: True for key in CONTENT_KEYS}
    spec = {}
    if selected.get('config'):
        spec.update(_config_spec(enabled))
    if selected.get('sites') and enabled('docker_volumes'):
        spec['docker-volumes.tar.zst'] = ('tar', ['var/lib/docker/volumes'])
    return spec


def _config_spec(enabled):
    spec = {}
    if enabled('control_db'):
        spec['control-db.dump.zst'] = ('pg_dump', PG_DATABASE)
    if enabled('sqlite'):
        spec['cloudpanel-db.sq3.zst'] = ('sqlite', 'home/clp/htdocs/app/data/db.sq3')
    if enabled('pdns'):
        spec['pdns.sqlite3.zst'] = ('sqlite', 'var/lib/cloudpanel-local-dns/data/control.sqlite3')
    if enabled('configs'):
        spec['configs.tar.zst'] = ('tar', [
            'etc/nginx', 'etc/php', 'etc/systemd/system/cloudpanel-control.service',
            'etc/systemd/system/cloudpanel-wake.service', 'etc/systemd/system/cloudpanel-wake.socket',
            'etc/sudoers.d/cloudpanel-control', 'etc/sudoers.d/cloudpanel-wake',
            'etc/sudoers.d/cloudpanel', 'etc/logrotate.d/cloudpanel-db-helper',
            'etc/cron.d/clp', 'etc/tmpfiles.d/cloudpanel-wake.conf', 'etc/hosts',
            # Non-secret panel state a rebuilt host needs (2026-12-13 DR drill):
            # provisioning journals, the panel's DNS/egress/dbadmin settings.
            'var/lib/cloudpanel-site-journals', 'etc/cloudpanel-control/dns.json',
            'etc/cloudpanel-control/egress.json', 'etc/cloudpanel-control/dbadmin.json',
            # Public panel drop-in (browser origin, proxy headers).
            'etc/systemd/system/cloudpanel-control.service.d'])
    if enabled('secrets'):
        spec['secrets.tar.zst'] = ('tar', [
            'etc/cloudpanel-control/token', 'etc/cloudpanel-control/mariadb-admin.cnf',
            'etc/cloudpanel-control/local-ca.crt', 'etc/cloudpanel-local-network/api.key',
            'var/lib/cloudpanel-local-network/ca/ca.key',
            'etc/nginx/ssl-certificates', 'etc/nginx/ssl/dhparams.pem',
            # Found missing in the 2026-12-13 DR drill: without these a rebuilt
            # host loses 2FA (totp.key encrypts the TOTP secrets in PG), the
            # Cloudflare DNS credentials, the SMTP relay,
            # the local CA certificate that matches ca.key, DKIM private keys
            # (published in DNS) and webmail TLS.
            'etc/cloudpanel-control/totp.key',
            'etc/cloudpanel-control/smtp.env', 'etc/cloudpanel-control/cloudflare-dns',
            'var/lib/cloudpanel-local-network/ca/ca.crt',
            'etc/opendkim/keys', 'etc/cloudpanel-mail/webmail', 'etc/cloudpanel-apps',
            # Environment variables of the Node.js and Python applications.
            'etc/katman-node',
            # Public mail TLS and the webmail (Roundcube) data/config.
            'etc/ssl/mail', 'var/lib/cloudpanel-mail/webmail',
            # Renewal state: without it a restored certificate is never renewed.
            'var/lib/cloudpanel-mail/webmail-acme', 'var/lib/cloudpanel-domain-ssl'])
    if enabled('accounts'):
        # Linux site accounts (names, ids, home skeleton; never a password
        # hash) and the host's name<->id table, so a restore on a host whose
        # system uids differ can recreate users and map numeric owners.
        spec[ACCOUNTS_ARTIFACT] = ('accounts', 'etc/passwd')
    if enabled('api_code'):
        spec['api.tar.zst'] = ('tar', ['opt/cloudpanel-control/api', 'opt/cloudpanel-control/bundle'])
    return spec


# --------------------------------------------------------------------------- host accounts
# A full host restore lands on a freshly installed server: the Linux site
# accounts (ks<hex>, the panel proxy user) do not exist there, and system
# accounts (clp, pdns, controlapi, opendkim...) have other numeric ids. The
# accounts artifact carries exactly what is needed to fix both, and nothing
# secret: names, ids, home/shell, supplementary groups, a "locked" flag and
# the directory skeleton of each home (logs/, tmp/...; nginx refuses to start
# when a vhost's log directory is missing). Password hashes are never read
# into it: site accounts are locked (`passwd -l`, nologin) by design.

ACCOUNTS_ARTIFACT = 'accounts.json.zst'
ACCOUNTS_SCHEMA = 1
ACCOUNT_NAME_RE = re.compile(r'\A[a-z_][a-z0-9_-]{0,31}\Z')
ACCOUNT_DEMO_USERS = ('demophp', 'demonode')
ACCOUNT_DIR_DEPTH = 3
ACCOUNT_DIR_LIMIT = 200
ACCOUNT_SKIP_TREES = ('htdocs', 'storage')
CLP_DB_RELATIVE = 'home/clp/htdocs/app/data/db.sq3'


def _read_colon_file(path, fields):
    rows = []
    try:
        text = Path(path).read_text(encoding='utf-8', errors='replace')
    except OSError:
        return rows
    for line in text.splitlines():
        if not line or line.startswith('#'):
            continue
        parts = line.split(':')
        if len(parts) < fields:
            continue
        rows.append(parts)
    return rows


def _clp_site_users(source_root):
    """Site users CloudPanel knows (db.sq3 `site.user`), read-only."""
    import sqlite3
    path = Path(source_root) / CLP_DB_RELATIVE
    if not path.is_file():
        return set()
    try:
        with sqlite3.connect('file:%s?mode=ro' % path, uri=True, timeout=5) as db:
            rows = db.execute('SELECT DISTINCT user FROM site').fetchall()
    except sqlite3.Error:
        return set()
    return {str(row[0]) for row in rows if row and isinstance(row[0], str)}


def _home_skeleton(home, uid_names, gid_names):
    """Directories of one home, depth-bounded; htdocs/storage contents excluded."""
    entries = []
    base = Path(home)
    if not _real_dir(base):
        return entries

    def walk(path, depth):
        if depth > ACCOUNT_DIR_DEPTH or len(entries) >= ACCOUNT_DIR_LIMIT:
            return
        try:
            children = sorted(os.scandir(path), key=lambda entry: entry.name)
        except OSError:
            return
        for entry in children:
            if len(entries) >= ACCOUNT_DIR_LIMIT:
                return
            if not entry.is_dir(follow_symlinks=False):
                continue
            info = entry.stat(follow_symlinks=False)
            relative = os.path.relpath(entry.path, base)
            entries.append({'path': relative, 'mode': '%04o' % stat.S_IMODE(info.st_mode),
                            'owner': uid_names.get(info.st_uid, str(info.st_uid)),
                            'group': gid_names.get(info.st_gid, str(info.st_gid))})
            if depth == 1 and entry.name in ACCOUNT_SKIP_TREES:
                continue
            walk(entry.path, depth + 1)

    walk(base, 1)
    return entries


def collect_accounts(source_root='/'):
    """Snapshot of host accounts for a restore (no password material)."""
    root = Path(source_root)
    passwd = _read_colon_file(root / 'etc/passwd', 7)
    groups = _read_colon_file(root / 'etc/group', 4)
    locked = {}
    for row in _read_colon_file(root / 'etc/shadow', 2):
        # Only a boolean leaves this loop; the hash field is never stored.
        locked[row[0]] = row[1].startswith('!') or row[1].startswith('*')
    uid_names = {}
    for row in passwd:
        if row[2].isdigit():
            uid_names.setdefault(int(row[2]), row[0])
    gid_names = {}
    members = {}
    for row in groups:
        if row[2].isdigit():
            gid_names.setdefault(int(row[2]), row[0])
        for member in filter(None, row[3].split(',')):
            members.setdefault(member, []).append(row[0])
    clp_users = _clp_site_users(root)
    accounts = []
    for row in passwd:
        name, uid, gid, gecos, home, shell = row[0], row[2], row[3], row[4], row[5], row[6]
        if not (uid.isdigit() and gid.isdigit()) or not ACCOUNT_NAME_RE.match(name):
            continue
        if home != '/home/' + name or not 1000 <= int(uid) < 60000 or name == 'clp':
            continue
        if not (SITE_USER_RE.match(name) or name in ACCOUNT_DEMO_USERS or name in clp_users):
            continue
        accounts.append({
            'name': name, 'uid': int(uid), 'gid': int(gid),
            'group': gid_names.get(int(gid), name), 'home': home, 'shell': shell,
            'gecos': gecos[:64], 'groups': sorted(set(members.get(name, []))),
            'locked': bool(locked.get(name, True)),
            'home_mode': ('%04o' % stat.S_IMODE((root / home.lstrip('/')).lstat().st_mode))
            if _real_dir(root / home.lstrip('/')) else '0750',
            'dirs': _home_skeleton(root / home.lstrip('/'), uid_names, gid_names),
        })
    return {'schema': ACCOUNTS_SCHEMA,
            'users': [{'name': row[0], 'uid': int(row[2])} for row in passwd if row[2].isdigit()],
            'groups': [{'name': row[0], 'gid': int(row[2])} for row in groups if row[2].isdigit()],
            'site_accounts': accounts}


def validate_accounts(data):
    if not isinstance(data, dict) or data.get('schema') != ACCOUNTS_SCHEMA:
        raise BackupError('invalid_input', 'accounts data has an unknown schema')
    for key in ('users', 'groups', 'site_accounts'):
        if not isinstance(data.get(key), list):
            raise BackupError('invalid_input', 'accounts data lacks %s' % key)
    for account in data['site_accounts']:
        name = account.get('name') if isinstance(account, dict) else None
        if not isinstance(name, str) or not ACCOUNT_NAME_RE.match(name):
            raise BackupError('invalid_input', 'invalid account name')
        if account.get('home') != '/home/' + name:
            raise BackupError('invalid_input', 'account home must be /home/<name>')
        for key in ('uid', 'gid'):
            if not isinstance(account.get(key), int) or not 1000 <= account[key] < 60000:
                raise BackupError('invalid_input', 'account %s is out of range' % key)
        if not ACCOUNT_NAME_RE.match(str(account.get('group') or '')):
            raise BackupError('invalid_input', 'invalid group name')
        if account.get('shell') not in ('/usr/sbin/nologin', '/bin/false', '/usr/bin/false',
                                        '/bin/bash', '/bin/sh', '/usr/bin/bash'):
            raise BackupError('invalid_input', 'unexpected login shell')
        for extra in account.get('groups') or []:
            if not ACCOUNT_NAME_RE.match(str(extra)):
                raise BackupError('invalid_input', 'invalid supplementary group')
        for entry in account.get('dirs') or []:
            relative = str(entry.get('path') or '')
            if not relative or relative.startswith('/') or '..' in relative.split('/') \
                    or any(ord(char) < 32 for char in relative):
                raise BackupError('invalid_input', 'invalid home skeleton path')
            if not re.match(r'\A0?[0-7]{3,4}\Z', str(entry.get('mode') or '')):
                raise BackupError('invalid_input', 'invalid home skeleton mode')
    return data


def _local_id(lookup, name, field):
    try:
        return getattr(lookup(name), field)
    except (KeyError, TypeError):
        return None


def ownership_maps(data, getpwnam=pwd.getpwnam, getgrnam=grp.getgrnam):
    """{source uid: local uid} / {source gid: local gid} where they differ."""
    users, groups = {}, {}
    for row in data.get('users') or []:
        local = _local_id(getpwnam, row.get('name'), 'pw_uid')
        if local is not None and isinstance(row.get('uid'), int) and local != row['uid']:
            users.setdefault(row['uid'], local)
    for row in data.get('groups') or []:
        local = _local_id(getgrnam, row.get('name'), 'gr_gid')
        if local is not None and isinstance(row.get('gid'), int) and local != row['gid']:
            groups.setdefault(row['gid'], local)
    return users, groups


def remap_owners(destination, members, users, groups):
    """lchown restored members whose numeric owner came from another host."""
    changed = 0
    if not users and not groups:
        return changed
    base = Path(destination)
    for member in members:
        try:
            name = normalize_member(member) if member else None
        except BackupError:
            continue
        if not name:
            continue
        path = base / name
        try:
            info = path.lstat()
        except OSError:
            continue
        uid = users.get(info.st_uid, info.st_uid)
        gid = groups.get(info.st_gid, info.st_gid)
        if (uid, gid) != (info.st_uid, info.st_gid):
            os.lchown(path, uid, gid)
            changed += 1
    return changed


def restore_accounts(data, *, executor=None, jail=Path('/'), getpwnam=pwd.getpwnam,
                     getgrnam=grp.getgrnam, getpwuid=pwd.getpwuid, getgrgid=grp.getgrgid):
    """Recreate site accounts with their original ids where those are free.

    Idempotent: an existing account of the same name is kept as is. A taken
    uid/gid makes useradd/groupadd allocate a new id; ownership_maps() then
    maps the archive's numeric owners to it. Accounts are created locked.
    """
    validate_accounts(data)
    executor = executor or SystemExecutor()
    jail = Path(jail)
    report = {'created': [], 'existing': [], 'groups_created': [], 'renumbered': [],
              'dirs': 0, 'errors': []}

    def free(lookup, value):
        try:
            lookup(value)
        except KeyError:
            return True
        return False

    def ensure_group(name, gid):
        if _local_id(getgrnam, name, 'gr_gid') is not None:
            return
        argv = ['groupadd']
        if isinstance(gid, int) and free(getgrgid, gid):
            argv += ['-g', str(gid)]
        else:
            report['renumbered'].append('group:%s' % name)
        result = executor.capture(argv + [name])
        if result.returncode:
            report['errors'].append('groupadd %s failed' % name)
        else:
            report['groups_created'].append(name)

    source_gids = {row.get('name'): row.get('gid') for row in data['groups']}

    def id_free(account):
        return free(getpwuid, account['uid']) and free(getgrgid, account['gid'])
    # Accounts whose original ids are free go first, so an account that must
    # be renumbered cannot take the id another restored account still needs.
    ordered = sorted(data['site_accounts'], key=lambda account: not id_free(account))
    for account in ordered:
        name = account['name']
        ensure_group(account['group'], account['gid'])
        if _local_id(getpwnam, name, 'pw_uid') is not None:
            report['existing'].append(name)
        else:
            argv = ['useradd', '-M', '-d', account['home'], '-s', account['shell'] or '/usr/sbin/nologin',
                    '-g', account['group']]
            if free(getpwuid, account['uid']):
                argv += ['-u', str(account['uid'])]
            else:
                report['renumbered'].append('user:%s' % name)
            if account.get('gecos'):
                argv += ['-c', str(account['gecos'])]
            result = executor.capture(argv + [name])
            if result.returncode:
                report['errors'].append('useradd %s failed' % name)
                continue
            report['created'].append(name)
        extras = []
        for extra in account.get('groups') or []:
            if _local_id(getgrnam, extra, 'gr_gid') is None:
                ensure_group(extra, source_gids.get(extra))
            extras.append(extra)
        if extras:
            executor.capture(['usermod', '-a', '-G', ','.join(extras), name])
        if account.get('locked', True):
            executor.capture(['usermod', '-L', name])
    for account in data['site_accounts']:
        home = jail / account['home'].lstrip('/')
        uid = _local_id(getpwnam, account['name'], 'pw_uid')
        gid = _local_id(getgrnam, account['group'], 'gr_gid')
        if not home.exists():
            home.mkdir(parents=True, mode=0o750)
            os.chmod(home, int(account.get('home_mode') or '0750', 8))
            if uid is not None and gid is not None:
                os.lchown(home, uid, gid)
        for entry in account.get('dirs') or []:
            path = home / entry['path']
            if path.is_symlink():
                continue
            if not path.exists():
                path.mkdir(parents=True, exist_ok=True)
                os.chmod(path, int(entry['mode'], 8))
                owner = _local_id(getpwnam, entry.get('owner'), 'pw_uid')
                group = _local_id(getgrnam, entry.get('group'), 'gr_gid')
                if owner is not None and group is not None:
                    os.lchown(path, owner, group)
                report['dirs'] += 1
    report['status'] = 'ok' if not report['errors'] else 'failed'
    return report


def load_accounts_file(path):
    """Operator-supplied accounts JSON (old runs without the artifact)."""
    source = Path(path)
    try:
        info = source.lstat()
    except OSError:
        raise BackupError('invalid_input', 'accounts file is missing') from None
    if not stat.S_ISREG(info.st_mode) or info.st_uid not in (0, os.geteuid()) or info.st_mode & 0o022:
        raise BackupError('invalid_input', 'accounts file must be a regular, root-owned file')
    try:
        return validate_accounts(json.loads(source.read_text(encoding='utf-8')))
    except ValueError:
        raise BackupError('invalid_input', 'accounts file is not valid JSON') from None


def glob_excluded(name, patterns):
    """GNU tar `--exclude` semantics (wildcards, unanchored, `*` matches `/`).

    A member is excluded when the pattern matches the member or any of its
    parent directories, either whole or as a trailing run of components.
    """
    if not patterns:
        return False
    parts = name.split('/')
    for end in range(1, len(parts) + 1):
        prefix = parts[:end]
        for start in range(len(prefix)):
            candidate = '/'.join(prefix[start:])
            for pattern in patterns:
                if fnmatch.fnmatchcase(candidate, pattern):
                    return True
    return False


class TreeBudget:
    """Shared cap for manifest trees of many per-unit archives in one run."""

    def __init__(self, files=MAX_TREE_FILES * 4, nbytes=MAX_TREE_BYTES):
        self.files = files
        self.bytes = nbytes


def tree_entries(source_root, paths, excludes, globs=(), budget=None):
    """Describe every tar member under the listed paths before archiving.

    Sources may be single files (token, MariaDB cnf, dhparams) or whole
    directories. Directories are listed as `dir` entries without a hash so the
    manifest matches `tar -tf`; regular files carry size, mode and sha256.
    ``globs`` mirrors the `--exclude=<glob>` arguments; ``budget`` lets many
    per-site trees share one hashing cap (the first directory entry is always
    listed so per-site coverage still sees the site).
    """
    entries, total = [], 0
    root = Path(source_root)
    # The tar builder strips the leading slash from exclude patterns; do the
    # same here so the manifest never lists a file the archive omits.
    excludes = tuple(_relative(Path(item)) for item in excludes)
    globs = tuple(globs or ())
    max_files = MAX_TREE_FILES if budget is None else max(1, min(MAX_TREE_FILES, budget.files))
    max_bytes = MAX_TREE_BYTES if budget is None else max(0, min(MAX_TREE_BYTES, budget.bytes))

    def skipped(name):
        return (any(name == ex or name.startswith(ex + '/') for ex in excludes)
                or glob_excluded(name, globs))

    def done(truncated):
        if budget is not None:
            budget.files -= len(entries)
            budget.bytes -= total
        return entries, truncated, total

    def add_dir(path, name):
        info = path.lstat()
        entries.append({'path': name + '/', 'dir': True,
                        'mode': oct(stat.S_IMODE(info.st_mode)),
                        'uid': info.st_uid, 'gid': info.st_gid})

    def add_file(path, name, info):
        nonlocal total
        total += info.st_size
        entries.append({'path': name, 'bytes': info.st_size,
                        'sha256': sha256_file(path),
                        'mode': oct(stat.S_IMODE(info.st_mode)),
                        'uid': info.st_uid, 'gid': info.st_gid})

    for relative in paths:
        base = root / relative
        try:
            base_info = base.lstat()
        except OSError:
            continue
        name = _relative(Path(relative))
        if skipped(name):
            continue
        # os.walk() silently yields nothing for a file, which used to drop
        # every single-file source from the manifest. Handle them directly.
        if base.is_symlink():
            entries.append({'path': name, 'symlink': os.readlink(base)})
            continue
        if stat.S_ISREG(base_info.st_mode):
            if len(entries) >= max_files or total + base_info.st_size > max_bytes:
                return done(True)
            add_file(base, name, base_info)
            continue
        if not stat.S_ISDIR(base_info.st_mode):
            # Block devices, sockets and FIFOs are not restorable payload;
            # hashing or opening them (e.g. Docker's backingFsBlockDev)
            # would block or exhaust memory.
            continue
        for dirpath, dirnames, filenames in os.walk(base):
            dirnames.sort()
            current = Path(dirpath)
            dir_name = _relative(current.relative_to(root))
            if globs:
                dirnames[:] = [item for item in dirnames
                               if not glob_excluded(dir_name + '/' + item, globs)]
            if not skipped(dir_name):
                if len(entries) >= max_files and entries:
                    return done(True)
                add_dir(current, dir_name)
            for filename in sorted(filenames):
                path = current / filename
                try:
                    child = _relative(path.relative_to(root))
                except ValueError:
                    continue
                if skipped(child):
                    continue
                if path.is_symlink():
                    entries.append({'path': child, 'symlink': os.readlink(path)})
                    continue
                try:
                    info = path.stat()
                except OSError:
                    continue
                if not stat.S_ISREG(info.st_mode):
                    continue
                if len(entries) >= max_files or total + info.st_size > max_bytes:
                    return done(True)
                add_file(path, child, info)
    return done(False)


def _tar_argv(config, paths, globs=(), snar=None):
    # Owner names are stored next to the numeric ids (no --numeric-owner): a
    # host rebuilt from scratch has different system uids (clp, pdns,
    # controlapi...), and GNU tar maps by name on extraction, falling back to
    # the number. Manifests record this as `tar_owners: names`.
    argv = [TAR, '-C', str(config.source_root)]
    if snar is not None:
        # GNU format carries the dumpdir records; device numbers change after a
        # remount/LVM move and must not force a full re-dump of every file.
        argv += ['--format=gnu', '--no-check-device', '--listed-incremental=' + str(snar)]
    argv += ['-cf', '-']
    for pattern in config.exclude:
        argv.append('--exclude=' + _relative(Path(pattern)))
        argv.append('--exclude=./' + _relative(Path(pattern)))
    for pattern in globs or ():
        argv.append('--exclude=' + pattern)
    argv.extend(paths)
    return argv


def site_user(site_id):
    """Same derivation as site_helper/php_hardening_core, without importing them."""
    return 'ks' + str(site_id).replace('-', '')[:18]


def _safe_domain(value):
    text = str(value or '')
    if len(text) > 253 or not re.fullmatch(r'[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?', text):
        return ''
    return text


def site_file_roots(site):
    """Relative paths (no leading slash) that belong to exactly one site.

    The backup archive stores absolute sources with the leading slash stripped.
    A site id that is not a UUID is a legacy demo row; its roots are fixed.
    Anything unrecognised yields no roots, so a bad site row can never turn
    into a host-wide selector.
    """
    identifier = str(site.get('id') or '')
    if identifier in LEGACY_ROOTS:
        return list(LEGACY_ROOTS[identifier])
    if not UUID_RE.match(identifier):
        return []
    domain = _safe_domain(site.get('domain'))
    user = site_user(identifier)
    return (['home/%s/htdocs/%s' % (user, domain)] if domain else []) + ['home/%s/storage' % user]


def normalize_member(name):
    """Return a canonical relative tar member path or raise ``PathTraversal``.

    The root helper never passes a tar member to the filesystem without this
    check: absolute paths, drive letters, backslashes, NUL/control bytes and
    any ``..`` component are rejected before a byte is written.
    """
    if not isinstance(name, str) or not name:
        raise BackupError('invalid_input', 'archive member has no name')
    if len(name) > RESTORE_MAX_PATH:
        raise BackupError('invalid_input', 'archive member path is too long')
    if '\\' in name or '\x00' in name or any(ord(c) < 32 for c in name):
        raise BackupError('invalid_input', 'archive member has an unsafe byte')
    if name.startswith('/') or re.match(r'\A[A-Za-z]:', name):
        raise BackupError('invalid_input', 'archive member is absolute')
    parts = []
    for part in name.split('/'):
        if part in ('', '.'):
            continue
        if part == '..':
            raise BackupError('invalid_input', 'archive member escapes its root')
        parts.append(part)
    if not parts:
        raise BackupError('invalid_input', 'archive member is empty')
    return '/'.join(parts)


def member_within(name, roots):
    return any(name == root or name.startswith(root + '/') for root in roots)


def member_selected(name, roots, path=None):
    if not member_within(name, roots):
        return False
    if path is None:
        return True
    for root in roots:
        candidate = root + '/' + path
        if name == candidate or name.startswith(candidate + '/'):
            return True
    return False


def safe_relative_path(value):
    """Validate a caller supplied site-relative path (single-file restore)."""
    if not isinstance(value, str) or not value or len(value) > 512:
        raise BackupError('invalid_input', 'invalid path')
    if value.startswith('/') or '\\' in value or '\x00' in value:
        raise BackupError('invalid_input', 'path must be relative')
    if any(ord(c) < 32 for c in value):
        raise BackupError('invalid_input', 'path contains a control byte')
    parts = value.split('/')
    if any(part in ('', '.', '..') for part in parts):
        raise BackupError('invalid_input', 'path may not contain empty, . or .. components')
    if len(value) > 512:
        raise BackupError('invalid_input', 'path is too long')
    return '/'.join(parts)


def manifest_site_coverage(manifest, sites, site_databases=None, *, limit=5000):
    """Map a run's manifest to per-site coverage rows (pure).

    Trees give the file roots; per-database artifacts give a site visibility
    even when file backup is disabled. Only regular files contribute bytes; a
    directory-only match still makes the site visible so an empty site is not
    silently absent from the run. ``truncated`` is carried through because a
    capped manifest can undercount.
    """
    rows = []
    trees = manifest.get('trees') or {}
    if not isinstance(trees, dict):
        trees = {}
    if not isinstance(sites, (list, tuple)):
        return rows
    databases = site_databases if isinstance(site_databases, dict) else {}
    for artifact in sorted(trees):
        if not ARTIFACT_RE.match(str(artifact)):
            continue
        tree = trees.get(artifact) or {}
        entries = tree.get('files') if isinstance(tree, dict) else None
        if not isinstance(entries, list):
            continue
        truncated = bool(tree.get('truncated'))
        for site in sites:
            if not isinstance(site, dict):
                continue
            identifier = str(site.get('id') or '')
            roots = site_file_roots(site)
            if not roots:
                continue
            present = False
            files = 0
            total = 0
            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                name = entry.get('path')
                if not isinstance(name, str):
                    continue
                name = name.rstrip('/')
                if not member_within(name, roots):
                    continue
                present = True
                if entry.get('dir') or entry.get('symlink'):
                    continue
                files += 1
                try:
                    total += max(int(entry.get('bytes') or 0), 0)
                except (TypeError, ValueError):
                    pass
            if present and len(rows) < limit:
                rows.append({'site_id': identifier, 'artifact': artifact,
                             'files': files, 'bytes': total,
                             'truncated': truncated})
    owners = {}
    for site_id, names in databases.items():
        if not isinstance(names, (list, tuple)):
            continue
        for name in names:
            if isinstance(name, str) and IDENT_RE.match(name):
                owners.setdefault(name, set()).add(str(site_id))
    for item in manifest.get('artifacts') or []:
        if not isinstance(item, dict) or item.get('kind') != 'mariadb':
            continue
        if item.get('status') != 'ok':
            continue
        source = item.get('source')
        if not isinstance(source, str) or source not in owners:
            continue
        artifact = item.get('name')
        if not ARTIFACT_RE.match(str(artifact or '')):
            continue
        for site_id in sorted(owners[source]):
            if len(rows) >= limit:
                return rows
            rows.append({'site_id': site_id, 'artifact': artifact, 'files': 0,
                         'bytes': max(int(item.get('bytes') or 0), 0),
                         'truncated': False})
    return rows


def manifest_has_sites_tree(manifest):
    """True only when the manifest carries a usable site-files index.

    Generation 1 has one ``sites.tar.zst`` tree, generation 2 one
    ``site-<unit>.tar.zst`` tree per site. Coverage is a projection of those
    trees. A run without one (for example a control-db-only backup) must never
    get invented per-site rows.
    """
    if not isinstance(manifest, dict):
        return False
    trees = manifest.get('trees') or {}
    if not isinstance(trees, dict):
        return False
    for name, tree in trees.items():
        if is_site_archive(name) and isinstance(tree, dict) and isinstance(tree.get('files'), list):
            return True
    return False


def _artifact_encryption_cipher(value):
    """Return the cipher name from an artifact/manifest encryption value."""
    if isinstance(value, dict):
        if value.get('enabled') is False:
            return ''
        value = value.get('cipher')
    if isinstance(value, str):
        return value.strip()[:120]
    return ''


def backfill_index(options=None, *, config=None, state=None, root=None, executor=None,
                   manifest_reader=None, limit=200):
    """Idempotently rebuild derived coverage and artifact cipher from manifests.

    Bounded: at most ``limit`` snapshot directories (newest first) and the
    coverage writer's own row cap. Coverage is written only for runs whose
    manifest has a ``sites.tar.zst`` tree, so a run without that artifact never
    gains invented sites. Safe to re-run because coverage upserts on
    ``(run_id, site_id, artifact)`` and encryption is filled only when missing.
    """
    options = dict(options or {})
    config = config or load_config(None)
    state = state if state is not None else PgState(executor or SystemExecutor())
    manifest_reader = manifest_reader or read_manifest
    root = Path(root or config.root)
    try:
        limit = max(1, min(int(options.get('limit') or limit), 1000))
    except (TypeError, ValueError):
        limit = 200
    runs_dir = Path(root) / 'runs'
    directories = []
    if runs_dir.is_dir():
        for entry in sorted(runs_dir.iterdir(), reverse=True):
            if entry.name.startswith('.') or not entry.is_dir():
                continue
            if not SNAPSHOT_RE.match(entry.name):
                continue
            directories.append(entry)
            if len(directories) >= limit:
                break
    report = {'status': 'ok', 'runs': 0, 'coverage': 0, 'encryption': 0, 'skipped': []}
    try:
        sites = state.sites()
    except Exception:
        return {'status': 'failed', 'error': 'internal'}
    try:
        database_map = state.site_databases_map()
    except Exception:
        database_map = {}
    for directory in directories:
        try:
            manifest = manifest_reader(directory)
        except BackupError:
            report['skipped'].append({'snapshot': directory.name, 'reason': 'manifest_invalid'})
            continue
        run_id = str(manifest.get('run_id') or '')
        if not UUID_RE.match(run_id):
            report['skipped'].append({'snapshot': directory.name, 'reason': 'run_id_invalid'})
            continue
        report['runs'] += 1
        try:
            report['encryption'] += state.backfill_artifact_encryption(
                run_id, manifest.get('artifacts') or [],
                default=manifest.get('encryption'))
        except Exception:
            report['skipped'].append({'snapshot': directory.name,
                                      'reason': 'encryption_update_failed'})
        if not manifest_has_sites_tree(manifest):
            report['skipped'].append({'snapshot': directory.name,
                                      'reason': 'no_sites_artifact'})
            continue
        try:
            rows = manifest_site_coverage(manifest, sites, database_map)
            if rows:
                report['coverage'] += state.record_coverage(run_id, rows)
        except Exception:
            report['skipped'].append({'snapshot': directory.name,
                                      'reason': 'coverage_failed'})
    return report


def _member_link_is_safe(name, linkname, roots):
    """Symlinks restored inside a site may only point inside that same site."""
    if not isinstance(linkname, str) or not linkname or '\x00' in linkname:
        return False
    if len(linkname) > RESTORE_MAX_PATH:
        return False
    if linkname.startswith('/') or '\\' in linkname:
        return False
    joined = posixpath.normpath(posixpath.join(posixpath.dirname(name), linkname))
    if joined == '..' or joined.startswith('../') or joined.startswith('/'):
        return False
    return member_within(joined, roots)


class GnuTarInfo(tarfile.TarInfo):
    """TarInfo that reads GNU incremental headers correctly.

    GNU tar `--listed-incremental` archives keep atime/ctime in the header
    bytes that ustar uses as the name *prefix*; Python's tarfile does not look
    at the magic and would glue those octal numbers in front of every member
    name. For GNU-magic headers that field is never a prefix, so drop it.
    """

    @staticmethod
    def _strip_gnu_prefix(obj, buf, encoding, errors):
        if bytes(buf[257:265]) == tarfile.GNU_MAGIC and obj.type not in tarfile.GNU_TYPES:
            prefix = tarfile.nts(buf[345:500], encoding, errors)
            if prefix and obj.name.startswith(prefix + '/'):
                obj.name = obj.name[len(prefix) + 1:]
        return obj

    @classmethod
    def frombuf(cls, buf, encoding, errors):
        obj = super().frombuf(buf, encoding, errors)
        return cls._strip_gnu_prefix(obj, buf, encoding, errors)

    # Patched CPython builds (3.12.3 on Ubuntu 24.04 security updates, 3.13+)
    # read headers through ``_frombuf`` and never call ``frombuf``; override
    # both so the stream reader strips the prefix on every interpreter.
    if hasattr(tarfile.TarInfo, '_frombuf'):
        @classmethod
        def _frombuf(cls, buf, encoding, errors, **kwargs):
            obj = super()._frombuf(buf, encoding, errors, **kwargs)
            return cls._strip_gnu_prefix(obj, buf, encoding, errors)


def parse_dumpdir(data):
    """GNU dumpdir: ``<code><name>\\0`` records, ``\\0``-terminated.

    Returns (names present in the directory, [(rename_from, rename_to)]).
    Y = in this archive, N = unchanged, D = sub-directory; R/T = a directory
    rename (full member names); X = temporary name used by tar itself.
    """
    present, renames = set(), []
    pending = None
    for token in bytes(data or b'').split(b'\0'):
        if not token:
            continue
        code, raw = chr(token[0]), token[1:].decode('utf-8', 'surrogateescape')
        if code in ('Y', 'N', 'D'):
            if raw and '/' not in raw and raw not in ('.', '..'):
                present.add(raw)
        elif code == 'R':
            pending = raw
        elif code == 'T':
            if pending is not None:
                renames.append((pending, raw))
            pending = None
    return present, renames


def _relevant(name, inputs, path=None):
    """Selected, or a parent directory of the selection."""
    if member_selected(name, inputs, path):
        return True
    targets = [root + '/' + path for root in inputs] if path else list(inputs)
    return any(target.startswith(name + '/') for target in targets)


def _remove_any(target):
    if target.is_symlink() or (target.exists() and not target.is_dir()):
        target.unlink()
    elif target.is_dir():
        shutil.rmtree(target)


def _prepare_parent(destination, name):
    """Create the parent directories of ``name`` inside ``destination``.

    A component that is a symlink or a file (left by an earlier layer of an
    incremental chain) is replaced by a real directory, so a later member can
    never be written *through* a link.
    """
    current = Path(destination)
    for part in name.split('/')[:-1]:
        current = current / part
        if current.is_symlink() or (current.exists() and not current.is_dir()):
            current.unlink()
        if not current.exists():
            current.mkdir(mode=0o755)
    return current


def extract_site_members(archive, roots, destination, *, path=None, executor=None,
                         max_bytes=RESTORE_MAX_TOTAL_BYTES,
                         max_file_bytes=RESTORE_MAX_FILE_BYTES,
                         max_files=RESTORE_MAX_FILES, layer=False):
    """Stream ``zstd -dc archive`` through tarfile into a jail.

    Regular files and directories are written directly. Symlinks are deferred
    until the end, so no later member can be written through a link that a
    malicious archive created earlier. Hardlinks, devices, FIFOs and absolute
    or escaping symlinks are rejected.

    ``layer=True`` extracts on top of an existing staging tree (the next
    archive of an incremental chain). GNU dumpdir members then apply the
    recorded directory renames and remove entries the directory no longer
    holds, which is what ``tar --listed-incremental=/dev/null`` does.
    """
    executor = executor or SystemExecutor()
    destination = Path(destination)
    destination.mkdir(parents=True, exist_ok=layer, mode=0o700)
    inputs = [normalize_member(item) for item in roots]
    if not inputs:
        raise BackupError('invalid_input', 'site has no restorable roots')
    if path is not None:
        path = safe_relative_path(path)
    total = 0
    count = 0
    links = []
    dumpdirs = []
    proc = None
    try:
        proc = executor.open_stream([ZSTD, '-dc', str(archive)])
        with tarfile.open(fileobj=proc.stdout, mode='r|', tarinfo=GnuTarInfo) as stream:
            for member in stream:
                try:
                    name = normalize_member(member.name)
                except BackupError:
                    # A foreign/unrelated entry is skipped only when it is not
                    # selected; an unsafe selected entry fails the restore.
                    raw = str(getattr(member, 'name', ''))
                    if path is None and member_within(raw.lstrip('/').rstrip('/'), inputs):
                        raise
                    continue
                if member.type == GNUTYPE_DUMPDIR:
                    source = stream.extractfile(member)
                    data = source.read(DUMPDIR_MAX + 1) if source is not None else b''
                    if len(data) > DUMPDIR_MAX:
                        raise BackupError('invalid_input', 'archive directory listing is too large')
                    present, renames = parse_dumpdir(data)
                    for old, new in renames:
                        old_name, new_name = normalize_member(old), normalize_member(new)
                        old_path = destination / old_name
                        if not _relevant(old_name, inputs, path) or not os.path.lexists(old_path):
                            continue
                        if _relevant(new_name, inputs, path):
                            new_path = destination / new_name
                            _prepare_parent(destination, new_name)
                            if os.path.lexists(new_path):
                                _remove_any(new_path)
                            os.rename(old_path, new_path)
                        else:
                            _remove_any(old_path)
                    if member_selected(name, inputs, path):
                        target = destination / name
                        _prepare_parent(destination, name)
                        if target.is_symlink() or (target.exists() and not target.is_dir()):
                            target.unlink()
                        target.mkdir(exist_ok=True, mode=0o755)
                        try:
                            os.chmod(target, (member.mode & 0o777) or 0o755)
                        except OSError:
                            pass
                    if _relevant(name, inputs, path):
                        dumpdirs.append((name, present))
                    continue
                if not member_selected(name, inputs, path):
                    continue
                if member.isdir():
                    target = destination / name
                    _prepare_parent(destination, name)
                    if target.is_symlink() or (target.exists() and not target.is_dir()):
                        target.unlink()
                    target.mkdir(exist_ok=True, mode=0o755)
                    try:
                        os.chmod(target, (member.mode & 0o777) or 0o755)
                    except OSError:
                        pass
                    continue
                if member.issym():
                    if not _member_link_is_safe(name, member.linkname, inputs):
                        raise BackupError('invalid_input', 'archive symlink escapes the site root')
                    links.append((name, member.linkname, member.mode, 'sym'))
                    continue
                if member.islnk():
                    target_name = normalize_member(member.linkname)
                    if not member_within(target_name, inputs):
                        raise BackupError('invalid_input', 'archive hard link escapes the site root')
                    links.append((name, target_name, member.mode, 'hard'))
                    continue
                if not member.isfile():
                    raise BackupError('invalid_input', 'archive entry is not a regular file')
                size = max(int(member.size or 0), 0)
                if size > max_file_bytes:
                    raise BackupError('invalid_input', 'archive member exceeds the file cap')
                count += 1
                total += size
                if count > max_files:
                    raise BackupError('invalid_input', 'archive member count exceeds the cap')
                if total > max_bytes:
                    raise BackupError('invalid_input', 'archive size exceeds the restore cap')
                target = destination / name
                parent = _prepare_parent(destination, name)
                source = stream.extractfile(member)
                if source is None:
                    raise BackupError('verify_failed', 'archive member is unreadable')
                temporary = parent / ('.restore-' + uuid.uuid4().hex)
                fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                written = 0
                try:
                    with os.fdopen(fd, 'wb') as output:
                        while True:
                            block = source.read(1024 * 1024)
                            if not block:
                                break
                            written += len(block)
                            if written > max_file_bytes:
                                raise BackupError('invalid_input', 'archive member exceeds the file cap')
                            output.write(block)
                        output.flush()
                        os.fsync(output.fileno())
                except BaseException:
                    temporary.unlink(missing_ok=True)
                    raise
                os.chmod(temporary, (member.mode & 0o777) or 0o600)
                if target.is_dir() and not target.is_symlink():
                    shutil.rmtree(target)
                os.replace(temporary, target)
        rc = proc.wait(timeout=60)
        if rc:
            raise BackupError('verify_failed', 'archive decompression failed')
        # Deletions recorded by the incremental: anything the directory held
        # at backup time is listed; whatever else the staging tree has there
        # was deleted (or renamed away) before this run.
        for name, present in dumpdirs:
            directory = destination / name
            if directory.is_symlink() or not directory.is_dir():
                continue
            for entry in os.listdir(directory):
                if entry not in present:
                    _remove_any(directory / entry)
        for name, linkname, mode, kind in links:
            target = destination / name
            _prepare_parent(destination, name)
            if os.path.lexists(target):
                _remove_any(target)
            if kind == 'hard':
                source = destination / linkname
                if not source.is_file() or source.is_symlink():
                    raise BackupError('invalid_input', 'archive hard link target is missing')
                os.link(source, target)
            else:
                os.symlink(linkname, target)
                try:
                    os.chmod(target, (mode & 0o777) or 0o777, follow_symlinks=False)
                except (OSError, NotImplementedError):
                    pass
    except (tarfile.TarError, OSError) as error:
        if isinstance(error, BackupError):
            raise
        raise BackupError('verify_failed', 'archive extraction failed: %s' % error.__class__.__name__) from None
    finally:
        if proc is not None and proc.poll() is None:
            proc.kill()
    return {'files': count, 'bytes': total, 'symlinks': len(links)}


def extract_chain_members(archives, roots, destination, *, path=None, executor=None,
                          max_bytes=RESTORE_MAX_TOTAL_BYTES,
                          max_file_bytes=RESTORE_MAX_FILE_BYTES,
                          max_files=RESTORE_MAX_FILES):
    """Extract a full archive and then each incremental of its chain, in order.

    A single path out of a chain is replayed over the whole site first: an
    incremental only records a renamed directory's new name, its files stay in
    the earlier archive under the old name, so a path filter applied to every
    layer would miss them. The selected path is moved out of the scratch tree.
    """
    if path is not None and len(archives) > 1:
        path = safe_relative_path(path)
        destination = Path(destination)
        destination.mkdir(parents=True, exist_ok=True, mode=0o700)
        scratch = destination.parent / ('.chain-' + uuid.uuid4().hex)
        try:
            totals = extract_chain_members(archives, roots, scratch, executor=executor,
                                           max_bytes=max_bytes, max_file_bytes=max_file_bytes,
                                           max_files=max_files)
            for root in roots:
                source = scratch / normalize_member(root) / path
                if not os.path.lexists(source):
                    continue
                target = destination / normalize_member(root) / path
                _prepare_parent(destination, normalize_member(root) + '/' + path)
                if os.path.lexists(target):
                    _remove_any(target)
                os.rename(source, target)
        finally:
            shutil.rmtree(scratch, ignore_errors=True)
        return totals
    totals = {'files': 0, 'bytes': 0, 'symlinks': 0, 'archives': 0}
    for index, archive in enumerate(archives):
        stats = extract_site_members(archive, roots, destination, path=path, executor=executor,
                                     max_bytes=max(max_bytes - totals['bytes'], 0),
                                     max_file_bytes=max_file_bytes,
                                     max_files=max(max_files - totals['files'], 0),
                                     layer=index > 0)
        totals['files'] += stats['files']
        totals['bytes'] += stats['bytes']
        totals['symlinks'] += stats['symlinks']
        totals['archives'] += 1
    return totals


def _zstd_write(executor, producer, dest, level=None, tolerate_changes=False):
    """Producer | zstd into ``dest``; returns a list of non-fatal warnings.

    GNU tar exits 1 when a file changed while it was read (a live site writing
    a cache file). The archive is still valid, so for tar producers that one
    status is recorded as a warning instead of failing the whole run.
    """
    part = Path(str(dest) + '.part')
    warnings = []
    level_args = list(level or ZSTD_LEVEL[:1]) + ['-T2', '-q']
    try:
        result = executor.pipeline(producer, [ZSTD] + level_args + ['-f', '-o', str(part)], dest=None)
        first_rc = getattr(result, 'first_rc', None)
        second_rc = getattr(result, 'second_rc', None)
        if (result.returncode and tolerate_changes and first_rc == 1 and second_rc == 0):
            warnings.append('%s: some files changed while they were read' % Path(dest).name)
        elif result.returncode:
            raise ArtifactError('dump_failed', '', result.stderr.decode('utf-8', 'replace'))
    except ArtifactError:
        part.unlink(missing_ok=True)
        raise
    if not part.is_file() or part.stat().st_size == 0:
        part.unlink(missing_ok=True)
        raise ArtifactError('dump_failed', '', 'compressor produced no output')
    os.chmod(part, 0o600)
    os.replace(part, dest)
    fsync_directory(dest.parent)
    return warnings


def _write_artifact(executor, config, name, spec, staging, globs=(), budget=None):
    dest = Path(staging) / name
    kind, source = spec
    status = 'ok'
    raw_bytes = None
    level = config.zstd_level() if hasattr(config, 'zstd_level') else None
    if kind == 'pg_dump':
        prefix = [RUNUSER, '-u', 'postgres', '--'] if os.geteuid() == 0 and Path(RUNUSER).exists() else []
        _zstd_write(executor, prefix + [PG_DUMP, '-Fc', '-d', source], dest, level)
    elif kind == 'sqlite':
        source_path = Path(config.source_root) / source
        if not source_path.is_file():
            return None
        raw_bytes = source_path.stat().st_size
        backup = Path(staging) / (name + '.raw')
        result = executor.capture([SQLITE3, 'file:%s?mode=ro' % source_path,
                                   ".backup '%s'" % backup])
        if result.returncode or not backup.is_file():
            raise ArtifactError('dump_failed', name, result.stderr.decode('utf-8', 'replace'))
        result = executor.compress(backup, dest, level)
        backup.unlink(missing_ok=True)
        if result.returncode or not dest.is_file():
            raise ArtifactError('dump_failed', name, result.stderr.decode('utf-8', 'replace'))
    elif kind == 'tar':
        paths = [path for path in source if (Path(config.source_root) / path).exists()]
        if not paths:
            return None
        entries, truncated, raw_bytes = tree_entries(config.source_root, paths, config.exclude,
                                                     globs, budget)
        _zstd_write(executor, _tar_argv(config, paths, globs), dest, level)
        return ('tar', entries, truncated, raw_bytes)
    elif kind == 'mariadb':
        return _mariadb_artifact(executor, config, name, source, staging)
    elif kind == 'accounts':
        payload = json.dumps(collect_accounts(config.source_root), sort_keys=True).encode('utf-8')
        raw = Path(staging) / (name + '.raw')
        fd = os.open(raw, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'wb') as handle:
            handle.write(payload)
        raw_bytes = len(payload)
        result = executor.compress(raw, dest, level)
        raw.unlink(missing_ok=True)
        if result.returncode or not dest.is_file():
            raise ArtifactError('dump_failed', name, result.stderr.decode('utf-8', 'replace'))
        os.chmod(dest, 0o600)
    else:
        raise ArtifactError('dump_failed', name, 'unknown artifact kind')
    return (kind, None, False, raw_bytes)


def _copy_cnf(path):
    source = Path(path)
    if not source.is_file():
        return None
    fd, name = tempfile.mkstemp(prefix='.backup-cnf-', suffix='.cnf')
    try:
        os.fchmod(fd, 0o600)
        with source.open('rb') as stream, os.fdopen(fd, 'wb') as target:
            target.write(stream.read())
        return Path(name)
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        Path(name).unlink(missing_ok=True)
        raise


def _mariadb_artifact(executor, config, name, source, staging):
    cnf = _copy_cnf(config.raw.get('mariadb_cnf') or '/etc/cloudpanel-control/mariadb-admin.cnf')
    if cnf is None:
        return None
    try:
        _zstd_write(executor, [MARIADB_DUMP, '--defaults-file=' + str(cnf),
                               '--single-transaction', '--quick', '--routines',
                               '--events', '--triggers', '--databases', source],
                    Path(staging) / name,
                    config.zstd_level() if hasattr(config, 'zstd_level') else None)
    finally:
        cnf.unlink(missing_ok=True)
    return ('mariadb', None, False, None)


def mariadb_databases(executor, cnf):
    if cnf is None:
        return []
    result = executor.capture([MARIADB, '--defaults-file=' + str(cnf), '-N', '-B', '-e',
                               'SHOW DATABASES'])
    if result.returncode:
        raise ArtifactError('dump_failed', 'mariadb', result.stderr.decode('utf-8', 'replace'))
    names = []
    for line in result.stdout.decode('utf-8', 'replace').splitlines():
        name = line.strip()
        if IDENT_RE.match(name) and name not in SYSTEM_DATABASES:
            names.append(name)
    return sorted(names)


def mariadb_counts(executor, cnf, database):
    if cnf is None:
        return {}
    tables = executor.capture([MARIADB, '--defaults-file=' + str(cnf), '-N', '-B', '-e',
                               'SHOW TABLES FROM `%s`' % database])
    if tables.returncode:
        return {}
    counts = {}
    for line in tables.stdout.decode('utf-8', 'replace').splitlines():
        table = line.strip()
        if not TABLE_RE.match(table):
            continue
        result = executor.capture([MARIADB, '--defaults-file=' + str(cnf), '-N', '-B', '-e',
                                   'SELECT COUNT(*) FROM `%s`.`%s`' % (database, table)])
        if result.returncode:
            continue
        try:
            counts[table] = int(result.stdout.decode().strip())
        except ValueError:
            continue
    return counts


def pg_counts(executor):
    prefix = [RUNUSER, '-u', 'postgres', '--'] if os.geteuid() == 0 and Path(RUNUSER).exists() else []
    argv = prefix + [PSQL, '-X', '-At', '-F', '|', '-d', PG_DATABASE, '--file=-']
    tables = executor.capture(argv, stdin=(
        "SELECT table_name FROM information_schema.tables "
        "WHERE table_schema='public' ORDER BY table_name;").encode())
    if tables.returncode:
        raise ArtifactError('dump_failed', 'control-db.counts', tables.stderr.decode('utf-8', 'replace'))
    names = [line.strip() for line in tables.stdout.decode('utf-8', 'replace').splitlines()
             if TABLE_RE.match(line.strip())]
    if not names:
        return {}
    sql = ' UNION ALL '.join("SELECT '%s',count(*) FROM \"%s\"" % (name, name) for name in names) + ';'
    result = executor.capture(argv, stdin=sql.encode())
    if result.returncode:
        raise ArtifactError('dump_failed', 'control-db.counts', result.stderr.decode('utf-8', 'replace'))
    counts = {}
    for line in result.stdout.decode('utf-8', 'replace').splitlines():
        table, _, value = line.partition('|')
        try:
            counts[table] = int(value)
        except ValueError:
            continue
    return counts


def sqlite_counts(executor, config, relative, tables=('sites', 'databases', 'database_users')):
    path = Path(config.source_root) / relative
    if not path.is_file():
        return {}
    counts = {}
    for table in tables:
        result = executor.capture([SQLITE3, 'file:%s?mode=ro' % path, '-noheader',
                                   'SELECT count(*) FROM %s;' % table])
        if result.returncode == 0:
            try:
                counts[table] = int(result.stdout.decode().strip().splitlines()[0])
            except (ValueError, IndexError):
                pass
    return counts


def docker_images(executor):
    """Local images by repository, tag and registry digest (never stored).

    The old `docker image inspect` call had no image argument, so it always
    failed and every manifest recorded `images: []` (found in the 2026-12-13
    DR drill). A restore pulls `repository@digest` (multi-arch index digest)
    or, failing that, `repository:tag`.
    """
    result = executor.capture(['docker', 'image', 'ls', '--digests', '--no-trunc', '--format',
                               '{{.Repository}}\t{{.Tag}}\t{{.Digest}}\t{{.ID}}'])
    if result.returncode:
        return []
    images = []
    for line in result.stdout.decode('utf-8', 'replace').splitlines()[:200]:
        parts = line.strip().split('\t')
        if len(parts) != 4 or len(line) > 400:
            continue
        repository, tag, digest, image_id = parts
        item = {'repository': repository, 'tag': None if tag == '<none>' else tag,
                'digest': digest if digest.startswith('sha256:') else None, 'id': image_id}
        if item['digest']:
            item['ref'] = '%s@%s' % (repository, item['digest'])
        elif item['tag']:
            item['ref'] = '%s:%s' % (repository, item['tag'])
        else:
            item['ref'] = image_id
        images.append(item)
    return images


# --------------------------------------------------------------------------- run

def cleanup_incoming(root, now=None):
    runs = Path(root) / 'runs'
    if not runs.is_dir():
        return
    now = now or time.time()
    for entry in runs.iterdir():
        if not entry.name.startswith('.incoming-'):
            continue
        try:
            if now - entry.stat().st_mtime > 3600:
                shutil.rmtree(entry, ignore_errors=True)
        except OSError:
            continue


def run_post_hook(config, run_id, root, timeout=300, executor=None):
    """Best-effort offsite hook after a committed run (documented contract).

    Config key: `post_run_hook` = absolute path of a root-owned executable that
    receives `<run_id> <run_root>` as its only argv. It runs without a shell and
    with a minimal environment, so no config value or secret can be injected.
    Its failure never fails the run: the local run is already durable.
    """
    hook = getattr(config, 'post_run_hook', None)
    if not hook:
        return None
    path = Path(hook)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            info = os.fstat(fd)
        finally:
            os.close(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or info.st_uid not in (0, os.geteuid()) or info.st_mode & 0o022
                or not info.st_mode & 0o100):
            return {'status': 'failed', 'detail': 'hook must be a root-owned, non-writable executable'}
    except OSError as error:
        return {'status': 'failed', 'detail': scrub('hook is not executable: %s' % error.strerror)}
    command = [str(path), str(run_id), str(root)]
    env = {'PATH': '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
           'LANG': 'C.UTF-8', 'HOME': '/root'}
    try:
        if executor is not None and hasattr(executor, 'capture'):
            result = executor.capture(command, timeout=timeout, env=env)
        else:
            result = subprocess.run(command, capture_output=True, text=True,
                                    timeout=timeout, check=False, env=env,
                                    stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError) as error:
        return {'status': 'failed', 'detail': scrub(error)}
    detail = scrub((result.stderr or result.stdout or '').strip())[:MAX_DETAIL]
    if result.returncode:
        return {'status': 'failed', 'detail': detail or 'hook exited %d' % result.returncode}
    return {'status': 'ok', 'detail': detail}


def _disk_guard(config, target, executor, state):
    free = target.free_bytes() if hasattr(target, 'free_bytes') else 0
    if free <= 0:
        stats = os.statvfs(config.root)
        free = stats.f_bavail * stats.f_frsize
    try:
        stats = os.statvfs(config.root)
        total = stats.f_blocks * stats.f_frsize
    except OSError:
        total = 0
    projected = max(state.last_success_bytes() if state else 0, 0)
    required = max(int(config.guards.get('min_free_bytes', 0)),
                   int(projected * 1.5 * 4))
    pct = int(config.guards.get('min_free_pct', 0))
    if free < required or (total and free < total * pct / 100):
        raise BackupError('insufficient_space',
                          'free %s, need %s (guard)' % (human_bytes(free), human_bytes(required)))


def _manifest_write(staging, manifest):
    path = Path(staging) / 'manifest.json'
    payload = json.dumps(manifest, indent=2, sort_keys=True).encode('utf-8')
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(payload)
        stream.flush()
        os.fsync(stream.fileno())
    digest = hashlib.sha256(payload).hexdigest()
    check = Path(staging) / 'manifest.json.sha256'
    fd = os.open(check, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w') as stream:
        stream.write('%s  manifest.json\n' % digest)
        stream.flush()
        os.fsync(stream.fileno())
    # Keyed MAC raises the manifest above an unkeyed hash: an attacker who can
    # rewrite ciphertext + manifest.json still cannot forge the MAC without the
    # off-box key. Only v2 runs carry it; legacy runs keep the sha256 file.
    key_file = (manifest.get('encryption') or {}).get('key_file')
    if key_file:
        mac = manifest_mac(key_file, payload)
        mac_path = Path(staging) / 'manifest.json.hmac'
        fd = os.open(mac_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'w') as stream:
            stream.write('%s  manifest.json\n' % mac)
            stream.flush()
            os.fsync(stream.fileno())
    fsync_directory(staging)
    return digest


def _encrypt_artifact(executor, material, dest, name):
    """Encrypt a staged artifact in place; the run keeps the same key name."""
    part = Path(str(dest) + '.enc')
    result = executor.encrypt(dest, part, material['key_file'])
    if result.returncode or not part.is_file() or part.stat().st_size == 0:
        part.unlink(missing_ok=True)
        raise ArtifactError('dump_failed', name, result.stderr.decode('utf-8', 'replace'))
    os.chmod(part, 0o600)
    os.replace(part, dest)
    fsync_directory(dest.parent)
    return {'cipher': material['cipher'], 'key_id': material['key_id']}


def _decrypt_artifact(executor, manifest, item, path, directory):
    """Return a plaintext path for an encrypted artifact, or raise verify_failed."""
    encryption = item.get('encryption') or {}
    if not encryption:
        return Path(path)
    key_file = (manifest.get('encryption') or {}).get('key_file')
    if not isinstance(key_file, str) or not key_file.startswith('/'):
        raise BackupError('verify_failed', 'encryption key path missing from manifest')
    key = Path(key_file)
    try:
        info = key.stat()
    except OSError:
        raise BackupError('verify_failed', 'encryption key is unavailable') from None
    if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077 or info.st_uid not in (0, os.geteuid()):
        raise BackupError('verify_failed', 'encryption key permissions are unsafe')
    target = Path(directory) / ('plain-' + item['name'])
    result = executor.decrypt(path, target, key, encryption.get('cipher'))
    if result.returncode or not target.is_file():
        target.unlink(missing_ok=True)
        raise BackupError('verify_failed', 'decryption failed: %s' % item['name'])
    return target


def _commit(staging, root, snapshot, repoint=True):
    final = Path(root) / 'runs' / snapshot
    if final.exists():
        raise BackupError('run_exists', 'run directory already exists: %s' % snapshot)
    os.rename(staging, final)
    fsync_directory(final.parent)
    if not repoint:
        # Customer runs (one site) never move the host-restore `latest` link.
        return final
    latest = Path(root) / 'latest'
    temporary = Path(root) / ('.latest-%d' % os.getpid())
    temporary.unlink(missing_ok=True)
    os.symlink('runs/' + snapshot, temporary)
    os.replace(temporary, latest)
    return final


# --------------------------------------------------------------------------- chains

def resolve_state_dir(path=None):
    """Root-only chain state: snar files + chains.json (never in a run dir)."""
    return Path(path or os.getenv('CLOUDPANEL_BACKUP_STATE_DIR') or STATE_DIR_DEFAULT)


def snar_path(base, artifact):
    return Path(base) / 'snar' / (artifact[:-len('.tar.zst')] + '.snar')


def load_chain_state(base):
    """The current incremental chain, or {} when there is none (or it is unreadable)."""
    path = Path(base) / 'chains.json'
    try:
        raw = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, ValueError, UnicodeError):
        return {}
    if not isinstance(raw, dict) or raw.get('version') != 1:
        return {}
    if not all(SNAPSHOT_RE.match(str(raw.get(key) or '')) for key in ('chain_id', 'base_run', 'last_run')):
        return {}
    units = {}
    for name, entry in (raw.get('units') or {}).items() if isinstance(raw.get('units'), dict) else ():
        if not (isinstance(name, str) and ARTIFACT_RE.match(name) and isinstance(entry, dict)):
            continue
        if not all(SNAPSHOT_RE.match(str(entry.get(key) or '')) for key in ('chain_id', 'base_run', 'last_run')):
            continue
        if isinstance(entry.get('level'), bool) or not isinstance(entry.get('level'), int):
            continue
        units[name] = entry
    raw['units'] = units
    if isinstance(raw.get('level'), bool) or not isinstance(raw.get('level'), int):
        raw['level'] = 0
    return raw


def save_chain_state(base, data):
    base = _ensure_private_dir(base)
    os.chmod(base, 0o700)
    temporary = base / ('.chains-%s.json' % uuid.uuid4().hex)
    _write_json(temporary, data)
    os.replace(temporary, base / 'chains.json')
    fsync_directory(base)


def excludes_fingerprint(config, globs):
    payload = json.dumps({'exclude': sorted(_relative(Path(item)) for item in config.exclude),
                          'globs': sorted(globs)}, sort_keys=True)
    return hashlib.sha256(payload.encode('utf-8')).hexdigest()[:16]


def server_tz():
    try:
        from zoneinfo import ZoneInfo
        return ZoneInfo(SERVER_TIMEZONE)
    except Exception:  # tzdata missing: Istanbul has no DST since 2016
        return datetime.timezone(datetime.timedelta(hours=3))


def full_due(chain, full_every, now):
    """Scheduled incremental policy: the first run of each week/month is full."""
    if not chain:
        return True
    zone = server_tz()
    base = parse_stamp(chain['base_run']).astimezone(zone)
    current = now.astimezone(zone)
    if full_every == 'monthly':
        return (base.year, base.month) != (current.year, current.month)
    return base.isocalendar()[:2] != current.isocalendar()[:2]


def chain_problem(chain, root, fingerprint):
    """Why the current chain cannot take another incremental (None = it can)."""
    if not chain:
        return 'no_chain'
    runs = Path(root) / 'runs'
    if not (runs / chain['base_run'] / 'manifest.json').is_file():
        return 'base_missing'
    if not (runs / chain['last_run'] / 'manifest.json').is_file():
        return 'parent_missing'
    if chain.get('excludes') != fingerprint:
        return 'excludes_changed'
    return None


def chain_offsite_problem(chain, root, target):
    """Why an *uploading* incremental cannot build on the chain (None = it can).

    A restore from the offsite copy needs every earlier run of the chain there.
    Only evidence counts: each run from the last one back to the full must have
    its manifest (uploaded last) and all its artifacts offsite with the right
    size. That also covers offsite retention, manual deletions and chain state
    written before ``offsite`` existed; an explicit False (a run that was not
    uploaded, or whose upload failed) needs no lookup.
    """
    if chain.get('offsite') is False:
        return 'offsite_incomplete'
    snapshot, seen = chain['last_run'], set()
    while True:
        if not SNAPSHOT_RE.match(str(snapshot or '')) or snapshot in seen \
                or len(seen) > MAX_CHAIN_LENGTH:
            return 'offsite_incomplete'
        seen.add(snapshot)
        try:
            manifest = read_manifest(Path(root) / 'runs' / snapshot)
            stored = {entry.key: int(entry.bytes) for entry in target.list('runs/' + snapshot)}
        except (BackupError, TargetError, OSError):
            return 'offsite_unknown'
        if remote_run_key(snapshot, 'manifest.json') not in stored:
            return 'offsite_incomplete'
        for item in manifest.get('artifacts') or []:
            if item.get('status') == 'ok' and stored.get(
                    remote_run_key(snapshot, item['name'])) != int(item.get('bytes') or 0):
                return 'offsite_incomplete'
        if snapshot == chain['base_run']:
            return None
        snapshot = manifest.get('parent_run')


def plan_unit_level(artifact, chain, run_type, base, root):
    """(level, fallback_reason, chain_entry) for one site/mail unit."""
    if run_type != 'incremental':
        return 0, None, None
    entry = (chain.get('units') or {}).get(artifact)
    if not entry:
        return 0, 'new_unit', None
    if entry.get('chain_id') != chain.get('chain_id'):
        return 0, 'chain_changed', None
    if not snar_path(base, artifact).is_file():
        return 0, 'snar_missing', None
    if not (Path(root) / 'runs' / entry['last_run'] / 'manifest.json').is_file():
        return 0, 'base_missing', None
    return int(entry['level']) + 1, None, entry


def _write_unit_artifact(executor, config, name, unit, staging, work, base, *, level, globs, budget):
    """GNU tar --listed-incremental archive of one unit into the staging run."""
    paths = [path for path in unit['paths'] if (Path(config.source_root) / path).exists()]
    if not paths:
        return None
    snar = Path(work) / (name[:-len('.tar.zst')] + '.snar')
    snar.unlink(missing_ok=True)
    if level > 0:
        # A copy: the persistent snapshot only advances once the run commits.
        shutil.copyfile(snar_path(base, name), snar)
        os.chmod(snar, 0o600)
    entries, truncated, raw_bytes = tree_entries(config.source_root, paths, config.exclude,
                                                 globs, budget)
    warnings = _zstd_write(executor, _tar_argv(config, paths, globs, snar), Path(staging) / name,
                           config.zstd_level(), tolerate_changes=True)
    if not snar.is_file():
        raise ArtifactError('dump_failed', name, 'tar did not write the incremental snapshot')
    os.chmod(snar, 0o600)
    return entries, truncated, raw_bytes, warnings, snar, paths


def promote_chain(base, chain, *, run_type, snapshot, chain_id, fingerprint, units, offsite=False):
    """Advance chains.json + snar files after a run became durable.

    ``offsite``: this run was uploaded completely. One run that was not makes
    the whole chain unusable for later uploads (see chain_offsite_problem).
    """
    if run_type == 'full':
        new = {'version': 1, 'chain_id': snapshot, 'base_run': snapshot, 'last_run': snapshot,
               'level': 0, 'excludes': fingerprint, 'offsite': bool(offsite), 'units': {}}
    else:
        new = dict(chain)
        new['units'] = dict(chain.get('units') or {})
        new['last_run'] = snapshot
        new['level'] = int(chain.get('level') or 0) + 1
        new['offsite'] = bool(offsite) and chain.get('offsite') is not False
    snar_dir = _ensure_private_dir(Path(base) / 'snar')
    os.chmod(snar_dir, 0o700)
    for name, info in units.items():
        destination = snar_path(base, name)
        os.replace(info['snar'], destination)
        os.chmod(destination, 0o600)
        new['units'][name] = {'chain_id': chain_id, 'base_run': info['base_run'],
                              'last_run': snapshot, 'level': info['level']}
    save_chain_state(base, new)
    wanted = {snar_path(base, name).name for name in new['units']}
    for entry in snar_dir.iterdir():
        if entry.suffix == '.snar' and entry.name not in wanted and not entry.is_symlink():
            entry.unlink(missing_ok=True)
    fsync_directory(snar_dir)
    return new


def invalidate_chain(base, deleted):
    """Drop chain state that points at deleted runs (next run starts over)."""
    chain = load_chain_state(base)
    if not chain:
        return False
    deleted = set(deleted)
    if chain['base_run'] in deleted or chain['last_run'] in deleted:
        try:
            (Path(base) / 'chains.json').unlink()
        except FileNotFoundError:
            pass
        return True
    units = {name: entry for name, entry in chain['units'].items()
             if entry['last_run'] not in deleted and entry['base_run'] not in deleted}
    if units != chain['units']:
        chain['units'] = units
        save_chain_state(base, chain)
        return True
    return False


def _lower_priority(executor):
    """Settings → "low priority": nice 19 + idle I/O for this run and its children."""
    if os.geteuid() == 0:
        try:
            os.setpriority(os.PRIO_PROCESS, 0, 19)
        except (OSError, AttributeError):
            pass
    executor.capture([IONICE, '-c', '3', '-p', str(os.getpid())], timeout=10)


def _drop_local_artifacts(run_dir, manifest):
    """Storage "remote": keep only the manifest locally once the offsite copy is verified."""
    removed = []
    for item in manifest.get('artifacts') or []:
        if item.get('status') != 'ok' or not ARTIFACT_RE.match(str(item.get('name') or '')):
            continue
        (Path(run_dir) / item['name']).unlink(missing_ok=True)
        removed.append(item['name'])
    mark = Path(run_dir) / REMOTE_ONLY_MARK
    mark.unlink(missing_ok=True)
    _write_json(mark, {'artifacts': removed, 'at': iso(utcnow())})
    fsync_directory(run_dir)
    return removed


def remote_only_artifacts(run_dir):
    try:
        data = json.loads((Path(run_dir) / REMOTE_ONLY_MARK).read_text())
    except (OSError, ValueError):
        return set()
    return {name for name in data.get('artifacts') or [] if isinstance(name, str)}


def _repoint_latest(root):
    runs = Path(root) / 'runs'
    candidates = sorted((entry.name for entry in runs.iterdir()
                         if SNAPSHOT_RE.match(entry.name) and (entry / 'manifest.json').is_file()),
                        reverse=True) if runs.is_dir() else []
    # `latest` is the host disaster-recovery entry point: a one-site customer
    # run never becomes it (newest server-wide run wins; manifests are read
    # newest first only until one qualifies).
    chosen = next((name for name in candidates
                   if manifest_meta(runs / name)['trigger'] != CUSTOMER_TRIGGER), None)
    candidates = [chosen] if chosen else []
    latest = Path(root) / 'latest'
    if not candidates:
        latest.unlink(missing_ok=True)
        return None
    temporary = Path(root) / ('.latest-%d' % os.getpid())
    temporary.unlink(missing_ok=True)
    os.symlink('runs/' + candidates[0], temporary)
    os.replace(temporary, latest)
    return candidates[0]


def manifest_kinds(manifest):
    """Content kinds with a stored artifact; None when the manifest cannot tell.

    Docker volumes belong to "sites" in the panel but hold no site archive, so
    they do not make a run a file backup.
    """
    artifacts = manifest.get('artifacts')
    if not isinstance(artifacts, list) or not artifacts:
        return None
    names = [str(item.get('name') or '') for item in artifacts
             if isinstance(item, dict) and item.get('status') == 'ok']
    return frozenset(artifact_content(name) for name in names if name != 'docker-volumes.tar.zst')


def manifest_meta(run_dir):
    """Chain fields of a committed run (old manifests: a full chain of one)."""
    try:
        data = json.loads((Path(run_dir) / 'manifest.json').read_text(encoding='utf-8'))
    except (OSError, ValueError, UnicodeError):
        data = {}
    snapshot = Path(run_dir).name
    kind = data.get('type') if data.get('type') in BACKUP_TYPES else 'full'
    chain_id = data.get('chain_id') if SNAPSHOT_RE.match(str(data.get('chain_id') or '')) else snapshot
    parent = data.get('parent_run') if SNAPSHOT_RE.match(str(data.get('parent_run') or '')) else None
    return {'type': kind, 'chain_id': chain_id, 'parent_run': parent,
            'storage': data.get('storage'), 'comment': data.get('comment') or '',
            'content': data.get('content') or {}, 'warnings': data.get('warnings') or [],
            'level': int(data.get('level') or 0), 'kinds': manifest_kinds(data),
            'run_id': str(data.get('run_id') or ''),
            'trigger': data.get('trigger') if data.get('trigger') in (
                'schedule', 'manual', CUSTOMER_TRIGGER) else None,
            'site_id': data.get('site_id') if SITE_ID_RE.match(str(data.get('site_id') or '')) else None}


def annotate_runs(infos, root):
    for info in infos:
        meta = manifest_meta(Path(root) / 'runs' / info.snapshot)
        info.chain_id = meta['chain_id']
        info.backup_type = meta['type']
        info.parent_run = meta['parent_run']
        info.storage = meta['storage']
        info.kinds = meta['kinds']
        if meta['trigger'] and not getattr(info, 'trigger', None):
            info.trigger = meta['trigger']
    return infos


def customer_runs_on_disk(root, site_id):
    """Snapshots of the committed customer runs of one site, newest first.

    Customer runs are always stored locally, so the run tree is authoritative.
    """
    runs = Path(root) / 'runs'
    if not runs.is_dir():
        return []
    found = []
    for entry in runs.iterdir():
        if not SNAPSHOT_RE.match(entry.name) or entry.is_symlink():
            continue
        if not (entry / 'manifest.json').is_file():
            continue
        meta = manifest_meta(entry)
        if meta['trigger'] == CUSTOMER_TRIGGER and meta['site_id'] == site_id:
            found.append(entry.name)
    return sorted(found, reverse=True)


def prune_customer_runs(root, state, site_id, keep=CUSTOMER_KEEP):
    """Keep the newest `keep` customer runs of a site; delete the older ones.

    Separate from the GFS schedule (see _global_prune_candidates): only runs
    whose manifest says trigger=customer and site_id=<site> are touched, and
    a customer run is never a chain member, so nothing can depend on it.
    """
    site_id = str(site_id or '')
    if not SITE_ID_RE.match(site_id):
        raise BackupError('invalid_input', 'invalid site id')
    pruned = []
    for snapshot in customer_runs_on_disk(root, site_id)[max(int(keep), 1):]:
        _delete_local_run(root, snapshot)
        try:
            state.mark_pruned(snapshot)
        except Exception:
            pass
        pruned.append(snapshot)
    return pruned


def prune_orphan_customer_runs(root, state):
    """Delete customer runs whose site no longer exists (delete = destroy).

    Runs with every scheduled/manual prune. An empty or unreadable site list
    is treated as "unknown" and deletes nothing.
    """
    try:
        live = {str(row.get('id')) for row in (state.sites() or []) if row.get('id')}
    except Exception:
        return []
    if not live:
        return []
    runs = Path(root) / 'runs'
    if not runs.is_dir():
        return []
    pruned = []
    for entry in sorted(runs.iterdir()):
        if not SNAPSHOT_RE.match(entry.name) or entry.is_symlink() \
                or not (entry / 'manifest.json').is_file():
            continue
        meta = manifest_meta(entry)
        if meta['trigger'] != CUSTOMER_TRIGGER or not meta['site_id'] or meta['site_id'] in live:
            continue
        _delete_local_run(root, entry.name)
        try:
            state.mark_pruned(entry.name)
        except Exception:
            pass
        pruned.append(entry.name)
    return pruned


def _needs_remote_copy(config, info):
    """A local run may be pruned only after its offsite copy exists — unless it
    was never meant to be uploaded (storage "local")."""
    if not config.is_remote:
        return False
    return info.storage in (None, 'remote', 'both')


def _run_dir_bytes(path):
    """On-disk bytes of a run directory (files only, symlinks not followed)."""
    total = 0
    for base, _dirs, files in os.walk(str(path)):
        for name in files:
            try:
                total += os.lstat(os.path.join(base, name)).st_size
            except OSError:
                pass
    return total


def select_size_cap(infos, already, cap, root):
    """Oldest whole chains to drop so the local runs fit in ``cap`` bytes.

    The newest chain, the newest chain of every content kind and any chain
    holding a pinned run always stay, so the cap can never leave the server
    without a restorable local backup of its files, mail and databases. Runs
    already chosen by the count/GFS policy are not counted twice.
    """
    gone = set(already)
    chains = _chains([info for info in infos if info.snapshot not in gone])
    if not chains:
        return []
    sizes = {key: sum(_run_dir_bytes(Path(root) / 'runs' / item.snapshot) for item in members)
             for key, members in chains.items()}
    total = sum(sizes.values())
    order = sorted(chains, key=lambda key: chains[key][0].started)
    protected = {order[-1]}
    for _kind, keys in _chains_by_kind([item for members in chains.values() for item in members]):
        protected.add(max(keys, key=lambda key: chains[key][0].started))
    extra = []
    for key in order:
        if total <= cap:
            break
        if key in protected or any(item.pinned for item in chains[key]):
            continue
        extra.extend(item.snapshot for item in chains[key])
        total -= sizes[key]
    return extra


def local_usage_bytes(root):
    runs = Path(root) / 'runs'
    if not runs.is_dir():
        return 0
    return sum(_run_dir_bytes(entry) for entry in runs.iterdir()
               if entry.is_dir() and not entry.name.startswith('.'))


def failed_local_runs(config, state, infos):
    """Complete local runs the index calls failed/pruned but whose files remain.

    A failed upload, a failed verification or a run killed before it was
    recorded leaves its files behind and ``state.runs()`` does not list it, so
    retention never saw it. A directory the index does not know at all is not
    returned: nothing proves that it is disposable.
    """
    rows = state.failed_runs()
    by_id = {run_id: pinned for run_id, _snapshot, pinned in rows}
    by_snapshot = {snapshot: pinned for _run_id, snapshot, pinned in rows if snapshot}
    known = {info.snapshot for info in infos}
    found = []
    for info in _scan_local_runs(config.root):
        if info.snapshot in known or not SNAPSHOT_RE.match(info.snapshot):
            continue
        run_id = manifest_meta(Path(config.root) / 'runs' / info.snapshot)['run_id']
        if info.snapshot in by_snapshot or run_id in by_id:
            info.pinned = by_snapshot.get(info.snapshot, False) or by_id.get(run_id, False)
            found.append(info)
    return _global_prune_candidates(annotate_runs(found, config.root))


def superseded_offsite(target, info, infos):
    """A newer full of another chain with (at least) the same content is offsite.

    Then a run that has no offsite copy of its own (failed upload, or the
    offsite retention already removed it) may follow the local retention.
    """
    if info.kinds is None:
        return False
    return any(other.backup_type == 'full' and other.chain_id != info.chain_id
               and other.started > info.started and other.kinds is not None
               and other.kinds >= info.kinds
               and target.stat(remote_run_key(other.snapshot, 'manifest.json')) is not None
               for other in infos)


def apply_local_prune(config, target, state, infos, *, now=None):
    """Chain-aware local prune; returns (pruned, skipped, classes)."""
    now = now or utcnow()
    infos = _global_prune_candidates(annotate_runs(list(infos), config.root))
    orphans = prune_orphan_customer_runs(config.root, state)
    pruned, classes = select_prune_chains(infos, config.retention,
                                          max_full=policy_max_full(config.retention, config.schedule),
                                          now=now)
    cap = int(config.guards.get('max_local_bytes') or 0)
    if cap:
        pruned = pruned + select_size_cap(infos, pruned, cap, config.root)
    failed = failed_local_runs(config, state, infos)
    if failed:
        # Failed runs are judged by the same policy, but on top of the healthy
        # ones: they never take a slot from them, and one that a kept run still
        # needs as a chain link stays.
        extra = {info.snapshot for info in failed}
        healthy = {info.snapshot for info in infos}
        infos = infos + failed
        doomed, _ = select_prune_chains(infos, config.retention,
                                        max_full=policy_max_full(config.retention, config.schedule),
                                        now=now)
        keep = close_over_dependencies(infos, (healthy - set(pruned)) | (extra - set(doomed)))
        pruned = [info.snapshot for info in sorted(infos, key=lambda item: item.started, reverse=True)
                  if info.snapshot not in keep]
    skipped = []
    by_snapshot = {info.snapshot: info for info in infos}
    for snapshot in pruned:
        info = by_snapshot.get(snapshot)
        if info is not None and _needs_remote_copy(config, info) \
                and target.stat(remote_run_key(snapshot, 'manifest.json')) is None \
                and not superseded_offsite(target, info, infos):
            skipped.append(snapshot)
    if skipped:
        # A run that must stay pins its chain prefix as well.
        keep = close_over_dependencies(infos, (set(by_snapshot) - set(pruned)) | set(skipped))
        skipped = [snapshot for snapshot in pruned if snapshot in keep]
        pruned = [snapshot for snapshot in pruned if snapshot not in keep]
    for snapshot in pruned:
        if not config.is_remote and isinstance(target, LocalTarget):
            _delete_run(target, snapshot)
        else:
            _delete_local_run(config.root, snapshot)
        state.mark_pruned(snapshot)
    return pruned + orphans, skipped, classes


def _guard_with_retention(config, target, executor, state, now):
    """Disk guard; when it trips, apply the due retention once and look again.

    Retention otherwise runs only after a successful backup, so a full disk
    would block every later backup although old runs are already due.
    """
    try:
        return _disk_guard(config, target, executor, state)
    except BackupError:
        try:
            infos = state.runs() or _scan_local_runs(config.root)
            pruned, _skipped, _classes = apply_local_prune(config, target, state, infos, now=now)
        except (TargetError, OSError, BackupError):
            pruned = []
        if not pruned:
            raise
    _disk_guard(config, target, executor, state)


def recover_interrupted(state):
    """Queue sweep: free the active slot when a killed run still holds it."""
    if not state.has_running():
        return []
    try:
        with FileLock(Path(os.getenv('CLOUDPANEL_BACKUP_LOCK') or LOCK_DEFAULT)):
            return state.close_interrupted()
    except Busy:  # a live run owns the row
        return []


RUN_OPTION_KEYS = ('content', 'type', 'comment', 'exclude_logs', 'exclude_patterns', 'storage')
FALLBACK_WARN = {'snar_missing', 'base_missing', 'chain_changed'}


def take_run(options=None, *, config=None, executor=None, state=None, now=None,
             lock_path=None, target=None, state_dir=None):
    options = dict(options or {})
    trigger = options.get('trigger') or 'schedule'
    if trigger not in ('schedule', 'manual', CUSTOMER_TRIGGER):
        raise BackupError('config_invalid', 'trigger must be schedule, manual or customer')
    config = config or load_config(options.get('config'))
    executor = executor or SystemExecutor()
    state = state if state is not None else PgState(executor)
    now = now or utcnow()
    lock_path = Path(options.get('lock') or os.getenv('CLOUDPANEL_BACKUP_LOCK') or LOCK_DEFAULT)
    base = resolve_state_dir(state_dir)
    material = encryption_material(config)
    target = target or make_target(config.target_config())
    if config.target_name == 'local':
        if not config.target.get('root'):
            config.target['root'] = str(config.root)
            target = make_target(config.target)
        else:
            # The local target root is authoritative; root and target.root are
            # the same directory in the reviewed config but operators may set
            # only target.root.
            config.root = Path(config.target['root'])
    result = {'status': 'failed', 'error_code': 'interrupted'}
    run_id = None
    started = now
    work = None
    try:
        with FileLock(lock_path):
            explicit = options.get('run_id')
            # This process holds the lock, so a `running` row belongs to a run
            # that was killed; left alone it would block every later claim.
            state.close_interrupted(keep=explicit)
            if trigger == 'schedule' and not explicit and not config.schedule['enabled']:
                # Çizelge kapalı: the timer still fires (deploy keeps it
                # enabled) but only a queued manual run is taken.
                explicit, trigger = state.claim(None, 'schedule', None, create=False)
                if not explicit:
                    return {'status': 'skipped', 'reason': 'schedule_disabled'}
            try:
                if not config.is_remote:
                    target.preflight()
                cleanup_incoming(config.root, now.timestamp())
                _guard_with_retention(config, target, executor, state, now)
            except (TargetError, BackupError, OSError):
                # Refused before it was taken: left in the queue, the waiting
                # run would look active and block every later one.
                run_id, _ = state.claim(explicit, trigger, None, create=False)
                raise
            run_id, trigger = state.claim(explicit, trigger, options.get('actor_id'))
            if config.settings['low_priority']:
                _lower_priority(executor)
            customer = trigger == CUSTOMER_TRIGGER
            customer_unit, customer_dbs = None, set()
            stored = state.run_options(run_id) if trigger in ('manual', CUSTOMER_TRIGGER) else {}
            if customer:
                # One site only: its files unit and its own databases, derived
                # here from the site row (never from the stored option alone).
                run_opts = customer_run_options(
                    stored or {key: options[key] for key in CUSTOMER_OPTION_KEYS if key in options})
                customer_site = state.site(run_opts['site_id'])
                customer_unit = site_unit_artifact(customer_site)
                customer_dbs = {name for name in state.site_databases(run_opts['site_id'])
                                if IDENT_RE.match(str(name))}
            elif stored:
                run_opts = validate_run_options(stored)
            elif any(key in options for key in RUN_OPTION_KEYS):
                run_opts = validate_run_options({key: options[key] for key in RUN_OPTION_KEYS
                                                 if key in options})
            elif trigger == 'schedule':
                run_opts = schedule_run_options(config)
            else:
                run_opts = validate_run_options({})
            storage = run_opts['storage'] or ('both' if config.is_remote else 'local')
            if storage in ('remote', 'both') and not config.is_remote:
                raise BackupError('config_invalid', 'remote storage selected but no remote target is configured')
            if config.is_remote and storage in ('remote', 'both'):
                # Only a run that uploads needs the offsite target reachable;
                # a "Sunucu" (local) run must not fail because R2 is down.
                target.preflight()
            content = run_opts['content']
            globs = list(LOG_EXCLUDES if run_opts['exclude_logs'] else ()) + run_opts['exclude_patterns']
            fingerprint = excludes_fingerprint(config, globs)
            chain = load_chain_state(base)
            started = now
            snapshot = stamp(started)
            warnings = []
            requested = run_opts['type']
            if (trigger == 'schedule' and not stored and requested == 'incremental'
                    and full_due(chain, config.schedule['full_every'], now)):
                requested = 'full'
            incremental_content = ((content['sites'] and config.artifact_enabled('sites'))
                                   or (content['mail'] and config.artifact_enabled('mail')))
            # A customer run is a standalone full: it never advances chains.json
            # or the snar files, so it can never become an incremental parent.
            standalone = not incremental_content or customer
            run_type = 'full'
            if incremental_content and requested == 'incremental' and not customer:
                problem = chain_problem(chain, config.root, fingerprint)
                if not problem and state.chain_corrupt(chain['chain_id']):
                    problem = 'chain_corrupt'
                if not problem and storage in ('remote', 'both'):
                    problem = chain_offsite_problem(chain, config.root, target)
                if problem:
                    warnings.append('incremental_promoted_to_full:%s' % problem)
                else:
                    run_type = 'incremental'
            chain_id = chain['chain_id'] if run_type == 'incremental' else snapshot
            parent_run = chain['last_run'] if run_type == 'incremental' else None
            run_level = int(chain.get('level') or 0) + 1 if run_type == 'incremental' else 0
            runs = Path(config.root) / 'runs'
            runs.mkdir(parents=True, exist_ok=True, mode=0o700)
            staging = runs / ('.incoming-' + snapshot + '-' + run_id[:8])
            if staging.exists():
                shutil.rmtree(staging)
            staging.mkdir(mode=0o700)
            artifacts, trees, fallbacks = [], {}, []
            produced_units = {}
            counts = {'pg': {}, 'mariadb': {}, 'sqlite': {}, 'pdns': {}}
            raw_total = 0
            label = config.compression_label()
            budget = TreeBudget()

            def record(name, kind, source, raw_bytes, extra=None):
                nonlocal raw_total
                dest = staging / name
                encryption = _encrypt_artifact(executor, material, dest, name) if material else None
                digest = sha256_file(dest)
                size = dest.stat().st_size
                raw_total += int(raw_bytes or size)
                item = {'name': name, 'kind': kind, 'source': source,
                        'bytes': size, 'raw_bytes': raw_bytes, 'sha256': digest,
                        'compression': label, 'encryption': encryption,
                        'content': artifact_content(name),
                        'mode': '0600', 'verified': False, 'status': 'ok'}
                item.update(extra or {})
                artifacts.append(item)
                return item

            try:
                spec = {} if customer else source_paths(config, content)
                for name in sorted(spec):
                    if not ARTIFACT_RE.match(name):
                        raise ArtifactError('dump_failed', name, 'invalid artifact name')
                    produced = _write_artifact(executor, config, name, spec[name], staging,
                                               globs if spec[name][0] == 'tar' else (), budget)
                    dest = staging / name
                    if produced is None or not dest.is_file():
                        artifacts.append({'name': name, 'kind': spec[name][0],
                                          'source': str(spec[name][1]), 'status': 'skipped',
                                          'content': artifact_content(name)})
                        continue
                    kind, entries, truncated, raw_bytes = produced
                    if kind == 'tar':
                        trees[name] = {'files': entries, 'truncated': truncated}
                    record(name, kind, str(spec[name][1]), raw_bytes)
                units = {}
                if content['sites'] and config.artifact_enabled('sites'):
                    units.update(site_units(config))
                if content['mail'] and config.artifact_enabled('mail'):
                    units.update(mail_units(config))
                if customer:
                    units = {name: unit for name, unit in units.items()
                             if customer_unit and name == customer_unit}
                if units:
                    work = _ensure_private_dir(base) / ('work-' + run_id[:8])
                    if work.exists():
                        shutil.rmtree(work)
                    work.mkdir(mode=0o700)
                for name in sorted(units):
                    unit = units[name]
                    if not ARTIFACT_RE.match(name):
                        raise ArtifactError('dump_failed', name, 'invalid artifact name')
                    level, reason, entry = plan_unit_level(name, chain, run_type, base, config.root)
                    produced = _write_unit_artifact(executor, config, name, unit, staging, work,
                                                    base, level=level, globs=globs, budget=budget)
                    if produced is None:
                        continue
                    entries, truncated, raw_bytes, unit_warnings, snar, paths = produced
                    warnings.extend(unit_warnings)
                    trees[name] = {'files': entries, 'truncated': truncated,
                                   'state': 'current'}
                    unit_base = snapshot if level == 0 else entry['base_run']
                    extra = {'unit': unit['key'], 'content': unit['content'], 'level': level,
                             'chain_id': chain_id, 'base_run': unit_base,
                             'prev_run': None if level == 0 else entry['last_run']}
                    if reason and run_type == 'incremental':
                        extra['fallback'] = reason
                        fallbacks.append({'artifact': name, 'reason': reason})
                        if reason in FALLBACK_WARN:
                            warnings.append('%s: stored as full (%s)' % (name, reason))
                    record(name, 'tar', ','.join(paths), raw_bytes, extra)
                    produced_units[name] = {'snar': snar, 'level': level, 'base_run': unit_base}
                if content['config'] and config.artifact_enabled('control_db'):
                    counts['pg'] = pg_counts(executor)
                with_databases = (content['databases'] and config.artifact_enabled('mariadb')
                                  and (not customer or bool(customer_dbs)))
                # The admin credentials are read only when databases are dumped.
                cnf = _copy_cnf(config.raw.get('mariadb_cnf') or '/etc/cloudpanel-control/mariadb-admin.cnf') \
                    if with_databases else None
                try:
                    databases = mariadb_databases(executor, cnf) if with_databases else []
                    if customer:
                        databases = [name for name in databases if name in customer_dbs]
                    for database in databases:
                        name = 'mariadb-%s.sql.zst' % database
                        produced = _mariadb_artifact(executor, config, name, database, staging)
                        if produced is None or not (staging / name).is_file():
                            continue
                        record(name, 'mariadb', database, None)
                        counts['mariadb'][database] = mariadb_counts(executor, cnf, database)
                    # Grants are server-wide: never part of a one-site run.
                    if databases and not customer:
                        produced = _grants_artifact(executor, config, cnf, staging)
                        if produced:
                            if material:
                                dest = staging / produced['name']
                                produced['encryption'] = _encrypt_artifact(executor, material, dest, produced['name'])
                                produced['bytes'] = dest.stat().st_size
                                produced['sha256'] = sha256_file(dest)
                            artifacts.append(produced)
                finally:
                    if cnf:
                        cnf.unlink(missing_ok=True)
                if content['config']:
                    counts['sqlite'] = sqlite_counts(executor, config, 'home/clp/htdocs/app/data/db.sq3')
                    counts['pdns'] = sqlite_counts(executor, config, 'var/lib/cloudpanel-local-dns/data/control.sqlite3',
                                                   ('domains', 'records'))
                installed = [item for item in artifacts if item['status'] == 'ok']
                if customer and not installed:
                    raise BackupError('dump_failed', 'the site has no files or databases to back up')
                finished = utcnow()
                manifest = {
                    'schema': 1, 'run_id': run_id, 'host': socket.gethostname(),
                    'tool': 'cloudpanel-backup/2',
                    'target': {'name': target.name, 'root': str(config.root)},
                    'started_at': iso(started), 'finished_at': iso(finished),
                    'schema_version': 10, 'backup_generation': 2, 'tar_owners': 'names',
                    'trigger': trigger, 'type': run_type, 'requested_type': run_opts['type'],
                    'chain_id': chain_id, 'parent_run': parent_run, 'level': run_level,
                    'content': content, 'comment': run_opts['comment'],
                    'storage': storage, 'compression': label,
                    'exclude_logs': run_opts['exclude_logs'],
                    'exclude_patterns': run_opts['exclude_patterns'],
                    'fallbacks': fallbacks, 'warnings': [scrub(item) for item in warnings][:100],
                    'encryption': (dict({'enabled': True, 'cipher': material['cipher'],
                                         'key_id': material['key_id'], 'key_file': material['key_file']},
                                        **manifest_kdf(config, material))
                                   if material else {'enabled': False, 'cipher': None, 'key_id': None}),
                    'counts': counts, 'artifacts': artifacts,
                    'trees': trees,
                    'exclusions': list(config.exclude) + globs,
                    'images': docker_images(executor) if content['sites'] and not customer else [],
                    'totals': {'bytes': sum(item['bytes'] for item in installed),
                               'raw_bytes': raw_total},
                    'complete': True,
                }
                if customer:
                    manifest['site_id'] = run_opts['site_id']
                manifest_digest = _manifest_write(staging, manifest)
                final = _commit(staging, config.root, snapshot, repoint=not customer)
            except BaseException:
                shutil.rmtree(staging, ignore_errors=True)
                raise
            manifest['manifest_sha256'] = manifest_digest
            upload = storage in ('remote', 'both')
            remote = None
            remote_error = None
            if upload:
                try:
                    local_check = verify_run(final, executor=executor, check_chain=False)
                    if local_check['status'] != 'ok':
                        # Tool-level transients (zstd/pg_restore) are retried
                        # once; real corruption fails the second pass too.
                        local_check = verify_run(final, executor=executor, check_chain=False)
                    if local_check['status'] != 'ok':
                        raise BackupError(
                            'verify_failed',
                            'local verification failed before upload: %s'
                            % ('; '.join(local_check.get('errors') or []) or 'unknown'))
                    remote = upload_run(target, final, snapshot, manifest)
                    if config.verify_remote_after_upload:
                        verify_remote_objects(target, snapshot, manifest)
                        remote['verified'] = True
                except (TargetError, BackupError, OSError) as error:
                    remote_error = {'error_code': scrub(getattr(error, 'code', 'remote_incomplete')),
                                    'detail': scrub(getattr(error, 'detail', error))}
                    remote = {'status': 'failed', 'error': remote_error['error_code'],
                              'detail': remote_error['detail']}
            location = 'local'
            if upload and remote_error is None:
                location = storage
                if storage == 'remote':
                    _drop_local_artifacts(final, manifest)
            elif upload and storage == 'remote' and not config.settings['keep_local_on_remote_failure']:
                # Ayarlar: "uzak yükleme başarısız olursa yerelde sakla" kapalı.
                _delete_local_run(config.root, snapshot)
                _repoint_latest(config.root)
                try:
                    state.fail(run_id, 'remote_incomplete',
                               'remote upload failed; local copy discarded: %s' % remote_error['detail'])
                except Exception:
                    pass
                return {'status': 'failed', 'run_id': run_id, 'snapshot': snapshot,
                        'error_code': 'remote_incomplete', 'detail': remote_error['detail'],
                        'remote': remote, 'local_removed': True}
            # The run is durable (local and/or offsite): advance the chain now.
            chain_after = None
            if not standalone:
                try:
                    chain_after = promote_chain(base, chain, run_type=run_type, snapshot=snapshot,
                                                chain_id=chain_id, fingerprint=fingerprint,
                                                units=produced_units,
                                                offsite=upload and remote_error is None)
                except (OSError, BackupError) as error:
                    warnings.append('chain state not saved; next incremental starts over: %s'
                                    % scrub(error))
                    try:
                        (base / 'chains.json').unlink()
                    except OSError:
                        pass
            pruned = []
            skipped_prune = []
            remote_pruned = []
            classes = {}
            if customer:
                # Outside the GFS schedule: its own keep-newest-N rule runs
                # once the row is committed (below).
                classes = {snapshot: 'manual'}
            elif remote_error is None:
                try:
                    infos = [info for info in state.runs() if info.snapshot != snapshot]
                    if not infos:
                        infos = [info for info in _scan_local_runs(config.root)
                                 if info.snapshot != snapshot]
                    infos.append(RunInfo(snapshot, started, bytes=manifest['totals']['bytes'],
                                         manual=trigger == 'manual', trigger=trigger))
                    pruned, skipped_prune, classes = apply_local_prune(config, target, state, infos)
                    classes.setdefault(snapshot, 'daily')
                except (TargetError, OSError, BackupError) as error:
                    result['prune_error'] = scrub(error)
                if config.is_remote and config.prune_remote:
                    try:
                        remote_pruned = prune_remote(target, config.keep_remote, now=utcnow(),
                                                     max_full=policy_max_full(config.keep_remote,
                                                                              config.schedule),
                                                     root=config.root)
                    except (TargetError, OSError, BackupError) as error:
                        result['remote_prune_error'] = scrub(error)
            # Derive coverage before the commit so it is written in the same
            # transaction as the run/artifact rows. Only a manifest with a
            # sites tree can produce rows; derivation errors must not fail a
            # durable backup, so they degrade to an empty index.
            try:
                try:
                    database_map = state.site_databases_map()
                except Exception:
                    database_map = {}
                coverage = manifest_site_coverage(manifest, state.sites(), database_map)
            except Exception:
                coverage = []
            meta = {'type': run_type, 'chain_id': chain_id, 'parent_run': parent_run,
                    'comment': run_opts['comment'], 'location': location,
                    'warnings': warnings, 'content': content}
            state.finish(run_id, snapshot=snapshot, started=started, finished=finished,
                         artifacts=[item for item in artifacts if item['status'] == 'ok'],
                         raw_bytes=raw_total, classes=classes, coverage=coverage, meta=meta)
            summary = {'run_id': run_id, 'snapshot': snapshot, 'path': str(final),
                       'bytes': manifest['totals']['bytes'], 'type': run_type,
                       'requested_type': run_opts['type'], 'chain_id': chain_id,
                       'parent_run': parent_run, 'level': run_level, 'location': location,
                       'warnings': manifest['warnings'], 'fallbacks': fallbacks,
                       'chain': {'chain_id': (chain_after or {}).get('chain_id'),
                                 'level': (chain_after or {}).get('level')},
                       'artifacts': artifacts, 'counts': counts,
                       'manifest_sha256': manifest_digest}
            if customer:
                summary['site_id'] = run_opts['site_id']
                try:
                    customer_pruned = prune_customer_runs(config.root, state, run_opts['site_id'])
                except (OSError, BackupError) as error:
                    customer_pruned = []
                    summary['prune_error'] = scrub(error)
                # Local only, no offsite hook: a customer run is never uploaded.
                return dict(summary, status='succeeded', pruned=customer_pruned,
                            skipped_prune=[], remote_pruned=[])
            if remote_error is not None:
                # The local run is durable but the offsite copy is not. Keep the
                # local run, skip every prune, and surface a partial result.
                try:
                    state.fail(run_id, 'remote_incomplete',
                               'remote upload failed: %s' % remote_error['detail'])
                except Exception:
                    pass
                return dict(summary, status='partial', error_code='remote_incomplete',
                            detail=remote_error['detail'], remote=remote,
                            pruned=[], skipped_prune=[], remote_pruned=[])
            result = dict(summary, status='succeeded', pruned=pruned,
                          skipped_prune=skipped_prune, remote_pruned=remote_pruned,
                          **({'prune_error': result['prune_error']} if 'prune_error' in result else {}),
                          **({'remote_prune_error': result['remote_prune_error']}
                             if 'remote_prune_error' in result else {}))
            if remote is not None:
                result['remote'] = remote
            # The local run is durable at this point; the optional offsite hook
            # (post_run_hook) is best-effort and reported, never fatal.
            hook_result = run_post_hook(config, run_id, config.root, executor=executor)
            if hook_result is not None:
                result['hook'] = hook_result
            return result
    except Busy:
        raise
    except TargetError as error:
        code = error.code if error.code in ERROR_CODES else 'remote_unavailable'
        if run_id:
            try:
                state.fail(run_id, code, error.detail)
            except Exception:
                pass
        return {'status': 'failed', 'error_code': code,
                'detail': scrub(error.detail or error.code)}
    except BackupError as error:
        if run_id:
            try:
                state.fail(run_id, error.code, error.detail)
            except Exception:
                pass
        result = {'status': 'failed', 'error_code': error.code, 'detail': error.detail}
        return result
    except OSError as error:
        code = 'insufficient_space' if error.errno in (errno.ENOSPC, errno.EDQUOT) else 'interrupted'
        if run_id:
            try:
                state.fail(run_id, code, str(error))
            except Exception:
                pass
        return {'status': 'failed', 'error_code': code, 'detail': scrub(error)}
    except Exception as error:
        if run_id:
            try:
                state.fail(run_id, 'interrupted', error.__class__.__name__)
            except Exception:
                pass
        return {'status': 'failed', 'error_code': 'interrupted', 'detail': scrub(error)}
    finally:
        if work is not None:
            shutil.rmtree(work, ignore_errors=True)


def _grants_artifact(executor, config, cnf, staging):
    name = 'mariadb-grants.sql.zst'
    if cnf is None:
        return None
    tables = executor.capture([MARIADB, '--defaults-file=' + str(cnf), '-N', '-B', '-e',
                               'SHOW TABLES FROM `mysql`'])
    present = [line.strip() for line in tables.stdout.decode('utf-8', 'replace').splitlines()
               if line.strip() in GRANT_TABLES]
    if not present or tables.returncode:
        return None
    dest = Path(staging) / name
    argv = [MARIADB_DUMP, '--defaults-file=' + str(cnf), '--no-create-info',
            '--skip-triggers', '--skip-lock-tables', 'mysql'] + present
    _zstd_write(executor, argv, dest, config.zstd_level())
    return {'name': name, 'kind': 'mariadb', 'source': 'mysql', 'bytes': dest.stat().st_size,
            'raw_bytes': None, 'sha256': sha256_file(dest),
            'compression': config.compression_label(), 'content': 'databases',
            'encryption': None, 'mode': '0600', 'verified': False, 'status': 'ok'}


def _scan_runs(target):
    infos = {}
    for entry in target.list('runs'):
        parts = entry.key.split('/')
        if len(parts) != 3:
            continue
        infos.setdefault(parts[1], 0)
        infos[parts[1]] += entry.bytes
    return [RunInfo(snapshot, bytes=size) for snapshot, size in infos.items()]


def _scan_local_runs(root):
    """Group the local run tree; independent of which target is configured."""
    grouped = {}
    runs_dir = Path(root) / 'runs'
    if not runs_dir.is_dir():
        return []
    for entry in sorted(runs_dir.iterdir()):
        if entry.name.startswith('.') or not entry.is_dir():
            continue
        if not (entry / 'manifest.json').is_file():
            continue
        total = sum(path.stat().st_size for path in entry.iterdir() if path.is_file())
        grouped[entry.name] = total
    return [RunInfo(snapshot, bytes=size) for snapshot, size in grouped.items()]


def _delete_local_run(root, snapshot):
    run = Path(root) / 'runs' / snapshot
    try:
        resolved = run.resolve()
        resolved.relative_to((Path(root) / 'runs').resolve())
    except (OSError, ValueError):
        raise BackupError('invalid_input', 'run path escapes the backup root') from None
    if not run.is_dir() or not (run / 'manifest.json').is_file():
        return
    shutil.rmtree(run)
    fsync_directory(run.parent)


def _delete_run(target, snapshot):
    if isinstance(target, LocalTarget):
        target.delete_run(snapshot)
        return
    if hasattr(target, 'delete_run'):
        target.delete_run(snapshot)
        return
    for entry in list(target.list('runs/' + snapshot)):
        target.delete(entry.key)


# --------------------------------------------------------------------------- remote offsite

REMOTE_MANIFEST_FILES = ('manifest.json', 'manifest.json.sha256', 'manifest.json.hmac')


def remote_run_key(snapshot, name):
    return 'runs/%s/%s' % (snapshot, name)


def upload_run(target, run_dir, snapshot, manifest):
    """Upload a committed, locally verified run and mirror its manifest.

    Artifacts go first and the manifest files last: a crash mid-upload leaves no
    readable remote run, and the caller marks the run partial instead of
    pretending the offsite copy is complete.
    """
    run_dir = Path(run_dir)
    if getattr(target, 'dry_run', False):
        return {'status': 'dry-run', 'snapshot': snapshot, 'uploaded': 0}
    uploaded = []
    try:
        for item in manifest.get('artifacts') or []:
            if item.get('status') != 'ok':
                continue
            name = item['name']
            target.put(run_dir / name, remote_run_key(snapshot, name),
                       sha256=item['sha256'])
            uploaded.append(name)
        for name in REMOTE_MANIFEST_FILES:
            path = run_dir / name
            if path.is_file():
                target.put(path, remote_run_key(snapshot, name),
                           sha256=sha256_file(path))
                uploaded.append(name)
    except TargetError as error:
        raise TargetError('remote_incomplete',
                          '%s after %d/%d objects' % (error.code, len(uploaded),
                                                      len(manifest.get('artifacts') or []))) from None
    except OSError as error:
        raise TargetError('remote_incomplete', 'upload failed: %s' % scrub(error)) from None
    return {'status': 'ok', 'snapshot': snapshot, 'uploaded': len(uploaded)}


def verify_remote_objects(target, snapshot, manifest):
    """Cheap post-upload proof that every object exists with the right size/hash."""
    for item in manifest.get('artifacts') or []:
        if item.get('status') != 'ok':
            continue
        info = target.stat(remote_run_key(snapshot, item['name']))
        if info is None:
            raise TargetError('verify_failed', 'remote artifact is missing: %s' % item['name'])
        if int(info.bytes) != int(item.get('bytes') or -1):
            raise TargetError('verify_failed', 'remote artifact size mismatch: %s' % item['name'])
        if info.sha256 and info.sha256.lower() != str(item.get('sha256')).lower():
            raise TargetError('sha256_mismatch', 'remote artifact hash mismatch: %s' % item['name'])
    info = target.stat(remote_run_key(snapshot, 'manifest.json'))
    if info is None:
        raise TargetError('verify_failed', 'remote manifest is missing')
    return True


def remote_runs(target):
    """Group remote objects into RunInfo; a run without a manifest is incomplete."""
    grouped = {}
    for entry in target.list('runs'):
        parts = entry.key.split('/')
        if len(parts) < 3:
            continue
        snapshot = parts[1]
        if not SNAPSHOT_RE.match(snapshot):
            continue
        record = grouped.setdefault(snapshot, {'bytes': 0, 'manifest': False})
        record['bytes'] += entry.bytes
        if parts[2] == 'manifest.json':
            record['manifest'] = True
    infos = []
    for snapshot, record in grouped.items():
        if not record['manifest']:
            continue
        infos.append(RunInfo(snapshot, bytes=record['bytes']))
    return infos


def latest_remote_snapshot(target):
    infos = remote_runs(target)
    if not infos:
        raise BackupError('not_found', 'no remote backup run is available')
    return max(infos, key=lambda item: item.started).snapshot


def annotate_remote_runs(target, infos, root=None):
    """Chain fields for remote runs: local manifest first, else the remote one."""
    for info in infos:
        local = Path(root) / 'runs' / info.snapshot if root else None
        if local is not None and (local / 'manifest.json').is_file():
            meta = manifest_meta(local)
        else:
            meta = None
            try:
                with tempfile.TemporaryDirectory(prefix='cp-remote-meta-') as temporary:
                    holder = Path(temporary) / info.snapshot
                    holder.mkdir()
                    target.get(remote_run_key(info.snapshot, 'manifest.json'), holder / 'manifest.json')
                    meta = manifest_meta(holder)
            except (TargetError, OSError):
                meta = None
            if meta is None:
                # Unknown chain: keep it with every other unknown run so a
                # failed read can never orphan an incremental.
                meta = {'chain_id': 'unknown', 'type': 'full', 'parent_run': None, 'storage': None,
                        'kinds': None}
        info.chain_id = meta['chain_id']
        info.backup_type = meta['type']
        info.parent_run = meta['parent_run']
        info.storage = meta['storage']
        info.kinds = meta['kinds']
    return infos


def plan_remote_prune(target, policy, *, now=None, max_full=None, root=None):
    infos = remote_runs(target)
    if max_full or root is not None:
        infos = annotate_remote_runs(target, infos, root)
    return select_prune_chains(infos, policy, max_full=max_full, now=now)


def prune_remote(target, policy, *, now=None, max_full=None, root=None):
    pruned, _classes = plan_remote_prune(target, policy, now=now, max_full=max_full, root=root)
    for snapshot in pruned:
        _delete_run(target, snapshot)
    return pruned


def fetch_remote_run(target, snapshot, dest_root, *, executor=None):
    """Download one remote run and verify each object before it is restored."""
    if not SNAPSHOT_RE.match(str(snapshot or '')):
        raise BackupError('invalid_input', 'run must be YYYYMMDDTHHMMSSZ')
    keys = {entry.key: entry for entry in target.list('runs/' + snapshot)}
    if not keys:
        raise BackupError('not_found', 'remote backup run not found: %s' % snapshot)
    destination = Path(dest_root) / 'runs' / snapshot
    destination.mkdir(parents=True, exist_ok=True, mode=0o700)
    manifest_key = remote_run_key(snapshot, 'manifest.json')
    for name in REMOTE_MANIFEST_FILES:
        key = remote_run_key(snapshot, name)
        if key in keys:
            target.get(key, destination / name)
    if not (destination / 'manifest.json').is_file():
        raise BackupError('not_found', 'remote manifest is missing: %s' % manifest_key)
    manifest = read_manifest(destination)
    for item in manifest.get('artifacts') or []:
        if item.get('status') != 'ok':
            continue
        key = remote_run_key(snapshot, item['name'])
        if key not in keys:
            raise BackupError('verify_failed', 'remote artifact is missing: %s' % item['name'])
        target.get(key, destination / item['name'], sha256=item.get('sha256'))
    return destination


def verify_remote_run(target, snapshot=None, *, executor=None):
    snapshot = snapshot or latest_remote_snapshot(target)
    try:
        with tempfile.TemporaryDirectory(prefix='cp-remote-verify-') as temporary:
            run_dir = fetch_remote_run(target, snapshot, temporary, executor=executor)
            # One run is fetched; its chain is checked by the local verify.
            result = verify_run(run_dir, executor=executor, check_chain=False)
            result['run_id'] = read_manifest(run_dir).get('run_id')
    except (TargetError, BackupError, OSError) as error:
        result = {'status': 'failed',
                  'errors': [scrub(getattr(error, 'detail', error))],
                  'artifacts': []}
    result['source'] = 'remote'
    result['snapshot'] = snapshot
    return result


# --------------------------------------------------------------------------- resolve / verify

def run_root(target_root):
    return Path(target_root)


def verify_pending(root, state, verify=None):
    """Verify every succeeded local run that was never verified and record
    each result (verified_at). A run whose files are gone is skipped."""
    hashes = {}
    verify = verify or (lambda run_dir: verify_run(run_dir, hashes=hashes))
    checked, failed, missing = [], [], []
    for snapshot in state.unverified_snapshots():
        try:
            run_dir = resolve_run(root, snapshot)
        except BackupError:
            missing.append(snapshot)
            continue
        result = verify(run_dir)
        bad = result.get('status') != 'ok'
        try:
            state.mark_verified(read_manifest(run_dir).get('run_id'),
                                '; '.join(result.get('errors') or []) or 'ok', bad)
        except Exception:  # noqa: BLE001 - recording is best effort, like verify
            pass
        (failed if bad else checked).append(snapshot)
    return {'status': 'failed' if failed else 'ok', 'verified': checked,
            'failed': failed, 'missing': missing}


def resolve_run(target_root, run='latest'):
    root = Path(target_root)
    if run in (None, '', 'latest'):
        latest = root / 'latest'
        if not latest.is_symlink() and not latest.exists():
            raise BackupError('not_found', 'no backup run is available')
        resolved = Path(os.path.realpath(latest))
        if resolved.parent.name != 'runs' or not resolved.is_dir():
            raise BackupError('not_found', 'latest backup pointer is invalid')
        return resolved
    if not SNAPSHOT_RE.match(str(run)):
        raise BackupError('invalid_input', 'run must be latest or YYYYMMDDTHHMMSSZ')
    path = root / 'runs' / run
    if not path.is_dir():
        raise BackupError('not_found', 'backup run not found: %s' % run)
    return path


def read_manifest(run_dir):
    path = Path(run_dir) / 'manifest.json'
    try:
        payload = path.read_bytes()
        manifest = json.loads(payload.decode('utf-8'))
    except FileNotFoundError:
        raise BackupError('not_found', 'manifest.json is missing') from None
    except (ValueError, UnicodeError):
        raise BackupError('verify_failed', 'manifest.json is not valid JSON') from None
    check = Path(run_dir) / 'manifest.json.sha256'
    try:
        expected = check.read_text().split()[0]
    except (FileNotFoundError, IndexError):
        raise BackupError('verify_failed', 'manifest.json.sha256 is missing') from None
    if hashlib.sha256(payload).hexdigest() != expected:
        raise BackupError('verify_failed', 'manifest hash does not match')
    mac_path = Path(run_dir) / 'manifest.json.hmac'
    if mac_path.is_file():
        key_file = (manifest.get('encryption') or {}).get('key_file')
        if not isinstance(key_file, str) or not os.path.isfile(key_file):
            raise BackupError('verify_failed', 'manifest MAC key is unavailable')
        try:
            expected_mac = mac_path.read_text().split()[0]
        except (OSError, IndexError):
            raise BackupError('verify_failed', 'manifest.json.hmac is unreadable') from None
        if not hmac.compare_digest(manifest_mac(key_file, payload), expected_mac):
            raise BackupError('verify_failed', 'manifest MAC does not match')
    return manifest


def chain_links(root, run_dir, manifest, name):
    """Ordered [(run_dir, manifest, item)] needed to restore ``name`` at this run.

    Level 0 (or an old-format artifact) is a chain of one. An incremental
    artifact walks its ``prev_run`` links back to its level-0 archive; every
    link must exist with the same chain id and the previous level, otherwise
    the chain is broken and the restore/verify fails closed.
    """
    root = Path(root)
    chain = []
    current_dir, current = Path(run_dir), manifest
    item = _find_artifact(current, name)
    if item is None:
        raise BackupError('not_found', 'artifact %s is not in run %s' % (name, current_dir.name))
    seen = set()
    while True:
        chain.append((current_dir, current, item))
        level = int(item.get('level') or 0)
        if level <= 0:
            break
        previous = str(item.get('prev_run') or '')
        if not SNAPSHOT_RE.match(previous) or previous in seen or len(chain) > MAX_CHAIN_LENGTH:
            raise BackupError('verify_failed', 'incremental chain of %s is invalid' % name)
        seen.add(previous)
        previous_dir = root / 'runs' / previous
        if not (previous_dir / 'manifest.json').is_file():
            raise BackupError('verify_failed', 'incremental chain of %s is broken: run %s is missing'
                              % (name, previous))
        previous_manifest = read_manifest(previous_dir)
        previous_item = _find_artifact(previous_manifest, name)
        if previous_item is None:
            raise BackupError('verify_failed', 'incremental chain of %s is broken: %s has no such artifact'
                              % (name, previous))
        if int(previous_item.get('level') or 0) != level - 1 \
                or previous_item.get('chain_id') != item.get('chain_id'):
            raise BackupError('verify_failed', 'incremental chain of %s does not line up at %s'
                              % (name, previous))
        current_dir, current, item = previous_dir, previous_manifest, previous_item
    chain.reverse()
    return chain


def _link_problem(run_dir, name, item, hashes):
    """Why an earlier archive of a chain cannot be replayed (None = intact)."""
    path = Path(run_dir) / name
    if path not in hashes:
        if not path.is_file():
            # Storage "remote": the verified copy is offsite.
            hashes[path] = None if name in remote_only_artifacts(run_dir) else 'missing'
        elif path.stat().st_size != int(item.get('bytes') or -1):
            hashes[path] = 'size mismatch'
        else:
            hashes[path] = None if sha256_file(path) == item.get('sha256') else 'sha256 mismatch'
    return hashes[path]


def verify_chain(run_dir, manifest, *, root=None, hashes=None):
    """Every incremental artifact of the run has a complete, intact chain.

    The run itself is checked by verify_run; here each earlier archive must
    still match its manifest hash, because a restore replays all of them.
    ``hashes`` caches the result per archive across runs of one chain.
    """
    hashes = {} if hashes is None else hashes
    run_dir = Path(run_dir)
    root = Path(root) if root else run_dir.parent.parent
    errors, units = [], 0
    for item in manifest.get('artifacts') or []:
        if item.get('status') != 'ok' or int(item.get('level') or 0) <= 0:
            continue
        units += 1
        try:
            links = chain_links(root, run_dir, manifest, item['name'])
        except BackupError as error:
            errors.append(error.detail or error.code)
            continue
        for link_dir, _manifest, link in links[:-1]:
            problem = _link_problem(link_dir, item['name'], link, hashes)
            if problem:
                errors.append('%s of run %s: %s' % (item['name'], Path(link_dir).name, problem))
    return {'complete': not errors, 'incremental_artifacts': units, 'errors': errors}


def verify_run(run_dir, *, executor=None, check_chain=True, hashes=None):
    executor = executor or SystemExecutor()
    run_dir = Path(run_dir)
    artifacts, errors = [], []
    try:
        manifest = read_manifest(run_dir)
    except BackupError as error:
        return {'status': 'failed', 'errors': [error.detail or error.code], 'artifacts': []}
    offsite_only = remote_only_artifacts(run_dir)
    for item in manifest.get('artifacts') or []:
        name = item.get('name')
        if not isinstance(name, str) or not ARTIFACT_RE.match(name):
            errors.append('invalid artifact name')
            continue
        path = run_dir / name
        detail, ok = '', True
        if item.get('status') == 'skipped':
            artifacts.append({'name': name, 'status': 'skipped'})
            continue
        if name in offsite_only and not path.exists():
            # Storage "remote": the verified copy is offsite (verify --from remote).
            artifacts.append({'name': name, 'status': 'remote', 'detail': 'stored offsite only'})
            continue
        if not path.is_file():
            ok, detail = False, 'missing'
        elif path.stat().st_size != int(item.get('bytes') or -1):
            ok, detail = False, 'size mismatch'
        elif sha256_file(path) != item.get('sha256'):
            ok, detail = False, 'sha256 mismatch'
        else:
            with tempfile.TemporaryDirectory(prefix='cp-verify-') as temporary:
                target = path
                if item.get('encryption'):
                    try:
                        target = _decrypt_artifact(executor, manifest, item, path, temporary)
                    except BackupError as error:
                        ok, detail = False, error.detail or error.code
                if not ok:
                    pass
                else:
                    result = executor.capture([ZSTD, '-t', str(target)])
                    if result.returncode:
                        ok, detail = False, 'zstd integrity check failed'
                    elif item.get('kind') == 'pg_dump':
                        result = executor.capture_pipeline([ZSTD, '-dc', str(target)], [PG_RESTORE, '-l'])
                        if result.returncode:
                            ok, detail = False, 'pg_restore cannot list archive'
                    elif item.get('kind') == 'tar':
                        result = executor.capture_pipeline([ZSTD, '-dc', str(target)], [TAR, '-tf', '-'])
                        if result.returncode:
                            ok, detail = False, 'tar listing failed'
                    elif item.get('kind') == 'sqlite':
                        extract = Path(temporary) / 'db.sq3'
                        result = executor.decompress(target, extract)
                        if result.returncode:
                            ok, detail = False, 'sqlite extraction failed'
                        else:
                            check = executor.capture([SQLITE3, 'file:%s?mode=ro' % extract, 'PRAGMA integrity_check;'])
                            if not check.stdout.decode().strip().lower().startswith('ok'):
                                ok, detail = False, 'sqlite integrity check failed'
        if not ok:
            errors.append('%s: %s' % (name, detail))
        artifacts.append({'name': name, 'status': 'ok' if ok else 'failed', 'detail': detail})
    result = {'status': 'ok' if not errors else 'failed', 'checked_at': iso(utcnow()),
              'errors': errors, 'artifacts': artifacts}
    if check_chain:
        chain = verify_chain(run_dir, manifest, hashes=hashes)
        result['chain'] = chain
        if not chain['complete']:
            result['errors'] = errors + ['chain: %s' % item for item in chain['errors']]
            result['status'] = 'failed'
    return result


# --------------------------------------------------------------------------- restore

RESTORE_ORDER = {'accounts': -1, 'pg': 0, 'mariadb': 1, 'files': 2}
RESTORE_INTO = ('all', 'host', 'accounts', 'pg', 'mariadb', 'files')


def _restore_selection(manifest, into=None, artifact=None):
    selected = []
    for item in manifest.get('artifacts') or []:
        name = item.get('name')
        if not item.get('status') == 'ok':
            continue
        if artifact and name != artifact:
            continue
        category = 'pg' if item.get('kind') == 'pg_dump' else \
                   'mariadb' if item.get('kind') == 'mariadb' else \
                   'accounts' if item.get('kind') == 'accounts' else 'files'
        if into in (None, 'all', 'host') or into == category:
            selected.append((category, item))
    return sorted(selected, key=lambda pair: RESTORE_ORDER[pair[0]])


def _tar_members(executor, plain):
    """Member names of one decrypted tar.zst (for owner remapping)."""
    result = executor.capture_pipeline([ZSTD, '-dc', str(plain)], [TAR, '-tf', '-'])
    if result.returncode:
        return []
    return result.stdout.decode('utf-8', 'surrogateescape').splitlines()


def _run_accounts(run_dir, manifest, executor, temporary):
    """The run's own accounts artifact, decrypted and parsed (or None)."""
    item = _find_artifact(manifest, ACCOUNTS_ARTIFACT)
    if item is None or item.get('status') != 'ok':
        return None
    holder = Path(temporary) / 'accounts'
    holder.mkdir(mode=0o700, exist_ok=True)
    plain = _decrypt_artifact(executor, manifest, item, Path(run_dir) / item['name'], holder)
    target = holder / 'accounts.json'
    result = executor.decompress(plain, target)
    if result.returncode or not target.is_file():
        raise BackupError('verify_failed', 'accounts artifact cannot be read')
    try:
        return validate_accounts(json.loads(target.read_text(encoding='utf-8')))
    except ValueError:
        raise BackupError('verify_failed', 'accounts artifact is not valid JSON') from None


def _grants_as_replace(source, dest):
    """Grant-table rows of another host replace the local rows of the same key.

    The dump is `--no-create-info`: a fresh host already has root@localhost &
    co., so plain INSERTs stop at the first duplicate key. REPLACE makes the
    restored host take the backed-up accounts (matching the restored
    mariadb-admin.cnf and CloudPanel's db.sq3).
    """
    with open(source, 'rb') as reader, open(dest, 'wb') as writer:
        for line in reader:
            if line.startswith(b'INSERT INTO '):
                line = b'REPLACE INTO ' + line[len(b'INSERT INTO '):]
            writer.write(line)
        writer.write(b'\nFLUSH PRIVILEGES;\n')


def restore(target_root, options=None, *, executor=None, config=None, target=None,
            preverified=None):
    options = dict(options or {})
    executor = executor or SystemExecutor()
    source = options.get('from') or 'local'
    if source in ('remote', 'rclone', 's3'):
        if target is None:
            if config is None:
                raise BackupError('config_invalid', 'remote restore requires backup configuration')
            target = make_target(config.target_config())
        snapshot = options.get('run') or latest_remote_snapshot(target)
        with tempfile.TemporaryDirectory(prefix='cp-restore-remote-') as temporary:
            run_dir = fetch_remote_run(target, snapshot, temporary, executor=executor)
            local_options = dict(options)
            local_options.pop('from', None)
            local_options['run'] = run_dir.name
            result = restore(temporary, local_options, executor=executor, config=config)
        result['source'] = 'remote'
        result['snapshot'] = snapshot
        return result
    run_dir = resolve_run(target_root, options.get('run') or 'latest')
    manifest = read_manifest(run_dir)
    into = options.get('into') or 'all'
    if into not in RESTORE_INTO:
        raise BackupError('invalid_input', 'into must be all, host, accounts, pg, mariadb or files')
    selection = _restore_selection(manifest, into, options.get('artifact'))
    plan = [{'artifact': item['name'], 'bytes': item.get('bytes'),
             'sha256': item.get('sha256')} for _, item in selection]
    apply = bool(options.get('apply'))
    if not selection:
        return {'status': 'failed', 'error': 'no matching artifact', 'plan': plan, 'run': str(run_dir)}
    if apply and options.get('confirm') != str(manifest.get('run_id')):
        raise BackupError('invalid_input', '--confirm must equal the run id')
    verification = None
    if isinstance(preverified, dict) and preverified.get('status') == 'ok':
        # In-process caller (cloudpanel-dr-restore) verified this very run a
        # moment ago; never reachable through the stdin verb.
        verification = preverified
    elif apply or options.get('verify', True):
        verification = verify_run(run_dir, executor=executor)
        if verification['status'] != 'ok':
            return {'status': 'failed', 'error': 'artifact verification failed',
                    'verify': verification, 'plan': plan, 'run': str(run_dir)}
    if not apply:
        return {'status': 'dry-run', 'run': str(run_dir), 'run_id': manifest.get('run_id'),
                'plan': plan, 'verify': verification,
                'confirm_required': str(manifest.get('run_id'))}
    destination = Path(options.get('destination') or '/')
    if options.get('into') in ('files', 'all', 'host'):
        if destination.exists() and any(destination.iterdir()) and not options.get('force'):
            raise BackupError('invalid_input', 'destination is not empty; use force')
    excludes = []
    for pattern in options.get('exclude') or []:
        if not isinstance(pattern, str) or not pattern or pattern.startswith(('-', '/')) \
                or '..' in pattern.split('/') or any(ord(char) < 32 for char in pattern):
            raise BackupError('invalid_input', 'invalid exclude pattern')
        excludes.append('--exclude=' + pattern)
    completed = []
    report = {}
    with tempfile.TemporaryDirectory(prefix='cp-restore-') as temporary:
        maps_cache = {}

        def accounts_data():
            # Read only when needed (account step or a numeric-owner host
            # extraction); an operator file covers runs made before the
            # artifact existed.
            if 'accounts' not in maps_cache:
                data = _run_accounts(run_dir, manifest, executor, temporary)
                if data is None and options.get('accounts_file'):
                    data = load_accounts_file(options['accounts_file'])
                maps_cache['accounts'] = data
            return maps_cache['accounts']

        def owner_maps():
            # Computed after the accounts step so new site users are known.
            if 'maps' not in maps_cache:
                data = accounts_data()
                maps_cache['maps'] = ownership_maps(data) if data else ({}, {})
            return maps_cache['maps']

        def owner_flags(link_manifest):
            if options.get('no_same_owner'):
                return ['--no-same-owner'], False
            if link_manifest.get('tar_owners') == 'names':
                # Name-based mapping by GNU tar itself (falls back to ids).
                return ['--same-owner'], False
            # Numeric-only archive (runs before 2026-12-13): extract the
            # numbers, then map them by name through the accounts table.
            return ['--numeric-owner'], True

        def extract(plain, link_manifest, extra=()):
            flags, numeric = owner_flags(link_manifest)
            argv = [TAR, '-x'] + flags + list(extra) + excludes + ['-C', str(destination)]
            result = executor.pipeline([ZSTD, '-dc', str(plain)], argv)
            if result.returncode:
                return result
            if numeric and (str(destination) == '/' or options.get('remap_owners')) and accounts_data():
                users, groups = owner_maps()
                changed = remap_owners(destination, _tar_members(executor, plain), users, groups)
                report['remapped'] = report.get('remapped', 0) + changed
            return result

        for category, item in selection:
            name = item['name']
            path = _decrypt_artifact(executor, manifest, item, run_dir / name, temporary)
            if category == 'accounts':
                if str(destination) != '/':
                    destination.mkdir(parents=True, exist_ok=True, mode=0o700)
                    result = executor.decompress(path, destination / 'accounts.json')
                    if result.returncode:
                        raise BackupError('verify_failed', 'accounts extraction failed')
                else:
                    report['accounts'] = restore_accounts(accounts_data(), executor=executor)
                    maps_cache.pop('maps', None)
                    if report['accounts']['status'] != 'ok':
                        raise BackupError('verify_failed', 'account restore failed: %s'
                                          % '; '.join(report['accounts']['errors'])[:200])
            elif category == 'pg':
                database = options.get('database') or PG_DATABASE
                if not re.match(r'\A[A-Za-z_][A-Za-z0-9_]{0,62}\Z', database):
                    raise BackupError('invalid_input', 'invalid database name')
                # Peer authentication: only the postgres OS user may connect.
                prefix = [RUNUSER, '-u', 'postgres', '--'] \
                    if os.geteuid() == 0 and Path(RUNUSER).exists() else []
                result = executor.pipeline([ZSTD, '-dc', str(path)],
                                           prefix + [PG_RESTORE, '--clean', '--if-exists', '-d', database])
                if result.returncode:
                    raise BackupError('verify_failed', 'pg_restore failed: %s' % name)
            elif category == 'mariadb':
                database = item.get('source')
                grants = name.startswith('mariadb-grants')
                if grants:
                    database = 'mysql'
                if not IDENT_RE.match(database or ''):
                    raise BackupError('invalid_input', 'invalid MariaDB database name')
                cnf = _copy_cnf(options.get('cnf') or '/etc/cloudpanel-control/mariadb-admin.cnf')
                try:
                    client = [MARIADB] + (['--defaults-file=' + str(cnf)] if cnf else [])
                    if grants:
                        plain_sql = Path(temporary) / 'grants.sql'
                        replaced = Path(temporary) / 'grants-replace.sql'
                        result = executor.decompress(path, plain_sql)
                        if result.returncode:
                            raise BackupError('verify_failed', 'mariadb import failed: %s' % name)
                        _grants_as_replace(plain_sql, replaced)
                        result = executor.pipeline(['cat', str(replaced)], client + [database])
                    else:
                        # Per-database dumps carry no CREATE DATABASE.
                        executor.capture(client + ['-e', 'CREATE DATABASE IF NOT EXISTS `%s`' % database])
                        result = executor.pipeline([ZSTD, '-dc', str(path)], client + [database])
                    if result.returncode:
                        raise BackupError('verify_failed', 'mariadb import failed: %s' % name)
                finally:
                    if cnf:
                        cnf.unlink(missing_ok=True)
            elif item.get('kind') == 'sqlite':
                if into == 'host':
                    # Host restore: put the database where it was taken from,
                    # keeping the local owner; stale WAL/SHM would corrupt it.
                    relative = normalize_member(str(item.get('source') or ''))
                    final = destination / relative
                    final.parent.mkdir(parents=True, exist_ok=True)
                    staged = final.with_name('.' + final.name + '.restore')
                    result = executor.decompress(path, staged)
                    if result.returncode:
                        raise BackupError('verify_failed', 'sqlite extraction failed: %s' % name)
                    if final.exists():
                        info = final.stat()
                        os.chown(staged, info.st_uid, info.st_gid)
                        os.chmod(staged, stat.S_IMODE(info.st_mode))
                    for suffix in ('-wal', '-shm'):
                        Path(str(final) + suffix).unlink(missing_ok=True)
                    os.replace(staged, final)
                else:
                    destination.mkdir(parents=True, exist_ok=True, mode=0o700)
                    result = executor.decompress(path, destination / name.removesuffix('.zst'))
                    if result.returncode:
                        raise BackupError('verify_failed', 'sqlite extraction failed: %s' % name)
            else:
                destination.mkdir(parents=True, exist_ok=True, mode=0o700)
                if int(item.get('level') or 0) > 0:
                    # Incremental: full archive, then every incremental up to
                    # this run, in order; --listed-incremental=/dev/null makes
                    # GNU tar apply the recorded deletions and renames.
                    links = chain_links(Path(target_root), run_dir, manifest, name)
                    for link_dir, link_manifest, link_item in links:
                        if link_dir == run_dir:
                            plain = path
                        else:
                            check = verify_artifacts(link_dir, link_manifest, [name], executor=executor)
                            if check['status'] != 'ok':
                                raise BackupError('verify_failed', '; '.join(check['errors']))
                            holder = Path(temporary) / ('chain-' + link_dir.name)
                            holder.mkdir(mode=0o700, exist_ok=True)
                            plain = _decrypt_artifact(executor, link_manifest, link_item,
                                                      link_dir / name, holder)
                        result = extract(plain, link_manifest, ['--listed-incremental=/dev/null'])
                        if result.returncode:
                            raise BackupError('verify_failed', 'tar extraction failed: %s (%s)'
                                              % (name, link_dir.name))
                        if plain != path:
                            Path(plain).unlink(missing_ok=True)
                else:
                    result = extract(path, manifest)
                    if result.returncode:
                        raise BackupError('verify_failed', 'tar extraction failed: %s' % name)
            completed.append(name)
    payload = {'status': 'restored', 'run': str(run_dir), 'artifacts': completed}
    payload.update(report)
    return payload


# --------------------------------------------------------------------------- granular restore

def _host_config(options=None):
    """Load the reviewed host config when a verb did not receive one.

    The API never passes a config path over the sudo boundary. Falling back to
    the installed, root-owned file is what keeps a non-default backup root
    usable for restore/download without letting the caller choose a path.
    """
    # Never accept a config path from stdin: controlapi can create files in
    # its own directories, and a root helper must not be steered to them. The
    # installed root-owned file (or the compiled default) is authoritative.
    if Path(CONFIG_DEFAULT).is_file():
        return load_config(None)
    return None


def _scrub_result(value):
    """Bound and strip a helper result before it reaches a job row or the API."""
    if isinstance(value, dict):
        return {str(key)[:64]: _scrub_result(item) for key, item in list(value.items())[:64]}
    if isinstance(value, (list, tuple)):
        return [_scrub_result(item) for item in value[:200]]
    if isinstance(value, str):
        return scrub(value)[:300]
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return scrub(str(value))


def _write_restore_state(payload):
    """Best-effort root-only maintenance marker for crash inspection."""
    site_id = str(payload.get('site_id') or '')
    if not SITE_ID_RE.match(site_id):
        return
    try:
        base = _ensure_private_dir(RESTORE_SPOOL / 'state')
        temporary = base / (site_id + '.tmp-' + uuid.uuid4().hex)
        data = {key: payload.get(key) for key in
                ('status', 'phase', 'phases', 'site_id', 'run_id', 'snapshot',
                 'scope', 'error', 'rollback', 'safety', 'path', 'database')}
        _write_json(temporary, data)
        os.replace(temporary, base / (site_id + '.json'))
    except (OSError, BackupError):
        return


def _phase(state, job_id, payload, name, status='ok', detail=''):
    entry = {'name': name, 'status': status, 'at': iso(utcnow())}
    if detail:
        entry['detail'] = scrub(detail)
    payload.setdefault('phases', []).append(entry)
    payload['phase'] = name
    if status == 'failed':
        payload['status'] = 'failed'
    else:
        payload.setdefault('status', 'running')
    _write_restore_state(payload)
    if job_id:
        try:
            state.update_job(job_id, _scrub_result(payload),
                             'running' if status != 'failed' else 'failed')
        except Exception:
            pass


def _find_artifact(manifest, name):
    for item in manifest.get('artifacts') or []:
        if item.get('name') == name and item.get('status') == 'ok':
            return item
    return None


def _restore_space_guard(path, minimum=256 * 1024 * 1024):
    try:
        free = shutil.disk_usage(str(path)).free
    except OSError:
        return
    if free < minimum:
        raise BackupError('insufficient_space',
                          'not enough free space for restore staging and rollback')


def _tree_bytes(path, limit_entries=2_000_000):
    """Apparent size of a tree without following symlinks (best effort)."""
    total, seen = 0, 0
    try:
        info = os.lstat(path)
    except OSError:
        return 0
    if not stat.S_ISDIR(info.st_mode):
        return info.st_size if stat.S_ISREG(info.st_mode) else 0
    for base, dirs, names in os.walk(path, followlinks=False):
        for name in names:
            seen += 1
            if seen > limit_entries:
                return total
            try:
                item = os.lstat(os.path.join(base, name))
            except OSError:
                continue
            if stat.S_ISREG(item.st_mode):
                total += item.st_size
    return total


def _restore_quota_guard(executor, state, site_id, incoming_bytes, replaced_bytes=0):
    """Refuse a restore that would push the subscription's disk pool past its
    kernel hard limit (plan * 1.05). Root bypasses project quotas, so without
    this pre-check a restore silently overshoots. Inactive quota, a missing
    helper or a site without a subscription skip the check."""
    getter = getattr(state, 'site_quota', None)
    if getter is None:
        return
    try:
        info = getter(site_id)
    except Exception:
        return
    if not info or not info.get('project') or not info.get('max_disk_mb'):
        return
    if not Path(QUOTA_HELPER).exists():
        return
    result = executor.capture([QUOTA_HELPER, 'report'], stdin=b'{}', timeout=60)
    if result.returncode:
        return
    try:
        report = json.loads(result.stdout.decode('utf-8', 'replace'))
    except ValueError:
        return
    if not isinstance(report, dict) or not report.get('active'):
        return
    entry = (report.get('projects') or {}).get(str(info['project'])) or {}
    used = int(entry.get('used_bytes') or 0)
    hard = ((int(info['max_disk_mb']) * 105 + 99) // 100) * 1048576
    if used - int(replaced_bytes) + int(incoming_bytes) > hard:
        raise BackupError(
            'insufficient_space',
            'restore would exceed the subscription disk quota '
            '(used %d MiB, restoring %d MiB, limit %d MiB)'
            % (used // 1048576, int(incoming_bytes) // 1048576, hard // 1048576))


def _cleanup_restore_temp(max_age=86400):
    """Remove stale plaintext/temp trees left by a crashed restore."""
    cutoff = time.time() - max_age
    for root in (RESTORE_SPOOL / 'tmp', RESTORE_SPOOL / 'staging'):
        try:
            entries = list(os.scandir(root))
        except OSError:
            continue
        for entry in entries:
            try:
                info = entry.stat(follow_symlinks=False)
            except OSError:
                continue
            if info.st_mtime >= cutoff or entry.is_symlink():
                continue
            try:
                if entry.is_dir(follow_symlinks=False):
                    shutil.rmtree(entry.path, ignore_errors=True)
                else:
                    os.unlink(entry.path)
            except OSError:
                continue


def _restore_temporary(prefix):
    """Temp dir on the restore spool when root, otherwise the system default."""
    try:
        root = _ensure_private_dir(RESTORE_SPOOL / 'tmp')
        _cleanup_restore_temp()
        return tempfile.TemporaryDirectory(prefix=prefix, dir=str(root))
    except (OSError, BackupError):
        return tempfile.TemporaryDirectory(prefix=prefix)


def verify_artifacts(run_dir, manifest, names, *, executor=None):
    """Verify only the selected artifacts (hash, decrypt, zstd, optional list).

    A per-site restore must not pay for decrypting every unrelated database
    dump, but it must still fail closed if the selected archive is corrupt.
    """
    executor = executor or SystemExecutor()
    run_dir = Path(run_dir)
    errors = []
    for name in names:
        item = _find_artifact(manifest, name)
        if item is None:
            errors.append('%s: missing from manifest' % name)
            continue
        path = run_dir / name
        if not path.is_file():
            errors.append('%s: missing' % name)
            continue
        if path.stat().st_size != int(item.get('bytes') or -1):
            errors.append('%s: size mismatch' % name)
            continue
        if sha256_file(path) != item.get('sha256'):
            errors.append('%s: sha256 mismatch' % name)
            continue
        with _restore_temporary('cp-restore-verify-') as temporary:
            try:
                target = _decrypt_artifact(executor, manifest, item, path, temporary)
            except BackupError as error:
                errors.append('%s: %s' % (name, error.detail or error.code))
                continue
            result = executor.capture([ZSTD, '-t', str(target)])
            if result.returncode:
                errors.append('%s: zstd integrity check failed' % name)
                continue
            if item.get('kind') == 'tar':
                result = executor.capture_pipeline([ZSTD, '-dc', str(target)], [TAR, '-tf', '-'])
                if result.returncode:
                    errors.append('%s: tar listing failed' % name)
    return {'status': 'ok' if not errors else 'failed', 'errors': errors}


def _cnf_path(options, config):
    # The caller may not choose a credentials file: only the reviewed config
    # or the compiled default path is used.
    path = (config.raw.get('mariadb_cnf') if config else None) \
        or '/etc/cloudpanel-control/mariadb-admin.cnf'
    cnf = _copy_cnf(path)
    if cnf is None:
        raise BackupError('config_invalid', 'MariaDB credentials are unavailable')
    return cnf


def _ensure_private_dir(path, mode=0o700):
    """Create or validate a root-controlled spool directory (no symlinks)."""
    path = Path(path)
    try:
        info = path.lstat()
    except FileNotFoundError:
        path.mkdir(parents=True, exist_ok=True, mode=mode)
        info = path.lstat()
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise BackupError('config_invalid', 'spool path is not a trusted directory')
    if info.st_uid not in (0, os.geteuid()):
        raise BackupError('config_invalid', 'spool directory has an untrusted owner')
    return path


def _write_json(path, payload):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w') as stream:
        json.dump(payload, stream, indent=2, sort_keys=True)
        stream.write('\n')
        stream.flush()
        os.fsync(stream.fileno())


def _prune_safety(safety_root, site_id, keep=RESTORE_SAFETY_KEEP):
    base = Path(safety_root) / site_id
    try:
        entries = [entry for entry in base.iterdir() if entry.is_dir() and not entry.is_symlink()]
    except OSError:
        return
    entries.sort(key=lambda item: item.name, reverse=True)
    for old in entries[keep:]:
        if not re.fullmatch(r'\d{8}T\d{6}Z-[0-9a-f]{8}', old.name):
            continue
        try:
            shutil.rmtree(old)
        except OSError:
            continue


def create_safety_backup(site, roots, databases, *, jail=Path('/'), safety_root=None,
                         executor=None, cnf=None):
    """Write a root-only, restorable snapshot of what the restore will replace."""
    executor = executor or SystemExecutor()
    identifier = str(site.get('id') or '')
    if not SITE_ID_RE.match(identifier):
        raise BackupError('invalid_input', 'invalid site id')
    safety_parent = _ensure_private_dir(Path(safety_root or (RESTORE_SPOOL / 'safety')))
    _restore_space_guard(safety_parent)
    base = safety_parent / identifier
    base.mkdir(parents=True, exist_ok=True, mode=0o700)
    stamp_value = stamp(utcnow()) + '-' + uuid.uuid4().hex[:8]
    target = base / stamp_value
    target.mkdir(mode=0o700)
    files = []
    jail = Path(jail)
    for index, root in enumerate(roots):
        source = jail / root
        try:
            source.lstat()
        except OSError:
            continue
        dest = target / ('files-%02d.tar.zst' % index)
        _zstd_write(executor, [TAR, '-C', str(jail), '--numeric-owner', '-cf', '-', root], dest)
        if not dest.is_file() or dest.stat().st_size == 0:
            raise BackupError('restore_failed', 'pre-restore file snapshot failed')
        files.append(root)
    dbs = []
    for database in databases:
        if not IDENT_RE.match(str(database)):
            continue
        dest = target / ('db-%s.sql.zst' % database)
        _zstd_write(executor, [MARIADB_DUMP, '--defaults-file=' + str(cnf),
                               '--single-transaction', '--quick', '--routines',
                               '--events', '--triggers', '--databases', database], dest)
        if not dest.is_file() or dest.stat().st_size == 0:
            raise BackupError('restore_failed', 'pre-restore database snapshot failed')
        dbs.append(database)
    if not files and not dbs:
        raise BackupError('restore_failed', 'nothing to snapshot before restore')
    _write_json(target / 'safety.json', {
        'site_id': identifier, 'domain': site.get('domain'), 'at': iso(utcnow()),
        'files': files, 'databases': dbs,
    })
    _prune_safety(base.parent, identifier)
    return target


def _owner_for_site(site, root):
    identifier = str(site.get('id') or '')
    user = site_user(identifier) if UUID_RE.match(identifier) else {
        'php-demo': 'demophp', 'node-demo': 'demonode'}.get(identifier)
    if not user or not root.startswith('home/' + user + '/'):
        return None
    try:
        account = pwd.getpwnam(user)
    except KeyError:
        return None
    return account.pw_uid, account.pw_gid


def _chown_tree(path, owner):
    if owner is None:
        return
    uid, gid = owner
    path = Path(path)
    if not path.exists() and not path.is_symlink():
        return
    try:
        os.lchown(path, uid, gid)
    except OSError:
        return
    if path.is_dir() and not path.is_symlink():
        for dirpath, dirnames, filenames in os.walk(path, topdown=True, followlinks=False):
            for name in dirnames + filenames:
                child = Path(dirpath) / name
                try:
                    os.lchown(child, uid, gid)
                except OSError:
                    continue


def _swap_root(staged, dest, backup_root):
    staged, dest, backup_root = Path(staged), Path(dest), Path(backup_root)
    if not staged.exists() and not staged.is_symlink():
        raise BackupError('restore_failed', 'staged root is missing')
    if not dest.parent.is_dir():
        raise BackupError('restore_failed', 'destination parent is missing')
    # The rollback copy must live on the destination filesystem: a cross-mount
    # rename(2) cannot be undone atomically. The durable pre-restore tar lives
    # in the safety directory; this adjacent copy only bridges the swap.
    backup = dest.parent / ('.cp-pre-restore-' + uuid.uuid4().hex)
    had_old = dest.exists() or dest.is_symlink()
    if had_old:
        os.rename(dest, backup)
    try:
        _move_into_place(staged, dest)
    except BaseException:
        # A partially copied destination must never hide the old tree. Remove
        # whatever landed, then put the adjacent backup back in place.
        try:
            if dest.is_dir() and not dest.is_symlink():
                shutil.rmtree(dest)
            elif dest.exists() or dest.is_symlink():
                dest.unlink()
        except OSError:
            pass
        if had_old:
            try:
                os.rename(backup, dest)
            except OSError:
                pass
        raise
    return {'dest': dest, 'backup': backup if had_old else None, 'had_old': had_old}


def _fsync_tree(path):
    """Flush a copied tree before it is renamed into place (best effort)."""
    path = Path(path)
    targets = []
    if path.is_symlink():
        return
    if path.is_dir():
        for base, dirs, names in os.walk(path, followlinks=False):
            targets.extend(os.path.join(base, name) for name in names)
            targets.append(base)
    else:
        targets.append(str(path))
    for target in targets:
        try:
            fd = os.open(target, os.O_RDONLY | os.O_NOFOLLOW)
        except OSError:
            continue
        try:
            os.fsync(fd)
        except OSError:
            pass
        finally:
            os.close(fd)


def _move_into_place(staged, dest):
    """Rename a staged tree/file; fall back to a same-filesystem copy.

    The spool may live on a different mount than /home or /opt, and rename(2)
    cannot cross filesystems. The copy is written next to the destination and
    then renamed, so the final step stays atomic.
    """
    try:
        os.rename(staged, dest)
        return
    except OSError as error:
        if error.errno != errno.EXDEV:
            raise
    # EXDEV also happens inside one filesystem: with ext4 project quotas a
    # rename between trees with different project ids (staging has none, the
    # site tree carries the subscription's) is refused. The copy inherits the
    # destination's project id and is accounted to the pool.
    temporary = Path(dest).parent / ('.cp-restore-' + uuid.uuid4().hex)
    try:
        if Path(staged).is_dir() and not Path(staged).is_symlink():
            shutil.copytree(staged, temporary, symlinks=True)
        else:
            shutil.copy2(staged, temporary, follow_symlinks=False)
        _fsync_tree(temporary)
    except BaseException:
        try:
            if temporary.is_dir() and not temporary.is_symlink():
                shutil.rmtree(temporary, ignore_errors=True)
            else:
                temporary.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    os.rename(temporary, dest)
    if Path(staged).is_dir() and not Path(staged).is_symlink():
        shutil.rmtree(staged, ignore_errors=True)
    else:
        Path(staged).unlink(missing_ok=True)


def _discard_swaps(swaps):
    for swap in swaps or []:
        backup = swap.get('backup')
        if backup is None:
            continue
        try:
            if Path(backup).is_dir() and not Path(backup).is_symlink():
                shutil.rmtree(backup, ignore_errors=True)
            else:
                Path(backup).unlink(missing_ok=True)
        except OSError:
            continue


def _rollback_swaps(swaps):
    errors = []
    for swap in reversed(swaps or []):
        dest, backup = swap['dest'], swap['backup']
        try:
            if dest.is_dir() and not dest.is_symlink():
                shutil.rmtree(dest)
            elif dest.exists() or dest.is_symlink():
                dest.unlink()
        except OSError as error:
            errors.append('remove new root: %s' % error.strerror)
        if swap['had_old'] and backup is not None:
            try:
                os.rename(backup, dest)
            except OSError as error:
                errors.append('restore old root: %s' % error.strerror)
    return errors


def _database_exists(executor, cnf, database):
    result = executor.capture([MARIADB, '--defaults-file=' + str(cnf), '-N', '-B', '-e',
                               "SELECT SCHEMA_NAME FROM information_schema.SCHEMATA "
                               "WHERE SCHEMA_NAME='%s'" % database])
    return result.returncode == 0 and result.stdout.decode('utf-8', 'replace').strip() == database


def _dump_database(executor, cnf, database, dest):
    _zstd_write(executor, [MARIADB_DUMP, '--defaults-file=' + str(cnf),
                           '--single-transaction', '--quick', '--routines',
                           '--events', '--triggers', '--databases', database], dest)
    if not Path(dest).is_file() or Path(dest).stat().st_size == 0:
        raise BackupError('restore_failed', 'database pre-dump failed: %s' % database)


def _import_database(executor, cnf, database, archive):
    result = executor.pipeline([ZSTD, '-dc', str(archive)],
                               [MARIADB, '--defaults-file=' + str(cnf), database])
    if result.returncode:
        raise BackupError('restore_failed', 'database import failed: %s' % database)


def _drop_database(executor, cnf, database):
    if not IDENT_RE.match(str(database)):
        raise BackupError('invalid_input', 'invalid database name')
    result = executor.capture([MARIADB, '--defaults-file=' + str(cnf), '-e',
                               'DROP DATABASE IF EXISTS `%s`' % database])
    if result.returncode:
        raise BackupError('rollback_failed', 'could not drop the new database')


def _rollback_databases(executor, cnf, completed):
    errors = []
    for entry in reversed(completed or []):
        database = entry['name']
        try:
            if entry.get('pre_dump'):
                _import_database(executor, cnf, database, entry['pre_dump'])
            else:
                _drop_database(executor, cnf, database)
        except BackupError as error:
            errors.append('%s: %s' % (database, error.detail or error.code))
    return errors


def _select_database_artifacts(manifest, site_databases, requested=None):
    artifacts = {}
    for item in manifest.get('artifacts') or []:
        if item.get('kind') != 'mariadb' or item.get('status') != 'ok':
            continue
        source = item.get('source')
        if isinstance(source, str) and IDENT_RE.match(source):
            artifacts[source] = item
    live = [name for name in site_databases if name in artifacts]
    if requested is not None:
        if requested not in site_databases:
            raise BackupError('invalid_input', 'database does not belong to this site')
        if requested not in artifacts:
            raise BackupError('not_found', 'this run has no dump for the database')
        return [requested], artifacts
    return live, artifacts


def _restore_databases(manifest, run_dir, site_databases, requested, *, cnf, executor,
                       safety_dir, state, job_id, payload):
    selected, artifacts = _select_database_artifacts(manifest, site_databases, requested)
    completed = []
    Path(safety_dir).mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        for database in selected:
            item = artifacts[database]
            _phase(state, job_id, payload, 'db:%s:pre-dump' % database)
            exists = _database_exists(executor, cnf, database)
            pre_dump = None
            if exists:
                pre_dump = Path(safety_dir) / ('pre-import-%s.sql.zst' % database)
                _dump_database(executor, cnf, database, pre_dump)
            # Register the rollback anchor before touching the database, so a
            # partially applied import is still reversible.
            completed.append({'name': database, 'pre_dump': pre_dump, 'existed': exists})
            with _restore_temporary('cp-db-restore-') as temporary:
                plain = _decrypt_artifact(executor, manifest, item, Path(run_dir) / item['name'], temporary)
                _phase(state, job_id, payload, 'db:%s:import' % database)
                _import_database(executor, cnf, database, plain)
            _phase(state, job_id, payload, 'db:%s:ok' % database)
    except Exception:
        errors = _rollback_databases(executor, cnf, completed)
        if errors:
            raise BackupError('rollback_failed', '; '.join(errors)) from None
        raise
    return completed


def _site_health(site, roots, *, jail=Path('/'), executor=None, cnf=None, databases=()):
    executor = executor or SystemExecutor()
    jail = Path(jail)
    checks, warnings = [], []
    present = 0
    for root in roots:
        path = jail / root
        if path.exists() or path.is_symlink():
            present += 1
            checks.append({'root': root, 'state': 'present'})
        else:
            checks.append({'root': root, 'state': 'missing'})
    if roots and present == 0:
        return {'ok': False, 'checks': checks, 'warnings': ['no site root was restored']}
    docroots = [root for root in roots if '/htdocs' in root]
    if docroots and not all((jail / root).is_dir() for root in docroots):
        warnings.append('docroot is missing from this run')
    for database in databases:
        if not _database_exists(executor, cnf, database):
            return {'ok': False, 'checks': checks + [{'database': database, 'state': 'missing'}],
                    'warnings': warnings}
        checks.append({'database': database, 'state': 'present'})
    return {'ok': True, 'checks': checks, 'warnings': warnings}


def is_site_archive(name):
    return name == 'sites.tar.zst' or (isinstance(name, str) and name.endswith('.tar.zst')
                                       and (name.startswith('site-') or name.startswith('sites-')))


def site_files_artifact(manifest, site):
    """Name of the archive holding the site's files in this run (old or new layout)."""
    if _find_artifact(manifest, 'sites.tar.zst'):
        return 'sites.tar.zst'
    name = site_unit_artifact(site)
    if name and _find_artifact(manifest, name):
        return name
    roots = site_file_roots(site)
    tree = ((manifest.get('trees') or {}).get('sites-other.tar.zst') or {}).get('files') or []
    if roots and _find_artifact(manifest, 'sites-other.tar.zst') and any(
            isinstance(entry, dict) and member_within(str(entry.get('path') or '').rstrip('/'), roots)
            for entry in tree):
        return 'sites-other.tar.zst'
    return None


def ensure_local_artifacts(links, name, config=None, target=None):
    """Storage "remote" runs keep only manifests locally: fetch what a restore needs."""
    missing = [(run_dir, item) for run_dir, _manifest, item in links
               if not (Path(run_dir) / name).is_file()]
    if not missing:
        return 0
    if config is None or not config.is_remote:
        raise BackupError('not_found', '%s of run %s is not stored on this server'
                          % (name, Path(missing[0][0]).name))
    target = target or make_target(config.target_config())
    for run_dir, item in missing:
        destination = Path(run_dir) / name
        try:
            target.get(remote_run_key(Path(run_dir).name, name), destination,
                       sha256=item.get('sha256'))
        except TargetError as error:
            raise BackupError('remote_unavailable', scrub(error.detail or error.code)) from None
        os.chmod(destination, 0o600)
    return len(missing)


def prepare_chain(root, run_dir, manifest, name, temporary, *, executor, config=None, target=None):
    """Verify every archive of the chain and return plaintext paths, oldest first."""
    links = chain_links(root, run_dir, manifest, name)
    ensure_local_artifacts(links, name, config, target)
    plains = []
    for link_dir, link_manifest, item in links:
        check = verify_artifacts(link_dir, link_manifest, [name], executor=executor)
        if check['status'] != 'ok':
            raise BackupError('verify_failed', '; '.join(check['errors']) or 'verification failed')
        holder = Path(temporary) / ('chain-' + Path(link_dir).name)
        holder.mkdir(mode=0o700, exist_ok=True)
        plains.append(_decrypt_artifact(executor, link_manifest, item, Path(link_dir) / name, holder))
    return plains, links


def _resolve_restore_run(options, state, root, site_id):
    snapshot = str(options.get('snapshot') or '')
    if not snapshot and options.get('run_id'):
        value = str(options.get('run_id'))
        snapshot = value if SNAPSHOT_RE.match(value) else state.snapshot_for(value)
    if not snapshot and options.get('run'):
        snapshot = str(options.get('run'))
    if not snapshot:
        raise BackupError('not_found', 'backup run not found')
    return resolve_run(root, snapshot)


RELEASE_ACTIVE_DETAIL = ('site runs a deployed release; restored files would not reach the '
                         'running application')
PHP_RELEASE_WARNING = ('Site yayınlanmış bir sürümden çalışıyor: geri yüklenen belge kökü '
                       'dosyaları yayında kullanılmaz (storage klasörü kullanılır). Uygulama '
                       'dosyaları için Dağıtım bölümünden önceki sürüme dönün.')


def active_release(site, jail=Path('/')):
    """Id of the deployed release a site runs from, or None.

    release_helper keeps it in the root-owned state.json. Releases are sealed
    (their hashes are checked on rollback) and bound to the container or vhost
    by path, so a file restore must never write into them.
    """
    identifier = str(site.get('id') or '')
    if not UUID_RE.match(identifier):
        return None
    base = Path(jail) / 'opt/cloudpanel-releases' / identifier
    try:
        fd = os.open(base / 'state.json', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, 'rb') as stream:
            active = json.loads(stream.read(16 * 1024 * 1024)).get('active')
    except (OSError, ValueError, AttributeError):
        return None
    if not isinstance(active, str) or not UUID_RE.match(active) or not _real_dir(base / active):
        return None
    return active


def restore_site(options=None, *, config=None, executor=None, state=None, jail=None,
                 root=None, spool=None, safety_root=None):
    """Per-site files + database restore with pre-restore snapshot and rollback."""
    options = dict(options or {})
    executor = executor or SystemExecutor()
    state = state if state is not None else PgState(executor)
    jail = Path(jail or '/')
    root = Path(root or (config.root if config else '/var/backups/cloudpanel'))
    spool = Path(spool or RESTORE_SPOOL)
    job_id = str(options.get('job_id') or '')
    payload = {'status': 'running', 'site_id': str(options.get('site_id') or ''),
               'run_id': str(options.get('run_id') or ''), 'phases': []}
    site = None
    swaps = []
    db_completed = []
    cnf = None
    staging = None
    try:
        site_id = str(options.get('site_id') or '')
        if not SITE_ID_RE.match(site_id):
            raise BackupError('invalid_input', 'invalid site id')
        site = state.site(site_id)
        do_files = bool(options.get('files'))
        do_db = bool(options.get('db'))
        if not do_files and not do_db:
            raise BackupError('invalid_input', 'select files, db or both')
        if options.get('confirm') != site.get('domain'):
            raise BackupError('invalid_input', 'confirmation must match the site domain')
        roots = site_file_roots(site) if do_files else []
        if do_files and not roots:
            raise BackupError('no_site_files', 'this site has no restorable file roots')
        released = active_release(site, jail) if do_files else None
        site_databases = state.site_databases(site_id) if do_db else []
        payload['scope'] = ('files+db' if do_files and do_db else
                            'files' if do_files else 'db')
        _phase(state, job_id, payload, 'verify')
        run_dir = _resolve_restore_run(options, state, root, site_id)
        manifest = read_manifest(run_dir)
        names = []
        file_name = None
        if do_files:
            file_name = site_files_artifact(manifest, site)
            if file_name is None:
                raise BackupError('no_site_files', 'this run does not contain files for the site')
            # The whole chain (full + incrementals up to this run) must exist.
            chain_links(root, run_dir, manifest, file_name)
        db_requested = options.get('database')
        selected_databases = []
        artifacts = {}
        if do_db:
            selected_databases, artifacts = _select_database_artifacts(
                manifest, site_databases, db_requested)
            names.extend(artifacts[database]['name'] for database in selected_databases)
        if names:
            verification = verify_artifacts(run_dir, manifest, sorted(set(names)), executor=executor)
            if verification['status'] != 'ok':
                raise BackupError('verify_failed', '; '.join(verification['errors']) or 'verification failed')
        _phase(state, job_id, payload, 'verify:ok')

        existing_roots = [name for name in roots if (jail / name).exists()]
        _phase(state, job_id, payload, 'safety')
        # File safety is a tar snapshot; database safety is the pre-import dump
        # written immediately before each import (so it is never stale).
        if existing_roots:
            create_safety_backup(site, existing_roots, [], jail=jail,
                                 safety_root=safety_root, executor=executor)
            payload['safety'] = {'created': True, 'files': len(existing_roots),
                                 'databases': 'pre-import' if selected_databases else 0}
        else:
            payload['safety'] = {'created': bool(selected_databases),
                                 'databases': 'pre-import' if selected_databases else 0}
        _phase(state, job_id, payload, 'safety:ok')

        if do_files:
            _phase(state, job_id, payload, 'files')
            spool = _ensure_private_dir(spool)
            _restore_space_guard(spool)
            staging = spool / 'staging' / (site_id + '-' + uuid.uuid4().hex)
            staging.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            with _restore_temporary('cp-site-restore-') as temporary:
                plains, links = prepare_chain(root, run_dir, manifest, file_name, temporary,
                                              executor=executor, config=config)
                stats = extract_chain_members(plains, roots, staging, executor=executor)
            payload['files'] = {'files': stats['files'], 'bytes': stats['bytes'],
                                'symlinks': stats['symlinks'], 'archives': len(plains),
                                'artifact': file_name}
            staged = [root for root in roots if (staging / root).exists()]
            if not staged:
                raise BackupError('no_site_files', 'this run does not contain files for the site')
            _restore_quota_guard(executor, state, site_id, stats['bytes'],
                                 sum(_tree_bytes(jail / name) for name in staged))
            backup_root = (Path(safety_root or (RESTORE_SPOOL / 'safety')) /
                           site_id / 'swapped' / uuid.uuid4().hex[:8])
            for root_name in staged:
                dest = jail / root_name
                swap = _swap_root(staging / root_name, dest, backup_root / root_name.replace('/', '_'))
                swaps.append(swap)
                _chown_tree(dest, _owner_for_site(site, root_name))
            _prune_deferred_staging(staging)
            staging = None
            _phase(state, job_id, payload, 'files:ok')

        if do_db and selected_databases:
            if cnf is None:
                cnf = _cnf_path(options, config)
            _phase(state, job_id, payload, 'db')
            db_completed = _restore_databases(
                manifest, run_dir, site_databases, db_requested, cnf=cnf,
                executor=executor, safety_dir=Path(safety_root or (RESTORE_SPOOL / 'safety')) /
                site_id / 'pre-import', state=state, job_id=job_id, payload=payload)
            payload['databases'] = [{'name': item['name'], 'pre_dump': item['existed']}
                                    for item in db_completed]
            _phase(state, job_id, payload, 'db:ok')

        _phase(state, job_id, payload, 'health')
        health = _site_health(site, roots if do_files else [], jail=jail,
                              executor=executor, cnf=cnf,
                              databases=[item['name'] for item in db_completed])
        if released:
            health['warnings'] = list(health.get('warnings') or []) + [PHP_RELEASE_WARNING]
        payload['health'] = health
        if not health['ok']:
            raise BackupError('health_failed', 'post-restore health check failed')
        _phase(state, job_id, payload, 'health:ok')
        _discard_swaps(swaps)
        payload['status'] = 'restored'
        payload['run_id'] = str(manifest.get('run_id') or options.get('run_id') or '')
        payload['snapshot'] = run_dir.name
        _write_restore_state(payload)
        if cnf:
            cnf.unlink(missing_ok=True)
        if job_id:
            try:
                state.update_job(job_id, _scrub_result(payload), 'succeeded')
            except Exception:
                pass
        return payload
    except Exception as error:
        code = error.code if isinstance(error, BackupError) else 'restore_failed'
        if code == 'dump_failed':
            code = 'restore_failed'
        detail = error.detail if isinstance(error, BackupError) else error.__class__.__name__
        _phase(state, job_id, payload, 'rollback', status='failed', detail=code)
        rollback_errors = []
        if db_completed:
            rollback_errors.extend(_rollback_databases(executor, cnf, db_completed))
        if swaps:
            rollback_errors.extend(_rollback_swaps(swaps))
        if staging is not None:
            shutil.rmtree(staging, ignore_errors=True)
        payload['status'] = 'failed'
        payload['error'] = code
        payload['detail'] = scrub(detail)
        payload['rollback'] = {'ok': not rollback_errors, 'errors': rollback_errors[:20]}
        if rollback_errors:
            payload['error'] = 'rollback_failed'
        if cnf:
            cnf.unlink(missing_ok=True)
        if job_id:
            try:
                state.update_job(job_id, _scrub_result(payload), 'failed')
            except Exception:
                pass
        return payload


def _prune_deferred_staging(staging):
    try:
        shutil.rmtree(staging, ignore_errors=True)
    except OSError:
        pass


def restore_file(options=None, *, config=None, executor=None, state=None, jail=None,
                 root=None, spool=None, safety_root=None):
    """Restore exactly one file or directory from the site's archive (chain)."""
    options = dict(options or {})
    executor = executor or SystemExecutor()
    state = state if state is not None else PgState(executor)
    jail = Path(jail or '/')
    root = Path(root or (config.root if config else '/var/backups/cloudpanel'))
    spool = Path(spool or RESTORE_SPOOL)
    job_id = str(options.get('job_id') or '')
    payload = {'status': 'running', 'site_id': str(options.get('site_id') or ''),
               'scope': 'file', 'path': str(options.get('path') or ''), 'phases': []}
    site = None
    swaps = []
    staging = None
    try:
        site_id = str(options.get('site_id') or '')
        if not SITE_ID_RE.match(site_id):
            raise BackupError('invalid_input', 'invalid site id')
        site = state.site(site_id)
        if options.get('confirm') != site.get('domain'):
            raise BackupError('invalid_input', 'confirmation must match the site domain')
        path = safe_relative_path(options.get('path'))
        roots = site_file_roots(site)
        if not roots:
            raise BackupError('no_site_files', 'this site has no restorable file roots')
        live_roots = roots
        if active_release(site, jail):
            # A deployed PHP site serves the sealed release; of the restorable
            # roots only storage/ is still used by the running application.
            live_roots = [name for name in roots if name.endswith('/storage')]
        _phase(state, job_id, payload, 'verify')
        run_dir = _resolve_restore_run(options, state, root, site_id)
        manifest = read_manifest(run_dir)
        file_name = site_files_artifact(manifest, site)
        if file_name is None:
            raise BackupError('not_found', 'this run has no site file archive')
        chain_links(root, run_dir, manifest, file_name)
        _phase(state, job_id, payload, 'verify:ok')

        matches = []
        for root_name in live_roots:
            candidate = jail / root_name / path
            if candidate.exists() or candidate.is_symlink():
                matches.append((root_name, candidate))
        _phase(state, job_id, payload, 'safety')
        if len({root for root, _ in matches}) > 1:
            raise BackupError('invalid_input', 'path is ambiguous; use a more specific path')
        if matches:
            root_name = matches[0][0]
            create_safety_backup(site, [root_name + '/' + path], [], jail=jail,
                                 safety_root=safety_root, executor=executor)
            payload['safety'] = {'created': True}
        else:
            payload['safety'] = {'created': False}
        _phase(state, job_id, payload, 'safety:ok')

        spool = _ensure_private_dir(spool)
        _restore_space_guard(spool)
        staging = spool / 'staging' / (site_id + '-' + uuid.uuid4().hex)
        staging.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with _restore_temporary('cp-file-restore-') as temporary:
            plains, _links = prepare_chain(root, run_dir, manifest, file_name, temporary,
                                           executor=executor, config=config)
            stats = extract_chain_members(plains, roots, staging, path=path, executor=executor)
        staged_matches = [(root, staging / root / path) for root in roots
                          if (staging / root / path).exists() or (staging / root / path).is_symlink()]
        if not staged_matches:
            raise BackupError('not_found', 'path is not present in this run')
        staged_matches = [match for match in staged_matches if match[0] in live_roots]
        if not staged_matches:
            raise BackupError('release_active', RELEASE_ACTIVE_DETAIL)
        if len(staged_matches) > 1:
            raise BackupError('invalid_input', 'path is ambiguous in this run')
        root_name, staged = staged_matches[0]
        dest = jail / root_name / path
        if not dest.parent.is_dir():
            raise BackupError('restore_failed', 'destination parent is missing')
        _restore_quota_guard(executor, state, site_id, stats['bytes'], _tree_bytes(dest))
        _phase(state, job_id, payload, 'file:swap')
        swap = _swap_root(staged, dest, (Path(safety_root or (RESTORE_SPOOL / 'safety')) /
                                         site_id / 'swapped' / uuid.uuid4().hex[:8]))
        swaps.append(swap)
        _chown_tree(dest, _owner_for_site(site, root_name))
        _prune_deferred_staging(staging)
        staging = None
        payload['files'] = {'files': stats['files'], 'bytes': stats['bytes']}
        payload['path'] = path
        _phase(state, job_id, payload, 'file:ok')

        _phase(state, job_id, payload, 'health')
        if not dest.exists() and not dest.is_symlink():
            raise BackupError('health_failed', 'restored path is missing')
        _phase(state, job_id, payload, 'health:ok')
        _discard_swaps(swaps)
        payload['status'] = 'restored'
        payload['run_id'] = str(manifest.get('run_id') or options.get('run_id') or '')
        payload['snapshot'] = run_dir.name
        _write_restore_state(payload)
        if job_id:
            try:
                state.update_job(job_id, _scrub_result(payload), 'succeeded')
            except Exception:
                pass
        return payload
    except Exception as error:
        code = error.code if isinstance(error, BackupError) else 'restore_failed'
        if code == 'dump_failed':
            code = 'restore_failed'
        detail = error.detail if isinstance(error, BackupError) else error.__class__.__name__
        _phase(state, job_id, payload, 'rollback', status='failed', detail=code)
        rollback_errors = _rollback_swaps(swaps)
        if staging is not None:
            shutil.rmtree(staging, ignore_errors=True)
        payload.update({'status': 'failed', 'error': code,
                        'detail': scrub(detail),
                        'rollback': {'ok': not rollback_errors, 'errors': rollback_errors[:20]}})
        if rollback_errors:
            payload['error'] = 'rollback_failed'
        if job_id:
            try:
                state.update_job(job_id, _scrub_result(payload), 'failed')
            except Exception:
                pass
        return payload


def restore_database(options=None, *, config=None, executor=None, state=None, jail=None,
                     root=None, safety_root=None):
    """Restore one database that belongs to the site, with a pre-import dump."""
    options = dict(options or {})
    executor = executor or SystemExecutor()
    state = state if state is not None else PgState(executor)
    jail = Path(jail or '/')
    root = Path(root or (config.root if config else '/var/backups/cloudpanel'))
    job_id = str(options.get('job_id') or '')
    payload = {'status': 'running', 'site_id': str(options.get('site_id') or ''),
               'scope': 'db', 'database': str(options.get('database') or ''), 'phases': []}
    completed = []
    cnf = None
    try:
        site_id = str(options.get('site_id') or '')
        if not SITE_ID_RE.match(site_id):
            raise BackupError('invalid_input', 'invalid site id')
        site = state.site(site_id)
        if options.get('confirm') != site.get('domain'):
            raise BackupError('invalid_input', 'confirmation must match the site domain')
        database = options.get('database')
        if not isinstance(database, str) or not IDENT_RE.match(database):
            raise BackupError('invalid_input', 'invalid database name')
        site_databases = state.site_databases(site_id)
        if database not in site_databases:
            raise BackupError('invalid_input', 'database does not belong to this site')
        _phase(state, job_id, payload, 'verify')
        run_dir = _resolve_restore_run(options, state, root, site_id)
        manifest = read_manifest(run_dir)
        selected, artifacts = _select_database_artifacts(manifest, site_databases, database)
        verification = verify_artifacts(run_dir, manifest,
                                         [artifacts[database]['name']], executor=executor)
        if verification['status'] != 'ok':
            raise BackupError('verify_failed', '; '.join(verification['errors']))
        _phase(state, job_id, payload, 'verify:ok')

        cnf = _cnf_path(options, config)
        safety_dir = Path(safety_root or (RESTORE_SPOOL / 'safety')) / site_id / 'pre-import'
        safety_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        _phase(state, job_id, payload, 'safety')
        exists = _database_exists(executor, cnf, database)
        pre_dump = None
        if exists:
            pre_dump = safety_dir / ('pre-import-%s.sql.zst' % database)
            _dump_database(executor, cnf, database, pre_dump)
        payload['safety'] = {'created': bool(pre_dump)}
        _phase(state, job_id, payload, 'safety:ok')

        completed.append({'name': database, 'pre_dump': pre_dump, 'existed': exists})
        _phase(state, job_id, payload, 'db:import')
        with _restore_temporary('cp-db-restore-') as temporary:
            plain = _decrypt_artifact(executor, manifest, artifacts[database],
                                      Path(run_dir) / artifacts[database]['name'], temporary)
            _import_database(executor, cnf, database, plain)
        _phase(state, job_id, payload, 'db:ok')

        _phase(state, job_id, payload, 'health')
        if not _database_exists(executor, cnf, database):
            raise BackupError('health_failed', 'database is missing after import')
        _phase(state, job_id, payload, 'health:ok')
        payload.update({'status': 'restored', 'database': database,
                        'run_id': str(manifest.get('run_id') or options.get('run_id') or ''),
                        'snapshot': run_dir.name})
        if cnf:
            cnf.unlink(missing_ok=True)
        if job_id:
            try:
                state.update_job(job_id, _scrub_result(payload), 'succeeded')
            except Exception:
                pass
        return payload
    except Exception as error:
        code = error.code if isinstance(error, BackupError) else 'restore_failed'
        if code == 'dump_failed':
            code = 'restore_failed'
        detail = error.detail if isinstance(error, BackupError) else error.__class__.__name__
        _phase(state, job_id, payload, 'rollback', status='failed', detail=code)
        errors = _rollback_databases(executor, cnf, completed) if cnf else []
        payload.update({'status': 'failed', 'error': code,
                        'detail': scrub(detail),
                        'rollback': {'ok': not errors, 'errors': errors[:20]}})
        if errors:
            payload['error'] = 'rollback_failed'
        if cnf:
            cnf.unlink(missing_ok=True)
        if job_id:
            try:
                state.update_job(job_id, _scrub_result(payload), 'failed')
            except Exception:
                pass
        return payload


def _cleanup_download_spool(spool, max_age=86400):
    cutoff = time.time() - max_age
    try:
        entries = list(os.scandir(spool))
    except OSError:
        return
    for entry in entries:
        try:
            if entry.is_symlink() or not entry.is_file(follow_symlinks=False):
                continue
            if entry.stat(follow_symlinks=False).st_mtime >= cutoff:
                continue
            os.unlink(entry.path)
        except OSError:
            continue


def artifact_copy(options=None, *, config=None, executor=None, state=None, root=None, spool=None):
    """Copy one *encrypted* artifact to a controlapi-readable spool (no decrypt)."""
    options = dict(options or {})
    executor = executor or SystemExecutor()
    state = state if state is not None else PgState(executor)
    root = Path(root or (config.root if config else '/var/backups/cloudpanel'))
    spool = Path(spool or DOWNLOAD_SPOOL)
    name = str(options.get('artifact') or '')
    if not ARTIFACT_RE.match(name):
        raise BackupError('invalid_input', 'invalid artifact name')
    snapshot = str(options.get('snapshot') or '')
    if not snapshot and options.get('run_id'):
        value = str(options.get('run_id'))
        snapshot = value if SNAPSHOT_RE.match(value) else state.snapshot_for(value)
    if not SNAPSHOT_RE.match(snapshot):
        raise BackupError('not_found', 'backup run not found')
    run_dir = resolve_run(root, snapshot)
    manifest = read_manifest(run_dir)
    item = _find_artifact(manifest, name)
    if item is None:
        raise BackupError('not_found', 'artifact not found')
    if not item.get('encryption'):
        raise BackupError('invalid_input', 'artifact is not encrypted; download is disabled')
    path = run_dir / name
    if not path.is_file() or path.is_symlink():
        raise BackupError('not_found', 'artifact file is missing')
    size = path.stat().st_size
    if size <= 0 or size > DOWNLOAD_MAX_BYTES:
        raise BackupError('invalid_input', 'artifact exceeds the download cap')
    digest = sha256_file(path)
    if digest != item.get('sha256'):
        raise BackupError('verify_failed', 'artifact hash does not match the manifest')
    spool = _ensure_private_dir(spool, 0o750)
    _cleanup_download_spool(spool)
    if os.geteuid() == 0:
        try:
            account = pwd.getpwnam(CONTROL_USER)
            os.chown(spool, 0, account.pw_gid)
            os.chmod(spool, 0o750)
        except (KeyError, OSError):
            pass
    dest = spool / ('%s-%s-%s' % (snapshot, name, uuid.uuid4().hex[:12]))
    temporary = spool / ('.download-' + uuid.uuid4().hex)
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o640)
    try:
        with os.fdopen(fd, 'wb') as output, open(path, 'rb') as source:
            while True:
                block = source.read(1024 * 1024)
                if not block:
                    break
                output.write(block)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, dest)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise
    if os.geteuid() == 0:
        try:
            account = pwd.getpwnam(CONTROL_USER)
            os.chown(dest, account.pw_uid, account.pw_gid)
        except KeyError:
            pass
    return {'status': 'ok', 'path': str(dest), 'bytes': size, 'sha256': digest,
            'name': name, 'snapshot': snapshot, 'encryption': item.get('encryption')}


def site_artifact_name(state, site_id, part):
    """The one artifact a site owner may download: its own files unit
    (``site-<unit>.tar.zst``) or one of its own database dumps."""
    site_id = str(site_id or '')
    if not SITE_ID_RE.match(site_id):
        raise BackupError('invalid_input', 'invalid site id')
    part = str(part or '')
    if part == 'files':
        name = site_unit_artifact(state.site(site_id))
        if not name or not name.startswith('site-'):
            raise BackupError('not_found', 'the site has no per-site files archive')
        return name
    if part.startswith('db:'):
        database = part[3:]
        if not IDENT_RE.match(database) or database not in state.site_databases(site_id):
            raise BackupError('invalid_input', 'database does not belong to the site')
        return 'mariadb-%s.sql.zst' % database
    raise BackupError('invalid_input', 'part must be files or db:<name>')


def site_artifact_copy(options=None, *, config=None, executor=None, state=None, root=None,
                       spool=None):
    """Decrypt one of a site's own artifacts into the controlapi download spool.

    Used by the customer download route. The artifact name is re-derived from
    the site row (never trusted from the caller), an incremental files part is
    refused (it is only a delta), a remote-only artifact reports
    ``remote_only``, and the stored bytes must match the manifest hash before
    anything is decrypted. The result is plaintext zstd (tar or SQL), never a
    file outside the spool.
    """
    options = dict(options or {})
    executor = executor or SystemExecutor()
    state = state if state is not None else PgState(executor)
    root = Path(root or (config.root if config else '/var/backups/cloudpanel'))
    spool = Path(spool or DOWNLOAD_SPOOL)
    name = site_artifact_name(state, options.get('site_id'), options.get('part'))
    requested = options.get('artifact')
    if requested is not None and requested != name:
        raise BackupError('invalid_input', 'artifact does not belong to the site')
    value = str(options.get('run_id') or '')
    snapshot = value if SNAPSHOT_RE.match(value) else (
        state.snapshot_for(value) if UUID_RE.match(value) else '')
    if not SNAPSHOT_RE.match(str(snapshot or '')):
        raise BackupError('not_found', 'backup run not found')
    run_dir = resolve_run(root, snapshot)
    manifest = read_manifest(run_dir)
    item = _find_artifact(manifest, name)
    if item is None:
        raise BackupError('not_found', 'artifact not found')
    if name.startswith('site-') and (manifest.get('type') == 'incremental'
                                     or int(item.get('level') or 0) > 0):
        raise BackupError('incremental_files', 'files of an incremental run are only a delta')
    path = run_dir / name
    if name in remote_only_artifacts(run_dir) or (
            not path.exists() and manifest.get('storage') == 'remote'):
        raise BackupError('remote_only', 'artifact is only in remote storage')
    if not path.is_file() or path.is_symlink():
        raise BackupError('not_found', 'artifact file is missing')
    size = path.stat().st_size
    if size <= 0 or size > DOWNLOAD_MAX_BYTES:
        raise BackupError('invalid_input', 'artifact exceeds the download cap')
    if sha256_file(path) != item.get('sha256'):
        raise BackupError('verify_failed', 'artifact hash does not match the manifest')
    spool = _ensure_private_dir(spool, 0o750)
    _cleanup_download_spool(spool)
    account = None
    if os.geteuid() == 0:
        try:
            account = pwd.getpwnam(CONTROL_USER)
            os.chown(spool, 0, account.pw_gid)
            os.chmod(spool, 0o750)
        except (KeyError, OSError):
            account = None
    dest = spool / ('%s-%s-%s' % (snapshot, name, uuid.uuid4().hex[:12]))
    work = spool / ('.site-' + uuid.uuid4().hex)
    work.mkdir(mode=0o700)
    try:
        if item.get('encryption'):
            plain = _decrypt_artifact(executor, manifest, item, path, work)
        else:
            plain = work / ('plain-' + name)
            shutil.copyfile(path, plain)
        if plain.is_symlink() or not plain.is_file():
            raise BackupError('verify_failed', 'decrypted artifact is missing')
        os.chmod(plain, 0o640)
        os.replace(plain, dest)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    if account is not None:
        try:
            os.chown(dest, account.pw_uid, account.pw_gid)
        except OSError:
            pass
    return {'status': 'ok', 'path': str(dest), 'bytes': dest.stat().st_size,
            'name': name, 'snapshot': snapshot, 'plaintext': True}


def _remote_prefix(value):
    text = str(value or 'runs')
    if text and not re.fullmatch(r'runs(/\d{8}T\d{6}Z)?', text):
        raise BackupError('invalid_input', 'invalid remote prefix')
    return text or 'runs'


def remote_list(options=None, *, config=None, target=None):
    """Browse the configured remote target without reading credentials."""
    options = dict(options or {})
    config = config or load_config(options.get('config'))
    if target is None:
        if not config.is_remote:
            return {'status': 'ok', 'configured': False, 'target': 'local', 'runs': []}
        target = make_target(config.target_config())
    prefix = _remote_prefix(options.get('prefix'))
    grouped = {}
    total = 0
    try:
        for entry in target.list(prefix):
            total += 1
            if total > 5000:
                break
            parts = entry.key.split('/')
            if len(parts) < 3 or parts[0] != 'runs' or not SNAPSHOT_RE.match(parts[1]):
                continue
            record = grouped.setdefault(parts[1], {
                'snapshot': parts[1], 'bytes': 0, 'manifest': False, 'artifacts': []})
            record['bytes'] += int(entry.bytes or 0)
            if parts[2] == 'manifest.json':
                record['manifest'] = True
            elif not parts[2].startswith('manifest.') and ARTIFACT_RE.match(parts[2]):
                record['artifacts'].append({'name': parts[2], 'bytes': int(entry.bytes or 0),
                                            'mtime': entry.mtime})
    except TargetError as error:
        code = error.code if error.code in ERROR_CODES else 'remote_unavailable'
        return {'status': 'failed', 'error': code, 'detail': scrub(error.detail or error.code)}
    runs = []
    for record in grouped.values():
        record['artifacts'].sort(key=lambda item: item['name'])
        record['artifact_count'] = len(record['artifacts'])
        record['complete'] = bool(record['manifest'])
        runs.append(record)
    runs.sort(key=lambda item: item['snapshot'], reverse=True)
    return {'status': 'ok', 'configured': True, 'target': target.name,
            'runs': runs[:200], 'truncated': total > 5000}


def _pull_verified(target, snapshot, root, executor):
    """Fetch one remote run and verify its own files; a failed new copy is removed."""
    run_dir = Path(root) / 'runs' / snapshot
    existed = run_dir.exists()
    try:
        fetch_remote_run(target, snapshot, root, executor=executor)
        manifest = read_manifest(run_dir)
        check = verify_run(run_dir, executor=executor, check_chain=False)
        if check['status'] != 'ok':
            raise BackupError('verify_failed', '; '.join(check.get('errors') or [])
                              or 'verification failed')
    except (TargetError, BackupError, OSError):
        if not existed:
            shutil.rmtree(run_dir, ignore_errors=True)
        raise
    # The artifacts are on this server again.
    (run_dir / REMOTE_ONLY_MARK).unlink(missing_ok=True)
    return manifest


def _pull_chain_parents(target, manifest, root, executor):
    """Fetch the earlier runs an incremental needs that are not on this server.

    Returns ([(snapshot, manifest)], error or None); without them the pulled
    run could be listed but its files never restored.
    """
    pulled, seen = [], set()
    while manifest.get('type') == 'incremental':
        parent = str(manifest.get('parent_run') or '')
        if not SNAPSHOT_RE.match(parent) or parent in seen or len(seen) > MAX_CHAIN_LENGTH:
            return pulled, 'incremental chain is invalid'
        seen.add(parent)
        try:
            if (Path(root) / 'runs' / parent / 'manifest.json').is_file():
                manifest = read_manifest(Path(root) / 'runs' / parent)
            else:
                manifest = _pull_verified(target, parent, root, executor)
                pulled.append((parent, manifest))
        except (TargetError, BackupError, OSError) as error:
            return pulled, 'run %s: %s' % (parent, scrub(getattr(error, 'detail', '') or error))
    return pulled, None


def remote_pull(options=None, *, config=None, executor=None, state=None, target=None, root=None):
    """Fetch a remote run into the local root, verify it and adopt its index."""
    options = dict(options or {})
    executor = executor or SystemExecutor()
    state = state if state is not None else PgState(executor)
    config = config or load_config(options.get('config'))
    if target is None:
        if not config.is_remote:
            raise BackupError('config_invalid', 'no remote target is configured')
        target = make_target(config.target_config())
    root = Path(root or config.root)
    snapshot = str(options.get('snapshot') or '')
    if not snapshot and options.get('run_id'):
        value = str(options.get('run_id'))
        snapshot = value if SNAPSHOT_RE.match(value) else state.snapshot_for(value)
    if not SNAPSHOT_RE.match(snapshot):
        raise BackupError('invalid_input', 'run must be YYYYMMDDTHHMMSSZ')
    try:
        manifest = _pull_verified(target, snapshot, root, executor)
    except TargetError as error:
        code = error.code if error.code in ERROR_CODES else 'remote_unavailable'
        return {'status': 'failed', 'error': code,
                'detail': scrub(error.detail or error.code), 'snapshot': snapshot}
    except BackupError as error:
        if error.code != 'verify_failed':
            raise
        return {'status': 'failed', 'error': 'verify_failed', 'detail': error.detail,
                'snapshot': snapshot}
    parents, chain_error = _pull_chain_parents(target, manifest, root, executor)
    if not chain_error:
        chain = verify_chain(root / 'runs' / snapshot, manifest, root=root)
        chain_error = '; '.join(chain['errors']) or None
    try:
        database_map = state.site_databases_map()
    except Exception:
        database_map = {}
    # The requested run last: ``adopted`` below is its row.
    for name, item in list(reversed(parents)) + [(snapshot, manifest)]:
        adopted = state.import_remote_run(item, name, actor_id=options.get('actor_id'),
                                          verified=not chain_error)
        rows = manifest_site_coverage(item, state.sites(), database_map)
        if rows:
            try:
                state.record_coverage(adopted['run_id'], rows)
            except Exception:
                pass
    artifacts = [{'name': item.get('name'), 'bytes': int(item.get('bytes') or 0)}
                 for item in manifest.get('artifacts') or [] if item.get('status') == 'ok']
    return {'status': 'pulled', 'run_id': str(adopted['run_id']), 'snapshot': snapshot,
            'bytes': sum(item['bytes'] for item in artifacts),
            'artifact_count': len(artifacts), 'artifacts': artifacts,
            'existing': adopted.get('existing', False),
            'chain_pulled': [name for name, _item in parents],
            **({'chain_error': scrub(chain_error)} if chain_error else {})}


# --------------------------------------------------------------------------- mail restore

def mail_artifacts(manifest):
    """{domain: artifact} for the mail units of a run."""
    out = {}
    for item in manifest.get('artifacts') or []:
        if item.get('status') != 'ok' or item.get('content') != 'mail':
            continue
        domain = _safe_domain(item.get('unit'))
        if domain and str(item.get('name') or '').startswith('mail-'):
            out[domain] = item
    return out


def _vmail_owner(jail):
    try:
        info = os.stat(Path(jail) / VMAIL_ROOT)
    except OSError:
        return None
    return info.st_uid, info.st_gid


def restore_mail(options=None, *, config=None, executor=None, state=None, jail=None,
                 root=None, spool=None, safety_root=None):
    """Replace /var/vmail/<domain> with the domain's maildir from a run (chain-aware)."""
    options = dict(options or {})
    executor = executor or SystemExecutor()
    state = state if state is not None else PgState(executor)
    jail = Path(jail or '/')
    root = Path(root or (config.root if config else '/var/backups/cloudpanel'))
    spool = Path(spool or RESTORE_SPOOL)
    job_id = str(options.get('job_id') or '')
    domain = _safe_domain(options.get('domain'))
    payload = {'status': 'running', 'scope': 'mail', 'domain': domain or '', 'phases': []}
    swaps, staging = [], None
    try:
        if not domain:
            raise BackupError('invalid_input', 'invalid mail domain')
        if options.get('confirm') != domain:
            raise BackupError('invalid_input', 'confirmation must match the mail domain')
        _phase(state, job_id, payload, 'verify')
        run_dir = _resolve_restore_run(options, state, root, None)
        manifest = read_manifest(run_dir)
        item = mail_artifacts(manifest).get(domain)
        if item is None:
            raise BackupError('not_found', 'this run has no mail for the domain')
        relative = '%s/%s' % (VMAIL_ROOT, domain)
        _phase(state, job_id, payload, 'verify:ok')
        spool = _ensure_private_dir(spool)
        _restore_space_guard(spool)
        safety_base = _ensure_private_dir(Path(safety_root or (RESTORE_SPOOL / 'safety')) / 'mail')
        if (jail / relative).exists():
            _phase(state, job_id, payload, 'safety')
            target = safety_base / domain / (stamp(utcnow()) + '-' + uuid.uuid4().hex[:8])
            target.mkdir(parents=True, mode=0o700)
            _zstd_write(executor, [TAR, '-C', str(jail), '--numeric-owner', '-cf', '-', relative],
                        target / 'mail.tar.zst')
            _write_json(target / 'safety.json', {'domain': domain, 'at': iso(utcnow())})
            payload['safety'] = {'created': True}
            _phase(state, job_id, payload, 'safety:ok')
        _phase(state, job_id, payload, 'mail')
        staging = spool / 'staging' / ('mail-' + uuid.uuid4().hex)
        staging.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with _restore_temporary('cp-mail-restore-') as temporary:
            plains, _links = prepare_chain(root, run_dir, manifest, item['name'], temporary,
                                           executor=executor, config=config)
            stats = extract_chain_members(plains, [relative], staging, executor=executor,
                                          max_bytes=MAIL_RESTORE_MAX_BYTES,
                                          max_files=MAIL_RESTORE_MAX_FILES)
        if not (staging / relative).is_dir():
            raise BackupError('not_found', 'the archive holds no maildir for the domain')
        (jail / VMAIL_ROOT).mkdir(parents=True, exist_ok=True)
        swaps.append(_swap_root(staging / relative, jail / relative, safety_base / domain))
        _chown_tree(jail / relative, _vmail_owner(jail))
        shutil.rmtree(staging, ignore_errors=True)
        staging = None
        _discard_swaps(swaps)
        payload.update({'status': 'restored', 'snapshot': run_dir.name,
                        'files': {'files': stats['files'], 'bytes': stats['bytes'],
                                  'archives': len(plains)}})
        _phase(state, job_id, payload, 'mail:ok')
        return payload
    except Exception as error:
        code = error.code if isinstance(error, BackupError) else 'restore_failed'
        detail = error.detail if isinstance(error, BackupError) else error.__class__.__name__
        errors = _rollback_swaps(swaps) if swaps else []
        if staging is not None:
            shutil.rmtree(staging, ignore_errors=True)
        payload.update({'status': 'failed', 'error': 'rollback_failed' if errors else code,
                        'detail': scrub(detail),
                        'rollback': {'ok': not errors, 'errors': errors[:20]}})
        return payload


# --------------------------------------------------------------------------- single-mailbox restore
#
# Merge-only: messages that the live mailbox lacks are added; nothing is ever
# deleted or overwritten. A Maildir message is identified by the unique part
# of its file name (before the ':2,' flags and the ',S=/,W=' size fields), so a
# message whose flags changed since the backup is still recognised as present.

MAILBOX_LOCAL_RE = re.compile(r'\A[a-z0-9][a-z0-9._-]{0,63}\Z')
MAILDIR_FOLDER_RE = re.compile(r'\A\.[^/\x00-\x1f\x7f]{1,254}\Z')
MAILDIR_SUBSCRIPTIONS_MAX = 256 * 1024
DOVEADM = '/usr/bin/doveadm'


def mailbox_restore_path(local_part):
    """Domain-relative path of one mailbox's Maildir (`<local>/Maildir`)."""
    local = str(local_part or '')
    if not MAILBOX_LOCAL_RE.match(local) or '..' in local:
        raise BackupError('invalid_input', 'invalid mailbox local part')
    return local + '/Maildir'


def maildir_message_key(name):
    """Unique id of a Maildir file name, or '' for names that are not messages."""
    name = str(name or '')
    if not name or name.startswith('.') or '/' in name or '\x00' in name:
        return ''
    return name.split(':', 1)[0].split(',', 1)[0]


def maildir_folders(source):
    """'' (INBOX) plus every valid Maildir++ sub-folder that is a real directory."""
    folders = ['']
    try:
        names = sorted(os.listdir(source))
    except OSError:
        return folders
    for name in names:
        if name in ('.', '..') or not MAILDIR_FOLDER_RE.match(name):
            continue
        try:
            info = os.lstat(Path(source) / name)
        except OSError:
            continue
        if stat.S_ISDIR(info.st_mode):
            folders.append(name)
    return folders


def _real_dir(path):
    try:
        return stat.S_ISDIR(os.lstat(path).st_mode)
    except OSError:
        return False


def _ensure_real_dir(path, owner, mode=0o700):
    """mkdir that refuses to walk through or reuse a symlink."""
    path = Path(path)
    if os.path.lexists(path):
        if not _real_dir(path):
            raise BackupError('invalid_input', 'mailbox path is not a plain directory')
        return False
    os.mkdir(path, mode)
    if owner is not None:
        try:
            os.lchown(path, owner[0], owner[1])
        except OSError:
            pass
    return True


def _maildir_keys(folder):
    keys = set()
    for sub in ('cur', 'new'):
        try:
            names = os.listdir(Path(folder) / sub)
        except OSError:
            continue
        for name in names:
            key = maildir_message_key(name)
            if key:
                keys.add(key)
    return keys


def _copy_message(source, folder, sub, name, owner):
    """Copy one message without ever replacing an existing file."""
    temporary = Path(folder) / 'tmp' / ('.restore-' + uuid.uuid4().hex)
    target = Path(folder) / sub / name
    fd_in = os.open(source, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        fd_out = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            with os.fdopen(fd_out, 'wb') as output, os.fdopen(fd_in, 'rb', closefd=False) as data:
                shutil.copyfileobj(data, output, 1024 * 1024)
                output.flush()
                os.fsync(output.fileno())
            if owner is not None:
                try:
                    os.lchown(temporary, owner[0], owner[1])
                except OSError:
                    pass
            try:
                os.link(temporary, target)
            except FileExistsError:
                return False
            return True
        finally:
            temporary.unlink(missing_ok=True)
    finally:
        os.close(fd_in)


def _subscription_parts(text):
    lines = [line for line in str(text or '').splitlines()
             if len(line) <= 1024 and '\x00' not in line]
    header = []
    if lines and lines[0].startswith('V\t'):
        # Dovecot v2 subscriptions file: "V\t2", an empty line, then names.
        header = [lines[0]]
        lines = lines[1:]
        if lines and not lines[0].strip():
            header.append('')
            lines = lines[1:]
    return header, [line for line in lines if line.strip()]


def merge_subscription_lines(current_text, backup_text):
    """(lines, added) for a union of two subscriptions files; never drops a line.

    When both files carry a different version header nothing is merged."""
    current_header, current = _subscription_parts(current_text)
    backup_header, wanted = _subscription_parts(backup_text)
    if current_text.strip() and current_header[:1] != backup_header[:1]:
        return current_header + current, 0
    header = current_header if current_text.strip() else backup_header
    seen = set(current)
    missing = []
    for line in wanted:
        if line not in seen:
            seen.add(line)
            missing.append(line)
    return header + current + missing, len(missing)


def _merge_subscriptions(source, dest, owner):
    src, dst = Path(source) / 'subscriptions', Path(dest) / 'subscriptions'
    try:
        info = os.lstat(src)
    except OSError:
        return 0
    if not stat.S_ISREG(info.st_mode) or info.st_size > MAILDIR_SUBSCRIPTIONS_MAX:
        return 0
    current_text = ''
    if os.path.lexists(dst):
        dinfo = os.lstat(dst)
        if not stat.S_ISREG(dinfo.st_mode) or dinfo.st_size > MAILDIR_SUBSCRIPTIONS_MAX:
            return 0
        current_text = dst.read_text('utf-8', 'replace')
    lines, added = merge_subscription_lines(current_text, src.read_text('utf-8', 'replace'))
    if not added:
        return 0
    temporary = Path(dest) / ('.subscriptions-' + uuid.uuid4().hex)
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as handle:
        handle.write('\n'.join(lines) + '\n')
    if owner is not None:
        try:
            os.lchown(temporary, owner[0], owner[1])
        except OSError:
            pass
    os.replace(temporary, dst)
    return added


def merge_maildir(source, dest, *, owner=None, max_files=MAIL_RESTORE_MAX_FILES,
                  max_bytes=MAIL_RESTORE_MAX_BYTES):
    """Add the messages of ``source`` that ``dest`` lacks; never delete/overwrite.

    Only regular files directly under <folder>/cur and <folder>/new are copied
    (symlinks, devices and dovecot index/uidlist files are ignored). Missing
    folders are created (0700, owner). Returns counters.
    """
    source, dest = Path(source), Path(dest)
    if not _real_dir(source):
        raise BackupError('not_found', 'the backup holds no maildir for this mailbox')
    stats = {'added': 0, 'present': 0, 'ignored': 0, 'bytes': 0,
             'folders': 0, 'folders_created': 0, 'subscriptions': 0}
    _ensure_real_dir(dest, owner)
    for folder in maildir_folders(source):
        src_folder = source / folder if folder else source
        dst_folder = dest / folder if folder else dest
        if not _real_dir(src_folder):
            continue
        if _ensure_real_dir(dst_folder, owner):
            stats['folders_created'] += 1
        for sub in ('cur', 'new', 'tmp'):
            _ensure_real_dir(dst_folder / sub, owner)
        stats['folders'] += 1
        existing = _maildir_keys(dst_folder)
        for sub in ('cur', 'new'):
            src_sub = src_folder / sub
            if not _real_dir(src_sub):
                continue
            for name in sorted(os.listdir(src_sub)):
                key = maildir_message_key(name)
                path = src_sub / name
                try:
                    info = os.lstat(path)
                except OSError:
                    continue
                if not key or not stat.S_ISREG(info.st_mode):
                    stats['ignored'] += 1
                    continue
                if key in existing:
                    stats['present'] += 1
                    continue
                if stats['added'] + 1 > max_files:
                    raise BackupError('invalid_input', 'mailbox message count exceeds the cap')
                if stats['bytes'] + info.st_size > max_bytes:
                    raise BackupError('invalid_input', 'mailbox size exceeds the restore cap')
                if _copy_message(path, dst_folder, sub, name, owner):
                    stats['added'] += 1
                    stats['bytes'] += info.st_size
                    existing.add(key)
                else:
                    stats['present'] += 1
    try:
        stats['subscriptions'] = _merge_subscriptions(source, dest, owner)
    except (OSError, UnicodeError):
        stats['subscriptions'] = 0
    return stats


def refresh_mailbox_index(executor, email):
    """Dovecot resync + quota recalculation; failures are warnings only."""
    warnings = []
    doveadm = DOVEADM if Path(DOVEADM).exists() else shutil.which('doveadm')
    if not doveadm:
        return ['doveadm is not installed; dovecot rebuilds its index on next login']
    for argv, label in (([doveadm, 'force-resync', '-u', email, '*'], 'force-resync'),
                        ([doveadm, 'quota', 'recalc', '-u', email], 'quota recalc')):
        result = executor.capture(argv, timeout=600)
        if result.returncode:
            warnings.append('%s failed (%d)' % (label, result.returncode))
    return warnings


def restore_mailbox(options=None, *, config=None, executor=None, state=None, jail=None,
                    root=None, spool=None):
    """Merge one mailbox's Maildir from a run's mail-<domain> archive (chain-aware)."""
    options = dict(options or {})
    executor = executor or SystemExecutor()
    state = state if state is not None else PgState(executor)
    jail = Path(jail or '/')
    root = Path(root or (config.root if config else '/var/backups/cloudpanel'))
    spool = Path(spool or RESTORE_SPOOL)
    job_id = str(options.get('job_id') or '')
    domain = _safe_domain(options.get('domain'))
    local = str(options.get('local_part') or '')
    payload = {'status': 'running', 'scope': 'mailbox', 'domain': domain or '',
               'mailbox': (local + '@' + domain) if domain and MAILBOX_LOCAL_RE.match(local) else '',
               'phases': []}
    staging = None
    try:
        if not domain:
            raise BackupError('invalid_input', 'invalid mail domain')
        path = mailbox_restore_path(local)
        email = local + '@' + domain
        if options.get('confirm') not in (local, email):
            raise BackupError('invalid_input', 'confirmation must match the mailbox')
        _phase(state, job_id, payload, 'verify')
        run_dir = _resolve_restore_run(options, state, root, None)
        manifest = read_manifest(run_dir)
        item = mail_artifacts(manifest).get(domain)
        if item is None:
            raise BackupError('not_found', 'this run has no mail for the domain')
        relative = '%s/%s' % (VMAIL_ROOT, domain)
        _phase(state, job_id, payload, 'verify:ok')
        spool = _ensure_private_dir(spool)
        _restore_space_guard(spool)
        _phase(state, job_id, payload, 'extract')
        staging = spool / 'staging' / ('mailbox-' + uuid.uuid4().hex)
        staging.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with _restore_temporary('cp-mailbox-restore-') as temporary:
            plains, _links = prepare_chain(root, run_dir, manifest, item['name'], temporary,
                                           executor=executor, config=config)
            stats = extract_chain_members(plains, [relative], staging, path=path,
                                          executor=executor,
                                          max_bytes=MAIL_RESTORE_MAX_BYTES,
                                          max_files=MAIL_RESTORE_MAX_FILES)
        source = staging / relative / path
        if not _real_dir(source):
            raise BackupError('not_found', 'the backup holds no maildir for this mailbox')
        _phase(state, job_id, payload, 'extract:ok')
        _phase(state, job_id, payload, 'merge')
        vmail = jail / VMAIL_ROOT
        if not _real_dir(vmail):
            raise BackupError('not_found', 'mail storage is missing on this server')
        owner = _vmail_owner(jail)
        domain_dir = vmail / domain
        _ensure_real_dir(domain_dir, owner)
        try:
            info = os.lstat(domain_dir)
            owner = (info.st_uid, info.st_gid) if os.geteuid() == 0 else owner
        except OSError:
            pass
        _ensure_real_dir(domain_dir / local, owner)
        merged = merge_maildir(source, domain_dir / path, owner=owner)
        _phase(state, job_id, payload, 'merge:ok')
        _phase(state, job_id, payload, 'index')
        warnings = refresh_mailbox_index(executor, email) if merged['added'] or \
            merged['folders_created'] else []
        _phase(state, job_id, payload, 'index:ok' if not warnings else 'index:warn')
        payload.update({'status': 'restored', 'snapshot': run_dir.name,
                        'files': {'files': stats['files'], 'bytes': stats['bytes'],
                                  'archives': len(plains)},
                        'merge': merged, 'warnings': warnings[:10]})
    except BackupError as error:
        payload.update({'status': 'failed', 'error': error.code, 'detail': scrub(error.detail)})
    except Exception as error:
        payload.update({'status': 'failed', 'error': 'restore_failed',
                        'detail': error.__class__.__name__})
    finally:
        if staging is not None:
            shutil.rmtree(staging, ignore_errors=True)
    if job_id:
        try:
            state.update_job(job_id, _scrub_result(payload),
                             'succeeded' if payload['status'] == 'restored' else 'failed')
        except Exception:
            pass
    return payload


RESTORE_SCOPES = ('all', 'subscription', 'site', 'database', 'mail')


def restore_run(options=None, *, config=None, executor=None, state=None, jail=None,
                root=None, spool=None, safety_root=None):
    """Backup manager restore (Geri yükle): everything / subscription / site / database / mail.

    Every part goes through the per-site/per-domain restore (verify, safety
    copy, swap, rollback). Host configuration is not part of this verb: a
    whole-server rebuild stays on the CLI `restore` path (docs/backups.md).
    """
    options = dict(options or {})
    executor = executor or SystemExecutor()
    state = state if state is not None else PgState(executor)
    root = Path(root or (config.root if config else '/var/backups/cloudpanel'))
    job_id = str(options.get('job_id') or '')
    scope = options.get('scope')
    payload = {'status': 'running', 'scope': scope, 'parts': []}
    common = {'config': config, 'executor': executor, 'state': state, 'jail': jail,
              'root': root, 'safety_root': safety_root}
    try:
        if scope not in RESTORE_SCOPES:
            raise BackupError('invalid_input', 'scope must be one of %s' % ', '.join(RESTORE_SCOPES))
        run_dir = _resolve_restore_run(options, state, root, None)
        manifest = read_manifest(run_dir)
        snapshot = run_dir.name
        base = {'snapshot': snapshot}
        files = options.get('files', True)
        databases = options.get('db', True)
        if not isinstance(files, bool) or not isinstance(databases, bool):
            raise BackupError('invalid_input', 'files and db must be boolean')
        target = options.get('target')
        jobs = []
        if scope == 'site':
            jobs.append(('site', dict(base, site_id=target, files=files, db=databases,
                                      confirm=options.get('confirm'))))
        elif scope == 'database':
            if not isinstance(target, str) or not IDENT_RE.match(target):
                raise BackupError('invalid_input', 'invalid database name')
            if options.get('confirm') != target:
                raise BackupError('invalid_input', 'confirmation must match the database name')
            owner = state.database_owner(target)
            if not owner:
                raise BackupError('not_found', 'database does not belong to a site')
            site = state.site(owner)
            jobs.append(('database', dict(base, site_id=owner, database=target,
                                          confirm=site.get('domain'))))
        elif scope == 'mail':
            jobs.append(('mail', dict(base, domain=target, confirm=options.get('confirm'))))
        else:
            if options.get('confirm') != snapshot:
                raise BackupError('invalid_input', 'confirmation must match the backup id')
            if scope == 'subscription':
                sites = state.subscription_sites(target)
                if not sites:
                    raise BackupError('not_found', 'subscription has no sites')
            else:
                sites = state.sites()
            for site in sites:
                if not (files and site_files_artifact(manifest, site)) and not databases:
                    continue
                with_files = bool(files and site_files_artifact(manifest, site))
                with_db = bool(databases and _select_database_artifacts(
                    manifest, state.site_databases(site['id']))[0])
                if with_files or with_db:
                    jobs.append(('site', dict(base, site_id=site['id'], files=with_files,
                                              db=with_db, confirm=site.get('domain'))))
            domains = {_safe_domain(site.get('domain')) for site in sites}
            for domain in sorted(mail_artifacts(manifest)):
                if scope == 'all' or domain in domains:
                    jobs.append(('mail', dict(base, domain=domain, confirm=domain)))
        if not jobs:
            raise BackupError('not_found', 'this backup has nothing to restore for the selection')
        failed = 0
        for kind, job in jobs:
            handler = {'site': restore_site, 'database': restore_database, 'mail': restore_mail}[kind]
            extra = {} if kind == 'database' else {'spool': spool}
            result = handler(job, **common, **extra)
            part = {'kind': kind, 'target': job.get('domain') or job.get('database') or job.get('site_id'),
                    'status': result.get('status'), 'error': result.get('error')}
            payload['parts'].append(part)
            if result.get('status') != 'restored':
                failed += 1
                if scope in ('site', 'database', 'mail'):
                    payload.update({'error': result.get('error'), 'detail': result.get('detail')})
            _phase(state, job_id, payload, '%s:%s' % (kind, part['status']))
        payload['snapshot'] = snapshot
        payload['status'] = ('restored' if not failed else
                             'failed' if failed == len(jobs) else 'partial')
        if failed and 'error' not in payload:
            payload['error'] = 'restore_failed'
    except BackupError as error:
        payload.update({'status': 'failed', 'error': error.code, 'detail': scrub(error.detail)})
    except Exception as error:
        payload.update({'status': 'failed', 'error': 'restore_failed',
                        'detail': error.__class__.__name__})
    if job_id:
        try:
            state.update_job(job_id, _scrub_result(payload),
                             'succeeded' if payload['status'] == 'restored' else 'failed')
        except Exception:
            pass
    return payload


# --------------------------------------------------------------------------- delete

def run_chain_index(root):
    """RunInfo for every committed local run, with chain fields."""
    return annotate_runs(_scan_local_runs(root), root)


def delete_runs(options=None, *, config=None, state=None, target=None, state_dir=None):
    """Superadmin delete (Sil): whole runs, never an orphaned incremental.

    A run that later incrementals depend on is refused unless
    ``include_dependents`` is set, in which case the dependents are deleted
    too. Local and remote copies are removed (delete = destroy).
    """
    options = dict(options or {})
    snapshots = options.get('snapshots')
    if not isinstance(snapshots, list) or not snapshots or len(snapshots) > 500:
        raise BackupError('invalid_input', 'snapshots must be a non-empty list')
    if not all(isinstance(item, str) and SNAPSHOT_RE.match(item) for item in snapshots):
        raise BackupError('invalid_input', 'invalid snapshot id')
    include = options.get('include_dependents', False)
    if not isinstance(include, bool):
        raise BackupError('invalid_input', 'include_dependents must be boolean')
    config = config or load_config(None)
    state = state if state is not None else PgState(SystemExecutor())
    infos = run_chain_index(config.root)
    known = {info.snapshot for info in infos}
    remote = None
    if config.is_remote:
        target = target or make_target(config.target_config())
        try:
            remote_infos = annotate_remote_runs(target, remote_runs(target), config.root)
        except (TargetError, OSError):
            remote_infos = []
        for info in remote_infos:
            if info.snapshot not in known:
                infos.append(info)
                known.add(info.snapshot)
        remote = target
    selected = set(snapshots)
    missing = sorted(selected - known)
    if missing:
        raise BackupError('not_found', 'unknown backup: %s' % ', '.join(missing[:5]))
    dependents = sorted(set(chain_dependents(infos, selected)) - selected)
    if dependents and not include:
        return {'status': 'failed', 'error': 'has_dependents', 'dependents': dependents,
                'detail': 'later incremental backups depend on the selection'}
    doomed = sorted(selected | set(dependents))
    deleted, errors = [], []
    for snapshot in doomed:
        try:
            if remote is not None:
                _delete_run(remote, snapshot)
            _delete_local_run(config.root, snapshot)
            state.mark_deleted(snapshot)
            deleted.append(snapshot)
        except (TargetError, OSError, BackupError) as error:
            errors.append('%s: %s' % (snapshot, scrub(error)))
    if deleted:
        invalidate_chain(resolve_state_dir(state_dir), deleted)
        _repoint_latest(config.root)
    return {'status': 'ok' if not errors else 'failed', 'deleted': deleted,
            'dependents': dependents, 'errors': errors,
            **({'error': 'delete_failed'} if errors else {})}


# --------------------------------------------------------------------------- schedule

def oncalendar(schedule):
    """systemd OnCalendar expression for the schedule (timezone included)."""
    hour, minute = schedule['time'].split(':')
    when = '%s:%s:00 %s' % (hour, minute, schedule['timezone'])
    if schedule['frequency'] == 'weekly':
        return '%s *-*-* %s' % (WEEKDAY_NAMES[int(schedule['weekday'])], when)
    if schedule['frequency'] == 'monthly':
        return '*-*-%02d %s' % (int(schedule['monthday']), when)
    return '*-*-* %s' % when


def timer_dropin(schedule):
    return ('# Written by cloudpanel-backup schedule-apply; edit the schedule in the panel.\n'
            '[Timer]\nOnCalendar=\nOnCalendar=%s\n' % oncalendar(schedule))


def apply_schedule(config, *, executor=None, dropin=None):
    """Write the timer drop-in from the schedule and reload systemd."""
    executor = executor or SystemExecutor()
    path = Path(dropin or os.getenv('CLOUDPANEL_BACKUP_TIMER_DROPIN') or TIMER_DROPIN)
    content = timer_dropin(config.schedule)
    changed = True
    try:
        changed = path.read_text(encoding='utf-8') != content
    except OSError:
        pass
    if changed:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
        temporary = path.parent / ('.schedule-%s.conf' % uuid.uuid4().hex)
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
        with os.fdopen(fd, 'w', encoding='utf-8') as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, 0o644)
        os.replace(temporary, path)
        executor.capture([SYSTEMCTL, 'daemon-reload'], timeout=60)
        executor.capture([SYSTEMCTL, 'try-restart', 'cloudpanel-backup.timer'], timeout=60)
    return {'oncalendar': oncalendar(config.schedule), 'changed': changed}


def config_view(config):
    """Schedule + settings the panel shows (no secret, no path to a key)."""
    status = encryption_status(config)
    return {'status': 'ok', 'schedule': dict(config.schedule),
            'settings': dict(config.settings,
                             min_free_mb=int(config.guards.get('min_free_bytes', 0)) // (1024 * 1024)),
            'remote_configured': config.is_remote, 'target': config.target_name,
            'timezone': config.schedule['timezone'], 'oncalendar': oncalendar(config.schedule),
            'encryption': {'enabled': bool(status.get('enabled')),
                           'key_present': bool(status.get('key_present'))},
            'retention': retention_view(config)}


RETENTION_VIEW_KEYS = ('daily', 'weekly', 'monthly', 'max_full')


def _policy_view(policy, schedule):
    max_full = policy_max_full(policy, schedule)
    view = {key: policy.get(key, default)
            for key, default in (('daily', 7), ('weekly', 4), ('monthly', 3))}
    view['max_full'] = max_full
    view['mode'] = 'count' if max_full else 'gfs'
    return view


def retention_view(config):
    """Per-storage retention plus local disk use, for the panel's Saklama form."""
    cap = int(config.guards.get('max_local_bytes') or 0)
    try:
        usage = shutil.disk_usage(str(config.root if config.root.exists() else config.root.parent))
        disk = {'total_bytes': usage.total, 'free_bytes': usage.free}
    except OSError:
        disk = {'total_bytes': None, 'free_bytes': None}
    try:
        used = local_usage_bytes(config.root)
    except OSError:
        used = None
    return {'local': _policy_view(config.retention, config.schedule),
            'remote': _policy_view(config.keep_remote, config.schedule),
            'max_local_gb': (cap // (1024 ** 3)) if cap else None,
            'local_bytes': used, 'disk': disk}


def normalize_retention_request(value):
    """Panel retention form -> (retention, keep_remote, max_local_bytes)."""
    if not isinstance(value, dict):
        raise BackupError('invalid_input', 'retention must be an object')
    unknown = set(value) - {'local', 'remote', 'max_local_gb'}
    if unknown:
        raise BackupError('invalid_input', 'retention has unknown keys')
    policies = []
    for name in ('local', 'remote'):
        item = value.get(name)
        if not isinstance(item, dict) or set(item) - {'mode', 'daily', 'weekly', 'monthly', 'max_full'}:
            raise BackupError('invalid_input', 'retention.%s must be an object' % name)
        mode = item.get('mode')
        if mode not in ('count', 'gfs'):
            raise BackupError('invalid_input', 'retention.%s.mode must be count or gfs' % name)
        policy = {'keep_last': 2, 'min_runs': 2}
        try:
            for key, default, limit in (('daily', 7, 3650), ('weekly', 4, 520), ('monthly', 3, 120)):
                policy[key] = _int(item.get(key, default), name + '.' + key, 0, limit)
            if mode == 'count':
                policy['max_full'] = _int(item.get('max_full'), name + '.max_full', 1, 100)
            validate_retention(policy, name)
        except BackupError as error:
            raise BackupError('invalid_input', error.detail) from None
        policies.append(policy)
    gb = value.get('max_local_gb')
    if gb is not None and (isinstance(gb, bool) or not isinstance(gb, int) or not 0 <= gb <= 100000):
        raise BackupError('invalid_input', 'max_local_gb must be 0..100000')
    return policies[0], policies[1], (gb or 0) * (1024 ** 3)


CONFIG_SET_KEYS = {'schedule', 'settings', 'retention'}


def config_set(options, *, config_path=None, executor=None, dropin=None):
    """Replace the schedule and/or settings (unknown keys rejected) and apply the timer."""
    unknown = set(options) - CONFIG_SET_KEYS
    if unknown or not options:
        raise BackupError('invalid_input', 'config-set accepts schedule, settings and/or retention')
    config = load_config(config_path)
    raw = dict(config.raw)
    if 'schedule' in options:
        schedule = options['schedule']
        if not isinstance(schedule, dict):
            raise BackupError('invalid_input', 'schedule must be an object')
        try:
            normalized = normalize_schedule(dict(schedule))
        except BackupError as error:
            raise BackupError('invalid_input', error.detail) from None
        if normalized['storage'] in ('remote', 'both') and not config.is_remote:
            raise BackupError('invalid_input', 'remote storage needs a configured remote target')
        normalized.pop('daily_at', None)
        raw['schedule'] = normalized
    if 'settings' in options:
        settings = options['settings']
        if not isinstance(settings, dict):
            raise BackupError('invalid_input', 'settings must be an object')
        settings = dict(settings)
        min_free_mb = settings.pop('min_free_mb', None)
        try:
            raw['settings'] = normalize_settings(settings)
        except BackupError as error:
            raise BackupError('invalid_input', error.detail) from None
        if min_free_mb is not None:
            if isinstance(min_free_mb, bool) or not isinstance(min_free_mb, int) \
                    or not 0 <= min_free_mb <= 10 * 1024 * 1024:
                raise BackupError('invalid_input', 'min_free_mb must be 0..10485760')
            raw['guards'] = dict(raw.get('guards') or {}, min_free_bytes=min_free_mb * 1024 * 1024)
    if 'retention' in options:
        local, remote, cap = normalize_retention_request(options['retention'])
        raw['retention'] = local
        raw['keep_remote'] = remote
        guards = dict(raw.get('guards') or {})
        if cap:
            guards['max_local_bytes'] = cap
        else:
            guards.pop('max_local_bytes', None)
        raw['guards'] = guards
        # The per-storage counts replace the old single schedule value.
        schedule = dict(raw.get('schedule') or {})
        if schedule.get('max_full_backups') is not None:
            schedule['max_full_backups'] = None
            raw['schedule'] = schedule
    updated = _write_config(raw, config_path)
    applied = apply_schedule(updated, executor=executor, dropin=dropin)
    return dict(config_view(updated), applied=applied)


# --------------------------------------------------------------------------- verbs

def prune_runs(options=None, *, config=None, state=None, target=None, now=None):
    """Apply the GFS policy to the local tree and, when configured, the remote."""
    options = dict(options or {})
    config = config or load_config(options.get('config'))
    state = state if state is not None else PgState(SystemExecutor())
    target = target or make_target(config.target_config())
    now = now or utcnow()
    infos = [info for info in state.runs() if info.snapshot]
    if not infos:
        infos = _scan_local_runs(config.root)
    local_pruned, skipped, _classes = apply_local_prune(config, target, state, infos, now=now)
    remote_pruned = []
    if config.is_remote and config.prune_remote:
        remote_pruned = prune_remote(target, config.keep_remote, now=now,
                                     max_full=policy_max_full(config.keep_remote, config.schedule),
                                     root=config.root)
    return {'status': 'ok', 'pruned': local_pruned, 'skipped': skipped,
            'remote_pruned': remote_pruned}


def list_runs(target_root, limit=30):
    root = Path(target_root)
    runs_dir = root / 'runs'
    runs = []
    if runs_dir.is_dir():
        for entry in sorted(runs_dir.iterdir(), reverse=True):
            if entry.name.startswith('.') or not entry.is_dir():
                continue
            try:
                manifest = read_manifest(entry)
            except BackupError:
                manifest = {}
            meta = manifest_meta(entry)
            runs.append({
                'snapshot': entry.name,
                'run_id': manifest.get('run_id'),
                'started_at': manifest.get('started_at'),
                'finished_at': manifest.get('finished_at'),
                'bytes': (manifest.get('totals') or {}).get('bytes', 0),
                'artifact_count': len([a for a in manifest.get('artifacts') or []
                                       if a.get('status') == 'ok']),
                'complete': bool(manifest.get('complete')),
                'verified': (entry / 'verified.json').is_file(),
                'type': meta['type'], 'chain_id': meta['chain_id'],
                'parent_run': meta['parent_run'], 'comment': meta['comment'],
                'storage': meta['storage'] or 'local', 'warnings': meta['warnings'][:20],
                'remote_only': (entry / REMOTE_ONLY_MARK).is_file(),
            })
    latest = None
    if (root / 'latest').exists():
        latest = os.path.basename(os.path.realpath(root / 'latest'))
    return {'status': 'ok', 'runs': runs[:int(limit or 30)], 'latest': latest,
            'total_bytes': sum(item['bytes'] for item in runs)}


def _stdin_is_tty(stream):
    """True only for a real terminal; pipes, files and /dev/null are not TTYs."""
    try:
        return bool(stream.isatty())
    except (AttributeError, OSError, ValueError):
        return False


def read_stdin(stream=None, verb=None):
    # A terminal never reaches EOF, so `cloudpanel-backup run` typed by hand
    # would block forever in read(). Fail before touching the stream.
    if verb is not None and _stdin_is_tty(stream if stream is not None else sys.stdin):
        if verb in INPUT_OPTIONAL_VERBS:
            return {}
        raise BackupError('invalid_input',
                          '%s requires a JSON object on stdin, not a terminal' % verb)
    data = (sys.stdin if stream is None else stream).read(MAX_STDIN + 1)
    if len(data) > MAX_STDIN:
        raise BackupError('invalid_input', 'stdin payload is too large')
    if not data.strip():
        return {}
    try:
        value = json.loads(data)
    except ValueError:
        raise BackupError('invalid_input', 'stdin must be a JSON object') from None
    if not isinstance(value, dict):
        raise BackupError('invalid_input', 'stdin must be a JSON object')
    return value


VERIFY_DRAIN_LIMIT = 50


def drain_pending_verifies(state, options, limit=VERIFY_DRAIN_LIMIT):
    """Run every queued verify job in one bounded, idempotent pass.

    The API only queues one job per verify request; the `drain` verb, run by a
    2-minute timer, sweeps the queue. `run` never drains: a queued verify must
    not replace the nightly backup, and a verify request must not start one.
    `verify_done` moves each job to a terminal state, so a repeated pass cannot
    re-run it; `limit` bounds a stuck/duplicated queue. Returns the last result, or None when nothing was
    queued.
    """
    last = None
    for _ in range(limit):
        pending = state.pending_verify()
        if not pending:
            break
        job_id, run_id = pending
        target_root = Path(options.get('root') or str(load_config(options.get('config')).root))
        manifest_run = None
        try:
            snapshot = state.snapshot_for(run_id)
            run_dir = resolve_run(target_root, snapshot or 'latest')
            manifest = read_manifest(run_dir)
            result = verify_run(run_dir)
            manifest_run = manifest.get('run_id')
        except BackupError as error:
            result = {'status': 'failed', 'errors': [error.detail or error.code]}
        except Exception as error:  # never abort the pass and orphan the tail
            result = {'status': 'failed', 'errors': [scrub(error) or 'verification failed']}
        # Redact once at the boundary so every state backend records the real
        # cause without a secret, then always make the queued job terminal even
        # if the run bookkeeping fails.
        detail = scrub('; '.join(result.get('errors') or []) or 'ok')
        if manifest_run:
            try:
                state.mark_verified(manifest_run, detail, result['status'] != 'ok',
                                    job_id=job_id)
            except Exception:
                pass
        state.verify_done(job_id, 'succeeded' if result['status'] == 'ok' else 'failed',
                          detail)
        last = result
    return last


def _stop_requested(_signum, _frame):
    """SIGTERM (TimeoutStartSec, shutdown): unwind once so take_run removes its
    staging directory and closes the run row instead of leaving it `running`."""
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    raise BackupError('interrupted', 'stopped by SIGTERM (time limit or shutdown)')


def main(argv=None, stdin=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if len(argv) != 1 or argv[0] not in VERBS:
        print(json.dumps({'status': 'failed', 'error': 'usage: cloudpanel-backup <%s>' % '|'.join(VERBS)}))
        return EXIT_INVALID
    verb = argv[0]
    try:
        options = read_stdin(stdin, verb)
        if verb == 'drain':
            # Queue-only sweep used by the timer; a failing artifact is recorded
            # on the job/run (and alerted by monitoring), not returned as a unit
            # failure, so one corrupt backup cannot fail the service every tick.
            state = PgState(SystemExecutor())
            try:
                recover_interrupted(state)
            except Exception:  # noqa: BLE001 - the next sweep tries again
                pass
            result = drain_pending_verifies(state, options)
            print(json.dumps(result if result is not None else
                             {'status': 'ok', 'drained': 0}))
            return EXIT_OK
        if verb == 'run':
            previous = signal.signal(signal.SIGTERM, _stop_requested)
            try:
                result = take_run(options)
            finally:
                signal.signal(signal.SIGTERM, previous)
            print(json.dumps(result))
            if result['status'] in ('succeeded', 'skipped'):
                return EXIT_OK
            return EXIT_BUSY if result.get('error_code') == 'busy' else EXIT_FAILED
        if verb == 'list':
            config = load_config(options.get('config')) if options.get('config') else None
            root = options.get('root') or (str(config.root) if config else '/var/backups/cloudpanel')
            print(json.dumps(list_runs(root, options.get('limit') or 30), default=str))
            return EXIT_OK
        if verb == 'verify':
            if options.get('config'):
                config = load_config(options.get('config'))
            elif Path(CONFIG_DEFAULT).is_file():
                # The scheduled drill and the runbook command pass an empty
                # object on stdin; fall back to the host config so the result is
                # recorded in backup_runs (verified_at) instead of being lost.
                try:
                    config = load_config(None)
                except BackupError:
                    config = None
            else:
                config = None
            if options.get('from') == 'remote' or options.get('remote') is True:
                if config is None:
                    raise BackupError('config_invalid', 'remote verify requires backup configuration')
                remote_target = make_target(config.target_config())
                result = verify_remote_run(remote_target, options.get('run'),
                                           executor=SystemExecutor())
                print(json.dumps(result))
                return EXIT_OK if result['status'] == 'ok' else EXIT_FAILED
            root = Path(options.get('root') or (str(config.root) if config else '/var/backups/cloudpanel'))
            if options.get('pending') is True:
                if config is None:
                    raise BackupError('config_invalid', 'pending verify requires backup configuration')
                result = verify_pending(root, PgState(SystemExecutor()))
                print(json.dumps(result))
                return EXIT_OK if result['status'] == 'ok' else EXIT_FAILED
            result = verify_run(resolve_run(root, options.get('run') or 'latest'))
            if config:
                try:
                    PgState(SystemExecutor()).mark_verified(
                        read_manifest(resolve_run(root, options.get('run') or 'latest')).get('run_id'),
                        '; '.join(result.get('errors') or []) or 'ok',
                        result['status'] != 'ok')
                except Exception:
                    pass
            print(json.dumps(result))
            return EXIT_OK if result['status'] == 'ok' else EXIT_FAILED
        if verb == 'prune':
            config = load_config(options.get('config')) if options.get('config') else load_config(None)
            result = prune_runs(options, config=config)
            print(json.dumps(result, default=str))
            return EXIT_OK
        if verb == 'backfill':
            # Derived index repair only: reads manifests, writes coverage and
            # missing artifact ciphers. Never copies or deletes an artifact.
            config = _host_config(options) or load_config(None)
            with FileLock(LOCK_DEFAULT):
                result = backfill_index(options, config=config)
            print(json.dumps(result, default=str))
            return EXIT_OK if result.get('status') == 'ok' else EXIT_FAILED
        if verb == 'restore':
            config = load_config(options.get('config')) if options.get('config') else None
            root = Path(options.get('root') or (str(config.root) if config else '/var/backups/cloudpanel'))
            result = restore(root, options, config=config)
            print(json.dumps(result, default=str))
            return EXIT_OK if result['status'] in ('dry-run', 'restored') else EXIT_FAILED
        if verb in ('restore-site', 'restore-file', 'restore-db'):
            config = _host_config(options)
            # These verbs never accept a caller-supplied root or jail: the
            # reviewed config (or the compiled default) is authoritative.
            handler = {'restore-site': restore_site, 'restore-file': restore_file,
                       'restore-db': restore_database}[verb]
            with FileLock(RESTORE_LOCK), FileLock(LOCK_DEFAULT):
                result = handler(options, config=config)
            print(json.dumps(result, default=str))
            return EXIT_OK if result.get('status') in ('restored',) else EXIT_FAILED
        if verb == 'artifact-copy':
            config = _host_config(options)
            result = artifact_copy(options, config=config)
            print(json.dumps(result, default=str))
            return EXIT_OK
        if verb == 'site-artifact-copy':
            config = _host_config(options)
            result = site_artifact_copy(options, config=config)
            print(json.dumps(result, default=str))
            return EXIT_OK
        if verb == 'remote-list':
            config = _host_config(options) or load_config(None)
            result = remote_list(options, config=config)
            print(json.dumps(result, default=str))
            return EXIT_OK if result.get('status') == 'ok' else EXIT_FAILED
        if verb == 'encryption-status':
            print(json.dumps(encryption_status(load_config(None))))
            return EXIT_OK
        if verb == 'encryption-set':
            with FileLock(LOCK_DEFAULT), FileLock(CONFIG_LOCK):
                result = encryption_set(options)
            print(json.dumps(result))
            return EXIT_OK
        if verb == 'config-get':
            print(json.dumps(config_view(load_config(None))))
            return EXIT_OK
        if verb == 'config-set':
            with FileLock(CONFIG_LOCK):
                result = config_set(options)
            print(json.dumps(result))
            return EXIT_OK
        if verb == 'schedule-apply':
            # Deploy hook: (re)write the timer drop-in from backup.json.
            result = apply_schedule(load_config(None))
            print(json.dumps(dict(result, status='ok')))
            return EXIT_OK
        if verb == 'delete-runs':
            config = _host_config(options) or load_config(None)
            with FileLock(LOCK_DEFAULT):
                result = delete_runs(options, config=config)
            print(json.dumps(result, default=str))
            if result.get('error') == 'has_dependents':
                return EXIT_BUSY
            return EXIT_OK if result.get('status') == 'ok' else EXIT_FAILED
        if verb == 'restore-run':
            config = _host_config(options)
            with FileLock(RESTORE_LOCK), FileLock(LOCK_DEFAULT):
                result = restore_run(options, config=config)
            print(json.dumps(result, default=str))
            return EXIT_OK if result.get('status') == 'restored' else EXIT_FAILED
        if verb == 'restore-mailbox':
            config = _host_config(options)
            # Merge-only single-mailbox restore; same locks as every restore.
            with FileLock(RESTORE_LOCK), FileLock(LOCK_DEFAULT):
                result = restore_mailbox(options, config=config)
            print(json.dumps(result, default=str))
            return EXIT_OK if result.get('status') == 'restored' else EXIT_FAILED
        if verb == 'key-restore':
            print(json.dumps(key_restore(options)))
            return EXIT_OK
        if verb == 'remote-pull':
            config = _host_config(options) or load_config(None)
            with FileLock(LOCK_DEFAULT):
                result = remote_pull(options, config=config)
            print(json.dumps(result, default=str))
            return EXIT_OK if result.get('status') == 'pulled' else EXIT_FAILED
    except Busy:
        print(json.dumps({'status': 'failed', 'error_code': 'busy'}))
        return EXIT_BUSY
    except BackupError as error:
        code = {'not_found': EXIT_NOT_FOUND, 'invalid_input': EXIT_INVALID,
                'config_invalid': EXIT_INVALID}.get(error.code, EXIT_FAILED)
        print(json.dumps({'status': 'failed', 'error': error.code, 'detail': error.detail}))
        return code
    except Exception:
        print(json.dumps({'status': 'failed', 'error': 'internal'}))
        return EXIT_FAILED
    return EXIT_INVALID


if __name__ == '__main__':
    sys.exit(main())
