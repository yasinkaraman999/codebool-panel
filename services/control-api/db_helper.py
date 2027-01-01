#!/usr/bin/python3 -I
"""Root database boundary for per-site MariaDB databases.

Exact argv only: the verb and its arguments are matched against a literal
allowlist, identifiers are revalidated here (never only in the API), and the
database password arrives on stdin as JSON and never touches argv, the
environment, a file we write or the audit log.

Truth is read from PostgreSQL through the local `postgres` peer account
(`runuser -u postgres -- psql`), the same pattern site_helper uses. psql only
performs `:'var'` interpolation for SQL that it reads from a file or stdin:
`-c` hands the string straight to the server, so a `:'name'` reaches the parser
verbatim and every call dies with `syntax error at or near ":"`. Statements are
therefore never passed with `-c`; they are written to stdin and psql is invoked
with `--file=-`, with the values supplied as `--set=name=value` variables (never
concatenated into SQL). MariaDB is driven through the `mariadb`/`mysql` CLI with
a root-only defaults-file that is copied to a 0600 temporary file for the
lifetime of one call and unlinked afterwards. That keeps master credentials out
of argv and shell history; no shell is ever spawned (`shell=` is never used).
"""
import contextlib
import fcntl
import gzip
import ipaddress
import secrets
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from uuid import UUID

# `-I` drops the script directory from sys.path, but the shared module
# (bridge_db) is installed next to this helper. Add back only that directory.
sys.path.insert(0, str(Path(__file__).resolve().parent))

import bridge_db

try:
    import grp
except ImportError:  # pragma: no cover - non-POSIX hosts only
    grp = None

PG_DATABASE = 'cloudpanel_control'
PG_RUNUSER = '/usr/sbin/runuser'
PG_PSQL = '/usr/bin/psql'
CLIENTS = ('/usr/bin/mariadb', '/usr/bin/mysql')
DUMPERS = ('/usr/bin/mariadb-dump', '/usr/bin/mysqldump')
CHECKERS = ('/usr/bin/mariadb-check', '/usr/bin/mysqlcheck')
# One-shot exports for the panel download. root:controlapi 0770: the helper
# creates each file with O_EXCL|O_NOFOLLOW and hands it to controlapi 0600;
# the API streams it once and unlinks it. Anything older than an hour is swept.
EXPORT_DIR = Path('/var/lib/cloudpanel-db-export')
EXPORT_GROUP = 'controlapi'
EXPORT_MAX_AGE = 3600
EXPORT_MAX_RAW = 2 * 1024 * 1024 * 1024
IMPORT_DIR = Path('/var/lib/cloudpanel-db-import')
IMPORT_NAME = re.compile(r'\A[0-9a-f]{32}\.sql(?:\.gz)?\Z')
IMPORT_MAX_RAW = 2 * 1024 * 1024 * 1024
IMPORT_TIMEOUT = 900
EXPORT_NAME = re.compile(r'\A[0-9a-f]{32}\.sql\.gz\Z')
CHECK_LINE_MAX = 200
# Root-only credential file in MariaDB option-file format ([client] with
# user/password/host). CloudPanel's db.sq3 stores site rows only, so the
# rotated master password is kept in this separate 0600 root file instead of
# parsing or mutating CloudPanel's application database.
MASTER_CNF = Path('/etc/cloudpanel-control/mariadb-admin.cnf')
WORK_DIR = Path('/run/cloudpanel-db-helper')
DUMP_DIR = Path('/var/lib/cloudpanel-db-dumps')
ADMISSION_LOCK = '/run/lock/cloudpanel-db-create.lock'
FIREWALL = '/usr/local/sbin/cloudpanel-firewall'
AUDIT_LOG = Path('/var/log/cloudpanel-db-helper.log')
AUDIT_MODE = 0o640
AUDIT_GROUP = 'adm'
# In-helper cap: the log is renamed to `<name>.1` once it reaches this size, so
# rotation works even when no logrotate run has happened yet. logrotate is still
# installed for weekly compression/retention of the `.1` chain.
AUDIT_MAX_BYTES = 5 * 1024 * 1024

# Per-site cap for a site without a plan limit (legacy sites, or a snapshot
# without max_databases). Otherwise the subscription's limit applies.
SITE_DATABASE_QUOTA = 3
IDENTIFIER = re.compile(r'\A[a-z][a-z0-9-]{2,30}\Z')
PSQL_VARIABLE = re.compile(r'\A[a-z][a-z0-9_]{0,30}\Z')
# Dump file names are `{site_id}-{database}-{UTC stamp}.sql`; the trailing stamp
# keeps the name parse unambiguous because a database identifier cannot contain
# an uppercase `T` or `Z`.
DUMP_NAME = re.compile(r'\A([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})'
                       r'-([a-z][a-z0-9-]{2,30})-(\d{8}T\d{6}Z)\.sql\Z')
DUMP_MAX_AGE = 30 * 24 * 3600   # prune anything older than 30 days
DUMP_MIN_AGE = 24 * 3600        # never delete a dump younger than 24 hours
DUMP_KEEP_NEWEST = 10           # keep at most the 10 newest dumps per database
# Platform naming convention, mirrored from db_api.allocation(): databases are
# `db-<first 8 hex of the site id>-<sequence>` and accounts are
# `cp-<first 6 hex>-<sequence>`. The inventory verb reports only names that fit
# this shape, so it never echoes arbitrary server database/user names.
INVENTORY_DATABASE = re.compile(r'\Adb-([0-9a-f]{8})-(\d{1,3})\Z')
INVENTORY_USER = re.compile(r'\Acp-([0-9a-f]{6})-(\d{1,3})\Z')
MAX_STDIN = 4096
MAX_LOG = 512
# Audit records are bounded on the values, never on the encoded line: slicing
# JSON text drops the closing brace and produces an unparseable record.
AUDIT_METADATA = ('at', 'verb')
CHARSET = 'utf8mb4'
COLLATION = 'utf8mb4_unicode_ci'
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8', 'HOME': '/root'}
SESSION_SQL_MODE = ('SET SESSION sql_mode = REPLACE(@@sql_mode, \'NO_BACKSLASH_ESCAPES\', \'\');\n')
# Owner dumps must have. The helper runs as root, so this is 0 on the host; it
# is captured once at import so a monkeypatched geteuid cannot change the rule.
DUMP_OWNER_UID = os.geteuid()

EXIT_OK = 0
EXIT_INTERNAL = 1
EXIT_INVALID = 2
EXIT_NOT_FOUND = 3
EXIT_CONFLICT = 4

# verb -> exact number of positional arguments. No flags, no aliases.
ARITY = {'init-schema': 0, 'create': 3, 'delete': 2, 'list': 1, 'verify': 2,
         'rotate': 2, 'prune-dumps': 0, 'inventory': 1,
         'stats': 2, 'check': 2, 'export': 2, 'import': 3,
         'web-grant': 2, 'web-revoke': 2,
         'sizes': 0, 'write-lock': 2, 'write-unlock': 2,
         'rehost': 1, 'remote-sync': 2}
EXPECTED_COLUMNS = ('id', 'site_id', 'name', 'username', 'charset', 'status',
                    'created_at', 'created_by', 'deleted_at', 'last_error',
                    'account_host')
# Db-scoped privilege list (plan §2): everything a normal web app needs for
# migrations/views/triggers. No FILE/PROCESS (global-only anyway), no EXECUTE
# (definer-routine escalation) and no EVENT (scheduler abuse). No GRANT OPTION.
PRIVILEGES = ('select', 'insert', 'update', 'delete', 'create', 'drop', 'alter',
              'index', 'create temporary tables', 'lock tables', 'references',
              'create view', 'show view', 'trigger')
DB_KINDS = ('php', 'node', 'python', 'dotnet')
# Subscription database size limit (max_db_mb, docs/service-plans.md §9): over
# the plan value * 1.05 the API asks for `write-lock`; the accounts of that one
# database keep only what is needed to read and to clean up (SELECT, DELETE,
# DROP/TRUNCATE, SHOW VIEW, LOCK TABLES, CREATE TEMPORARY TABLES). `write-unlock`
# grants the full PRIVILEGES list back. Both are idempotent: the GRANT of the
# kept set runs first so the REVOKE always finds the mysql.db row.
LOCK_KEEP = ('select', 'delete', 'drop', 'show view', 'lock tables',
             'create temporary tables')
LOCK_REVOKE = tuple(p for p in PRIVILEGES if p not in LOCK_KEEP)
# Never measured, never granted on: MariaDB's own schemas.
SYSTEM_SCHEMAS = ('mysql', 'information_schema', 'performance_schema', 'sys')


class InvalidInput(Exception):
    pass


class NotFound(Exception):
    pass


class Conflict(Exception):
    pass


class InternalError(Exception):
    pass


def scrub(text, secret=None):
    """Remove a known secret, control bytes and escape sequences; bound length."""
    value = '' if text is None else str(text)
    value = re.sub(r'\x1b\[[0-9;]*[A-Za-z]', '', value)
    if secret:
        value = value.replace(secret, '[redacted]')
        # SQL errors often echo the backslash-escaped literal, not the raw value.
        escaped = secret.replace('\\', '\\\\').replace("'", "\\'")
        value = value.replace(escaped, '[redacted]')
    value = re.sub(r'(?i)(password|identified\s+by)\s*[=: ]+\S+', r'\1=[redacted]', value)
    value = ''.join(c for c in value if c in '\n\t' or ord(c) >= 32)
    return value[:MAX_LOG]


def audit_group_id():
    """gid of the `adm` group, or None when the host has no such group."""
    if grp is None:
        return None
    try:
        return grp.getgrnam(AUDIT_GROUP).gr_gid
    except (KeyError, OSError):
        return None


def rotate_audit_log():
    """Rename the audit log to `<name>.1` once it has reached the size cap.

    A single one-generation rename keeps the helper free of any external
    dependency. A non-regular log (symlink, directory) is left untouched so the
    helper never follows an attacker-supplied path.
    """
    try:
        info = AUDIT_LOG.lstat()
    except FileNotFoundError:
        return
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        return
    if info.st_size < AUDIT_MAX_BYTES:
        return
    os.replace(AUDIT_LOG, AUDIT_LOG.with_name(AUDIT_LOG.name + '.1'))


def audit_line(record):
    """Serialize `record` as one JSON line of at most MAX_LOG characters.

    The cap is applied by shortening string values before encoding. Truncating
    the encoded line instead would cut the closing brace, so a long `detail`
    (scrubbed SQL errors can be hundreds of characters) used to write invalid
    JSON and break every consumer of the audit log. The longest value is
    trimmed first, so identifiers and the timestamp survive.
    """
    line = json.dumps(record, separators=(',', ':'))
    while len(line) > MAX_LOG:
        trimmable = [key for key, value in record.items()
                     if isinstance(value, str) and value and key not in AUDIT_METADATA]
        if not trimmable:
            break
        key = max(trimmable, key=lambda name: len(record[name]))
        excess = len(line) - MAX_LOG
        record[key] = record[key][:max(0, len(record[key]) - excess)]
        line = json.dumps(record, separators=(',', ':'))
    return line


def audit(verb, **fields):
    """Append one bounded JSON line; never receives a password."""
    try:
        AUDIT_LOG.parent.mkdir(parents=True, exist_ok=True)
        rotate_audit_log()
        record = {'at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
                  'verb': verb, **fields}
        line = audit_line(record)
        data = (line + '\n').encode('utf-8')
        fd = os.open(AUDIT_LOG, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW,
                     AUDIT_MODE)
        try:
            os.fchmod(fd, AUDIT_MODE)
            gid = audit_group_id()
            if os.geteuid() == 0 and gid is not None:
                os.fchown(fd, 0, gid)
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view):]
        finally:
            os.close(fd)
    except OSError:
        pass


def validate_identifier(value):
    if not isinstance(value, str) or not IDENTIFIER.match(value):
        raise InvalidInput('Identifier must match ^[a-z][a-z0-9-]{2,30}$')
    return value


def validate_site_id(value):
    try:
        if not isinstance(value, str) or str(UUID(value)) != value:
            raise ValueError
    except (ValueError, AttributeError, TypeError):
        raise InvalidInput('Canonical UUID required')
    return value


def validate_password(value):
    if not isinstance(value, str) or not 16 <= len(value) <= 128:
        raise InvalidInput('Password must be 16-128 characters')
    if any(not 0x21 <= ord(c) <= 0x7e for c in value):
        raise InvalidInput('Password must be printable ASCII without spaces')
    return value


def quote_identifier(value):
    # Revalidated immediately before quoting; the grammar has no backticks.
    return '`' + validate_identifier(value) + '`'


def quote_account(value, host='localhost'):
    """Exact account host: `localhost` (socket) or one concrete bridge IP."""
    bridge_db.validate_account_host(host)
    return "'" + validate_identifier(value) + "'@'" + host + "'"


def quote_password(value):
    escaped = validate_password(value)
    escaped = escaped.replace('\\', '\\\\').replace("'", "\\'").replace('"', '\\"')
    escaped = escaped.replace('\x00', '\\0').replace('\n', '\\n')
    escaped = escaped.replace('\r', '\\r').replace('\x1a', '\\Z')
    return "'" + escaped + "'"


def privilege_list():
    return ', '.join(privilege.upper() for privilege in PRIVILEGES)


def lock_sql(name, account):
    """Read/delete-only grants on one database for one quoted account."""
    target = ' ON ' + quote_identifier(name) + '.* '
    return ('GRANT ' + ', '.join(p.upper() for p in LOCK_KEEP) + target + 'TO ' + account + ';\n'
            'REVOKE ' + ', '.join(p.upper() for p in LOCK_REVOKE) + target + 'FROM ' + account + ';\n')


def unlock_sql(name, account):
    """The original db-scoped privilege list (create_sql) again."""
    return 'GRANT ' + privilege_list() + ' ON ' + quote_identifier(name) + '.* TO ' + account + ';\n'


def create_sql(name, username, password, host='localhost'):
    """Three statements, all built from validated identifiers only."""
    # Force MySQL backslash escapes on: the password quoting below relies on
    # them, and a server-wide NO_BACKSLASH_ESCAPES would invert the meaning.
    account = quote_account(username, host)
    return (SESSION_SQL_MODE +
            'CREATE DATABASE ' + quote_identifier(name) +
            ' CHARACTER SET ' + CHARSET + ' COLLATE ' + COLLATION + ';\n'
            'CREATE USER ' + account + ' IDENTIFIED BY ' + quote_password(password) + ';\n'
            'GRANT ' + privilege_list() + ' ON ' + quote_identifier(name) + '.* TO ' + account + ';\n')


def rotate_sql(username, password, host='localhost'):
    """ALTER USER only; the account and its grants are left in place."""
    return (SESSION_SQL_MODE + 'ALTER USER ' + quote_account(username, host) +
            ' IDENTIFIED BY ' + quote_password(password) + ';\n')


def drop_sql(name, username, host='localhost'):
    # No `WITH GRANT OPTION`, no global scope, no other host.
    account = quote_account(username, host)
    return ('DROP USER IF EXISTS ' + account + ';\n'
            'DROP USER IF EXISTS ' + quote_account(import_account(username)) + ';\n'
            'DROP USER IF EXISTS ' + quote_account(web_account(name)) + ';\n'
            'DROP DATABASE IF EXISTS ' + quote_identifier(name) + ';\n')


def rollback_sql(name, username, host='localhost'):
    return ('DROP DATABASE IF EXISTS ' + quote_identifier(name) + ';\n'
            'DROP USER IF EXISTS ' + quote_account(username, host) + ';\n')


def validate_argv(argv):
    if not argv or argv[0] not in ARITY:
        raise InvalidInput('Unsupported operation')
    verb, args = argv[0], list(argv[1:])
    if len(args) != ARITY[verb]:
        raise InvalidInput('Wrong argument count')
    # inventory is the only verb that takes either a site id or the single
    # literal flag `--all`; nothing else may start with a dash.
    if verb == 'inventory' and args == ['--all']:
        return verb, args
    if any(not isinstance(a, str) or not a or a.startswith('-') for a in args):
        raise InvalidInput('Unsupported argument')
    if args and verb != 'init-schema':
        validate_site_id(args[0])
    return verb, args


def password_from_stream(stream):
    raw = stream.read(MAX_STDIN + 1)
    if len(raw) > MAX_STDIN:
        raise InvalidInput('Input too large')
    try:
        body = json.loads(raw.decode('utf-8'))
    except (ValueError, UnicodeDecodeError):
        raise InvalidInput('stdin must be a JSON object')
    if not isinstance(body, dict) or set(body) != {'password'}:
        raise InvalidInput('stdin must contain only "password"')
    return validate_password(body['password'])


def client():
    for path in CLIENTS:
        if os.access(path, os.X_OK):
            return path
    raise InternalError('MariaDB client not installed')


def dumper():
    for path in DUMPERS:
        if os.access(path, os.X_OK):
            return path
    raise InternalError('MariaDB dump client not installed')


def run(argv, stdin_text=None, timeout=90):
    # argv is a list; shell is never used and the environment is fixed.
    process = subprocess.run(argv, input=None if stdin_text is None else stdin_text.encode(),
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             env=ENV, cwd='/', timeout=timeout, check=False)
    if process.returncode != 0:
        detail = process.stderr.decode('utf-8', 'replace')
        raise InternalError(detail or 'Command failed')
    return process.stdout.decode('utf-8', 'replace')


@contextlib.contextmanager
def defaults_file():
    """Copy the root-only master CNF to a 0600 temp file, unlink afterwards."""
    try:
        info = MASTER_CNF.lstat()
    except FileNotFoundError:
        raise InternalError('Admin credential file missing')
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise InternalError('Admin credential file is not a regular file')
    if info.st_uid != 0 or info.st_mode & 0o077:
        raise InternalError('Admin credential file must be root-owned 0600')
    content = MASTER_CNF.read_bytes()
    WORK_DIR.mkdir(mode=0o700, exist_ok=True)
    work_info = WORK_DIR.lstat()
    if stat.S_ISLNK(work_info.st_mode) or work_info.st_uid != 0:
        raise InternalError('Work directory is not a root-owned directory')
    os.chmod(WORK_DIR, 0o700)
    fd, path = tempfile.mkstemp(prefix='client-', suffix='.cnf', dir=str(WORK_DIR))
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, content)
        os.fsync(fd)
    finally:
        os.close(fd)
    try:
        yield path
    finally:
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass


def mysql_argv(cnf):
    # --raw is required alongside --batch: without it the client escapes a tab
    # inside a value as the two characters `\t`, which makes the single-column
    # CONCAT row that mariadb_state() reads arrive as one tab-free field.
    return [client(), '--defaults-file=' + cnf, '--batch', '--raw',
            '--skip-column-names', '--default-character-set=utf8mb4']


def dump_argv(cnf, name, target):
    return [dumper(), '--defaults-file=' + cnf, '--single-transaction', '--routines',
            '--triggers', '--hex-blob', '--result-file=' + str(target),
            validate_identifier(name)]


def mysql(sql_text, timeout=90):
    with defaults_file() as cnf:
        return run(mysql_argv(cnf), stdin_text=sql_text, timeout=timeout)


def dump_database(name, target):
    with defaults_file() as cnf:
        run(dump_argv(cnf, name, target), timeout=300)


def psql_argv(params=()):
    """Exact psql argv, minus the runuser wrapper, for one statement on stdin.

    Values travel as `--set=name=value` psql variables so they are quoted by
    psql (single-quote doubling) instead of being spliced into the SQL text.
    `--file=-` makes psql read the statement from stdin, which is the only
    input mode in which psql substitutes `:'name'`. `-c` is deliberately absent:
    it skips interpolation and is what broke every statement that used a
    variable. No value here is a credential.
    """
    args = [PG_PSQL, '--no-psqlrc', '--quiet', '--no-align', '--tuples-only',
            '--set=ON_ERROR_STOP=1', '--dbname=' + PG_DATABASE]
    for key, value in params:
        if not isinstance(key, str) or not PSQL_VARIABLE.match(key):
            raise InvalidInput('Unsupported variable name')
        args.append('--set=' + key + '=' + str(value))
    args.append('--file=-')
    return args


def psql(query, params=(), timeout=30):
    argv = [PG_RUNUSER, '-u', 'postgres', '--'] + psql_argv(params)
    return run(argv, stdin_text=query, timeout=timeout).strip()


def psql_json(query, params=()):
    raw = psql(query, params)
    if not raw:
        raise InternalError('Database returned no result')
    try:
        return json.loads(raw)
    except ValueError:
        raise InternalError('Database returned malformed result')


def site_row(site_id):
    # Scalar subquery: a plain SELECT over zero rows prints nothing at all, so
    # psql_json() would turn "absent site" into an internal failure. The
    # subquery always yields one row, 'null' when the site does not exist.
    raw = psql_json("SELECT coalesce((SELECT json_build_object('kind',kind,'state',state)::text"
                    " FROM sites WHERE id=:'site_id'),'null')", (('site_id', site_id),))
    if raw is None:
        raise NotFound('Site not found')
    return raw


def account_host(kind):
    """`localhost` for PHP (socket), 127.0.0.1 for applications (TCP)."""
    return 'localhost' if kind == 'php' else '127.0.0.1'


def active_count(site_id):
    raw = psql("SELECT count(*)::text FROM site_databases"
               " WHERE site_id=:'site_id' AND status IN ('provisioning','ready','rotating')",
               (('site_id', site_id),))
    return int(raw or 0)


def plan_quota(site_id):
    """``(used, limit)`` of the site's subscription, or None without a plan limit.

    Read from the registry here, never taken from the caller. Same rule as
    db_api.quota_state: max_databases is a total over every site of the
    subscription, add-on packages are added to it and 0 means none allowed.
    """
    row = psql_json("SELECT coalesce((SELECT json_build_object("
                    "'base',sub.limits->'max_databases','addon',sub.addon_limits->'max_databases',"
                    "'used',(SELECT count(*) FROM site_databases d JOIN sites x ON x.id=d.site_id"
                    " WHERE x.subscription_id=sub.id"
                    " AND d.status IN ('provisioning','ready','deleting','rotating')))::text"
                    " FROM sites s JOIN subscriptions sub ON sub.id=s.subscription_id"
                    " WHERE s.id=:'site_id'),'null')", (('site_id', site_id),))
    if not isinstance(row, dict) or type(row.get('base')) is not int:
        return None
    addon = row.get('addon')
    return int(row.get('used') or 0), row['base'] + (addon if type(addon) is int and addon > 0 else 0)


def conflicts(name, username):
    # Reuse-aware: migration 008 replaced the hard UNIQUE constraints with
    # partial unique indexes over live rows (status <> 'deleted'), so a
    # soft-deleted row must not block a new create/reserve. Keep this predicate
    # in sync with the indexes.
    return psql_json("SELECT coalesce(json_agg(json_build_object('name',name,'username',username))::text,'[]')"
                     " FROM site_databases WHERE (name=:'name' OR username=:'username')"
                     " AND status<>'deleted'",
                     (('name', name), ('username', username)))


def reserve(site_id, name, username):
    # status is NOT NULL without a default in migration 007, so the reserved
    # row must name its initial state explicitly; one statement keeps the
    # reservation and the site-kind check in the same lock/transaction.
    # Applications are admitted only once the site is ready; PHP keeps its
    # historical behaviour (the API also requires ready).
    raw = psql("INSERT INTO site_databases(name,username,site_id,status)"
               " SELECT :'name',:'username',s.id,'provisioning' FROM sites s"
               " WHERE s.id=:'site_id' AND s.kind IN ('php','node','python','dotnet')"
               " AND (s.kind='php' OR s.state='ready')"
               " ON CONFLICT DO NOTHING RETURNING id::text",
               (('name', name), ('username', username), ('site_id', site_id)))
    return raw or None


def set_status(site_id, name, status, error=None, row_id=None):
    """Move exactly one registry row to `status`; never a soft-deleted twin.

    Migration 008 replaced the hard UNIQUE constraints with partial unique
    indexes over live rows only, so a name that was deleted and reserved again
    has two rows. Filtering by site_id+name alone therefore flipped both rows:
    the create transition resurrected the deleted twin and the UPDATE died on
    `site_databases_name_live` after MariaDB had already created the account.

    Callers pass the id that reserve()/database_row() already read, which
    addresses the row directly. The `status<>'deleted'` predicate keeps a
    missing id safe and matches the partial index. Either way exactly one row
    must change; any other count is a registry conflict, not an internal error.
    """
    predicate = "site_id=:'site_id' AND name=:'name' AND status<>'deleted'"
    params = [('status', status), ('error', scrub(error) if error else ''),
              ('site_id', site_id), ('name', name)]
    if row_id is not None:
        predicate = "id=:'row_id'::uuid AND " + predicate
        params.append(('row_id', row_id))
    changed = psql("UPDATE site_databases SET status=:'status', last_error=nullif(:'error',''),"
                   " deleted_at=CASE WHEN :'status'='deleted' THEN now() ELSE deleted_at END"
                   " WHERE " + predicate + " RETURNING id::text", tuple(params))
    # RETURNING emits one line per updated row, so this count is the rowcount.
    if len(changed.splitlines()) != 1:
        raise Conflict('Database registry row is not uniquely live')


def set_account_host(site_id, row_id, host):
    bridge_db.validate_account_host(host)
    changed = psql("UPDATE site_databases SET account_host=:'host'"
                   " WHERE id=:'row_id'::uuid AND site_id=:'site_id'"
                   " RETURNING id::text",
                   (('host', host), ('row_id', row_id), ('site_id', site_id)))
    if len(changed.splitlines()) != 1:
        raise Conflict('Database registry row is not uniquely live')


def rehost(site_id):
    """Accounts follow the site's type: `localhost` for PHP, 127.0.0.1 for the
    types that connect over TCP. Password and grants stay. Repeatable, so a
    type change that is taken back calls it again."""
    kind = psql("SELECT kind FROM sites WHERE id=:'site_id'", (('site_id', site_id),)).strip()
    if kind not in DB_KINDS:
        raise Conflict('Site kind cannot own a database')
    host = account_host(kind)
    rows = psql_json("SELECT coalesce(json_agg(json_build_object('id',id,'name',name,'username',username,"
                     "'account_host',account_host) ORDER BY created_at)::text,'[]') FROM site_databases"
                     " WHERE site_id=:'site_id' AND status IN ('ready','failed')", (('site_id', site_id),))
    moved = []
    for row in rows:
        old = row['account_host']
        if old == host or old not in bridge_db.LOCAL_HOSTS:
            continue
        if mariadb_state(row['name'], row['username'], old)['users'] == 1:
            mysql(SESSION_SQL_MODE + 'RENAME USER ' + quote_account(row['username'], old) + ' TO '
                  + quote_account(row['username'], host) + ';\n')
        elif mariadb_state(row['name'], row['username'], host)['users'] != 1:
            raise Conflict('Database account is missing')
        set_account_host(site_id, row['id'], host)
        moved.append(row['name'])
    return {'status': 'ok', 'site_id': site_id, 'account_host': host, 'moved': moved}


def database_row(site_id, name):
    # Same scalar-subquery shape as site_row(): verify on a missing database
    # must reach NotFound (exit 3 / not_found), not "Database returned no
    # result" (exit 1 / internal).
    raw = psql_json("SELECT coalesce((SELECT json_build_object('id',id,'name',name,'username',username,"
                    "'status',status,'charset',charset,'account_host',account_host,"
                    "'write_locked',write_locked)::text"
                    " FROM site_databases WHERE site_id=:'site_id' AND name=:'name'"
                    " AND status<>'deleted'),'null')",
                    (('site_id', site_id), ('name', name)))
    if raw is None:
        raise NotFound('Database not found')
    return raw


def list_rows(site_id):
    rows = psql_json("SELECT coalesce(json_agg(json_build_object('name',name,'username',username,"
                     "'status',status,'charset',charset,'account_host',account_host,"
                     "'created_at',created_at)"
                     " ORDER BY created_at)::text,'[]')"
                     " FROM site_databases WHERE site_id=:'site_id' AND status<>'deleted'",
                     (('site_id', site_id),))
    return rows


# Read-only server inventory. Two labelled columns in one statement so the
# helper opens MariaDB exactly once; `--batch --raw` keeps every name verbatim.
# Accounts are reported for both the socket and the site bridge range.
INVENTORY_QUERY = ("SELECT 'db', SCHEMA_NAME FROM information_schema.SCHEMATA"
                   " UNION ALL"
                   " SELECT 'user', User FROM mysql.user"
                   " WHERE Host IN ('localhost','127.0.0.1') OR Host LIKE '172.30.0.%'"
                   " ORDER BY 1,2")


def parse_inventory(text):
    """Parse `kind<TAB>name` rows into {'databases': [...], 'users': [...]}."""
    report = {'databases': [], 'users': []}
    for line in ('' if text is None else str(text)).splitlines():
        line = line.rstrip('\r')
        kind, _, name = line.partition('\t')
        bucket = {'db': 'databases', 'user': 'users'}.get(kind)
        if bucket is not None and name:
            report[bucket].append(name)
    return report


def inventory(site_id=None):
    """Return only platform-convention names, never credentials or DDL.

    With a site id the database names must carry that site's 8-hex token and
    the accounts its 6-hex token; without one (`--all`) every convention-shaped
    name is reported. Names that do not fit the convention are dropped.
    """
    if site_id is None:
        database = INVENTORY_DATABASE
        account = INVENTORY_USER
    else:
        validate_site_id(site_id)
        token = site_id.replace('-', '')
        database = re.compile(r'\Adb-' + re.escape(token[:8]) + r'-\d{1,3}\Z')
        account = re.compile(r'\Acp-' + re.escape(token[:6]) + r'-\d{1,3}\Z')
    parsed = parse_inventory(mysql(INVENTORY_QUERY))
    return {'status': 'ok',
            'databases': sorted({n for n in parsed['databases'] if database.match(n)}),
            'users': sorted({n for n in parsed['users'] if account.match(n)})}


def mariadb_exists(name, username, host='localhost'):
    bridge_db.validate_account_host(host)
    query = ("SELECT CONCAT((SELECT COUNT(*) FROM information_schema.SCHEMATA"
             " WHERE SCHEMA_NAME='" + validate_identifier(name) + "'),',',"
             "(SELECT COUNT(*) FROM mysql.user WHERE User='" +
             validate_identifier(username) + "' AND Host='" + host + "'),',',"
             "(SELECT COUNT(*) FROM mysql.db WHERE Db='" +
             validate_identifier(name) + "' AND User='" +
             validate_identifier(username) + "' AND Host='" + host + "'))")
    parts = (mysql(query).strip() or '0,0,0').split(',')
    return tuple(int(p) for p in parts[:3])


def parse_state_row(text):
    """Parse the one-row `charset<TAB>users` result of the state query.

    Only real tab characters separate fields. With `--raw` the client emits the
    tab from CONCAT literally; without it the row contains the two characters
    ``\\t`` and therefore splits into one field. Malformed output is rejected
    with the field count only -- row values can name a database or user and are
    never echoed into an error or the audit log.
    """
    raw = ('' if text is None else str(text)).rstrip('\r\n')
    if not raw.strip():
        return {'charset': '-', 'users': 0}
    fields = raw.split('\t')
    if len(fields) != 2:
        raise InternalError('Malformed MariaDB state: expected 2 fields, got '
                            + str(len(fields)))
    charset, users = fields
    try:
        count = int(users)
    except ValueError:
        raise InternalError('Malformed MariaDB state: user count is not an integer'
                            ' (fields=2)')
    return {'charset': charset, 'users': count}


def mariadb_state(name, username, host='localhost'):
    bridge_db.validate_account_host(host)
    query = ("SELECT CONCAT(IFNULL((SELECT DEFAULT_CHARACTER_SET_NAME FROM information_schema.SCHEMATA"
             " WHERE SCHEMA_NAME='" + validate_identifier(name) + "'),'-'),'\\t',"
             "(SELECT COUNT(*) FROM mysql.user WHERE User='" +
             validate_identifier(username) + "' AND Host='" + host + "'))")
    return parse_state_row(mysql(query))


def parse_grants(text):
    return [re.sub(r'\s+', ' ', line).strip().rstrip(';')
            for line in text.splitlines() if line.strip()]


def grant_report(text, name, host=None, locked=False):
    """True only for the exact db-scoped privilege list and no global grants.

    `host` scopes the account row when known; the SHOW GRANTS text is the
    authority either way, so a row granted to a different host is not counted
    as this site's fixed-IP account.
    """
    rows = [re.sub(r'\s+', ' ', row.replace('`', '').strip().rstrip(';')).strip().lower()
            for row in parse_grants(text)]
    def scoped_row(row):
        return re.search(r'\bon ' + re.escape(name.lower()) + r'\.\*', row) is not None
    scoped = [row for row in rows if scoped_row(row)]
    global_rows = [row for row in rows
                   if re.search(r'\bon \*\.\*', row) and not row.startswith('grant usage on *.*')]
    expected = set(LOCK_KEEP) if locked else set(PRIVILEGES)
    exact = False
    for row in scoped:
        normalized = re.sub(r'\Agrant\s+', '', row)
        privileges = re.split(r'\s+on\s+' + re.escape(name.lower()) + r'\.\*', normalized)[0]
        granted = {part.strip() for part in privileges.split(',') if part.strip()}
        # `SHOW GRANTS` may fold the two table privileges into one line; set
        # comparison is the contract, order is not.
        if granted == expected:
            exact = True
    return {'db_grants': len(scoped),
            'privileges': sorted(expected),
            'write_locked': bool(locked),
            'all_privileges': exact,
            'grant_option': any('with grant option' in row for row in rows),
            'global_grants': len(global_rows),
            'ok': (len(scoped) == 1 and exact
                   and not any('with grant option' in row for row in rows) and not global_rows)}


def prepare_dump_dir():
    DUMP_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(DUMP_DIR, 0o700)
    info = DUMP_DIR.lstat()
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode) or info.st_uid != 0:
        raise InternalError('Dump directory is not a root-owned directory')


def secure_dump(path):
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode) or info.st_uid != 0:
        raise InternalError('Dump file is not a root-owned regular file')
    os.chmod(path, 0o600)
    if path.stat().st_size == 0:
        raise InternalError('Dump file is empty')


def dump_key(filename):
    """(site_id, database) parsed from a dump name, or None when it is not ours."""
    match = DUMP_NAME.match(filename)
    return (match.group(1), match.group(2)) if match else None


def dump_groups():
    """{key: [(path, mtime), ...]} for every well-formed root-owned dump file.

    The directory is only read, never created: a host that has never written a
    dump must not gain an empty directory as a side effect of pruning.
    """
    try:
        info = DUMP_DIR.lstat()
    except FileNotFoundError:
        return {}
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise InternalError('Dump directory is not a directory')
    groups = {}
    with os.scandir(DUMP_DIR) as entries:
        for entry in entries:
            key = dump_key(entry.name)
            if key is None or entry.is_symlink() or not entry.is_file(follow_symlinks=False):
                continue
            stats = entry.stat(follow_symlinks=False)
            # Only dumps owned by the helper's own uid are pruned; anything else
            # in the directory is left alone.
            if not stat.S_ISREG(stats.st_mode) or stats.st_uid != DUMP_OWNER_UID:
                continue
            groups.setdefault(key, []).append((Path(entry.path), stats.st_mtime))
    return groups


def prune_dumps(site_id=None, name=None, now=None):
    """Apply the dump retention policy, optionally for one database only.

    Policy, per database: a dump is removable when it is older than 30 days or
    ranks beyond the newest 10, and only once it is at least 24 hours old. The
    result carries counts only; names are never logged.
    """
    now = time.time() if now is None else now
    scope = (site_id, name) if site_id is not None else None
    report = {'pruned': 0, 'retained': 0, 'expired': 0, 'excess': 0}
    for key, entries in dump_groups().items():
        if scope is not None and key != scope:
            continue
        entries.sort(key=lambda item: item[1], reverse=True)
        for rank, (path, modified) in enumerate(entries):
            age = now - modified
            expired = age > DUMP_MAX_AGE
            excess = rank >= DUMP_KEEP_NEWEST
            if (expired or excess) and age >= DUMP_MIN_AGE:
                try:
                    path.unlink()
                except OSError:
                    report['retained'] += 1
                    continue
                report['pruned'] += 1
                report['expired' if expired else 'excess'] += 1
            else:
                report['retained'] += 1
    return report


@contextlib.contextmanager
def admission_lock():
    """Count and reserve as one step: an installation and a manual create of
    the same subscription must not both take the last free slot."""
    try:
        fd = os.open(ADMISSION_LOCK, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    except OSError as error:
        raise InternalError('Admission lock is unavailable: ' + scrub(str(error)))
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def create(site_id, name, username, password):
    validate_identifier(name)
    validate_identifier(username)
    validate_password(password)
    site = site_row(site_id)
    kind = site.get('kind')
    if kind not in DB_KINDS:
        raise Conflict('Site kind cannot own a database')
    # PHP readiness is enforced by the API (historical behaviour);
    # applications are admitted here only once provisioning is complete.
    if kind != 'php' and site.get('state') != 'ready':
        raise Conflict('Site must be ready before creating databases')
    host = account_host(kind)
    with admission_lock():
        used, limit = plan_quota(site_id) or (active_count(site_id), SITE_DATABASE_QUOTA)
        if used >= limit:
            raise Conflict('Site database quota reached')
        if conflicts(name, username):
            raise Conflict('Database name or username already reserved')
        exists = (mariadb_exists(name, username) if host == 'localhost'
                  else mariadb_exists(name, username, host))
        if any(exists):
            raise Conflict('Database or user already exists in MariaDB')
        row_id = reserve(site_id, name, username)
    if row_id is None:
        raise Conflict('Database name or username already reserved')
    try:
        mysql(create_sql(name, username, password, host))
        if host != 'localhost':
            set_account_host(site_id, row_id, host)
    except Exception as error:
        try:
            mysql(rollback_sql(name, username, host))
        except Exception:
            pass
        try:
            set_status(site_id, name, 'failed', scrub(str(error), password), row_id=row_id)
        except Exception:
            pass
        raise
    set_status(site_id, name, 'ready', row_id=row_id)
    return {'status': 'ok', 'site_id': site_id, 'database': name,
            'username': username, 'charset': CHARSET, 'account_host': host}


def delete(site_id, name):
    validate_identifier(name)
    row = database_row(site_id, name)
    if row['status'] in ('provisioning', 'rotating'):
        raise Conflict('Database is still being provisioned or rotated')
    host = row.get('account_host', 'localhost')
    # Delete means full removal (operator decision 2026-11-23): the API already
    # requires the exact database name as confirmation, so no pre-drop dump is
    # kept. Any older safety dump of this database is removed as well.
    set_status(site_id, name, 'deleting', row_id=row.get('id'))
    try:
        remote = remote_accounts(row)
        mysql(''.join('DROP USER IF EXISTS ' + remote_account(row['username'], item) + ';\n' for item in remote)
              + drop_sql(name, row['username'], host))
    except Exception as error:
        try:
            set_status(site_id, name, 'failed', str(error), row_id=row.get('id'))
        except Exception:
            pass
        raise
    set_status(site_id, name, 'deleted', row_id=row.get('id'))
    if remote:
        try:
            firewall_sync()
        except Exception as error:  # the firewall timer closes it within minutes
            audit('remote-sync', outcome='internal', site_id=site_id, detail=scrub(str(error)))
    removed = 0
    try:
        removed = purge_dumps(site_id, name)
    except Exception as error:
        audit('purge-dumps', outcome='internal', site_id=site_id,
              detail=scrub(str(error)))
    return {'status': 'ok', 'site_id': site_id, 'database': name,
            'username': row['username'], 'account_host': host,
            'dump': None, 'dumps_removed': removed}


def purge_dumps(site_id, name):
    """Remove every legacy safety dump of one database (full delete)."""
    removed = 0
    for path, _mtime in dump_groups().get((site_id, name), []):
        try:
            path.unlink()
            removed += 1
        except FileNotFoundError:
            pass
    return removed


def rotate(site_id, name, password):
    """Change the account password in place; never touches argv or the log."""
    validate_identifier(name)
    validate_password(password)
    row = database_row(site_id, name)
    host = row.get('account_host', 'localhost')
    exists = (mariadb_exists(name, row['username']) if host == 'localhost'
              else mariadb_exists(name, row['username'], host))
    database, account, _ = exists
    if not database or not account:
        raise NotFound('Database or user not found in MariaDB')
    mysql(rotate_sql(row['username'], password, host))
    remote_rotate(row)
    return {'status': 'ok', 'name': name, 'user': row['username'],
            'account_host': host}


def verify(site_id, name):
    validate_identifier(name)
    row = database_row(site_id, name)
    host = row.get('account_host', 'localhost')
    state = (mariadb_state(name, row['username']) if host == 'localhost'
             else mariadb_state(name, row['username'], host))
    grants = mysql('SHOW GRANTS FOR ' + quote_account(row['username'], host))
    report = grant_report(grants, name, host, locked=bool(row.get('write_locked')))
    report.update({'database': state['charset'] != '-',
                   'charset': state['charset'],
                   'user': state['users'] == 1,
                   'account_host': host,
                   'registry_status': row['status']})
    report['consistent'] = bool(report['database'] and report['charset'] == CHARSET
                               and report['user'] and report['ok'])
    report['status'] = 'ok' if report['consistent'] else 'inconsistent'
    report['site_id'] = site_id
    report['database_name'] = name
    return report


def init_schema():
    if os.geteuid() != 0:
        raise InternalError('Root required')
    prepare_dump_dir()
    table = psql("SELECT coalesce(to_regclass('public.site_databases')::text,'')")
    if table != 'site_databases':
        raise InternalError('site_databases missing; apply migration 007')
    version = psql("SELECT coalesce((SELECT version::text FROM schema_migrations"
                   " WHERE version=12),'')")
    if version != '12':
        raise InternalError('schema_migrations has no version 12; apply migration 012')
    columns = psql("SELECT string_agg(column_name,',' ORDER BY ordinal_position)"
                   " FROM information_schema.columns WHERE table_schema='public'"
                   " AND table_name='site_databases'")
    missing = [column for column in EXPECTED_COLUMNS if column not in columns.split(',')]
    if missing:
        raise InternalError('site_databases columns missing: ' + ','.join(missing))
    server = mysql('SELECT VERSION()')
    return {'status': 'ok', 'schema': 'site_databases', 'version': 12,
            'quota': 'plan', 'legacy_site_quota': SITE_DATABASE_QUOTA, 'charset': CHARSET,
            'network': bridge_db.NETWORK, 'gateway': bridge_db.GATEWAY,
            'mariadb': server.strip()[:64], 'dump_dir': str(DUMP_DIR)}


def checker():
    for path in CHECKERS:
        if os.access(path, os.X_OK):
            return path
    raise InternalError('MariaDB check client not installed')


def stats(site_id, name):
    """Table count and data+index bytes of one registered database."""
    validate_identifier(name)
    database_row(site_id, name)
    # name matches IDENTIFIER ([a-z0-9-]), so it is safe inside a quoted literal.
    raw = mysql("SELECT COUNT(*), COALESCE(SUM(data_length+index_length),0)"
                " FROM information_schema.tables WHERE table_schema='" + name + "';\n")
    parts = raw.strip().split('\t')
    try:
        tables, size = int(parts[0]), int(parts[1])
    except (IndexError, ValueError):
        raise InternalError('Unexpected statistics output')
    return {'status': 'ok', 'site_id': site_id, 'name': name,
            'tables': tables, 'size_bytes': size}


TABLE_TOKEN = re.compile(r'\A[A-Za-z0-9_$-]{1,64}\Z')


def parse_check(name, text):
    """Summarise mariadb-check output; table names are filtered to a safe shape."""
    prefix = name + '.'
    tables, current, issues = {}, None, []
    for line in text.splitlines()[:20000]:
        line = line.rstrip()
        if line.startswith(prefix):
            head, _, tail = line[len(prefix):].partition(' ')
            current = head if TABLE_TOKEN.match(head) else None
            if current:
                tables[current] = tail.strip() or ''
        elif current and line.strip():
            tables[current] = (tables[current] + ' ' + line.strip()).strip()
    ok = 0
    for table, status in tables.items():
        word = status.split()[-1] if status.split() else ''
        if word == 'OK' or status.endswith('OK') or 'status   : OK' in status:
            ok += 1
        elif len(issues) < 20:
            issues.append({'table': table, 'detail': status[:CHECK_LINE_MAX]})
    return {'tables': len(tables), 'ok': ok, 'issues': issues}


def check(site_id, name):
    """mariadb-check --check --auto-repair on one registered database."""
    validate_identifier(name)
    database_row(site_id, name)
    with defaults_file() as cnf:
        try:
            out = run([checker(), '--defaults-file=' + cnf, '--check', '--auto-repair',
                       validate_identifier(name)], timeout=170)
        except InternalError as exc:
            # Non-zero also means "a table has errors"; only a run that
            # reported no table at all is a real failure (connection, auth).
            out = str(exc.args[0] if exc.args else '')
            if not parse_check(name, out)['tables']:
                raise
    summary = parse_check(name, out)
    return dict({'status': 'ok', 'site_id': site_id, 'name': name}, **summary)


def _export_dir():
    if grp is None:
        raise InternalError('Group database unavailable')
    try:
        gid = grp.getgrnam(EXPORT_GROUP).gr_gid
    except KeyError:
        raise InternalError('Export group missing')
    EXPORT_DIR.mkdir(mode=0o770, parents=True, exist_ok=True)
    info = EXPORT_DIR.lstat()
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise InternalError('Export directory is not a directory')
    os.chown(EXPORT_DIR, 0, gid)
    os.chmod(EXPORT_DIR, 0o770)
    return gid


def sweep_exports(now=None):
    now = time.time() if now is None else now
    removed = 0
    for entry in os.scandir(EXPORT_DIR):
        try:
            info = entry.stat(follow_symlinks=False)
        except OSError:
            continue
        if not stat.S_ISREG(info.st_mode) and not stat.S_ISLNK(info.st_mode):
            continue
        if now - info.st_mtime > EXPORT_MAX_AGE:
            try:
                os.unlink(entry.path)
                removed += 1
            except OSError:
                pass
    return removed


def export(site_id, name):
    """Dump one registered database, gzip it into a one-shot controlapi file."""
    validate_identifier(name)
    database_row(site_id, name)
    gid = _export_dir()
    sweep_exports()
    WORK_DIR.mkdir(mode=0o700, exist_ok=True)
    work_info = WORK_DIR.lstat()
    if stat.S_ISLNK(work_info.st_mode) or work_info.st_uid != 0:
        raise InternalError('Work directory is not a root-owned directory')
    fd, raw_path = tempfile.mkstemp(prefix='export-', suffix='.sql', dir=str(WORK_DIR))
    os.close(fd)
    token = secrets.token_hex(16) + '.sql.gz'
    target = None
    try:
        dump_database(name, raw_path)
        if os.path.getsize(raw_path) > EXPORT_MAX_RAW:
            raise Conflict('Database is too large for a panel download')
        dirfd = os.open(str(EXPORT_DIR), os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0)
                        | getattr(os, 'O_NOFOLLOW', 0))
        try:
            out = os.open(token, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                          | getattr(os, 'O_NOFOLLOW', 0), 0o600, dir_fd=dirfd)
            target = token
            with os.fdopen(out, 'wb') as handle, open(raw_path, 'rb') as source:
                with gzip.GzipFile(fileobj=handle, mode='wb', compresslevel=6,
                                   filename='', mtime=0) as packed:
                    while True:
                        chunk = source.read(1024 * 1024)
                        if not chunk:
                            break
                        packed.write(chunk)
                handle.flush()
                os.fsync(handle.fileno())
                os.fchown(handle.fileno(), -1, gid)
                os.fchmod(handle.fileno(), 0o640)
            size = os.stat(token, dir_fd=dirfd, follow_symlinks=False).st_size
        finally:
            os.close(dirfd)
    except BaseException:
        if target:
            try:
                os.unlink(str(EXPORT_DIR / target))
            except OSError:
                pass
        raise
    finally:
        try:
            os.unlink(raw_path)
        except OSError:
            pass
    return {'status': 'ok', 'site_id': site_id, 'name': name, 'file': token,
            'bytes': size}



# Statements a customer dump may carry that a db-scoped account cannot (or
# must not) run. They are dropped line-wise; everything else is executed by a
# throwaway account that only has PRIVILEGES on this one database.
IMPORT_DROP = (
    re.compile(rb'^\s*(?:/\*!\d+\s*)?CREATE\s+DATABASE\b', re.I),
    re.compile(rb'^\s*USE\s+`?[^`;\s]+`?\s*;', re.I),
)
DEFINER_RE = (
    re.compile(rb'/\*!50013\s+DEFINER=`[^`]*`@`[^`]*`\s+SQL\s+SECURITY\s+DEFINER\s*\*/', re.I),
    re.compile(rb'DEFINER\s*=\s*`[^`]*`@`[^`]*`\s*', re.I),
    re.compile(rb'DEFINER\s*=\s*\S+@\S+\s+', re.I),
)


def web_account(name):
    """Account the panel's database web UI (Adminer) logs in with: `kw-` plus
    16 hex of sha256(database name). Site accounts are always `cp-<hex>-<n>`
    and import accounts end in `i`, so it cannot collide with either."""
    import hashlib
    digest = hashlib.sha256(validate_identifier(name).encode()).hexdigest()[:16]
    return validate_identifier('kw-' + digest)


# A web-UI session can hold this many connections at once (Adminer opens one
# per request; a few tabs are fine, a runaway loop is not).
WEB_MAX_CONNECTIONS = 5


def web_grant(site_id, name, password):
    """(Re)arm the web-UI account of one ready database with a fresh password.

    The account keeps existing between sessions (locked) so objects it defined
    (views, triggers) keep their definer; a new grant replaces the password,
    which also ends any older web session for this database."""
    validate_identifier(name)
    row = database_row(site_id, name)
    if row.get('status') != 'ready':
        raise Conflict('Database is not ready')
    account = quote_account(web_account(name))
    mysql(SESSION_SQL_MODE + 'CREATE USER IF NOT EXISTS ' + account + ' IDENTIFIED BY '
          + quote_password(password) + ';\n'
          'ALTER USER ' + account + ' IDENTIFIED BY ' + quote_password(password)
          + ' WITH MAX_USER_CONNECTIONS ' + str(WEB_MAX_CONNECTIONS) + ' ACCOUNT UNLOCK;\n'
          + (lock_sql(name, account) if row.get('write_locked') else unlock_sql(name, account)))
    return {'status': 'ok', 'site_id': site_id, 'name': name, 'username': web_account(name),
            'write_locked': bool(row.get('write_locked'))}


def web_revoke(site_id, name):
    """Lock the web-UI account with a forgotten password and end its connections.

    Works for a deleted database too (the account is then already gone), so the
    API sweeper can always close a session."""
    validate_identifier(name)
    user = web_account(name)
    account = quote_account(user)
    mysql(SESSION_SQL_MODE + 'ALTER USER IF EXISTS ' + account + ' IDENTIFIED BY '
          + quote_password(secrets.token_hex(24)) + ' ACCOUNT LOCK;\n')
    ids = mysql("SELECT id FROM information_schema.PROCESSLIST WHERE USER='" + user + "';\n")
    killed = 0
    for line in ids.split():
        if line.isdigit():
            try:
                mysql('KILL CONNECTION ' + line + ';\n')
                killed += 1
            except Exception:  # noqa: BLE001 - it may have ended on its own
                pass
    return {'status': 'ok', 'site_id': site_id, 'name': name, 'killed': killed}


# -- remote access (docs/database-remote.md) ---------------------------------
# The database's own user may also log in from the networks listed in the
# panel: one extra account per network, same password, always encrypted. The
# firewall opens the port for the same list, so either one alone keeps a
# stranger out. A remote account can hold this many connections, so that one
# program left running cannot use up the server's limit for all sites.
REMOTE_MAX_CONNECTIONS = 20
REMOTE_HOST = re.compile(r'\A(?:%|[0-9.]{7,15}(?:/[0-9.]{7,15})?)\Z')
PASSWORD_HASH = re.compile(r'\A\*[0-9A-F]{40}\Z')


def remote_host(network):
    """A panel network as the host part of a MariaDB account."""
    try:
        net = ipaddress.IPv4Network(network)
    except ValueError:
        raise InvalidInput('IPv4 network required')
    if net.prefixlen == 0:
        return '%'
    return str(net.network_address) if net.prefixlen == 32 else net.with_netmask


def remote_account(username, host):
    if not REMOTE_HOST.match(host):
        raise InvalidInput('Remote host is not valid')
    return "'" + validate_identifier(username) + "'@'" + host + "'"


def remote_accounts(row):
    """Hosts the database's user has besides the site's own one."""
    own = {*bridge_db.LOCAL_HOSTS, row.get('account_host') or 'localhost'}
    found = mysql("SELECT Host FROM mysql.user WHERE User='" + validate_identifier(row['username']) + "';\n")
    return sorted(host for host in found.split() if host not in own and REMOTE_HOST.match(host))


def password_hash(row):
    value = mysql("SELECT authentication_string FROM mysql.user WHERE User='" + validate_identifier(row['username'])
                  + "' AND Host='" + bridge_db.validate_account_host(row.get('account_host') or 'localhost') + "';\n").strip()
    if not PASSWORD_HASH.match(value):
        raise InternalError('Database account has no usable password')
    return value


def remote_rotate(row):
    """Remote accounts take over the password the site's account has now."""
    hosts = remote_accounts(row)
    if hosts:
        value = password_hash(row)
        mysql(''.join('ALTER USER ' + remote_account(row['username'], host) + " IDENTIFIED BY PASSWORD '" + value + "';\n"
                      for host in hosts))


def firewall_sync():
    run([FIREWALL, 'db-remote'])


def remote_sync(site_id, name):
    """Make accounts and firewall match what the panel lists. Repeatable."""
    validate_identifier(name)
    row = database_row(site_id, name)
    if row.get('status') != 'ready':
        raise Conflict('Database is not ready')
    networks = psql_json("SELECT coalesce(json_agg(h.network::text ORDER BY h.network)::text,'[]')"
                         " FROM database_remote_hosts h JOIN site_databases d ON d.id=h.database_id"
                         " WHERE d.id=:'row_id'::uuid AND d.remote_enabled", (('row_id', row['id']),))
    user, wanted, old = row['username'], [remote_host(item) for item in networks], remote_accounts(row)
    sql, value = [], password_hash(row) if wanted else ''
    for host in old:
        if host not in wanted:
            sql.append('DROP USER IF EXISTS ' + remote_account(user, host) + ';\n')
    for host in wanted:
        account = remote_account(user, host)
        rest = (account + " IDENTIFIED BY PASSWORD '" + value + "' REQUIRE SSL WITH MAX_USER_CONNECTIONS "
                + str(REMOTE_MAX_CONNECTIONS) + ';\n')
        sql += ['CREATE USER IF NOT EXISTS ' + rest, 'ALTER USER ' + rest, unlock_sql(name, account)]
        if row.get('write_locked'):
            sql.append(lock_sql(name, account))
    if sql:
        mysql(''.join(sql))
    firewall_sync()
    return {'status': 'ok', 'site_id': site_id, 'name': name, 'hosts': len(wanted),
            'killed': remote_kill(user, [ipaddress.IPv4Network(item) for item in networks])}


def remote_kill(user, networks):
    """End open connections from addresses that are no longer listed."""
    killed = 0
    for line in mysql("SELECT CONCAT(ID,' ',HOST) FROM information_schema.PROCESSLIST WHERE USER='"
                      + validate_identifier(user) + "';\n").splitlines():
        number, _, peer = line.strip().partition(' ')
        try:
            address = ipaddress.IPv4Address(peer.rpartition(':')[0])
        except ValueError:          # localhost: the site itself
            continue
        if not number.isdigit() or address.is_loopback or address in ipaddress.ip_network(bridge_db.SUBNET) \
                or any(address in net for net in networks):
            continue
        try:
            mysql('KILL CONNECTION ' + number + ';\n')
            killed += 1
        except Exception:  # noqa: BLE001 - it may have ended on its own
            pass
    return killed


def import_account(username):
    return validate_identifier(validate_identifier(username) + 'i')


def filter_dump_line(line):
    if any(rx.match(line) for rx in IMPORT_DROP):
        return b''
    for rx in DEFINER_RE:
        line = rx.sub(b'', line)
    return line


def import_dump(site_id, name, token):
    """Load a customer dump into one registered database via a throwaway account."""
    import gzip as _gzip
    validate_identifier(name)
    row = database_row(site_id, name)
    if row.get('status') != 'ready':
        raise Conflict('Database is not ready')
    if row.get('write_locked'):
        raise Conflict('Database is write-locked by the size limit')
    if not isinstance(token, str) or not IMPORT_NAME.match(token):
        raise InvalidInput('Invalid upload token')
    try:
        dirfd = os.open(str(IMPORT_DIR), os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0)
                        | getattr(os, 'O_NOFOLLOW', 0))
    except OSError:
        raise NotFound('Upload not found')
    try:
        fd = os.open(token, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0), dir_fd=dirfd)
    except OSError:
        os.close(dirfd)
        raise NotFound('Upload not found')
    # A per-database import account: `<site account>i` (generated names never
    # contain 'i', so it cannot collide). It keeps existing, LOCKED, after the
    # import so views/triggers created by the dump (definer = this account)
    # keep working with exactly the site account's db-scoped privileges.
    temp_user = import_account(row['username'])
    temp_password = secrets.token_hex(24)
    account = quote_account(temp_user)
    cnf_path = None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise InvalidInput('Upload is not a regular file')
        mysql(SESSION_SQL_MODE + 'CREATE USER IF NOT EXISTS ' + account + ' IDENTIFIED BY '
              + quote_password(temp_password) + ';\n'
              'ALTER USER ' + account + ' IDENTIFIED BY ' + quote_password(temp_password)
              + ' ACCOUNT UNLOCK;\n'
              'GRANT ' + privilege_list() + ' ON ' + quote_identifier(name) + '.* TO ' + account + ';\n')
        WORK_DIR.mkdir(mode=0o700, exist_ok=True)
        cfd, cnf_path = tempfile.mkstemp(prefix='import-', suffix='.cnf', dir=str(WORK_DIR))
        os.fchmod(cfd, 0o600)
        os.write(cfd, ('[client]\nuser=%s\npassword=%s\n' % (temp_user, temp_password)).encode())
        os.close(cfd)
        source = os.fdopen(os.dup(fd), 'rb')
        stream = _gzip.GzipFile(fileobj=source) if token.endswith('.gz') else source
        process = subprocess.Popen([client(), '--defaults-file=' + cnf_path, '--batch',
                                    '--default-character-set=utf8mb4', validate_identifier(name)],
                                   stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                                   stderr=subprocess.PIPE, env=ENV, cwd='/')
        total, lines, deadline = 0, 0, time.monotonic() + IMPORT_TIMEOUT
        try:
            for line in stream:
                total += len(line)
                lines += 1
                if total > IMPORT_MAX_RAW:
                    raise Conflict('Dump is too large')
                if time.monotonic() > deadline:
                    raise InternalError('Import timed out')
                process.stdin.write(filter_dump_line(line))
            process.stdin.close()
            code = process.wait(timeout=max(5, deadline - time.monotonic()))
        except (BrokenPipeError, OSError, EOFError, _gzip.BadGzipFile) as exc:
            process.kill()
            process.wait()
            code = process.returncode or 1
            if isinstance(exc, (EOFError, _gzip.BadGzipFile)):
                raise InvalidInput('Upload is not a valid gzip file')
        except BaseException:
            process.kill()
            process.wait()
            raise
        finally:
            stream.close()
        if code != 0:
            detail = process.stderr.read(400).decode('utf-8', 'replace') if process.stderr else ''
            # Keep only the MariaDB error number and the line, never statement text.
            match = re.search(r'ERROR (\d+) \(\w+\) at line (\d+)', detail)
            raise Conflict('Import failed' + (' (MariaDB error %s at line %s)' % match.groups()
                                              if match else ''))
        stats_out = stats(site_id, name)
        return {'status': 'ok', 'site_id': site_id, 'name': name, 'bytes': total,
                'lines': lines, 'tables': stats_out['tables'], 'size_bytes': stats_out['size_bytes']}
    finally:
        try:
            # Lock and forget the password; the account stays as definer only.
            mysql(SESSION_SQL_MODE + 'ALTER USER IF EXISTS ' + account + ' IDENTIFIED BY '
                  + quote_password(secrets.token_hex(24)) + ' ACCOUNT LOCK;\n')
        except Exception:  # noqa: BLE001
            pass
        if cnf_path:
            try:
                os.unlink(cnf_path)
            except OSError:
                pass
        os.close(fd)
        try:
            os.unlink(token, dir_fd=dirfd)
        except OSError:
            pass
        os.close(dirfd)

def existing_accounts(name, row):
    """Quoted accounts that hold grants on one database: the site account at
    its registered host, plus the import and web-UI accounts when they exist."""
    host = row.get('account_host') or 'localhost'
    accounts = [quote_account(row['username'], host)]
    extra = [import_account(row['username']), web_account(name)]
    listed = "','".join(validate_identifier(user) for user in extra)
    found = set(mysql("SELECT User FROM mysql.user WHERE Host='localhost'"
                      " AND User IN ('" + listed + "');\n").split())
    accounts.extend(quote_account(user) for user in extra if user in found)
    accounts.extend(remote_account(row['username'], item) for item in remote_accounts(row))
    return accounts


def set_write_locked(site_id, row_id, locked):
    changed = psql("UPDATE site_databases SET write_locked=:'locked'::boolean"
                   " WHERE id=:'row_id'::uuid AND site_id=:'site_id' AND status<>'deleted'"
                   " RETURNING id::text",
                   (('locked', 'true' if locked else 'false'), ('row_id', row_id),
                    ('site_id', site_id)))
    if len(changed.splitlines()) != 1:
        raise Conflict('Database registry row is not uniquely live')


def write_lock(site_id, name, locked):
    """Apply (locked=True) or lift the size-limit write lock of one registered
    database. Only that database's own accounts and only `name`.* are touched;
    re-running gives the same grants."""
    validate_identifier(name)
    if name in SYSTEM_SCHEMAS:
        raise InvalidInput('System schema')
    row = database_row(site_id, name)
    if row.get('status') not in ('ready', 'rotating'):
        raise Conflict('Database is not ready')
    accounts = existing_accounts(name, row)
    build = lock_sql if locked else unlock_sql
    mysql(''.join(build(name, account) for account in accounts))
    set_write_locked(site_id, row['id'], locked)
    return {'status': 'ok', 'site_id': site_id, 'name': name,
            'write_locked': bool(locked), 'accounts': len(accounts)}


def sizes():
    """data_length+index_length of every live registered database (all sites).

    Names come from site_databases (never from the server listing), are
    revalidated, and system schemas are excluded twice (by name and in SQL), so
    neither other databases nor MariaDB's own schemas are reported."""
    rows = psql_json("SELECT coalesce(json_agg(json_build_object('site_id',site_id,'name',name)"
                     " ORDER BY site_id,name)::text,'[]') FROM site_databases"
                     " WHERE status<>'deleted'")
    registered = {}
    for row in rows if isinstance(rows, list) else []:
        name = row.get('name') if isinstance(row, dict) else None
        if isinstance(name, str) and IDENTIFIER.match(name) and name not in SYSTEM_SCHEMAS:
            registered.setdefault(name, str(row.get('site_id')))
    if not registered:
        return {'status': 'ok', 'databases': []}
    names = sorted(registered)
    raw = mysql(size_query(names))
    measured = {}
    for line in raw.splitlines():
        schema, _, size = line.strip().partition('\t')
        if schema in registered:
            try:
                measured[schema] = max(0, int(size))
            except ValueError:
                continue
    return {'status': 'ok',
            'databases': [{'site_id': registered[name], 'name': name,
                           'bytes': measured.get(name, 0)} for name in names]}


def size_query(names):
    listed = "','".join(validate_identifier(name) for name in names)
    excluded = "','".join(SYSTEM_SCHEMAS)
    return ("SELECT table_schema, COALESCE(SUM(data_length+index_length),0)"
            " FROM information_schema.tables WHERE table_schema IN ('" + listed + "')"
            " AND table_schema NOT IN ('" + excluded + "')"
            " GROUP BY table_schema;\n")


def execute(verb, args):
    if verb == 'init-schema':
        return init_schema()
    if verb == 'delete':
        return delete(args[0], args[1])
    if verb == 'list':
        return {'status': 'ok', 'site_id': args[0], 'databases': list_rows(args[0])}
    if verb == 'verify':
        return verify(args[0], args[1])
    if verb == 'prune-dumps':
        return dict({'status': 'ok'}, **prune_dumps())
    if verb == 'inventory':
        return inventory(args[0] if args[0] != '--all' else None)
    if verb == 'stats':
        return stats(args[0], args[1])
    if verb == 'check':
        return check(args[0], args[1])
    if verb == 'export':
        return export(args[0], args[1])
    if verb == 'import':
        return import_dump(args[0], args[1], args[2])
    if verb == 'web-revoke':
        return web_revoke(args[0], args[1])
    if verb == 'sizes':
        return sizes()
    if verb == 'write-lock':
        return write_lock(args[0], args[1], True)
    if verb == 'write-unlock':
        return write_lock(args[0], args[1], False)
    if verb == 'rehost':
        return rehost(args[0])
    if verb == 'remote-sync':
        return remote_sync(args[0], args[1])
    raise InvalidInput('Unsupported operation')


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    verb = argv[0] if argv else ''
    code = EXIT_INTERNAL
    secret = None
    failure = None
    try:
        verb, args = validate_argv(argv)
        if os.geteuid() != 0:
            raise InternalError('Root required')
        if verb == 'create':
            # Read once so failures can scrub the same value from stderr.
            password = password_from_stream(sys.stdin.buffer)
            secret = password
            payload = create(args[0], args[1], args[2], password)
        elif verb == 'rotate':
            password = password_from_stream(sys.stdin.buffer)
            secret = password
            payload = rotate(args[0], args[1], password)
        elif verb == 'web-grant':
            password = password_from_stream(sys.stdin.buffer)
            secret = password
            payload = web_grant(args[0], args[1], password)
        else:
            payload = execute(verb, args)
        code = EXIT_OK if payload.get('consistent', True) else EXIT_CONFLICT
        fields = {'outcome': payload.get('status', 'ok'),
                  'site_id': payload.get('site_id')}
        if verb in ('rotate', 'web-grant', 'web-revoke', 'write-lock', 'write-unlock', 'remote-sync'):
            fields.update(site_id=args[0], database=payload.get('name'))
        if 'pruned' in payload:
            fields.update(pruned=payload['pruned'], retained=payload['retained'])
        audit(verb, **fields)
        print(json.dumps(payload, separators=(',', ':')))
        return code
    except InvalidInput as exc:
        code, label, failure = EXIT_INVALID, 'invalid_input', exc
    except NotFound as exc:
        code, label, failure = EXIT_NOT_FOUND, 'not_found', exc
    except Conflict as exc:
        code, label, failure = EXIT_CONFLICT, 'conflict', exc
    except Exception as exc:
        code, label, failure = EXIT_INTERNAL, 'internal', InternalError(str(exc))
    detail = scrub(failure.args[0] if failure.args else '', secret)
    audit(verb, outcome=label, detail=detail)
    sys.stderr.write(json.dumps({'status': 'error', 'code': label, 'detail': detail},
                                separators=(',', ':')) + '\n')
    return code


if __name__ == '__main__':
    sys.exit(main())
