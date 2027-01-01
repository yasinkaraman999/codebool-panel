#!/usr/bin/python3 -I
"""Domain alias engine for one existing CloudPanel vhost.

An alias is a second hostname served by the *same* site vhost and the *same*
TLS certificate: the name is appended to every `server_name` directive that
lists the target domain, and the local-CA leaf is re-issued with the union of
the existing SANs and the alias. No second vhost, upstream, WAF marker, sleep
gate or document root is created. Host header and SNI are preserved, so the
application sees the alias exactly as it sees the primary domain.

Safety contract
---------------
* Only `/etc/nginx/sites-enabled/<target>.conf` is ever rewritten. Every other
  vhost is read to detect hostname conflicts and never modified.
* Certificates live at the CloudPanel-managed paths
  `/etc/nginx/ssl-certificates/<target>.{crt,key}`. Any other path is refused.
* The local CA in `/var/lib/cloudpanel-local-network/ca/` signs the leaf. The
  private key is never printed, never logged and is written 0600; the leaf is
  0644.
* SANs are deduplicated case-insensitively, keep their original order and are
  capped at 100. The target domain is always retained.
* A mutation is a transaction: issue the new leaf in a private temporary
  directory, snapshot every touched file, write, `nginx -t`, reload. Any
  failure restores the snapshot and re-runs `nginx -t`; no partial state.
* `flock` on `/run/cloudpanel-domain-alias.lock` serialises concurrent calls.
  A second add re-reads the certificate written by the first, so both aliases
  end up in the SAN set.

The API contract is JSON on stdin, never on argv:

    {"action":"add","hostname":"alias.example.com","target_domain":"primary.example.com"}
    {"action":"remove","hostname":"alias.example.com","target_domain":"primary.example.com"}
    {"action":"status","hostname":"alias.example.com"}

This module contains no shell execution: every external program is called with
an exact argv list.
"""
from __future__ import annotations

import fcntl
import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

SITES_ENABLED = Path('/etc/nginx/sites-enabled')
SSL_DIRECTORY = Path('/etc/nginx/ssl-certificates')
CA_DIRECTORY = Path('/var/lib/cloudpanel-local-network/ca')
BACKUP_ROOT = Path('/var/backups/cloudpanel-domain-alias')
LOCK_PATH = Path('/run/cloudpanel-domain-alias.lock')
AUDIT_LOG = Path('/var/log/cloudpanel-domain-alias.log')
NGINX = '/usr/sbin/nginx'
SYSTEMCTL = '/usr/bin/systemctl'
OPENSSL = '/usr/bin/openssl'
MAX_SANS = 100
MAX_HOSTNAME = 253
MAX_VHOST_BYTES = 1024 * 1024
MAX_REQUEST_BYTES = 64 * 1024
LOCK_TIMEOUT = 120
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8', 'HOME': '/root'}

HOSTNAME_RE = re.compile(
    r'\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?'
    r'(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+\Z')
SERVER_NAME_RE = re.compile(r'(?m)^([ \t]*server_name[ \t]+)([^;]*)(;)')
TLS_KEY_RE = re.compile(r'(?m)^[ \t]*ssl_certificate_key[ \t]+([^;]+);')
TLS_CERT_RE = re.compile(r'(?m)^[ \t]*ssl_certificate[ \t]+([^;]+);')
SAN_RE = re.compile(r'DNS:([^,\s]+)')


class AliasError(Exception):
    """A policy or infrastructure failure with a stable public code."""

    def __init__(self, code, message):
        self.code = code
        self.message = message
        super().__init__(message)


@dataclass
class Layout:
    """Every path and program is injectable so tests never need root or a VM."""

    sites_enabled: Path = SITES_ENABLED
    ssl_directory: Path = SSL_DIRECTORY
    ca_directory: Path = CA_DIRECTORY
    backup_root: Path = BACKUP_ROOT
    lock_path: Path = LOCK_PATH
    audit_log: Path = AUDIT_LOG
    work_root: Path = Path('/run')
    nginx: str = NGINX
    systemctl: str = SYSTEMCTL
    openssl: str = OPENSSL
    require_root: bool = True


LAYOUT = Layout()


def run_command(argv, timeout=60):
    """Run one fixed argv. Never a shell, never caller-supplied text."""
    try:
        process = subprocess.run(
            [str(value) for value in argv],
            stdin=subprocess.DEVNULL, capture_output=True,
            env=ENV, cwd='/', timeout=timeout,
            start_new_session=True, check=False)
    except (OSError, subprocess.TimeoutExpired):
        raise AliasError('command_failed', 'Fixed command could not run') from None
    if process.returncode:
        raise AliasError('command_failed', Path(str(argv[0])).name + ' failed')
    return process.stdout


def _trusted(path, layout, *, private=False, max_bytes=MAX_VHOST_BYTES):
    """Reject symlinks, special files, hard links and writable ancestry."""
    path = Path(path)
    for current in [path, *path.parents]:
        info = os.lstat(current)
        if stat.S_ISLNK(info.st_mode):
            raise AliasError('untrusted_path', 'Symlink refused')
        if layout.require_root and info.st_uid != 0:
            raise AliasError('untrusted_path', 'Root ownership required')
        if info.st_mode & 0o022:
            raise AliasError('untrusted_path', 'Writable path refused')
        if current == path:
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise AliasError('untrusted_path', 'Regular file required')
            if private and info.st_mode & 0o077:
                raise AliasError('untrusted_path', 'Private mode required')
        elif not stat.S_ISDIR(info.st_mode):
            raise AliasError('untrusted_path', 'Directory required')
    if os.lstat(path).st_size > max_bytes:
        raise AliasError('untrusted_path', 'File too large')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise AliasError('untrusted_path', 'Regular file required')
        with os.fdopen(fd, 'rb') as handle:
            fd = None
            return handle.read()
    finally:
        if fd is not None:
            os.close(fd)


def read_file(path, layout, *, private=False, max_bytes=MAX_VHOST_BYTES):
    return _trusted(path, layout, private=private, max_bytes=max_bytes)


def atomic_write(path, data, mode, layout):
    """Write through a same-directory temporary file, then rename."""
    path = Path(path)
    if layout.require_root:
        _check_directory(path.parent, layout)
    if os.path.lexists(path):
        _trusted(path, layout, max_bytes=len(data) + MAX_VHOST_BYTES)
    if isinstance(data, str):
        data = data.encode()
    fd, temporary = tempfile.mkstemp(prefix='.cloudpanel-alias-', dir=str(path.parent))
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, 'wb') as handle:
            fd = None
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if fd is not None:
            os.close(fd)
        if os.path.exists(temporary):
            os.unlink(temporary)


def _check_directory(path, layout):
    info = os.lstat(path)
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise AliasError('untrusted_path', 'Directory required')
    if layout.require_root and info.st_uid != 0:
        raise AliasError('untrusted_path', 'Root ownership required')
    if info.st_mode & 0o022:
        raise AliasError('untrusted_path', 'Writable path refused')


def validate_hostname(value):
    if not isinstance(value, str):
        raise AliasError('invalid_hostname', 'Hostname must be a string')
    if len(value) > MAX_HOSTNAME or not HOSTNAME_RE.match(value):
        raise AliasError('invalid_hostname', 'Invalid lowercase DNS hostname')
    if '*' in value or '_' in value or value.endswith('.') or '..' in value:
        raise AliasError('invalid_hostname', 'Wildcard or malformed hostname')
    return value


def validate_domain(value):
    validate_hostname(value)
    return value


def parse_server_name_lines(text):
    """Return (names, span) for every server_name directive in document order."""
    rows = []
    for match in SERVER_NAME_RE.finditer(text):
        rows.append((match.group(2).split(), match.start(), match.end()))
    return rows


def _all_server_names(text):
    names = []
    for row in parse_server_name_lines(text):
        names.extend(row[0])
    return names


def add_server_name(text, target, alias):
    """Append `alias` to every server_name line that lists `target`.

    Formatting, indentation, inline comments and every marker block are kept;
    only the whitespace inside the matched server_name value is normalised.
    """
    seen_target = [0]

    def replace(match):
        names = match.group(2).split()
        if target not in names:
            return match.group(0)
        seen_target[0] += 1
        if alias in names:
            return match.group(0)
        return match.group(1) + ' '.join(names + [alias]) + match.group(3)

    updated = SERVER_NAME_RE.sub(replace, text)
    if not seen_target[0]:
        raise AliasError('target_server_name_missing',
                         'Target domain is not in the vhost server_name')
    return updated, updated != text


def remove_server_name(text, target, alias):
    """Drop every occurrence of `alias` while retaining the target name."""
    seen_target = [0]
    seen_alias = [0]

    def replace(match):
        names = match.group(2).split()
        if target not in names:
            # A redirect block such as `server_name www.example.com;` is not
            # the target's server_name line; the helper never added the alias
            # there, so it is never edited.
            return match.group(0)
        seen_target[0] += 1
        if alias not in names:
            return match.group(0)
        seen_alias[0] += 1
        remaining = [name for name in names if name != alias]
        if target not in remaining:
            raise AliasError('server_name_empty', 'Refuse to remove the target name')
        return match.group(1) + ' '.join(remaining) + match.group(3)

    updated = SERVER_NAME_RE.sub(replace, text)
    if not seen_target[0]:
        raise AliasError('target_server_name_missing',
                         'Target domain is not in the vhost server_name')
    return updated, seen_alias[0] > 0


def normalise_sans(values):
    result, seen = [], set()
    for value in values:
        if not isinstance(value, str) or not value:
            continue
        key = value.lower()
        if key in seen:
            continue
        if '*' in value:
            # Existing wildcard SANs are preserved, new aliases are validated
            # by validate_hostname before they reach this function.
            pass
        seen.add(key)
        result.append(value)
    return result


def merge_sans(existing, *, add=(), remove=(), required=(), limit=MAX_SANS):
    """Union of existing SANs, additions and required names minus removals."""
    drop = {value.lower() for value in remove}
    result = [value for value in normalise_sans(existing) if value.lower() not in drop]
    present = {value.lower() for value in result}
    for value in list(required) + list(add):
        if value.lower() not in present:
            result.append(value)
            present.add(value.lower())
    result = normalise_sans(result)
    if not result:
        raise AliasError('sans_empty', 'Certificate would have no SANs')
    if len(result) > limit:
        raise AliasError('sans_limit', 'Certificate SAN limit exceeded')
    return result


def parse_cert_sans(raw):
    """Extract DNS SANs from `openssl x509 -ext subjectAltName` output."""
    text = raw.decode('utf-8', 'replace') if isinstance(raw, bytes) else raw
    if 'Subject Alternative Name' not in text:
        return []
    tail = text.split('Subject Alternative Name', 1)[1]
    return normalise_sans(SAN_RE.findall(tail))


def _openssl_text(layout, args):
    return run_command([layout.openssl, *args])


def certificate_sans(path, layout):
    if not os.path.lexists(path):
        return []
    _trusted(path, layout)
    return parse_cert_sans(_openssl_text(
        layout, ['x509', '-in', str(path), '-noout', '-ext', 'subjectAltName']))


def cert_paths(text, target, layout):
    """Only the exact CloudPanel-managed pair is accepted."""
    keys = [line.strip() for line in TLS_KEY_RE.findall(text)]
    certs = [line.strip() for line in TLS_CERT_RE.findall(text)]
    if len(set(keys)) != 1 or len(set(certs)) != 1:
        raise AliasError('unexpected_tls_layout', 'Exactly one TLS pair is required')
    key, cert = Path(keys[0]), Path(certs[0])
    expected_key = layout.ssl_directory / (target + '.key')
    expected_cert = layout.ssl_directory / (target + '.crt')
    if key != expected_key or cert != expected_cert:
        raise AliasError('unexpected_cert_path', 'TLS paths are not CloudPanel-managed')
    return key, cert


def _vhost_path(layout, target):
    return layout.sites_enabled / (target + '.conf')


def _read_vhost(layout, target):
    path = _vhost_path(layout, target)
    if not os.path.lexists(path):
        raise AliasError('target_vhost_missing', 'Target vhost does not exist')
    return path, read_file(path, layout).decode('utf-8')


def _scan_vhosts(layout):
    rows = {}
    for path in sorted(layout.sites_enabled.glob('*.conf')):
        try:
            rows[path] = _all_server_names(read_file(path, layout).decode('utf-8'))
        except AliasError:
            raise AliasError('vhost_scan_failed', 'A vhost could not be read safely')
    return rows


def assert_hostname_available(layout, hostname, target, *, adding=True):
    """Refuse a name owned by another vhost; adds also refuse zone apexes."""
    target_path = _vhost_path(layout, target)
    candidate = layout.sites_enabled / (hostname + '.conf')
    if candidate != target_path and os.path.lexists(candidate):
        raise AliasError('hostname_in_use', 'Hostname has its own vhost file')
    rows = _scan_vhosts(layout)
    for path, names in rows.items():
        if path == target_path:
            continue
        if hostname in names:
            raise AliasError('hostname_in_use', 'Hostname belongs to another vhost')
    if not adding:
        return
    # A two-label alias may not be the parent zone of an existing vhost.
    for path, names in rows.items():
        if path == target_path:
            continue
        for name in names:
            if name != '_' and name.endswith('.' + hostname):
                raise AliasError('apex_of_zone', 'Hostname is the apex of another zone')
    if target.endswith('.' + hostname):
        raise AliasError('apex_of_zone', 'Hostname is an apex above the target')


def _ensure_key_mode(path, layout):
    if not os.path.lexists(path):
        return None
    _trusted(path, layout)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise AliasError('untrusted_path', 'Regular key required')
        if info.st_mode & 0o022:
            raise AliasError('untrusted_path', 'Writable key refused')
        os.fchmod(fd, 0o600)
    finally:
        os.close(fd)
    return path


def _read_or_create_key(path, layout):
    if os.path.lexists(path):
        data = read_file(path, layout)
        # Confirm the PEM parses before reusing it.
        with tempfile.NamedTemporaryFile(prefix='cloudpanel-alias-key-',
                                         dir=str(_work_root(layout)), delete=False) as handle:
            handle.write(data)
            temporary = Path(handle.name)
        try:
            os.chmod(temporary, 0o600)
            _openssl_text(layout, ['pkey', '-in', str(temporary), '-noout'])
        except AliasError:
            raise AliasError('invalid_key', 'Existing TLS key is not a private key') from None
        finally:
            temporary.unlink(missing_ok=True)
        return data
    generated = run_command([layout.openssl, 'genpkey', '-algorithm', 'RSA',
                             '-pkeyopt', 'rsa_keygen_bits:2048'])
    if b'PRIVATE KEY' not in generated:
        raise AliasError('key_generation_failed', 'Could not generate a private key')
    return generated


def _work_root(layout):
    root = Path(layout.work_root)
    if not os.path.lexists(root):
        raise AliasError('work_root_missing', 'Temporary workspace is missing')
    _check_directory(root, layout)
    return root


def issue_leaf(layout, target, key_data, sans, verify_names):
    """Issue and verify a local-CA leaf for exactly `sans`."""
    root = _work_root(layout)
    directory = Path(tempfile.mkdtemp(prefix='cloudpanel-alias-', dir=str(root)))
    try:
        os.chmod(directory, 0o700)
        key_path = directory / 'leaf.key'
        csr_path = directory / 'leaf.csr'
        leaf_path = directory / 'leaf.crt'
        ext_path = directory / 'extensions.cnf'
        atomic_write(key_path, key_data, 0o600, layout)
        run_command([layout.openssl, 'req', '-new', '-key', str(key_path),
                     '-subj', '/CN=' + target, '-out', str(csr_path)])
        extension = ('basicConstraints=critical,CA:FALSE\n'
                     'keyUsage=critical,digitalSignature,keyEncipherment\n'
                     'extendedKeyUsage=serverAuth\n'
                     'subjectAltName=' + ','.join('DNS:' + name for name in sans) + '\n')
        atomic_write(ext_path, extension, 0o600, layout)
        ca_cert = layout.ca_directory / 'ca.crt'
        ca_key = layout.ca_directory / 'ca.key'
        for path, private in ((ca_cert, False), (ca_key, True)):
            if not os.path.lexists(path):
                raise AliasError('ca_missing', 'Local CA material is missing')
            _trusted(path, layout, private=private)
        run_command([layout.openssl, 'x509', '-req', '-in', str(csr_path),
                     '-CA', str(ca_cert), '-CAkey', str(ca_key),
                     '-set_serial', '0x' + secrets.token_hex(16), '-days', '90',
                     '-sha256', '-extfile', str(ext_path), '-out', str(leaf_path)])
        for name in verify_names:
            if name and '*' not in name:
                run_command([layout.openssl, 'verify', '-CAfile', str(ca_cert),
                             '-purpose', 'sslserver', '-verify_hostname', name,
                             str(leaf_path)])
        key_public = _openssl_text(layout, ['pkey', '-in', str(key_path), '-pubout'])
        leaf_public = _openssl_text(layout, ['x509', '-in', str(leaf_path),
                                              '-pubkey', '-noout'])
        if key_public != leaf_public:
            raise AliasError('key_mismatch', 'Issued leaf does not match the key')
        issued = parse_cert_sans(_openssl_text(
            layout, ['x509', '-in', str(leaf_path), '-noout', '-ext', 'subjectAltName']))
        if [name.lower() for name in issued] != [name.lower() for name in sans]:
            raise AliasError('san_mismatch', 'Issued SANs differ from the requested set')
        return leaf_path.read_bytes()
    finally:
        shutil.rmtree(directory, ignore_errors=True)


class Transaction:
    """Snapshot every touched file and restore it on any later failure."""

    def __init__(self, layout):
        self.layout = layout
        self.items = []

    def snapshot(self, path):
        path = Path(path)
        if not os.path.lexists(path):
            return path, None, None
        data = read_file(path, self.layout)
        mode = stat.S_IMODE(os.lstat(path).st_mode)
        return path, data, mode

    def write(self, path, data, mode):
        path, original, old_mode = self.snapshot(path)
        self.items.append((path, original, old_mode))
        atomic_write(path, data, mode, self.layout)

    def rollback(self):
        for path, original, mode in reversed(self.items):
            if original is None:
                try:
                    os.unlink(path)
                except FileNotFoundError:
                    pass
            else:
                atomic_write(path, original, mode, self.layout)
        self.items = []


def backup_snapshot(layout, target, hostname, files):
    """Private copy of every touched file, readable only by root."""
    stamp = datetime.now(UTC).strftime('%Y%m%dT%H%M%SZ')
    directory = layout.backup_root / (stamp + '-' + hostname.replace('.', '_')
                                       + '-' + secrets.token_hex(4))
    if not os.path.lexists(layout.backup_root):
        if layout.require_root:
            _check_directory(layout.backup_root.parent, layout)
        os.makedirs(layout.backup_root, mode=0o700)
        os.chmod(layout.backup_root, 0o700)
    os.makedirs(directory, mode=0o700, exist_ok=True)
    os.chmod(directory, 0o700)
    for name, (path, data) in files.items():
        if data is not None:
            atomic_write(directory / name, data, 0o600, layout)
    return directory


def nginx_test(layout):
    try:
        run_command([layout.nginx, '-t'], 60)
    except AliasError:
        raise AliasError('nginx_test_failed', 'nginx -t rejected the change') from None


def nginx_reload(layout):
    try:
        run_command([layout.systemctl, 'reload', 'nginx'], 60)
    except AliasError:
        raise AliasError('nginx_reload_failed', 'nginx reload failed') from None


def _restore(layout):
    try:
        nginx_test(layout)
        nginx_reload(layout)
    except AliasError:
        pass


@contextmanager
def exclusive_lock(layout, timeout=LOCK_TIMEOUT):
    path = Path(layout.lock_path)
    if layout.require_root:
        _check_directory(path.parent, layout)
    try:
        fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    except OSError:
        raise AliasError('lock_failed', 'Alias lock is unavailable') from None
    try:
        os.fchmod(fd, 0o600)
        deadline = time.monotonic() + timeout
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise AliasError('busy', 'Another alias operation is running')
                time.sleep(0.05)
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def log_event(layout, event):
    try:
        path = Path(layout.audit_log)
        if os.path.lexists(path) and os.lstat(path).st_size > 5 * 1024 * 1024:
            os.truncate(path, 0)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o640)
        try:
            os.fchmod(fd, 0o640)
            os.write(fd, (json.dumps(event, sort_keys=True) + '\n').encode())
        finally:
            os.close(fd)
    except OSError:
        pass


def _result(action, hostname, *, target=None, server_name_added=False,
            cert_reissued=False, cert_paths_value=None):
    payload = {
        'status': 'ok',
        'action': action,
        'hostname': hostname,
        'server_name_added': bool(server_name_added),
        'cert_reissued': bool(cert_reissued),
        'cert_paths': cert_paths_value,
    }
    if target is not None:
        payload['target_domain'] = target
    return payload


def _apply_mutation(action, hostname, target, layout):
    if hostname == target:
        raise AliasError('alias_is_target', 'Alias must differ from the target domain')
    vhost_path, text = _read_vhost(layout, target)
    key_path, cert_path = cert_paths(text, target, layout)
    assert_hostname_available(layout, hostname, target, adding=(action == 'add'))
    lines = [names for names, _, _ in parse_server_name_lines(text)]
    on_target_line = any(hostname in names and target in names for names in lines)
    if hostname in _all_server_names(text) and not on_target_line:
        # CloudPanel renders a separate `www` redirect block. Adding that name
        # to the traffic block would change the redirect into content, and
        # removing it would strip the SAN while the redirect still serves it.
        # A name that only lives in another block of this vhost is not managed
        # by the alias helper in either direction.
        if action == 'add':
            raise AliasError('hostname_in_use',
                             'Hostname already belongs to this vhost')
        _ensure_key_mode(key_path, layout)
        return _result(action, hostname, target=target,
                       cert_paths_value={'key': str(key_path), 'cert': str(cert_path)})

    existing_sans = certificate_sans(cert_path, layout)
    if action == 'add':
        new_text, name_changed = add_server_name(text, target, hostname)
        new_sans = merge_sans(existing_sans, add=[hostname], required=[target])
    else:
        new_text, name_changed = remove_server_name(text, target, hostname)
        new_sans = merge_sans(existing_sans, remove=[hostname], required=[target])
    san_changed = ([value.lower() for value in new_sans]
                   != [value.lower() for value in existing_sans])

    key_data = _ensure_key_mode(key_path, layout)
    if key_data is None and san_changed:
        key_data = _read_or_create_key(key_path, layout)
    elif key_data is not None:
        key_data = read_file(key_path, layout)
    else:
        key_data = None

    if not name_changed and not san_changed:
        return _result(action, hostname, target=target,
                       cert_paths_value={'key': str(key_path), 'cert': str(cert_path)})

    leaf = None
    if san_changed:
        if key_data is None:
            raise AliasError('key_missing', 'TLS key is missing')
        verify_names = (target, hostname) if action == 'add' else (target,)
        leaf = issue_leaf(layout, target, key_data, new_sans,
                          verify_names=verify_names)

    snapshot = {
        'vhost.conf': Transaction(layout).snapshot(vhost_path),
        'certificate.crt': Transaction(layout).snapshot(cert_path),
        'private.key': Transaction(layout).snapshot(key_path),
    }
    backup_snapshot(layout, target, hostname,
                    {name: (item[0], item[1]) for name, item in snapshot.items()})

    transaction = Transaction(layout)
    try:
        if leaf is not None:
            assert key_data is not None
            transaction.write(key_path, key_data, 0o600)
            transaction.write(cert_path, leaf, 0o644)
        if name_changed:
            original_mode = snapshot['vhost.conf'][2] or 0o644
            transaction.write(vhost_path, new_text.encode('utf-8'), original_mode)
        nginx_test(layout)
        if leaf is not None:
            installed = certificate_sans(cert_path, layout)
            if [value.lower() for value in installed] != [value.lower() for value in new_sans]:
                raise AliasError('san_mismatch', 'Installed certificate SANs differ')
        nginx_reload(layout)
    except BaseException:
        try:
            transaction.rollback()
        finally:
            _restore(layout)
        raise

    return _result(action, hostname, target=target,
                   server_name_added=name_changed and action == 'add',
                   cert_reissued=leaf is not None,
                   cert_paths_value={'key': str(key_path), 'cert': str(cert_path)})


def _status(hostname, layout):
    matches = []
    for path in sorted(layout.sites_enabled.glob('*.conf')):
        text = read_file(path, layout).decode('utf-8')
        names = _all_server_names(text)
        if hostname in names:
            matches.append((path, text, names))
    if not matches:
        payload = _result('status', hostname, cert_paths_value=None)
        payload['present'] = False
        payload['server_name'] = None
        payload['cert_sans'] = []
        return payload
    path, text, names = matches[0]
    domain = path.name[:-5]
    cert_sans, paths = [], None
    try:
        key_path, cert_path = cert_paths(text, domain, layout)
        paths = {'key': str(key_path), 'cert': str(cert_path)}
        cert_sans = certificate_sans(cert_path, layout)
    except AliasError:
        pass
    payload = _result('status', hostname, target=domain, cert_paths_value=paths)
    payload['present'] = True
    payload['server_name'] = normalise_sans(names)
    payload['cert_sans'] = cert_sans
    return payload


def execute(payload, layout=None):
    """Validate one JSON request and run it under the global flock."""
    layout = layout or LAYOUT
    if not isinstance(payload, dict):
        raise AliasError('invalid_request', 'JSON object required')
    action = payload.get('action')
    if action not in {'add', 'remove', 'status'}:
        raise AliasError('invalid_action', 'Unsupported action')
    hostname = validate_hostname(payload.get('hostname'))
    target = None
    if action != 'status':
        target = validate_domain(payload.get('target_domain'))
    with exclusive_lock(layout):
        if action == 'status':
            result = _status(hostname, layout)
        else:
            result = _apply_mutation(action, hostname, target, layout)
    log_event(layout, {'action': action, 'hostname': hostname,
                       'target_domain': target, 'status': 'ok'})
    return result


def error_payload(action, hostname, error):
    return {
        'status': 'error',
        'action': action if isinstance(action, str) else None,
        'hostname': hostname if isinstance(hostname, str) else None,
        'server_name_added': False,
        'cert_reissued': False,
        'cert_paths': None,
        'error': error,
    }


def cli(stdin=None, stdout=None):
    source = stdin or sys.stdin.buffer
    sink = stdout or sys.stdout
    raw = source.read(MAX_REQUEST_BYTES + 1)
    action = hostname = None
    try:
        if len(raw) > MAX_REQUEST_BYTES:
            raise AliasError('request_too_large', 'Request is too large')
        try:
            payload = json.loads(raw.decode('utf-8'))
        except (UnicodeDecodeError, ValueError):
            raise AliasError('invalid_json', 'Valid JSON is required') from None
        if isinstance(payload, dict):
            action = payload.get('action')
            hostname = payload.get('hostname')
        result = execute(payload)
    except AliasError as error:
        result = error_payload(action, hostname, error.code + ': ' + error.message)
    except Exception:  # noqa: BLE001 - the CLI must always emit one JSON line
        result = error_payload(action, hostname, 'internal_error: operation failed')
    sink.write(json.dumps(result, ensure_ascii=False, sort_keys=True) + '\n')
    sink.flush()
    return 0 if result.get('status') == 'ok' else 1
