#!/usr/bin/env python3
"""Render /etc/msmtprc and the root alias from the shared SMTP env file.

The env file is parsed as strict KEY=VALUE data; it is never sourced by a
shell, so a compromised env file cannot execute code. Values are validated
before they reach msmtp, and the password is never written to stdout, stderr
or a log line -- dry-run prints the config with the secret masked.

Usage:
  render_msmtprc.py --env FILE --msmtprc FILE --aliases FILE \
                    --mode dry-run|install|remove
Exit codes: 0 ok, 1 invalid env/config, 2 usage.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import stat
import sys
import tempfile

EMAIL_RE = re.compile(r'^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}$')
HOST_RE = re.compile(r'^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$')
KEY_RE = re.compile(r'^[A-Z][A-Z0-9_]*$')
CONTROL_RE = re.compile(r'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]')

ALLOWED_KEYS = {
    'SMTP_HOST', 'SMTP_PORT', 'SMTP_USER', 'SMTP_PASSWORD', 'SMTP_FROM',
    'SMTP_TLS', 'SMTP_TLS_VERIFY', 'SMTP_AUTH', 'ADMIN_EMAIL', 'SMTP_HELO',
    # Legacy spelling accepted for compatibility; the control-api mailer only
    # reads SMTP_PASSWORD, so this is normalised during parsing.
    'SMTP_PASS',
}
DB_FIELDS = ('host', 'port', 'mode', 'username', 'from_addr', 'tls_verify', 'enabled')

ALIASES_BEGIN = '# BEGIN cloudpanel-mail (managed by install-msmtp.sh)'
ALIASES_END = '# END cloudpanel-mail'
TRUST_FILE = '/etc/ssl/certs/ca-certificates.crt'


class EnvError(ValueError):
    """Invalid or incomplete smtp.env; the message never contains a value."""


def _strip_quotes(value: str) -> str:
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ('"', "'"):
        inner = value[1:-1]
        if value[0] == '"':
            return inner.replace('\\"', '"').replace('\\\\', '\\')
        return inner
    return value


def parse_env(path: str) -> dict[str, str]:
    """Parse KEY=VALUE lines. Unknown keys, duplicates and control chars fail."""
    try:
        with open(path, 'r', encoding='utf-8') as handle:
            raw = handle.read()
    except FileNotFoundError:
        raise EnvError('smtp env file is missing: %s' % path)
    except PermissionError:
        raise EnvError('smtp env file is not readable: %s' % path)
    except UnicodeDecodeError:
        raise EnvError('smtp env file is not valid UTF-8')

    values: dict[str, str] = {}
    for number, line in enumerate(raw.splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith('#'):
            continue
        if '=' not in stripped:
            raise EnvError('line %d is not KEY=VALUE' % number)
        key, _, value = stripped.partition('=')
        key = key.strip()
        value = _strip_quotes(value.strip())
        if not KEY_RE.match(key):
            raise EnvError('line %d has an invalid key name' % number)
        if key not in ALLOWED_KEYS:
            raise EnvError('line %d uses an unknown key %s' % (number, key))
        if key in values:
            raise EnvError('duplicate key %s' % key)
        if CONTROL_RE.search(value):
            raise EnvError('key %s contains control characters' % key)
        values[key] = value

    if values.get('SMTP_PASS'):
        if values.get('SMTP_PASSWORD'):
            raise EnvError('set only SMTP_PASSWORD (SMTP_PASS is the legacy alias)')
        values['SMTP_PASSWORD'] = values.pop('SMTP_PASS')
    else:
        values.pop('SMTP_PASS', None)

    if not values:
        raise EnvError('smtp env file has no settings')
    return values


def load_db_values(path: str) -> dict[str, str]:
    """Read the non-secret mail_settings row exported as JSON by the installer.

    The control-api mailer keeps host/port/mode/from/tls_verify in
    mail_settings and only the credentials in smtp.env. Reading the same row
    keeps cron/systemd mail aligned with the UI unless the operator overrides a
    field in smtp.env on purpose.
    """
    try:
        with open(path, 'r', encoding='utf-8') as handle:
            raw = handle.read().strip()
    except OSError:
        return {}
    if not raw:
        return {}
    try:
        row = json.loads(raw)
    except ValueError:
        raise EnvError('mail_settings export is not valid JSON')
    if not isinstance(row, dict):
        raise EnvError('mail_settings export is not an object')

    values: dict[str, str] = {}
    host = row.get('host')
    if isinstance(host, str) and host.strip():
        values['SMTP_HOST'] = host.strip()
    port = row.get('port')
    if isinstance(port, int) and not isinstance(port, bool):
        values['SMTP_PORT'] = str(port)
    mode = row.get('mode')
    if isinstance(mode, str) and mode in ('starttls', 'ssl', 'plain'):
        values['SMTP_TLS'] = 'none' if mode == 'plain' else mode
    username = row.get('username')
    if isinstance(username, str) and username.strip():
        values['SMTP_USER'] = username.strip()
    from_addr = row.get('from_addr')
    if isinstance(from_addr, str) and from_addr.strip():
        values['SMTP_FROM'] = from_addr.strip()
    verify = row.get('tls_verify')
    if isinstance(verify, bool):
        values['SMTP_TLS_VERIFY'] = '1' if verify else '0'
    return values


def merge_sources(env_values: dict[str, str],
                  db_values: dict[str, str]) -> tuple[dict[str, str], list[str]]:
    """Env wins; return the merged map and the list of env overrides."""
    merged = dict(db_values)
    overrides = []
    for key, value in env_values.items():
        if value == '':
            # Empty optional keys inherit the mail_settings row.
            continue
        if key in db_values and key != 'SMTP_PASSWORD' and db_values[key] != value:
            overrides.append(key)
        merged[key] = value
    return merged, sorted(overrides)


def _bool(value: str, key: str) -> bool:
    lowered = value.strip().lower()
    if lowered in ('1', 'true', 'yes', 'on'):
        return True
    if lowered in ('0', 'false', 'no', 'off'):
        return False
    raise EnvError('%s must be 1/0' % key)


def _valid_host(value: str) -> bool:
    if value.startswith('[') and value.endswith(']'):
        try:
            ipaddress.ip_address(value[1:-1])
            return True
        except ValueError:
            return False
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        pass
    return bool(HOST_RE.match(value)) and '..' not in value and not value.endswith('.')


def build_settings(values: dict[str, str]) -> dict[str, object]:
    host = values.get('SMTP_HOST', '')
    if not host or not _valid_host(host):
        raise EnvError('SMTP_HOST is missing or not a hostname/IP')
    port_raw = values.get('SMTP_PORT', '587')
    if not port_raw.isdigit() or not 1 <= int(port_raw) <= 65535:
        raise EnvError('SMTP_PORT must be 1-65535')

    smtp_from = values.get('SMTP_FROM', '')
    if not smtp_from or not EMAIL_RE.match(smtp_from):
        raise EnvError('SMTP_FROM is missing or not an email address')

    admin = values.get('ADMIN_EMAIL', '') or smtp_from
    if not EMAIL_RE.match(admin):
        raise EnvError('ADMIN_EMAIL is not an email address')

    tls = (values.get('SMTP_TLS', 'starttls') or 'starttls').lower()
    if tls not in ('starttls', 'ssl', 'none'):
        raise EnvError('SMTP_TLS must be starttls, ssl or none')
    verify = _bool(values.get('SMTP_TLS_VERIFY', '1'), 'SMTP_TLS_VERIFY')

    user = values.get('SMTP_USER', '')
    password = values.get('SMTP_PASSWORD', '')
    if 'SMTP_AUTH' in values:
        auth = _bool(values['SMTP_AUTH'], 'SMTP_AUTH')
    else:
        auth = bool(user or password)
    if auth and not (user and password):
        raise EnvError('SMTP_AUTH is on but SMTP_USER/SMTP_PASSWORD is missing')
    if not auth and (user or password):
        raise EnvError('SMTP_AUTH is off but SMTP_USER/SMTP_PASS is set')

    helo = values.get('SMTP_HELO', '')
    if helo and not _valid_host(helo):
        raise EnvError('SMTP_HELO is not a valid hostname')

    return {
        'host': host,
        'port': int(port_raw),
        'from': smtp_from,
        'admin': admin,
        'tls': tls,
        'verify': verify,
        'auth': auth,
        'user': user,
        'password': password,
        'helo': helo,
    }


def _quote(value: str) -> str:
    if re.search(r'[\s#"\\]', value) or value != value.strip():
        return '"' + value.replace('\\', '\\\\').replace('"', '\\"') + '"'
    return value


def render_config(settings: dict[str, object]) -> str:
    lines = [
        '# Managed by ops/mail/install-msmtp.sh -- do not edit.',
        '# Outbound-only relay: msmtp is a client, it never listens on a port.',
        'defaults',
        'auth %s' % ('on' if settings['auth'] else 'off'),
        'timeout 30',
        'connect_timeout 10',
        'aliases /etc/aliases',
        'syslog LOG_MAIL',
        '',
        'account default',
        'host %s' % settings['host'],
        'port %d' % settings['port'],
        'from %s' % settings['from'],
        'set_from_header on',
    ]
    if settings['helo']:
        lines.append('domain %s' % settings['helo'])
    if settings['auth']:
        lines.append('user %s' % _quote(str(settings['user'])))
        lines.append('password %s' % _quote(str(settings['password'])))
    tls = settings['tls']
    if tls == 'none':
        lines.append('tls off')
    else:
        lines.append('tls on')
        lines.append('tls_starttls %s' % ('on' if tls == 'starttls' else 'off'))
        if settings['verify']:
            lines.append('tls_trust_file %s' % TRUST_FILE)
            lines.append('tls_certcheck on')
        else:
            lines.append('tls_certcheck off')
    return '\n'.join(lines) + '\n'


def redact_config(text: str) -> str:
    out = []
    for line in text.splitlines():
        if line.startswith('password '):
            out.append('password ****')
        else:
            out.append(line)
    return '\n'.join(out) + '\n'


def render_aliases_block(admin: str) -> str:
    return '\n'.join([
        ALIASES_BEGIN,
        'root: %s' % admin,
        ALIASES_END,
    ]) + '\n'


def merge_aliases(current: str, admin: str) -> str:
    block = render_aliases_block(admin)
    lines = current.splitlines(keepends=True)
    kept: list[str] = []
    inside = False
    for line in lines:
        marker = line.strip()
        if marker == ALIASES_BEGIN:
            inside = True
            continue
        if inside:
            if marker == ALIASES_END:
                inside = False
            continue
        kept.append(line)
    text = ''.join(kept).rstrip('\n')
    if text:
        text += '\n'
    return text + block


def strip_aliases(current: str) -> str:
    lines = current.splitlines(keepends=True)
    kept: list[str] = []
    inside = False
    for line in lines:
        marker = line.strip()
        if marker == ALIASES_BEGIN:
            inside = True
            continue
        if inside:
            if marker == ALIASES_END:
                inside = False
            continue
        kept.append(line)
    return ''.join(kept)


def _write_atomic(path: str, text: str, mode: int) -> bool:
    """Write text with an atomic rename; return True when content changed."""
    try:
        with open(path, 'r', encoding='utf-8') as handle:
            if handle.read() == text:
                os.chmod(path, mode)
                return False
    except FileNotFoundError:
        pass
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    handle, temp = tempfile.mkstemp(prefix='.msmtp-', dir=directory)
    try:
        with os.fdopen(handle, 'w', encoding='utf-8') as stream:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temp, mode)
        if os.geteuid() == 0:
            os.chown(temp, 0, 0)
        os.replace(temp, path)
    except BaseException:
        try:
            os.unlink(temp)
        except OSError:
            pass
        raise
    os.chmod(path, mode)
    return True


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(add_help=True)
    parser.add_argument('--env', required=True)
    parser.add_argument('--msmtprc', required=True)
    parser.add_argument('--aliases', required=True)
    parser.add_argument('--mode', required=True, choices=('dry-run', 'install', 'remove'))
    parser.add_argument('--db-json', default='',
                        help='mail_settings row exported as JSON (non-secret)')
    parser.add_argument('--json', action='store_true')
    args = parser.parse_args(argv)

    if args.mode == 'remove':
        removed = 0
        for path in (args.msmtprc,):
            try:
                os.unlink(path)
                removed += 1
            except FileNotFoundError:
                pass
        try:
            with open(args.aliases, 'r', encoding='utf-8') as handle:
                current = handle.read()
            stripped = strip_aliases(current)
            if stripped != current:
                _write_atomic(args.aliases, stripped, 0o644)
                removed += 1
        except FileNotFoundError:
            pass
        print('msmtp config removed (%d file(s) changed)' % removed)
        return 0

    try:
        env_values = parse_env(args.env)
        db_values = load_db_values(args.db_json) if args.db_json else {}
        values, overrides = merge_sources(env_values, db_values)
        settings = build_settings(values)
    except EnvError as error:
        print('smtp env error: %s' % error, file=sys.stderr)
        return 1
    text = render_config(settings)
    sources = 'db+env' if db_values else 'env'

    if args.mode == 'dry-run':
        print('--- %s (mode 0600 root) ---' % args.msmtprc)
        sys.stdout.write(redact_config(text))
        print('--- %s ---' % args.aliases)
        sys.stdout.write(render_aliases_block(str(settings['admin'])))
        print('smtp: host=%s port=%d tls=%s verify=%s auth=%s from=%s admin=%s' % (
            settings['host'], settings['port'], settings['tls'],
            'on' if settings['verify'] else 'off',
            'on' if settings['auth'] else 'off',
            settings['from'], settings['admin']))
        print('config source: %s%s' % (
            sources,
            '' if not overrides else '; env overrides %s' % ','.join(overrides)))
        return 0

    changed = _write_atomic(args.msmtprc, text, stat.S_IRUSR | stat.S_IWUSR)
    try:
        with open(args.aliases, 'r', encoding='utf-8') as handle:
            current = handle.read()
        aliases_mode = stat.S_IMODE(os.stat(args.aliases).st_mode)
    except FileNotFoundError:
        current = ''
        aliases_mode = 0o644
    merged = merge_aliases(current, str(settings['admin']))
    if merged != current:
        _write_atomic(args.aliases, merged, aliases_mode)
    if args.json:
        print('{"msmtprc_changed": %s, "host": "%s", "port": %d, "tls": "%s", '
              '"auth": %s, "from": "%s", "admin": "%s", "source": "%s", '
              '"env_overrides": %s}' % (
                  'true' if changed else 'false', settings['host'],
                  settings['port'], settings['tls'],
                  'true' if settings['auth'] else 'false',
                  settings['from'], settings['admin'], sources,
                  json.dumps(overrides)))
    else:
        print('msmtprc written: %s (0600 root, %s)' % (
            args.msmtprc, 'changed' if changed else 'unchanged'))
        print('root alias -> %s' % settings['admin'])
        print('config source: %s%s' % (
            sources, '' if not overrides else '; env overrides %s' % ','.join(overrides)))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
