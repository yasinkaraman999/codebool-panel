"""What a Node.js application may look like (docs/node-apps.md).

Pure checks shared by the API (node_api.py) and the root helper
(ops/cloudpanel-node): settings, environment variables, the commands of the
package managers. Messages are shown to the user as they are.
"""
from __future__ import annotations

import re

# Same rule as the Docker applications (cloudpanel-apps, a test compares them):
# never a PHP pool, a site container or a service of the server.
PORT_BANDS = ((1024, 10999), (30000, 65535))
PORT_DENY = (1053, 3306, 4190, 5335, 5432, 6379, 8080, 8081, 8443, 8888)
FIRST_PORT = 3000
MANAGERS = ('npm', 'yarn', 'pnpm')
KINDS = ('script', 'file', 'command')
LOCK_FILES = ('package-lock.json', 'yarn.lock', 'pnpm-lock.yaml')
MAX_COMMAND = 1000
MAX_ENV = 16384
OLDEST = 18

FOLDER_RE = re.compile(r'\A(?:/(?!\.\.?(?:/|\Z))[A-Za-z0-9_.-]{1,64}){0,4}\Z')
SCRIPT_RE = re.compile(r'\A[A-Za-z0-9][A-Za-z0-9:._-]{0,63}\Z')
FILE_RE = re.compile(r'\A(?!.*\.\.)[A-Za-z0-9_][A-Za-z0-9_./-]{0,190}\.(?:js|mjs|cjs|ts|mts)\Z')
PACKAGE_RE = re.compile(r'\A(?:@[a-z0-9~][a-z0-9._~-]*/)?[a-z0-9~][a-z0-9._~-]*\Z', re.I)
TAG_RE = re.compile(r'\A[A-Za-z0-9][A-Za-z0-9._+-]{0,60}\Z')
RESERVED = ('PORT',)                            # variables the panel sets itself
KEY_RE = re.compile(r'\A[A-Za-z_][A-Za-z0-9_]{0,99}\Z')


class NodeError(ValueError):
    pass


def valid_port(port):
    return (type(port) is int and any(low <= port <= high for low, high in PORT_BANDS)
            and port not in PORT_DENY)


def check_port(port):
    if not valid_port(port):
        raise NodeError('Bu port kullanılamaz. 1024–10999 ya da 30000–65535 arasından seçin; '
                        '%s sunucunun kendi portları' % ', '.join(str(p) for p in PORT_DENY))
    return port


def clean_command(value):
    text = str(value or '').strip()
    if not text or len(text) > MAX_COMMAND or any(ord(c) < 32 or ord(c) == 127 for c in text):
        raise NodeError('Komut tek satır ve en çok %d karakter olmalı' % MAX_COMMAND)
    return text


def check_folder(value):
    if not FOLDER_RE.match(str(value or '')):
        raise NodeError('Klasör geçersiz')
    return str(value or '')


def check_start(kind, value, instances):
    """The start setting as it is stored."""
    value = str(value or '').strip()
    if kind == 'script':
        if not SCRIPT_RE.match(value):
            raise NodeError('package.json içindeki komutun adı geçersiz')
    elif kind == 'file':
        if not FILE_RE.match(value) or '//' in value:
            raise NodeError('Başlangıç dosyası server.js ya da dist/main.js gibi olmalı')
    elif kind == 'command':
        value = clean_command(value)
    else:
        raise NodeError('Başlatma şekli geçersiz')
    if instances > 1 and kind != 'file':
        # PM2 shares one port between copies only for a file it loads itself.
        raise NodeError('Birden çok kopya yalnız “Dosya” ile başlatılan uygulamada olur')
    return value


def parse_package(text):
    """(name, tag or None) of ``express``, ``@scope/name@1.2``."""
    text = str(text or '').strip()
    name, mark, tag = text.rpartition('@') if '@' in text[1:] else (text, '', '')
    if len(name) > 214 or not PACKAGE_RE.match(name) or (mark and not TAG_RE.match(tag)):
        raise NodeError('Paket adı geçersiz. Örnek: express ya da express@5')
    return name, tag or None


def parse_env(text, reserved=RESERVED):
    """{name: value} of ``NAME=value`` lines, the way .env files are read."""
    text = str(text or '')
    if len(text.encode()) > MAX_ENV or '\0' in text:
        raise NodeError('Ortam değişkenleri en çok 16 KB olabilir')
    out = {}
    for number, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        key, mark, value = line.removeprefix('export ').partition('=')
        key, value = key.strip(), value.strip()
        if not mark or not KEY_RE.match(key):
            raise NodeError('%d. satır AD=değer biçiminde olmalı' % number)
        if key in reserved:
            raise NodeError('%d. satır: %s panelden gelir; Ayarlar’daki Port alanını değiştirin' % (number, key))
        if len(value) > 1 and value[0] == value[-1] and value[0] in '"\'`':
            quote, value = value[0], value[1:-1]
            if quote == '"':
                value = value.replace('\\n', '\n')
        elif ' #' in value:
            value = value.split(' #', 1)[0].rstrip()
        out[key] = value
    if len(out) > 200:
        raise NodeError('En çok 200 ortam değişkeni olabilir')
    return out


def shell_start(manager, kind, value):
    """The start command as one shell line (not for kind ``file``)."""
    return 'exec %s run %s' % (manager, value) if kind == 'script' else value


INSTALL = {'npm': 'npm install --include=dev', 'yarn': 'yarn install --production=false',
           'pnpm': 'pnpm install --prod=false'}
ADD = {'npm': 'npm install', 'yarn': 'yarn add', 'pnpm': 'pnpm add'}
REMOVE = {'npm': 'npm uninstall', 'yarn': 'yarn remove', 'pnpm': 'pnpm remove'}


# What each manager leaves in the node_modules it made.
MARKS = {'npm': '.package-lock.json', 'yarn': '.yarn-integrity', 'pnpm': '.modules.yaml'}


def shell_action(manager, action, value='', dev=False, has_build=False):
    """(shell line, text for the panel) of one package manager job.

    Every value was checked against a pattern without shell characters; only
    ``command`` is the owner's own text.
    """
    if manager not in MANAGERS:
        raise NodeError('Paket yöneticisi geçersiz')
    install = INSTALL[manager]
    if action in ('install', 'deploy'):
        # Packages another manager installed (or uploaded from a Windows or Mac
        # computer) do not fit: only what this manager alone made is kept.
        others = ''.join(' && [ ! -e node_modules/%s ]' % mark for name, mark in MARKS.items() if name != manager)
        line = 'rm -f -- %s && { { [ -e node_modules/%s ]%s; } || rm -rf node_modules; } && %s' % (
            ' '.join(LOCK_FILES), MARKS[manager], others, install)
        if action == 'deploy' and has_build:
            line += ' && %s run build' % manager
            install += ' && %s run build' % manager
        return line, install
    if action == 'script':
        if not SCRIPT_RE.match(str(value)):
            raise NodeError('package.json içindeki komutun adı geçersiz')
        line = '%s run %s' % (manager, value)
        return line, line
    if action in ('add', 'update', 'remove'):
        name, tag = parse_package(value)
        if action == 'remove':
            line = '%s %s' % (REMOVE[manager], name)
        else:
            tag = 'latest' if action == 'update' else tag
            line = '%s %s%s%s' % (ADD[manager], '-D ' if dev else '', name, '@' + tag if tag else '')
        return line, line
    if action == 'command':
        line = clean_command(value)
        return line, line
    raise NodeError('İşlem geçersiz')


def support_ends(major):
    """Last day of security updates; None when it is not known (27 and later
    follow a new calendar, odd versions never get long support)."""
    if major % 2 == 0 and 18 <= major <= 26:
        return '%d-04-30' % (2025 + (major - 18) // 2)
    return None
