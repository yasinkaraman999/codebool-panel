#!/usr/bin/env python3
"""The managed block of the panel's own nginx vhost.

CloudPanel writes the vhost of the panel address; this tool adds one marked
block to it: the page visitors get while the control API restarts (502/504)
and the larger body limit of database dump uploads. It also removes the wake
gate that earlier versions put into reverse-proxy vhosts.

Idempotent. Every touched file is put back when `nginx -t` or the reload fails.

    cloudpanel-panel-nginx apply            # panel host from the API unit
    cloudpanel-panel-nginx apply --dry-run
"""
import argparse
import os
import re
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

CONFIG_ROOT = '/etc/nginx'
NGINX = '/usr/sbin/nginx'
SYSTEMCTL = '/usr/bin/systemctl'
MAX_BYTES = 1 << 20

OLD_GATE = ('# BEGIN KATMAN SLEEP GATE (managed; do not edit)', '# END KATMAN SLEEP GATE')
PANEL = ('# BEGIN KATMAN PANEL MAINTENANCE (managed; do not edit)', '# END KATMAN PANEL MAINTENANCE')

ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8'}
DOMAIN = re.compile(r'\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?'
                    r'(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+\Z')
PROXY_ANY = re.compile(r'^\s*proxy_pass\s+([^;]+);', re.M)


class VhostError(Exception):
    """The vhost is not in the reviewed shape; refuse to guess."""


def mask(text):
    """Blank out comments and quoted strings, preserving length and offsets."""
    out = list(text)
    index, size = 0, len(text)
    while index < size:
        char = text[index]
        if char == '#':
            while index < size and text[index] != '\n':
                out[index] = ' '
                index += 1
        elif char in '"\'':
            quote = char
            out[index] = ' '
            index += 1
            while index < size:
                if text[index] == '\\' and index + 1 < size:
                    out[index] = out[index + 1] = ' '
                    index += 2
                elif text[index] == quote:
                    out[index] = ' '
                    index += 1
                    break
                else:
                    out[index] = ' '
                    index += 1
        else:
            index += 1
    return ''.join(out)


def brace_pairs(masked):
    stack, pairs = [], {}
    for index, char in enumerate(masked):
        if char == '{':
            stack.append(index)
        elif char == '}':
            if not stack:
                raise VhostError('Unbalanced closing brace')
            pairs[stack.pop()] = index
    if stack:
        raise VhostError('Unbalanced opening brace')
    return pairs


def server_blocks(masked):
    pairs = brace_pairs(masked)
    blocks = []
    for match in re.finditer(r'\bserver\s*\{', masked):
        brace = match.end() - 1
        if brace not in pairs:
            raise VhostError('Unbalanced server block')
        blocks.append((match.start(), brace, pairs[brace]))
    return blocks


def strip_block(text, markers):
    """Remove every well-formed marked block; refuse partial or nested ones."""
    begin, end = markers
    result, inside = [], False
    for line in text.splitlines(keepends=True):
        token = line.strip()
        if token == begin:
            if inside:
                raise VhostError('Nested block: ' + begin)
            inside = True
        elif token == end:
            if not inside:
                raise VhostError('Block end without its start: ' + end)
            inside = False
        elif not inside:
            result.append(line)
    if inside:
        raise VhostError('Unterminated block: ' + begin)
    return ''.join(result)


def render_panel_block():
    """Shown when the control API is down or restarting (nginx 502/504)."""
    return '\n'.join([
        PANEL[0],
        '    error_page 502 504 = /_katman_panel_maintenance.html;',
        '    location = /_katman_panel_maintenance.html {',
        '        internal;',
        '        add_header Retry-After 15 always;',
        '        add_header Cache-Control "no-store" always;',
        '        include /etc/nginx/katman-pages/panel.conf;',
        '    }',
        '    # Database dump uploads only: larger body than the 64M server default,',
        '    # streamed to the API (which enforces 256 MB) without buffering.',
        '    location ~ "^/sites/[0-9a-f-]{36}/databases/[0-9a-f-]{36}/import$" {',
        '        client_max_body_size 260m;',
        '        proxy_request_buffering off;',
        '        proxy_pass http://127.0.0.1:18080;',
        '        proxy_http_version 1.1;',
        '        proxy_set_header Host $host;',
        '        proxy_set_header X-Real-IP $remote_addr;',
        '        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;',
        '        proxy_set_header X-Forwarded-Proto $scheme;',
        '        proxy_read_timeout 960;',
        '        proxy_send_timeout 960;',
        '    }',
        PANEL[1],
        '',
    ])


def patched_panel_text(text):
    stripped = strip_block(text, PANEL)
    masked = mask(stripped)
    blocks = [close for _start, brace, close in server_blocks(masked)
              if PROXY_ANY.search(masked[brace:close])]
    if len(blocks) != 1:
        raise VhostError('Panel vhost must have exactly one proxying server block')
    before = stripped[:blocks[0]]
    if not before.endswith('\n'):
        before += '\n'
    return before + render_panel_block() + stripped[blocks[0]:]


def read_file(path, strict_owner):
    info = os.lstat(path)
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise VhostError('Untrusted file %s' % path)
    if strict_owner and info.st_uid != 0:
        raise VhostError('%s is not owned by root' % path)
    if strict_owner and info.st_mode & 0o022:
        raise VhostError('%s is group/other writable' % path)
    if info.st_size > MAX_BYTES:
        raise VhostError('%s is too large' % path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as handle:
        return handle.read().decode('utf-8')


def write_file(path, text, original_mode=0o644):
    path = Path(path)
    fd, temporary = tempfile.mkstemp(prefix='.katman-panel-', dir=str(path.parent))
    try:
        with os.fdopen(fd, 'w') as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, original_mode)
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


class Transaction:
    """Write-ahead list: restore every touched file if nginx rejects the set."""

    def __init__(self):
        self.items = []

    def write(self, path, text):
        path = Path(path)
        if os.path.lexists(path):
            original = read_file(path, strict_owner=False)
            mode = stat.S_IMODE(os.lstat(path).st_mode)
        else:
            original, mode = None, 0o644
        self.items.append((path, original, mode))
        write_file(path, text, mode)

    def rollback(self):
        for path, original, mode in reversed(self.items):
            if original is None:
                try:
                    path.unlink()
                except FileNotFoundError:
                    pass
            else:
                write_file(path, original, mode)
        self.items = []


def run_checked(argv, timeout=30):
    process = subprocess.run(argv, stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             env=ENV, cwd='/', timeout=timeout, check=False)
    return process.returncode, (process.stdout + process.stderr).decode('utf-8', 'replace')


def apply(root, panel_host, *, nginx=NGINX, reload_nginx=True, strict_owner=True, dry_run=False):
    """{vhost name: 'changed'}; everything is put back when nginx refuses it."""
    sites = Path(root) / 'sites-enabled'
    if not sites.is_dir():
        raise VhostError('Missing %s' % sites)
    transaction, changed = Transaction(), {}
    try:
        for path in sorted(sites.glob('*.conf')):
            host = path.name[:-5]
            if not DOMAIN.match(host) or not path.is_file():
                continue
            original = read_file(path, strict_owner)
            text = strip_block(original, OLD_GATE)
            if host == panel_host:
                text = patched_panel_text(text)
            if text != original:
                changed[host] = 'changed'
                if not dry_run:
                    transaction.write(path, text)
        if changed and not dry_run:
            code, output = run_checked([nginx, '-t'])
            if code != 0:
                raise VhostError('nginx -t rejected the change:\n' + output.strip())
            if reload_nginx:
                code, output = run_checked([SYSTEMCTL, 'reload', 'nginx'])
                if code != 0:
                    raise VhostError('systemctl reload nginx failed:\n' + output.strip())
    except BaseException:
        transaction.rollback()
        raise
    return changed


def panel_host_from_service():
    """Panel hostname from the API unit's CONTROL_BROWSER_ORIGINS (or None)."""
    try:
        out = subprocess.run([SYSTEMCTL, 'show', '-p', 'Environment',
                              'cloudpanel-control.service'], capture_output=True,
                             text=True, timeout=10, env=ENV).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    match = re.search(r'CONTROL_BROWSER_ORIGINS=https://([A-Za-z0-9.-]+)', out)
    host = match.group(1).lower() if match else None
    return host if host and DOMAIN.match(host) else None


def main(argv=None):
    parser = argparse.ArgumentParser(description="Managed block of the panel's nginx vhost")
    parser.add_argument('action', choices=['apply'])
    parser.add_argument('--panel-host', help='default: the address in the API unit')
    parser.add_argument('--config-root', default=CONFIG_ROOT)
    parser.add_argument('--dry-run', action='store_true')
    args = parser.parse_args(sys.argv[1:] if argv is None else argv)
    if os.geteuid() != 0:
        print('Run with sudo', file=sys.stderr)
        return 1
    try:
        changed = apply(args.config_root, (args.panel_host or '').lower() or panel_host_from_service(),
                        dry_run=args.dry_run)
    except (VhostError, OSError, subprocess.SubprocessError) as exc:
        print('cloudpanel-panel-nginx: %s' % exc, file=sys.stderr)
        return 1
    print('\n'.join('%s %s' % item for item in changed.items()) or 'unchanged')
    return 0


if __name__ == '__main__':
    sys.exit(main())
