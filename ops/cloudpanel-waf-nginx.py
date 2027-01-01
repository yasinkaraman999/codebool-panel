#!/usr/bin/python3 -I
"""Idempotent ModSecurity + OWASP CRS wiring for CloudPanel vhosts.

## One engine per nginx instance

ModSecurity v3 compiles a separate copy of the CRS for every server block that
carries its own `modsecurity_rules_file` (~37.5 MB per block, measured in
docs/capacity.md). `apply` therefore writes:

1. a single managed block inside the `http` block of nginx.conf:
       modsecurity on;
       modsecurity_rules_file /etc/nginx/modsecurity/main.conf;
2. a tiny marker inside every traffic-bearing `server` block that only toggles
   the inherited engine:
       modsecurity on;      # or `modsecurity off;` for a disabled site
3. `modsecurity off;` inside internal loopback upstream blocks, so CloudPanel's
   443 -> 127.0.0.1:8080 PHP shape stays a single WAF pass.

CRS, exceptions and per-site mode rules are included exactly once by
main.conf. `site-modes.conf` holds host-scoped `ctl:ruleEngine` rules for sites
that differ from the global mode; it is one file for the whole instance, not
one rules file per vhost.

Every vhost keeps its existing directives; in particular the single
`proxy_pass` invariant asserted by `local_network_helper.verify_site` is never
touched. The managed blocks contain no `proxy_pass`, `auth_request` or
`error_page`.

Single-pass rule: when a vhost also has an internal plain-HTTP server block on
the loopback upstream port (CloudPanel's PHP shape: 443 -> 127.0.0.1:8080),
that block is bound to loopback (`127.0.0.1` / `[::1]`) and explicitly turns
the inherited engine off. Binding it to loopback keeps direct external access
from bypassing the WAF; `modsecurity off` keeps the request from crossing the
CRS twice.

Per-site mode uses host-scoped `ctl:ruleEngine` because ModSecurity v3 applies
a `SecRuleEngine` directive only from the first rules file that sets it, and a
per-server rules file would recompile the whole CRS. `ctl` is transaction
scoped and runs in phase 1, before the CRS phase-2 blocking evaluation.

`set-mode --global` rewrites the managed block in main.conf. `set-mode
--domain off` writes `modsecurity off;` into the vhost marker and keeps the
site's own entry in site-modes.conf (`status` reports it as `configured`), so
turning the WAF back on can restore it; `detection` and `active` write that
host-scoped entry. A disabled site without an own entry that is re-enabled in
the global mode follows the global mode again. All mutating verbs run
`nginx -t` and roll back on failure. `status` prints a table, or JSON with
`--json` for the control API.

Usage:
    cloudpanel-waf-nginx apply --all
    cloudpanel-waf-nginx apply --domain app.example.com
    cloudpanel-waf-nginx remove --all
    cloudpanel-waf-nginx status --json
    cloudpanel-waf-nginx set-mode --global active
    cloudpanel-waf-nginx set-mode --domain app.example.com --mode detection
"""
import argparse
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

CONFIG_ROOT = '/etc/nginx'
MODSEC_ROOT = '/etc/nginx/modsecurity'
CRS_ROOT = '/usr/share/modsecurity-crs'
AUDIT_LOG = '/var/log/nginx/modsec-audit.log'
OFFSET_FILE = '/var/lib/cloudpanel-waf/audit.offset'
MODULE_PATH = '/usr/lib/nginx/modules/ngx_http_modsecurity_module.so'
MODULES_ENABLED = '/etc/nginx/modules-enabled/50-mod-http-modsecurity.conf'
NGINX = '/usr/sbin/nginx'
SYSTEMCTL = '/usr/bin/systemctl'
MAX_BYTES = 1 << 20

WAF_BEGIN = '# BEGIN CLOUDPANEL WAF (managed; do not edit)'
WAF_END = '# END CLOUDPANEL WAF'
UPSTREAM_BEGIN = '# BEGIN CLOUDPANEL WAF UPSTREAM (managed; do not edit)'
UPSTREAM_END = '# END CLOUDPANEL WAF UPSTREAM'
HTTP_BEGIN = '# BEGIN CLOUDPANEL WAF HTTP (managed; do not edit)'
HTTP_END = '# END CLOUDPANEL WAF HTTP'
SITE_MODE_BEGIN = '# BEGIN CLOUDPANEL WAF SITE MODES (managed; do not edit)'
SITE_MODE_END = '# END CLOUDPANEL WAF SITE MODES'
MODE_BEGIN = '# BEGIN CLOUDPANEL WAF MODE (managed; do not edit)'
MODE_END = '# END CLOUDPANEL WAF MODE'
SITE_MODE_ID_BASE = 901000
SITE_MODE_LIMIT = 400

MODES = ('off', 'detection', 'active')
ENGINE = {'off': 'Off', 'detection': 'DetectionOnly', 'active': 'On'}
MODE_CTL = {'off': 'Off', 'detection': 'DetectionOnly', 'active': 'On'}

ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8'}
DOMAIN = re.compile(r'\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?'
                    r'(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+\Z')


class VhostError(Exception):
    """The vhost is not in the reviewed shape; refuse to guess."""


class SkippedVhost(Exception):
    """No traffic-bearing server block (redirect-only or no server_name)."""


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


def strip_marked(text, begin, end):
    """Remove well-formed marker blocks of one kind; refuse partial ones."""
    lines = text.splitlines(keepends=True)
    result, inside, count = [], False, 0
    for line in lines:
        token = line.strip()
        if token == begin:
            if inside:
                raise VhostError('Nested marker blocks')
            inside = True
            count += 1
            continue
        if token == end:
            if not inside:
                raise VhostError('Marker END without BEGIN')
            inside = False
            continue
        if not inside:
            result.append(line)
    if inside:
        raise VhostError('Unterminated marker block')
    return ''.join(result), count


def strip_markers(text):
    """Remove every WAF marker kind from a vhost / nginx.conf."""
    text, first = strip_marked(text, WAF_BEGIN, WAF_END)
    text, second = strip_marked(text, UPSTREAM_BEGIN, UPSTREAM_END)
    text, third = strip_marked(text, HTTP_BEGIN, HTTP_END)
    return text, first + second + third


def traffic_blocks(masked):
    """Return server blocks that serve traffic, skipping redirect-only ones."""
    selected = []
    for _, brace, close in server_blocks(masked):
        body = masked[brace:close]
        if not re.search(r'^\s*server_name\s+\S', body, re.M):
            continue
        redirect = re.search(r'^\s*return\s+\S', body, re.M)
        serving = re.search(r'^\s*(?:root|location|proxy_pass|fastcgi_pass|'
                            r'try_files|index)\b', body, re.M)
        if redirect and not serving:
            continue
        selected.append((brace, close))
    return selected


LISTEN = re.compile(r'^(\s*listen\s+)([^;]+)(\s*;.*)$', re.M)
PROXY_TARGET = re.compile(
    r'^\s*proxy_pass\s+https?://(?:127\.0\.0\.1|localhost|\[::1\]):(\d+)\b',
    re.M)


def listen_port(token):
    """Port from an nginx `listen` token, or None for flags/unix sockets."""
    if token.startswith('unix:'):
        return None
    match = re.search(r'(?:^|:)(\d+)$', token)
    if not match:
        return None
    port = int(match.group(1))
    return port if 1 <= port <= 65535 else None


def parse_listens(body):
    """Return (plain_ports, has_tls) from the listen directives of a block."""
    ports, tls = set(), False
    for match in LISTEN.finditer(body):
        tokens = match.group(2).split()
        flags = {token.lower() for token in tokens}
        if 'ssl' in flags or 'quic' in flags:
            tls = True
            continue
        for token in tokens:
            port = listen_port(token)
            if port is not None:
                ports.add(port)
    return ports, tls


def proxy_targets(masked):
    """Loopback upstream ports referenced by proxy_pass in this vhost."""
    return {int(match.group(1)) for match in PROXY_TARGET.finditer(masked)}


def upstream_blocks(masked):
    """Map closing brace -> (opening brace, port) for internal upstream blocks.

    CloudPanel's PHP vhost has two server blocks in one file: a public TLS
    block and an internal plain-HTTP block on the proxy target port. The public
    block already evaluates ModSecurity; the internal block is reached only
    through that proxy, so evaluating the engine again doubles the per-request
    WAF cost for every request without adding coverage. Such blocks are bound
    to loopback below so direct external access cannot bypass the WAF.
    """
    targets = proxy_targets(masked)
    found = {}
    if not targets:
        return found
    for _, brace, close in server_blocks(masked):
        ports, tls = parse_listens(masked[brace:close])
        hit = ports & targets
        if not tls and hit:
            found[close] = (brace, sorted(hit)[0])
    return found


def loopback_token(token, port):
    if token in ('127.0.0.1:%d' % port, '[::1]:%d' % port):
        return token
    if token in (str(port), '*:%d' % port, '0.0.0.0:%d' % port):
        return '127.0.0.1:%d' % port
    if token == '[::]:%d' % port:
        return '[::1]:%d' % port
    raise VhostError('Cannot bind internal listener %r to loopback' % token)


def loopback_bind(body, ports):
    """Bind the internal block's plain listeners to loopback only."""
    def rewrite(match):
        tokens = match.group(2).split()
        for index, token in enumerate(tokens):
            if listen_port(token) in ports:
                tokens[index] = loopback_token(token, listen_port(token))
        return match.group(1) + ' '.join(tokens) + match.group(3)
    return LISTEN.sub(rewrite, body)


# Katman blocks that switch the engine off for one location on purpose (the
# database web UI must pass SQL text). They carry their own markers and are
# owned by their helper (ops/cloudpanel-dbadmin), so they are not "foreign".
KATMAN_OWNED_RE = re.compile(r'(?ms)^[ \t]*# BEGIN KATMAN DBADMIN[^\n]*\n.*?^[ \t]*# END KATMAN DBADMIN[^\n]*$')


def blank_owned(text):
    """Blank Katman-owned blocks (length preserved, braces balanced)."""
    return KATMAN_OWNED_RE.sub(lambda m: re.sub(r'[^\n]', ' ', m.group(0)), text)


def assert_no_foreign_waf(masked):
    if re.search(r'^\s*modsecurity(?:_rules_file|_rules|_transaction_id)?\s',
                 masked, re.M):
        raise VhostError('Vhost already has an unmanaged modsecurity directive')


def render_block(enabled=True):
    """The per-server marker: only toggles the inherited engine."""
    return '\n'.join([
        WAF_BEGIN,
        '    modsecurity %s;' % ('on' if enabled else 'off'),
        WAF_END,
        '',
    ])


def render_upstream_block():
    """The internal loopback block: never evaluate the inherited engine."""
    return '\n'.join([
        UPSTREAM_BEGIN,
        '    modsecurity off;',
        UPSTREAM_END,
        '',
    ])


def render_http_block(main_rules):
    """The only rules include for this nginx instance."""
    return '\n'.join([
        HTTP_BEGIN,
        '    modsecurity on;',
        '    modsecurity_rules_file ' + str(main_rules) + ';',
        HTTP_END,
        '',
    ])


def marker_enabled(text):
    """False when the managed per-server marker says `modsecurity off;`."""
    pattern = re.compile(r'^' + re.escape(WAF_BEGIN) + r'\s*$.*?^'
                         + re.escape(WAF_END) + r'\s*$', re.M | re.S)
    match = pattern.search(text)
    if not match:
        return True
    return not re.search(r'^\s*modsecurity\s+off\s*;', match.group(0), re.M)


def patched_text(text, force_enabled=None):
    stripped, _ = strip_markers(text)
    enabled = marker_enabled(text) if force_enabled is None else force_enabled
    masked = mask(blank_owned(stripped))
    assert_no_foreign_waf(masked)
    targets = traffic_blocks(masked)
    if not targets:
        raise SkippedVhost('no traffic server block')
    upstreams = upstream_blocks(masked)
    block = render_block(enabled)
    upstream_block = render_upstream_block()
    edits = []
    for brace, close in targets:
        if close in upstreams:
            inner, port = upstreams[close]
            body = loopback_bind(stripped[inner:close + 1], {port})
            before = body[:-1]
            prefix = '' if before.endswith('\n') else '\n'
            edits.append((inner, close + 1, before + prefix + upstream_block + '}'))
        else:
            before = stripped[:close]
            prefix = '' if before.endswith('\n') else '\n'
            edits.append((close, close, prefix + block))
    result = stripped
    for start, end, replacement in sorted(edits, key=lambda item: item[0],
                                          reverse=True):
        result = result[:start] + replacement + result[end:]
    return result


def http_patched_text(text, main_rules):
    """Insert or refresh the single http-level engine block."""
    stripped, _ = strip_marked(text, HTTP_BEGIN, HTTP_END)
    masked = mask(stripped)
    pairs = brace_pairs(masked)
    match = re.search(r'\bhttp\s*\{', masked)
    if not match:
        raise VhostError('nginx.conf has no http block')
    brace = match.end() - 1
    close = pairs[brace]
    before = stripped[:close]
    prefix = '' if before.endswith('\n') else '\n'
    block = render_http_block(main_rules)
    return stripped[:close] + prefix + block + stripped[close:]


def http_enabled(text):
    return HTTP_BEGIN in text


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
    fd, temporary = tempfile.mkstemp(prefix='.cloudpanel-waf-', dir=str(path.parent))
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
    """Write-ahead list: restore every touched file if a later step fails."""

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


def render_mode_block(mode):
    return '\n'.join([MODE_BEGIN, 'SecRuleEngine ' + ENGINE[mode], MODE_END])


def replace_mode_block(text, mode):
    pattern = re.compile(r'^' + re.escape(MODE_BEGIN) + r'\s*$.*?^'
                         + re.escape(MODE_END) + r'\s*$', re.M | re.S)
    if not pattern.search(text):
        raise VhostError('global WAF mode block is missing from main.conf')
    return pattern.sub(render_mode_block(mode), text, count=1)


def global_mode(text):
    match = re.search(r'^' + re.escape(MODE_BEGIN) + r'\s*\nSecRuleEngine\s+(\w+)',
                      text, re.M)
    if not match:
        return 'detection'
    return {'On': 'active', 'Off': 'off',
            'DetectionOnly': 'detection'}.get(match.group(1), 'detection')


def run_checked(argv, timeout=60):
    process = subprocess.run(argv, stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             env=ENV, cwd='/', timeout=timeout, check=False)
    return process.returncode, (process.stdout + process.stderr).decode('utf-8', 'replace')


def config_paths(root, modsec_root):
    root = Path(root)
    modsec = Path(modsec_root)
    return root, root / 'sites-enabled', modsec


def ensure_shared(modsec, transaction):
    """Create the config directory and the single shared site-mode file."""
    for path in (modsec,):
        path.mkdir(mode=0o755, parents=True, exist_ok=True)
    main_rules = modsec / 'main.conf'
    if not main_rules.is_file():
        raise VhostError('Missing %s; install the WAF config before applying' % main_rules)
    modes = modsec / 'site-modes.conf'
    if not modes.exists():
        transaction.write(modes, render_site_modes({}))
    return modes


def render_site_modes(entries):
    """One host-scoped phase-1 ctl per non-inherit site, one include total."""
    lines = [
        SITE_MODE_BEGIN,
        '# Generated by cloudpanel-waf-nginx. One host-scoped ctl per site;',
        '# the CRS itself is included once at the http level.',
    ]
    if len(entries) > SITE_MODE_LIMIT:
        raise VhostError('Too many per-site mode entries (%d > %d)'
                         % (len(entries), SITE_MODE_LIMIT))
    for index, domain in enumerate(sorted(entries)):
        mode = entries[domain]
        if mode == 'inherit':
            continue
        rule_id = SITE_MODE_ID_BASE + index
        lines.append(
            'SecRule REQUEST_HEADERS:Host "@rx ^%s$" '
            '"id:%d,phase:1,pass,nolog,ctl:ruleEngine=%s"'
            % (re.escape(domain), rule_id, MODE_CTL[mode]))
    lines.append(SITE_MODE_END)
    lines.append('')
    return '\n'.join(lines)


def read_site_modes(text):
    """Parse the managed site-mode file into {domain: mode}."""
    entries = {}
    pattern = re.compile(
        r'REQUEST_HEADERS:Host\s+"@rx\s+\^(?P<host>.+?)\$"\s+'
        r'"id:\d+,phase:1,pass,nolog,ctl:ruleEngine=(?P<mode>\w+)"')
    for match in pattern.finditer(text):
        host = match.group('host').replace('\\.', '.')
        entries[host] = {'On': 'active', 'Off': 'off',
                         'DetectionOnly': 'detection'}[match.group('mode')]
    return entries


def legacy_site_mode(path):
    """Mode from a pre-http-level site-mode/<domain>.conf, or None."""
    try:
        text = read_file(path, strict_owner=False)
    except OSError:
        return None
    match = re.search(r'ctl:ruleEngine=(On|Off|DetectionOnly)\b', text)
    if not match:
        return None
    return {'On': 'active', 'Off': 'off',
            'DetectionOnly': 'detection'}[match.group(1)]


def migrate_site_mode(modsec, domain, transaction):
    """Carry a legacy per-vhost override into the shared file exactly once."""
    legacy = modsec / 'site-mode' / (domain + '.conf')
    mode = legacy_site_mode(legacy)
    if mode is None:
        return False
    path = modsec / 'site-modes.conf'
    try:
        entries = read_site_modes(read_file(path, strict_owner=False))
    except OSError:
        entries = {}
    if domain in entries:
        return False
    entries[domain] = mode
    transaction.write(path, render_site_modes(entries))
    return True


def write_site_mode(modsec, domain, mode, transaction):
    """Update one host entry inside the single site-modes file."""
    path = modsec / 'site-modes.conf'
    try:
        original = read_file(path, strict_owner=False)
    except OSError:
        original = render_site_modes({})
    entries = read_site_modes(original)
    if mode == 'inherit':
        entries.pop(domain, None)
    else:
        entries[domain] = mode
    candidate = render_site_modes(entries)
    if candidate != original:
        transaction.write(path, candidate)
        return True
    return False


def listen_changed(before, after):
    """True when a listen directive changed; a reload cannot rebind a port."""
    def directives(text):
        masked = mask(text)
        return [line.strip() for line in masked.splitlines()
                if line.strip().startswith('listen ')]
    return directives(before) != directives(after)


def apply_domains(root, modsec_root, domains, *, nginx=NGINX,
                  reload_nginx=True, strict_owner=True, dry_run=False):
    root, sites_enabled, modsec = config_paths(root, modsec_root)
    if not sites_enabled.is_dir():
        raise VhostError('Missing %s' % sites_enabled)
    nginx_conf = root / 'nginx.conf'
    if not nginx_conf.is_file():
        raise VhostError('Missing %s' % nginx_conf)
    transaction = Transaction()
    statuses = {}
    http_changed = False
    needs_restart = False
    try:
        if not dry_run:
            ensure_shared(modsec, transaction)
        original_http = read_file(nginx_conf, strict_owner)
        candidate_http = http_patched_text(original_http, modsec / 'main.conf')
        if candidate_http != original_http:
            http_changed = True
            if not dry_run:
                transaction.write(nginx_conf, candidate_http)
        for domain in domains:
            if not DOMAIN.match(domain):
                raise VhostError('Invalid domain %r' % domain)
            path = sites_enabled / (domain + '.conf')
            if not path.is_file():
                raise VhostError('Missing vhost %s' % path)
            original = read_file(path, strict_owner)
            try:
                candidate = patched_text(original)
            except SkippedVhost as exc:
                statuses[domain] = 'skipped: ' + str(exc)
                continue
            if candidate == original:
                statuses[domain] = 'unchanged'
                continue
            statuses[domain] = 'changed'
            needs_restart = needs_restart or listen_changed(original, candidate)
            if not dry_run:
                transaction.write(path, candidate)
                migrate_site_mode(modsec, domain, transaction)
        if (http_changed or any(value == 'changed' for value in statuses.values())) \
                and not dry_run:
            code, output = run_checked([nginx, '-t'])
            if code != 0:
                raise VhostError('nginx -t rejected the change:\n' + output.strip())
            if reload_nginx:
                # A listener change cannot be applied by reload (old workers
                # keep the wildcard socket). The first http-level rules include
                # is a module/CRS configuration change, so restart to avoid the
                # ~37 MB per-generation reload leak. Everything else reloads.
                action = 'restart' if (needs_restart or http_changed) else 'reload'
                code, output = run_checked([SYSTEMCTL, action, 'nginx'])
                if code != 0:
                    raise VhostError('systemctl %s nginx failed:\n%s'
                                     % (action, output.strip()))
    except BaseException:
        if not dry_run:
            transaction.rollback()
        raise
    return statuses


def remove_domains(root, modsec_root, domains, *, nginx=NGINX,
                   reload_nginx=True, strict_owner=True, dry_run=False,
                   all_domains=False):
    root, sites_enabled, modsec = config_paths(root, modsec_root)
    if not sites_enabled.is_dir():
        raise VhostError('Missing %s' % sites_enabled)
    nginx_conf = root / 'nginx.conf'
    transaction = Transaction()
    statuses = {}
    changed = False
    http_changed = False
    try:
        for domain in domains:
            if not DOMAIN.match(domain):
                raise VhostError('Invalid domain %r' % domain)
            path = sites_enabled / (domain + '.conf')
            if not path.is_file():
                raise VhostError('Missing vhost %s' % path)
            original = read_file(path, strict_owner)
            stripped, count = strip_markers(original)
            if not count:
                statuses[domain] = 'unchanged'
                continue
            statuses[domain] = 'removed'
            changed = True
            if not dry_run:
                transaction.write(path, stripped)
                if not all_domains:
                    # The engine is inherited from http; stripping the marker
                    # alone would leave the site scanned. A host-scoped ctl
                    # keeps it off without a per-vhost rules file.
                    write_site_mode(modsec, domain, 'off', transaction)
        if all_domains and nginx_conf.is_file():
            original_http = read_file(nginx_conf, strict_owner)
            stripped_http, count = strip_marked(original_http, HTTP_BEGIN, HTTP_END)
            if count:
                http_changed = True
                changed = True
                if not dry_run:
                    transaction.write(nginx_conf, stripped_http)
            if not dry_run:
                modes = modsec / 'site-modes.conf'
                if modes.exists():
                    transaction.write(modes, render_site_modes({}))
        if changed and not dry_run:
            code, output = run_checked([nginx, '-t'])
            if code != 0:
                raise VhostError('nginx -t rejected the change:\n' + output.strip())
            if reload_nginx:
                action = 'restart' if http_changed else 'reload'
                code, output = run_checked([SYSTEMCTL, action, 'nginx'])
                if code != 0:
                    raise VhostError('systemctl %s nginx failed:\n%s'
                                     % (action, output.strip()))
    except BaseException:
        if not dry_run:
            transaction.rollback()
        raise
    return statuses


def discover_domains(root):
    _, sites_enabled, _ = config_paths(root, root)
    if not sites_enabled.is_dir():
        raise VhostError('Missing %s' % sites_enabled)
    return sorted(path.name[:-5] for path in sites_enabled.glob('*.conf')
                  if DOMAIN.match(path.name[:-5]))


def read_offset(path):
    try:
        return int(Path(path).read_text().strip() or '0')
    except (OSError, ValueError):
        return 0


def write_offset(path, value):
    try:
        path = Path(path)
        path.parent.mkdir(mode=0o750, parents=True, exist_ok=True)
        temporary = path.with_name(path.name + '.new')
        temporary.write_text(str(value) + '\n')
        os.chmod(temporary, 0o640)
        os.replace(temporary, path)
    except OSError:
        pass


def parse_events(path, offset_path, site_modes, default_mode):
    """Return incremental audit-log events and persist the new offset."""
    path = Path(path)
    if not path.is_file():
        return []
    try:
        size = path.stat().st_size
    except OSError:
        return []
    offset = read_offset(offset_path)
    if size < offset:
        offset = 0
    if size == offset:
        return []
    try:
        with path.open('rb') as handle:
            handle.seek(offset)
            blob = handle.read().decode('utf-8', 'replace')
    except OSError:
        return []
    complete = blob.rfind('-Z--')
    if complete == -1:
        return []
    complete += len('-Z--\n')
    blob = blob[:complete]
    new_offset = offset + len(blob.encode('utf-8'))

    aggregate = {}
    for block in re.split(r'(?m)^---[A-Za-z0-9]+---A--\s*$', blob)[1:]:
        request = re.search(r'(?m)^(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|CONNECT|TRACE)\s+(\S+)\s+HTTP/', block)
        host = re.search(r'(?im)^Host:\s*([^\s]+)', block)
        stamp = re.search(r'^\[([^\]]+)\]', block)
        if not request or not host:
            continue
        uri = request.group(1)[:2048]
        hostname = host.group(1).split(':')[0].lower()
        mode = site_modes.get(hostname, default_mode)
        if mode == 'off':
            continue
        try:
            seen = datetime.strptime(stamp.group(1), '%d/%b/%Y:%H:%M:%S %z')
        except (AttributeError, ValueError):
            seen = datetime.now(timezone.utc)
        for rule in set(re.findall(r'\[id "(\d+)"\]', block)):
            if rule == '949110':
                continue
            key = (mode, rule, uri, hostname)
            current = aggregate.get(key)
            if current is None:
                aggregate[key] = {'mode': mode, 'rule_id': rule, 'uri': uri,
                                  'host': hostname, 'count': 1,
                                  'last_seen': seen.isoformat()}
            else:
                current['count'] += 1
                if seen.isoformat() > current['last_seen']:
                    current['last_seen'] = seen.isoformat()
    if new_offset > offset:
        write_offset(offset_path, new_offset)
    return list(aggregate.values())


def read_crs_version(crs_root):
    version = Path(crs_root) / 'VERSION'
    try:
        return version.read_text().strip().lstrip('v') or None
    except OSError:
        return None


def status(root, modsec_root, crs_root=CRS_ROOT, audit_log=AUDIT_LOG,
           offset_file=OFFSET_FILE, as_json=False, include_events=False):
    root, sites_enabled, modsec = config_paths(root, modsec_root)
    main_rules = modsec / 'main.conf'
    mode = 'detection'
    try:
        mode = global_mode(read_file(main_rules, strict_owner=False))
    except OSError:
        mode = 'unknown'
    entries = []
    site_modes = {}
    try:
        overrides = read_site_modes(read_file(modsec / 'site-modes.conf',
                                              strict_owner=False))
    except OSError:
        overrides = {}
    if sites_enabled.is_dir():
        for domain in discover_domains(root):
            path = sites_enabled / (domain + '.conf')
            try:
                text = read_file(path, strict_owner=False)
                configured = WAF_BEGIN in text
                enabled = configured and marker_enabled(text)
            except OSError:
                enabled = False
            site_mode = overrides.get(domain, 'inherit')
            # What the site returns to when its WAF is turned on again.
            own_mode = site_mode if site_mode != 'off' else 'inherit'
            if not enabled:
                site_mode = 'off' if configured else 'absent'
            site_modes[domain] = mode if site_mode == 'inherit' else site_mode
            entries.append({'domain': domain, 'enabled': enabled,
                            'mode': site_mode, 'configured': own_mode})
    events = parse_events(audit_log, offset_file, site_modes, mode) if include_events else []
    payload = {
        'mode': mode,
        'crs_version': read_crs_version(crs_root),
        'module': {
            # os.path.isfile: an unreadable directory means "not loaded", not a crash.
            'loaded': os.path.isfile(MODULE_PATH) and os.path.isfile(MODULES_ENABLED),
            'file': MODULE_PATH,
            'enabled_conf': MODULES_ENABLED,
        },
        'sites': entries,
        'events': events,
    }
    if as_json:
        return json.dumps(payload, ensure_ascii=False, sort_keys=True)
    lines = ['global: %s' % mode,
             'crs: %s' % (payload['crs_version'] or 'absent'),
             'module: %s' % ('loaded' if payload['module']['loaded'] else 'missing')]
    for entry in entries:
        lines.append('%s %s %s' % (entry['domain'],
                                   'enabled' if entry['enabled'] else 'absent',
                                   entry['mode']))
    return '\n'.join(lines)


def set_mode(root, modsec_root, *, domain=None, mode=None, nginx=NGINX,
             reload_nginx=True, strict_owner=True, dry_run=False):
    root, sites_enabled, modsec = config_paths(root, modsec_root)
    if mode not in MODES:
        raise VhostError('Invalid mode %r' % mode)
    transaction = Transaction()
    try:
        dirty = False
        if domain is None:
            path = modsec / 'main.conf'
            original = read_file(path, strict_owner)
            candidate = replace_mode_block(original, mode)
            if candidate != original:
                dirty = True
                if not dry_run:
                    transaction.write(path, candidate)
        else:
            if not DOMAIN.match(domain):
                raise VhostError('Invalid domain %r' % domain)
            path = sites_enabled / (domain + '.conf')
            if not path.is_file():
                raise VhostError('Missing vhost %s' % path)
            if mode == 'inherit':
                raise VhostError('Per-site mode must be off, detection or active')
            if not dry_run:
                modsec.mkdir(mode=0o755, parents=True, exist_ok=True)
                modes = modsec / 'site-modes.conf'
                if not modes.exists():
                    transaction.write(modes, render_site_modes({}))
            original = read_file(path, strict_owner)
            was_enabled = marker_enabled(original)
            try:
                candidate = patched_text(original, force_enabled=(mode != 'off'))
            except SkippedVhost as exc:
                raise VhostError('Cannot set site mode: %s' % exc)
            if candidate != original:
                dirty = True
                if not dry_run:
                    transaction.write(path, candidate)
            if not dry_run and mode != 'off':
                # `off` is the vhost marker only; detection/active is one
                # host-scoped ctl in the single shared site-modes file.
                target = mode
                if not was_enabled:
                    own = read_site_modes(read_file(modsec / 'site-modes.conf',
                                                    strict_owner=False)).get(domain)
                    engine = global_mode(read_file(modsec / 'main.conf',
                                                   strict_owner=False))
                    if own in (None, 'off') and mode == engine:
                        target = 'inherit'
                if write_site_mode(modsec, domain, target, transaction):
                    dirty = True
        if not dirty:
            return 'unchanged'
        if not dry_run:
            code, output = run_checked([nginx, '-t'])
            if code != 0:
                raise VhostError('nginx -t rejected the change:\n' + output.strip())
            if reload_nginx:
                code, output = run_checked([SYSTEMCTL, 'reload', 'nginx'])
                if code != 0:
                    raise VhostError('systemctl reload nginx failed:\n' + output.strip())
        return 'changed'
    except BaseException:
        if not dry_run:
            transaction.rollback()
        raise


def parse_args(argv):
    parser = argparse.ArgumentParser(description='Wire ModSecurity into CloudPanel vhosts')
    parser.add_argument('action', choices=['apply', 'remove', 'status', 'set-mode'])
    parser.add_argument('--domain', action='append', default=[])
    parser.add_argument('--all', action='store_true')
    parser.add_argument('--mode', choices=MODES)
    parser.add_argument('--global', dest='global_mode', metavar='MODE', choices=MODES,
                        help='set the global engine mode: off, detection or active')
    parser.add_argument('--config-root', default=CONFIG_ROOT)
    parser.add_argument('--modsec-root', default=None)
    parser.add_argument('--crs-root', default=CRS_ROOT)
    parser.add_argument('--audit-log', default=AUDIT_LOG)
    parser.add_argument('--offset-file', default=OFFSET_FILE)
    parser.add_argument('--nginx-bin', default=NGINX)
    parser.add_argument('--json', action='store_true')
    parser.add_argument('--events', action='store_true',
                        help='also parse and return new audit events (status only)')
    parser.add_argument('--no-reload', action='store_true')
    parser.add_argument('--dry-run', action='store_true')
    parser.add_argument('--no-strict-owner', action='store_true')
    parser.add_argument('--allow-non-root', action='store_true')
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(sys.argv[1:] if argv is None else argv)
    if not args.allow_non_root and os.geteuid() != 0:
        print('Run with sudo', file=sys.stderr)
        return 1
    modsec_root = args.modsec_root or str(Path(args.config_root) / 'modsecurity')
    try:
        if args.action == 'status':
            print(status(args.config_root, modsec_root, args.crs_root,
                         args.audit_log, args.offset_file, args.json, args.events))
            return 0
        if args.action == 'set-mode':
            global_selected = args.global_mode is not None
            if global_selected == bool(args.domain):
                print('set-mode needs exactly one of --global MODE or --domain', file=sys.stderr)
                return 1
            if len(args.domain) > 1:
                print('set-mode accepts one --domain', file=sys.stderr)
                return 1
            if global_selected and args.mode is not None:
                print('use --global MODE or --domain D --mode M, not both', file=sys.stderr)
                return 1
            mode = args.global_mode if global_selected else args.mode
            if mode is None:
                print('set-mode needs a mode', file=sys.stderr)
                return 1
            domain = args.domain[0] if args.domain else None
            print(set_mode(args.config_root, modsec_root, domain=domain,
                           mode=mode, nginx=args.nginx_bin,
                           reload_nginx=not args.no_reload,
                           strict_owner=not args.no_strict_owner,
                           dry_run=args.dry_run))
            return 0
        domains = discover_domains(args.config_root) if args.all else args.domain
        if not domains and args.all:
            # A fresh host has no site vhosts yet: nothing to patch is success.
            print(json.dumps({'status': 'ok', 'domains': [], 'note': 'no site vhosts found'}))
            return 0
        if not domains:
            print('Nothing selected: pass --domain or --all', file=sys.stderr)
            return 1
        if args.action == 'apply':
            result = apply_domains(args.config_root, modsec_root, domains,
                                   nginx=args.nginx_bin,
                                   reload_nginx=not args.no_reload,
                                   strict_owner=not args.no_strict_owner,
                                   dry_run=args.dry_run)
        else:
            result = remove_domains(args.config_root, modsec_root, domains,
                                    nginx=args.nginx_bin,
                                    reload_nginx=not args.no_reload,
                                    strict_owner=not args.no_strict_owner,
                                    dry_run=args.dry_run,
                                    all_domains=args.all)
    except (VhostError, OSError, subprocess.SubprocessError) as exc:
        print('cloudpanel-waf-nginx: %s' % exc, file=sys.stderr)
        return 1
    for domain, value in sorted(result.items()):
        print('%s %s' % (domain, value))
    return 0


if __name__ == '__main__':
    sys.exit(main())
