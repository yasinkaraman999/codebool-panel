#!/usr/bin/python3
"""Reject ownership/path drift before touching an existing demo site."""
import os
from pathlib import Path
import pwd
import re
import stat
import sys


def no_symlinks(path):
    for entry in [path, *path.parents]:
        if entry.is_symlink():
            raise RuntimeError('Symlink in managed path')



def validate_server_names(content, domain):
    # Tokenize comments/quoted strings as whole tokens so neither can invent a
    # server_name directive or change the structural brace depth.
    pattern = r"\#[^\n]*|\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|[{};]|[^\s{};\#]+"
    depth = 0
    directive = []
    names = None
    servers = 0
    for token in re.findall(pattern, content):
        if token.startswith('#'):
            continue
        if token == '{':
            if depth == 0:
                if directive != ['server']:
                    raise RuntimeError('Unexpected top-level virtual host block')
                names = []
                servers += 1
            depth += 1
            directive = []
        elif token == '}':
            if depth <= 0:
                raise RuntimeError('Unbalanced virtual host blocks')
            if depth == 1:
                if names != [[domain]]:
                    raise RuntimeError('Unexpected or missing server_name')
                names = None
            depth -= 1
            directive = []
        elif token == ';':
            if directive and directive[0] == 'server_name':
                if depth != 1 or names is None:
                    raise RuntimeError('Unexpected server_name scope')
                names.append(directive[1:])
            directive = []
        else:
            directive.append(token)
    if depth != 0 or directive or servers == 0:
        raise RuntimeError('Missing or incomplete virtual host server block')


def check(domain, user, kind):
    vhost = Path('/etc/nginx/sites-enabled') / (domain + '.conf')
    root = Path('/home') / user / 'htdocs' / domain
    no_symlinks(root)
    no_symlinks(vhost)
    account = pwd.getpwnam(user)
    if account.pw_dir != str(Path('/home') / user):
        raise RuntimeError('Unexpected user home')
    if root.stat().st_uid != account.pw_uid:
        raise RuntimeError('Unexpected document root owner')
    for directory in [root, *list(root.parents)[:2]]:
        if not directory.is_dir() or directory.stat().st_uid != account.pw_uid or directory.stat().st_mode & stat.S_IWOTH:
            raise RuntimeError('Unsafe site directory')
    info = vhost.stat()
    if info.st_uid != 0 or info.st_mode & 0o022:
        raise RuntimeError('Unsafe virtual host ownership')
    content = vhost.read_text()
    validate_server_names(content, domain)
    if kind == 'php':
        if not re.search(r'^\s*root\s+' + re.escape(str(root)) + r';\s*$', content, re.M):
            raise RuntimeError('Unexpected PHP document root')
        pool = Path('/etc/php/8.3/fpm/pool.d/php.demo.test.conf')
        no_symlinks(pool)
        if pool.stat().st_uid != 0 or pool.stat().st_mode & 0o022:
            raise RuntimeError('Unsafe pool ownership')
        for setting in ['user', 'group']:
            values = re.findall(r'^\s*' + setting + r'\s*=\s*(\S+)\s*$', pool.read_text(), re.M)
            if values != [user]:
                raise RuntimeError('Unexpected pool account')
        if not re.search(r'^\s*pm\s*=\s*ondemand\s*$', pool.read_text(), re.M):
            raise RuntimeError('Unexpected pool mode')
    else:
        upstreams = re.findall(r'^\s*proxy_pass\s+(\S+);', content, re.M)
        if not upstreams or set(upstreams) != {'http://127.0.0.1:13001'}:
            raise RuntimeError('Unexpected proxy upstream')
    # Account-specific document root must appear even for reverse-proxy sites.
    if not re.search(r'^\s*root\s+' + re.escape(str(root)) + r';\s*$', content, re.M):
        raise RuntimeError('Unexpected site document root')


if __name__ == '__main__':
    if sys.argv[1:] not in [['php.demo.test', 'demophp', 'php'], ['node.demo.test', 'demonode', 'proxy']]:
        raise SystemExit('Unsupported site')
    check(*sys.argv[1:])
