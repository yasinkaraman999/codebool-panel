"""Per-domain web rules helper (ops/cloudpanel-web-rules): validation and vhost rendering."""
from __future__ import annotations

import importlib.machinery
import importlib.util
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
VHOST = (ROOT / 'tests' / 'fixtures' / 'web-rules-vhost.conf').read_text()
sys.path.insert(0, str(ROOT / 'services' / 'control-api'))
from web_rules_api import sha512_crypt  # noqa: E402


def load():
    loader = importlib.machinery.SourceFileLoader('web_rules_test', str(ROOT / 'ops' / 'cloudpanel-web-rules'))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


wr = load()
HASH = sha512_crypt('correct horse', 'abcdefgh')
RULES = {
    'ip_deny': ['203.0.113.7', '198.51.100.0/24', '2001:db8::/32'],
    'protected': [{'path': '/admin/', 'realm': 'Yönetim', 'users': [{'name': 'ali', 'hash': HASH}]},
                  {'path': '/admin/deep', 'realm': 'Derin', 'users': [{'name': 'veli', 'hash': HASH}]}],
    'error_pages': {'404': '<h1>Yok</h1>', '503': '<h1>Bakım</h1>', '500': ''},
    'hotlink': {'enabled': True, 'allowed': ['*.partner.org']},
}


def test_render_places_blocks_only_in_the_front_tls_server():
    rules = wr.normalize(RULES)
    out = wr.render_vhost(VHOST, 'example.com', rules)
    spans = wr.server_spans(out)
    with_block = [i for i, (s, e) in enumerate(spans) if 'BEGIN KATMAN WEB RULES (managed' in out[s:e]]
    assert len(with_block) == 1
    s, e = spans[with_block[0]]
    body = out[s:e]
    assert 'server_name example.com' in body and 'proxy_pass http://127.0.0.1:8080' in body
    # neither the www redirect block nor the :8080 backend got rules
    for i, (s2, e2) in enumerate(spans):
        if i != with_block[0]:
            assert 'katman' not in out[s2:e2].lower() or 'KATMAN SUSPEND' in out[s2:e2] or 'katman-php-guard' in out[s2:e2]
    assert out.startswith('# BEGIN KATMAN WEB RULES MAPS')
    assert 'deny 203.0.113.7;' in body and 'deny 198.51.100.0/24;' in body and 'deny 2001:db8::/32;' in body
    t = wr.tag('example.com')
    assert 'auth_basic $katman_auth_%s;' % t in body
    assert 'error_page 404 /.katman-errors/404.html;' in body and 'error_page 503' in body
    assert 'error_page 500' not in body                      # empty page = not set
    assert 'valid_referers none blocked server_names *.partner.org;' in body
    assert 'if ($katman_hl_%s = "re") { return 403; }' % t in body


def test_longer_paths_win_and_regex_is_escaped():
    maps = wr.render_maps('example.com', wr.normalize(RULES))
    lines = maps.splitlines()
    deep = next(i for i, l in enumerate(lines) if '/admin/deep' in l)
    admin = next(i for i, l in enumerate(lines) if '"~^/admin(?:/|$)"' in l)
    assert deep < admin
    assert wr.path_regex('/a.b') == r'~^/a\.b(?:/|$)'
    assert wr.path_regex('/') == '~^/'


def test_render_is_idempotent_and_removal_restores_the_original():
    rules = wr.normalize(RULES)
    once = wr.render_vhost(VHOST, 'example.com', rules)
    assert wr.render_vhost(once, 'example.com', rules) == once
    assert wr.render_vhost(once, 'example.com', wr.normalize({})) == VHOST


def test_support_files_hold_hashes_and_pages_only():
    files = wr.support_files('example.com', wr.normalize(RULES))
    assert set(files) == {'empty.htpasswd', 'auth-1.htpasswd', 'auth-2.htpasswd',
                          'errors/404.html', 'errors/503.html'}
    assert files['auth-2.htpasswd'] == ('ali:%s\n' % HASH).encode()   # /admin is second (shorter)
    assert b'correct horse' not in b''.join(files.values())


@pytest.mark.parametrize('bad', [
    {'ip_deny': ['0.0.0.0/0']}, {'ip_deny': ['not-an-ip']},
    {'protected': [{'path': '/../etc', 'users': [{'name': 'a', 'hash': HASH}]}]},
    {'protected': [{'path': '/x', 'realm': 'a"b', 'users': [{'name': 'a', 'hash': HASH}]}]},
    {'protected': [{'path': '/x', 'users': [{'name': 'a', 'hash': 'plaintext'}]}]},
    {'protected': [{'path': '/x', 'users': []}]},
    {'protected': [{'path': '/x;', 'users': [{'name': 'a', 'hash': HASH}]}]},
    {'error_pages': {'418': '<p>x</p>'}},
    {'hotlink': {'enabled': True, 'allowed': ['evil.org; deny all']}},
])
def test_helper_rejects_anything_that_could_break_or_inject_nginx(bad):
    with pytest.raises(wr.RulesError):
        wr.normalize(bad)


def test_no_tls_block_is_an_error():
    with pytest.raises(wr.RulesError):
        wr.render_vhost('server {\n  listen 80;\n  server_name example.com;\n}\n', 'example.com',
                        wr.normalize({'ip_deny': ['203.0.113.7']}))


def test_sha512_crypt_matches_the_reference_vector():
    assert sha512_crypt('Hello world!', 'saltstring') == (
        '$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1')
    assert re.fullmatch(r'\$6\$[./A-Za-z0-9]{16}\$[./A-Za-z0-9]{86}', sha512_crypt('x' * 9))


# -- working directory, rewrite rules, rate limit ----------------------------

import php_hardening_core as core  # noqa: E402

HOME = '/home/ks000000000000000001/htdocs/example.com'


def rendered(**rules):
    return wr.render_vhost(VHOST, 'example.com', wr.normalize(rules))


def test_workdir_is_served_but_the_project_root_stays_known():
    out = rendered(workdir='/public')
    assert out.count('root %s/public; # katman-workdir /public' % HOME) == 2
    assert core.parse_vhost_root(out) == HOME
    # the served folder itself may not be a symlink out of the site
    assert out.count('disable_symlinks if_not_owner from=%s;' % HOME) == 2 and 'from=$document_root' not in out
    assert 'alias %s/.well-known/acme-challenge/;' % HOME in out
    # the hardening timer and this helper agree, and both can undo it
    assert core.vhost_guard_current(core.ensure_vhost_guard(out))
    assert core.ensure_vhost_guard(out).count('from=%s;' % HOME) == 2
    assert wr.render_vhost(out, 'example.com', wr.normalize({'workdir': '/public'})) == out
    assert wr.render_vhost(out, 'example.com', wr.normalize({})) == VHOST


@pytest.mark.parametrize('bad', ['public', '/../x', '/a/../b', '/.git', '/a b', '/a;', '/a//b'])
def test_bad_workdir_is_refused(bad):
    with pytest.raises(wr.RulesError):
        wr.normalize({'workdir': bad})


def test_workdir_folder_must_be_real(tmp_path, monkeypatch):
    (tmp_path / 'public').mkdir()
    (tmp_path / 'link').symlink_to('/etc')
    monkeypatch.setattr(wr, 'project_root', lambda text: str(tmp_path))
    wr.check_workdir('', {'workdir': '/public'})
    for bad in ('/link', '/yok'):
        with pytest.raises(wr.RulesError):
            wr.check_workdir('', {'workdir': bad})


def test_rewrite_runs_in_the_application_server_after_the_suspension_rule():
    out = rendered(rewrite='rewrite ^/a$ /b last;\nlocation ~ ^/dosya/ { expires 1d; }\nlocation /gizli/ { deny all; }')
    front, backend = wr.front_spans(out, 'example.com')[0], wr.backend_spans(out, 'example.com')[0]
    body = out[slice(*backend)]
    assert 'rewrite "^/a$"' not in out[slice(*front)]
    assert body.index('global_settings') < body.index('rewrite "^/a$" "/b" last;') < body.index('\\.php$ {')
    assert body.index('/gizli/') < body.index('\\.php$ {') < body.index('^/dosya/')
    assert '@katman_app' in out[slice(*front)]
    assert wr.render_vhost(out, 'example.com', wr.normalize({})) == VHOST


PROXY = """server {
  listen 443 ssl;
  server_name node.example.com;
  root /home/ks1/htdocs/node.example.com;
  include /etc/nginx/global_settings;
  location ^~ /.well-known {
    try_files $uri @reverse_proxy;
  }
  location / {
    try_files $uri @reverse_proxy;
  }
}
"""


def test_proxy_sites_get_a_parent_folder_guard_everywhere():
    rules = wr.normalize({'rewrite': 'rewrite ^ /.well-known$arg_f last;', 'error_pages': {'404': 'x'}})
    out = wr.render_vhost(PROXY, 'node.example.com', rules)
    assert out.count(wr.UP_GUARD) == 2 and wr.DOT_GUARD in out
    assert wr.render_vhost(out, 'node.example.com', wr.normalize({})) == PROXY
    with pytest.raises(wr.RulesError):
        wr.render_vhost(PROXY, 'node.example.com', wr.normalize({'workdir': '/public'}))
    with pytest.raises(wr.RulesError):
        wr.render_vhost(PROXY, 'node.example.com', wr.normalize({'rewrite': 'location / { return 404; }'}))


def test_rate_limit_zones_and_values():
    out = rendered(rate_limit={'rate': 5, 'burst': 40, 'per_ip': 20, 'total': 300, 'speed_kb': 512})
    t = wr.tag('example.com')
    assert out.startswith('# BEGIN KATMAN WEB RULES MAPS') and 'zone=katman_rl_%s:2m rate=5r/s;' % t in out
    body = out[slice(*wr.front_spans(out, 'example.com')[0])]
    for line in ('limit_req zone=katman_rl_%s burst=40 nodelay;' % t, 'limit_conn katman_ci_%s 20;' % t,
                 'limit_conn katman_ct_%s 300;' % t, 'limit_rate 512k;', 'limit_req_status 429;'):
        assert line in body
    assert wr.render_vhost(out, 'example.com', wr.normalize({})) == VHOST
    assert rendered(rate_limit={'burst': 5}) == VHOST
    for bad in ({'rate': -1}, {'rate': True}, {'rate': '5'}, {'per_ip': 10 ** 9}):
        with pytest.raises(wr.RulesError):
            wr.normalize({'rate_limit': bad})


def redirect(kind, source, target, code=301, keep=False):
    return {'kind': kind, 'from': source, 'to': target, 'code': code, 'keep': keep}


def follow(items, uri, host='example.com', suspended='0'):
    """What the rendered lines answer, evaluated in nginx's order."""
    path, _, args = uri.partition('?')
    for line in wr.rewrite_rules.redirect_lines(items):
        found = re.match(r'if \(\$katman_rd ~ "(.*)"\) \{ return (\d+) "(.*)"; \}$', line)
        match = found and re.search(found[1], '%s|%s|%s' % (suspended, host, uri))
        if match:
            out = found[3].replace('$1', (match[1] or '') if match.groups() else '')
            return int(found[2]), out.replace('$host', host).replace('$is_args$args', '?' + args if args else '')
    return None


def test_redirect_kinds_and_order():
    items = wr.rewrite_rules.clean_redirects([
        redirect('site', '', 'https://yeni.com', keep=True), redirect('prefix', '/blog', '/haber', 302, True),
        redirect('page', '/blog/özel', 'https://x.com/a?b=1#c'), redirect('page', '/urun.php?id=5', '/urun/5'),
        redirect('site', 'eski.com', 'https://example.com/')], ['example.com', 'eski.com'])
    assert follow(items, '/blog/%C3%B6zel?q=1') == (301, 'https://x.com/a?b=1#c')
    assert follow(items, '/blog/%c3%b6zel/')[1] == 'https://x.com/a?b=1#c'
    assert follow(items, '/blog/a/b?q=1') == (302, 'https://example.com/haber/a/b?q=1')
    assert follow(items, '/blogger') == (301, 'https://yeni.com/blogger')
    assert follow(items, '/urun.php?id=5')[1] == 'https://example.com/urun/5'
    assert follow(items, '/urun.php?id=55')[1] == 'https://yeni.com/urun.php?id=55'
    assert follow(items, '/x', 'eski.com')[1] == 'https://example.com/'
    assert follow(items, '/.well-known/acme-challenge/t') is None and follow(items, '/x', suspended='1') is None


@pytest.mark.parametrize('items', [
    [redirect('page', '/a', '/b'), redirect('page', '/b', '/a')], [redirect('prefix', '/a', '/a/b', keep=True)],
    [redirect('page', 'a', '/b')], [redirect('page', '/a\nb', '/b')],
    [redirect('page', '/a', '//evil.com')], [redirect('page', '/a', 'javascript:alert(1)')],
    [redirect('page', '/a', 'https://u:p@x.com')], [redirect('prefix', '/', '/b')], [redirect('page', '/a', '/b\r\nX: y')],
    [redirect('page', '/a', '/b'), redirect('page', '/a/', '/c')], [redirect('page', '/.well-known/x', '/b')]])
def test_bad_redirects_are_refused(items):
    with pytest.raises(wr.RulesError):
        wr.normalize({'redirects': items})


def test_redirect_text_cannot_leave_the_quotes():
    items = wr.rewrite_rules.clean_redirects([redirect('page', '/a"$b\\;{}', '/c"$d\\;{}?e="$f')])
    line = wr.rewrite_rules.redirect_lines(items)[1]
    assert line.count('"') == 4 and '$b' not in line and '$d' not in line and '$f' not in line


def test_maintenance_page_and_exceptions():
    out = rendered(maintenance={'enabled': True, 'title': '<b>', 'message': 'a & b', 'allow_ips': ['203.0.113.7']},
                   redirects=[redirect('404', '', '/')], error_pages={'404': 'x'})
    t = wr.tag('example.com')
    assert 'geo $katman_mtip_%s {' % t in out and '203.0.113.7/32 0;' in out
    body = out[slice(*wr.front_spans(out, 'example.com')[0])]
    assert body.index('return 503') < body.index('error_page 404 =301 "https://$host/";')
    assert body.count('proxy_intercept_errors') == 1 and 'errors/404' not in body
    page = wr.support_files('example.com', wr.normalize({'maintenance': {'enabled': True, 'title': '<b>'}}))['maintenance/index.html']
    assert b'<h1>&lt;b&gt;</h1>' in page
    assert wr.render_vhost(out, 'example.com', wr.normalize({'maintenance': {'enabled': False}})) == VHOST


def test_server_lists_stay_in_force(monkeypatch, tmp_path):
    for name in ('SERVER_BLOCKS', 'SERVER_LISTS', 'SERVER_COUNTRY', 'SERVER_OPEN'):
        monkeypatch.setattr(wr, name, str(tmp_path / name))
        (tmp_path / name).write_text('')
    lines = lambda rules: [line.strip() for line in wr.render_vhost(VHOST, 'example.com', wr.normalize(rules)).splitlines()  # noqa: E731
                           if line.strip().startswith(('deny 203', 'include ' + str(tmp_path)))]
    include = lambda *names: ['include %s;' % (tmp_path / name) for name in names]  # noqa: E731
    assert lines({}) == []
    assert lines({'ip_deny': ['203.0.113.7']}) == ['deny 203.0.113.7;'] + include('SERVER_BLOCKS', 'SERVER_LISTS', 'SERVER_COUNTRY')
    assert lines({'ip_deny': ['203.0.113.7'], 'country_off': True}) == ['deny 203.0.113.7;'] + include('SERVER_OPEN')
    assert lines({'country_off': True}) == include('SERVER_OPEN')
