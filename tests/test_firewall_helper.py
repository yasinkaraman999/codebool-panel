"""ufw rules, the 60 second undo and the block lists (ops/cloudpanel-firewall)."""
import importlib.machinery
import importlib.util
import ipaddress
import json
import re
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
loader = importlib.machinery.SourceFileLoader('firewall_test', str(ROOT / 'ops' / 'cloudpanel-firewall'))
f = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
sys.dont_write_bytecode = True
loader.exec_module(f)

ADDED = '''Added user rules (see 'ufw status' for running firewall):
ufw deny in on docker0 to any port 22 proto tcp comment 'katman container ssh docker0'
ufw reject from 182.208.10.116 comment 'by Fail2Ban after 5 attempts against sshd'
ufw allow 22/tcp
ufw allow 443
ufw allow 443/udp
ufw allow in on cpsites0 from 172.30.0.0/24 to 172.30.0.1 port 3306 proto tcp comment 'cloudpanel sites db'
ufw allow 110/tcp
ufw allow 2222/tcp comment 'katman sftp'
ufw allow 3000:3010/tcp comment 'deneme aralığı'
ufw allow from 203.0.113.9 to any port 5432 proto tcp'''
GUARDED = {22, 80, 443}


def rules():
    return {rule['port'] + '/' + rule['proto'] + rule['iface']: rule for rule in f.parse_added(ADDED)}


def test_rules_are_read_and_locked():
    found = rules()
    assert len(found) == 10
    reasons = {key: f.lock_reason(rule, GUARDED) for key, rule in found.items()}
    assert reasons == {'22/tcpdocker0': 'system', '/any': 'system', '22/tcp': 'protected', '443/any': 'protected', '443/udp': '',
                       '3306/tcpcpsites0': 'system', '110/tcp': '', '2222/tcp': 'sftp', '3000:3010/tcp': '', '5432/tcp': ''}
    assert found['3000:3010/tcp']['note'] == 'deneme aralığı' and found['5432/tcp']['source'] == '203.0.113.9'


def test_port_table():
    listening = f.parse_ports('''tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1,fd=3))
tcp LISTEN 0 128 127.0.0.1:5432 0.0.0.0:* users:(("postgres",pid=2,fd=3))
tcp LISTEN 0 128 0.0.0.0:3005 0.0.0.0:* users:(("node",pid=2,fd=4))
tcp LISTEN 0 128 127.0.0.53%lo:53 0.0.0.0:* users:(("systemd-resolve",pid=2,fd=4))
tcp LISTEN 0 128 172.30.0.1:3306 0.0.0.0:* users:(("mariadbd",pid=2,fd=4))
tcp LISTEN 0 128 [::]:4190 [::]:* users:(("dovecot",pid=2,fd=4))
tcp LISTEN 0 128 0.0.0.0:8081 0.0.0.0:* users:(("docker-proxy",pid=2,fd=4))''')
    rows, loose = f.describe(f.parse_added(ADDED), listening, GUARDED)
    state = {(row['port'], row['iface']): row['listening'] for row in rows}
    assert len(rows) == 9                      # the Fail2Ban line is not a port rule
    assert state[('22', '')] == 'yes' and state[('110', '')] == 'no' and state[('5432', '')] == 'local'
    assert state[('3000:3010', '')] == 'yes' and state[('3306', 'cpsites0')] == 'yes'
    assert [(row['port'], row['open']) for row in loose] == [(4190, False), (8081, True)]


def form(**values):
    return {'action': 'allow', 'direction': 'in', 'proto': 'tcp', 'port': '8080', 'source': '', 'note': '', **values}


@pytest.mark.parametrize('values,code', [
    ({'port': '0'}, 'invalid'), ({'port': '70000'}, 'invalid'), ({'port': '90-80'}, 'invalid'), ({'port': '80;ls'}, 'invalid'),
    ({'port': '80,80'}, 'invalid'), ({'port': '1-10,5'}, 'invalid'), ({'port': ''}, 'invalid'), ({'source': 'x'}, 'invalid'),
    ({'port': '', 'source': '0.0.0.0/0'}, 'invalid'), ({'note': 'katman sftp'}, 'invalid'), ({'proto': 'icmp'}, 'invalid'),
    ({'action': 'deny'}, 'invalid'), ({'action': 'deny', 'port': '', 'source': '203.0.113.9'}, 'invalid'),
    ({'action': 'deny', 'port': '20-25', 'source': '203.0.113.9'}, 'invalid'),
    ({'action': 'deny', 'port': '443', 'source': '203.0.113.9', 'proto': 'any'}, 'invalid'),
    ({'direction': 'out'}, 'invalid'), ({'direction': 'out', 'action': 'deny', 'port': '443'}, 'invalid'),
    ({'direction': 'out', 'action': 'deny', 'port': '53', 'proto': 'udp'}, 'invalid'),
    ({'port': '3306'}, 'risky'), ({'port': '1-65535'}, 'risky'), ({'port': '6379', 'proto': 'any', 'source': '::/0'}, 'risky'),
])
def test_refused_forms(values, code):
    with pytest.raises(f.FirewallError) as error:
        f.build(form(**values), GUARDED)
    assert error.value.code == code


def test_forms_become_ufw_commands():
    def command(**values):
        return [' '.join(f.add_command(args, specific, 'x')[1:-2]) for args, specific in f.build(form(**values), GUARDED)[0]]
    assert command() == ['allow 8080/tcp'] and command(proto='any') == ['allow 8080']
    assert command(port='3010 - 3020, 80', proto='any') == ['allow 80,3010:3020/tcp', 'allow 80,3010:3020/udp']
    assert command(port='3306', source='203.0.113.9/32') == ['prepend allow from 203.0.113.9 to any port 3306 proto tcp']
    assert command(port='3306', accept_risk=True) == ['allow 3306/tcp']
    assert command(action='deny', direction='out', port='25') == ['deny out 25/tcp']
    assert command(action='deny', direction='out', port='', source='203.0.113.0/24', proto='any') == ['prepend deny out to 203.0.113.0/24']
    assert command(note='x', source='2001:db8::1') == ['prepend allow from 2001:db8::1 to any port 8080 proto tcp']
    assert f.clean_note('a "b"\n\'c\'') == 'a b c'


class Host:
    """ufw kept as a list of `show added` lines."""

    def __init__(self, monkeypatch, tmp_path):
        self.lines, self.fail, self.timers = ADDED.splitlines()[1:], '', []
        monkeypatch.setattr(f, 'STATE_DIR', str(tmp_path))
        monkeypatch.setattr(f, 'PENDING', str(tmp_path / 'pending.json'))
        monkeypatch.setattr(f, 'LOCK', str(tmp_path / 'lock'))
        monkeypatch.setattr(f, 'ssh_ports', lambda: {22})
        monkeypatch.setattr(f, 'psql', lambda query: self.timers.append(query))
        monkeypatch.setattr(f, 'run', self.run)

    def run(self, args, stdin=None, check=False, timeout=60):
        out, code = '', 0
        if args[0] == f.UFW and args[1] == 'status':
            out = 'Status: active'
        elif args[0] == f.UFW and args[1] == 'show':
            out = '\n'.join(self.lines)
        elif args[0] == f.UFW:
            words = [word for word in args[1:] if word not in ('prepend', 'delete')]
            if 'comment' in words:
                at = words.index('comment')
                line = 'ufw %s comment %r' % (' '.join(words[:at]), words[at + 1])
            else:
                line = 'ufw ' + ' '.join(words)
            if self.fail and self.fail in line and args[1] != 'delete':
                out, code = 'ERROR: x', 1
            elif args[1] == 'delete':
                self.lines = [item for item in self.lines if item.split(" comment ")[0] != line]
            else:
                self.lines.insert(0 if args[1] == 'prepend' else len(self.lines), line)
        elif 'systemd-run' in args[0]:
            self.timers.append('start')
        return type('R', (), {'returncode': code, 'stdout': out.encode(), 'stderr': b''})()


@pytest.fixture
def host(monkeypatch, tmp_path):
    return Host(monkeypatch, tmp_path)


def rule_id(port):
    return next(rule['id'] for rule in f.rules_now() if rule['port'] == port and rule['proto'] == 'tcp' and not rule['iface'])


def test_opening_is_final_and_closing_waits(host):
    assert f.rule_add(form(note='uygulama'))['pending'] is None and "ufw allow 8080/tcp comment 'uygulama'" in host.lines
    with pytest.raises(f.FirewallError) as error:
        f.rule_add(form())
    assert error.value.code == 'conflict'
    before = sorted(host.lines)
    out = f.rule_delete({'id': rule_id('8080'), 'actor': 'root'})
    assert out['pending']['seconds'] in (59, 60) and host.timers == ['start'] and 'ufw allow 8080/tcp' not in ' '.join(host.lines)
    with pytest.raises(f.FirewallError) as error:
        f.rule_add(form(port='9000'))
    assert error.value.code == 'pending'
    f.expire()                                 # not due yet
    assert f.read_pending()
    data = json.loads(Path(f.PENDING).read_text())
    Path(f.PENDING).write_text(json.dumps({**data, 'until': time.time() - 1}))
    assert f.expire()['undone'] == '8080/tcp' and sorted(host.lines) == before and not f.read_pending()
    assert 'firewall_rule_undone' in host.timers[-1] and '"how": "timeout"' in host.timers[-1]


def test_confirm_and_undo(host):
    token = f.rule_delete({'id': rule_id('110')})['pending']['token']
    with pytest.raises(f.FirewallError):
        f.confirm({'token': 'baska'})
    f.confirm({'token': token})
    assert not f.read_pending() and 'ufw allow 110/tcp' not in host.lines
    before = sorted(host.lines)
    out = f.rule_edit({**form(port='3000-3005', source='203.0.113.9'), 'id': rule_id('3000:3010')})
    assert host.lines[0] == 'ufw allow from 203.0.113.9 to any port 3000:3005 proto tcp' and out['pending']
    f.undo({'token': out['pending']['token']})
    assert sorted(host.lines) == before
    out = f.rule_edit({**form(port='3000-3010', note='yeni not'), 'id': rule_id('3000:3010')})
    assert out['pending'] is None and "ufw allow 3000:3010/tcp comment 'yeni not'" in host.lines


def test_guarded_rules_and_failures_leave_ufw_alone(host):
    before = sorted(host.lines)
    for port in ('22', '2222'):
        with pytest.raises(f.FirewallError):
            f.rule_delete({'id': rule_id(port)})
    for bad in ('', 'x', '000000000000', None):
        with pytest.raises(f.FirewallError):
            f.rule_delete({'id': bad})
    host.fail = '9000'
    with pytest.raises(f.FirewallError):
        f.rule_edit({**form(port='9000'), 'id': rule_id('110')})
    assert sorted(host.lines) == before and not f.read_pending()


def test_block_lists_never_hold_own_addresses():
    protected = f.PROTECTED + [ipaddress.ip_network('192.0.43.8'), ipaddress.ip_network('104.16.0.0/13')]
    addresses = ['203.0.113.0/24', '203.0.113.7/32', '192.0.0.0/16', '127.0.0.1/32', '104.16.1.1/32', '2001:db8::/32']
    text = f.render(addresses, protected)
    assert 'elements = { 203.0.113.0/24 }' in text and '2001:db8::/32' in text
    assert '192.0' not in text and '127.0.0.1' not in text and '104.16' not in text
    assert f.render([], protected).splitlines() == ['table inet katman_blocks {}', 'delete table inet katman_blocks']
    assert f.render_nginx(addresses, protected).splitlines()[1:] == ['deny 203.0.113.0/24;', 'deny 2001:db8::/32;']


def test_nginx_lists_reload_only_on_change(host, monkeypatch, tmp_path):
    names = {name: str(tmp_path / name) for name in ('NGINX_CONF', 'NGINX_BLOCKS', 'NGINX_LISTS', 'NGINX_COUNTRY', 'NGINX_OPEN')}
    for name, path in {**names, 'NGINX_SITES': str(tmp_path / 'sites')}.items():
        monkeypatch.setattr(f, name, path)
    read = lambda name: Path(names[name]).read_text()  # noqa: E731
    Path(names['NGINX_CONF']).write_text('http {\n    include /etc/nginx/cloudflare-realip.conf;\n    include %s;\n    x;\n}\n' % names['NGINX_BLOCKS'])
    (tmp_path / 'sites').mkdir()
    panel, site = tmp_path / 'sites' / 'panel.conf', tmp_path / 'sites' / 'a.conf'
    panel.write_text('server {\n  server_name p.example;\n  # katman-panel-guard: x\n  proxy_pass http://127.0.0.1:18080;\n}\n')
    site.write_text('server {\n  server_name a.example;\n  proxy_pass http://127.0.0.1:18080;\n}\n')
    calls, bad = [], {'on': False}

    def run(args, **_kw):
        calls.append(args[1])
        return type('R', (), {'returncode': 1 if bad['on'] and args[1] == '-t' else 0, 'stdout': b'', 'stderr': b''})()
    monkeypatch.setattr(f, 'run', run)
    files = lambda block: {names['NGINX_BLOCKS']: block, names['NGINX_LISTS']: '# l\n', names['NGINX_COUNTRY']: '# c\n'}  # noqa: E731
    assert f.nginx_sync(files('deny 203.0.113.1;\n'))
    includes = [line.strip() for line in read('NGINX_CONF').splitlines() if 'include' in line]
    assert includes[1:] == ['include %s;' % names[name] for name in ('NGINX_BLOCKS', 'NGINX_LISTS', 'NGINX_COUNTRY')]
    # The panel is outside the country rule; other sites are not touched.
    assert 'server_name p.example;\n  include %s;' % names['NGINX_OPEN'] in panel.read_text() and 'include' not in site.read_text()
    assert read('NGINX_OPEN').endswith('allow all;\n') and names['NGINX_COUNTRY'] not in read('NGINX_OPEN')
    assert calls == ['-t', 'reload'] and not f.nginx_sync(files('deny 203.0.113.1;\n')) and len(calls) == 2
    bad['on'] = True
    with pytest.raises(f.FirewallError):
        f.nginx_sync(files('deny 203.0.113.2;\n'))
    assert read('NGINX_BLOCKS') == 'deny 203.0.113.1;\n' and calls[-1] == '-t'


SETTINGS = {'lists': ['cins'], 'safe': ['203.0.113.7'], 'countries': {'mode': 'deny', 'list': ['TR', 'DE'], 'web': True, 'ports': True}}


def test_downloaded_lists():
    wide = {4: 8, 6: 16}
    assert f.parse_list('# x\n1.10.16.0/20 ; SBL\n1.10.16.5\n10.0.0.1\n0.0.0.0/1\nx\n2a01::/32\n', wide) == ['1.10.16.0/20', '2a01::/32']
    assert f.parse_list('{"cidr":"1.10.16.0/20","sblid":"SBL1"}\n{"type":"metadata"}\n', wide) == ['1.10.16.0/20']
    assert f.parse_list('{"prefixes": [{"ipv6Prefix": "2001:4860:4801:10::/64"}, {"ipv4Prefix": "66.249.64.0/27"}]}', wide) == ['66.249.64.0/27', '2001:4860:4801:10::/64']
    assert set(f.wanted_lists(SETTINGS)) == {'cins', 'country-tr', 'country-de', 'crawlers'}
    assert f.wanted_lists({**SETTINGS, 'lists': [], 'countries': {**SETTINGS['countries'], 'mode': 'off'}}) == {}


def test_a_failed_download_keeps_the_old_list(monkeypatch, tmp_path):
    monkeypatch.setattr(f, 'LISTS_DIR', str(tmp_path / 'lists'))
    monkeypatch.setattr(f, 'LISTS_STATE', str(tmp_path / 'lists.json'))
    calls = []

    def good(key, _urls):
        calls.append(key)
        (tmp_path / 'lists' / key).write_text('1.1.1.0/24\n')
        return 1

    def broken(key, _urls):
        calls.append(key)
        raise OSError('x')
    wanted = {'cins': ('u',), 'tor': ('u',)}
    f.refresh(wanted, good)
    f.refresh(wanted, good)
    assert sorted(calls) == ['cins', 'tor']
    old = {key: {**item, 'at': item['at'] - f.LIST_AGE - 5, 'tried': 0} for key, item in f.read_state().items()}
    (tmp_path / 'lists.json').write_text(json.dumps(old))
    state = f.refresh(wanted, broken)
    f.refresh(wanted, broken)                  # not again within the hour
    assert len(calls) == 4 and state['cins'] == {'count': 1, 'at': old['cins']['at'], 'tried': state['cins']['tried'], 'error': 'OSError'}
    f.refresh({'cins': ('u',)}, broken)
    assert [path.name for path in (tmp_path / 'lists').iterdir()] == ['cins'] and list(f.read_state()) == ['cins']


def test_list_rules():
    safe, listed, country = {4: ['9.9.9.9/32'], 6: []}, {4: ['1.10.16.0/20'], 6: ['2a01::/32']}, {4: ['2.56.60.0/22'], 6: []}
    deny, allow = SETTINGS['countries'], {**SETTINGS['countries'], 'mode': 'allow'}
    text = f.render_lists(safe, listed, country, deny)
    lines = [line.strip() for line in text.splitlines()]
    # What the server opened itself, safe addresses, mail and DNS come before any drop.
    first = lines.index('ip saddr @listed4 counter drop')
    assert all(lines.index(line) < first for line in ('ct state != new accept', 'ip saddr @safe4 accept', 'tcp dport { 25, 53 } accept'))
    assert first < lines.index('tcp dport { 80, 443 } accept') < lines.index('ip saddr @country4 counter drop')
    assert 'ip saddr != @country4 counter drop' in f.render_lists(safe, listed, country, allow)
    # A list that could not be downloaded never becomes "nobody is allowed".
    none = {4: [], 6: []}
    assert 'country4 counter' not in f.render_lists(safe, listed, none, allow) and 'chain' not in f.render_lists(safe, none, none, allow)
    assert 'country4 counter' not in f.render_lists(safe, listed, country, {**allow, 'ports': False})
    body = lambda text: text.splitlines()[1:]  # noqa: E731
    assert [body(part) for part in f.render_nginx_lists(safe, listed, country, deny)] == [
        ['allow 9.9.9.9/32;', 'deny 1.10.16.0/20;', 'deny 2a01::/32;'], ['deny 2.56.60.0/22;']]
    assert body(f.render_nginx_lists(safe, listed, country, allow)[1]) == ['allow 2.56.60.0/22;', 'deny all;']
    assert [body(part) for part in f.render_nginx_lists(safe, none, none, allow)] == [[], []]
    assert [body(part) for part in f.render_nginx_lists(safe, none, country, {**allow, 'web': False})] == [[], []]


def test_lists_are_loaded_once(monkeypatch, tmp_path):
    for name in ('NGINX_LISTS', 'NGINX_COUNTRY'):
        monkeypatch.setattr(f, name, str(tmp_path / name))
    monkeypatch.setattr(f, 'STATE_DIR', str(tmp_path))
    monkeypatch.setattr(f, 'LISTS_DIR', str(tmp_path / 'lists'))
    (tmp_path / 'lists').mkdir()
    (tmp_path / 'lists' / 'country-tr').write_text('2.56.60.0/22\n')
    loaded = []

    def run(args, stdin=None, **_kw):
        if stdin:
            loaded.append(stdin.decode())
        return type('R', (), {'returncode': 0 if loaded and 'chain in' in loaded[-1] else 1, 'stdout': b'', 'stderr': b''})()
    monkeypatch.setattr(f, 'run', run)

    def sync(rule):
        texts = f.lists_sync({'lists': [], 'safe': [], 'countries': rule}, f.PROTECTED)
        for path, text in texts.items():
            Path(path).write_text(text)
        return texts[str(tmp_path / 'NGINX_COUNTRY')]
    rule = {'mode': 'allow', 'list': ['TR'], 'web': True, 'ports': True}
    assert 'deny all;' in sync(rule) and 'deny all;' in sync(rule) and len(loaded) == 1
    # Germany's list is missing: nobody is turned away until it is there.
    assert 'deny all;' not in sync({**rule, 'list': ['DE', 'TR']}) and 'chain in' not in loaded[-1]
    assert 'deny' not in sync({**rule, 'mode': 'off', 'list': []})


def test_log_lines():
    base = '%s.1 host kernel: [%s] IN=%s OUT=%s SRC=%s DST=192.0.43.8 LEN=4 PROTO=%s SPT=1 DPT=%s %s'
    rows = f.parse_drops('\n'.join([
        base % (10, 'UFW BLOCK', 'ens192', '', '203.0.113.5', 'TCP', 8080, 'SYN URGP=0'),
        base % (11, 'UFW BLOCK', 'ens192', '', '203.0.113.5', 'TCP', 443, 'ACK URGP=0'),
        base % (12, 'KATMAN BLOCK', 'ens192', '', '203.0.113.6', 'UDP', 53, ''),
        base % (9, 'KATMAN LIST BLOCK', 'ens192', '', '203.0.113.6', 'TCP', 22, 'SYN'),
        base % (13, 'UFW BLOCK', 'docker0', '', '172.17.0.2', 'TCP', 22, 'SYN'),
        base % (14, 'UFW BLOCK', '', 'ens192', '192.0.43.8', 'TCP', 25, 'SYN'),
        base % (15, 'UFW BLOCK', 'ens192', '', '0.0.0.0', '2', '', '')]))
    assert [(row['at'], row['kind'], row['port']) for row in rows] == [(14, 'out', 25), (13, 'inner', 22), (12, 'blocked', 53), (10, 'closed', 8080), (9, 'listed', 22)]
    stamp = time.strftime('%Y-%m-%d %H:%M:%S')
    text = '%s,700 fail2ban.actions [1]: NOTICE  [sshd] Ban 203.0.113.5\n2020-01-01 00:00:00,1 fail2ban.actions [1]: NOTICE  [sshd] Ban 203.0.113.6' % stamp
    assert [ban['ip'] for ban in f.parse_bans(text, time.time())] == ['203.0.113.5']


def test_waf_refusals_of_one_address():
    part = '''---a1---A--
[24/Dec/2026:22:23:37 +0000] 1798.5 %s 6747 192.0.43.8 443
---a1---B--
GET /ara?q=gizli HTTP/2.0
host: site.example
---a1---H--
ModSecurity: Warning. [id "942100"] [msg "SQL Injection"]
ModSecurity: %s [id "949110"] [msg "Inbound"]
'''
    log = part % ('203.0.113.5', 'Warning.') + part % ('203.0.113.5', 'Access denied with code 403') + part % ('203.0.113.6', 'Access denied with code 403')
    assert f.parse_waf(log, '203.0.113.5') == [{'at': 1798151017, 'host': 'site.example', 'path': '/ara', 'rule': '942100', 'message': 'SQL Injection'}]


def test_the_panel_may_run_every_verb_it_calls():
    api = (ROOT / 'services' / 'control-api' / 'firewall_api.py').read_text()
    line = re.search(r'cloudpanel-firewall \^\(([a-z|-]+)\)\$', (ROOT / 'services' / 'control-api' / 'sudoers').read_text())
    allowed = set(line[1].split('|'))
    assert set(re.findall(r"\bcall\('([a-z-]+)'", api)) <= allowed <= set(f.PLAIN) | set(f.STDIN)
