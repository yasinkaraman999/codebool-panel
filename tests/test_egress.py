"""Per-site-user egress policy: config validation, uid selection, nft render."""
from __future__ import annotations

import importlib.machinery
import importlib.util
import ipaddress
import json
import re
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'ops' / 'cloudpanel-egress'


def load():
    loader = importlib.machinery.SourceFileLoader('egress_test', str(SCRIPT))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


eg = load()


def user(name, uid):
    return SimpleNamespace(pw_name=name, pw_uid=uid)


def test_defaults_block_privileged_loopback_services():
    config = eg.load_config(None)
    allowed = set(config['loopback_tcp'])
    # FPM pools, CloudPanel UI, control API, exporter, PowerDNS, rspamd,
    # Redis, memcached, cloudflared, nginx backend are all unreachable
    for port in (11000, 18000, 18001, 20000, 8443, 18080, 18081, 8081, 1053,
                 11332, 11333, 11334, 6379, 11211, 20241, 8080):
        assert port not in allowed, port
    assert {53, 3306, 25, 587, 80, 443} <= allowed
    assert config['remote_tcp'] == [80, 443]
    assert config['remote_mode'] == 'open'


def test_config_cannot_open_the_root_paths(tmp_path):
    path = tmp_path / 'egress.json'
    path.write_text(json.dumps({'loopback_tcp': [3306, 8443]}))
    with pytest.raises(eg.Failure):
        eg.load_config(path)
    path.write_text(json.dumps({'loopback_tcp': [6379], 'extra_users': ['demophp']}))
    config = eg.load_config(path)
    assert config['loopback_tcp'] == [6379] and config['extra_users'] == ['demophp']


@pytest.mark.parametrize('raw', [
    {'unknown': 1}, {'enabled': 'yes'}, {'remote_tcp': [0]}, {'remote_tcp': [True]},
    {'extra_users': ['root; drop']}, {'loopback_udp': 'x'},
])
def test_config_validation(tmp_path, raw):
    path = tmp_path / 'egress.json'
    path.write_text(json.dumps(raw))
    with pytest.raises(eg.Failure):
        eg.load_config(path)


def test_site_uids_selects_only_site_accounts():
    config = dict(eg.load_config(None), extra_users=['demophp', 'root', 'clp'])
    entries = [user('root', 0), user('clp', 1001), user('demophp', 1002),
               user('ks000000000000400080', 1010), user('ksnothex', 1011),
               user('panel', 1000), user('nobody', 65534)]
    # root (uid 0) is ignored even if listed; clp is listed so it is included
    assert eg.site_uids(config, entries) == {1001: 'clp', 1002: 'demophp',
                                             1010: 'ks000000000000400080'}


def test_render_rules_order_and_scope():
    config = eg.load_config(None)
    script = eg.render(config, {1002: 'demophp', 1010: 'ks1'})
    lines = [line.strip() for line in script.splitlines()]
    assert lines[0] == 'table inet katman_egress {}'
    assert lines[1] == 'delete table inet katman_egress'  # atomic replace
    assert 'set site_uids { typeof meta skuid; elements = { 1002, 1010 } }' in lines
    order = [
        'meta skuid != @site_uids accept',
        'ct state established,related accept',
        'oifname "lo" tcp dport @lo_tcp accept',
        'oifname "lo" udp dport @lo_udp accept',
        'oifname != "lo" ip daddr != @private4 tcp dport != @blocked_tcp accept',
    ]
    positions = [lines.index(item) for item in order]
    assert positions == sorted(positions)
    reject = lines.index('meta l4proto tcp counter name drops reject with tcp reset')
    assert reject > positions[-1]
    assert any('log prefix "katman-egress-drop "' in line and 'flags skuid' in line for line in lines)
    assert 'policy accept;' in script  # non-site traffic is never affected


def test_render_empty_uid_set_and_disabled():
    config = eg.load_config(None)
    assert 'set site_uids { typeof meta skuid; }' in eg.render(config, {})
    off = eg.render(dict(config, enabled=False), {1: 'x'})
    assert off.strip().splitlines() == ['table inet katman_egress {}',
                                        'delete table inet katman_egress']


def test_parse_drops_groups_by_user():
    text = '\n'.join([
        'katman-egress-drop IN= OUT=lo SRC=127.0.0.1 DST=127.0.0.1 LEN=60 PROTO=TCP SPT=5 DPT=8443 UID=1002 GID=1002',
        'katman-egress-drop IN= OUT=lo SRC=127.0.0.1 DST=127.0.0.1 LEN=60 PROTO=TCP SPT=6 DPT=8443 UID=1002 GID=1002',
        'katman-egress-drop IN= OUT=enp0s5 SRC=10.0.0.2 DST=1.2.3.4 LEN=60 PROTO=TCP SPT=7 DPT=25 UID=1010 GID=1010',
        'unrelated line',
    ])
    drops = eg.parse_drops(text, {1002: 'demophp'})
    assert drops == {'1010': {'tcp/1.2.3.4:25': 1}, 'demophp': {'tcp/127.0.0.1:8443': 2}}


def _live(uids=(1002,), lo_tcp=(25, 53, 80, 143, 443, 587, 993, 3306), hook=True, web=True):
    objects = [{'metainfo': {}}, {'table': {'family': 'inet', 'name': 'katman_egress'}},
               {'set': {'name': 'site_uids', 'type': 'uid', 'elem': list(uids)}},
               {'set': {'name': 'lo_tcp', 'type': 'inet_service', 'elem': list(lo_tcp)}}]
    if hook:
        objects.append({'chain': {'family': 'inet', 'table': 'katman_egress', 'name': 'output',
                                  'type': 'filter', 'hook': 'output', 'prio': 0, 'policy': 'accept'}})
    if web:
        objects.append({'chain': {'family': 'inet', 'table': 'katman_egress', 'name': 'web_source',
                                  'type': 'nat', 'hook': 'postrouting', 'prio': 100,
                                  'policy': 'accept'}})
    return objects


def test_posture_ok_when_loaded_table_matches():
    config = eg.load_config(None)
    state = eg.posture(config, {1002: 'demophp'}, _live())
    assert state == {'ok': True, 'problems': [], 'missing_uids': [], 'open_forbidden': []}


def test_posture_flags_every_gap():
    config = eg.load_config(None)
    assert eg.posture(config, {1002: 'x'}, None)['problems'] == ['table_missing']
    state = eg.posture(config, {1002: 'x', 1010: 'ks1'}, _live(uids=(1002,)))
    assert state['problems'] == ['uids_not_covered'] and state['missing_uids'] == [1010]
    state = eg.posture(config, {1002: 'x'}, _live(lo_tcp=(53, 8443, 18080)))
    assert 'forbidden_port_open' in state['problems'] and state['open_forbidden'] == [8443, 18080]
    assert eg.posture(config, {1002: 'x'}, _live(web=False))['problems'] == ['web_source_missing']
    assert 'hook_missing' in eg.posture(config, {1002: 'x'}, _live(hook=False))['problems']
    assert eg.posture(dict(config, enabled=False), {}, _live())['problems'] == ['disabled']


def test_broken_config_falls_back_to_strict_defaults(tmp_path):
    path, good = tmp_path / 'egress.json', tmp_path / 'last-good.json'
    path.write_text('{"loopback_tcp": [8443]')  # truncated JSON, no last-good yet
    config, error = eg.effective_config(path, good)
    assert error and 'JSON' in error
    assert config == eg.load_config(None)
    path.write_text(json.dumps({'loopback_tcp': [8443]}))  # forbidden port
    config, error = eg.effective_config(path, good)
    assert error and 8443 not in config['loopback_tcp']


def test_broken_config_keeps_the_last_good_one(tmp_path):
    path, good = tmp_path / 'egress.json', tmp_path / 'last-good.json'
    path.write_text(json.dumps({'extra_users': ['demophp']}))
    config, error = eg.effective_config(path, good)
    assert error is None and config['extra_users'] == ['demophp']
    path.write_text('{"extra_users": [')  # broken edit
    config, error = eg.effective_config(path, good)
    assert error and config['extra_users'] == ['demophp']   # still covered
    assert 8443 not in config['loopback_tcp']


def test_remote_allow_renders_one_narrow_rule(tmp_path):
    path = tmp_path / 'egress.json'
    path.write_text(json.dumps({'remote_allow': [
        {'user': 'ks1', 'cidr': '31.57.33.93/32', 'port': 3306, 'note': 'external db'},
        {'user': 'ksgone', 'cidr': '31.57.33.94/32', 'port': 3306},
    ]}))
    config = eg.load_config(path)
    script = eg.render(config, {1002: 'demophp', 1010: 'ks1'})
    lines = [line.strip() for line in script.splitlines()]
    rule = 'meta skuid 1010 oifname != "lo" ip daddr 31.57.33.93/32 tcp dport 3306 accept'
    assert rule in lines
    assert '31.57.33.94' not in script  # user not covered: nothing opened
    assert lines.index(rule) < lines.index('meta l4proto tcp counter name drops reject with tcp reset')


@pytest.mark.parametrize('entry', [
    {'user': 'ks1', 'cidr': '127.0.0.1/32', 'port': 3306},
    {'user': 'ks1', 'cidr': '172.30.0.1/32', 'port': 3306},
    {'user': 'ks1', 'cidr': '10.0.0.0/8', 'port': 3306},
    {'user': 'ks1', 'cidr': '31.57.0.0/16', 'port': 3306},
    {'user': 'ks1', 'cidr': '::1/128', 'port': 22},
    {'user': 'ks1', 'cidr': '31.57.33.93/32', 'port': 0},
    {'user': 'root; x', 'cidr': '31.57.33.93/32', 'port': 3306},
    {'user': 'ks1', 'cidr': '31.57.33.93/32'},
    {'user': 'ks1', 'cidr': '31.57.33.93/32', 'port': 3306, 'extra': 1},
])
def test_remote_allow_rejects_wide_or_internal(tmp_path, entry):
    path = tmp_path / 'egress.json'
    path.write_text(json.dumps({'remote_allow': [entry]}))
    with pytest.raises(eg.Failure):
        eg.load_config(path)


def _rendered(config, uids=None):
    return [line.strip() for line in eg.render(config, uids or {1002: 'demophp'}).splitlines()]


def test_open_mode_allows_public_any_port_but_not_25_or_private():
    lines = _rendered(eg.load_config(None))
    assert 'oifname != "lo" tcp dport @out_tcp accept' not in lines
    for family, addrs in (('ip', '@private4'), ('ip6', '@private6')):
        assert f'oifname != "lo" {family} daddr != {addrs} tcp dport != @blocked_tcp accept' in lines
        assert f'oifname != "lo" {family} daddr != {addrs} meta l4proto != tcp accept' in lines
    script = '\n'.join(lines)
    for net in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '169.254.0.0/16', '100.64.0.0/10'):
        assert net in script
    assert 'fc00::/7' in script and 'fe80::/10' in script
    assert 'set blocked_tcp { type inet_service; elements = { 25 } }' in lines
    # loopback wall untouched and still ahead of the remote accepts
    first_remote = next(i for i, line in enumerate(lines) if 'daddr != @private4' in line)
    assert lines.index('oifname "lo" tcp dport @lo_tcp accept') < first_remote
    assert first_remote < lines.index('meta l4proto tcp counter name drops reject with tcp reset')


def test_strict_mode_keeps_80_443_only(tmp_path):
    path = tmp_path / 'egress.json'
    path.write_text(json.dumps({'remote_mode': 'strict'}))
    lines = _rendered(eg.load_config(path))
    assert 'oifname != "lo" tcp dport @out_tcp accept' in lines
    assert not any('daddr != @private4' in line for line in lines)
    path.write_text(json.dumps({'remote_mode': 'wide'}))
    with pytest.raises(eg.Failure):
        eg.load_config(path)


def test_forward_chain_limits_site_containers():
    lines = _rendered(eg.load_config(None))
    start = lines.index('chain forward {')
    chain = lines[start:lines.index('}', start)]
    assert 'type filter hook forward priority filter - 1; policy accept;' in chain
    assert chain.index('iifname != "cpsites0" accept') < chain.index('ip daddr @private4 counter name drops reject')
    assert 'oifname "cpsites0" accept' in chain   # host/proxy to container replies untouched
    assert 'tcp dport @blocked_tcp counter name drops reject with tcp reset' in chain
    assert 'ip6 daddr @private6 counter name drops reject' in chain


def test_dbadmin_pool_port_can_never_be_opened(tmp_path):
    path = tmp_path / 'egress.json'
    path.write_text(json.dumps({'loopback_tcp': [3306, 18090]}))
    with pytest.raises(eg.Failure):
        eg.load_config(path)


def test_loopback_web_requests_of_a_site_cannot_pose_as_the_proxy():
    """nginx and the API believe 127.0.0.1 about the client address."""
    lines = _rendered(eg.load_config(None))
    start = lines.index('chain web_source {')
    chain = lines[start:lines.index('}', start)]
    assert 'type nat hook postrouting priority srcnat; policy accept;' in chain
    assert ('meta skuid @site_uids oifname "lo" ip saddr 127.0.0.0/8'
            ' tcp dport { 80, 443 } snat ip to 127.0.0.2') in chain
    v6 = lines.index('oifname "lo" ip6 saddr ::1 tcp dport { 80, 443 } reject with tcp reset')
    assert v6 < lines.index('oifname "lo" tcp dport @lo_tcp accept')
    conf = (ROOT / 'ops' / 'security' / 'nginx-realip.conf').read_text()
    trusted = re.findall(r'(?m)^set_real_ip_from\s+([^;]+);', conf)
    assert trusted and not any(ipaddress.ip_address(eg.WEB_SOURCE) in ipaddress.ip_network(net)
                               for net in trusted)
    unit = (ROOT / 'ops' / 'bootstrap-server.sh').read_text()
    assert '--forwarded-allow-ips 127.0.0.1\n' in unit


def test_wall_is_loaded_even_when_nat_is_refused(monkeypatch):
    applied = []

    def apply(script):
        if 'type nat' in script:
            raise eg.Failure('nft rc=1')
        applied.append(script)
    monkeypatch.setattr(eg, 'apply', apply)
    monkeypatch.setattr(eg, 'effective_config', lambda: (eg.load_config(None), None))
    monkeypatch.setattr(eg, 'site_uids', lambda config: {1002: 'demophp'})
    monkeypatch.setattr(eg, '_save_state', lambda data: None)
    result = eg.sync()
    assert result['status'] == 'applied' and result['web_source_error'] == 'nft rc=1'
    assert len(applied) == 1 and 'type filter hook output' in applied[0]


A = 'ks' + 'a' * 18


def test_site_reaches_only_the_ports_of_its_own_applications(tmp_path):
    egress = load()
    path = tmp_path / 'site-access.json'
    path.write_text(json.dumps({A: [30001, 30002], 'ks' + 'c' * 18: [30009]}))
    apps = egress.load_app_access(path)
    text = egress.render(egress.load_config(tmp_path / 'none.json'), {1002: A, 1003: 'ks' + 'b' * 18}, apps=apps)
    assert '1002 . 30001' in text and '1002 . 30002' in text
    assert '1003 . 3' not in text and '. 30009' not in text
    assert 'meta skuid . tcp dport @app_ports accept' in text


def test_node_application_keeps_its_port_to_itself(tmp_path):
    """The site may use its port; nobody else may answer visitors on it."""
    egress = load()
    path = tmp_path / 'ports.json'
    path.write_text(json.dumps({A: 3000, 'ks' + 'b' * 18: 22, 'root': 3001}))
    nodes = egress.load_node_ports(path)
    assert nodes == {A: 3000}
    text = egress.render(egress.load_config(tmp_path / 'none.json'), {1002: A, 1003: 'ks' + 'b' * 18}, nodes=nodes)
    assert re.search(r'set app_ports \{[^}]*1002 \. 3000', text)
    assert re.search(r'set guarded_ports \{[^}]*3000', text) and re.search(r'set port_owners \{[^}]*1002 \. 3000', text)
    guard = text.index('tcp sport @guarded_ports meta skuid . tcp sport != @port_owners')
    assert guard < text.index('ct state established,related accept')
    for raw in ('{x', '[]', json.dumps({A: '3000'})):
        path.write_text(raw)
        assert egress.load_node_ports(path) == {}


@pytest.mark.parametrize('raw', ['{broken', '[]', json.dumps({A: '30001'}), json.dumps({A: [22]}), json.dumps({A: [True]})])
def test_bad_application_access_opens_nothing(tmp_path, raw):
    egress = load()
    path = tmp_path / 'site-access.json'
    path.write_text(raw)
    assert not any((egress.load_app_access(path) or {}).values())
    assert not egress.load_app_access(tmp_path / 'missing.json')
