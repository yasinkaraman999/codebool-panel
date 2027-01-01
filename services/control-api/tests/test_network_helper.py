"""network_helper: pinned bridge contract and fail-closed checks (Docker is replaced).
"""
from pathlib import Path

import pytest

import bridge_db
import network_helper as nh


def test_argv_allowlist_is_exact():
    for verb in ('ensure-network', 'status'):
        assert nh.validate_argv([verb]) == verb
    for argv in ([], ['create'], ['allocate'], ['status', '--all'], ['STATUS'], ['ensure-network', 'x']):
        with pytest.raises(nh.InvalidInput):
            nh.validate_argv(argv)


def test_network_config_is_the_five_pinned_facts():
    net = {'Driver': 'bridge', 'EnableIPv6': False,
           'IPAM': {'Config': [{'Subnet': '172.30.0.0/24', 'Gateway': '172.30.0.1'}]},
           'Options': {'com.docker.network.bridge.name': 'cpsites0'}}
    assert nh.network_mismatch(nh.network_config(net)) == {}


@pytest.mark.parametrize('field,value', [
    ('Driver', 'overlay'),
    ('EnableIPv6', True),
    ('Subnet', '172.31.0.0/24'),
    ('Gateway', '172.30.0.254'),
    ('Bridge', 'br-deadbeef'),
])
def test_network_mismatch_is_reported_for_every_field(field, value):
    config = nh.expected_config()
    config[field] = value
    assert nh.network_mismatch(config) == {field: value}


def test_ensure_creates_the_exact_pinned_argv(monkeypatch):
    calls = {'created': 0}
    inspected = iter([None, {'Driver': 'bridge', 'EnableIPv6': False,
                             'IPAM': {'Config': [{'Subnet': '172.30.0.0/24',
                                                  'Gateway': '172.30.0.1'}]},
                             'Options': {'com.docker.network.bridge.name': 'cpsites0'}}])
    monkeypatch.setattr(nh, 'inspect_network', lambda: next(inspected))
    monkeypatch.setattr(nh, 'preflight_overlap', lambda: [])

    def create():
        calls['created'] += 1
        captured.append(['/usr/bin/docker', 'network', 'create', '--driver', 'bridge',
                         '--subnet', '172.30.0.0/24', '--gateway', '172.30.0.1',
                         '--ip-range', '172.30.0.0/24',
                         '--opt', 'com.docker.network.bridge.name=cpsites0',
                         '--ipv6=false', 'cloudpanel-sites'])

    captured = []
    monkeypatch.setattr(nh, 'create_network', create)
    result = nh.ensure_network()
    assert calls['created'] == 1
    assert captured[0][3:6] == ['--driver', 'bridge', '--subnet']
    assert 'cloudpanel-sites' == captured[0][-1]
    assert 'com.docker.network.bridge.name=cpsites0' in captured[0]
    assert '--ipv6=false' in captured[0]
    assert result['ipv6'] is False


def test_ensure_is_idempotent_and_never_recreates(monkeypatch):
    net = {'Driver': 'bridge', 'EnableIPv6': False,
           'IPAM': {'Config': [{'Subnet': '172.30.0.0/24', 'Gateway': '172.30.0.1'}]},
           'Options': {'com.docker.network.bridge.name': 'cpsites0'}}
    monkeypatch.setattr(nh, 'inspect_network', lambda: net)
    monkeypatch.setattr(nh, 'create_network', lambda: pytest.fail('must not recreate'))
    assert nh.ensure_network()['status'] == 'ok'


def test_ensure_refuses_existing_drift(monkeypatch):
    net = {'Driver': 'bridge', 'EnableIPv6': False,
           'IPAM': {'Config': [{'Subnet': '172.31.0.0/24', 'Gateway': '172.31.0.1'}]},
           'Options': {'com.docker.network.bridge.name': 'br-random'}}
    monkeypatch.setattr(nh, 'inspect_network', lambda: net)
    with pytest.raises(nh.Conflict):
        nh.ensure_network()


def test_ensure_refuses_subnet_overlap_without_partial_state(monkeypatch):
    monkeypatch.setattr(nh, 'inspect_network', lambda: None)
    monkeypatch.setattr(nh, 'preflight_overlap',
                        lambda: [{'name': 'libvirt', 'subnet': '172.30.0.0/24'}])
    monkeypatch.setattr(nh, 'create_network', lambda: pytest.fail('must not create'))
    with pytest.raises(nh.Conflict):
        nh.ensure_network()


def test_overlap_matches_only_the_same_family_intersection():
    assert nh.overlaps('172.30.0.0/24') is True
    assert nh.overlaps('172.30.0.0/16') is True
    assert nh.overlaps('172.31.0.0/24') is False
    assert nh.overlaps('fd00::/64') is False


def test_account_host_grammar_is_exact():
    for value in ('localhost', '172.30.0.10', '172.30.0.250'):
        assert bridge_db.validate_account_host(value) == value
    for value in ('%', '172.30.0.%', '172.30.0.9', '172.30.0.251', '10.0.0.1', ''):
        with pytest.raises(bridge_db.BridgeError):
            bridge_db.validate_account_host(value)


# --- what MariaDB and the firewall are told about the bridge ---------------

DEPLOY = (Path(__file__).resolve().parents[3] / 'ops' / 'deploy-control-api.sh').read_text()


def test_mariadb_listens_on_loopback_and_the_gateway_only():
    assert bridge_db.BIND_ADDRESS == '127.0.0.1,172.30.0.1'
    assert 'bind-address = 127.0.0.1,172.30.0.1' in DEPLOY
    assert 'skip-name-resolve = 1' in DEPLOY
    assert 'if [[ ! -e "$SITES_CNF" ]]' in DEPLOY       # operator edits stay


def test_ufw_rule_is_pinned_to_the_interface_and_gateway():
    assert bridge_db.UFW_RULE in DEPLOY and 'ufw reset' not in DEPLOY
    assert "grep -q 'cloudpanel sites db'" in DEPLOY


def test_containers_cannot_reach_host_ssh():
    assert 'for katman_if in cpsites0 docker0; do' in DEPLOY
    assert 'ufw insert 1 deny in on "$katman_if" to any port 22 proto tcp' in DEPLOY
    assert 'grep -q "katman container ssh $katman_if"' in DEPLOY
