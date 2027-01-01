"""Outgoing connections (ops/cloudpanel-outbound, firewall_rules.outbound_findings)."""
import importlib.machinery
import importlib.util
import ipaddress
import json
import sys
from collections import namedtuple
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'services' / 'control-api'))
import firewall_rules as r  # noqa: E402

loader = importlib.machinery.SourceFileLoader('outbound_test', str(ROOT / 'ops' / 'cloudpanel-outbound'))
o = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
loader.exec_module(o)
SITE, NODE, APP = '59f4f5a5-819b-45b8-9c9d-15e4d1b13673', '11f326c0-689b-4654-af9c-cbb19ca12f58', 'a81240f4-3ede-46e6-8e94-daeb75873fd0'
Entry = namedtuple('Entry', 'pw_name pw_uid')
OWN = o.fw.PROTECTED + [ipaddress.ip_network('192.0.43.8')]


def dump(*items):
    return json.dumps({'nftables': [{'metainfo': {}}, {'set': {'elem': [
        {'elem': {'val': {'concat': list(key)}, 'timeout': 600, 'counter': {'packets': packets, 'bytes': size}}} for key, packets, size in items]}}]})


def test_owners():
    entries = [Entry('ks59f4f5a5819b45b89c', 5008), Entry('ks000000000000000000', 5009), Entry('root', 0), Entry('acmehost_yasintest', 1002)]
    assert o.site_accounts([SITE, NODE], entries) == {5008: 'site:' + SITE}
    box = lambda labels, name='/x y;z': {'Name': name, 'Config': {'Labels': labels}}  # noqa: E731
    assert o.container_owner(box({'katman.app': APP}), {NODE}, {APP}) == 'app:' + APP
    assert o.container_owner(box({'katman.site': NODE}), {NODE}, {APP}) == 'site:' + NODE
    # A label that names nothing of ours is no proof.
    assert o.container_owner(box({'katman.app': 'x', 'katman.site': 'y'}), {NODE}, {APP}) == 'box:xyz'
    assert o.container_owner({'Name': '/cloudpanel-webmail', 'Config': None}, set(), set()) == 'box:cloudpanel-webmail'


def test_numbers():
    tried = dump(((5008, '1.1.1.1', 'tcp', 443), 3, 180), ((5008, '127.0.0.1', 'tcp', 3306), 9, 500), ((5008, '127.0.0.1', 'tcp', 11001), 4, 240),
                 ((5008, '9.9.9.9', 'tcp', 25), 2, 120), ((7, '1.1.1.1', 'tcp', 443), 1, 60), ((5008, '224.0.0.251', 'udp', 5353), 5, 60))
    sent = dump(((5008, '1.1.1.1', 'tcp', 443), 40, 9000), ((5008, '127.0.0.1', 'tcp', 3306), 9, 500), ((5008, '2.2.2.2', 'tcp', 5432), 7, 700),
                ((5008, '3.3.3.3', 'tcp', 1), 0, 0))
    sets = {**{name: {} for name in o.SETS}, 'site_tried4': o.parse_set(tried), 'site_sent4': o.parse_set(sent),
            'box_tried4': o.parse_set(dump((('10.208.2.4', '8.8.8.8', 'udp', 53), 2, 100), (('10.208.2.9', '10.0.0.5', 'tcp', 22), 1, 60)))}
    rows = {(row['owner'], row['address'], row['port']): (row['tries'], row['refused'], row['bytes'], row['inner'])
            for row in o.merge(sets, {5008: 'site:a'}, {'10.208.2.4': 'app:b'}, OWN)}
    assert rows == {('site:a', '1.1.1.1', 443): (3, 0, 9000, False), ('site:a', '127.0.0.1', 11001): (4, 4, 0, True),
                    ('site:a', '9.9.9.9', 25): (2, 2, 0, False), ('site:a', '2.2.2.2', 5432): (0, 0, 700, False),
                    ('app:b', '8.8.8.8', 53): (2, 2, 0, False), ('box:?', '10.0.0.5', 22): (1, 1, 0, True)}
    assert o.parse_set('') == {}


def test_one_owner_cannot_fill_the_table():
    rows = [{'owner': 'a', 'address': '1.1.%d.%d' % (n // 250, n % 250), 'port': 80, 'proto': 'tcp', 'country': '', 'tries': 1, 'refused': 0, 'bytes': 2} for n in range(12)]
    out = o.limit(rows, 10)
    assert len(out) == 11 and (out[-1]['address'], out[-1]['port'], out[-1]['tries'], out[-1]['bytes']) == ('0.0.0.0', 0, 2, 4)


def test_lists(monkeypatch):
    lists = {'spamhaus': ['1.10.16.0/20'], 'cins': ['5.5.5.5/32'], 'blocklist_de': []}
    monkeypatch.setattr(o.fw, 'read_nets', lambda keys: [ipaddress.ip_network(net) for net in lists[keys[0]]])
    rows = [{'address': ip, 'inner': ip.startswith('10.')} for ip in ('1.10.20.9', '5.5.5.5', '8.8.8.8', '2001:db8::1', '10.0.0.1')]
    o.on_lists(rows, ['2001:db8::/32', '10.0.0.0/8'])
    assert [row['listed'] for row in rows] == ['spamhaus', 'cins', '', 'own', '']


def test_table():
    closed = [(None, ipaddress.ip_network('203.0.113.0/24')), ('site:a', ipaddress.ip_network('2001:db8::/32')), ('app:b', ipaddress.ip_network('8.8.8.8')),
              ('app:gone', ipaddress.ip_network('9.9.9.9'))]
    text = o.render({5008: 'site:a', 5007: 'site:c'}, {'10.208.2.4': 'app:b'}, closed)
    lines = [line.strip() for line in text.splitlines()]
    assert 'meta skuid @uids ip daddr 203.0.113.0/24 reject' in lines and 'meta skuid { 5008 } ip6 daddr 2001:db8::/32 reject' in lines
    assert 'ip daddr 203.0.113.0/24 reject' in lines and 'ip saddr { 10.208.2.4 } ip daddr 8.8.8.8/32 reject' in lines and '9.9.9.9' not in text
    # Counted before every rule, refused in between, counted again after all.
    at = lambda hook, name: next(line for line in lines[lines.index('chain %s {' % name):] if hook in line)  # noqa: E731
    assert 'priority -10' in at('hook', 'site_tried') and 'priority -5' in at('hook', 'site_closed') and 'priority 10' in at('hook', 'site_sent')
    empty = o.render({}, {}, [])
    assert 'reject' not in empty and 'elements' not in empty and empty.count('{') == empty.count('}')


def row(address, port=443, **more):
    return {'owner': 'site:a', 'address': address, 'port': port, 'proto': 'tcp', 'tries': 1, 'refused': 0, 'bytes': 100, 'inner': False, 'listed': '', **more}


def found(*rows):
    return [(rule, target) for _owner, rule, target, _detail in r.outbound_findings(rows)]


def test_findings():
    many = ['1.1.1.%d' % n for n in range(r.SCAN_ADDRESSES)]
    assert found(*[row(ip) for ip in many * 3], row('8.8.8.8', 53)) == []
    assert found(*[row(ip, 22) for ip in many]) == [('scan', '22')] and found(*[row(ip, 22) for ip in many[1:]]) == []
    assert found(row('5.5.5.5', 3333)) == [('odd', '5.5.5.5:3333')] and found(row('5.5.5.5', 3333, proto='udp')) == []
    assert found(row('5.5.5.5', listed='cins')) == [('listed', '5.5.5.5')]
    # Only an old connection that is still open.
    assert found(row('5.5.5.5', 3333, tries=0, listed='cins')) == []
    assert found(row('5.5.5.5', bytes=r.FLOOD_BYTES)) == [('flood', '5.5.5.5')] and found(row('5.5.5.5', tries=r.FLOOD_TRIES)) == [('flood', '5.5.5.5')]
    assert found(row('5.5.5.5', 25, refused=3, tries=3)) == [('mail', '25')] and found(row('5.5.5.5', 25, refused=2, tries=2)) == []
    assert found(row('127.0.0.1', 11001, refused=3, tries=3, inner=True)) == [('inner', '127.0.0.1:11001')]
    assert len(found(*[row('5.5.5.%d' % n, listed='cins') for n in range(9)])) == 3
    assert {rule for rule, _t in found(*[row(ip, 6667, refused=1, listed='x', bytes=r.FLOOD_BYTES) for ip in many])} <= set(r.OUT_RULES)
