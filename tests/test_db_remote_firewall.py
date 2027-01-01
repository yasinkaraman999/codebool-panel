"""Port 3306 is open for the listed networks only (ops/cloudpanel-firewall db-remote)."""
import contextlib
import json
import types

from test_firewall_helper import f

OTHER = "ufw allow 22/tcp\nufw allow in on cpsites0 from 172.30.0.0/24 to 172.30.0.1 port 3306 proto tcp comment 'cloudpanel sites db'\n"
OURS = "ufw allow from %s to 172.30.0.1 port 3306 proto tcp comment 'katman db'\n"


def sync(monkeypatch, networks, rules):
    ufw, nft = [], []
    monkeypatch.setattr(f, 'locked', contextlib.nullcontext)
    monkeypatch.setattr(f, 'psql', lambda query: json.dumps(networks))
    monkeypatch.setattr(f, 'text_of', lambda args, timeout=60: rules)

    def run(args, stdin=None, check=False, timeout=60):
        (nft if 'nft' in args[0] else ufw).append(stdin.decode() if stdin else args)
        return types.SimpleNamespace(returncode=0, stdout=b'', stderr=b'')
    monkeypatch.setattr(f, 'run', run)
    return f.db_remote(), ufw, nft[0]


def test_listed_networks_open_and_gone_ones_close(monkeypatch):
    out, ufw, nft = sync(monkeypatch, ['203.0.113.7/32', '198.51.100.0/24', '198.51.100.9/32'],
                         OTHER + OURS % '203.0.113.7' + OURS % '192.0.2.1')
    assert out['networks'] == 2                # the address inside the range needs no rule of its own
    assert [' '.join(command[1:]) for command in ufw] == [
        'delete allow from 192.0.2.1 to 172.30.0.1 port 3306 proto tcp',
        'allow from 198.51.100.0/24 to 172.30.0.1 port 3306 proto tcp comment katman db']
    assert 'ip saddr { 198.51.100.0/24, 203.0.113.7/32 } tcp dport 3306' in nft and 'dnat ip to 172.30.0.1' in nft


def test_empty_list_leaves_nothing_open(monkeypatch):
    _out, ufw, nft = sync(monkeypatch, [], OTHER + OURS % '203.0.113.7')
    assert len(ufw) == 1 and ufw[0][1] == 'delete'
    assert nft == 'table inet katman_db {}\ndelete table inet katman_db\n'


def test_everywhere_is_recognised_again(monkeypatch):
    _out, ufw, _nft = sync(monkeypatch, ['0.0.0.0/0'], OTHER + "ufw allow to 172.30.0.1 port 3306 proto tcp comment 'katman db'\n")
    assert ufw == []


def test_rule_belongs_to_the_panel():
    rule = f.parse_rule((OURS % '203.0.113.7').strip())
    assert f.lock_reason(rule, {22}) == 'db'
