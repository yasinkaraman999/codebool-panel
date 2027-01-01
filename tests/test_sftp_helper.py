"""SFTP root helper (ops/cloudpanel-sftp): config, input checks, symlink-safe folders, log parsing."""
import importlib.machinery
import importlib.util
import os
import re
import stat
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def load():
    loader = importlib.machinery.SourceFileLoader('sftp_helper_test', str(ROOT / 'ops' / 'cloudpanel-sftp'))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    sys.dont_write_bytecode = True
    loader.exec_module(module)
    return module


h = load()
HASH = '$6$abcdefgh$' + 'a' * 86
ROW = {'name': 'demo_ajans', 'site': '0d30fdca-553b-4c75-b666-37bfc1531607', 'domain': 'demo.test',
       'hash': HASH, 'keys': [], 'allow': []}


def test_config_only_serves_sftp_inside_the_chroot():
    text = h.render_config([h.normalize(ROW), h.normalize({**ROW, 'name': 'demo_dev', 'allow': ['203.0.113.7', '198.51.100.9/24']})])
    lines = text.splitlines()
    assert [x for x in lines if x.startswith('AllowUsers')] == [
        'AllowUsers demo_ajans', 'AllowUsers demo_dev@203.0.113.7/32', 'AllowUsers demo_dev@198.51.100.0/24']
    for line in ('Port 2222', 'PermitRootLogin no', 'DisableForwarding yes', 'PermitTTY no', 'AllowGroups katman-sftp',
                 'ChrootDirectory /run/katman-sftp/%u', 'ForceCommand internal-sftp -u 0022 -P symlink,hardlink'):
        assert line in lines
    assert h.allowed_names(text, 'demo_dev') != h.allowed_names(text, 'demo_ajans')


@pytest.mark.parametrize('bad', [
    {'name': 'root'}, {'name': 'demo_a\nPermitRootLogin yes'}, {'name': '../x_ab'}, {'domain': '../etc'},
    {'domain': 'a/b.test'}, {'site': 'x'}, {'hash': 'x:y'}, {'keys': ['command="sh" ssh-rsa AAAA']},
    {'keys': ['ssh-rsa ' + 'A' * 50 + '\nssh-rsa ' + 'B' * 50]}, {'allow': ['1.2.3.4\nPort 22']}])
def test_rows_from_the_database_are_checked_again(bad):
    with pytest.raises(h.SftpError):
        h.normalize({**ROW, **bad})


def test_a_swapped_folder_is_not_followed(tmp_path, monkeypatch):
    monkeypatch.setattr(h, 'HOME', tmp_path)
    (tmp_path / 'ks1' / 'htdocs' / 'a.test').mkdir(parents=True)
    (tmp_path / 'ks2' / 'htdocs').mkdir(parents=True)
    os.close(h.open_dir('ks1', 'htdocs', 'a.test'))
    (tmp_path / 'ks2' / 'htdocs' / 'b.test').symlink_to(tmp_path / 'ks1' / 'htdocs' / 'a.test')
    with pytest.raises(OSError):
        h.open_dir('ks2', 'htdocs', 'b.test')
    (tmp_path / 'ks3').mkdir()
    (tmp_path / 'ks3' / 'htdocs').symlink_to(tmp_path / 'ks1' / 'htdocs')
    with pytest.raises(OSError):
        h.open_dir('ks3', 'htdocs', 'a.test')


def test_removing_a_root_never_deletes_files(tmp_path, monkeypatch):
    """A folder that is still mounted (not empty) must stop the clean-up."""
    monkeypatch.setattr(h, 'ROOTS', tmp_path)
    monkeypatch.setattr(h, 'mounts', lambda: [])
    (tmp_path / 'demo_ab' / 'demo.test').mkdir(parents=True)
    (tmp_path / 'demo_ab' / 'demo.test' / 'index.php').write_text('x')
    with pytest.raises(OSError):
        h.drop_root('demo_ab')
    assert (tmp_path / 'demo_ab' / 'demo.test' / 'index.php').exists()


def test_log_lines():
    entry = lambda text: h.parse_entry({'MESSAGE': text, '__REALTIME_TIMESTAMP': '1700000000000000'})  # noqa: E731
    assert entry('Accepted password for demo_ab from 203.0.113.7 port 5000 ssh2') == {
        'time': 1700000000, 'name': 'demo_ab', 'ip': '203.0.113.7', 'ok': True, 'method': 'password'}
    assert entry('Failed password for invalid user demo_ab from 2001:db8::1 port 1 ssh2')['ok'] is False
    assert entry('Failed password for x from 1.2.3.4 port 5 from 9.9.9.9 port 1 ssh2')['name'] == 'x'
    assert entry('Connection closed') is None


def test_fail2ban_takes_the_real_address_and_only_closes_the_sftp_port():
    text = (ROOT / 'ops/sftp/fail2ban-filter.conf').read_text()
    rule = re.search(r'failregex = (.*)', text)[1].replace('<HOST>', r'(?P<host>\S+)')
    found = re.match(rule, 'cp1 katman-sftpd[1]: Failed password for invalid user a from 1.2.3.4 port 5 ssh2 from 9.9.9.9 port 1 ssh2')
    assert found['host'] == '9.9.9.9'
    jail = (ROOT / 'ops/sftp/fail2ban-jail.conf').read_text()
    assert 'port      = 2222' in jail and 'nftables-multiport' in jail


def test_the_certificate_folder_is_never_a_link(tmp_path, monkeypatch):
    monkeypatch.setattr(h.os, 'fchown', lambda *a: None)
    target = tmp_path / 'elsewhere'
    target.mkdir()
    (tmp_path / 'site').mkdir()
    (tmp_path / 'site' / '.well-known').symlink_to(target)
    parent = os.open(tmp_path / 'site', os.O_RDONLY)
    os.close(h.pin_root_dir(parent, '.well-known'))
    os.close(h.pin_root_dir(parent, '.well-known'))
    os.close(parent)
    info = os.lstat(tmp_path / 'site' / '.well-known')
    assert stat.S_ISDIR(info.st_mode) and target.is_dir()
