"""Static contract checks for the domain alias helper and its docs surface."""
import re
from pathlib import Path

ROOT = Path(__file__).parents[1]
WRAPPER = ROOT / 'ops' / 'cloudpanel-domain-alias'
MODULE = ROOT / 'ops' / 'alias_helper.py'
SUDOERS = ROOT / 'services' / 'control-api' / 'sudoers'
NEW_SITES = ROOT / 'docs' / 'new-sites.md'
SUBSCRIPTION = ROOT / 'docs' / 'subscription-domain-model.md'


def test_wrapper_is_isolated_and_reads_stdin_only():
    text = WRAPPER.read_text()
    assert text.startswith('#!/usr/bin/python3 -I\n')
    assert 'alias_helper.cli' in text
    assert 'sys.argv' not in text
    assert 'subprocess' not in text
    assert 'shell=True' not in text


def test_module_has_the_required_safety_mechanics():
    text = MODULE.read_text()
    for needle in ("fcntl.flock", "LOCK_EX", "'-t'", "'reload', 'nginx'",
                   "0o600", "0o644", "MAX_SANS = 100", "def merge_sans",
                   "def add_server_name", "def remove_server_name",
                   "transaction.rollback()", "def issue_leaf"):
        assert needle in text, needle
    assert 'shell=True' not in text
    assert 'os.system' not in text
    assert 'print(' not in text
    # The key bytes are only ever written, never serialised into output.
    assert "payload['key" not in text
    assert '"key": key_data' not in text


def test_sudoers_grants_only_the_helper_with_stdin_json():
    text = SUDOERS.read_text()
    line = ('controlapi ALL=(root) NOPASSWD: '
            '/usr/local/sbin/cloudpanel-domain-alias')
    assert line in text
    assert text.count('/usr/local/sbin/cloudpanel-domain-alias') == 1
    # No hostname or action may appear as an argv wildcard on this grant.
    assert 'cloudpanel-domain-alias ^' not in text


def test_docs_state_alias_routing_san_limit_and_rollback():
    for path in (NEW_SITES, SUBSCRIPTION):
        text = path.read_text()
        assert 'cloudpanel-domain-alias' in text
        assert '100' in text
        assert re.search(r'rollback|geri al', text, re.IGNORECASE)
        assert re.search(r'Host header|Host başlı', text)
        assert 'SAN' in text
