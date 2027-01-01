"""The panel vhost block and the removal of the old wake gate (ops/cloudpanel-panel-nginx.py)."""
import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[1]
spec = importlib.util.spec_from_file_location('panel_nginx', ROOT / 'ops' / 'cloudpanel-panel-nginx.py')
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)

HOST = 'cp1.example.com'
PLAIN = '''server {
  listen 443 ssl;
  server_name cp1.example.com;
  # a brace in a comment {
  location @reverse_proxy {
    proxy_pass http://127.0.0.1:18080;
  }
}
'''
GATE = '''# BEGIN KATMAN SLEEP GATE (managed; do not edit)
    auth_request /_katman_wake;
    error_page 500 502 504 = /_katman_sleep.html;
    include /etc/nginx/katman-sleep/sleep-gate.conf;
# END KATMAN SLEEP GATE
'''


def gated(text):
    return text[:text.rfind('}')] + GATE + '}\n'


@pytest.fixture
def sites(tmp_path):
    folder = tmp_path / 'sites-enabled'
    folder.mkdir()
    (folder / (HOST + '.conf')).write_text(gated(PLAIN))
    (folder / 'webmail.example.com.conf').write_text(gated(PLAIN))
    (folder / 'plain.example.com.conf').write_text(PLAIN)
    return folder


def run(sites, nginx='/usr/bin/true', **kwargs):
    return tool.apply(sites.parent, HOST, nginx=nginx, reload_nginx=False, strict_owner=False, **kwargs)


def read(sites, host):
    return (sites / (host + '.conf')).read_text()


def test_panel_gets_its_block_and_every_old_gate_goes(sites):
    assert run(sites) == {HOST: 'changed', 'webmail.example.com': 'changed'}
    panel = read(sites, HOST)
    assert 'auth_request' not in panel and panel.count(tool.PANEL[0]) == 1
    assert 'error_page 502 504 = /_katman_panel_maintenance.html;' in panel
    assert 'include /etc/nginx/katman-pages/panel.conf;' in panel
    assert read(sites, 'webmail.example.com') == PLAIN
    assert read(sites, 'plain.example.com') == PLAIN
    assert run(sites) == {} and read(sites, HOST) == panel          # idempotent


def test_dry_run_writes_nothing(sites):
    assert HOST in run(sites, dry_run=True)
    assert read(sites, HOST) == gated(PLAIN)


def test_a_rejected_configuration_is_put_back(sites):
    with pytest.raises(tool.VhostError, match='nginx -t'):
        run(sites, nginx='/usr/bin/false')
    assert read(sites, HOST) == gated(PLAIN)
    assert read(sites, 'webmail.example.com') == gated(PLAIN)


def test_a_half_block_is_refused_and_nothing_changes(sites):
    broken = PLAIN + tool.OLD_GATE[0] + '\n'
    (sites / 'webmail.example.com.conf').write_text(broken)
    with pytest.raises(tool.VhostError, match='Unterminated'):
        run(sites)
    assert read(sites, 'webmail.example.com') == broken
    assert read(sites, HOST) == gated(PLAIN)
