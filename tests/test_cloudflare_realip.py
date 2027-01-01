"""cloudpanel-cloudflare-ips: nginx trusts CF-Connecting-IP only from Cloudflare."""
import importlib.machinery
import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[1]
loader = importlib.machinery.SourceFileLoader('cfips', str(ROOT / 'ops' / 'cloudpanel-cloudflare-ips'))
spec = importlib.util.spec_from_loader('cfips', loader)
cf = importlib.util.module_from_spec(spec)
loader.exec_module(cf)

BUNDLED = (ROOT / 'ops' / 'security' / 'cloudflare-ips.txt').read_text()


def test_bundled_list_is_valid_and_complete():
    nets = cf.parse(BUNDLED)
    assert cf.valid(nets)
    assert any(str(n) == '104.16.0.0/13' for n in nets)


@pytest.mark.parametrize('bad', ['10.0.0.0/8', '127.0.0.1/32', '0.0.0.0/0', 'not-an-ip',
                                 '1.2.3.4/16'])
def test_junk_or_dangerous_ranges_are_refused(bad):
    with pytest.raises(ValueError):
        cf.parse(bad)


def test_short_list_is_not_valid():
    assert not cf.valid(cf.parse('173.245.48.0/20\n2400:cb00::/32'))


def test_render_trusts_the_header_only_with_ranges():
    text = cf.render(cf.parse(BUNDLED))
    assert 'real_ip_header CF-Connecting-IP;' in text
    assert text.count('set_real_ip_from ') == len(cf.parse(BUNDLED))


def test_apply_restores_previous_file_when_nginx_rejects(tmp_path):
    target = tmp_path / 'cf.conf'
    target.write_text('old\n')
    with pytest.raises(SystemExit):
        cf.apply('new\n', target=str(target), nginx='/usr/bin/false', reload=False)
    assert target.read_text() == 'old\n'
    assert cf.apply('new\n', target=str(target), nginx='/usr/bin/true', reload=False) is True
    assert target.read_text() == 'new\n'
    assert cf.apply('new\n', target=str(target), nginx='/usr/bin/true', reload=False) is False


def test_deploy_installs_helper_include_and_timer():
    deploy = (ROOT / 'ops' / 'deploy-control-api.sh').read_text()
    assert 'cloudpanel-cloudflare-ips update' in deploy
    assert 'include /etc/nginx/cloudflare-realip.conf;' in deploy
    assert 'systemctl enable --now cloudpanel-cloudflare-ips.timer' in deploy
