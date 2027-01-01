"""Old PHP-FPM versions are parked until a site (or an admin) needs them."""
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / 'ops' / 'cloudpanel-php-versions'
HELPER = ROOT / 'services' / 'control-api' / 'php_hardening_helper.py'
SITE_HELPER = ROOT / 'services' / 'control-api' / 'site_helper.py'
SHOT = ROOT / 'ops' / 'cloudpanel-shot.py'
DEPLOY = ROOT / 'ops' / 'deploy-control-api.sh'

FAKE_SYSTEMCTL = r'''#!/usr/bin/env python3
import json, sys, os
path = STATE
state = json.load(open(path))
args = sys.argv[1:]
open(LOG, 'a').write(' '.join(args) + '\n')
verb, unit = args[0], args[-1]
item = state.setdefault(unit, {'active': False, 'enabled': False})
if verb == 'is-active':
    print('active' if item['active'] else 'inactive'); sys.exit(0 if item['active'] else 3)
if verb == 'is-enabled':
    print('enabled' if item['enabled'] else 'disabled'); sys.exit(0 if item['enabled'] else 1)
if verb == 'enable':
    item['enabled'] = True; item['active'] = item['active'] or '--now' in args
if verb == 'disable':
    item['enabled'] = False; item['active'] = item['active'] and '--now' not in args
json.dump(state, open(path, 'w'))
'''


def setup(tmp_path, versions, sites=(), running=None):
    php = tmp_path / 'php'
    sbin = tmp_path / 'sbin'
    sbin.mkdir()
    for version in versions:
        (php / version / 'fpm' / 'sites').mkdir(parents=True)
        (sbin / ('php-fpm' + version)).write_text('')
    for version in sites:
        (php / version / 'fpm' / 'sites' / 'abc.conf').write_text('[x]\n')
    running = versions if running is None else running
    state = {'php%s-fpm.service' % v: {'active': True, 'enabled': True} for v in running}
    (tmp_path / 'state.json').write_text(json.dumps(state))
    fake = tmp_path / 'systemctl'
    # the tool runs systemctl with a scrubbed environment, so paths are baked in
    fake.write_text(FAKE_SYSTEMCTL.replace('path = STATE', 'path = %r' % str(tmp_path / 'state.json'))
                    .replace('open(LOG,', 'open(%r,' % str(tmp_path / 'log')))
    fake.chmod(0o755)
    env = dict(os.environ, KATMAN_PHP_ROOT=str(php), KATMAN_PHP_SBIN=str(sbin),
               KATMAN_PHP_KEEP=str(tmp_path / 'keep'), KATMAN_SYSTEMCTL=str(fake))
    return env


def run(env, *args):
    out = subprocess.run([sys.executable, str(TOOL), *args], env=env,
                         capture_output=True, text=True, check=False)
    return out.returncode, json.loads(out.stdout or 'null')


def states(tmp_path):
    return json.loads((tmp_path / 'state.json').read_text())


def test_reconcile_parks_unused_old_versions_only(tmp_path):
    env = setup(tmp_path, ['7.1', '7.4', '8.0', '8.3'], sites=['7.4', '8.3'])
    code, report = run(env, 'reconcile')
    assert code == 0
    assert report['changed'] == [{'version': '7.1', 'action': 'parked'}]
    st = states(tmp_path)
    assert st['php7.1-fpm.service'] == {'active': False, 'enabled': False}
    assert st['php7.4-fpm.service']['active']          # a site uses it
    assert st['php8.0-fpm.service']['active']          # >= 8.0 is never touched
    rows = {row['version']: row for row in report['versions']}
    assert rows['8.0']['managed'] is False and rows['7.1']['wanted'] is False
    # idempotent: a converged host changes nothing
    assert run(env, 'reconcile')[1]['changed'] == []


def test_site_on_old_version_brings_it_back(tmp_path):
    env = setup(tmp_path, ['7.3', '8.3'], running=['8.3'])
    assert run(env, 'reconcile')[1]['changed'] == []
    (tmp_path / 'php' / '7.3' / 'fpm' / 'sites' / 's.conf').write_text('[s]\n')
    assert run(env, 'reconcile')[1]['changed'] == [{'version': '7.3', 'action': 'started'}]
    assert states(tmp_path)['php7.3-fpm.service'] == {'active': True, 'enabled': True}


def test_enable_keeps_a_version_on_and_disable_parks_it(tmp_path):
    env = setup(tmp_path, ['7.2', '8.3'], running=['8.3'])
    code, report = run(env, 'enable', '7.2')
    assert code == 0 and report['changed'] == [{'version': '7.2', 'action': 'started'}]
    assert (tmp_path / 'keep').read_text() == '7.2\n'
    assert run(env, 'reconcile')[1]['changed'] == []
    code, report = run(env, 'disable', '7.2')
    assert report['changed'] == [{'version': '7.2', 'action': 'parked'}]


def test_ensure_starts_for_provisioning_and_rejects_unknown(tmp_path):
    env = setup(tmp_path, ['7.4', '8.3'], running=['8.3'])
    assert run(env, 'ensure', '7.4')[1]['action'] == 'started'
    assert run(env, 'ensure', '7.4')[1]['action'] == 'none'
    code, report = run(env, 'ensure', '5.6')
    assert code == 1 and report['status'] == 'failed'
    code, report = run(env, 'ensure', '7.4; rm -rf /')
    assert code == 1


def test_shared_reloads_skip_parked_services():
    text = HELPER.read_text()
    # only the two guarded helpers may reload a shared php<v>-fpm service
    assert text.count("'reload', f'php{") == 2
    reload_shared = text.split('def reload_shared(version):', 1)[1].split('\ndef ', 1)[0]
    assert 'if shared_active(version):' in reload_shared
    reload_version = text.split('def reload_version(version):', 1)[1].split('\ndef ', 1)[0]
    assert reload_version.lstrip().startswith('if not shared_active(version):')
    assert 'park_unused_versions()' in text.split('def switch_version(', 1)[1]


def test_provisioning_starts_the_version_before_clpctl():
    text = SITE_HELPER.read_text()
    block = text.split("STAGE='cloudpanel'", 1)[1].split('command(args)', 1)[0]
    assert 'ensure_php_version(php_version)' in block


def test_chromium_companions_only_run_during_a_shot():
    text = SHOT.read_text()
    assert "'enable-linger'" not in text
    assert "'disable-linger'" in text
    assert "['/usr/bin/snap', 'stop', '--disable', 'cups']" in text
    assert "'reset-failed', 'snap.cups.cupsd.service'" in text
    main = text.split('def main(argv):', 1)[1]
    assert main.count('with shot_session():') == 2
    session = text.split('def shot_session():', 1)[1].split('\ndef ', 1)[0]
    assert 'finally:' in session and "'stop'" in session


def test_deploy_installs_and_runs_parking():
    text = DEPLOY.read_text()
    assert "'ops/cloudpanel-php-versions|/usr/local/sbin/cloudpanel-php-versions'" in text
    verify = text.index('\nverify_installed_files\n')
    assert text.index('install -o root -g root -m 755 ops/cloudpanel-php-versions') < verify
    assert '/usr/local/sbin/cloudpanel-php-versions reconcile' in text
    assert 'systemctl enable --now cloudpanel-php-versions.timer' in text
