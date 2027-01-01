"""Root updates helper: parsers, grouping, posture checks, status/refresh with a fake runner."""
from __future__ import annotations

import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
HELPER = ROOT / 'ops' / 'cloudpanel-updates-helper'


def load_helper():
    loader = importlib.machinery.SourceFileLoader('cloudpanel_updates_helper', str(HELPER))
    spec = importlib.util.spec_from_loader('cloudpanel_updates_helper', loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


H = load_helper()

SIMULATION = """NOTE: This is only a simulation!
      apt-get needs root privileges for real execution.
Reading package lists...
Inst libssl3t64 [3.0.13-0ubuntu3.4] (3.0.13-0ubuntu3.5 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])
Inst nginx [1.26.1-1~noble] (1.26.2-1~noble CloudPanel:noble [amd64]) []
Inst linux-image-6.8.0-152-generic (6.8.0-152.162 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])
Inst php8.3-fpm [8.3.10-1] (8.3.12-1 CloudPanel:noble [amd64])
Conf libssl3t64 (3.0.13-0ubuntu3.5 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])
Conf nginx (1.26.2-1~noble CloudPanel:noble [amd64])
Conf linux-image-6.8.0-152-generic (6.8.0-152.162 Ubuntu:24.04/noble-updates [amd64])
Remv linux-image-6.8.0-100-generic [6.8.0-100.100]
"""

HISTORY = """Start-Date: 2026-10-01  06:00:00
Commandline: apt-get upgrade
Upgrade: curl:amd64 (8.5.0-2ubuntu10.5, 8.5.0-2ubuntu10.6)
End-Date: 2026-10-01  06:00:20

Start-Date: 2026-11-20  06:25:10
Commandline: /usr/bin/unattended-upgrade
Install: linux-image-6.8.0-151-generic:amd64 (6.8.0-151.161, automatic), linux-modules-6.8.0-151-generic:amd64 (6.8.0-151.161, automatic)
Upgrade: libssl3t64:amd64 (3.0.13-0ubuntu3.4, 3.0.13-0ubuntu3.5), openssl:amd64 (3.0.13-0ubuntu3.4, 3.0.13-0ubuntu3.5), nginx:amd64 (1.26.1, 1.26.2)
End-Date: 2026-11-20  06:25:40

Start-Date: 2026-12-01  09:00:00
Commandline: apt-get update
End-Date: 2026-12-01  09:00:05
"""

AUTO = '''APT::Periodic::Update-Package-Lists "0";
APT::Periodic::Unattended-Upgrade "0";
'''

SSHD_T = """port 22
port 2222
permitrootlogin without-password
passwordauthentication no
pubkeyauthentication yes
"""

F2B_STATUS = """Status
|- Number of jail:\t2
`- Jail list:\tsshd, nginx-http-auth
"""

F2B_JAIL = """Status for the jail: sshd
|- Filter
|  |- Currently failed:\t2
|  |- Total failed:\t40
|  `- File list:\t/var/log/auth.log
`- Actions
   |- Currently banned:\t3
   |- Total banned:\t9
   `- Banned IP list:\t1.2.3.4 5.6.7.8 9.9.9.9
"""

NFT_FILTERED = """table inet filter {
\tchain input {
\t\ttype filter hook input priority filter; policy drop;
\t\ttcp dport 22 accept
\t}
}
"""
NFT_DOCKER_ONLY = """table ip nat {
\tchain DOCKER {
\t\ttcp dport 8080 dnat to 172.17.0.2:80
\t}
}
"""


def test_parse_simulation_security_new_and_counts():
    parsed = H.parse_simulation(SIMULATION)
    names = {item['name']: item for item in parsed['upgrades']}
    assert set(names) == {'libssl3t64', 'nginx', 'linux-image-6.8.0-152-generic', 'php8.3-fpm'}
    ssl = names['libssl3t64']
    assert ssl['installed'] == '3.0.13-0ubuntu3.4' and ssl['candidate'] == '3.0.13-0ubuntu3.5'
    assert ssl['security'] is True and 'noble-security' in ssl['origin'] and not ssl['new_install']
    assert names['nginx']['security'] is False and names['nginx']['origin'] == 'CloudPanel:noble'
    kernel = names['linux-image-6.8.0-152-generic']
    assert kernel['installed'] is None and kernel['new_install'] and kernel['security']
    assert parsed['conf'] == 3 and parsed['remv'] == 1
    assert H.parse_simulation('')['upgrades'] == []


def test_group_for_prefixes():
    cases = {'linux-image-6.8.0-152-generic': 'os', 'ubuntu-minimal': 'os', 'cloudpanel': 'cloudpanel',
             'nginx-common': 'web', 'php8.3-fpm': 'php', 'php-common': 'php', 'phpmyadmin': 'other',
             'mariadb-server': 'database', 'postgresql-16': 'database', 'redis-server': 'database',
             'postfix': 'mail', 'dovecot-core': 'mail', 'pdns-server': 'dns', 'docker-ce': 'container',
             'containerd.io': 'container', 'openssh-server': 'security', 'openssl': 'security',
             'libssl3t64': 'security', 'fail2ban': 'security', 'curl': 'other'}
    for name, group in cases.items():
        assert H.group_for(name) == group, name


def test_parse_history_picks_last_change_block():
    info = H.parse_history(HISTORY)
    assert info['start'].startswith('2026-11-20')
    assert info['upgraded'] == 3 and info['installed'] == 2 and info['removed'] == 0
    assert 'unattended-upgrade' in info['command']
    assert H.parse_history_date(info['start']) == '2026-11-20T06:25:10'
    assert H.parse_history('Start-Date: 2026-12-01  09:00:00\nCommandline: apt-get update\n') is None


def test_parse_apt_conf_and_sshd_and_os_release():
    assert H.parse_apt_conf(AUTO) == {'Update-Package-Lists': '0', 'Unattended-Upgrade': '0'}
    assert H.parse_apt_conf('APT::Periodic::Unattended-Upgrade "1";')['Unattended-Upgrade'] == '1'
    ssh = H.parse_sshd_t(SSHD_T)
    assert ssh['passwordauthentication'] == 'no' and ssh['permitrootlogin'] == 'without-password'
    assert ssh['ports'] == ['22', '2222']
    assert H.parse_os_release('PRETTY_NAME="Ubuntu 24.04.5 LTS"\nVERSION_ID="24.04"\n')['PRETTY_NAME'] == 'Ubuntu 24.04.5 LTS'


def test_fail2ban_parsers_reject_odd_jail_names():
    assert H.parse_f2b_jails(F2B_STATUS) == ['sshd', 'nginx-http-auth']
    assert H.parse_f2b_jails('Jail list:\tgood, ba d;rm, $(x)') == ['good']
    assert H.parse_f2b_jail(F2B_JAIL) == {'banned': 3, 'total_banned': 9, 'failed': 2}


def test_kernel_helpers():
    assert H.kernel_key('6.8.0-151-generic') == (6, 8, 0, 151)
    assert H.newest_kernel(['linux-image-6.8.0-100-generic', 'linux-image-6.8.0-151-generic',
                            'linux-image-6.8.0-9-generic', 'linux-image-generic']) == '6.8.0-151-generic'
    assert H.newest_kernel([]) is None


def test_nft_requires_input_filter_not_just_docker_rules():
    assert H.parse_nft(NFT_FILTERED) == {'kind': 'nft', 'active': True, 'input_filter': True}
    docker = H.parse_nft(NFT_DOCKER_ONLY)
    assert docker['active'] is True and docker['input_filter'] is False
    assert H.parse_nft('')['active'] is False


def test_docker_images_skip_dangling_and_bad_lines():
    text = '\n'.join([
        json.dumps({'Repository': 'roundcube/roundcubemail', 'Tag': '1.6', 'CreatedSince': '3 weeks ago',
                    'CreatedAt': '2026-11-20 10:00:00 +0000 UTC', 'Size': '300MB'}),
        json.dumps({'Repository': '<none>', 'Tag': '<none>'}), 'not json', '[1]'])
    images = H.parse_docker_images(text)
    assert [(i['repository'], i['tag'], i['created_since']) for i in images] == [
        ('roundcube/roundcubemail', '1.6', '3 weeks ago')]


def ctx(**over):
    base = {'ssh': {'passwordauthentication': 'no', 'permitrootlogin': 'prohibit-password', 'ports': ['22']},
            'firewall': {'kind': 'nft', 'active': True, 'input_filter': True},
            'fail2ban': {'active': True, 'jails': [{'name': 'sshd', 'banned': 2}], 'banned': 2},
            'apt': {'lists_age_seconds': 3600, 'unattended': {'installed': True, 'enabled': True,
                                                              'update_lists': '1'}},
            'os': {'reboot_required': False, 'kernel_pending': False},
            'upgradable': {'ok': True, 'security': 0}}
    base.update(over)
    return base


def by_id(checks):
    return {check['id']: check for check in checks}


def test_checks_all_ok():
    checks = by_id(H.build_checks(ctx()))
    assert {c['status'] for c in checks.values()} == {'ok'}
    assert 'engellenen IP: 2' in checks['fail2ban']['detail']


def test_checks_flag_problems():
    checks = by_id(H.build_checks(ctx(
        ssh={'passwordauthentication': 'yes', 'permitrootlogin': 'yes', 'ports': ['22']},
        firewall={'kind': 'nft', 'active': True, 'input_filter': False},
        fail2ban={'active': False, 'jails': [], 'banned': 0},
        apt={'lists_age_seconds': 21 * 86400, 'unattended': {'installed': True, 'enabled': False,
                                                              'update_lists': '0'}},
        os={'reboot_required': True, 'reboot_packages': ['linux-image-6.8.0-152-generic']},
        upgradable={'ok': True, 'security': 4})))
    assert checks['ssh_password']['status'] == 'warn'
    assert checks['ssh_root']['status'] == 'bad'
    assert checks['firewall']['status'] == 'warn'
    assert checks['fail2ban']['status'] == 'bad'
    assert checks['auto_updates']['status'] == 'warn'
    assert checks['reboot']['status'] == 'warn'
    assert checks['lists_age']['status'] == 'bad' and '3 hafta' in checks['lists_age']['detail']
    assert checks['security_updates']['status'] == 'bad'


def test_zero_pending_with_stale_lists_is_not_reported_ok():
    checks = by_id(H.build_checks(ctx(apt={'lists_age_seconds': 21 * 86400, 'unattended': {}})))
    assert checks['security_updates']['status'] == 'unknown'
    assert checks['lists_age']['status'] == 'bad'


def test_checks_unknown_when_tools_missing():
    checks = by_id(H.build_checks(ctx(ssh=None, firewall=None, fail2ban=None, upgradable={'ok': False})))
    for ident in ('ssh_password', 'ssh_root', 'firewall', 'fail2ban', 'security_updates'):
        assert checks[ident]['status'] == 'unknown', ident


class FakeRunner:
    def __init__(self, table=None):
        self.table = table or {}
        self.calls = []

    def __call__(self, args, timeout=30):
        self.calls.append(list(args))
        assert isinstance(args, list) and all(isinstance(a, str) for a in args)
        assert args[0].startswith('/')
        for key, value in self.table.items():
            if tuple(args[:len(key)]) == key:
                return value
        return 127, '', 'missing'


DPKG = ('cloudpanel\t2.5.4\tii \nnginx\t1.26.1-1~noble\tii \nphp8.3-fpm\t8.3.10-1\tii \nphp7.4-fpm\t7.4.33-1\tii \n'
        'mariadb-server\t1:11.4.3\tii \nfail2ban\t1.0.2\tii \nunattended-upgrades\t2.9\tii \n'
        'removed-pkg\t1.0\trc \n')


@pytest.fixture
def paths(tmp_path, monkeypatch):
    stamp = tmp_path / 'stamp'
    stamp.write_text('')
    old = 1_700_000_000
    os.utime(stamp, (old, old))
    monkeypatch.setattr(H, 'UPDATE_STAMP', stamp)
    monkeypatch.setattr(H, 'LISTS_DIR', tmp_path / 'lists')
    history = tmp_path / 'history.log'
    history.write_text(HISTORY)
    monkeypatch.setattr(H, 'HISTORY', history)
    auto = tmp_path / '20auto-upgrades'
    auto.write_text(AUTO)
    monkeypatch.setattr(H, 'AUTO_UPGRADES', auto)
    monkeypatch.setattr(H, 'OS_RELEASE', tmp_path / 'os-release')
    (tmp_path / 'os-release').write_text('PRETTY_NAME="Ubuntu 24.04.5 LTS"\n')
    monkeypatch.setattr(H, 'REBOOT_FLAG', tmp_path / 'reboot-required')
    monkeypatch.setattr(H, 'REBOOT_PKGS', tmp_path / 'reboot-required.pkgs')
    monkeypatch.setattr(H, 'PROC_UPTIME', tmp_path / 'uptime')
    (tmp_path / 'uptime').write_text('3600.5 100.0\n')
    monkeypatch.setattr(H, 'LOCK', tmp_path / 'lock')
    monkeypatch.setattr(H, 'DOCKER', str(tmp_path / 'no-docker'))
    return tmp_path


def test_status_assembles_everything_from_fake_runner(paths):
    run = FakeRunner({
        (H.DPKG_QUERY, '-W', '-f', '${Package}\t${Version}\t${db:Status-Abbrev}\n', 'linux-image-[0-9]*'):
            (0, 'linux-image-6.8.0-151-generic\t6.8.0-151.161\tii \n', ''),
        (H.DPKG_QUERY,): (0, DPKG, ''),
        (H.APT_GET, '-s'): (0, SIMULATION, ''),
        (H.APT_CONFIG,): (0, 'APT::Periodic::Update-Package-Lists "0";\nAPT::Periodic::Unattended-Upgrade "0";\n', ''),
        (H.APT_MARK,): (0, 'linux-generic\n', ''),
        (H.SYSTEMCTL, 'is-active', 'unattended-upgrades'): (0, 'active\n', ''),
        (H.SYSTEMCTL, 'is-active', 'fail2ban'): (0, 'active\n', ''),
        (H.F2B, 'status', 'sshd'): (0, F2B_JAIL, ''),
        (H.F2B, 'status', 'nginx-http-auth'): (0, F2B_JAIL, ''),
        (H.F2B,): (0, F2B_STATUS, ''),
        (H.SSHD,): (0, SSHD_T, ''),
        (H.UFW,): (1, '', ''),
        (H.NFT,): (0, NFT_FILTERED, ''),
        (H.CLPCTL,): (0, 'clpctl 6.0.8\n', ''),
    })
    out = H.status(run, now=1_700_000_000 + 21 * 86400)
    json.dumps(out)
    assert out['os']['pretty_name'] == 'Ubuntu 24.04.5 LTS' and out['os']['uptime_seconds'] == 3600
    assert out['os']['kernel_newest'] == '6.8.0-151-generic'
    assert out['apt']['lists_age_seconds'] == 21 * 86400
    assert out['apt']['unattended']['enabled'] is False and out['apt']['unattended']['service_active']
    assert out['apt']['held'] == ['linux-generic']
    assert out['apt']['history']['upgraded'] == 3
    up = out['upgradable']
    assert up['ok'] and up['total'] == 4 and up['security'] == 2
    assert up['items'][0]['security'] is True  # security first
    comps = {c['id']: c for c in out['components']}
    assert comps['nginx']['installed'] == '1.26.1-1~noble' and comps['nginx']['candidate'] == '1.26.2-1~noble'
    assert comps['php8.3']['candidate'] == '8.3.12-1' and comps['php7.4']['candidate'] is None
    assert comps['clpctl']['installed'] == '6.0.8' and comps['cloudpanel']['group'] == 'cloudpanel'
    assert comps['kernel']['candidate'] == '6.8.0-152.162' and comps['kernel']['security'] is True
    assert 'postfix' not in comps and 'removed-pkg' not in comps
    assert out['docker_images'] is None
    assert out['fail2ban']['banned'] == 6
    assert out['ssh']['passwordauthentication'] == 'no'
    checks = by_id(out['checks'])
    assert checks['lists_age']['status'] == 'bad' and checks['security_updates']['status'] == 'bad'
    assert checks['auto_updates']['status'] == 'warn'
    # simulation never takes the apt lock and never installs anything
    sim = next(call for call in run.calls if call[:2] == [H.APT_GET, '-s'])
    assert 'Debug::NoLocking=1' in sim and 'dist-upgrade' in sim
    assert not any(call[0] == H.APT_GET and call[1] in ('upgrade', 'install', 'update') for call in run.calls)


def test_status_survives_missing_tools(paths):
    out = H.status(FakeRunner(), now=1_700_000_100)
    assert out['upgradable']['ok'] is False and out['components'][0]['id'] == 'kernel'
    assert out['ssh'] is None and out['firewall'] is None and out['fail2ban']['active'] is False
    assert by_id(out['checks'])['security_updates']['status'] == 'unknown'
    json.dumps(out)


def test_status_section_failure_is_isolated(paths, monkeypatch):
    def boom(runner=None):
        raise RuntimeError('x')
    monkeypatch.setattr(H, 'docker_section', boom)
    out = H.status(FakeRunner(), now=1_700_000_100)
    assert out['docker_images'] is None and 'docker' in out['errors']
    assert out['checks']


def test_refresh_runs_only_apt_get_update_and_sanitizes(paths):
    secret = 'W: Failed https://user:hunter2@repo.example/x \x1b[31m red'
    run = FakeRunner({(H.APT_GET, 'update', '-q'): (0, 'Err:3 https://a.example noble InRelease\n', secret + '\n')})
    out = H.refresh(run)
    assert run.calls == [[H.APT_GET, 'update', '-q']]
    assert out['ok'] is True and 'hunter2' not in out['stderr_tail'] and '\x1b' not in out['stderr_tail']
    assert 'Err:3' in out['stderr_tail']
    huge = H.refresh(FakeRunner({(H.APT_GET, 'update', '-q'): (0, '', 'x' * 5000)}))
    assert len(huge['stderr_tail']) == 2048
    failed = H.refresh(FakeRunner({(H.APT_GET, 'update', '-q'): (100, '', 'E: boom')}))
    assert failed['ok'] is False and failed['returncode'] == 100 and 'E: boom' in failed['stderr_tail']


def test_refresh_is_single_flight(paths):
    import fcntl
    with open(H.LOCK, 'a') as handle:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        out = H.refresh(FakeRunner())
    assert out['ok'] is False and out['busy'] is True


def test_main_rejects_unknown_verbs_and_extra_args(capsys, monkeypatch):
    for argv in (['h'], ['h', 'upgrade'], ['h', 'status', 'extra'], ['h', 'status; id']):
        assert H.main(argv) == 2
    assert 'unsupported verb' in capsys.readouterr().out
    assert H.VERBS == ('status', 'refresh', 'apply', 'job', 'jobs', 'reboot', 'panel-check')
    assert H.handle('install', FakeRunner()) == {'ok': False, 'error': 'unsupported verb'}


def test_helper_source_has_no_shell_and_no_upgrade_command():
    text = HELPER.read_text()
    assert 'shell=True' not in text and 'os.system' not in text
    # the helper never runs apt itself: the detached runner does
    for forbidden in ("'upgrade'", "'install'", "'-y'", "'--yes'", 'APT_GET, \'install'):
        assert forbidden not in text


# ------------------------------------------------------------- update jobs

import time as _time  # noqa: E402

JOB_ID = '20261212T101500Z-abc123'
OTHER_ID = '20261212T111500Z-def456'


@pytest.fixture
def jobs(tmp_path, monkeypatch):
    monkeypatch.setattr(H, 'STATE_DIR', tmp_path / 'state')
    monkeypatch.setattr(H, 'JOBS_DIR', tmp_path / 'state' / 'jobs')
    monkeypatch.setattr(H, 'LOG_DIR', tmp_path / 'log')
    monkeypatch.setattr(H, 'RUN_LOCK', tmp_path / 'update.lock')
    monkeypatch.setattr(H, 'APPLY_LOCK', tmp_path / 'apply.lock')
    monkeypatch.setattr(H, 'SHUTDOWN_SCHEDULED', tmp_path / 'scheduled')
    (tmp_path / 'log').mkdir()
    return tmp_path


def put_job(job_id, state='ok', started='2026-12-12T10:15:00Z', **extra):
    job = {'id': job_id, 'action': 'os', 'state': state, 'steps': [], 'started': started,
           'finished': None, 'exit_code': None, 'summary': {}}
    job.update(extra)
    H.write_job(job)
    return job


def hold_run_lock():
    import fcntl
    handle = open(H.RUN_LOCK, 'a')
    fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    return handle


def test_apply_rejects_everything_but_the_three_fixed_actions(jobs):
    run = FakeRunner()
    for bad in (None, '', 'os; id', 'OS', 'dist-upgrade', 'reboot', ['os'], 5, '../os'):
        assert H.apply(bad, run) == {'ok': False, 'error': 'bad_action'}
    assert run.calls == [] and list(H.JOBS_DIR.glob('*')) == [] if H.JOBS_DIR.exists() else True


@pytest.mark.parametrize('action', ['os', 'security', 'cloudpanel'])
def test_apply_starts_a_detached_transient_unit_and_returns_at_once(jobs, action):
    run = FakeRunner({(H.SYSTEMD_RUN,): (0, '', '')})
    out = H.apply(action, run, now=1_800_000_000)
    assert out['ok'] is True and H.JOB_ID_RE.match(out['job_id']) and out['action'] == action
    argv = run.calls[0]
    assert argv[0] == H.SYSTEMD_RUN
    assert '--unit=katman-update-' + out['job_id'] == argv[1]
    assert '--collect' in argv and '--property=TimeoutStartSec=3h' in argv
    assert argv[-3:] == [H.RUNNER, action, out['job_id']]
    assert H.RUNNER == '/usr/local/sbin/cloudpanel-update-runner'
    stored = H.read_job(out['job_id'])
    assert stored['state'] == 'running' and stored['queued'] is True and stored['action'] == action
    assert oct((H.JOBS_DIR / (out['job_id'] + '.json')).stat().st_mode & 0o777) == '0o640'


def test_apply_is_refused_while_a_runner_holds_the_lock(jobs):
    put_job(JOB_ID, 'running')
    lock = hold_run_lock()
    run = FakeRunner({(H.SYSTEMD_RUN,): (0, '', '')})
    out = H.apply('os', run)
    lock.close()
    assert out == {'ok': False, 'error': 'busy', 'job_id': JOB_ID} and run.calls == []


def test_apply_is_refused_during_the_start_window_but_not_for_a_stale_job(jobs):
    now = 1_800_000_000
    put_job(JOB_ID, 'running', started=H.iso(now - 10))
    assert H.apply('os', FakeRunner(), now=now)['error'] == 'busy'
    put_job(JOB_ID, 'running', started=H.iso(now - 600))  # runner died: no lock, old
    run = FakeRunner({(H.SYSTEMD_RUN,): (0, '', '')})
    assert H.apply('os', run, now=now)['ok'] is True


def test_apply_spawn_failure_marks_the_job_failed(jobs):
    run = FakeRunner({(H.SYSTEMD_RUN,): (1, '', 'Failed to connect https://u:pw@x/')})
    out = H.apply('security', run, now=1_800_000_000)
    assert out['ok'] is False and out['error'] == 'spawn_failed' and 'pw' not in out['detail']
    ids = H.job_ids()
    assert H.read_job(ids[-1])['state'] == 'failed'
    assert H.running_job_id(now=1_800_000_000) is None


def test_job_id_regex_and_lookup(jobs):
    for bad in ('../../etc/passwd', 'x', JOB_ID + '\n', JOB_ID.upper(), 5, '20261212T101500Z-abc12'):
        assert H.job_verb(bad) == {'ok': False, 'error': 'bad_job_id'}
    assert H.job_verb(JOB_ID)['error'] == 'not_found'
    assert H.job_verb() == {'ok': True, 'job': None, 'log': '', 'running': False, 'reboot_scheduled': None}


def test_job_returns_state_and_a_sanitised_log_tail(jobs):
    put_job(JOB_ID, 'ok', exit_code=0)
    put_job(OTHER_ID, 'ok', exit_code=0, summary={'upgraded_count': 3})
    lines = ['line %d' % n for n in range(300)]
    lines.append('\x1b[31mred\x1b[0m https://user:hunter2@repo.example/x progress\r50%\rdone \x07\x00')
    (H.LOG_DIR / (OTHER_ID + '.log')).write_text('\n'.join(lines))
    latest = H.job_verb()
    assert latest['job']['id'] == OTHER_ID and latest['job']['summary'] == {'upgraded_count': 3}
    log = latest['log']
    assert '\x1b' not in log and '\x00' not in log and '\x07' not in log and 'hunter2' not in log
    assert 'red https://***@repo.example/x progress\n50%\ndone' in log
    assert len(log.splitlines()) <= H.LOG_LINES and 'line 0\n' not in log
    assert H.job_verb(JOB_ID)['job']['id'] == JOB_ID
    (H.LOG_DIR / (JOB_ID + '.log')).write_text('x' * 400_000)
    assert len(H.job_verb(JOB_ID)['log']) <= H.LOG_CAP


def test_sanitize_log_caps_bytes_and_lines():
    out = H.sanitize_log('a' * 200_000)
    assert len(out) == H.LOG_CAP
    assert H.sanitize_log('\n'.join(str(n) for n in range(1000))).count('\n') == H.LOG_LINES - 1


def test_stale_running_job_is_reported_failed_and_stored(jobs):
    put_job(JOB_ID, 'running', started='2026-12-12T10:00:00Z',
            steps=[{'id': 'action', 'name': 'x', 'state': 'running', 'detail': ''}])
    out = H.job_verb(JOB_ID, now=1_800_000_000)
    assert out['job']['state'] == 'failed' and out['job']['interrupted'] is True
    assert out['job']['steps'][0]['state'] == 'failed' and out['running'] is False
    assert H.read_job(JOB_ID)['state'] == 'failed'


def test_running_job_with_live_runner_stays_running(jobs):
    put_job(JOB_ID, 'running', started='2026-12-12T10:00:00Z')
    lock = hold_run_lock()
    out = H.job_verb(JOB_ID, now=1_800_000_000)
    lock.close()
    assert out['job']['state'] == 'running' and out['running'] is True


def test_jobs_lists_the_last_ten_newest_first(jobs):
    for n in range(12):
        put_job('202612%02dT101500Z-abc12%d' % (n + 1, n % 10), 'ok', exit_code=0)
    listing = H.jobs_verb()['jobs']
    assert len(listing) == 10 and listing[0]['id'] > listing[-1]['id']
    assert set(listing[0]) == {'id', 'action', 'state', 'started', 'finished', 'exit_code'}


def test_reboot_schedules_one_minute_and_cancel_uses_shutdown_c(jobs):
    run = FakeRunner({(H.SHUTDOWN,): (0, '', '')})
    out = H.reboot(False, run, now=1_800_000_000)
    assert out == {'ok': True, 'seconds': 60, 'scheduled_at': H.iso(1_800_000_060)}
    assert run.calls == [[H.SHUTDOWN, '-r', '+1', 'Reboot requested from the Codebool panel']]
    run2 = FakeRunner({(H.SHUTDOWN,): (0, '', '')})
    assert H.reboot(True, run2)['cancelled'] is True and run2.calls == [[H.SHUTDOWN, '-c']]


def test_reboot_is_refused_while_an_update_runs(jobs):
    put_job(JOB_ID, 'running')
    lock = hold_run_lock()
    run = FakeRunner({(H.SHUTDOWN,): (0, '', '')})
    out = H.reboot(False, run)
    lock.close()
    assert out == {'ok': False, 'error': 'busy', 'job_id': JOB_ID} and run.calls == []
    # cancelling is always allowed
    assert H.reboot(True, FakeRunner({(H.SHUTDOWN,): (0, '', '')}))['ok'] is True


def test_scheduled_reboot_is_read_from_the_systemd_marker(jobs):
    assert H.scheduled_reboot() is None
    H.SHUTDOWN_SCHEDULED.write_text('USEC=1800000060000000\nWARN_WALL=1\nMODE=reboot\n')
    assert H.scheduled_reboot() == H.iso(1_800_000_060)
    H.SHUTDOWN_SCHEDULED.write_text('USEC=1800000060000000\nMODE=poweroff\n')
    assert H.scheduled_reboot() is None


def test_handle_routes_verbs_and_ignores_everything_but_the_known_fields(jobs, monkeypatch):
    seen = []
    monkeypatch.setattr(H, 'apply', lambda action, runner=None: seen.append(('apply', action)) or {'ok': True})
    monkeypatch.setattr(H, 'job_verb', lambda job_id=None: seen.append(('job', job_id)) or {'ok': True})
    monkeypatch.setattr(H, 'reboot', lambda cancel=False, runner=None: seen.append(('reboot', cancel)) or {'ok': True})
    H.handle('apply', FakeRunner(), {'action': 'os', 'cmd': 'rm -rf /', 'packages': ['x']})
    H.handle('job', FakeRunner(), {'id': JOB_ID, 'path': '/etc'})
    H.handle('reboot', FakeRunner(), {'cancel': 'true'})   # only a real boolean counts
    H.handle('reboot', FakeRunner(), {'cancel': True})
    assert seen == [('apply', 'os'), ('job', JOB_ID), ('reboot', False), ('reboot', True)]


def test_main_reads_json_payload_and_rejects_garbage(jobs, capsys, monkeypatch):
    import io
    monkeypatch.setattr('sys.stdin', io.StringIO('not json'))
    assert H.main(['h', 'apply']) == 2
    assert 'bad_request' in capsys.readouterr().out
    monkeypatch.setattr('sys.stdin', io.StringIO('{"action": "bogus"}'))
    assert H.main(['h', 'apply']) == 0
    assert json.loads(capsys.readouterr().out) == {'ok': False, 'error': 'bad_action'}


def test_helper_and_runner_agree_on_ids_actions_and_paths():
    import importlib.machinery as m
    import importlib.util as u
    loader = m.SourceFileLoader('cloudpanel_update_runner', str(ROOT / 'ops' / 'cloudpanel-update-runner'))
    spec = u.spec_from_loader('cloudpanel_update_runner', loader)
    runner = u.module_from_spec(spec)
    loader.exec_module(runner)
    assert runner.ACTIONS == H.ACTIONS
    assert runner.JOB_ID_RE.pattern == H.JOB_ID_RE.pattern
    assert (runner.JOBS_DIR, runner.LOG_DIR, runner.LOCK_PATH) == (H.JOBS_DIR, H.LOG_DIR, H.RUN_LOCK)
    assert str(runner.LOCK_PATH) == '/run/cloudpanel-update.lock'
