"""Detached update runner: state file, lock, step logic and pure parsers (with a fake shell)."""
from __future__ import annotations

import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
RUNNER = ROOT / 'ops' / 'cloudpanel-update-runner'


def load_runner():
    loader = importlib.machinery.SourceFileLoader('cloudpanel_update_runner', str(RUNNER))
    spec = importlib.util.spec_from_loader('cloudpanel_update_runner', loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


R = load_runner()
JOB_ID = '20261212T101500Z-abc123'

SIM = """Inst libssl3t64 [3.0.13-0ubuntu3.4] (3.0.13-0ubuntu3.5 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])
Inst nginx [1.30.6-1~noble] (1.30.9-1~noble CloudPanel:noble [amd64]) []
Inst linux-image-6.8.0-152-generic (6.8.0-152.162 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])
Inst openssl [3.0.13-0ubuntu3.4] (3.0.13-0ubuntu3.5 Ubuntu:24.04/noble-security [amd64])
Inst weird$name [1] (2 Ubuntu:24.04/noble-security [amd64])
Conf libssl3t64 (3.0.13-0ubuntu3.5 Ubuntu:24.04/noble-security [amd64])
"""


# ------------------------------------------------------------------ parsers

def test_parse_nginx_version():
    assert R.parse_nginx_version('nginx version: nginx/1.30.9\n') == '1.30.9'
    assert R.parse_nginx_version('nginx version: nginx/1.30.9 (Ubuntu)') == '1.30.9'
    assert R.parse_nginx_version('') is None and R.parse_nginx_version('command not found') is None


def test_parse_site_hosts_takes_the_primary_name_of_each_directive():
    text = """
server {
  listen 80;
  server_name example.com www.example.com;
  return 301 https://example.com$request_uri;
}
server {
  listen 443 ssl;
  server_name example.com;
}
server {
  server_name _;
}
server {
  server_name *.wild.example.org;
}
server {
  server_name 10.1.2.3;
}
server {
  server_name Shop.Example.NET alias.example.net;
  fastcgi_pass 127.0.0.1:18001;
}
server {
  server_name localhost;
}
# server_name commented.example.com;
"""
    assert R.parse_site_hosts(text) == ['example.com', 'shop.example.net']
    assert R.parse_site_hosts('') == []


def test_site_hosts_reads_sites_enabled(tmp_path, monkeypatch):
    (tmp_path / 'a.example.com.conf').write_text('server {\n  server_name a.example.com;\n}\n')
    (tmp_path / 'b.example.com.conf').write_text('server {\n  server_name b.example.com;\n}\nserver {\n  server_name a.example.com;\n}\n')
    (tmp_path / 'notes.txt').write_text('server {\n  server_name ignored.example.com;\n}\n')
    monkeypatch.setattr(R, 'SITES_ENABLED', tmp_path)
    assert R.site_hosts() == ['a.example.com', 'b.example.com']
    monkeypatch.setattr(R, 'SITES_ENABLED', tmp_path / 'missing')
    assert R.site_hosts() == []


def test_security_upgrades_only_installed_security_packages_with_safe_names():
    assert R.parse_security_upgrades(SIM) == ['libssl3t64', 'openssl']  # no nginx (CloudPanel), no new install, no bad name


def test_count_upgraded_compares_installed_versions():
    before = {'a': '1', 'b': '1', 'c': '1'}
    after = {'a': '2', 'b': '1', 'c': '1', 'new': '1'}
    assert R.count_upgraded(before, after) == 1
    assert R.parse_dpkg_versions('a 1.0\nb 2:3\n\nbad\n') == {'a': '1.0', 'b': '2:3'}


GOOD = ('[GNUPG:] NEWSIG\n[GNUPG:] GOODSIG A0EA981B66B0D967 Konstantin Pavlov\n'
        '[GNUPG:] VALIDSIG D7CBD7C1A25E5D31EB5D28BCEC67AEFF1281B785 2026-11-01 1 0 4 0 1 10 00 '
        '13C82A63B603576156E30A4EA0EA981B66B0D967\n[GNUPG:] TRUST_UNDEFINED 0 pgp\n')


def test_gpg_status_requires_good_signature_from_a_pinned_primary_key():
    assert R.parse_gpg_status(GOOD) is True
    assert R.parse_gpg_status(GOOD.replace('13C82A63B603576156E30A4EA0EA981B66B0D967\n',
                                           'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n')) is False
    assert R.parse_gpg_status(GOOD.replace('GOODSIG', 'BADSIG')) is False
    assert R.parse_gpg_status(GOOD + '[GNUPG:] EXPKEYSIG X Y\n') is False
    assert R.parse_gpg_status('[GNUPG:] ERRSIG 1 2 3 4 5 9 x\n[GNUPG:] NO_PUBKEY A0EA981B66B0D967\n') is False
    assert R.parse_gpg_status('') is False
    # a VALIDSIG without GOODSIG is not enough
    assert R.parse_gpg_status(GOOD.replace('[GNUPG:] GOODSIG A0EA981B66B0D967 Konstantin Pavlov\n', '')) is False


def test_pinned_fingerprints_match_the_shipped_key_file():
    assert R.NGINX_KEY_FPRS == ('13C82A63B603576156E30A4EA0EA981B66B0D967',
                                'D6786CE303D9A9022998DC6CC8464D549AF75C0A',
                                '43387825DDB1BB97EC36BA5D007C8D7C15D87369')
    keys = (ROOT / 'ops' / 'waf' / 'nginx-signing-keys.asc').read_text()
    assert keys.count('BEGIN PGP PUBLIC KEY BLOCK') == 3
    for fpr in R.NGINX_KEY_FPRS:
        assert fpr in keys  # listed in the header comment


def test_failed_units_php_units_and_regressions():
    text = '  cloudpanel-foo.service loaded failed failed Foo\n● bar.timer loaded failed failed Bar\nrandom words\n'
    assert R.parse_failed_units(text) == ['cloudpanel-foo.service', 'bar.timer']
    units = 'php8.3-fpm.service enabled enabled\nphp7.4-fpm.service enabled enabled\nphp8.3-fpm@x.service x\n'
    assert R.parse_php_units(units) == ['php7.4-fpm', 'php8.3-fpm']
    assert R.regressions({'a.com': 200, 'b.com': 200, 'c.com': 500, 'd.com': 0, 'e.com': 301},
                         {'a.com': 200, 'b.com': 502, 'c.com': 500, 'd.com': 0, 'e.com': 0}) == ['b.com', 'e.com']


# ---------------------------------------------------------- state / lock

def make_job(tmp_path, action='os'):
    jobs, logs = tmp_path / 'jobs', tmp_path / 'logs'
    jobs.mkdir(exist_ok=True)
    logs.mkdir(exist_ok=True)
    return R.Job(JOB_ID, action, jobs, logs)


def test_job_state_is_written_atomically_after_every_step(tmp_path):
    job = make_job(tmp_path)
    job.save()
    path = job.path
    state = json.loads(path.read_text())
    assert state['state'] == 'running' and [s['id'] for s in state['steps']] == [s for s, _ in R.STEP_DEFS]
    assert {s['state'] for s in state['steps']} == {'pending'}
    job.begin('preflight')
    mid = json.loads(path.read_text())
    assert mid['steps'][0]['state'] == 'running' and mid['steps'][0]['started']
    job.end('preflight', 'ok', 'tamam')
    job.finish('ok', 0)
    done = json.loads(path.read_text())
    assert done['state'] == 'ok' and done['exit_code'] == 0 and done['finished']
    assert done['steps'][0]['detail'] == 'tamam' and done['steps'][0]['finished']
    assert list(path.parent.glob('*.tmp')) == []
    assert oct(path.stat().st_mode & 0o777) == '0o640'
    log = job.log_path.read_text()
    assert '== step preflight: Ön kontrol' in log and '== job ' + JOB_ID + ' ok' in log
    assert oct(job.log_path.stat().st_mode & 0o777) == '0o640'


def test_job_keeps_the_queued_start_time_written_by_the_helper(tmp_path):
    jobs = tmp_path / 'jobs'
    jobs.mkdir()
    (jobs / (JOB_ID + '.json')).write_text(json.dumps({'id': JOB_ID, 'started': '2026-12-12T10:15:00Z'}))
    job = R.Job(JOB_ID, 'security', jobs, tmp_path)
    assert job.data['started'] == '2026-12-12T10:15:00Z'
    assert job.data['steps'][3]['name'] == 'Güvenlik güncellemeleri'


def test_only_one_runner_holds_the_lock(tmp_path):
    first = R.acquire_lock(tmp_path / 'lock')
    assert first is not None
    assert R.acquire_lock(tmp_path / 'lock') is None
    first.close()
    again = R.acquire_lock(tmp_path / 'lock')
    assert again is not None
    again.close()


def test_main_validates_arguments_and_reports_a_busy_lock(tmp_path, monkeypatch, capsys):
    for argv in (['r'], ['r', 'os'], ['r', 'os', 'nope'], ['r', 'reboot', JOB_ID], ['r', 'os; id', JOB_ID],
                 ['r', 'os', JOB_ID + '\n'], ['r', 'os', JOB_ID, 'extra']):
        assert R.main(argv) == 2
    monkeypatch.setattr(R, 'STATE_DIR', tmp_path)
    monkeypatch.setattr(R, 'JOBS_DIR', tmp_path / 'jobs')
    monkeypatch.setattr(R, 'LOG_DIR', tmp_path / 'logs')
    monkeypatch.setattr(R, 'LOCK_PATH', tmp_path / 'lock')
    monkeypatch.setattr(os, 'geteuid', lambda: 0)
    held = R.acquire_lock(tmp_path / 'lock')
    assert R.main(['r', 'os', JOB_ID]) == 3
    state = json.loads((tmp_path / 'jobs' / (JOB_ID + '.json')).read_text())
    assert state['state'] == 'failed' and state['exit_code'] == 3
    held.close()


def test_prune_keeps_only_the_newest_jobs(tmp_path):
    jobs, logs = tmp_path / 'jobs', tmp_path / 'logs'
    jobs.mkdir()
    logs.mkdir()
    ids = ['202612%02dT101500Z-abcde%d' % (n, n % 10) for n in range(1, 11)]
    for job_id in ids:
        (jobs / (job_id + '.json')).write_text('{}')
        (logs / (job_id + '.log')).write_text('x')
    (jobs / 'keep-me.json').write_text('{}')
    R.prune(jobs, logs, keep=3)
    assert sorted(p.stem for p in jobs.glob('2*.json')) == ids[-3:]
    assert sorted(p.stem for p in logs.glob('*.log')) == ids[-3:]
    assert (jobs / 'keep-me.json').exists()


# ------------------------------------------------------------- fake shell

class FakeShell:
    """argv-prefix table; entries are (rc, out) or callables(argv, env) -> (rc, out)."""

    def __init__(self, log_path, table=None):
        self.log_path = log_path
        self.table = table or {}
        self.calls = []
        self.logs = []

    def write_log(self, text):
        self.logs.append(text)

    def _answer(self, argv, env):
        self.calls.append((list(argv), env))
        best = None
        for key, value in self.table.items():
            if tuple(argv[:len(key)]) == key and (best is None or len(key) > len(best[0])):
                best = (key, value)
        if best is None:
            return 0, ''
        value = best[1]
        return value(argv, env) if callable(value) else value

    def capture(self, argv, timeout=60, env=None):
        return self._answer(argv, env)

    def logged(self, argv, timeout, env=None):
        return self._answer(argv, env)

    def ran(self, *prefix):
        return [c for c, _ in self.calls if tuple(c[:len(prefix)]) == prefix]


@pytest.fixture
def env(tmp_path, monkeypatch):
    backup = tmp_path / 'cloudpanel-backup'
    backup.write_text('#!/bin/sh\n')
    monkeypatch.setattr(R, 'BACKUP', str(backup))
    monkeypatch.setattr(R, 'REBOOT_FLAG', tmp_path / 'reboot-required')
    monkeypatch.setattr(R, 'disk_free', lambda path='/': 20 * 1024 ** 3)
    monkeypatch.setattr(R, 'apt_lock_holders', lambda: [])
    monkeypatch.setattr(R, 'site_hosts', lambda: ['a.example.com', 'b.example.com'])
    monkeypatch.setattr(R.time, 'sleep', lambda s: None)
    return tmp_path


def build(env, table=None, action='os'):
    job = make_job(env, action)
    state = {'nginx': '1.30.9', 'active': {}, 'pkgs': 'nginx 1.30.9\nphp8.3-fpm 8.3.1\nlibssl3t64 3.0.1\n'}
    shell = FakeShell(job.log_path)

    def systemctl(argv, e):
        verb, unit = argv[1], (argv[-1][:-len('.service')] if argv[-1].endswith('.service') else argv[-1])
        enabled = state.get('enabled', {'nginx', 'mariadb', 'cloudpanel-control', 'php8.3-fpm', 'postgresql@16-main'})
        if verb == 'is-enabled':
            return (0, 'enabled\n') if unit in enabled else (1, 'disabled\n')
        if verb == 'is-active':
            return (0, 'active\n') if state['active'].get(unit, True) else (3, 'inactive\n')
        if verb == 'start':
            state['active'][unit] = not state.get('start_fails', set()) & {unit}
            return (0, '') if state['active'][unit] else (1, 'failed')
        if verb == 'list-unit-files':
            return 0, 'php8.3-fpm.service enabled enabled\n'
        if verb == '--failed':
            return 0, ''
        return 0, ''

    shell.table = {
        (R.NGINX, '-v'): lambda a, e: (0, 'nginx version: nginx/' + state['nginx'] + '\n'),
        (R.NGINX, '-t'): (0, 'syntax is ok\n'),
        (R.DPKG, '--audit'): (0, ''),
        (R.DPKG_QUERY,): lambda a, e: (0, state['pkgs']),
        (R.CURL,): (0, '200'),
        (R.SYSTEMCTL,): systemctl,
        (R.BACKUP, 'run'): (0, 'backup ok'),
        (R.APT_GET, 'update'): (0, ''),
    }
    shell.table.update(table or {})
    job.shell = shell
    return R.Updater(job, shell), job, shell, state


def step_states(job):
    return {s['id']: s['state'] for s in job.data['steps']}


# ----------------------------------------------------------------- scenarios

def test_os_update_happy_path_without_nginx_change(env):
    up, job, shell, state = build(env)

    def dist_upgrade(argv, e):
        state['pkgs'] = 'nginx 1.30.9\nphp8.3-fpm 8.3.1\nlibssl3t64 3.0.2\n'
        return 0, ''
    shell.table[(R.APT_GET, '-y', '-q')] = dist_upgrade
    assert up.run() == 0
    assert step_states(job) == {'preflight': 'ok', 'backup': 'ok', 'snapshot': 'ok', 'action': 'ok',
                                'waf': 'skipped', 'nginx': 'ok', 'services': 'ok', 'verify': 'ok'}
    summary = job.data['summary']
    assert summary['upgraded_count'] == 1 and summary['waf_rebuilt'] is False
    assert summary['nginx_before'] == summary['nginx_after'] == '1.30.9'
    assert summary['sites'] == {'a.example.com': 200, 'b.example.com': 200}
    assert summary['services_restarted'] == [] and summary['reboot_required'] is False
    assert job.data['state'] == 'ok' and job.data['exit_code'] == 0
    apt = shell.ran(R.APT_GET, '-y')[0]
    assert apt[-1] == 'dist-upgrade' and 'Dpkg::Options::=--force-confold' in apt and 'Dpkg::Options::=--force-confdef' in apt
    assert shell.ran(R.BACKUP, 'run') and shell.ran(R.WAF_BUILD) == []
    assert shell.ran(R.SYSTEMCTL, 'reload-or-restart', 'nginx')


def test_runner_environment_is_noninteractive():
    assert R.ENV['DEBIAN_FRONTEND'] == 'noninteractive' and R.ENV['NEEDRESTART_MODE'] == 'a'
    assert R.APT_BASE[0] == R.APT_GET and '-y' in R.APT_BASE


def test_backup_failure_stops_before_anything_is_changed(env):
    up, job, shell, _ = build(env, {(R.BACKUP, 'run'): (1, 'disk full')})
    assert up.run() == 1
    states = step_states(job)
    assert states['backup'] == 'failed' and states['preflight'] == 'ok'
    assert all(states[s] == 'skipped' for s in ('snapshot', 'action', 'waf', 'nginx', 'services', 'verify'))
    assert shell.ran(R.APT_GET) == [] and shell.ran(R.SYSTEMCTL) == []
    assert job.data['state'] == 'failed' and job.data['exit_code'] == 1


def test_missing_backup_binary_is_a_failure(env, monkeypatch):
    monkeypatch.setattr(R, 'BACKUP', str(env / 'nope'))
    up, job, shell, _ = build(env)
    assert up.run() == 1 and step_states(job)['backup'] == 'failed' and shell.ran(R.APT_GET) == []


def test_preflight_checks_disk_locks_and_dpkg_state(env, monkeypatch):
    up, job, shell, _ = build(env)
    monkeypatch.setattr(R, 'disk_free', lambda path='/': 1 * 1024 ** 3)
    assert up.step_preflight()[0] == 'failed' and 'boş alan' in up.step_preflight()[1]
    monkeypatch.setattr(R, 'disk_free', lambda path='/': 2 * 1024 ** 3)
    assert up.step_preflight()[0] == 'ok'
    monkeypatch.setattr(R, 'APT_LOCK_WAIT', 0)
    monkeypatch.setattr(R, 'apt_lock_holders', lambda: ['/var/lib/dpkg/lock-frontend'])
    state, detail = up.step_preflight()
    assert state == 'failed' and 'lock-frontend' in detail
    monkeypatch.setattr(R, 'apt_lock_holders', lambda: [])
    shell.table[(R.DPKG, '--audit')] = (0, 'The following packages are only half configured')
    assert up.step_preflight()[0] == 'ok' and shell.ran(R.DPKG, '--configure', '-a', '--force-confdef', '--force-confold')
    shell.table[(R.DPKG, '--configure')] = (1, '')
    assert up.step_preflight()[0] == 'failed'


def test_security_action_upgrades_only_the_security_packages(env):
    up, job, shell, _ = build(env, action='security')
    shell.table[(R.APT_GET, '-s')] = (0, SIM)
    shell.table[(R.APT_GET, '-y', '-q')] = (0, '')
    assert up.run() == 0
    install = shell.ran(R.APT_GET, '-y', '-q')[0]
    assert install[-4:] == ['install', '--only-upgrade', 'libssl3t64', 'openssl']
    assert 'dist-upgrade' not in install
    assert job.data['steps'][3]['name'] == 'Güvenlik güncellemeleri'


def test_security_action_without_pending_packages_installs_nothing(env):
    up, job, shell, _ = build(env, action='security')
    shell.table[(R.APT_GET, '-s')] = (0, 'Reading package lists...\n')
    state, detail = up.step_action()
    assert state == 'ok' and 'yok' in detail and shell.ran(R.APT_GET, '-y') == []


def test_cloudpanel_action_runs_the_safe_update_wrapper_without_its_own_backup(env):
    up, job, shell, _ = build(env, action='cloudpanel')
    assert up.run() == 0
    assert shell.ran(R.SAFE_UPDATE) == [[R.SAFE_UPDATE, '--yes', '--skip-backup']]
    assert shell.ran(R.BACKUP, 'run')  # the runner's own backup came first
    assert shell.ran(R.APT_GET) == []


def test_failed_action_still_restores_services_and_marks_the_job_failed(env):
    up, job, shell, state = build(env)
    state['active'] = {'cloudpanel-control': False, 'postgresql@16-main': False}   # the incident
    shell.table[(R.APT_GET, '-y', '-q')] = (100, 'E: broken')
    assert up.run() == 1
    states = step_states(job)
    assert states['action'] == 'failed' and states['services'] == 'ok' and states['verify'] == 'ok'
    assert job.data['summary']['services_restarted'] == ['postgresql@16-main', 'cloudpanel-control']
    assert shell.ran(R.DPKG, '--configure', '-a', '--force-confdef', '--force-confold')  # recovery attempt
    started = [c[-1] for c in shell.ran(R.SYSTEMCTL, 'start')]
    assert started == ['postgresql@16-main', 'cloudpanel-control']   # database before the panel


def test_services_restore_only_starts_enabled_inactive_units(env):
    up, job, shell, state = build(env)
    state['enabled'] = {'nginx', 'mariadb', 'php8.3-fpm', 'redis-server', 'pdns'}
    state['active'] = {'mariadb': False, 'php8.3-fpm': False, 'pdns': True}
    result, detail = up.step_services()
    assert result == 'ok'
    assert job.data['summary']['services_restarted'] == ['mariadb', 'php8.3-fpm']
    started = [c[-1] for c in shell.ran(R.SYSTEMCTL, 'start')]
    assert started == ['mariadb', 'php8.3-fpm']          # disabled units (postfix, docker...) untouched


def test_unit_that_does_not_come_up_fails_the_step(env):
    up, job, shell, state = build(env)
    state['enabled'] = {'nginx', 'mariadb'}
    state['active'] = {'mariadb': False}
    state['start_fails'] = {'mariadb'}
    result, detail = up.step_services()
    assert result == 'failed' and 'mariadb' in detail
    assert job.data['summary']['services_failed'] == ['mariadb'] and job.data['summary']['attention']


def test_service_list_contains_the_platform_services_in_dependency_order(env):
    up, *_ = build(env)
    units = up.service_units()
    for unit in ('cloudpanel-control', 'cloudpanel-metrics', 'nginx', 'mariadb', 'postgresql@16-main', 'redis-server',
                 'php8.3-fpm', 'postfix', 'dovecot', 'pdns', 'docker', 'fail2ban', 'katman-dbadmin'):
        assert unit in units
    assert units.index('postgresql@16-main') < units.index('cloudpanel-control')
    assert units.index('php8.3-fpm') < units.index('nginx')


def test_nginx_version_change_triggers_the_waf_rebuild(env):
    up, job, shell, state = build(env)
    state['nginx'] = '1.30.6'
    up.step_snapshot()
    state['nginx'] = '1.30.9'
    shell.table[(R.WAF_BUILD,)] = (0, 'built ok')
    result, detail = up.step_waf()
    assert result == 'ok' and 'yeniden derlendi' in detail
    assert job.data['summary']['waf_rebuilt'] is True and job.data['summary']['nginx_after'] == '1.30.9'
    assert shell.ran(R.WAF_BUILD) == [[R.WAF_BUILD]]


def test_unchanged_nginx_with_a_clean_config_skips_the_waf_step(env):
    up, job, shell, _ = build(env)
    up.step_snapshot()
    assert up.step_waf()[0] == 'skipped' and shell.ran(R.WAF_BUILD) == []


def test_modsecurity_error_in_nginx_t_triggers_a_rebuild_even_without_a_version_change(env):
    up, job, shell, _ = build(env)
    up.step_snapshot()
    shell.table[(R.NGINX, '-t')] = (1, 'nginx: [emerg] module "/usr/lib/nginx/modules/ngx_http_modsecurity_module.so" version 1030006 instead of 1030009')
    shell.table[(R.WAF_BUILD,)] = (0, 'ModSecurity-nginx 1.0.4 for nginx 1.30.9 is already installed')
    result, detail = up.step_waf()
    assert result == 'ok' and job.data['summary']['waf_rebuilt'] is False and shell.ran(R.WAF_BUILD)


def test_waf_without_a_source_pin_gets_a_verified_pin_passed_through_the_environment(env, monkeypatch):
    up, job, shell, state = build(env)
    state['nginx'] = '1.30.6'
    up.step_snapshot()
    state['nginx'] = '1.31.0'
    calls = []

    def waf(argv, e):
        calls.append(e)
        if e and e.get('NGINX_SHA256'):
            return 0, 'built'
        return 1, 'nginx 1.31.0 has no pinned source checksum. Verify and add:'
    shell.table[(R.WAF_BUILD,)] = waf
    monkeypatch.setattr(R, 'establish_pin', lambda sh, version, **kw: ('ab' * 32, 'GPG imzası doğrulandı'))
    result, _ = up.step_waf()
    assert result == 'ok' and calls[1]['NGINX_SHA256'] == 'ab' * 32 and calls[0] is None
    assert job.data['summary']['pin_established'] == {'version': '1.31.0', 'sha256': 'ab' * 32}
    assert calls[1]['DEBIAN_FRONTEND'] == 'noninteractive'


def test_unverifiable_pin_fails_the_step_and_never_disables_the_waf(env, monkeypatch):
    up, job, shell, state = build(env)
    state['nginx'] = '1.30.6'
    up.step_snapshot()
    state['nginx'] = '1.31.0'
    shell.table[(R.WAF_BUILD,)] = (1, 'nginx 1.31.0 has no pinned source checksum. Verify and add:')
    monkeypatch.setattr(R, 'establish_pin', lambda sh, version, **kw: (None, 'GPG imzası doğrulanamadı'))
    result, detail = up.step_waf()
    assert result == 'failed' and 'elle müdahale' in detail
    assert job.data['summary']['waf_failed'] is True
    assert any('WAF kapatılmadı' in a for a in job.data['summary']['attention'])
    assert len(shell.ran(R.WAF_BUILD)) == 1


def test_failed_waf_still_runs_the_restore_steps_and_fails_the_job(env):
    up, job, shell, state = build(env)
    def upgrade(argv, e):
        state['nginx'] = '1.31.0'
        state['active']['nginx'] = False
        return 0, ''
    shell.table[(R.APT_GET, '-y', '-q')] = upgrade
    shell.table[(R.WAF_BUILD,)] = (1, 'compile error')
    shell.table[(R.NGINX, '-t')] = (1, 'nginx: [emerg] modsecurity module mismatch')
    assert up.run() == 1
    states = step_states(job)
    assert states['waf'] == 'failed' and states['nginx'] == 'failed'
    assert states['services'] in ('ok', 'failed') and states['verify'] != 'pending' and states['verify'] != 'skipped'
    assert shell.ran(R.SYSTEMCTL, 'reload-or-restart') == []        # no reload on an invalid config
    assert job.data['summary']['attention']


def test_verify_reports_sites_that_went_down_after_the_update(env):
    up, job, shell, _ = build(env)
    up.step_snapshot()
    shell.table[(R.CURL,)] = lambda a, e: (0, '502') if 'b.example.com:443:127.0.0.1' in a else (0, '200')
    result, detail = up.step_verify()
    assert result == 'failed' and 'b.example.com' in detail
    assert job.data['summary']['sites'] == {'a.example.com': 200, 'b.example.com': 502}
    assert job.data['summary']['sites_down'] == ['b.example.com']


def test_a_site_that_was_already_down_does_not_fail_the_job(env):
    up, job, shell, _ = build(env)
    shell.table[(R.CURL,)] = lambda a, e: (0, '500') if 'b.example.com:443:127.0.0.1' in a else (0, '200')
    up.step_snapshot()
    assert up.step_verify()[0] == 'ok'


def test_verify_reads_the_reboot_marker_and_failed_units(env):
    up, job, shell, _ = build(env)
    (env / 'reboot-required').write_text('*** System restart required ***')
    shell.table[(R.SYSTEMCTL, '--failed')] = (0, 'foo.service loaded failed failed Foo\n')
    assert up.step_verify()[0] == 'ok'
    assert job.data['summary']['reboot_required'] is True and job.data['summary']['failed_units'] == ['foo.service']


def test_probe_uses_resolve_to_localhost_and_never_a_shell(env):
    up, job, shell, _ = build(env)
    R.probe_sites(shell, ['a.example.com'])
    argv = shell.ran(R.CURL)[0]
    assert argv[0] == R.CURL and '--resolve' in argv and 'a.example.com:443:127.0.0.1' in argv and '-k' not in argv[:0]
    assert '-sk' in argv and argv[-1] == 'https://a.example.com/'


def test_a_step_exception_is_contained_and_later_steps_still_run(env, monkeypatch):
    up, job, shell, _ = build(env)
    monkeypatch.setattr(up, 'step_snapshot', lambda: (_ for _ in ()).throw(RuntimeError('boom')))
    assert up.run() == 1
    states = step_states(job)
    assert states['snapshot'] == 'failed' and states['services'] == 'ok' and states['verify'] == 'ok'
    assert 'RuntimeError' in job.step('snapshot')['detail']


# ------------------------------------------------------------- source rules

def test_runner_source_never_uses_a_shell_or_caller_text():
    text = RUNNER.read_text()
    assert 'shell=True' not in text and 'os.system' not in text
    assert text.startswith('#!/usr/bin/python3 -I')
    assert 'NGINX_SHA256' in text and 'hkps://keyserver.ubuntu.com' in text
    # the WAF is never switched off here
    assert 'modsecurity off' not in text.lower() and 'rm -f /etc/nginx/modules-enabled' not in text


def test_establish_pin_rejects_odd_versions_and_unverified_signatures(tmp_path, monkeypatch):
    shell = FakeShell(tmp_path / 'log')
    assert R.establish_pin(shell, '../../x')[0] is None and shell.calls == []
    work = tmp_path / 'work'
    work.mkdir()
    keys = tmp_path / 'keys.asc'
    keys.write_text('x')

    def fake_logged(argv, timeout, env=None):
        if argv[0] == R.CURL:
            Path(argv[argv.index('-o') + 1]).write_bytes(b'tarball')
        return 0, ''
    shell.logged = fake_logged
    shell.capture = lambda argv, timeout=60, env=None: (1, '[GNUPG:] ERRSIG 1 2 3 4 5 9 x\n[GNUPG:] NO_PUBKEY A0EA981B66B0D967\n')
    sha, detail = R.establish_pin(shell, '1.31.0', workdir=work, keys=keys)
    assert sha is None and 'doğrulanamadı' in detail
    import hashlib
    shell.capture = lambda argv, timeout=60, env=None: (0, GOOD)
    work2 = tmp_path / 'work2'
    work2.mkdir()
    sha, detail = R.establish_pin(shell, '1.31.0', workdir=work2, keys=keys)
    assert sha == hashlib.sha256(b'tarball').hexdigest()
    assert not work2.exists()      # the scratch directory is removed


# ------------------------------------------------ real subprocess plumbing

def test_shell_logged_streams_output_into_the_log_and_enforces_timeouts(tmp_path):
    sh = R.Shell(tmp_path / 'job.log')
    rc, out = sh.logged(['/bin/sh', '-c', 'echo hello; echo oops >&2; exit 3'], 10)
    assert rc == 3 and 'hello' in out and 'oops' in out
    text = (tmp_path / 'job.log').read_text()
    assert '$ /bin/sh -c' in text and '-> exit 3' in text
    assert oct((tmp_path / 'job.log').stat().st_mode & 0o777) == '0o640'
    rc, _ = sh.logged(['/bin/sleep', '30'], 1)
    assert rc == 124 and 'timeout after 1 s' in (tmp_path / 'job.log').read_text()
    assert sh.logged(['/nonexistent/bin'], 5)[0] == 127
    assert sh.capture(['/bin/sh', '-c', 'cat; echo done'], 5) == (0, 'done\n')   # stdin is closed
    assert sh.capture(['/bin/sleep', '30'], 1)[0] == 124
    assert sh.capture(['/nonexistent/bin'], 1)[0] == 127
