"""cloudpanel-host-hardening: reconcile CloudPanel drift and watch clp sudo."""
import importlib.machinery
import importlib.util
from pathlib import Path

ROOT = Path(__file__).parents[1]
loader = importlib.machinery.SourceFileLoader('hh', str(ROOT / 'ops' / 'cloudpanel-host-hardening'))
spec = importlib.util.spec_from_loader('hh', loader)
hh = importlib.util.module_from_spec(spec)
loader.exec_module(hh)

CP_SUDOERS = ('Defaults !mail_badpass\nclp ALL=(ALL) NOPASSWD: ALL\n'
              'ALL ALL=(ALL) NOPASSWD: /usr/bin/clpctlWrapper\n')


def test_wrapper_line_is_removed_and_clp_rule_kept(tmp_path, monkeypatch):
    monkeypatch.setattr(hh, '_visudo_ok', lambda path: True)
    path = tmp_path / 'cloudpanel'
    path.write_text(CP_SUDOERS)
    assert hh.fix_wrapper(path)
    text = path.read_text()
    assert 'clpctlWrapper' not in text and 'clp ALL=(ALL) NOPASSWD: ALL' in text
    assert hh.fix_wrapper(path) is None  # idempotent


def test_sudoers_change_rejected_by_visudo_is_not_installed(tmp_path, monkeypatch):
    monkeypatch.setattr(hh, '_visudo_ok', lambda path: False)
    path = tmp_path / 'cloudpanel'
    path.write_text(CP_SUDOERS)
    try:
        hh.fix_wrapper(path)
    except RuntimeError:
        pass
    assert path.read_text() == CP_SUDOERS
    assert [p.name for p in tmp_path.iterdir()] == ['cloudpanel']


def test_file_manager_pool_runs_as_clp(tmp_path):
    pool = tmp_path / 'fm.conf'
    pool.write_text('[clp-file-manager]\nuser = root\ngroup = clp\nrlimit_core = unlimited\n')
    assert hh.fix_fm_pool(pool, restart=False)
    assert pool.read_text() == '[clp-file-manager]\nuser = clp\ngroup = clp\nrlimit_core = 0\n'
    assert hh.fix_fm_pool(pool, restart=False) is None


def test_realip_trusts_loopback_only(tmp_path):
    conf = tmp_path / 'nginx.conf'
    conf.write_text('    real_ip_recursive on;\n\n    set_real_ip_from 127.0.0.1;\n'
                    '    set_real_ip_from 10.0.0.0/8;\n    set_real_ip_from 172.16.0.0/12;\n'
                    '    set_real_ip_from 192.168.0.0/16;\n')
    assert hh.fix_realip(conf, nginx='/usr/bin/true', reload=False)
    text = conf.read_text()
    assert 'set_real_ip_from 127.0.0.1;\n    set_real_ip_from ::1;' in text
    assert '10.0.0.0/8' not in text and '172.16.0.0/12' not in text and '192.168' not in text
    assert hh.fix_realip(conf, nginx='/usr/bin/true', reload=False) is None


def test_realip_change_reverted_when_nginx_rejects(tmp_path):
    conf = tmp_path / 'nginx.conf'
    original = '    set_real_ip_from 127.0.0.1;\n    set_real_ip_from 10.0.0.0/8;\n'
    conf.write_text(original)
    try:
        hh.fix_realip(conf, nginx='/usr/bin/false', reload=False)
    except RuntimeError:
        pass
    assert conf.read_text() == original


def test_clp_log_scan_reports_only_unexpected_and_resumes(tmp_path):
    log = tmp_path / 'sudo-clp.log'
    log.write_text('Dec 15 01:00:00 : clp : PWD=/home/clp ; USER=root ; COMMAND=/usr/sbin/nginx -t\n'
                   'Dec 15 01:00:01 : clp : PWD=/home/clp ; USER=root ; COMMAND=/usr/bin/bash -c id\n')
    state = {}
    findings = hh.scan_log(state, log=log, now=1000)
    assert [f['command'] for f in findings] == ['/usr/bin/bash -c id']
    # nothing new: the same entry is not counted twice
    assert len(hh.scan_log(state, log=log, now=1001)) == 1
    with open(log, 'a') as handle:
        handle.write('Dec 15 01:00:02 : clp : PWD=/ ; USER=root ; COMMAND=/usr/bin/python3 x.py\n')
    assert len(hh.scan_log(state, log=log, now=1002)) == 2
    # findings expire after a week
    assert hh.scan_log(state, log=log, now=1002 + hh.KEEP_FINDINGS) == []


def test_deploy_runs_hardening_and_enables_timer():
    deploy = (ROOT / 'ops' / 'deploy-control-api.sh').read_text()
    assert '/usr/local/sbin/cloudpanel-host-hardening apply' in deploy
    assert 'systemctl enable --now cloudpanel-host-hardening.timer' in deploy


def test_cloudpanel_site_delete_shapes_are_expected():
    entries = [
        ('t', "/bin/bash -c '/bin/rm -f \\'/etc/php/8.3/fpm/pool.d/a.test.conf\\''"),
        ('t', "/bin/bash -c '/bin/rm -f \\'/etc/cron.d/ksa1\\''"),
        ('t', '/usr/bin/pkill -9 -u ksa667baa63805428c88'),
        ('t', "/bin/bash -c '/bin/rm -f \\'/etc/cron.d/x\\'; curl evil'"),
        ('t', "/bin/bash -c '/bin/rm -rf \\'/etc/nginx\\''"),
        ('t', "/bin/bash -c 'id'"),
    ]
    flagged = [cmd for _, cmd in hh.unexpected(entries)]
    assert flagged == [entries[3][1], entries[4][1], entries[5][1]]


def _fake_root(monkeypatch):
    # Tests run unprivileged: treat "not group/other-writable directory" as root-only
    # and make ownership changes no-ops.
    import stat as _stat
    monkeypatch.setattr(hh, '_root_only', lambda info: _stat.S_ISDIR(info.st_mode)
                        and not info.st_mode & 0o022)
    monkeypatch.setattr(hh.os, 'chown', lambda *a, **k: None)
    monkeypatch.setattr(hh.os, 'fchown', lambda *a, **k: None)


def test_acme_symlink_is_replaced_and_target_untouched(tmp_path, monkeypatch):
    _fake_root(monkeypatch)
    victim = tmp_path / 'victim'
    victim.mkdir()
    (victim / 'important').write_text('x')
    docroot = tmp_path / 'home' / 'ks1' / 'htdocs' / 'a.test'
    (docroot / '.well-known').mkdir(parents=True)
    for d in (tmp_path / 'home' / 'ks1' / 'htdocs', docroot):
        d.chmod(0o755)
    (docroot / '.well-known' / 'acme-challenge').symlink_to(victim)
    note = hh.fix_acme_dirs(tmp_path / 'home')
    challenge = docroot / '.well-known' / 'acme-challenge'
    assert note and 'a.test' in note
    assert challenge.is_dir() and not challenge.is_symlink()
    assert (victim / 'important').exists()


def test_acme_dirs_skip_site_writable_docroots(tmp_path, monkeypatch):
    _fake_root(monkeypatch)
    docroot = tmp_path / 'home' / 'ks2' / 'htdocs' / 'node.test'
    docroot.mkdir(parents=True)
    docroot.chmod(0o775)  # container-site style: not a root-only docroot
    assert hh.fix_acme_dirs(tmp_path / 'home') is None
    assert not (docroot / '.well-known').exists()


def test_letsencrypt_cleanup_shape_is_expected():
    ok = "/bin/bash -c '/bin/rm -rf \\'/home/ks0d30/htdocs/a.acmehost.example/.well-known/acme-challenge/\\''"
    bad = "/bin/bash -c '/bin/rm -rf \\'/home/ks0d30/htdocs/a.com/\\''"
    flagged = [cmd for _, cmd in hh.unexpected([('t', ok), ('t', bad)])]
    assert flagged == [bad]


def test_fm_pool_fix_never_starts_the_stopped_cloudpanel_ui():
    text = (ROOT / 'ops' / 'cloudpanel-host-hardening').read_text()
    assert "'restart', 'clp-php-fpm'" not in text
    assert "'try-restart', 'clp-php-fpm'" in text


def test_journal_cap_is_applied_by_bootstrap_and_every_deploy():
    script = (ROOT / 'ops' / 'install-host-hardening.sh').read_text()
    assert 'SystemMaxUse=1G' in script and 'journal) harden_journal' in script
    assert 'install-host-hardening.sh" journal' in (ROOT / 'ops' / 'deploy-control-api.sh').read_text()
    assert 'logrotate journal' in (ROOT / 'ops' / 'bootstrap-server.sh').read_text()
