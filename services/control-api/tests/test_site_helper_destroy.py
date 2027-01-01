"""destroy-site removes every tree a site owns, release trees included.

Regression (smoke test 2026-12-15): a deployed container site left
/opt/cloudpanel-releases/<id> behind after deletion. The process boundary
(`command`, CloudPanel lookup, account) is intercepted; only temporary
directories are touched.
"""
import site_helper

SITE_ID = '11111111-1111-4111-8111-111111111111'
OWNER_ID = '22222222-2222-4222-8222-222222222222'


def test_destroy_removes_site_and_release_trees(monkeypatch, tmp_path):
    base, releases, journals = tmp_path / 'sites', tmp_path / 'releases', tmp_path / 'journals'
    for directory in (base / SITE_ID, releases / SITE_ID / 'r1', journals):
        directory.mkdir(parents=True)
    (releases / SITE_ID / 'state.json').write_text('{}')
    (releases / SITE_ID / 'r1' / 'server.mjs').write_text('//')
    (journals / (SITE_ID + '.json')).write_text('{}')
    other = releases / '33333333-3333-4333-8333-333333333333'
    other.mkdir()
    for identifier in (SITE_ID, other.name):  # what a restore set aside
        (tmp_path / 'restore' / 'safety' / identifier / 'copy').mkdir(parents=True)
    (tmp_path / 'restore' / 'state').mkdir()
    (tmp_path / 'restore' / 'state' / (SITE_ID + '.json')).write_text('{}')
    monkeypatch.setattr(site_helper, 'SSL_DIRECTORY', tmp_path / 'ssl')
    monkeypatch.setattr(site_helper, 'BASE', base)
    monkeypatch.setattr(site_helper, 'RELEASES', releases)
    monkeypatch.setattr(site_helper, 'LOCAL_NETWORK_STATE', tmp_path / 'local-network')
    monkeypatch.setattr(site_helper, 'RESTORE_SPOOL', tmp_path / 'restore')
    monkeypatch.setattr(site_helper, 'JOURNALS', journals)
    monkeypatch.setattr(site_helper, 'trusted', lambda path: None)
    monkeypatch.setattr(site_helper, 'cp_site', lambda domain: [])
    monkeypatch.setattr(site_helper, 'destroy_manifest', lambda identifier: {
        'id': identifier, 'domain': 'app.test', 'kind': 'node', 'profile': 'micro',
        'owner_id': OWNER_ID})
    calls = []
    monkeypatch.setattr(site_helper, 'command', lambda argv, timeout: calls.append(argv) or '')
    monkeypatch.setattr(site_helper.pwd, 'getpwnam', lambda name: (_ for _ in ()).throw(KeyError(name)))
    result = site_helper.destroy(SITE_ID)
    assert result['status'] == 'ok'
    assert not (base / SITE_ID).exists()
    assert not (releases / SITE_ID).exists()
    assert str(releases / SITE_ID) in result['removed']
    assert not (journals / (SITE_ID + '.json')).exists()
    assert [item.name for item in (tmp_path / 'restore' / 'safety').iterdir()] == [other.name]
    assert not list((tmp_path / 'restore' / 'state').iterdir())
    assert other.is_dir()  # another site's releases are untouched
    assert ['/usr/sbin/nginx', '-t'] in calls


def _destroy_env(monkeypatch, tmp_path, accounts, userdel_fails=False):
    monkeypatch.setattr(site_helper, 'SSL_DIRECTORY', tmp_path / 'ssl')
    monkeypatch.setattr(site_helper, 'BASE', tmp_path / 'sites')
    monkeypatch.setattr(site_helper, 'RELEASES', tmp_path / 'releases')
    monkeypatch.setattr(site_helper, 'LOCAL_NETWORK_STATE', tmp_path / 'local-network')
    monkeypatch.setattr(site_helper, 'RESTORE_SPOOL', tmp_path / 'restore')
    monkeypatch.setattr(site_helper, 'JOURNALS', tmp_path / 'journals')
    monkeypatch.setattr(site_helper, 'ACCOUNT_SETTLE_SECONDS', 2)
    monkeypatch.setattr(site_helper.time, 'sleep', lambda seconds: None)
    monkeypatch.setattr(site_helper, 'trusted', lambda path: None)
    monkeypatch.setattr(site_helper, 'cp_site', lambda domain: [])
    monkeypatch.setattr(site_helper, 'destroy_manifest', lambda identifier: {
        'id': identifier, 'domain': 'app.test', 'kind': 'php', 'profile': 'micro',
        'owner_id': OWNER_ID})
    calls = []

    def command(argv, timeout):
        calls.append(argv)
        if argv[0] == '/usr/sbin/userdel':
            accounts.pop(0) if accounts else None  # a concurrent delete finishes
            if userdel_fails:
                raise RuntimeError('Operation failed')
        return ''
    monkeypatch.setattr(site_helper, 'command', command)
    monkeypatch.setattr(site_helper, 'account_exists', lambda user: bool(accounts))
    return calls


def test_destroy_waits_for_clpctl_account_removal(monkeypatch, tmp_path):
    # The account disappears while we wait: no second userdel races it.
    accounts = ['present']
    monkeypatch.setattr(site_helper.time, 'monotonic', iter([0, 0.1, 0.2] + [5] * 20).__next__)
    real_exists = lambda user: bool(accounts) and not accounts.clear()  # noqa: E731
    calls = _destroy_env(monkeypatch, tmp_path, accounts)
    monkeypatch.setattr(site_helper, 'account_exists', real_exists)
    assert site_helper.destroy(SITE_ID)['status'] == 'ok'
    assert not any(argv[0] == '/usr/sbin/userdel' for argv in calls)


def test_destroy_accepts_failed_userdel_when_account_is_gone(monkeypatch, tmp_path):
    calls = _destroy_env(monkeypatch, tmp_path, ['present'], userdel_fails=True)
    result = site_helper.destroy(SITE_ID)
    assert result['status'] == 'ok' and 'user' in result['removed']
    assert ['/usr/sbin/userdel', '-r', 'ks' + SITE_ID.replace('-', '')[:18]] in calls


def test_destroy_fails_when_account_survives_userdel(monkeypatch, tmp_path):
    _destroy_env(monkeypatch, tmp_path, ['present', 'still-present'], userdel_fails=True)
    monkeypatch.setattr(site_helper, 'account_exists', lambda user: True)
    try:
        site_helper.destroy(SITE_ID)
    except RuntimeError:
        return
    raise AssertionError('a surviving account must fail the destroy')
