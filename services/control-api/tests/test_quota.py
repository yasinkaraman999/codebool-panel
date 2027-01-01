"""Hard per-subscription disk quota (ext4 project quotas), panel side.

Pure tests run anywhere (fake DB, fake helper). The DB-backed block at the end
needs CONTROL_TEST_DATABASE_URL (skipped locally, run on the test VM). The real
root helper is never called: ``quota.invoke_quota_helper`` is replaced.
"""
import base64
import errno
import importlib.machinery
import importlib.util
import json
import os
import subprocess
from pathlib import Path

import pytest
from fastapi import FastAPI, HTTPException, Request
from fastapi.testclient import TestClient

import backup_helper as bh
import quota
import subscription_api
from database import connect
from files_api import install_files

SITE = 'aaaaaaaa-1111-4111-8111-111111111111'
SUB = 'cccccccc-3333-4333-8333-333333333333'
MB = 1048576


@pytest.fixture(autouse=True)
def fresh_cache():
    quota.reset_cache()
    yield
    quota.reset_cache()


class FakeHelper:
    """Replacement for quota.invoke_quota_helper."""

    def __init__(self, active=True, projects=None):
        self.calls = []
        self.active = active
        self.projects = projects or {}
        self.fail = {}

    def __call__(self, verb, payload=None, timeout=120):
        self.calls.append((verb, dict(payload or {})))
        if verb in self.fail:
            raise quota.QuotaError(self.fail[verb])
        if not self.active and verb != 'status':
            return {'status': 'inactive'} if verb != 'report' else \
                {'status': 'ok', 'active': False, 'projects': {}}
        if verb == 'status':
            return {'status': 'ok', 'active': self.active}
        if verb == 'report':
            return {'status': 'ok', 'active': self.active,
                    'projects': {str(k): v for k, v in self.projects.items()}}
        return {'status': 'ok'}

    def verbs(self):
        return [verb for verb, _ in self.calls]

    def args(self, verb):
        return [payload for name, payload in self.calls if name == verb]


@pytest.fixture
def helper(monkeypatch):
    fake = FakeHelper()
    monkeypatch.setattr(quota, 'invoke_quota_helper', fake)
    return fake


# ----------------------------------------------------------------- numbers

@pytest.mark.parametrize('plan,hard', [(0, 0), (-5, 0), (1, 2), (512, 538),
                                       (2048, 2151), (100, 105)])
def test_hard_limit_is_plan_plus_five_percent_rounded_up(plan, hard):
    assert quota.HEADROOM == 1.05
    assert quota.hard_limit_mb(plan) == hard


def test_inode_limit_unlimited_floor_and_scale():
    assert quota.inode_limit(0) == 0
    assert quota.inode_limit(512) == max(quota.INODES_FLOOR, 512 * quota.INODES_PER_MB)
    assert quota.inode_limit(2048) == 2048 * quota.INODES_PER_MB
    assert quota.inode_limit(1) == quota.INODES_FLOOR


def test_levels_are_measured_against_the_plan_value_not_the_hard_limit():
    assert quota.level_for(0, 512) == 0
    plan = 512 * MB
    assert quota.level_for(plan * 79 // 100, 512) == 0
    assert quota.level_for(plan * 80 // 100, 512) == 0      # floor of 80 % is below it
    assert quota.level_for(plan * 80 // 100 + 1, 512) == 80
    assert quota.level_for(400 * MB, 500) == 80             # exactly 80 % counts
    assert quota.level_for(400 * MB - 1, 500) == 0
    assert quota.level_for(450 * MB, 500) == 90
    assert quota.level_for(plan * 90 // 100 + 1, 512) == 90
    assert quota.level_for(plan, 512) == 100
    # Between plan and hard limit (headroom) it is still "100".
    assert quota.level_for(plan * 103 // 100, 512) == 100
    assert quota.level_for(10 ** 12, 0) == 0
    assert quota.percent_of(256 * MB, 512) == 50.0
    assert quota.percent_of(5, 0) is None


def test_site_paths_cover_home_and_container_trees_only_for_uuid_sites():
    assert quota.site_paths(SITE) == [
        '/home/ks' + SITE.replace('-', '')[:18],
        '/opt/cloudpanel-sites/' + SITE,
        '/opt/cloudpanel-releases/' + SITE]
    assert quota.site_paths('php-demo') == []
    assert quota.site_paths('') == []


def test_project_ids_must_be_at_least_10000(helper):
    for bad in (0, 1, 9999, True, '10001', None):
        with pytest.raises(ValueError):
            quota.assign(bad, [])
        with pytest.raises(ValueError):
            quota.limit(bad, 1, 0)
        with pytest.raises(ValueError):
            quota.clear(bad)
    assert helper.calls == []


# ------------------------------------------------------- helper invocation

class Run:
    def __init__(self, stdout=b'{"status":"ok"}', code=0, boom=None):
        self.calls = []
        self.stdout, self.code, self.boom = stdout, code, boom

    def __call__(self, argv, **kwargs):
        self.calls.append((argv, kwargs))
        if self.boom:
            raise self.boom
        return subprocess.CompletedProcess(argv, self.code, self.stdout, b'')


@pytest.fixture
def live(monkeypatch):
    """Pretend the helper is installed and the feature is on."""
    monkeypatch.setattr(quota, 'enabled', lambda: True)
    monkeypatch.setattr(quota.os.path, 'exists', lambda path: True)
    runner = Run()
    monkeypatch.setattr(quota.subprocess, 'run', runner)
    return runner


def test_helper_argv_and_stdin_are_exact(live):
    result = quota.invoke_quota_helper(
        'limit', {'project': 10001, 'hard_mb': 538, 'inodes': 256000})
    argv, kwargs = live.calls[0]
    assert argv == ['/usr/bin/sudo', '-n', '/usr/local/sbin/cloudpanel-quota', 'limit']
    assert json.loads(kwargs['input']) == {'project': 10001, 'hard_mb': 538,
                                           'inodes': 256000}
    assert kwargs['env']['PATH'] and 'shell' not in kwargs
    assert result == {'status': 'ok'}


def test_unknown_verb_is_refused_before_any_process(live):
    with pytest.raises(ValueError):
        quota.invoke_quota_helper('rm -rf')
    assert live.calls == []


@pytest.mark.parametrize('stdout,code', [
    (b'{"status":"failed","error":"boom"}', 0), (b'not json', 0),
    (b'{"status":"ok"}', 3), (b'[]', 0)])
def test_helper_failures_raise_quota_error(live, stdout, code):
    live.stdout, live.code = stdout, code
    with pytest.raises(quota.QuotaError):
        quota.invoke_quota_helper('status')


def test_helper_cannot_start_is_a_quota_error(live):
    live.boom = OSError('no sudo')
    with pytest.raises(quota.QuotaError):
        quota.invoke_quota_helper('status')


def test_switched_off_or_missing_helper_means_inactive(monkeypatch):
    monkeypatch.setattr(quota.subprocess, 'run', Run(boom=AssertionError('must not run')))
    # Under pytest the feature is always off.
    assert quota.enabled() is False
    assert quota.invoke_quota_helper('status') is None
    assert quota.call('limit', {'project': 10001, 'hard_mb': 1, 'inodes': 0}) == \
        {'status': 'inactive'}
    assert quota.status() is False
    assert quota.get_report(force=True) is None
    monkeypatch.delenv('PYTEST_CURRENT_TEST')
    monkeypatch.setenv('CONTROL_QUOTA', 'off')
    assert quota.enabled() is False
    monkeypatch.delenv('CONTROL_QUOTA')
    monkeypatch.setattr(quota.os.path, 'exists', lambda path: False)
    assert quota.invoke_quota_helper('status') is None


def test_report_is_normalised_and_cached(helper):
    helper.projects = {10001: {'used_bytes': 5 * MB, 'hard_bytes': 9 * MB,
                               'files': 12, 'inode_hard': 100}}
    report = quota.get_report()
    assert report['active'] is True
    assert report['projects'][10001]['used_bytes'] == 5 * MB
    quota.get_report()
    assert helper.verbs() == ['report']          # second read served from cache
    quota.get_report(force=True)
    assert helper.verbs() == ['report', 'report']


def test_inactive_or_failing_report_is_none(helper):
    helper.active = False
    assert quota.get_report(force=True) is None
    helper.active = True
    helper.fail['report'] = 'broken'
    assert quota.get_report(force=True) is None


# ------------------------------------------------------------ fake database

class Cursor:
    def __init__(self, rows):
        self.rows = rows

    def fetchone(self):
        return self.rows[0] if self.rows else None

    def fetchall(self):
        return list(self.rows)


class FakeDB:
    """Routes SQL by substring; records every statement."""

    def __init__(self, routes=None):
        self.routes = routes or {}
        self.calls = []

    def execute(self, sql, params=()):
        self.calls.append((' '.join(sql.split()), params))
        for needle, rows in self.routes.items():
            if needle in sql:
                value = rows(params) if callable(rows) else rows
                return Cursor(value)
        return Cursor([])

    def transaction(self):
        import contextlib
        return contextlib.nullcontext()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def sql(self, needle):
        return [(sql, params) for sql, params in self.calls if needle in sql]


def sub_row(**over):
    row = {'id': SUB, 'limits': {'max_disk_mb': 512}, 'status': 'active',
           'quota_project': 10001, 'quota_applied_at': None, 'quota_error': None}
    row.update(over)
    return row


def routes(**over):
    base = {
        'FROM subscriptions WHERE id=': [sub_row()],
        'FROM sites WHERE subscription_id=': [{'id': SITE}],
    }
    base.update(over)
    return base


def test_apply_tags_every_site_tree_then_sets_the_limit(helper):
    db = FakeDB(routes())
    result = quota.apply_subscription(lambda: db, SUB, actor_id='u1', reason='test')
    assert result['status'] == 'ok' and result['project'] == 10001
    assert helper.args('assign') == [{'project': 10001, 'paths': quota.site_paths(SITE)}]
    assert helper.args('limit') == [{'project': 10001, 'hard_mb': 538,
                                     'inodes': quota.inode_limit(512)}]
    assert helper.verbs() == ['assign', 'limit']
    assert db.sql('SET quota_applied_at=now()')
    assert db.sql("'quota.apply'") or any('INSERT INTO subscription_events' in s for s, _ in db.calls)


def test_many_sites_are_tagged_in_batches_the_helper_accepts(helper):
    sites = ['%08d-1111-4111-8111-111111111111' % n for n in range(25)]
    db = FakeDB(routes(**{'FROM sites WHERE subscription_id=': [{'id': s} for s in sites]}))
    assert quota.apply_subscription(lambda: db, SUB)['status'] == 'ok'
    batches = [call['paths'] for call in helper.args('assign')]
    assert [len(b) for b in batches] == [60, 15]  # ops/cloudpanel-quota takes at most 64
    assert sum(batches, []) == [p for s in sites for p in quota.site_paths(s)]
    assert helper.verbs() == ['assign', 'assign', 'limit']


def test_apply_with_unlimited_plan_tags_but_sets_no_limit(helper):
    db = FakeDB(routes(**{'FROM subscriptions WHERE id=': [sub_row(limits={'max_disk_mb': 0})]}))
    assert quota.apply_subscription(lambda: db, SUB)['status'] == 'ok'
    assert helper.args('assign')                      # still tagged for accounting
    assert helper.args('limit') == [{'project': 10001, 'hard_mb': 0, 'inodes': 0}]


def test_plan_change_only_moves_the_limit_when_already_applied(helper):
    applied = sub_row(quota_applied_at='2026-11-27T00:00:00Z')
    db = FakeDB(routes(**{'FROM subscriptions WHERE id=': [applied]}))
    quota.apply_subscription(lambda: db, SUB, reason='plan-change', retag=False)
    assert helper.verbs() == ['limit']
    # Never applied (or failed before): retag even when asked not to.
    helper.calls.clear()
    db = FakeDB(routes())
    quota.apply_subscription(lambda: db, SUB, reason='plan-change', retag=False)
    assert helper.verbs() == ['assign', 'limit']


def test_helper_failure_is_recorded_and_never_raised(helper):
    helper.fail['assign'] = 'chattr exploded'
    db = FakeDB(routes())
    result = quota.apply_subscription(lambda: db, SUB)
    assert result['status'] == 'failed'
    assert 'chattr exploded' in result['error']
    stored = db.sql('SET quota_error=%s')
    assert stored and 'chattr exploded' in stored[0][1][0]
    assert any('INSERT INTO subscription_events' in sql and 'quota.apply-failed' in str(params)
               for sql, params in db.calls)


def test_inactive_host_keeps_everything_soft(helper):
    helper.active = False
    db = FakeDB(routes())
    result = quota.apply_subscription(lambda: db, SUB)
    assert result['status'] == 'inactive'
    assert db.sql('quota_applied_at=NULL,quota_error=NULL')
    assert not db.sql('SET quota_applied_at=now()')


def test_deleted_or_unknown_subscription_is_skipped(helper):
    db = FakeDB(routes(**{'FROM subscriptions WHERE id=': [sub_row(status='deleted')]}))
    assert quota.apply_subscription(lambda: db, SUB)['status'] == 'skipped'
    db = FakeDB({})
    assert quota.apply_subscription(lambda: db, SUB)['status'] == 'skipped'
    assert helper.calls == []


def test_site_without_subscription_stays_untagged(helper):
    db = FakeDB({'FROM sites WHERE id=': [{'subscription_id': None}]})
    assert quota.apply_site(lambda: db, SITE) == {'status': 'skipped'}
    assert helper.calls == []


def test_site_ready_applies_its_subscription(helper):
    db = FakeDB(routes(**{'FROM sites WHERE id=': [{'subscription_id': SUB}]}))
    assert quota.apply_site(lambda: db, SITE, reason='site-ready')['status'] == 'ok'
    assert helper.verbs() == ['assign', 'limit']


def test_clear_on_delete_uses_the_subscription_project(helper):
    db = FakeDB({'SELECT quota_project FROM subscriptions': [{'quota_project': 10007}]})
    assert quota.clear_subscription(lambda: db, SUB)['status'] == 'ok'
    assert helper.args('clear') == [{'project': 10007}]
    helper.fail['clear'] = 'nope'
    assert quota.clear_subscription(lambda: db, SUB)['status'] == 'failed'


def test_ensure_project_allocates_only_when_missing():
    db = FakeDB({'SELECT quota_project FROM subscriptions': [{'quota_project': 10004}]})
    assert quota.ensure_project(db, SUB) == 10004
    assert not db.sql('nextval')
    db = FakeDB({'SELECT quota_project FROM subscriptions': [{'quota_project': None}],
                 'nextval': [{'quota_project': 10009}]})
    assert quota.ensure_project(db, SUB) == 10009


# ------------------------------------------------------------ usage source

def usage_db(**over):
    return FakeDB({
        'SELECT quota_project,quota_applied_at,quota_error FROM subscriptions': [
            {'quota_project': 10001, 'quota_applied_at': 'x', 'quota_error': None, **over}],
        'FROM sites s LEFT JOIN site_disk': [{'bytes': 7 * MB}],
    })


REPORT = {'active': True, 'projects': {10001: {'used_bytes': 300 * MB, 'hard_bytes': 0,
                                               'files': 1, 'inode_hard': 0}}}


def test_usage_comes_from_the_quota_report_when_active():
    assert quota.disk_usage(usage_db(), SUB, report=REPORT) == (300 * MB, 'quota')
    # An applied project with no usage entry is empty, not "unknown".
    empty = {'active': True, 'projects': {}}
    assert quota.disk_usage(usage_db(), SUB, report=empty) == (0, 'quota')


def test_usage_falls_back_to_the_old_sum_when_quota_is_inactive_or_not_applied():
    db = usage_db()
    assert quota.disk_usage(db, SUB, report={'active': False, 'projects': {}}) == (7 * MB, 'measured')
    assert quota.disk_usage(usage_db(quota_applied_at=None), SUB, report=REPORT) == (7 * MB, 'measured')
    assert quota.disk_usage(usage_db(quota_error='x'), SUB, report=REPORT) == (7 * MB, 'measured')


def test_usage_uses_the_cached_report_and_falls_back_without_one(helper):
    helper.projects = {10001: {'used_bytes': 11 * MB}}
    assert quota.disk_usage(usage_db(), SUB) == (11 * MB, 'quota')
    helper.active = False
    quota.reset_cache()
    assert quota.disk_usage(usage_db(), SUB) == (7 * MB, 'measured')


def test_pool_state_reports_percent_hard_limit_and_level(helper):
    helper.projects = {10001: {'used_bytes': 470 * MB}}
    db = FakeDB({
        'SELECT id,limits,quota_project,quota_applied_at,quota_error,status': [
            sub_row(quota_applied_at=None)],
        'SELECT quota_project,quota_applied_at,quota_error FROM subscriptions': [
            {'quota_project': 10001, 'quota_applied_at': 'x', 'quota_error': None}],
        'FROM sites s LEFT JOIN site_disk': [{'bytes': 0}],
    })
    pool = quota.pool_state(db, SUB)
    assert pool['active'] and pool['source'] == 'quota'
    assert pool['limit_bytes'] == 512 * MB and pool['hard_bytes'] == 538 * MB
    assert pool['percent'] == round(470 * 100 / 512, 2) and pool['level'] == 90
    assert pool['unlimited'] is False


# ------------------------------------------------------------------ alerts

def alert_db(existing=None):
    return FakeDB({
        'SELECT id,detail FROM alerts': [existing] if existing else [],
        'SELECT d.site_id AS site_id': [{'site_id': SITE}],
    })


def test_alert_opens_at_80_with_panel_only_row():
    db = alert_db()
    assert quota.evaluate_alert(db, SUB, 'one.example.test', 410 * MB, 512) is True
    insert = db.sql('INSERT INTO alerts')
    assert len(insert) == 1
    params = insert[0][1]
    assert params[0] == quota.alert_fingerprint(SUB) and len(params[0]) == 16
    assert params[1:5] == ('disk_quota', 'warning', 'site', SITE)
    assert '%80' in params[5] and 'one.example.test' in params[5]
    assert json.loads(params[6])['level'] == 80
    assert params[8] == 80


def test_alert_at_100_is_critical_and_escalation_reopens_an_acknowledged_row():
    db = alert_db({'id': 'a1', 'detail': {'level': 80}})
    assert quota.evaluate_alert(db, SUB, 'h', 520 * MB, 512) is True
    update = db.sql('UPDATE alerts')
    assert "status='open'" in update[0][0] and 'acked_at=NULL' in update[0][0]
    assert update[0][1][0] == 'critical'


def test_alert_same_level_only_refreshes_and_recovery_resolves():
    db = alert_db({'id': 'a1', 'detail': {'level': 90}})
    quota.evaluate_alert(db, SUB, 'h', 470 * MB, 512)
    assert "status='open'" not in db.sql('UPDATE alerts')[0][0]
    db = alert_db({'id': 'a1', 'detail': {'level': 90}})
    assert quota.evaluate_alert(db, SUB, 'h', 10 * MB, 512) is False
    assert "status='resolved'" in db.sql('UPDATE alerts')[0][0]
    # Nothing open and nothing to report: no writes.
    db = alert_db()
    assert quota.evaluate_alert(db, SUB, 'h', 10 * MB, 512) is False
    assert not db.calls[1:]


def test_unlimited_plan_never_alerts():
    db = alert_db()
    assert quota.evaluate_alert(db, SUB, 'h', 10 ** 12, 0) is False
    assert not db.sql('INSERT INTO alerts')


def test_reconcile_on_inactive_host_does_nothing_per_subscription(helper):
    helper.active = False
    db = FakeDB({'SELECT id FROM subscriptions WHERE': [{'id': SUB}]})
    summary = quota.reconcile(lambda: db)
    assert summary['active'] is False and summary['inactive'] == 1
    assert helper.verbs() == ['status']


def test_reconcile_applies_each_subscription_then_measures(helper):
    helper.projects = {10001: {'used_bytes': 300 * MB}}
    db = FakeDB(routes(**{
        'SELECT id FROM subscriptions WHERE': [{'id': SUB}],
        'SELECT s.id,s.limits,s.quota_project': [
            {'id': SUB, 'limits': {'max_disk_mb': 512}, 'quota_project': 10001,
             'quota_applied_at': 'x', 'quota_error': None, 'hostname': 'one.example.test'}],
    }))
    summary = quota.reconcile(lambda: db, actor_id='u-root')
    assert summary['ok'] == 1 and summary['failed'] == 0 and summary['measured'] == 1
    assert helper.verbs()[:3] == ['status', 'assign', 'limit']
    usage = db.sql('quota_used_bytes=%s')
    assert usage and usage[0][1][0] == 300 * MB


# ----------------------------------------------------- gates (unlimited = 0)

def test_unlimited_disk_never_violates_or_blocks():
    usage = {'sites': 0, 'domains': 0, 'addon': 0, 'subdomains': 0, 'aliases': 0,
             'databases': 0, 'mailboxes': 0, 'disk_bytes': 5 * 1024 * MB}
    limits = {'max_disk_mb': 0, 'max_sites': 9, 'max_domains': 9, 'max_addon': 9,
              'max_subdomains': 9, 'max_aliases': 9, 'max_mailboxes': 9, 'max_databases': 9}
    assert subscription_api._violations(usage, limits) == []
    limits['max_disk_mb'] = 1024
    blocked = subscription_api._violations(usage, limits)
    assert [item['limit'] for item in blocked] == ['max_disk_mb']


# ---------------------------------------------------------- file manager API

FILE_USER = {'id': 'u-root', 'role': 'superadmin', 'reseller_id': None}
DOMAIN = '11111111-1111-4111-8111-111111111111'


class FilesHelper:
    def __init__(self):
        self.calls = []
        self.fail = None

    def __call__(self, action, payload):
        self.calls.append((action, dict(payload)))
        if self.fail == action:
            return {'status': 'error', 'code': 'quota'}
        if action == 'list':
            return {'status': 'ok', 'entries': [], 'truncated': False,
                    'usage': {'bytes': 3 * MB, 'files': 2, 'partial': False}}
        if action == 'write':
            return {'status': 'ok', 'size': 1, 'backup': False, 'mtime': 1}
        return {'status': 'ok'}


def files_client(pool, helper_obj):
    row = {'domain_id': DOMAIN, 'hostname': 'one.example.test', 'site_id': SITE,
           'docroot': None, 'kind': 'php', 'state': 'ready', 'owner_id': 'u-c1',
           'reseller_id': None, 'subscription_id': SUB if pool is not False else None,
           'quota_mb': 512, 'plan_limits': {}}

    def authenticate(request: Request):
        return FILE_USER

    app = FastAPI()
    install_files(app, connect=lambda: None, authenticate=authenticate,
                  visible_site=lambda user, site: True, helper=helper_obj,
                  load_domain=lambda domain_id, user: row,
                  audit=lambda *a: None, pool=(lambda sid: pool) if pool is not False else None)
    return TestClient(app)


def pool_info(used_mb, limit_mb, **over):
    data = {'subscription_id': SUB, 'project': 10001, 'active': True, 'source': 'quota',
            'used_bytes': used_mb * MB, 'limit_mb': limit_mb, 'limit_bytes': limit_mb * MB,
            'hard_bytes': quota.hard_limit_mb(limit_mb) * MB, 'unlimited': limit_mb == 0,
            'percent': quota.percent_of(used_mb * MB, limit_mb), 'level': 0,
            'applied_at': 'x', 'error': None}
    data.update(over)
    return data


def test_file_manager_reports_the_subscription_pool_not_the_site_number():
    helper_obj = FilesHelper()
    client = files_client(pool_info(400, 512), helper_obj)
    data = client.get('/domains/%s/files' % DOMAIN).json()
    assert data['usage']['pool'] is True
    assert data['usage']['bytes'] == 400 * MB          # pool, not the 3 MB area walk
    assert data['usage']['area_bytes'] == 3 * MB
    assert data['usage']['quota_mb'] == 512
    assert data['usage']['percent'] == round(400 * 100 / 512, 2)
    payload = helper_obj.calls[0][1]
    assert payload['pool_limit_bytes'] == 512 * MB
    assert payload['pool_used_bytes'] == 400 * MB
    assert 'quota_mb' not in payload                    # the profile number is gone


def test_unlimited_pool_sends_no_limit_and_shows_unlimited():
    helper_obj = FilesHelper()
    client = files_client(pool_info(400, 0), helper_obj)
    data = client.get('/domains/%s/files' % DOMAIN).json()
    assert data['usage']['unlimited'] is True and data['usage']['percent'] == 0.0
    payload = helper_obj.calls[0][1]
    assert 'pool_limit_bytes' not in payload and 'quota_mb' not in payload


def test_site_without_pool_keeps_the_legacy_number():
    helper_obj = FilesHelper()
    client = files_client(False, helper_obj)
    data = client.get('/domains/%s/files' % DOMAIN).json()
    assert data['usage']['quota_mb'] == 512 and 'pool' not in data['usage']
    assert helper_obj.calls[0][1]['quota_mb'] == 512


def test_unreadable_pool_falls_back_to_the_legacy_number():
    helper_obj = FilesHelper()
    client = files_client(None, helper_obj)        # pool lookup returns None
    assert client.get('/domains/%s/files' % DOMAIN).status_code == 200
    assert helper_obj.calls[0][1]['quota_mb'] == 512


def test_helper_quota_error_becomes_http_507_with_a_clear_message():
    helper_obj = FilesHelper()
    helper_obj.fail = 'write'
    client = files_client(pool_info(511, 512), helper_obj)
    response = client.put('/domains/%s/files/content?path=a.txt' % DOMAIN,
                          json={'content': 'x' * 10})
    assert response.status_code == 507, response.text
    assert 'kota' in response.json()['detail'].lower()
    assert 'abonelik' in response.json()['detail'].lower()


# --------------------------------------------------- root files helper (ops)

LOADER = importlib.machinery.SourceFileLoader(
    'cloudpanel_files_helper_quota',
    str(Path(__file__).parents[3] / 'ops' / 'cloudpanel-files-helper'))
SPEC = importlib.util.spec_from_loader(LOADER.name, LOADER)
FILES = importlib.util.module_from_spec(SPEC)
LOADER.exec_module(FILES)


@pytest.fixture
def jail(tmp_path):
    user = FILES.site_user(SITE)
    doc = tmp_path / 'home' / user / 'htdocs' / 'example.com'
    doc.mkdir(parents=True)
    (tmp_path / 'home' / user / 'storage').mkdir()
    spool = tmp_path / 'spool'
    spool.mkdir(mode=0o700)
    incoming = tmp_path / 'incoming'
    incoming.mkdir(mode=0o700)
    return FILES.FileJail(
        home_root=tmp_path / 'home',
        spool_root=spool, incoming_root=incoming,
        uid_override=os.getuid(), gid_override=os.getgid(),
        sudo_uid=os.getuid(), sudo_gid=os.getgid(), audit_log=tmp_path / 'audit.log'), doc


def write_request(**over):
    body = {'site_id': SITE, 'kind': 'php', 'domain': 'example.com', 'root': 'docroot',
            'path': 'a.txt', 'data_b64': base64.b64encode(b'x' * 2048).decode()}
    body.update(over)
    return body


def code_of(jail_obj, action, request):
    with pytest.raises(FILES.Failure) as caught:
        jail_obj.dispatch(action, request)
    return caught.value.code


def test_helper_pool_check_refuses_a_write_past_the_plan_value(jail):
    jail_obj, doc = jail
    limit = 100 * MB
    assert code_of(jail_obj, 'write', write_request(
        pool_limit_bytes=limit, pool_used_bytes=limit - 1000)) == 'quota'
    assert not (doc / 'a.txt').exists()
    ok = jail_obj.dispatch('write', write_request(
        pool_limit_bytes=limit, pool_used_bytes=limit - 5000))
    assert ok['status'] == 'ok' and (doc / 'a.txt').read_bytes() == b'x' * 2048


@pytest.mark.parametrize('limit,used', [(True, 1), (0, 0), (-1, 0), ('9', 1), (10, -1),
                                        (10, 'x'), (10, None)])
def test_helper_pool_fields_are_validated(jail, limit, used):
    jail_obj, _ = jail
    assert code_of(jail_obj, 'write', write_request(
        pool_limit_bytes=limit, pool_used_bytes=used)) == 'invalid'


def test_helper_tells_a_full_plan_from_a_full_disk(jail, monkeypatch):
    jail_obj, _ = jail
    for number, code in ((errno.EDQUOT, 'quota'), (errno.ENOSPC, 'disk_full')):
        def boom(self, request, number=number):
            raise OSError(number, os.strerror(number))
        monkeypatch.setattr(FILES.FileJail, 'write', boom)
        assert code_of(jail_obj, 'write', write_request()) == code
    # Other I/O errors keep propagating (main() turns them into 'internal').
    monkeypatch.setattr(FILES.FileJail, 'write',
                        lambda self, request: (_ for _ in ()).throw(OSError(errno.EIO, 'io')))
    with pytest.raises(OSError):
        jail_obj.dispatch('write', write_request())


# ------------------------------------------------- restore: EXDEV and quota

def test_move_into_place_copies_when_rename_crosses_project_ids(tmp_path, monkeypatch):
    staged = tmp_path / 'spool' / 'tree'
    (staged / 'sub').mkdir(parents=True)
    (staged / 'sub' / 'a.txt').write_text('restored')
    dest_parent = tmp_path / 'home'
    dest_parent.mkdir()
    dest = dest_parent / 'htdocs'
    real = os.rename

    def rename(src, dst, *args, **kwargs):
        if str(src) == str(staged):
            raise OSError(errno.EXDEV, 'Invalid cross-device link')
        return real(src, dst, *args, **kwargs)

    monkeypatch.setattr(bh.os, 'rename', rename)
    bh._move_into_place(staged, dest)
    assert (dest / 'sub' / 'a.txt').read_text() == 'restored'
    assert not staged.exists()
    assert [p.name for p in dest_parent.iterdir()] == ['htdocs']   # no temp left


def test_move_into_place_handles_single_files_and_cleans_up_on_failure(tmp_path, monkeypatch):
    staged = tmp_path / 'one.txt'
    staged.write_text('x')
    dest = tmp_path / 'dest.txt'
    real = os.rename
    monkeypatch.setattr(bh.os, 'rename', lambda s, d, *a, **k: (_ for _ in ()).throw(
        OSError(errno.EXDEV, 'x')) if str(s) == str(staged) else real(s, d, *a, **k))
    bh._move_into_place(staged, dest)
    assert dest.read_text() == 'x' and not staged.exists()

    tree = tmp_path / 'tree'
    tree.mkdir()
    (tree / 'f').write_text('y')
    monkeypatch.setattr(bh.os, 'rename', lambda s, d, *a, **k: (_ for _ in ()).throw(
        OSError(errno.EXDEV, 'x')) if str(s) == str(tree) else real(s, d, *a, **k))

    def broken(src, dst, **kwargs):
        os.mkdir(dst)
        raise OSError(errno.EDQUOT, 'quota')

    monkeypatch.setattr(bh.shutil, 'copytree', broken)
    with pytest.raises(OSError):
        bh._move_into_place(tree, tmp_path / 'dest2')
    assert [p.name for p in tmp_path.iterdir() if p.name.startswith('.cp-restore-')] == []
    assert (tree / 'f').read_text() == 'y'          # source untouched for rollback


class QuotaState:
    def __init__(self, info):
        self.info = info

    def site_quota(self, site_id):
        return self.info


class Exec:
    def __init__(self, report):
        self.report = report
        self.calls = []

    def capture(self, argv, *, stdin=None, timeout=None):
        self.calls.append(argv)
        return bh.Completed(0, json.dumps(self.report).encode())


@pytest.fixture
def quota_bin(tmp_path, monkeypatch):
    binary = tmp_path / 'cloudpanel-quota'
    binary.write_text('#!/bin/sh\n')
    monkeypatch.setattr(bh, 'QUOTA_HELPER', str(binary))
    return binary


def report_for(used_mb, active=True):
    return {'status': 'ok', 'active': active,
            'projects': {'10001': {'used_bytes': used_mb * MB}}}


def test_restore_is_refused_when_it_would_exceed_the_hard_limit(quota_bin):
    state = QuotaState({'project': 10001, 'max_disk_mb': 100})   # hard limit 105 MB
    executor = Exec(report_for(60))
    bh._restore_quota_guard(executor, state, SITE, 40 * MB, 0)             # 100 <= 105
    bh._restore_quota_guard(executor, state, SITE, 80 * MB, 40 * MB)       # replaces 40
    with pytest.raises(bh.BackupError) as caught:
        bh._restore_quota_guard(executor, state, SITE, 50 * MB, 0)         # 110 > 105
    assert caught.value.code == 'insufficient_space'
    assert 'quota' in caught.value.detail


def test_restore_guard_is_skipped_when_it_cannot_apply(quota_bin, tmp_path, monkeypatch):
    big = 10 ** 12
    executor = Exec(report_for(50))
    bh._restore_quota_guard(executor, object(), SITE, big)                         # no site_quota
    bh._restore_quota_guard(executor, QuotaState(None), SITE, big)                 # no subscription
    bh._restore_quota_guard(executor, QuotaState({'project': 10001, 'max_disk_mb': 0}), SITE, big)
    bh._restore_quota_guard(Exec(report_for(50, active=False)),
                            QuotaState({'project': 10001, 'max_disk_mb': 1}), SITE, big)
    monkeypatch.setattr(bh, 'QUOTA_HELPER', str(tmp_path / 'absent'))
    bh._restore_quota_guard(executor, QuotaState({'project': 10001, 'max_disk_mb': 1}), SITE, big)


def test_tree_bytes_counts_regular_files_without_following_links(tmp_path):
    (tmp_path / 'a').write_bytes(b'12345')
    (tmp_path / 'd').mkdir()
    (tmp_path / 'd' / 'b').write_bytes(b'123')
    os.symlink('/etc/passwd', tmp_path / 'link')
    assert bh._tree_bytes(tmp_path) == 8
    assert bh._tree_bytes(tmp_path / 'a') == 5
    assert bh._tree_bytes(tmp_path / 'missing') == 0


# ------------------------------------------------- DB-backed wiring (VM only)

from test_subscription_api import PW, create_sub, settle, subs  # noqa: E402,F401


def wait_for(predicate, timeout=10.0):
    """The site-ready hook runs in the job thread right after the job row is
    committed, so `settle` can return a moment before the quota apply finished."""
    import time
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(.02)
    return False


def applied(dsn, sub_id):
    return wait_for(lambda: row_of(dsn, sub_id)['quota_applied_at'] is not None)


def row_of(dsn, sub_id):
    with connect(dsn) as db:
        return db.execute('SELECT * FROM subscriptions WHERE id=%s', (sub_id,)).fetchone()


def test_every_new_subscription_gets_a_unique_project_from_10000(subs, helper):
    client, headers, dsn, _ = subs
    one = create_sub(client, headers['root'], 'one.example.test')
    two = create_sub(client, headers['root'], 'two.example.test', owner='u-c2')
    projects = [row_of(dsn, item['id'])['quota_project'] for item in (one, two)]
    assert all(isinstance(value, int) and value >= 10000 for value in projects)
    assert len(set(projects)) == 2


def test_missing_project_is_allocated_on_demand(subs, helper):
    client, headers, dsn, _ = subs
    sub = create_sub(client, headers['root'])
    with connect(dsn) as db:
        db.execute('UPDATE subscriptions SET quota_project=NULL WHERE id=%s', (sub['id'],))
        allocated = quota.ensure_project(db, sub['id'])
    assert allocated >= 10000
    assert row_of(dsn, sub['id'])['quota_project'] == allocated


def test_site_ready_tags_trees_and_sets_the_plan_limit(subs, helper):
    client, headers, dsn, _ = subs
    sub = create_sub(client, headers['root'])
    settle(client, headers['root'])
    assert applied(dsn, sub['id'])
    row = row_of(dsn, sub['id'])
    project = row['quota_project']
    assert row['quota_applied_at'] is not None and row['quota_error'] is None
    assigned = helper.args('assign')
    assert assigned and assigned[0]['project'] == project
    assert assigned[0]['paths'] == quota.site_paths(sub['site_id'])
    assert helper.args('limit')[0] == {'project': project, 'hard_mb': 538,
                                       'inodes': quota.inode_limit(512)}


def test_plan_change_and_sync_plan_move_the_limit(subs, helper):
    client, headers, dsn, _ = subs
    sub = create_sub(client, headers['root'], plan='small', hostname='plan.example.test')
    settle(client, headers['root'])
    assert applied(dsn, sub['id'])
    helper.calls.clear()
    with connect(dsn) as db:
        db.execute("UPDATE service_plans SET limits=jsonb_set(limits,'{max_disk_mb}','4096')"
                   " WHERE key='small'")
    response = client.post('/subscriptions/%s/sync-plan' % sub['id'],
                           headers=headers['root'], json={})
    assert response.status_code == 200, response.text
    project = row_of(dsn, sub['id'])['quota_project']
    assert helper.args('limit') == [{'project': project, 'hard_mb': 4301,
                                     'inodes': quota.inode_limit(4096)}]
    assert helper.args('assign') == []                 # trees are already tagged
    helper.calls.clear()
    patched = client.patch('/subscriptions/%s' % sub['id'], headers=headers['root'],
                           json={'limits_override': {'max_disk_mb': 1024}})
    assert patched.status_code == 200, patched.text
    assert helper.args('limit')[0]['hard_mb'] == 1076


def test_delete_clears_the_project_limit(subs, helper):
    client, headers, dsn, _ = subs
    sub = create_sub(client, headers['root'])
    settle(client, headers['root'])
    assert applied(dsn, sub['id'])
    project = row_of(dsn, sub['id'])['quota_project']
    response = client.delete('/subscriptions/%s?confirm=one.example.test' % sub['id'],
                             headers=headers['root'])
    assert response.status_code == 200, response.text
    assert helper.args('clear') == [{'project': project}]


def test_helper_failure_never_fails_provisioning_and_reconcile_repairs_it(subs, helper):
    client, headers, dsn, _ = subs
    helper.fail['assign'] = 'chattr failed'
    sub = create_sub(client, headers['root'])
    settle(client, headers['root'])
    assert wait_for(lambda: row_of(dsn, sub['id'])['quota_error'])
    with connect(dsn) as db:
        site = db.execute('SELECT state FROM sites WHERE id=%s', (sub['site_id'],)).fetchone()
    assert site['state'] == 'ready'                 # provisioning itself succeeded
    row = row_of(dsn, sub['id'])
    assert 'chattr failed' in row['quota_error'] and row['quota_applied_at'] is None
    helper.fail.clear()
    response = client.post('/admin/quota/reconcile', headers=headers['root'])
    assert response.status_code == 200, response.text
    assert response.json()['ok'] >= 1 and response.json()['failed'] == 0
    row = row_of(dsn, sub['id'])
    assert row['quota_error'] is None and row['quota_applied_at'] is not None


def test_inactive_host_keeps_the_soft_behaviour(subs, helper):
    client, headers, dsn, _ = subs
    helper.active = False
    sub = create_sub(client, headers['root'])
    settle(client, headers['root'])
    assert wait_for(lambda: 'assign' in helper.verbs())       # the hook ran and saw "inactive"
    row = row_of(dsn, sub['id'])
    assert row['quota_applied_at'] is None and row['quota_error'] is None
    data = client.get('/subscriptions/' + sub['id'], headers=headers['root']).json()
    assert data['usage']['disk_source'] == 'measured'
    assert data['disk_pool']['active'] is False
    status = client.get('/admin/quota/status', headers=headers['root']).json()
    # The schema also holds the legacy demo subscriptions seeded by migration 021.
    assert status['subscriptions']['total'] >= 1 and status['subscriptions']['applied'] == 0


def test_usage_and_alerts_follow_the_quota_report(subs, helper):
    client, headers, dsn, _ = subs
    sub = create_sub(client, headers['root'])
    settle(client, headers['root'])
    assert applied(dsn, sub['id'])
    project = row_of(dsn, sub['id'])['quota_project']

    def set_used(mb):
        helper.projects = {project: {'used_bytes': mb * MB, 'hard_bytes': 538 * MB,
                                     'files': 3, 'inode_hard': 1}}
        quota.reset_cache()

    def open_alerts():
        with connect(dsn) as db:
            return db.execute("SELECT * FROM alerts WHERE rule='disk_quota'"
                              " ORDER BY opened_at").fetchall()

    set_used(300)
    data = client.get('/subscriptions/' + sub['id'], headers=headers['root']).json()
    assert data['usage']['disk_bytes'] == 300 * MB and data['usage']['disk_source'] == 'quota'
    assert data['disk_pool']['percent'] == round(300 * 100 / 512, 2)
    assert client.post('/admin/quota/reconcile', headers=headers['root']).status_code == 200
    assert open_alerts() == []

    set_used(420)                                                    # 82 %
    client.post('/admin/quota/reconcile', headers=headers['root'])
    alerts = open_alerts()
    assert len(alerts) == 1 and alerts[0]['severity'] == 'warning'
    assert alerts[0]['status'] == 'open' and alerts[0]['threshold'] == 80
    with connect(dsn) as db:
        db.execute("UPDATE alerts SET status='acknowledged',acked_at=now()")
    set_used(515)                                                    # 100 %
    client.post('/admin/quota/reconcile', headers=headers['root'])
    alerts = open_alerts()
    assert len(alerts) == 1 and alerts[0]['severity'] == 'critical'
    assert alerts[0]['status'] == 'open' and alerts[0]['threshold'] == 100
    assert row_of(dsn, sub['id'])['quota_used_bytes'] == 515 * MB
    set_used(100)
    client.post('/admin/quota/reconcile', headers=headers['root'])
    assert open_alerts()[0]['status'] == 'resolved'


def test_quota_endpoints_are_superadmin_only(subs, helper):
    client, headers, _, _ = subs
    for name in ('r1', 'c1'):
        assert client.post('/admin/quota/reconcile', headers=headers[name]).status_code == 403
        assert client.get('/admin/quota/status', headers=headers[name]).status_code == 403
    assert client.post('/admin/quota/reconcile').status_code == 401


def test_disk_gates_use_the_quota_usage_and_unlimited_plans_never_block(subs, helper):
    client, headers, dsn, _ = subs
    sub = create_sub(client, headers['root'], plan='small', hostname='gate.example.test')
    settle(client, headers['root'])
    assert applied(dsn, sub['id'])
    project = row_of(dsn, sub['id'])['quota_project']
    helper.projects = {project: {'used_bytes': 3000 * MB}}          # over the 2048 MB plan
    quota.reset_cache()
    preview = client.get('/subscriptions/%s/capacity' % sub['id'], headers=headers['root']).json()
    assert preview['disk']['over'] is True and preview['disk']['source'] == 'quota'
    with connect(dsn) as db:
        db.execute("UPDATE subscriptions SET limits=jsonb_set(limits,'{max_disk_mb}','0')"
                   " WHERE id=%s", (sub['id'],))
    quota.reset_cache()
    preview = client.get('/subscriptions/%s/capacity' % sub['id'], headers=headers['root']).json()
    assert preview['disk']['over'] is False and preview['disk']['unlimited'] is True
