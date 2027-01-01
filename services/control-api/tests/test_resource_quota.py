"""Database and mail size limits (max_db_mb / max_mail_mb, 2026-12-16).

Pure tests run anywhere: fake DB, fake helpers, the root helper's SQL builders
with a mocked MariaDB/psql executor. The DB-backed block at the end needs
CONTROL_TEST_DATABASE_URL (self-skips locally).
"""
import contextlib
import json
import re
from pathlib import Path

import pytest
from fastapi import HTTPException

import db_helper
import notifications
import quota
import resource_quota as rq
import subscription_api

ROOT = Path(__file__).resolve().parents[3]
API = ROOT / 'services' / 'control-api'
SUB = 'cccccccc-3333-4333-8333-333333333333'
SUB2 = 'dddddddd-4444-4444-8444-444444444444'
SITE = 'aaaaaaaa-1111-4111-8111-111111111111'
SITE2 = 'bbbbbbbb-2222-4222-8222-222222222222'
MB = 1048576


class Cursor:
    def __init__(self, rows):
        self.rows = rows

    def fetchone(self):
        return self.rows[0] if self.rows else None

    def fetchall(self):
        return list(self.rows)


class FakeDB:
    """Routes SQL by substring (first match wins); records every statement."""

    def __init__(self, routes=None):
        self.routes = routes or {}
        self.calls = []

    def execute(self, sql, params=()):
        self.calls.append((' '.join(sql.split()), params))
        for needle, rows in self.routes.items():
            if needle in sql:
                return Cursor(rows(params) if callable(rows) else rows)
        return Cursor([])

    def transaction(self):
        return contextlib.nullcontext()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def sql(self, needle):
        return [(sql, params) for sql, params in self.calls if needle in sql]


def connector(db):
    return lambda: db


# ------------------------------------------------------------- semantics

def test_new_keys_are_optional_and_zero_means_unlimited():
    assert 'max_db_mb' in subscription_api.OPTIONAL_LIMIT_KEYS
    assert 'max_mail_mb' in subscription_api.OPTIONAL_LIMIT_KEYS
    base = {'max_sites': 1, 'max_domains': 5, 'max_addon': 0, 'max_subdomains': 0,
            'max_aliases': 1, 'max_disk_mb': 512, 'max_mailboxes': 5, 'max_databases': 3}
    # Existing plans have no key: normalised to 0 = unlimited, nothing changes.
    limits = subscription_api.plan_limits(dict(base))
    assert limits['max_db_mb'] == 0 and limits['max_mail_mb'] == 0
    assert rq.limit_mb(limits, 'max_db_mb') == 0
    assert subscription_api.plan_limits({**base, 'max_db_mb': 300})['max_db_mb'] == 300
    with pytest.raises(HTTPException):
        subscription_api.plan_limits({**base, 'max_mail_mb': -1})


def test_violations_count_measured_sizes_only_when_limited():
    usage = {'sites': 0, 'domains': 0, 'addon': 0, 'subdomains': 0, 'aliases': 0,
             'databases': 0, 'mailboxes': 0, 'disk_bytes': 0,
             'db_bytes': 300 * MB, 'mail_bytes': 50 * MB}
    limits = {'max_disk_mb': 0, 'max_sites': 9, 'max_domains': 9, 'max_addon': 0,
              'max_subdomains': 0, 'max_aliases': 0, 'max_mailboxes': 9, 'max_databases': 9}
    assert subscription_api._violations(usage, limits) == []
    blocked = subscription_api._violations(usage, {**limits, 'max_db_mb': 200, 'max_mail_mb': 100})
    assert [(v['limit'], v['current'], v['max']) for v in blocked] == [('max_db_mb', 300, 200)]


# -------------------------------------------------------- measurement

def test_db_sizes_group_by_site_subscription_and_ignore_orphans():
    rows = [{'site_id': SITE, 'name': 'db-aaaaaaaa-1', 'bytes': 10 * MB},
            {'site_id': SITE, 'name': 'db-aaaaaaaa-2', 'bytes': 5 * MB},
            {'site_id': SITE2, 'name': 'db-bbbbbbbb-1', 'bytes': 7 * MB},
            {'site_id': 'eeeeeeee-0000-4000-8000-000000000000', 'name': 'db-eeeeeeee-1',
             'bytes': 99 * MB},
            {'site_id': SITE, 'name': 'bad', 'bytes': 'x'}, 'garbage']
    totals = rq.group_db_sizes(rows, {SITE: SUB, SITE2: SUB2})
    assert totals == {SUB: 15 * MB, SUB2: 7 * MB}


def test_mail_usage_groups_by_domain_subscription():
    rows = [{'email': 'a@one.test', 'used_mb': 10}, {'email': 'b@ONE.test', 'used_mb': 5},
            {'email': 'c@two.test', 'domain': 'two.test', 'used_mb': 1},
            {'email': 'x@other.test', 'used_mb': 500}, {'email': 'n@one.test', 'used_mb': None}]
    totals = rq.group_mail_usage(rows, {'one.test': SUB, 'two.test': SUB2})
    assert totals == {SUB: 15 * MB, SUB2: 1 * MB}


def test_measure_databases_stores_every_live_subscription(monkeypatch):
    monkeypatch.setattr(rq, 'invoke_db_helper', lambda verb, *a: {
        'status': 'ok', 'databases': [{'site_id': SITE, 'name': 'db-aaaaaaaa-1', 'bytes': 3 * MB}]})
    db = FakeDB({'FROM sites WHERE subscription_id IS NOT NULL': [{'id': SITE, 'subscription_id': SUB}],
                 "FROM subscriptions WHERE status<>'deleted'": [{'id': SUB}, {'id': SUB2}]})
    assert rq.measure_databases(connector(db)) == {'db_measured': 2}
    updates = db.sql('UPDATE subscriptions SET db_used_bytes')
    assert [params for _, params in updates] == [(3 * MB, SUB), (0, SUB2)]


def test_measurement_is_skipped_when_helpers_are_unavailable(monkeypatch):
    monkeypatch.setattr(rq, 'invoke_db_helper', lambda *a: None)
    monkeypatch.setattr(rq, 'invoke_mail_helper', lambda *a: None)
    db = FakeDB()
    assert rq.measure_databases(connector(db))['db_skipped']
    assert rq.measure_mail(connector(db))['mail_skipped']
    assert not db.calls
    monkeypatch.setattr(rq, 'invoke_mail_helper', lambda *a: {'source': 'unavailable',
                                                               'mailboxes': []})
    assert rq.measure_mail(connector(db))['mail_skipped'] and not db.calls


def test_measure_mail_uses_the_quota_report(monkeypatch):
    seen = []

    def fake(action, payload):
        seen.append((action, payload))
        return {'status': 'ok', 'source': 'doveadm',
                'mailboxes': [{'email': 'a@one.test', 'domain': 'one.test', 'used_mb': 12}]}
    monkeypatch.setattr(rq, 'invoke_mail_helper', fake)
    db = FakeDB({'FROM domains': [{'domain': 'one.test', 'subscription_id': SUB}],
                 "FROM subscriptions WHERE status<>'deleted'": [{'id': SUB}]})
    rq.measure_mail(connector(db))
    assert seen == [('quota-report', {})]
    assert db.sql('UPDATE subscriptions SET mail_used_bytes')[0][1] == (12 * MB, SUB)


def test_helpers_are_off_under_pytest():
    assert rq.enabled() is False
    assert rq.invoke_db_helper('sizes') is None
    assert rq.invoke_mail_helper('quota-report', {}) is None
    with pytest.raises(ValueError):
        rq.invoke_db_helper('drop-everything')


# ------------------------------------------------- lock target (5 % slack)

@pytest.mark.parametrize('used_mb,locked,expected', [
    (99, False, False), (100, False, False), (105, False, False),   # up to 105 MB: no lock
    (106, False, True),                                              # above plan x 1.05
    (104, True, True), (100, True, True),                            # hysteresis keeps it
    (99, True, False),                                               # below plan: unlock
])
def test_lock_target_uses_five_percent_slack_and_hysteresis(used_mb, locked, expected):
    assert rq.lock_target(used_mb * MB, 100, locked) is expected


def test_unlimited_never_locks_and_releases_a_lock():
    assert rq.lock_target(10 ** 12, 0, False) is False
    assert rq.lock_target(10 ** 12, 0, True) is False


# --------------------------------------------- enforcement (mock executor)

def enforce_db(used_mb, limit_mb=100, locked=False, dbs=None):
    sub = {'id': SUB, 'limits': {'max_db_mb': limit_mb}, 'status': 'active',
           'db_used_bytes': used_mb * MB, 'db_write_locked': locked}
    state = {'sub': sub}
    rows = dbs if dbs is not None else [
        {'site_id': SITE, 'name': 'db-aaaaaaaa-1', 'write_locked': locked},
        {'site_id': SITE2, 'name': 'db-bbbbbbbb-1', 'write_locked': locked}]
    return FakeDB({'SELECT * FROM subscriptions WHERE id=': lambda p: [state['sub']],
                   'FROM site_databases d JOIN sites s': rows})


def test_over_hard_limit_locks_every_database_of_the_subscription(monkeypatch):
    calls = []
    monkeypatch.setattr(rq, 'invoke_db_helper',
                        lambda verb, site, name: calls.append((verb, site, name)) or {'status': 'ok'})
    db = enforce_db(120)
    result = rq.enforce_subscription(connector(db), SUB)
    assert result == {'status': 'ok', 'locked': True, 'changed': 2, 'failed': []}
    assert calls == [('write-lock', SITE, 'db-aaaaaaaa-1'), ('write-lock', SITE2, 'db-bbbbbbbb-1')]
    # Only this subscription's databases were listed.
    listed = db.sql('FROM site_databases d JOIN sites s')
    assert listed[0][1] == (SUB,) and 'WHERE s.subscription_id=%s' in listed[0][0]
    event = db.sql('INSERT INTO subscription_events')[0][1]
    assert event[2] == 'db_quota.lock'
    detail = json.loads(event[3])
    assert detail['databases'] == ['db-aaaaaaaa-1', 'db-bbbbbbbb-1'] and detail['hard_mb'] == 105


def test_enforcement_is_idempotent(monkeypatch):
    calls = []
    monkeypatch.setattr(rq, 'invoke_db_helper',
                        lambda *a: calls.append(a) or {'status': 'ok'})
    db = enforce_db(120, locked=True)       # already locked everywhere
    assert rq.enforce_subscription(connector(db), SUB) == {'status': 'ok', 'locked': True,
                                                          'changed': 0}
    assert calls == [] and not db.sql('INSERT INTO subscription_events')
    db = enforce_db(50, locked=False)       # under the limit, nothing locked
    assert rq.enforce_subscription(connector(db), SUB)['changed'] == 0 and calls == []


def test_drop_below_plan_restores_grants(monkeypatch):
    calls = []
    monkeypatch.setattr(rq, 'invoke_db_helper',
                        lambda verb, site, name: calls.append(verb) or {'status': 'ok'})
    db = enforce_db(80, locked=True)
    assert rq.enforce_subscription(connector(db), SUB)['locked'] is False
    assert calls == ['write-unlock', 'write-unlock']
    assert db.sql('INSERT INTO subscription_events')[0][1][2] == 'db_quota.unlock'


def test_new_database_under_a_lock_is_locked_too(monkeypatch):
    calls = []
    monkeypatch.setattr(rq, 'invoke_db_helper',
                        lambda verb, site, name: calls.append((verb, name)) or {'status': 'ok'})
    db = enforce_db(120, locked=True, dbs=[
        {'site_id': SITE, 'name': 'db-aaaaaaaa-1', 'write_locked': True},
        {'site_id': SITE, 'name': 'db-aaaaaaaa-2', 'write_locked': False}])
    rq.enforce_subscription(connector(db), SUB)
    assert calls == [('write-lock', 'db-aaaaaaaa-2')]


def test_helper_failure_is_recorded_and_retried(monkeypatch):
    def fake(verb, site, name):
        if name == 'db-bbbbbbbb-1':
            raise rq.SizeQuotaError('boom')
        return {'status': 'ok'}
    monkeypatch.setattr(rq, 'invoke_db_helper', fake)
    db = enforce_db(120)
    result = rq.enforce_subscription(connector(db), SUB)
    assert result['status'] == 'failed' and result['failed'] == ['db-bbbbbbbb-1']


def test_inactive_helper_changes_no_state(monkeypatch):
    monkeypatch.setattr(rq, 'invoke_db_helper', lambda *a: None)
    db = enforce_db(120)
    assert rq.enforce_subscription(connector(db), SUB)['status'] == 'inactive'
    assert not db.sql('UPDATE subscriptions') and not db.sql('INSERT INTO subscription_events')


# ------------------------------------------- root helper SQL (mock executor)

NAME = 'db-0d30fdca-1'
SITE_H = '0d30fdca-553b-4c75-b666-37bfc1531607'


def helper_env(monkeypatch, existing=''):
    sql, pg = [], []
    monkeypatch.setattr(db_helper, 'database_row', lambda site, name: {
        'id': '11111111-1111-4111-8111-111111111111', 'name': name, 'username': 'cp-0d30fd-1',
        'status': 'ready', 'account_host': 'localhost', 'write_locked': False})

    def mysql(text, timeout=90):
        if text.startswith('SELECT Host'):
            return ''                       # no remote addresses allowed
        sql.append(text)
        return existing if 'mysql.user' in text else ''

    def psql(query, params=(), timeout=30):
        pg.append((query, dict(params)))
        return '11111111-1111-4111-8111-111111111111'
    monkeypatch.setattr(db_helper, 'mysql', mysql)
    monkeypatch.setattr(db_helper, 'psql', psql)
    return sql, pg


def test_write_lock_sql_is_exact_and_scoped_to_one_database(monkeypatch):
    sql, pg = helper_env(monkeypatch)
    out = db_helper.write_lock(SITE_H, NAME, True)
    assert out['write_locked'] is True and out['accounts'] == 1
    assert sql[1] == (
        "GRANT SELECT, DELETE, DROP, SHOW VIEW, LOCK TABLES, CREATE TEMPORARY TABLES"
        " ON `db-0d30fdca-1`.* TO 'cp-0d30fd-1'@'localhost';\n"
        "REVOKE INSERT, UPDATE, CREATE, ALTER, INDEX, REFERENCES, CREATE VIEW, TRIGGER"
        " ON `db-0d30fdca-1`.* FROM 'cp-0d30fd-1'@'localhost';\n")
    assert pg[0][1]['locked'] == 'true' and pg[0][1]['site_id'] == SITE_H
    # Re-running issues the very same statements (GRANT first, so REVOKE always
    # finds the mysql.db row): idempotent.
    db_helper.write_lock(SITE_H, NAME, True)
    assert sql[3] == sql[1]
    for text in sql:
        assert '*.*' not in text and '`mysql`' not in text


def test_write_unlock_restores_the_original_privilege_list(monkeypatch):
    sql, pg = helper_env(monkeypatch)
    db_helper.write_lock(SITE_H, NAME, False)
    assert sql[1] == ('GRANT ' + db_helper.privilege_list() + " ON `db-0d30fdca-1`.*"
                      " TO 'cp-0d30fd-1'@'localhost';\n")
    assert pg[0][1]['locked'] == 'false'


def test_lock_includes_existing_import_and_web_accounts(monkeypatch):
    web = db_helper.web_account(NAME)
    sql, _ = helper_env(monkeypatch, existing='cp-0d30fd-1i\n' + web + '\n')
    assert db_helper.write_lock(SITE_H, NAME, True)['accounts'] == 3
    assert sql[1].count('REVOKE') == 3 and "'" + web + "'@'localhost'" in sql[1]


def test_lock_refuses_system_schemas_and_bad_names(monkeypatch):
    helper_env(monkeypatch)
    for bad in ('mysql', 'sys', 'information_schema', 'performance_schema'):
        with pytest.raises(db_helper.InvalidInput):
            db_helper.write_lock(SITE_H, bad, True)
    with pytest.raises(db_helper.InvalidInput):
        db_helper.write_lock(SITE_H, 'x`; DROP', True)


def test_lock_sets_are_a_partition_of_the_privileges():
    assert set(db_helper.LOCK_KEEP) | set(db_helper.LOCK_REVOKE) == set(db_helper.PRIVILEGES)
    assert not set(db_helper.LOCK_KEEP) & set(db_helper.LOCK_REVOKE)
    for write in ('insert', 'update', 'create', 'alter', 'index'):
        assert write in db_helper.LOCK_REVOKE
    for keep in ('select', 'delete', 'drop'):
        assert keep in db_helper.LOCK_KEEP


def test_sizes_reports_only_registered_databases_never_system_schemas(monkeypatch):
    seen = []
    monkeypatch.setattr(db_helper, 'psql_json', lambda q, p=(): [
        {'site_id': SITE_H, 'name': NAME}, {'site_id': SITE_H, 'name': 'mysql'},
        {'site_id': SITE_H, 'name': 'db-0d30fdca-2'}])

    def mysql(text, timeout=90):
        seen.append(text)
        return NAME + '\t4096\nother-db\t999\nmysql\t5\n'
    monkeypatch.setattr(db_helper, 'mysql', mysql)
    out = db_helper.sizes()
    assert out['databases'] == [{'site_id': SITE_H, 'name': NAME, 'bytes': 4096},
                                {'site_id': SITE_H, 'name': 'db-0d30fdca-2', 'bytes': 0}]
    query = seen[0]
    assert "table_schema IN ('db-0d30fdca-1','db-0d30fdca-2')" in query
    assert "NOT IN ('mysql','information_schema','performance_schema','sys')" in query
    assert 'data_length+index_length' in query


def test_verify_accepts_the_locked_grant_set():
    text = ("GRANT USAGE ON *.* TO `u`@`localhost`\n"
            "GRANT SELECT, DELETE, DROP, SHOW VIEW, LOCK TABLES, CREATE TEMPORARY TABLES"
            " ON `shop-db`.* TO `u`@`localhost`")
    assert db_helper.grant_report(text, 'shop-db', locked=True)['ok'] is True
    assert db_helper.grant_report(text, 'shop-db')['ok'] is False


def test_new_verbs_have_arity_and_anchored_sudoers():
    assert db_helper.ARITY['sizes'] == 0
    assert db_helper.ARITY['write-lock'] == 2 and db_helper.ARITY['write-unlock'] == 2
    sudoers = (API / 'sudoers').read_text()
    assert 'cloudpanel-db-helper ^sizes$' in sudoers
    assert ('cloudpanel-db-helper ^write-lock [0-9a-f-]{36} [a-z][a-z0-9-]{2,30}$'
            in sudoers)
    assert ('cloudpanel-db-helper ^write-unlock [0-9a-f-]{36} [a-z][a-z0-9-]{2,30}$'
            in sudoers)
    deploy = (ROOT / 'ops' / 'deploy-control-api.sh').read_text()
    assert "'services/control-api/resource_quota.py|/opt/cloudpanel-control/api/resource_quota.py'" in deploy
    install = [line for line in deploy.splitlines()
               if line.startswith('install -m 644 services/control-api/deployment.py')]
    assert install and ' services/control-api/resource_quota.py ' in install[0]


# ------------------------------------------------------------ mail pool

def mail_db(boxes):
    return FakeDB({'FROM mailboxes mb JOIN mail_domains md': boxes})


def test_mail_pool_counts_bounded_quotas_and_unlimited_boxes_separately():
    db = mail_db([{'id': 1, 'quota_mb': 300}, {'id': 2, 'quota_mb': 0}, {'id': 3, 'quota_mb': 200}])
    pool = rq.mail_pool(db, SUB, {'max_mail_mb': 1000})
    assert pool == {'limit_mb': 1000, 'allocated_mb': 500, 'unlimited_boxes': 1,
                    'remaining_mb': 500}
    assert rq.mail_pool(db, SUB, {'max_mail_mb': 1000}, exclude_id=1)['remaining_mb'] == 800


def test_mail_pool_refuses_a_box_beyond_the_remaining_pool():
    db = mail_db([{'id': 1, 'quota_mb': 900}])
    limits = {'max_mail_mb': 1000}
    assert rq.mailbox_quota(db, SUB, limits, 100) == 100
    with pytest.raises(HTTPException) as caught:
        rq.mailbox_quota(db, SUB, limits, 101)
    assert caught.value.status_code == 409 and 'en fazla 100 MB' in caught.value.detail


def test_default_quota_takes_the_remaining_share_and_full_pool_refuses():
    limits = {'max_mail_mb': 1000}
    assert rq.mailbox_quota(mail_db([]), SUB, limits, 1024, explicit=False) == 1000
    assert rq.mailbox_quota(mail_db([{'id': 1, 'quota_mb': 400}]), SUB, limits, 1024,
                            explicit=False) == 600
    with pytest.raises(HTTPException) as caught:
        rq.mailbox_quota(mail_db([{'id': 1, 'quota_mb': 1000}]), SUB, limits, 1024,
                         explicit=False)
    assert caught.value.status_code == 409 and 'Posta alanı doldu' in caught.value.detail


def test_unlimited_quota_is_refused_only_under_a_mail_limit():
    with pytest.raises(HTTPException):
        rq.mailbox_quota(mail_db([]), SUB, {'max_mail_mb': 1000}, 0)
    assert rq.mailbox_quota(mail_db([]), SUB, {'max_mail_mb': 0}, 0) == 0
    assert rq.mailbox_quota(mail_db([]), None, None, 0) == 0


def test_raising_is_checked_lowering_and_bounding_are_always_allowed():
    db = mail_db([{'id': 1, 'quota_mb': 600}, {'id': 2, 'quota_mb': 400}])
    limits = {'max_mail_mb': 1000}
    assert rq.mailbox_quota(db, SUB, limits, 300, mailbox_id=1, current=600) == 300
    assert rq.mailbox_quota(db, SUB, limits, 600, mailbox_id=1, current=600) == 600
    with pytest.raises(HTTPException):
        rq.mailbox_quota(db, SUB, limits, 601, mailbox_id=1, current=600)
    # Over-allocated already (limit set later): bounding an unlimited box is fine.
    db = mail_db([{'id': 1, 'quota_mb': 0}, {'id': 2, 'quota_mb': 1000}])
    assert rq.mailbox_quota(db, SUB, limits, 50, mailbox_id=1, current=0) == 50


# ------------------------------------------------------------- DB admission

def sub_db(**row):
    base = {'id': SUB, 'limits': {'max_db_mb': 100}, 'db_used_bytes': 10 * MB,
            'db_write_locked': False}
    base.update(row)
    return FakeDB({'SELECT * FROM subscriptions WHERE id=': [base]})


def test_new_database_is_refused_when_the_pool_is_full_or_locked():
    assert rq.database_size_error(sub_db(), SUB) is None
    assert 'Veritabanı alanı doldu' in rq.database_size_error(sub_db(db_used_bytes=100 * MB), SUB)
    assert rq.database_size_error(sub_db(db_write_locked=True), SUB)
    assert rq.database_size_error(sub_db(limits={}, db_used_bytes=10 ** 12), SUB) is None
    assert rq.database_size_error(sub_db(), None) is None
    assert 'İçe aktarma' in rq.import_size_error(sub_db(db_write_locked=True), SUB)


# ---------------------------------------------------------------- alerts

def alert_db(existing=None):
    return FakeDB({'SELECT id,detail FROM alerts': [existing] if existing else [],
                   'SELECT d.site_id AS site_id': [{'site_id': SITE}]})


@pytest.mark.parametrize('used_mb,level,severity', [(80, 80, 'warning'), (90, 90, 'warning'),
                                                     (100, 100, 'critical')])
def test_size_alerts_use_their_own_rule_and_fingerprint(used_mb, level, severity):
    for rule, label in ((rq.DB_RULE, rq.DB_LABEL), (rq.MAIL_RULE, rq.MAIL_LABEL)):
        db = alert_db()
        assert quota.evaluate_alert(db, SUB, 'one.test', used_mb * MB, 100,
                                    rule=rule, label=label) is True
        params = db.sql('INSERT INTO alerts')[0][1]
        assert params[0] == quota.alert_fingerprint(SUB, rule) != quota.alert_fingerprint(SUB)
        assert params[1:3] == (rule, severity) and params[8] == level
        assert params[5].startswith(label + ' %' + str(level))


def test_below_80_and_unlimited_never_alert():
    db = alert_db()
    assert quota.evaluate_alert(db, SUB, 'h', 79 * MB, 100, rule=rq.DB_RULE) is False
    assert quota.evaluate_alert(db, SUB, 'h', 10 ** 12, 0, rule=rq.MAIL_RULE) is False
    assert not db.sql('INSERT INTO alerts')


def test_evaluate_alerts_checks_both_pools_per_subscription():
    rows = [{'id': SUB, 'limits': {'max_db_mb': 100, 'max_mail_mb': 100},
             'db_used_bytes': 95 * MB, 'mail_used_bytes': 10 * MB, 'hostname': 'one.test'}]
    db = FakeDB({'SELECT s.*,d.hostname': rows, 'SELECT id,detail FROM alerts': [],
                 'SELECT d.site_id AS site_id': [{'site_id': SITE}]})
    assert rq.evaluate_alerts(connector(db)) == {'size_alerts': 1}
    assert db.sql('INSERT INTO alerts')[0][1][1] == 'db_quota'


def test_customer_mail_and_scoping_cover_the_new_rules():
    assert {'db_quota', 'mail_quota'} <= set(notifications.CUSTOMER_MAIL_EXCLUDED_RULES)
    assert notifications.QUOTA_ALERT_KINDS['db_quota'][0] == 'database'
    assert notifications.QUOTA_ALERT_KINDS['mail_quota'][0] == 'mail'
    import site_alerts_api
    assert "'db_quota'" in site_alerts_api.RESOLVED and "'mail_quota'" in site_alerts_api.RESOLVED
    import mail_templates
    assert mail_templates.QUOTA_KINDS['database'] and mail_templates.QUOTA_KINDS['mail']


def test_cycle_never_raises(monkeypatch):
    def boom(connect):
        raise RuntimeError('x')
    for name in ('measure_databases', 'enforce_databases', 'measure_mail', 'evaluate_alerts'):
        monkeypatch.setattr(rq, name, boom)
    out = rq.cycle(lambda: None)
    assert out  # every step reported its failure, none escaped


# ------------------------------------------------------------- UI static

def test_ui_has_plan_fields_override_and_pool_bars():
    app = (API / 'static' / 'app.js').read_text()
    assert "['max_db_mb',N_('Veritabanı toplamı (MB)')]" in app
    assert "['max_mail_mb',N_('Posta toplamı (MB)')]" in app
    assert 'UI_PLAN_HELP' in app and 'data-size-form' in app
    assert "limits_override:{max_db_mb:db,max_mail_mb:ml}" in app
    assert 'function uiSubSizePool' in app and "'Veritabanı'):t('Posta'" in app
    assert "item(t('Veritabanı toplamı'" in app and "item(t('Posta toplamı'" in app
    assert 'db_quota:' in app and 'mail_quota:' in app
    alerts = (API / 'static' / 'views' / 'site-alerts.js').read_text()
    assert 'db_quota:' in alerts and 'mail_quota:' in alerts


def test_migration_066_only_adds_columns():
    text = (API / 'migrations' / '066_db_mail_size_limits.sql').read_text()
    assert 'VALUES (66)' in text
    assert re.search(r'ADD COLUMN IF NOT EXISTS write_locked boolean NOT NULL DEFAULT false', text)
    assert 'UPDATE ' not in text and 'service_plans' not in text


# ------------------------------------------------ DB-backed wiring (VM only)

from test_subscription_api import create_sub, subs  # noqa: E402,F401
from database import connect  # noqa: E402


def test_existing_subscriptions_stay_unlimited_and_report_sizes(subs):
    client, headers, dsn, _ = subs
    sub = create_sub(client, headers['root'], 'size.example.test')
    detail = client.get('/subscriptions/' + sub['id'], headers=headers['root']).json()
    assert detail['usage']['db_bytes'] == 0 and detail['usage']['mail_bytes'] == 0
    pools = detail['size_pools']
    assert pools['db']['unlimited'] and pools['mail']['unlimited']
    with connect(dsn) as db:
        db.execute('UPDATE subscriptions SET db_used_bytes=%s WHERE id=%s', (300 * MB, sub['id']))
    refused = client.patch('/subscriptions/' + sub['id'], headers=headers['root'],
                           json={'limits_override': {'max_db_mb': 100}})
    assert refused.status_code == 409
    ok = client.patch('/subscriptions/' + sub['id'], headers=headers['root'],
                      json={'limits_override': {'max_db_mb': 500, 'max_mail_mb': 200}})
    assert ok.status_code == 200 and ok.json()['limits']['max_db_mb'] == 500
    detail = client.get('/subscriptions/' + sub['id'], headers=headers['root']).json()
    assert detail['size_pools']['db']['limit_mb'] == 500
    assert detail['size_pools']['db']['used_bytes'] == 300 * MB
