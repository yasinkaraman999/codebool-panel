"""Per-plan resource profile against PostgreSQL (migration 065).

Self-skips without CONTROL_TEST_DATABASE_URL. Covers the backfill, plan CRUD
validation, admission with plan values, the subscription snapshot, and
"Planı eşitle" applying (and clamping) values on existing sites.
"""
import json

from database import connect
from provisioning import php_settings, profile_template
from test_subscription_api import create_sub, settle, subs  # noqa: F401

MICRO = profile_template('micro')
SMALL = profile_template('small')
CUSTOM = {**SMALL, 'ram_mb': 768, 'cpu_percent': 40, 'php_max_children': 6,
          'php_memory_limit_mb': 384, 'upload_max_mb': 12, 'post_max_mb': 14,
          'request_timeout_s': 90, 'container_ram_mb': 192, 'container_cpu_millis': 400,
          'reserve_ram_mb': 160, 'reserve_cpu_millis': 300}


class FakePhp:
    def __init__(self, fail=False):
        self.calls, self.fail = [], fail

    def __call__(self, verb, site_id):
        self.calls.append((verb, site_id))
        if self.fail:
            raise RuntimeError('helper failed')
        return {'status': 'ok'}


def php_row(dsn, site_id):
    with connect(dsn) as db:
        return db.execute('SELECT * FROM site_php_settings WHERE site_id=%s',
                          (site_id,)).fetchone()


def make_plan(client, headers, key, values=None, profile=None):
    limits = client.get('/service-plans', headers=headers['root']).json()['plans']
    limits = next(p for p in limits if p['key'] == 'small')['limits']
    body = {'key': key, 'name': key.title(), 'limits': limits}
    if values is not None:
        body['profile_values'] = values
    if profile is not None:
        body['profile'] = profile
    return client.post('/service-plans', headers=headers['root'], json=body)


def test_backfill_equals_old_profiles(subs):
    client, headers, dsn, _ = subs
    with connect(dsn) as db:
        rows = {row['key']: row for row in db.execute(
            'SELECT key,profile,profile_values FROM service_plans').fetchall()}
    assert rows['micro']['profile_values'] == MICRO
    assert rows['small']['profile_values'] == SMALL
    assert rows['legacy']['profile_values'] == MICRO
    plans = {p['key']: p for p in client.get('/service-plans', headers=headers['root'])
             .json()['plans']}
    assert plans['small']['profile_template'] == 'small'
    assert plans['small']['runtime']['php']['max_children'] == 8
    data = client.get('/service-plans', headers=headers['root']).json()
    assert data['profile_templates'] == {'micro': MICRO, 'small': SMALL}
    assert data['profile_bounds']['ram_mb'] == [128, 4096]


def test_plan_crud_validates_and_stores_values(subs):
    client, headers, _, _ = subs
    created = make_plan(client, headers, 'custom-one', CUSTOM)
    assert created.status_code == 201, created.text
    plan = created.json()
    assert plan['profile_values'] == CUSTOM and plan['profile_template'] == 'custom'
    assert plan['runtime']['php']['max_children'] == 6
    assert plan['runtime']['container'] == {'ram_mb': 192, 'cpu_millis': 400}
    bad = make_plan(client, headers, 'bad-one', {**CUSTOM, 'post_max_mb': 4})
    assert bad.status_code == 422 and 'POST sınırı' in bad.text
    assert client.get('/service-plans', headers=headers['root']).json()['plans'] and \
        not any(p['key'] == 'bad-one' for p in
                client.get('/service-plans', headers=headers['root']).json()['plans'])
    # Choosing a template fills the values.
    patched = client.patch('/service-plans/custom-one', headers=headers['root'],
                           json={'profile': 'micro'})
    assert patched.status_code == 200 and patched.json()['profile_values'] == MICRO
    out_of_range = client.patch('/service-plans/custom-one', headers=headers['root'],
                                json={'profile_values': {**MICRO, 'php_max_children': 40}})
    assert out_of_range.status_code == 422 and 'arasında olmalı' in out_of_range.text
    # A plain template plan behaves as before.
    assert make_plan(client, headers, 'tpl-one', profile='small').json()['profile_values'] == SMALL


def test_new_subscription_uses_plan_values_and_snapshots_them(subs):
    client, headers, dsn, _ = subs
    assert make_plan(client, headers, 'custom-two', CUSTOM).status_code == 201
    body = create_sub(client, headers['root'], 'custom.example.test', plan='custom-two')
    with connect(dsn) as db:
        site = db.execute('SELECT ram_mb,cpu_millis,profile FROM sites WHERE id=%s',
                          (body['site_id'],)).fetchone()
        sub = db.execute('SELECT profile_values FROM subscriptions WHERE id=%s',
                         (body['id'],)).fetchone()
    assert (site['ram_mb'], site['cpu_millis']) == (160, 300)
    assert sub['profile_values'] == CUSTOM
    row = php_row(dsn, body['site_id'])
    for key, value in php_settings(CUSTOM).items():
        assert row[key] == value, key
    assert row['request_terminate_timeout'] == 95
    cap = client.get('/subscriptions/' + body['id'] + '/capacity', headers=headers['root']).json()
    assert cap['host']['requested'] == {'ram_mb': 160, 'cpu_millis': 300}
    settle(client, headers['root'])


def test_small_subscription_is_unchanged_by_the_migration_and_a_noop_sync(subs):
    client, headers, dsn, _ = subs
    fake = FakePhp()
    client.app.state.profile_php_helper = fake
    body = create_sub(client, headers['root'], 'stays.example.test', plan='small')
    settle(client, headers['root'])
    before = php_row(dsn, body['site_id'])
    result = client.post('/subscriptions/' + body['id'] + '/sync-plan',
                         headers=headers['root'], json={})
    assert result.status_code == 200, result.text
    assert result.json()['profile']['diff'] == {}
    assert fake.calls == []
    after = php_row(dsn, body['site_id'])
    assert {k: after[k] for k in php_settings(SMALL)} == {k: before[k] for k in php_settings(SMALL)}
    assert {k: after[k] for k in php_settings(SMALL)} == php_settings(SMALL)


def test_plan_edit_reaches_sites_only_through_sync_and_clamps(subs):
    client, headers, dsn, _ = subs
    fake = FakePhp()
    client.app.state.profile_php_helper = fake
    assert make_plan(client, headers, 'grow', profile='small').status_code == 201
    body = create_sub(client, headers['root'], 'grow.example.test', plan='grow')
    settle(client, headers['root'])
    site_id = body['site_id']
    # A superadmin override below the plan (upload) and one that will be above
    # the new ceiling (workers).
    with connect(dsn) as db:
        db.execute("UPDATE site_php_settings SET upload_max_filesize_mb=4,post_max_size_mb=20,"
                   "max_children=8,overridden_by='u-root' WHERE site_id=%s", (site_id,))
    lower = {**SMALL, 'php_max_children': 5, 'post_max_mb': 12, 'upload_max_mb': 10,
             'reserve_ram_mb': 200, 'reserve_cpu_millis': 400}
    assert client.patch('/service-plans/grow', headers=headers['root'],
                        json={'profile_values': lower}).status_code == 200
    # The plan edit alone changes nothing on the subscription.
    assert php_row(dsn, site_id)['max_children'] == 8
    dry = client.post('/subscriptions/' + body['id'] + '/sync-plan', headers=headers['root'],
                      json={'dry_run': True}).json()
    assert dry['profile']['diff']['php_max_children'] == {'from': 8, 'to': 5}
    assert fake.calls == []
    applied = client.post('/subscriptions/' + body['id'] + '/sync-plan',
                          headers=headers['root'], json={})
    assert applied.status_code == 200, applied.text
    site = next(s for s in applied.json()['profile']['sites'] if s['site_id'] == site_id)
    assert site['php']['status'] == 'applied'
    assert set(site['php']['clamped']) >= {'max_children', 'post_max_size_mb'}
    assert fake.calls == [('apply', site_id)]
    row = php_row(dsn, site_id)
    assert row['max_children'] == 5               # above the ceiling: clamped
    assert row['upload_max_filesize_mb'] == 4     # under the ceiling: preserved
    assert row['post_max_size_mb'] == 12
    with connect(dsn) as db:
        reserved = db.execute('SELECT ram_mb,cpu_millis FROM sites WHERE id=%s',
                              (site_id,)).fetchone()
        snapshot = db.execute('SELECT profile_values FROM subscriptions WHERE id=%s',
                              (body['id'],)).fetchone()['profile_values']
    assert (reserved['ram_mb'], reserved['cpu_millis']) == (200, 400)
    assert snapshot == lower


def test_failed_php_apply_restores_the_previous_row(subs):
    client, headers, dsn, _ = subs
    client.app.state.profile_php_helper = FakePhp(fail=True)
    assert make_plan(client, headers, 'shaky', profile='small').status_code == 201
    body = create_sub(client, headers['root'], 'shaky.example.test', plan='shaky')
    settle(client, headers['root'])
    assert client.patch('/service-plans/shaky', headers=headers['root'],
                        json={'profile_values': CUSTOM}).status_code == 200
    result = client.post('/subscriptions/' + body['id'] + '/sync-plan',
                         headers=headers['root'], json={}).json()['profile']
    assert result['failed'] == [body['site_id']]
    assert php_row(dsn, body['site_id'])['max_children'] == 8


def test_plan_change_applies_the_new_plan_profile(subs):
    client, headers, dsn, _ = subs
    client.app.state.profile_php_helper = FakePhp()
    assert make_plan(client, headers, 'bigger', CUSTOM).status_code == 201
    body = create_sub(client, headers['root'], 'move.example.test', plan='small')
    settle(client, headers['root'])
    moved = client.patch('/subscriptions/' + body['id'], headers=headers['root'],
                         json={'plan_key': 'bigger'})
    assert moved.status_code == 200, moved.text
    assert moved.json()['profile_values'] == CUSTOM
    assert php_row(dsn, body['site_id'])['max_children'] == 6


def test_migration_backfills_subscriptions_from_their_plan(subs):
    client, headers, dsn, _ = subs
    body = create_sub(client, headers['root'], 'old.example.test', plan='small')
    migration = (__import__('pathlib').Path(__file__).parents[1] / 'migrations'
                 / '065_plan_resource_profile.sql').read_text()
    with connect(dsn) as db:
        db.execute('UPDATE subscriptions SET profile_values=NULL WHERE id=%s', (body['id'],))
        db.execute(migration)
        row = db.execute('SELECT profile_values FROM subscriptions WHERE id=%s',
                         (body['id'],)).fetchone()
    assert row['profile_values'] == SMALL
    assert json.dumps(row['profile_values'], sort_keys=True) == json.dumps(SMALL, sort_keys=True)
    settle(client, headers['root'])
