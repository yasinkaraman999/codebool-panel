"""User preferences: GET/PUT /me/preferences (migration 068, preferences_api).

Unit tests drive the router with a fake connection (no PostgreSQL); the DB
tests at the bottom run the real app and skip without CONTROL_TEST_DATABASE_URL.
"""
import secrets
from pathlib import Path

import pytest
from fastapi import FastAPI, HTTPException, Request
from fastapi.testclient import TestClient

import preferences_api
from preferences_api import (PAGE_SIZES, THEMES,
                             install_preferences)

BASE = Path(__file__).resolve().parents[1]
MIGRATION = (BASE / 'migrations' / '068_user_preferences.sql').read_text()


class FakeResult:
    def __init__(self, row):
        self.row = row

    def fetchone(self):
        return self.row


class FakeDB:
    """Just enough of a psycopg connection for preferences_api."""

    def __init__(self, store):
        self.store = store

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def execute(self, sql, params=()):
        if sql.startswith('SELECT'):
            row = self.store.get(params[0])
            return FakeResult(dict(row) if row else None)
        if sql.startswith('INSERT INTO user_preferences'):
            user_id, theme, language, page_size, landing = params
            assert theme in THEMES and language in preferences_api.SUPPORTED_LANGUAGES
            assert page_size in PAGE_SIZES
            self.store[user_id] = {'theme': theme, 'language': language,
                                   'page_size': page_size, 'landing_page': landing}
            return FakeResult(None)
        raise AssertionError('unexpected SQL: ' + sql)


USERS = {
    'admin': {'id': 'u-admin', 'role': 'superadmin'},
    'cust': {'id': 'u-cust', 'role': 'customer'},
    'res': {'id': 'u-res', 'role': 'reseller'},
    # authenticate() returns the *impersonated* user for an impersonation
    # session, with impersonator_id set.
    'imp': {'id': 'u-cust', 'role': 'customer', 'impersonator_id': 'u-admin'},
    'legacy': {'id': None, 'role': 'superadmin', 'legacy': True},
}


@pytest.fixture
def client():
    store = {}
    app = FastAPI()

    def authenticate(request: Request):
        name = request.headers.get('x-user')
        if name not in USERS:
            raise HTTPException(401, 'no session')
        return USERS[name]

    install_preferences(app, lambda: FakeDB(store), authenticate)
    with TestClient(app) as c:
        c.store = store
        yield c


def as_(name):
    return {'x-user': name}


def test_defaults_without_a_row(client):
    r = client.get('/me/preferences', headers=as_('cust'))
    assert r.status_code == 200
    body = r.json()
    assert body['preferences'] == {'theme': 'system', 'language': 'tr',
                                   'page_size': 25, 'landing_page': None}
    assert body['stored'] is False
    assert body['options']['themes'] == ['system', 'light', 'dark']
    assert body['options']['page_sizes'] == [10, 25, 50, 100]
    assert body['options']['languages'] == [
        {'code': 'tr', 'label': 'Türkçe'}, {'code': 'en', 'label': 'English'}]


def test_requires_authentication(client):
    assert client.get('/me/preferences').status_code == 401
    assert client.put('/me/preferences', json={'theme': 'dark'}).status_code == 401


def test_partial_put_upserts_and_keeps_other_fields(client):
    r = client.put('/me/preferences', headers=as_('res'), json={'theme': 'dark'})
    assert r.status_code == 200, r.text
    assert r.json()['preferences']['theme'] == 'dark' and r.json()['stored'] is True
    r = client.put('/me/preferences', headers=as_('res'),
                   json={'page_size': 50, 'landing_page': 'domains'})
    prefs = r.json()['preferences']
    assert prefs == {'theme': 'dark', 'language': 'tr', 'page_size': 50,
                     'landing_page': 'domains'}
    got = client.get('/me/preferences', headers=as_('res')).json()
    assert got['preferences'] == prefs and got['stored'] is True
    # empty landing page clears it back to the role default
    cleared = client.put('/me/preferences', headers=as_('res'), json={'landing_page': ''})
    assert cleared.json()['preferences']['landing_page'] is None
    assert cleared.json()['preferences']['page_size'] == 50


def test_rows_are_self_scoped(client):
    client.put('/me/preferences', headers=as_('admin'), json={'theme': 'light', 'page_size': 100})
    assert client.get('/me/preferences', headers=as_('cust')).json()['preferences']['page_size'] == 25
    assert set(client.store) == {'u-admin'}


def test_impersonation_reads_and_writes_the_impersonated_user(client):
    client.put('/me/preferences', headers=as_('cust'), json={'page_size': 10})
    seen = client.get('/me/preferences', headers=as_('imp')).json()['preferences']
    assert seen['page_size'] == 10
    assert client.put('/me/preferences', headers=as_('imp'), json={'theme': 'dark'}).status_code == 200
    assert client.store['u-cust']['theme'] == 'dark'
    assert 'u-admin' not in client.store


def test_legacy_token_gets_defaults_but_cannot_save(client):
    assert client.get('/me/preferences', headers=as_('legacy')).json()['stored'] is False
    assert client.put('/me/preferences', headers=as_('legacy'), json={'theme': 'dark'}).status_code == 409


@pytest.mark.parametrize('body', [
    {'theme': 'blue'},
    {'language': 'de'},            # not in SUPPORTED_LANGUAGES
    {'language': 'xx'},
    {'page_size': 20},
    {'page_size': '25; DROP'},
    {'landing_page': '../etc'},
    {'landing_page': 'Domains'},
    {'landing_page': '1abc'},
    {'landing_page': 'a' * 41},
    {'landing_page': 'javascript:alert(1)'},
    {'unknown': 1},
])
def test_invalid_values_are_rejected(client, body):
    r = client.put('/me/preferences', headers=as_('cust'), json=body)
    assert r.status_code == 422, (body, r.text)
    assert client.store == {}


def test_adding_a_language_is_one_line(monkeypatch, client):
    """The validator and the options read SUPPORTED_LANGUAGES at call time."""
    monkeypatch.setattr(preferences_api, 'SUPPORTED_LANGUAGES', ('tr', 'en'))
    r = client.put('/me/preferences', headers=as_('cust'), json={'language': 'en'})
    assert r.status_code == 200 and r.json()['preferences']['language'] == 'en'
    assert {'code': 'en', 'label': 'English'} in r.json()['options']['languages']
    # removing it again falls back to the source language on read
    monkeypatch.setattr(preferences_api, 'SUPPORTED_LANGUAGES', ('tr',))
    assert client.get('/me/preferences', headers=as_('cust')).json()['preferences']['language'] == 'tr'


def test_migration_shape():
    assert 'CREATE TABLE IF NOT EXISTS user_preferences' in MIGRATION
    assert 'user_id      text PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE' in MIGRATION
    assert "DEFAULT 'system' CHECK (theme IN ('system','light','dark'))" in MIGRATION
    assert "language     text NOT NULL DEFAULT 'tr'" in MIGRATION
    assert 'DEFAULT 25 CHECK (page_size IN (10,25,50,100))' in MIGRATION
    assert 'landing_page text CHECK (landing_page IS NULL' in MIGRATION
    assert 'updated_at   timestamptz NOT NULL DEFAULT now()' in MIGRATION
    assert 'GRANT SELECT, INSERT, UPDATE, DELETE ON user_preferences TO controlapi' in MIGRATION


def test_app_and_deploy_wiring():
    app = (BASE / 'app.py').read_text()
    assert 'from preferences_api import install_preferences' in app
    assert 'install_preferences(app, connect, authenticate)' in app
    deploy = (BASE.parents[1] / 'ops' / 'deploy-control-api.sh').read_text()
    assert "'services/control-api/preferences_api.py|/opt/cloudpanel-control/api/preferences_api.py'" in deploy
    assert 'GRANT SELECT, INSERT, UPDATE, DELETE ON user_preferences TO controlapi;' in deploy
    impersonation = (BASE / 'impersonation.py').read_text()
    assert '/me/preferences' not in impersonation


# ---------------------------------------------------------------- PostgreSQL

def test_db_preferences_roundtrip_cascade_and_impersonation(pg_dsn):
    from admin import bootstrap
    from app import create_app
    from database import connect

    base = 'http://127.0.0.1:18880'
    password = secrets.token_urlsafe(24)
    with connect(pg_dsn) as db:
        bootstrap(db, 'admin', password)
    with TestClient(create_app(dsn=pg_dsn, runner=lambda *a: {'ok': True}), base_url=base) as c:
        c.get('/browser/session')
        h = {'Origin': base, 'X-CSRF-Token': c.cookies['control_csrf']}
        assert c.post('/browser/login', json={'username': 'admin', 'password': password},
                      headers=h).status_code == 200
        res = c.post('/users', headers=h, json={'username': 'pref-res', 'password': password,
                                                'role': 'reseller'}).json()
        assert c.put('/resellers/' + res['id'] + '/quota', headers=h,
                     json={'max_customers': 2, 'max_sites': 1, 'ram_mb': 256,
                           'cpu_millis': 500}).status_code == 200
        cust = c.post('/users', headers=h, json={'username': 'pref-cust', 'password': password,
                                                 'role': 'customer', 'reseller_id': res['id']}).json()

        first = c.get('/me/preferences').json()
        assert first['stored'] is False and first['preferences']['theme'] == 'system'
        saved = c.put('/me/preferences', headers=h,
                      json={'theme': 'dark', 'page_size': 100, 'landing_page': 'customers'})
        assert saved.status_code == 200, saved.text
        assert c.get('/me/preferences').json()['preferences'] == {
            'theme': 'dark', 'language': 'tr', 'page_size': 100, 'landing_page': 'customers'}
        assert c.put('/me/preferences', headers=h, json={'page_size': 30}).status_code == 422

        # impersonation reads/writes the customer's own row, not the operator's
        assert c.post('/browser/impersonation/start', headers=h,
                      json={'user_id': cust['id']}).status_code == 200
        assert c.get('/me/preferences').json()['stored'] is False
        assert c.put('/me/preferences', headers=h, json={'theme': 'light'}).status_code == 200
        assert c.post('/browser/impersonation/stop', headers=h).json()['restored'] is True
        assert c.get('/me/preferences').json()['preferences']['theme'] == 'dark'

    with connect(pg_dsn) as db:
        rows = {r['user_id']: r for r in db.execute('SELECT * FROM user_preferences')}
        assert rows[cust['id']]['theme'] == 'light'
        # CHECKs back the API validation
        import psycopg
        for column, value in (('theme', 'blue'), ('page_size', 7), ('landing_page', '../x')):
            with pytest.raises(psycopg.errors.CheckViolation):
                with db.transaction():
                    db.execute('UPDATE user_preferences SET %s=%%s WHERE user_id=%%s' % column,
                               (value, cust['id']))
        # ON DELETE CASCADE: a destroyed user takes its preferences along
        fk = db.execute(
            "SELECT confrelid::regclass::text AS target, confdeltype FROM pg_constraint"
            " WHERE conrelid='user_preferences'::regclass AND contype='f'").fetchone()
        assert fk['target'] == 'users' and fk['confdeltype'] == 'c'


def test_every_migration_records_its_version():
    from pathlib import Path
    folder = Path(__file__).resolve().parents[1] / 'migrations'
    for path in sorted(folder.glob('06[0-9]_*.sql')):
        version = int(path.name.split('_')[0])
        assert 'INSERT INTO schema_migrations(version) VALUES (%d)' % version in path.read_text(), path.name
