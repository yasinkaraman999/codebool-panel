"""Default SQL loader and audit sink for the file manager (real PostgreSQL)."""
import os
import sys
import uuid
from pathlib import Path

import pytest
from psycopg import sql
from psycopg.conninfo import make_conninfo
from fastapi import Request
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).parents[1]))

from database import connect, migrate  # noqa: E402
from files_api import install_files  # noqa: E402

D1 = '12121212-3434-4565-8787-909090909090'
S1 = 'dddddddd-4444-4444-8444-444444444444'
SUB = 'eeeeeeee-5555-4555-8555-555555555555'
USER = {'id': 'u-owner', 'role': 'customer', 'reseller_id': 'u-reseller'}
SUPER = {'id': 'u-root', 'role': 'superadmin', 'reseller_id': None}


@pytest.fixture
def pg_dsn():
    # The shared conftest drops `public` from search_path, so an extension that
    # already exists database-wide (citext) is invisible. Keep public in the
    # path for this module's isolated schema.
    base = os.getenv('CONTROL_TEST_DATABASE_URL')
    if not base:
        pytest.skip('Set CONTROL_TEST_DATABASE_URL to an isolated test database owner DSN')
    with connect(base) as db:
        name = db.execute('SELECT current_database() AS name').fetchone()['name']
        if not name.endswith('_test'):
            pytest.fail('Test database name must end in _test')
        schema = 'test_files_' + uuid.uuid4().hex
        db.execute(sql.SQL('CREATE SCHEMA {}').format(sql.Identifier(schema)))
        ext = db.execute(
            "SELECT n.nspname AS name FROM pg_extension e"
            " JOIN pg_namespace n ON n.oid=e.extnamespace WHERE e.extname='citext'"
        ).fetchone()
    paths = [schema] + ([ext['name']] if ext else []) + ['public']
    dsn = make_conninfo(base, options='-c search_path=' + ','.join(paths))
    with connect(dsn) as db:
        migrate(db)
    yield dsn
    with connect(base) as db:
        db.execute(sql.SQL('DROP SCHEMA {} CASCADE').format(sql.Identifier(schema)))


@pytest.fixture
def files_pg(pg_dsn, tmp_path):
    with connect(pg_dsn) as db:
        db.execute("INSERT INTO users(id,username,password_hash,role,reseller_id) VALUES"
                   "('u-reseller','reseller','x','reseller',NULL),"
                   "('u-owner','owner','x','customer','u-reseller'),"
                   "('u-root','root','x','superadmin',NULL)")
        db.execute("INSERT INTO subscriptions(id,owner_user_id,plan_key,limits,usage,"
                   " hosting_kind,status) VALUES(%s,'u-owner','micro','{}','{}','standard',"
                   "'active')", (SUB,))
        db.execute("INSERT INTO sites(id,domain,runtime,owner_id,ram_mb,cpu_millis,"
                   " kind,profile,state) VALUES(%s,'files.example.com','php-fpm',"
                   "'u-owner',128,250,'php','micro','ready')", (S1,))
        db.execute("INSERT INTO domains(id,subscription_id,hostname,kind,site_id,"
                   " docroot,status) VALUES(%s,%s,'files.example.com','primary',%s,"
                   "'/home/ks/home/storage','active')", (D1, SUB, S1))
        db.execute("INSERT INTO site_storage(site_id,path,bytes,files,quota_mb,"
                   " measured_at,updated_at) VALUES(%s,'/home/ksdddddddd4444444444/storage',2048,3,256,"
                   " now(),now())", (S1,))

    (tmp_path / 'spool').mkdir(mode=0o700)
    (tmp_path / 'incoming').mkdir(mode=0o700)
    helper = Helper(tmp_path / 'spool')

    def authenticate(request: Request):
        return SUPER if request.headers.get('x-super') else USER

    def visible(user, site):
        return user['role'] == 'superadmin' or site['owner_id'] == user['id']

    from fastapi import FastAPI
    app = FastAPI()
    install_files(app, connect=lambda: connect(pg_dsn), authenticate=authenticate,
                  visible_site=visible, helper=helper, spool_dir=tmp_path / 'spool',
                  incoming_dir=tmp_path / 'incoming')
    with TestClient(app) as client:
        yield client, pg_dsn


class Helper:
    def __init__(self, spool):
        self.spool = spool

    def __call__(self, action, payload):
        if action == 'list':
            return {'status': 'ok', 'root': 'docroot', 'kind': 'php',
                    'read_only': True,
                    'entries': [{'name': 'index.php', 'type': 'file', 'size': 1,
                                 'mtime': 1, 'mode': 420, 'owner': 'site'}],
                    'truncated': False,
                    'usage': {'bytes': 2048, 'files': 1, 'partial': False}}
        if action == 'mkdir':
            return {'status': 'ok', 'mode': 0o755}
        if action == 'write':
            return {'status': 'ok', 'size': 1, 'backup': False, 'mtime': 2}
        if action == 'archive':
            path = self.spool / (uuid.uuid4().hex + '.zip')
            path.write_bytes(b'PK\x03\x04')
            return {'status': 'ok', 'spool': str(path), 'size': 4,
                    'entries': 3, 'skipped': 1}
        return {'status': 'ok'}


def test_default_loader_uses_domain_and_storage_rows(files_pg):
    client, _dsn = files_pg
    response = client.get('/domains/%s/files' % D1)
    assert response.status_code == 200, response.text
    data = response.json()
    assert data['hostname'] == 'files.example.com'
    assert data['usage']['quota_mb'] == 256
    assert data['usage']['bytes'] == 2048
    assert data['read_only'] is True


def test_default_audit_writes_subscription_events(files_pg):
    client, dsn = files_pg
    response = client.post('/domains/%s/files/mkdir' % D1,
                           headers={'x-super': '1'},
                           json={'path': '', 'name': 'assets'})
    assert response.status_code == 200, response.text
    with connect(dsn) as db:
        rows = db.execute(
            "SELECT event,actor_id,domain_id,detail FROM subscription_events"
            " WHERE event='files.mkdir' ORDER BY id").fetchall()
    assert len(rows) == 2
    assert rows[0]['actor_id'] == 'u-root'
    assert str(rows[0]['domain_id']) == D1
    assert rows[0]['detail']['phase'] == 'intent'
    assert rows[1]['detail']['phase'] == 'ok'


def test_default_loader_rejects_deleted_domain(files_pg):
    client, dsn = files_pg
    with connect(dsn) as db:
        db.execute("UPDATE domains SET status='deleted',deleted_at=now() WHERE id=%s",
                   (D1,))
    assert client.get('/domains/%s/files' % D1).status_code == 404


def test_archive_writes_counts_in_one_result_row(files_pg):
    client, dsn = files_pg
    response = client.post('/domains/%s/files/archive' % D1,
                           headers={'x-super': '1'},
                           json={'path': '', 'paths': ['index.php'], 'name': 'paket'})
    assert response.status_code == 200, response.text
    assert response.headers['content-type'] == 'application/zip'
    with connect(dsn) as db:
        rows = db.execute(
            "SELECT detail FROM subscription_events WHERE event='files.archive'"
            " ORDER BY id").fetchall()
    # intent + exactly one result row (no duplicate ok), with outcome counts.
    assert [row['detail']['phase'] for row in rows] == ['intent', 'ok']
    assert rows[1]['detail']['entries'] == 3
    assert rows[1]['detail']['skipped'] == 1


def test_docker_folders_of_the_site_are_listed_once(files_pg):
    client, dsn = files_pg
    with connect(dsn) as db:
        for name, stack, folder, site, bound in (
                ('kuma', None, 'docker/kuma', S1, D1), ('web', 'shop', 'docker/shop', S1, None),
                ('elsewhere', None, 'docker/other', 'another-site', None), ('plain', None, None, None, None)):
            db.execute("INSERT INTO docker_apps(id,subscription_id,name,image,stack,data_dir,data_site,domain_id,web_port)"
                       " VALUES(%s,%s,%s,'x',%s,%s,%s,%s,80)", (str(uuid.uuid4()), SUB, name, stack, folder, site, bound))
        db.execute("INSERT INTO docker_stacks VALUES(%s,'shop',%s,'docker/shop')", (SUB, S1))
    data = client.get('/domains/%s/files' % D1).json()
    assert data['docker'] == {'name': 'kuma', 'dir': 'docker/kuma'}
    assert data['docker_folders'] == [{'name': 'kuma', 'dir': 'docker/kuma'}, {'name': 'shop', 'dir': 'docker/shop'}]
