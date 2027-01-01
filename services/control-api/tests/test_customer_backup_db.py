"""Migration 060 + BackupRepo self-service queries against PostgreSQL.

Skipped unless CONTROL_TEST_DATABASE_URL points at an isolated *_test DB
(VM katman_verify_test). Covers the widened trigger CHECK, the per-site
admission (one active, 3 per rolling 24 h, server busy) and the suspension
columns BackupRepo.site() exposes.
"""
import json
from uuid import uuid4

import pytest
from psycopg.errors import CheckViolation

from backup_api import BackupRepo
from database import connect


def seed(dsn):
    owner, site = 'u-' + uuid4().hex[:8], str(uuid4())
    sub = str(uuid4())
    with connect(dsn) as db:
        db.execute("INSERT INTO users(id,username,password_hash,role) VALUES(%s,%s,'x','customer')",
                   (owner, owner))
        limits = db.execute("SELECT limits FROM service_plans WHERE key='micro'").fetchone()['limits']
        db.execute("INSERT INTO subscriptions(id,owner_user_id,plan_key,limits,hosting_kind)"
                   " VALUES(%s,%s,'micro',%s,'dns_only')", (sub, owner, json.dumps(limits)))
        db.execute("INSERT INTO sites(id,domain,runtime,owner_id,ram_mb,cpu_millis,kind,profile,state,"
                   "subscription_id) VALUES(%s,'self.example.test','docker',%s,128,250,'php','micro',"
                   "'ready',%s)", (site, owner, sub))
        db.execute("INSERT INTO domains(subscription_id,hostname,kind,status,site_id)"
                   " VALUES(%s,'self.example.test','primary','active',%s)", (sub, site))
    return owner, site, sub


def test_trigger_check_accepts_customer_only(pg_dsn):
    with connect(pg_dsn) as db:
        db.execute("INSERT INTO backup_runs(id,status,trigger) VALUES(%s,'succeeded','customer')",
                   (str(uuid4()),))
        assert db.execute('SELECT version FROM schema_migrations WHERE version=60').fetchone()
        assert db.execute("SELECT 1 FROM pg_indexes WHERE indexname='backup_runs_customer_site'").fetchone()
    with pytest.raises(CheckViolation):
        with connect(pg_dsn) as db:
            db.execute("INSERT INTO backup_runs(id,status,trigger) VALUES(%s,'succeeded','cron')",
                       (str(uuid4()),))


def test_admission_one_active_and_three_per_day(pg_dsn):
    owner, site, _ = seed(pg_dsn)
    repo = BackupRepo(lambda: connect(pg_dsn))
    options = {'site_id': site, 'type': 'full', 'storage': 'local', 'comment': 'Müşteri yedeği'}
    first = str(uuid4())
    assert repo.admit_customer_run(first, site, owner, options, 3) == 'ok'
    assert repo.admit_customer_run(str(uuid4()), site, owner, options, 3) == 'site_active'
    assert repo.customer_backups(site) == {'active': first, 'used': 1, 'failed': None}
    with connect(pg_dsn) as db:
        row = db.execute('SELECT trigger,storage,backup_type,options FROM backup_runs WHERE id=%s',
                         (first,)).fetchone()
        assert row['trigger'] == 'customer' and row['storage'] == 'local'
        assert row['options']['site_id'] == site
        assert db.execute('SELECT site_id FROM jobs WHERE id=%s', (first,)).fetchone()['site_id'] == site
        db.execute("UPDATE backup_runs SET status='succeeded' WHERE id=%s", (first,))
        db.execute("UPDATE jobs SET status='succeeded' WHERE id=%s", (first,))
    for _ in range(2):
        identifier = str(uuid4())
        assert repo.admit_customer_run(identifier, site, owner, options, 3) == 'ok'
        with connect(pg_dsn) as db:
            db.execute("UPDATE backup_runs SET status='succeeded' WHERE id=%s", (identifier,))
            db.execute("UPDATE jobs SET status='succeeded' WHERE id=%s", (identifier,))
    assert repo.admit_customer_run(str(uuid4()), site, owner, options, 3) == 'limit'
    with connect(pg_dsn) as db:
        db.execute("UPDATE backup_runs SET started_at=now()-interval '25 hours' WHERE id=%s", (first,))
    assert repo.customer_backups(site)['used'] == 2


def test_admission_refuses_while_another_site_job_runs(pg_dsn):
    owner, site, _ = seed(pg_dsn)
    repo = BackupRepo(lambda: connect(pg_dsn))
    with connect(pg_dsn) as db:
        db.execute("INSERT INTO jobs(id,operation,status,actor_id,site_id) "
                   "VALUES(%s,'deploy','running',%s,%s)", (str(uuid4()), owner, site))
    assert repo.admit_customer_run(str(uuid4()), site, owner, {'site_id': site}, 3) == 'site_job'


def test_unit_start_failure_does_not_count_and_busy_server(pg_dsn):
    owner, site, _ = seed(pg_dsn)
    repo = BackupRepo(lambda: connect(pg_dsn))
    failed = str(uuid4())
    assert repo.admit_customer_run(failed, site, owner, {'site_id': site}, 3) == 'ok'
    repo.fail_customer_run(failed, 'Backup unit could not be started')
    assert repo.customer_backups(site) == {'active': None, 'used': 0, 'failed': 'interrupted'}
    with connect(pg_dsn) as db:  # refused for a full server disk: no slot used either
        db.execute("UPDATE backup_runs SET error_code='insufficient_space' WHERE id=%s", (failed,))
    assert repo.customer_backups(site) == {'active': None, 'used': 0, 'failed': 'insufficient_space'}
    with connect(pg_dsn) as db:
        db.execute("INSERT INTO backup_runs(id,status,trigger) VALUES(%s,'running','schedule')",
                   (str(uuid4()),))
    assert repo.admit_customer_run(str(uuid4()), site, owner, {'site_id': site}, 3) == 'busy'


def test_site_row_reports_suspension(pg_dsn):
    _, site, sub = seed(pg_dsn)
    repo = BackupRepo(lambda: connect(pg_dsn))
    row = repo.site(site)
    assert row['subscription_status'] == 'active' and row['domain_suspended'] is False
    with connect(pg_dsn) as db:
        db.execute("UPDATE domains SET status='suspended' WHERE site_id=%s", (site,))
    assert repo.site(site)['domain_suspended'] is True
    with connect(pg_dsn) as db:
        db.execute("UPDATE subscriptions SET status='suspended',suspended_at=now() WHERE id=%s", (sub,))
    assert repo.site(site)['subscription_status'] == 'suspended'
