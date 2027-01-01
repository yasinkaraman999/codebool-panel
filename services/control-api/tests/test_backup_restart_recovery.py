"""Restart recovery: bounded requeue of idempotent verify jobs, once per job."""
import json
from uuid import uuid4

from backup_api import requeue_orphaned_verifies, requeue_restart_jobs
from database import connect

MARKER = 'Service restarted; inspect infrastructure state before retrying'


def add_run(db, *, status='succeeded', verified=False):
    run_id = str(uuid4())
    db.execute(
        "INSERT INTO backup_runs(id,status,trigger,snapshot,started_at,finished_at,verified_at)"
        " VALUES(%s,%s,'manual',%s,now(),now()," + ("now()" if verified else "NULL") + ")",
        (run_id, status, '20260101T000000Z'))
    return run_id


def add_job(db, *, operation='verify-backup', status='failed', result):
    job_id = str(uuid4())
    db.execute("INSERT INTO jobs(id,operation,status,result) VALUES(%s,%s,%s,%s)",
               (job_id, operation, status, json.dumps(result)))
    return job_id


def job(db, job_id):
    return db.execute('SELECT status,result FROM jobs WHERE id=%s', (job_id,)).fetchone()


def test_restart_requeues_exactly_once_per_job(pg_dsn):
    with connect(pg_dsn) as db:
        run_id = add_run(db)
        job_id = add_job(db, result={'run_id': run_id, 'error': MARKER})
    with connect(pg_dsn) as db:
        assert requeue_restart_jobs(db)['requeued'] == 1
    with connect(pg_dsn) as db:
        row = job(db, job_id)
        payload = json.loads(row['result'])
        assert row['status'] == 'queued'
        assert payload['run_id'] == run_id
        assert payload['recovery_count'] == payload['attempts'] == 1
        # A second startup sees no restart marker and must not requeue again.
        assert requeue_restart_jobs(db)['requeued'] == 0
    with connect(pg_dsn) as db:
        row = job(db, job_id)
        assert row['status'] == 'queued'
        assert json.loads(row['result'])['recovery_count'] == 1


def test_restart_stops_at_the_attempt_limit(pg_dsn):
    with connect(pg_dsn) as db:
        run_id = add_run(db)
        job_id = add_job(db, result={'run_id': run_id, 'error': MARKER,
                                     'recovery_count': 2, 'attempts': 2})
    with connect(pg_dsn) as db:
        summary = requeue_restart_jobs(db)
        assert summary['requeued'] == 0 and summary['exhausted'] == 1
    with connect(pg_dsn) as db:
        row = job(db, job_id)
        payload = json.loads(row['result'])
        assert row['status'] == 'failed'
        assert 'limit' in payload['error'].lower()
        assert payload['recovery_count'] == 2


def test_restart_never_requeues_non_idempotent_operations(pg_dsn):
    with connect(pg_dsn) as db:
        run_id = add_run(db)
        original = {'run_id': run_id, 'error': MARKER}
        job_id = add_job(db, operation='db-restore', result=original)
    with connect(pg_dsn) as db:
        assert requeue_restart_jobs(db)['requeued'] == 0
    with connect(pg_dsn) as db:
        row = job(db, job_id)
        assert row['status'] == 'failed'
        assert json.loads(row['result']) == original


def test_restart_does_not_queue_a_duplicate_verify(pg_dsn):
    with connect(pg_dsn) as db:
        run_id = add_run(db)
        first = add_job(db, status='queued', result={'run_id': run_id})
        second = add_job(db, result={'run_id': run_id, 'error': MARKER})
    with connect(pg_dsn) as db:
        summary = requeue_restart_jobs(db)
        assert summary['requeued'] == 0 and summary['skipped'] == 1
    with connect(pg_dsn) as db:
        assert job(db, first)['status'] == 'queued'
        row = job(db, second)
        assert row['status'] == 'succeeded'
        assert 'deduplicated' in json.loads(row['result'])['detail']


def test_restart_does_not_reverify_an_already_verified_run(pg_dsn):
    with connect(pg_dsn) as db:
        run_id = add_run(db, status='verified', verified=True)
        job_id = add_job(db, result={'run_id': run_id, 'error': MARKER})
    with connect(pg_dsn) as db:
        assert requeue_restart_jobs(db)['requeued'] == 0
    with connect(pg_dsn) as db:
        row = job(db, job_id)
        assert row['status'] == 'succeeded'
        assert 'already verified' in json.loads(row['result'])['detail']
        assert db.execute(
            "SELECT count(*) AS n FROM jobs WHERE operation='verify-backup'"
            " AND status IN ('queued','running')").fetchone()['n'] == 0


def test_legacy_orphaned_payload_is_paired_once(pg_dsn):
    with connect(pg_dsn) as db:
        run_id = add_run(db)
        job_id = add_job(db, result={'error': MARKER})
    with connect(pg_dsn) as db:
        summary = requeue_orphaned_verifies(db)
        assert summary['requeued'] == 1
    with connect(pg_dsn) as db:
        row = job(db, job_id)
        payload = json.loads(row['result'])
        assert row['status'] == 'queued'
        assert payload['run_id'] == run_id
        assert payload['recovered_from'] == 'restart-orphaned-payload'
        assert requeue_orphaned_verifies(db)['requeued'] == 0
