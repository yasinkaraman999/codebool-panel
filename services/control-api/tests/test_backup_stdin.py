"""Backup helper stdin contract: a terminal fails fast, pipes keep working."""
import io
import json

import pytest

import backup_helper as bh


class TTY(io.StringIO):
    """A stream that looks like a terminal; reading it would block forever."""

    def isatty(self):
        return True

    def read(self, *args, **kwargs):
        raise AssertionError('read_stdin() must not read from a terminal')


def emitted(capsys):
    return json.loads(capsys.readouterr().out)


@pytest.mark.parametrize('verb', ['run', 'restore', 'prune'])
def test_tty_required_verb_fails_fast(verb, capsys):
    code = bh.main([verb], stdin=TTY())
    payload = emitted(capsys)
    assert code == bh.EXIT_INVALID
    assert payload['status'] == 'failed'
    assert payload['error'] == 'invalid_input'
    assert verb in payload['detail']


@pytest.mark.parametrize('verb', ['list', 'verify'])
def test_tty_optional_verb_does_not_read(verb):
    assert bh.read_stdin(TTY(), verb) == {}


def test_tty_list_runs(capsys, monkeypatch):
    # list falls back to its default root when stdin is a terminal.
    seen = {}

    def fake_list(root, limit=30):
        seen['root'], seen['limit'] = root, limit
        return {'status': 'ok', 'runs': [], 'latest': None, 'total_bytes': 0}

    monkeypatch.setattr(bh, 'list_runs', fake_list)
    code = bh.main(['list'], stdin=TTY())
    payload = emitted(capsys)
    assert code == bh.EXIT_OK
    assert payload['status'] == 'ok'
    assert payload['runs'] == []
    assert seen == {'root': '/var/backups/cloudpanel', 'limit': 30}


def test_piped_json_is_unchanged(capsys, tmp_path):
    body = json.dumps({'root': str(tmp_path), 'limit': 3})
    stream = io.StringIO(body)
    assert stream.isatty() is False
    assert bh.main(['list'], stdin=stream) == bh.EXIT_OK
    payload = emitted(capsys)
    assert payload == {'status': 'ok', 'runs': [], 'latest': None, 'total_bytes': 0}


def test_empty_stdin_is_unchanged():
    assert bh.read_stdin(io.StringIO(''), 'run') == {}
    assert bh.read_stdin(io.StringIO('')) == {}


def test_non_object_json_still_rejected():
    with pytest.raises(bh.BackupError) as error:
        bh.read_stdin(io.StringIO('[1, 2]'), 'run')
    assert error.value.code == 'invalid_input'


class DrainState:
    """Minimal PgState stand-in: a FIFO of queued verify jobs."""

    def __init__(self, jobs):
        self.jobs = list(jobs)
        self.done = []
        self.details = []
        self.verified = []

    def pending_verify(self):
        return self.jobs[0] if self.jobs else None

    def snapshot_for(self, run_id):
        return 'snap-' + str(run_id)

    def mark_verified(self, run_id, detail, failed, job_id=None):
        self.verified.append((run_id, detail, failed, job_id))

    def verify_done(self, job_id, status, detail):
        self.done.append((job_id, status))
        self.details.append((job_id, status, detail))
        self.jobs = [job for job in self.jobs if job[0] != job_id]


def drain_main(monkeypatch, tmp_path, state):
    monkeypatch.setattr(bh, 'PgState', lambda executor: state)
    monkeypatch.setattr(bh, 'resolve_run', lambda root, name: tmp_path)
    monkeypatch.setattr(bh, 'read_manifest', lambda path: {'run_id': 'run-1'})
    monkeypatch.setattr(bh, 'verify_run', lambda path: {'status': 'ok', 'errors': []})
    return bh.main(['drain'], stdin=io.StringIO(json.dumps({'root': str(tmp_path)})))


def test_drain_runs_all_queued_verifies(capsys, tmp_path, monkeypatch):
    state = DrainState([(str(i), 'run-%d' % i) for i in range(5)])
    assert drain_main(monkeypatch, tmp_path, state) == bh.EXIT_OK
    assert len(state.done) == 5
    assert {status for _job, status in state.done} == {'succeeded'}
    assert state.jobs == []
    assert emitted(capsys)['status'] == 'ok'


def test_drain_is_bounded_and_idempotent(capsys, tmp_path, monkeypatch):
    state = DrainState([(str(i), 'run-%d' % i) for i in range(bh.VERIFY_DRAIN_LIMIT + 3)])
    assert drain_main(monkeypatch, tmp_path, state) == bh.EXIT_OK
    assert len(state.done) == bh.VERIFY_DRAIN_LIMIT
    before = len(state.done)
    # A second pass drains the remainder; a third finds nothing to do.
    assert drain_main(monkeypatch, tmp_path, state) == bh.EXIT_OK
    assert len(state.done) == before + 3
    assert drain_main(monkeypatch, tmp_path, state) == bh.EXIT_OK
    assert len(state.done) == before + 3


def test_run_takes_the_backup_even_with_queued_verifies(capsys, tmp_path, monkeypatch):
    """A queued verify used to replace the nightly backup (and exit 0)."""
    state = DrainState([('job-1', 'run-1')])
    monkeypatch.setattr(bh, 'PgState', lambda executor: state)
    taken = []
    monkeypatch.setattr(bh, 'take_run', lambda options: taken.append(options) or {'status': 'succeeded'})
    assert bh.main(['run'], stdin=io.StringIO('{}')) == bh.EXIT_OK
    assert taken == [{}]
    assert state.done == []  # left for the verify-queue timer


def test_drain_records_the_real_redacted_failure_and_keeps_going(capsys, tmp_path, monkeypatch):
    """A corrupt artifact fails its own job, redacts secrets, and drains the tail."""
    state = DrainState([('job-1', 'run-1'), ('job-2', 'run-2')])
    monkeypatch.setattr(bh, 'PgState', lambda executor: state)
    monkeypatch.setattr(bh, 'resolve_run', lambda root, name: tmp_path)
    monkeypatch.setattr(bh, 'read_manifest', lambda path: {'run_id': 'run-1'})
    monkeypatch.setattr(bh, 'verify_run', lambda path: {
        'status': 'failed',
        'errors': ['api.tar.zst: password=hunter2 sha256 mismatch']})
    body = json.dumps({'root': str(tmp_path)})
    assert bh.main(['drain'], stdin=io.StringIO(body)) == bh.EXIT_OK
    assert state.done == [('job-1', 'failed'), ('job-2', 'failed')]
    assert [item[2] for item in state.verified] == [True, True]
    for _run, detail, _failed, job_id in state.verified:
        assert 'hunter2' not in detail and '<redacted>' in detail
        assert job_id in ('job-1', 'job-2')
    for _job, _status, detail in state.details:
        assert 'hunter2' not in detail and '<redacted>' in detail
    assert emitted(capsys)['status'] == 'failed'


def test_drain_with_empty_queue_is_a_clean_noop(capsys, tmp_path, monkeypatch):
    state = DrainState([])
    monkeypatch.setattr(bh, 'PgState', lambda executor: state)
    assert bh.main(['drain'], stdin=io.StringIO('{}')) == bh.EXIT_OK
    assert emitted(capsys) == {'status': 'ok', 'drained': 0}


def test_pipeline_accepts_producer_sigpipe_when_consumer_succeeds(tmp_path):
    """`pg_restore -l` reads the TOC and exits; zstd's SIGPIPE is not a failure."""
    import shutil

    yes = shutil.which('yes')
    true = shutil.which('true')
    if not yes or not true:
        pytest.skip('yes/true not available')
    result = bh.SystemExecutor().pipeline([yes], [true])
    assert result.returncode == 0


def test_pipeline_still_reports_a_real_producer_failure():
    import shutil

    sh = shutil.which('sh')
    true = shutil.which('true')
    if not sh or not true:
        pytest.skip('sh/true not available')
    result = bh.SystemExecutor().pipeline([sh, '-c', 'exit 3'], [true])
    assert result.returncode == 3
