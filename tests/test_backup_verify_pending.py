"""verify --pending: the daily drill verifies every run that was never verified."""
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).parents[1]
sys.path.insert(0, str(ROOT / 'services' / 'control-api'))

import backup_helper as bh  # noqa: E402


class FakeState:
    def __init__(self, snapshots):
        self.snapshots = snapshots
        self.marked = []

    def unverified_snapshots(self):
        return list(self.snapshots)

    def mark_verified(self, run_id, detail, failed, job_id=None):
        self.marked.append((run_id, detail, failed))


def _run(root, snapshot, run_id):
    path = root / 'runs' / snapshot
    path.mkdir(parents=True)
    payload = json.dumps({'run_id': run_id}).encode()
    (path / 'manifest.json').write_bytes(payload)
    (path / 'manifest.json.sha256').write_text(hashlib.sha256(payload).hexdigest() + '  manifest.json\n')
    return path


def test_verify_pending_records_each_run_and_skips_missing(tmp_path):
    good = _run(tmp_path, '20261201T000000Z', 'r-good')
    _run(tmp_path, '20261202T000000Z', 'r-bad')
    state = FakeState(['20261201T000000Z', '20261202T000000Z', '20261203T000000Z'])

    def verify(run_dir):
        return {'status': 'ok'} if run_dir == good else {'status': 'failed', 'errors': ['hash']}

    result = bh.verify_pending(tmp_path, state, verify=verify)
    assert result == {'status': 'failed', 'verified': ['20261201T000000Z'],
                      'failed': ['20261202T000000Z'], 'missing': ['20261203T000000Z']}
    assert state.marked == [('r-good', 'ok', False), ('r-bad', 'hash', True)]


def test_verify_pending_with_nothing_to_do_is_ok(tmp_path):
    assert bh.verify_pending(tmp_path, FakeState([]))['status'] == 'ok'


def test_daily_drill_unit_asks_for_pending_runs():
    unit = (ROOT / 'ops' / 'systemd' / 'cloudpanel-backup-verify.service').read_text()
    timer = (ROOT / 'ops' / 'systemd' / 'cloudpanel-backup-verify.timer').read_text()
    assert 'StandardInputText={"pending": true}' in unit
    assert 'OnCalendar=*-*-* 04:30:00 UTC' in timer
    deploy = (ROOT / 'ops' / 'deploy-control-api.sh').read_text()
    assert 'systemctl enable --now cloudpanel-backup-verify.timer' in deploy
