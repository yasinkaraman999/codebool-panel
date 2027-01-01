"""Static guarantees for the CloudPanel safe-update wrapper."""
from __future__ import annotations

import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'ops' / 'cloudpanel-safe-update'
SHIM = ROOT / 'ops' / 'clp-update'
DEPLOY = ROOT / 'ops' / 'deploy-control-api.sh'


def test_bash_syntax_and_strict_mode():
    for path in (SCRIPT, SHIM):
        assert subprocess.run(['bash', '-n', str(path)], capture_output=True).returncode == 0
    assert 'set -euo pipefail' in SCRIPT.read_text()


def test_update_script_is_fetched_with_tls_verification():
    text = SCRIPT.read_text()
    fetch = [line for line in text.splitlines() if 'curl' in line and 'UPDATE_URL' in line]
    assert fetch, 'update fetch line missing'
    for line in fetch:
        assert not re.search(r'\s-[a-zA-Z]*k', line), line   # never --insecure
        assert "--proto '=https'" in line and '--tlsv1.2' in line
    # downloaded to a file and archived, never piped into bash (comments may
    # quote the upstream one-liner)
    code = '\n'.join(line for line in text.splitlines() if not line.lstrip().startswith('#'))
    assert not re.search(r'curl[^\n]*\|\s*(sudo\s+)?(env\s+\S+\s+)?bash', code)
    assert 'ARCHIVE_DIR' in text and 'sha256sum' in text


def test_repair_and_verify_steps_are_present():
    text = SCRIPT.read_text()
    for needle in ('cloudpanel-backup run', 'cloudpanel-clp-ui off', 'cloudpanel-waf-build',
                   'reconcile --all --apply', 'reconcile --all --dry-run', 'cloudpanel-egress sync',
                   'cloudpanel-egress status', 'visudo -c', 'versions.verified', 'flock -n'):
        assert needle in text, needle
    # the version baseline is only written after every verify step passed
    assert text.index('RESULT: FAIL') < text.index('mv "$STATE_DIR/versions.json.tmp"')


def test_shim_shadows_upstream_clp_update():
    assert 'exec /usr/local/sbin/cloudpanel-safe-update "$@"' in SHIM.read_text()
    deploy = DEPLOY.read_text()
    assert 'install -o root -g root -m 755 ops/clp-update /usr/local/sbin/clp-update' in deploy


def test_posture_is_measured_again_after_the_versions_were_recorded():
    text = (Path(__file__).resolve().parents[1] / 'ops' / 'cloudpanel-safe-update').read_text()
    assert text.index('versions.verified"\n') < text.index('/usr/local/sbin/cloudpanel-security-posture --snapshot')
