"""install-rclone.sh verifies integrity even when the version already matches."""
import subprocess
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / 'ops' / 'install-rclone.sh'
SIDECAR = '/usr/local/lib/cloudpanel/rclone.sha256'


def text():
    return SCRIPT.read_text()


def test_shell_syntax():
    result = subprocess.run(['bash', '-n', str(SCRIPT)], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr


def test_help_and_unknown_argument():
    help_run = subprocess.run(['bash', str(SCRIPT), '--help'], capture_output=True, text=True)
    assert help_run.returncode == 0
    assert '--force' in help_run.stdout
    bad = subprocess.run(['bash', str(SCRIPT), '--nope'], capture_output=True, text=True)
    assert bad.returncode == 2
    assert 'Unknown argument' in bad.stderr


def test_pinned_checksums_and_sidecar():
    body = text()
    assert 'RCLONE_SHA256_AMD64' in body and 'RCLONE_SHA256_ARM64' in body
    assert SIDECAR in body
    assert 'chmod 644' in body
    assert '--force' in body


def test_no_exit_without_checksum_verification():
    body = text()
    # The no-op success is gated on the sidecar, which is re-hashed each run.
    fast_path = body.index('if [[ $FORCE == 0 && -n $installed_sha && -n $recorded ]]')
    fast_exit = body.index('exit 0', fast_path)
    assert body.index('recorded=$(tr') < fast_path < fast_exit
    assert 'archive checksum mismatch' in body
    # Order: archive sha -> extracted binary sha -> install.
    assert body.index('archive_sha=$(sha256_of') < body.index('binary_sha=$(sha256_of')
    assert body.index('binary_sha=$(sha256_of') < body.index('install -o root -g root -m 755 "$binary" "$DEST"')


def test_version_match_never_skips_verification():
    body = text()
    assert '$DEST" version 2>/dev/null | head -1 | grep -q' not in body
    # A same-version binary with a different hash is only replaced with --force.
    assert 'refusing to replace a working binary' in body
    guard = body.index('Installed ${DEST} reports ${RCLONE_VERSION}')
    assert body.index('if [[ $pinned_installed == 1 && $FORCE == 0 ]]') < guard


# --- behavioural harness ---------------------------------------------------

import hashlib
import os
import stat
import zipfile

import pytest

BINARY = "#!/bin/sh\nprintf 'rclone v1.76.0\\n- os/version: test\\n'\n"

STUBS = {
    'id': '#!/bin/sh\necho 0\n',
    'uname': '#!/bin/sh\necho x86_64\n',
    'chown': '#!/bin/sh\nexit 0\n',
    'sha256sum': ('#!/bin/sh\nexec python3 - "$@" <<\'PY\'\n'
                  'import hashlib, sys\n'
                  'for p in sys.argv[1:]:\n'
                  "    print(hashlib.sha256(open(p, 'rb').read()).hexdigest() + '  ' + p)\n"
                  'PY\n'),
    'install': r'''#!/usr/bin/env bash
set -euo pipefail
as_dir=0 mode=755 args=()
while (($#)); do
  case $1 in
    -d) as_dir=1 ;;
    -o|-g) shift ;;
    -m) mode=$2; shift ;;
    -*) ;;
    *) args+=("$1") ;;
  esac
  shift
done
if ((as_dir)); then
  mkdir -p "${args[0]}"
else
  cp -f "${args[0]}" "${args[1]}"
  chmod "$mode" "${args[1]}"
fi
''',
    'unzip': ('#!/bin/sh\n'
              'mkdir -p "$4"\n'
              'python3 -m zipfile -e "$2" "$4"\n'
              'find "$4" -type f -name rclone -exec chmod 755 {} +\n'),
}


@pytest.fixture
def harness(tmp_path):
    bin_dir = tmp_path / 'bin'
    bin_dir.mkdir()
    for name, body in STUBS.items():
        path = bin_dir / name
        path.write_text(body)
        path.chmod(0o755)
    payload = tmp_path / 'payload' / 'rclone-v1.76.0-linux-amd64'
    payload.mkdir(parents=True)
    (payload / 'rclone').write_text(BINARY)
    (payload / 'rclone').chmod(0o755)
    archive = tmp_path / 'rclone-v1.76.0-linux-amd64.zip'
    with zipfile.ZipFile(archive, 'w') as bundle:
        info = zipfile.ZipInfo('rclone-v1.76.0-linux-amd64/rclone')
        info.external_attr = (0o100755 << 16)
        bundle.writestr(info, BINARY)
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    env = dict(os.environ)
    env.update({
        'PATH': str(bin_dir) + os.pathsep + env['PATH'],
        'DEST': str(tmp_path / 'installed' / 'rclone'),
        'RCLONE_ARCHIVE_DIR': str(tmp_path / 'cache'),
        'RCLONE_SHA256_FILE': str(tmp_path / 'lib' / 'cloudpanel' / 'rclone.sha256'),
        'RCLONE_ARCHIVE': str(archive),
        'RCLONE_VERSION': 'v1.76.0',
        'RCLONE_SHA256_AMD64': digest,
        'RCLONE_SHA256_ARM64': digest,
    })
    (tmp_path / 'installed').mkdir()
    return tmp_path, archive, digest, env


def run_installer(env, *args):
    return subprocess.run(['bash', str(SCRIPT), *args], capture_output=True, text=True, env=env)


def test_harness_installs_and_records_sidecar(harness):
    tmp_path, _archive, digest, env = harness
    result = run_installer(env)
    assert result.returncode == 0, result.stderr
    dest = tmp_path / 'installed' / 'rclone'
    sidecar = tmp_path / 'lib' / 'cloudpanel' / 'rclone.sha256'
    assert dest.read_bytes() == BINARY.encode()
    assert sidecar.read_text().strip() == hashlib.sha256(BINARY.encode()).hexdigest()
    assert stat.S_IMODE(sidecar.stat().st_mode) == 0o644


def test_second_run_is_a_verified_noop(harness):
    tmp_path, archive, _digest, env = harness
    assert run_installer(env).returncode == 0
    archive.unlink()
    env['RCLONE_ARCHIVE'] = str(tmp_path / 'absent.zip')
    result = run_installer(env)
    assert result.returncode == 0, result.stderr
    assert 'already installed and verified' in result.stdout


def test_stale_sidecar_triggers_reverification(harness):
    tmp_path, _archive, _digest, env = harness
    assert run_installer(env).returncode == 0
    sidecar = tmp_path / 'lib' / 'cloudpanel' / 'rclone.sha256'
    sidecar.write_text('0' * 64 + '\n')
    dest = tmp_path / 'installed' / 'rclone'
    dest.write_text("#!/bin/sh\nprintf 'rclone v1.76.0\\n'\n")
    dest.chmod(0o755)
    result = run_installer(env)
    assert result.returncode == 1
    assert 'refusing to replace a working binary' in result.stderr
    assert 'tampered' not in dest.read_text()


def test_force_replaces_a_mismatched_binary(harness):
    tmp_path, _archive, digest, env = harness
    assert run_installer(env).returncode == 0
    dest = tmp_path / 'installed' / 'rclone'
    dest.write_text("#!/bin/sh\nprintf 'rclone v1.76.0\\n'\n")
    dest.chmod(0o755)
    result = run_installer(env, '--force')
    assert result.returncode == 0, result.stderr
    assert dest.read_bytes() == BINARY.encode()
    assert (tmp_path / 'lib' / 'cloudpanel' / 'rclone.sha256').read_text().strip() == hashlib.sha256(BINARY.encode()).hexdigest()


def test_bad_archive_never_installs(harness):
    tmp_path, _archive, _digest, env = harness
    env['RCLONE_SHA256_AMD64'] = 'f' * 64
    result = run_installer(env)
    assert result.returncode == 1
    assert 'archive checksum mismatch' in result.stderr
    assert not (tmp_path / 'installed' / 'rclone').exists()
