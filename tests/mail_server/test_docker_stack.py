"""Optional end-to-end Docker harness.

Enabled only when CLOUDPANEL_MAIL_DOCKER=1 and Docker is available; the default
suite stays hermetic. The harness runs real Postfix + Dovecot and asserts
SMTP -> LMTP -> Maildir -> IMAP plus relayhost delivery.
"""
from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent / 'docker'


def docker_ok():
    if os.environ.get('CLOUDPANEL_MAIL_DOCKER') != '1':
        return False
    if not shutil.which('docker'):
        return False
    return subprocess.run(['docker', 'info'], capture_output=True).returncode == 0


@pytest.mark.skipif(not docker_ok(), reason='set CLOUDPANEL_MAIL_DOCKER=1 with Docker')
def test_postfix_dovecot_local_delivery_and_relay():
    proc = subprocess.run(['bash', str(HERE / 'run.sh')], capture_output=True,
                          text=True, timeout=900)
    output = proc.stdout + proc.stderr
    assert proc.returncode == 0, output[-4000:]
    assert 'PASS smtp-lmtp-maildir' in output
    assert 'PASS imap-login-and-fetch' in output
    assert 'PASS maildir-on-disk' in output
    assert 'PASS relayhost-delivery' in output
