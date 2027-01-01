"""Unit files, sudoers and deploy wiring are reviewed as text (no root)."""
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
SERVICE = ROOT / 'services' / 'control-api'
SERVICE_UNIT = ROOT / 'ops' / 'systemd' / 'cloudpanel-backup.service'
TIMER = ROOT / 'ops' / 'systemd' / 'cloudpanel-backup.timer'
DEPLOY = ROOT / 'ops' / 'deploy-control-api.sh'
SUDOERS = SERVICE / 'sudoers'


def test_service_unit_limits_and_paths():
    text = SERVICE_UNIT.read_text()
    for line in ('MemoryMax=768M', 'TasksMax=64', 'Nice=10', 'IOSchedulingClass=idle',
                 'TimeoutStartSec=3600', 'UMask=0077', 'PrivateTmp=true',
                 'ProtectSystem=full', 'ProtectHome=read-only',
                 'ReadWritePaths=/var/backups/cloudpanel /var/lib/cloudpanel-backup /run/lock',
                 'OnFailure=cloudpanel-alert@%n.service',
                 'ConditionPathExists=/etc/cloudpanel-control/backup.json',
                 'ExecStart=/usr/local/sbin/cloudpanel-backup run'):
        assert line in text, line


def test_timer_is_daily_utc_with_jitter_and_persistence():
    text = TIMER.read_text()
    assert 'OnCalendar=*-*-* 03:40:00 UTC' in text
    assert 'RandomizedDelaySec=600' in text
    assert 'Persistent=true' in text
    assert 'Unit=cloudpanel-backup.service' in text


def test_sudoers_lines_are_exact():
    text = SUDOERS.read_text()
    assert '/usr/local/sbin/cloudpanel-backup ^list$' in text
    assert '/usr/local/sbin/cloudpanel-backup ^verify$' in text
    assert '/usr/bin/systemctl ^--no-block start cloudpanel-backup[.]service$' in text
    # The API must never be granted a broad run verb, and restore is only the
    # three exact anchored verbs (each reads its payload on stdin).
    assert 'cloudpanel-backup ^run' not in text
    for verb in ('restore-site', 'restore-file', 'restore-db', 'artifact-copy',
                 'remote-list', 'remote-pull'):
        assert '/usr/local/sbin/cloudpanel-backup ^%s$' % verb in text
    assert 'cloudpanel-backup ^restore ' not in text
    assert 'cloudpanel-backup ^restore .*' not in text


def test_deploy_installs_helper_target_and_units():
    text = DEPLOY.read_text()
    assert 'services/control-api/backup_helper.py|/usr/local/sbin/cloudpanel-backup' in text
    assert 'services/control-api/backup_api.py|/opt/cloudpanel-control/api/backup_api.py' in text
    assert 'ops/restore.py|/usr/local/sbin/cloudpanel-restore' in text
    assert 'ops/backup-drill.sh|/usr/local/sbin/cloudpanel-backup-drill' in text
    assert 'backup_targets' in text
    assert 'install -d -o root -g root -m 700 /var/backups/cloudpanel' in text
    assert 'GRANT SELECT,INSERT,UPDATE ON backup_runs,backup_artifacts TO controlapi;' in text
    assert 'systemctl enable --now cloudpanel-backup.timer' in text
    assert 'ops/backup.example.json' in text


def test_deploy_never_creates_or_replaces_a_backup_key():
    deploy = (Path(__file__).resolve().parents[3] / 'ops' / 'deploy-control-api.sh').read_text()
    assert 'BACKUP_KEY' not in deploy and 'backup.key' not in deploy
    assert 'install -d -o root -g root -m 700 /etc/cloudpanel-control/backup-keys' in deploy


def test_alert_template_unit_exists_for_on_failure():
    root = Path(__file__).resolve().parents[3]
    unit = (root / 'ops' / 'systemd' / 'cloudpanel-alert@.service').read_text()
    assert 'Type=oneshot' in unit and '%i' in unit
    deploy = (root / 'ops' / 'deploy-control-api.sh').read_text()
    assert "/etc/systemd/system/cloudpanel-alert@.service'" in deploy


def test_mail_acme_skips_when_tls_comes_from_the_panel():
    root = Path(__file__).resolve().parents[3]
    unit = (root / 'ops' / 'systemd' / 'cloudpanel-mail-acme.service').read_text()
    assert 'ConditionPathExists=!/etc/cloudpanel-mail/tls-source.conf' in unit
    assert 'ConditionPathExists=/etc/cloudpanel-control/cloudflare.env' in unit
