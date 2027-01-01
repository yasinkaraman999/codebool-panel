"""UI copy and wiring: superadmin-only tab, Turkish states, no download."""
import shutil
import subprocess
from pathlib import Path

import pytest

SERVICE_DIR = Path(__file__).resolve().parents[1]
APP_JS = SERVICE_DIR / 'static' / 'app.js'
BACKUPS_JS = SERVICE_DIR / 'static' / 'views' / 'backups.js'
STYLE = SERVICE_DIR / 'static' / 'style.css'


def test_backup_tab_is_superadmin_only():
    text = APP_JS.read_text()
    assert "names.backups=N_('Yedekler'" in text
    # Non-superadmins get a read-only notice page; the server panel itself is
    # rendered and bound only for a superadmin.
    assert "if(me.role!=='superadmin'&&(tab==='mail'||tab==='backups'))" in text
    # The superadmin page is views/backups.js; the old inline panel (with a
    # hard-coded schedule) was dead code and is gone.
    assert 'backupsPanel' not in text and 'bindBackupActions' not in text
    assert "KatmanPages.register('backups'" in BACKUPS_JS.read_text()


def test_turkish_backup_copy_is_present():
    text = BACKUPS_JS.read_text()
    for phrase in ('Şimdi yedek al', '/admin/backups/run'):
        assert phrase in text, phrase


def test_no_dead_backup_helpers_left():
    text = APP_JS.read_text()
    for name in ('backupSparkline', 'backupAge', 'backupStatuses', 'backupErrors', '03:40 UTC'):
        assert name not in text, name
    assert '/admin/backups' in text


def test_dead_sparkline_style_removed():
    assert '.backup-trend' not in STYLE.read_text()


def test_node_syntax_check():
    node = shutil.which('node')
    if not node:
        pytest.skip('node is not installed')
    result = subprocess.run([node, '--check', str(APP_JS)], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
