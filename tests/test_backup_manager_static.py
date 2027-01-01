"""Static guards for the backup manager: UI, sudoers, deploy, unit, migration, drill."""
import re
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).parents[1]
API = ROOT / 'services' / 'control-api'
VIEW = API / 'static' / 'views' / 'backups.js'
DEPLOY = ROOT / 'ops' / 'deploy-control-api.sh'


def view():
    return VIEW.read_text(encoding='utf-8')


def test_manager_view_parses():
    node = shutil.which('node')
    if not node:
        return
    result = subprocess.run([node, '--check', str(VIEW)], capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stderr


def test_manager_toolbar_columns_and_labels():
    text = view()
    for label in ('Yedekleme Yöneticisi', 'Yedekle', 'Çizelge', 'Ayarlar', 'Sil',
                  'Yapılandırma', 'Posta mesajları', 'Kullanıcı dosyaları', 'Veritabanları',
                  'Tam', 'Artımlı', 'Oluşturulma', 'Açıklama', 'Konum', 'Boyut',
                  'Sıkıştırma yok', 'En hızlı', 'Hızlı', 'Normal', 'En fazla',
                  'Uzak depolamaya yükleme başarısız olursa yerelde sakla',
                  'Günlük dosyalarını hariç tut', 'Günlüğü görüntüle', 'Toplam '):
        assert label in text, label
    assert ('Son yedeklemeden sonra değişen site ve posta dosyalarını yedekler; '
            'veritabanları her zaman tam yedeklenir.') in text


def test_manager_calls_the_new_endpoints():
    text = view()
    for path in ("'/admin/backups/run'", "'/admin/backups/schedule'", "'/admin/backups/settings'",
                 "'/admin/backups/delete'", "'/admin/backups/config'", "'/contents'", "'/restore'"):
        assert path in text, path


def test_manager_view_is_csp_safe_and_escaped():
    text = view()
    assert not re.search(r'style="', text)
    assert not re.search(r'\son[a-z]+="', text)
    assert '`' not in text, 'no template literals: interpolation must go through esc()'
    assert '<img' not in text
    assert 'sessionstorage' not in text.lower() and 'localstorage' not in text.lower()
    assert 'esc(run.comment' in text
    assert 'esc(warningText(item))' in text


def test_delete_confirmation_names_dependents():
    text = view()
    assert 'chainDependents(state.runs, ids)' in text
    assert 'Bağlı yedeklerle birlikte sil' in text
    assert 'include_dependents' in text


def test_sudoers_has_anchored_manager_verbs():
    text = (API / 'sudoers').read_text()
    for verb in ('config-get', 'config-set', 'delete-runs', 'restore-run'):
        assert 'NOPASSWD: /usr/local/sbin/cloudpanel-backup ^%s$' % verb in text
    assert 'cloudpanel-backup ^schedule-apply$' not in text  # deploy-only, run as root


def test_deploy_creates_state_dir_and_applies_schedule():
    text = DEPLOY.read_text()
    assert 'install -d -o root -g root -m 700 /var/lib/cloudpanel-backup\n' in text
    assert 'install -d -o root -g root -m 700 /var/lib/cloudpanel-backup/snar' in text
    apply = text.index('/usr/local/sbin/cloudpanel-backup schedule-apply')
    assert apply < text.index('systemctl enable --now cloudpanel-backup.timer')
    assert apply > text.index('ops/systemd/cloudpanel-backup.timer /etc/systemd/system/cloudpanel-backup.timer')


def test_unit_can_write_chain_state():
    text = (ROOT / 'ops' / 'systemd' / 'cloudpanel-backup.service').read_text()
    assert 'ReadWritePaths=/var/backups/cloudpanel /var/lib/cloudpanel-backup /run/lock' in text


def test_migration_053_adds_chain_columns():
    text = (API / 'migrations' / '053_backup_manager.sql').read_text()
    for column in ('backup_type', 'chain_id', 'parent_snapshot', 'comment', 'storage',
                   'options', 'warnings', 'content'):
        assert 'ADD COLUMN IF NOT EXISTS %s' % column in text
    assert "CHECK (backup_type IN ('full','incremental'))" in text
    assert 'length(comment) <= 200' in text
    assert 'INSERT INTO schema_migrations(version) VALUES (53)' in text


def test_drill_skips_hash_compare_for_incremental_and_offsite_artifacts():
    text = (ROOT / 'ops' / 'backup-drill.sh').read_text()
    assert "if int(item.get('level') or 0) > 0:" in text
    assert 'remote-only.json' in text


def test_example_config_uses_the_new_schedule():
    import json
    raw = json.loads((ROOT / 'ops' / 'backup.example.json').read_text())
    assert raw['schedule']['timezone'] == 'Europe/Istanbul'
    assert raw['settings']['compression'] == 'fast'
    assert raw['artifacts']['mail'] is True


def test_every_artifact_kind_is_allowed_by_the_schema():
    # 2026-12-13: accounts.json.zst (kind "accounts") failed every run on cp1
    # because backup_artifacts.kind still only allowed the original kinds.
    import re
    helper = (API / 'backup_helper.py').read_text()
    kinds = set(re.findall(r"\]\s*=\s*\('([a-z_]+)',", helper))
    allowed = set()
    for path in sorted((API / 'migrations').glob('*.sql')):
        for match in re.findall(r"backup_artifacts_kind_check\s+CHECK\s*\(kind IN \(([^)]*)\)\)|kind\s+text NOT NULL CHECK \(kind IN \(([^)]*)\)\)", path.read_text()):
            body = match[0] or match[1]
            allowed = set(re.findall(r"'([a-z_]+)'", body))
    assert 'accounts' in kinds
    assert kinds <= allowed | {'pg', 'pdns', 'configs', 'mail', 'files'}, kinds - allowed


def test_retention_modal_is_per_storage():
    text = view()
    assert 'data-mgr="retention"' in text and "'/admin/backups/retention'" in text
    for label in ('Saklama', 'Sunucuda', 'Uzak depolamada (R2)', 'En fazla N tam yedek',
                  'Sunucuda yedekler en fazla (GB)'):
        assert label in text, label
    # The old single field moved out of the schedule modal.
    assert 'name="max_full_backups"' not in text
