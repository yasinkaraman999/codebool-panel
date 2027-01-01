"""Static guards for the backup/restore UI and migration wiring."""
from pathlib import Path

ROOT = Path(__file__).parents[1]
API = ROOT / 'services' / 'control-api'
VIEW = API / 'static' / 'views' / 'backups.js'
INDEX = API / 'static' / 'index.html'
MIGRATION = API / 'migrations' / '031_restore_jobs.sql'


def test_view_registers_admin_page_and_domain_tab():
    text = VIEW.read_text()
    assert "KatmanPages.register('backups'" in text
    assert "KatmanDomainTabs.register('backups'" in text
    assert "label: N_('Yedekler')" in text


def test_index_loads_backups_view():
    text = INDEX.read_text()
    assert '/ui/views/backups.js' in text
    assert text.index('/ui/views/backups.js') < text.index('</head>')


def test_view_escapes_dynamic_values():
    text = VIEW.read_text()
    assert 'function esc(value)' in text
    assert 'esc(item.name)' in text
    assert 'esc(site.domain)' in text
    assert 'esc(t(OPERATION[job.operation] || job.operation))' in text
    # Dynamic server strings must not be pasted raw into innerHTML.
    for unsafe in ('innerHTML=response', 'innerHTML = response',
                   '<td>${item', '<td>${run', '<strong>${site'):
        assert unsafe not in text


def test_view_never_decrypts_or_stores_secrets():
    text = VIEW.read_text().lower()
    for forbidden in ('cryptography', 'aes', 'private_key', 'localstorage',
                      'sessionstorage', 'access_key', 'secret_key'):
        assert forbidden not in text


def test_view_shows_turkish_restore_workflow():
    text = VIEW.read_text()
    for label in ('Geri yükle', 'Ön kontrol', 'Veritabanları', 'Dosyalar',
                  'Onaylamak için alan adını yazın', 'Geri yükleme geçmişi'):
        assert label in text


def test_migration_indexes_coverage_and_restore_history():
    text = MIGRATION.read_text()
    assert 'CREATE TABLE IF NOT EXISTS backup_site_coverage' in text
    assert 'PRIMARY KEY (run_id, site_id, artifact)' in text
    assert 'backup_site_coverage_site' in text
    assert "INSERT INTO schema_migrations(version) VALUES (31)" in text
    assert "'restore-site'" in text and "'restore-file'" in text and "'restore-db'" in text


def test_sudoers_grants_only_anchored_restore_verbs():
    text = (API / 'sudoers').read_text()
    for verb in ('restore-site', 'restore-file', 'restore-db', 'artifact-copy',
                 'remote-list', 'remote-pull'):
        assert ('cloudpanel-backup ^%s$' % verb) in text
    assert 'restore-site .*' not in text
    assert 'NOPASSWD: /usr/local/sbin/cloudpanel-backup *$' not in text
