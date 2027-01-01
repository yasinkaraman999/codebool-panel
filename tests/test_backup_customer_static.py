"""Static guards for customer self-service backups: UI wiring, labels, CSP
hygiene, migration 060 and the documented API."""
import re
from pathlib import Path

ROOT = Path(__file__).parents[1]
API = ROOT / 'services' / 'control-api'
VIEW = API / 'static' / 'views' / 'backups.js'
APP = API / 'static' / 'app.js'
MIGRATION = API / 'migrations' / '060_customer_backups.sql'
DOCS = ROOT / 'docs' / 'backups.md'


def test_site_view_offers_backup_now_download_and_granular_restore():
    text = VIEW.read_text()
    for needle in (">' + esc(t('Şimdi yedek al')) + '</button>", 'data-backup-now', "'/backups', 'POST'",
                   '/download?part=', "encodeURIComponent('db:' + name)",
                   'data-restore-file', 'data-restore-db', "'/restore/file'", "'/restore/db'",
                   'Bugün kalan: ', 'Müşteri yedeği', 'Onaylamak için veritabanı adını yazın',
                   'function bindSiteActions', 'uiOpenModal', 'Dosya indirme: yalnızca tam yedek'):
        assert needle in text, needle
    # Both the admin site picker and the domain tab bind the actions.
    assert text.count('bindSiteActions(root, {') == 2


def test_site_view_respects_csp_and_escapes():
    text = VIEW.read_text()
    assert not re.search(r'\son[a-z]+="', text), 'inline event handler'
    assert 'style="' not in text
    assert "esc(t('İndir: {ad}', { ad: name }))" in text
    assert 'esc(name)' in text and 'esc(run.snapshot || run.id)' in text


def test_manager_and_dashboard_label_customer_runs():
    assert "run.trigger === 'customer' ? t('Müşteri yedeği')" in VIEW.read_text()
    # The old inline admin panel in app.js was dead code (views/backups.js
    # owns the page) and has been removed.
    assert 'function backupsPanel' not in APP.read_text()


def test_migration_widens_trigger_check_and_indexes_site():
    text = MIGRATION.read_text()
    assert "CHECK (trigger IN ('schedule','manual','customer'))" in text
    assert 'backup_runs_customer_site' in text and "(options->>'site_id')" in text
    assert 'INSERT INTO schema_migrations(version) VALUES (60)' in text


def test_docs_describe_customer_self_service():
    text = DOCS.read_text()
    for needle in ('POST /sites/{site_id}/backups',
                   'GET /sites/{site_id}/backups/{run_id}/download',
                   'Customer self-service', 'site-artifact-copy'):
        assert needle in text, needle
