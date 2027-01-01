"""Deploy contract for white-label branding.

Pins the manifest entries, asset allow-list, router wiring and
migration grants so a later refactor cannot silently stop installing a module,
its helper, its view or its runtime directory. These are literal checks on
reviewed artefacts, not behaviour tests.
"""
from pathlib import Path

ROOT = Path(__file__).parents[1]
API = ROOT / 'services' / 'control-api'
DEPLOY = (ROOT / 'ops' / 'deploy-control-api.sh').read_text()
APP = (API / 'app.py').read_text()
BROWSER = (API / 'browser.py').read_text()
INDEX = (API / 'static' / 'index.html').read_text()
MIGRATION_027 = (API / 'migrations' / '027_branding.sql').read_text()


def test_routers_are_wired():
    assert 'from branding_api import install_branding' in APP
    assert 'install_branding(app, connect, authenticate, superadmin)' in APP


def test_manifest_installs_modules_views_helper_and_assets():
    for module in ('branding_api.py',):
        assert f'services/control-api/{module}|/opt/cloudpanel-control/api/{module}' in DEPLOY, module
        # installed_files alone is a verification list; the module must also be
        # in the explicit copy line or the deploy fails after stopping the API.
        assert f'services/control-api/{module} ' in DEPLOY, module
    for view in ('brand.js',):
        assert f'services/control-api/static/views/{view}|/opt/cloudpanel-control/api/static/views/{view}' in DEPLOY, view
    assert 'install -m 644 services/control-api/static/views/*.js' in DEPLOY
    assert 'install -m 644 services/control-api/migrations/*.sql' in DEPLOY


def test_brand_asset_directory_and_grants_are_in_the_manifest():
    assert 'install -d -o controlapi -g controlapi -m 700 /var/lib/cloudpanel-control/brand' in DEPLOY
    assert ('GRANT SELECT, INSERT, UPDATE, DELETE ON branding, brand_assets, '
            'branding_events TO controlapi;') in DEPLOY
    assert ('GRANT USAGE,SELECT ON SEQUENCE branding_id_seq, '
            'branding_events_id_seq TO controlapi;') in DEPLOY


def test_migrations_record_versions_and_grant_guarded():
    for text, version, tables in (
            (MIGRATION_027, 27, 'branding, brand_assets, branding_events'),):
        assert f'INSERT INTO schema_migrations(version) VALUES ({version});' in text
        assert "IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'controlapi')" in text
        assert tables in text


def test_browser_and_index_serve_reviewed_views():
    assert "'brand.js'" in BROWSER
    app_at = INDEX.index('/ui/app.js')
    for view in ('brand.js',):
        assert f'/ui/views/{view}' in INDEX, view
        assert INDEX.index(f'/ui/views/{view}') > app_at, view
