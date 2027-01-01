"""Branding statics: migration, wiring, UI shell, email templates and docs.

No database and no browser: these pin the files a deploy must ship and the
security-relevant contracts that are easy to regress (SVG allow-list, no inline
style under CSP, escaping of brand text, cache header wiring).
"""
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SERVICE = ROOT / 'services' / 'control-api'
sys.path.insert(0, str(SERVICE))
import mail_templates  # noqa: E402 - service module added to sys.path above
STATIC = SERVICE / 'static'
MIGRATION = SERVICE / 'migrations' / '027_branding.sql'
API = (SERVICE / 'branding_api.py').read_text(encoding='utf-8')
BRAND_JS = (STATIC / 'views' / 'brand.js').read_text(encoding='utf-8')
APP_JS = (STATIC / 'app.js').read_text(encoding='utf-8')
CSS = (STATIC / 'style.css').read_text(encoding='utf-8')
INDEX = (STATIC / 'index.html').read_text(encoding='utf-8')
BROWSER = (SERVICE / 'browser.py').read_text(encoding='utf-8')
MANIFEST = (ROOT / 'ops' / 'deploy-control-api.sh').read_text(encoding='utf-8')
MIGRATION_SQL = MIGRATION.read_text(encoding='utf-8')


# ----------------------------------------------------------------- migration

def test_migration_027_exists_and_registers_version():
    assert MIGRATION.is_file()
    assert 'INSERT INTO schema_migrations(version) VALUES (27);' in MIGRATION_SQL


def test_migration_defines_branding_and_asset_tables():
    for table in ('CREATE TABLE IF NOT EXISTS branding (',
                  'CREATE TABLE IF NOT EXISTS brand_assets (',
                  'CREATE TABLE IF NOT EXISTS branding_events ('):
        assert table in MIGRATION_SQL
    for column in ('brand_name', 'primary_color', 'accent_color', 'logo_asset_id',
                   'favicon_asset_id', 'login_title', 'login_subtitle',
                   'footer_text', 'support_email', 'updated_by', 'updated_at'):
        assert column in MIGRATION_SQL, column


def test_migration_has_no_custom_css_column():
    assert 'custom_css' not in MIGRATION_SQL
    assert 'custom_css' not in API.replace('custom_css column', '')
    # A design decision, not an omission: no tenant CSS/HTML is ever stored.
    assert 'no custom_css column' in API


def test_migration_scope_check_and_unique_indexes():
    assert "CHECK ((scope = 'global' AND reseller_id IS NULL)" in MIGRATION_SQL
    assert 'branding_global_unique' in MIGRATION_SQL
    assert 'branding_reseller_unique' in MIGRATION_SQL
    assert "scope         text NOT NULL CHECK (scope IN ('global','reseller'))" in MIGRATION_SQL


def test_migration_asset_constraints():
    assert "mime IN ('image/png','image/jpeg','image/webp')" in MIGRATION_SQL
    assert 'size BETWEEN 1 AND 524288' in MIGRATION_SQL
    assert 'width BETWEEN 1 AND 4096' in MIGRATION_SQL
    assert "stored_path ~ '^[0-9a-f]{64}" in MIGRATION_SQL


def test_migration_grants_guarded_for_runtime_role():
    assert "IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'controlapi')" in MIGRATION_SQL


# ------------------------------------------------------------------ api module

def test_install_function_present_and_app_py_wired():
    assert 'def install_branding(app, connect, authenticate, superadmin' in API
    app_py = (SERVICE / 'app.py').read_text(encoding='utf-8')
    assert 'from branding_api import install_branding' in app_py
    assert 'install_branding(app, connect, authenticate, superadmin)' in app_py


def test_asset_allow_list_excludes_svg_and_scripts():
    assert "'image/png': 'png'" in API
    assert "'image/jpeg': 'jpg'" in API
    assert "'image/webp': 'webp'" in API
    assert 'image/svg' not in API
    assert "b'<svg'" not in API
    assert 'text/html' not in API


def test_api_serves_nosniff_and_immutable_cache():
    assert "'Cache-Control': 'public, max-age=31536000, immutable'" in API
    assert "'X-Content-Type-Options': 'nosniff'" in API
    assert 'O_NOFOLLOW' in API
    assert 'os.O_EXCL' in API


def test_api_rejects_markup_in_every_text_field():
    assert "if '<' in cleaned or '>' in cleaned:" in API
    for field in ('brand_name', 'login_title', 'login_subtitle', 'footer_text'):
        assert field in API, field


def test_api_has_contrast_gate():
    assert 'MIN_CONTRAST = 3.0' in API
    assert 'def contrast_ratio(' in API
    assert 'relative_luminance' in API


# ------------------------------------------------------------------- wiring

def test_brand_script_is_loaded_after_settings_and_profile():
    assert '/ui/views/brand.js' in INDEX
    assert INDEX.index('/ui/views/settings.js') < INDEX.index('/ui/views/brand.js')
    assert INDEX.index('/ui/views/profile.js') < INDEX.index('/ui/views/brand.js')


def test_brand_script_is_served_by_browser_allow_list():
    assert "'brand.js'" in BROWSER
    assert "'brand.js', 'brand.js'" not in BROWSER


def test_brand_asset_prefix_bypasses_no_store():
    assert "request.url.path.startswith(('/ui/brand/', '/ui/icon/'))" in BROWSER
    assert 'public, max-age=31536000, immutable' in BROWSER


def test_manifest_ships_api_and_ui_files():
    assert 'services/control-api/branding_api.py|/opt/cloudpanel-control/api/branding_api.py' in MANIFEST
    assert 'services/control-api/static/views/brand.js|/opt/cloudpanel-control/api/static/views/brand.js' in MANIFEST


# ---------------------------------------------------------------------- shell

def test_app_js_applies_brand_tokens_and_title():
    assert 'function brandApply(data)' in APP_JS
    assert "setProperty('--brand-primary'" in APP_JS
    assert "setProperty('--brand-accent'" in APP_JS
    # the tab title: the page first, the brand last
    assert "page+' - '+suffix" in APP_JS and "b.name+' Panel'" in APP_JS


def test_app_js_caches_brand_with_version_and_ttl():
    assert "const BRAND_CACHE='clp_brand'" in APP_JS
    assert 'BRAND_CACHE_VERSION=1' in APP_JS
    assert 'BRAND_TTL' in APP_JS
    assert 'localStorage.setItem(BRAND_CACHE' in APP_JS


def test_app_js_restricts_logo_url_to_asset_route():
    assert r'/^\/ui\/brand\/[0-9a-fA-F-]{36}$/' in APP_JS
    assert 'function brandSafeLogo' in APP_JS


def test_app_js_login_view_uses_brand_copy_and_footer():
    assert 'loginShell(t(b.login_title),t(b.login_subtitle),' in APP_JS
    shell = APP_JS[APP_JS.index('function loginShell('):]
    assert '<h1>${esc(title)}</h1><p class="login-description">${esc(desc)}</p>' in shell
    assert 'b.footer_text' in APP_JS
    assert 'brandLoad(true)' in APP_JS


def test_app_js_does_not_hardcode_the_old_brand_in_login_markup():
    login_start = APP_JS.index('function loginView()')
    login_end = APP_JS.index('function ', login_start + 1)
    block = APP_JS[login_start:login_end]
    assert 'Katman Kontrol Paneli' not in block


def test_style_css_defines_brand_tokens():
    assert '--brand-primary:#2472df' in CSS
    assert '--brand-accent:#2f8f74' in CSS
    assert '--accent:var(--brand-primary)' in CSS
    assert '.brand-logo{' in CSS


# ------------------------------------------------------------------- brand.js

def test_brand_js_registers_as_settings_and_profile_section():
    assert "wrapPage('settings', { kind: 'global' })" in BRAND_JS
    assert "wrapPage('profile', { kind: 'self' })" in BRAND_JS
    assert "__brandWrapped" in BRAND_JS
    assert 'MutationObserver' in BRAND_JS


def test_brand_js_has_no_inline_style_attribute():
    assert not re.search(r'style="', BRAND_JS)
    assert 'style.background' in BRAND_JS  # CSSOM, allowed under CSP


def test_brand_js_escapes_every_brand_text_field():
    assert "esc(b.name" in BRAND_JS
    assert "esc(b.login_title" in BRAND_JS
    assert "esc(b.login_subtitle" in BRAND_JS
    assert "esc(b.footer_text" in BRAND_JS
    assert "esc(b.support_email" in BRAND_JS
    assert 'innerHTML' in BRAND_JS


def test_brand_js_has_upload_reset_and_contrast_warning():
    assert "'/admin/branding/assets'" in BRAND_JS
    assert 'FormData' in BRAND_JS
    assert 'branding/reset' in BRAND_JS
    assert 'en az 3:1 kontrast' in BRAND_JS
    assert 'data-brand-logo' in BRAND_JS


def test_brand_js_validates_logo_url_again():
    assert r'/^\/ui\/brand\/[0-9a-fA-F-]{36}$/' in BRAND_JS
    assert 'function safeLogo' in BRAND_JS


def test_brand_js_parses_under_node():
    node = shutil.which('node')
    if not node:
        return
    result = subprocess.run([node, '--check', str(STATIC / 'views' / 'brand.js')],
                            capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stderr


def test_brand_js_avoids_unescaped_user_css():
    assert 'style.cssText' not in BRAND_JS
    assert 'insertRule' not in BRAND_JS
    assert '<style' not in BRAND_JS


# ---------------------------------------------------------------- mail brand

def test_mail_templates_brand_resolver_and_fallback():
    assert hasattr(mail_templates, 'set_brand_resolver')
    assert mail_templates.BRAND['name'] == 'Codebool'
    mail_templates.set_brand_resolver(None)
    default = mail_templates.render('test_mail', {'sent_at': 'x', 'host': 'h', 'mode': 'm'})
    assert 'Codebool' in default['text']
    assert 'CODEBOOL' in default['html']


def test_mail_templates_use_resolved_brand_and_support_email():
    mail_templates.set_brand_resolver(
        lambda: {'name': 'Bulut A.Ş.', 'support_email': 'destek@bulut.test'})
    try:
        rendered = mail_templates.render('test_mail',
                                         {'sent_at': 'x', 'host': 'h', 'mode': 'm'})
        assert '— Bulut A.Ş.' in rendered['text']
        assert 'Destek: destek@bulut.test' in rendered['text']
        assert 'BULUT A.Ş.' in rendered['html']
        assert 'destek@bulut.test' in rendered['html']
    finally:
        mail_templates.set_brand_resolver(None)


def test_mail_templates_resolver_failure_falls_back():
    def boom():
        raise RuntimeError('db down')

    mail_templates.set_brand_resolver(boom)
    try:
        rendered = mail_templates.render('test_mail',
                                         {'sent_at': 'x', 'host': 'h', 'mode': 'm'})
        assert 'Codebool' in rendered['text']
    finally:
        mail_templates.set_brand_resolver(None)


def test_mail_templates_escape_brand_text():
    mail_templates.set_brand_resolver(
        lambda: {'name': '<script>alert(1)</script>', 'support_email': None})
    try:
        rendered = mail_templates.render('test_mail',
                                         {'sent_at': 'x', 'host': 'h', 'mode': 'm'})
        assert '<script' not in rendered['html'].lower()
        assert '&lt;SCRI' in rendered['html'] or '&lt;SCRİ' in rendered['html']
    finally:
        mail_templates.set_brand_resolver(None)


# ---------------------------------------------------------------------- docs

def test_docs_exist_in_turkish_with_required_sections():
    doc = ROOT / 'docs' / 'branding.md'
    assert doc.is_file()
    text = doc.read_text(encoding='utf-8')
    for heading in ('## Kapsamlar', '## Görsel kuralları', '## Güvenlik',
                    '## Sıfırlama', '## Kurulum'):
        assert heading in text, heading
    assert 'custom_css' in text
    assert 'SVG' in text
