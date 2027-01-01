"""Static guarantees that the live-panel skin-v2 asset is registered and CSP-safe."""
from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
API = ROOT / 'services' / 'control-api'
STATIC = API / 'static'
HTML = (STATIC / 'index.html').read_text(encoding='utf-8')
BROWSER = (API / 'browser.py').read_text(encoding='utf-8')
DEPLOY = (ROOT / 'ops' / 'deploy-control-api.sh').read_text(encoding='utf-8')
SKIN_PATH = STATIC / 'skin-v2.css'
# A missing asset is reported by test_skin_css_exists_and_nonempty rather than
# breaking collection, but no assertion is weakened: the marker tests then see
# empty text and fail with the same missing artefact signal.
SKIN_CSS = SKIN_PATH.read_text(encoding='utf-8') if SKIN_PATH.is_file() else ''

THEME_LINK = '<link rel="stylesheet" href="/ui/theme.css">'
SKIN_LINK = '<link rel="stylesheet" href="/ui/skin-v2.css">'


def test_index_links_skin_v2_immediately_after_theme():
    assert THEME_LINK + SKIN_LINK in HTML, 'skin-v2.css must load directly after theme.css'
    for legacy in (
        'href="/ui/style.css"',
        'href="/ui/views.css"',
        'src="/ui/app.js"',
        '<div id="root">',
        '<div id="notice"',
        'lang="tr"',
        'name="viewport"',
    ):
        assert legacy in HTML, legacy


def test_browser_allow_list_registers_skin_v2():
    match = re.search(r"if name not in \(([^)]*)\):", BROWSER)
    assert match, 'asset allow-list not found in browser.py'
    allow_list = match.group(1)
    for name in ('skin-v2.css', 'app.js', 'style.css', 'views.css', 'theme.css'):
        assert "'" + name + "'" in allow_list, name


def test_browser_csp_unchanged_and_style_self_only():
    csp_lines = [line for line in BROWSER.splitlines() if 'Content-Security-Policy' in line]
    assert csp_lines, 'CSP header not found in browser.py'
    csp = csp_lines[0]
    assert "style-src 'self'" in csp
    assert 'unsafe-inline' not in csp
    assert 'unsafe-inline' not in BROWSER


def test_deploy_registers_skin_v2():
    pair = 'services/control-api/static/skin-v2.css|/opt/cloudpanel-control/api/static/skin-v2.css'
    assert pair in DEPLOY, 'skin-v2.css missing from the installed_files table'
    static_install = [
        line for line in DEPLOY.splitlines()
        if line.startswith('install -m 644') and 'services/control-api/static/index.html' in line
    ]
    assert static_install, 'explicit static CSS install line not found'
    assert any('services/control-api/static/skin-v2.css' in line for line in static_install), \
        'skin-v2.css missing from the explicit static install line'


def test_skin_css_exists_and_nonempty():
    assert SKIN_PATH.is_file(), 'skin-v2.css is missing'
    assert SKIN_PATH.stat().st_size > 0, 'skin-v2.css is empty'
    assert SKIN_CSS.strip(), 'skin-v2.css has no content'


@pytest.mark.parametrize('marker', (
    'html[data-theme="dark"]',
    ':focus-visible',
    'prefers-reduced-motion',
    '248px',
    '--brand-primary',
))
def test_skin_css_required_markers(marker):
    assert marker in SKIN_CSS, marker


@pytest.mark.parametrize('token', (
    '@import',
    'url(http',
    '@font-face',
    'src=',
    '<style',
))
def test_skin_css_has_no_external_or_inline_assets(token):
    assert token not in SKIN_CSS, token
