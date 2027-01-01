"""Static guarantees for the "Tam mobil" layer (static/mobile.css, 2026-12-16).

mobile.css owns phone/tablet layout and must load after every other
stylesheet; tables become cards only through the data-label contract.
"""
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
APP = (STATIC / 'app.js').read_text(encoding='utf-8')
MOBILE_PATH = STATIC / 'mobile.css'
MOBILE_CSS = MOBILE_PATH.read_text(encoding='utf-8') if MOBILE_PATH.is_file() else ''
MOBILE_LINK = '<link rel="stylesheet" href="/ui/mobile.css">'


def _media_blocks(css: str, query: str) -> str:
    """Concatenated bodies of every top-level @media block whose prelude contains query."""
    css = re.sub(r'/\*.*?\*/', '', css, flags=re.S)
    out = []
    for match in re.finditer(r'@media\s*([^{]*)\{', css):
        if query not in match.group(1).replace(' ', ''):
            continue
        depth, i = 1, match.end()
        while depth and i < len(css):
            depth += {'{': 1, '}': -1}.get(css[i], 0)
            i += 1
        out.append(css[match.end():i - 1])
    return '\n'.join(out)


def test_mobile_css_exists_and_nonempty():
    assert MOBILE_PATH.is_file(), 'mobile.css is missing'
    assert MOBILE_CSS.strip(), 'mobile.css is empty'


def test_mobile_css_is_linked_last():
    assert MOBILE_LINK in HTML, 'index.html does not link mobile.css'
    sheets = re.findall(r'<link rel="stylesheet" href="([^"]+)">', HTML)
    assert sheets and sheets[-1] == '/ui/mobile.css', f'mobile.css must be the last stylesheet, got {sheets}'
    assert sheets.index('/ui/skin-v2.css') < sheets.index('/ui/mobile.css')


def test_viewport_allows_safe_area():
    assert 'viewport-fit=cover' in HTML
    assert 'env(safe-area-inset-bottom)' in MOBILE_CSS
    assert 'env(safe-area-inset-top)' in MOBILE_CSS


def test_mobile_css_served_and_deployed():
    match = re.search(r"if name not in \(([^)]*)\):", BROWSER)
    assert match and "'mobile.css'" in match.group(1), 'mobile.css missing from the /ui asset allow-list'
    pair = 'services/control-api/static/mobile.css|/opt/cloudpanel-control/api/static/mobile.css'
    assert pair in DEPLOY, 'mobile.css missing from the installed_files table'
    static_install = [
        line for line in DEPLOY.splitlines()
        if line.startswith('install -m 644') and 'services/control-api/static/index.html' in line
    ]
    assert any('services/control-api/static/mobile.css' in line for line in static_install)


@pytest.mark.parametrize('query', ('max-width:1024px', 'max-width:900px', 'max-width:720px', 'max-width:360px'))
def test_key_breakpoints_present(query):
    assert _media_blocks(MOBILE_CSS, query).strip(), f'no @media ({query}) block'


def test_tables_become_cards_via_data_label():
    phone = _media_blocks(MOBILE_CSS, 'max-width:720px')
    assert 'content:attr(data-label)' in phone, 'card rule must print the column label from data-label'
    assert 'td[data-label]' in phone, 'card mode must key on cells that carry data-label'
    assert re.search(r'\.tablewrap[^{]*\{[^}]*overflow-x:auto', phone), \
        'tables without data-label must keep the horizontal-scroll .tablewrap'


def test_phone_rules_cover_core_surfaces():
    phone = _media_blocks(MOBILE_CSS, 'max-width:720px')
    for needle in ('.modal', '.modal-foot', '.popover', '.km-menu', '#notice', '.global-search',
                   'font-size:16px', '.fm-', '.wizard-steps'):
        assert needle in phone, needle
    touch = MOBILE_CSS[MOBILE_CSS.find('pointer:coarse'):]
    assert 'min-height:44px' in touch, 'touch targets must be at least 44px'


def test_entry_pages_are_one_column_on_phones():
    skin = (STATIC / 'skin-v2.css').read_text(encoding='utf-8')
    phone = _media_blocks(skin, 'max-width:920px')
    assert '.login-art{display:none}' in phone
    assert 'font-size:16px' in phone, 'iOS zooms into smaller inputs'


def test_drawer_is_restored_on_phones():
    drawer = _media_blocks(MOBILE_CSS, 'max-width:900px')
    assert 'body.nav-open .app-shell aside.sidebar' in drawer
    assert '.nav-scrim' in drawer and '.nav-toggle' in drawer
    # body touch-action:none (style.css) blocked scrolling inside the drawer
    assert 'body.nav-open{touch-action:auto' in drawer.replace(' ', '')


def test_drawer_js_contract():
    assert "matchMedia('(max-width:900px)')" in APP
    assert "setAttribute('inert'" in APP, 'workspace must be inert behind the open drawer'
    assert 'function uiTabsIntoView' in APP


@pytest.mark.parametrize('token', ('@import', 'url(http', '@font-face', '<style'))
def test_mobile_css_has_no_external_assets(token):
    assert token not in MOBILE_CSS, token
