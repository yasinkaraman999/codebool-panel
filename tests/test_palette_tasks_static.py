"""Ctrl+K command palette and top-bar task indicator (static checks)."""
import pathlib
import re
import shutil
import subprocess

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
API = ROOT / 'services' / 'control-api'
STATIC = API / 'static'
MODULES = ('palette.js', 'tasks.js')


def read(path):
    return path.read_text(encoding='utf-8')


def test_modules_wired_everywhere():
    index = read(STATIC / 'index.html')
    browser = read(API / 'browser.py')
    deploy = read(ROOT / 'ops' / 'deploy-control-api.sh')
    for name in MODULES:
        assert (STATIC / 'views' / name).is_file(), name
        assert '/ui/views/' + name in index, name
        assert "'" + name + "'" in browser, name
        assert 'static/views/' + name in deploy, name
    # Both load after app.js so the shell helpers exist when they bind.
    assert index.index('/ui/app.js') < index.index('/ui/views/palette.js')
    assert index.index('/ui/app.js') < index.index('/ui/views/tasks.js')


def test_modules_respect_strict_csp():
    for name in MODULES:
        text = read(STATIC / 'views' / name)
        assert not re.search(r'style\s*=|\bon[a-z]+\s*=\s*["\']', text), name
        assert 'eval(' not in text and 'new Function' not in text, name
        assert 'escHtml(' in text, name


def test_palette_contract():
    js = read(STATIC / 'views' / 'palette.js')
    assert 'window.KatmanPalette' in js
    assert "'/ui/search?q=' + encodeURIComponent(q)" in js
    # Ctrl+K and Cmd+K, debounce, minimum length, recent items per user.
    assert 'e.ctrlKey || e.metaKey' in js
    assert 'DEBOUNCE_MS' in js and 'MIN_CHARS = 2' in js
    assert "'clp_palette_recent:' + userId()" in js
    # Accessible combobox + listbox with active descendant.
    for token in ('role="combobox"', 'role="listbox"', 'role="option"', 'aria-activedescendant',
                  'aria-modal="true"', "'ArrowDown'", "'ArrowUp'", "'Enter'", "'Escape'"):
        assert token in js, token
    # Actions are role-gated like the existing buttons (no customer wizards).
    assert "r === 'superadmin' || r === 'reseller'" in js
    assert "uiGo('subscription-new')" in js and "uiGo('domain-new')" in js
    # Stale responses are dropped.
    assert 'mine !== seq' in js


def test_tasks_contract():
    js = read(STATIC / 'views' / 'tasks.js')
    assert 'window.KatmanTasks' in js
    assert "'/ui/operations/active'" in js
    assert 'BUSY_MS = 5000' in js and 'IDLE_MS = 30000' in js
    assert 'visibilitychange' in js and 'document.hidden' in js
    # One toast per finished operation, per user, per tab session.
    assert "loadSet('toasted')" in js and "saveSet('toasted', toasted)" in js
    assert "'clp_tasks_' + name + ':' + uid()" in js
    assert "T('{ad} tamamlandı.'" in js and "T('{ad} başarısız.'" in js
    assert 'aria-haspopup="menu"' in js and 'aria-expanded' in js


def test_app_shell_hooks():
    app = read(STATIC / 'app.js')
    assert 'id="tasks-wrap"' in app
    assert 'window.KatmanTasks.mount(' in app
    assert 'window.KatmanPalette.bindTrigger(search)' in app
    assert "window.KatmanPalette.open('')" in app
    assert 'window.KatmanTasks.kick()' in app
    assert 'window.KatmanOpenSubscription=' in app
    assert 'window.KatmanResellerOpen' in read(STATIC / 'views' / 'resellers.js')


def test_endpoints_declared():
    ui = read(API / 'ui_api.py')
    assert "@app.get('/ui/search')" in ui
    assert "@app.get('/ui/operations/active')" in ui
    assert 'def tenant_scope(user)' in ui


def test_css_present_for_both_widgets():
    css = read(STATIC / 'views.css')
    for sel in ('.kp-backdrop', '.kp-opt.active', '.tk-badge', '.tk-pop'):
        assert sel in css, sel
    # Full-screen palette on phones.
    assert re.search(r'@media \(max-width:720px\)\{\s*\.kp-backdrop', css)


@pytest.mark.skipif(not shutil.which('node'), reason='node not installed')
def test_modules_parse():
    for name in MODULES:
        result = subprocess.run(['node', '--check', str(STATIC / 'views' / name)],
                                capture_output=True, text=True)
        assert result.returncode == 0, result.stderr
