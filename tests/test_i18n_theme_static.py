"""i18n infrastructure, theme modes and user preferences (static + node checks).

* static/i18n.js loads before app.js and before first paint; t()/tn()/N_(),
  dictionary registration, theme system|light|dark with live OS following,
  meta theme-color and window.KatmanPrefs behave as documented (exercised in
  node with a minimal DOM stub when node is installed).
* /ui/i18n/<lang>.js serves only reviewed two-letter dictionaries.
* The shell, profile page and dark CSS are wired; en.js covers every msgid
  scripts/i18n-extract.py finds.
"""
import importlib.util
import json
import pathlib
import re
import shutil
import subprocess
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
API = ROOT / 'services' / 'control-api'
STATIC = API / 'static'


def read(path):
    return path.read_text(encoding='utf-8')


def test_index_loads_i18n_synchronously_before_css_and_app():
    index = read(STATIC / 'index.html')
    tag = '<script src="/ui/i18n.js"></script>'
    assert tag in index, 'i18n.js must be a blocking (non-defer) head script'
    assert index.index(tag) < index.index('/ui/style.css') < index.index('/ui/app.js')
    assert '<meta name="theme-color"' in index and 'name="color-scheme" content="light dark"' in index


def test_i18n_js_is_csp_safe():
    js = read(STATIC / 'i18n.js')
    for bad in ('eval(', 'new Function', 'innerHTML', 'document.write', 'style='):
        assert bad not in js, bad
    # dictionary scripts: same origin path built only from a validated code
    assert "script.src = '/ui/i18n/' + code + '.js'" in js
    assert 'var LANG_RE = /^[a-z]{2}$/;' in js
    for api in ('window.t = t', 'window.tn = tn', 'window.N_ = N_', 'window.KatmanI18n',
                'window.KatmanTheme', 'window.KatmanPrefs', "matchMedia('(prefers-color-scheme: dark)')",
                "meta[name=\"theme-color\"]", "addEventListener('change'"):
        assert api in js, api


def test_browser_serves_i18n_assets_only_from_the_allowlist(tmp_path):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    sys.path.insert(0, str(API))
    from browser import install_browser

    app = FastAPI()
    install_browser(app, connect=None, login=None, logout=None, authenticate=lambda: None, Login=dict)
    client = TestClient(app, base_url='http://127.0.0.1:18880')
    ok = client.get('/ui/i18n.js')
    assert ok.status_code == 200 and 'KatmanI18n' in ok.text
    en = client.get('/ui/i18n/en.js')
    assert en.status_code == 200 and 'javascript' in en.headers['content-type']
    assert "register('en'" in en.text
    for bad in ('tr.js', 'EN.js', 'en.json', 'eng.js', '..%2Fapp.js', 'en.js.bak', 'x.js'):
        assert client.get('/ui/i18n/' + bad).status_code == 404, bad
    assert "Content-Security-Policy" in ok.headers and "script-src 'self'" in ok.headers['Content-Security-Policy']


NODE_HARNESS = r"""
const fs = require('fs');
const store = {};
const listeners = [];
const appended = [];
let dark = false;
const meta = {attrs: {}, setAttribute(k, v) { this.attrs[k] = v; }};
const doc = {dataset: {}, lang: 'tr'};
global.window = global;
global.localStorage = {getItem: k => (k in store ? store[k] : null), setItem: (k, v) => { store[k] = String(v); }, removeItem: k => { delete store[k]; }};
global.matchMedia = q => ({get matches() { return dark; }, addEventListener: (ev, fn) => listeners.push(fn)});
global.document = {
  documentElement: doc, head: {appendChild: s => appended.push(s)},
  querySelector: sel => (sel === 'meta[name="theme-color"]' ? meta : null),
  createElement: () => ({})
};
const seed = JSON.parse(process.argv[2] || '{}');
Object.assign(store, seed);
eval(fs.readFileSync(process.argv[1], 'utf8'));
const out = {};
out.boot = {theme: doc.dataset.theme, pref: doc.dataset.themePref, color: meta.attrs.content};
out.identity = t('Kaydet');
out.params = t('{ad} silinecek ({n})', {ad: '<b>', n: 3});
out.missingParam = t('{ad} ve {yok}', {ad: 'x'});
out.plural = [tn('{n} site', '{n} siteler', 1), tn('{n} site', '{n} siteler', 4)];
out.marker = N_('Hazır');
// theme: system follows the OS live; explicit modes do not
dark = true; listeners.forEach(fn => fn());
out.systemDark = doc.dataset.theme;
KatmanTheme.set('light'); dark = false; listeners.forEach(fn => fn()); dark = true; listeners.forEach(fn => fn());
out.light = [doc.dataset.theme, doc.dataset.themePref, meta.attrs.content, store.clp_theme];
KatmanTheme.set('dark');
out.dark = [doc.dataset.theme, meta.attrs.content];
out.cycle = [KatmanTheme.next()];
KatmanTheme.set('bogus');
out.bogus = KatmanTheme.pref();
// prefs
let changes = 0;
KatmanPrefs.onChange(() => { changes += 1; });
out.prefsDefault = KatmanPrefs.get();
out.applied = KatmanPrefs.apply({theme: 'dark', language: 'tr', page_size: 50, landing_page: 'domains'}, {languages: ['tr']});
out.pageSize = KatmanPrefs.pageSize();
out.landing = KatmanPrefs.landingPage();
out.themeAfterApply = doc.dataset.theme;
out.cleaned = KatmanPrefs.apply({theme: 'x', page_size: 7, landing_page: '../x', language: 'EN'});
out.changes = changes;
out.cache = JSON.parse(store.clp_prefs);
// dictionaries: an allowed language loads /ui/i18n/<l>.js; register() activates it
let langEvents = 0;
KatmanI18n.onChange(() => { langEvents += 1; });
KatmanI18n.setLanguage('en', ['tr']);
out.notAllowed = [appended.length, KatmanI18n.language()];
const pending = KatmanI18n.setLanguage('en', ['tr', 'en']);
out.scriptSrc = appended.length ? appended[appended.length - 1].src : null;
KatmanI18n.register('en', {'Kaydet': 'Save', '{ad} silinecek ({n})': '{ad} will be deleted ({n})'});
appended[appended.length - 1].onload();
out.translated = [t('Kaydet'), t('{ad} silinecek ({n})', {ad: 'a', n: 1}), t('Yok'), doc.lang, KatmanI18n.language()];
KatmanI18n.setLanguage('tr');
out.backToSource = [t('Kaydet'), doc.lang];
const before = appended.length;
KatmanI18n.setLanguage('../x', null);
out.badCode = [appended.length === before, KatmanI18n.language()];
out.langEvents = langEvents;
process.stdout.write(JSON.stringify(out));
"""


def run_node(seed=None):
    node = shutil.which('node')
    if not node:
        pytest.skip('node not installed')
    result = subprocess.run([node, '-e', NODE_HARNESS, str(STATIC / 'i18n.js'), json.dumps(seed or {})],
                            capture_output=True, text=True, timeout=30, check=False)
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


def test_i18n_runtime_behaviour():
    out = run_node()
    assert out['boot'] == {'theme': 'light', 'pref': 'system', 'color': '#ffffff'}
    assert out['identity'] == 'Kaydet'
    assert out['params'] == '<b> silinecek (3)'          # t() never escapes; callers esc()
    assert out['missingParam'] == 'x ve {yok}'
    assert out['plural'] == ['1 site', '4 siteler']
    assert out['marker'] == 'Hazır'
    assert out['systemDark'] == 'dark'
    assert out['light'] == ['light', 'light', '#ffffff', 'light']
    assert out['dark'] == ['dark', '#171e1a']
    assert out['cycle'] == ['system']
    assert out['bogus'] == 'system'
    assert out['prefsDefault'] == {'theme': 'system', 'language': 'tr', 'page_size': 25, 'landing_page': None}
    assert out['applied']['page_size'] == 50 and out['pageSize'] == 50 and out['landing'] == 'domains'
    assert out['themeAfterApply'] == 'dark'
    assert out['cleaned'] == {'theme': 'system', 'language': 'tr', 'page_size': 25, 'landing_page': None}
    assert out['changes'] == 2 and out['cache'] == out['cleaned']
    assert out['notAllowed'] == [0, 'tr']
    assert out['scriptSrc'] == '/ui/i18n/en.js'
    assert out['translated'] == ['Save', 'a will be deleted (1)', 'Yok', 'en', 'en']
    assert out['backToSource'] == ['Kaydet', 'tr']
    assert out['badCode'] == [True, 'tr']
    assert out['langEvents'] == 2


def test_cached_theme_applies_before_paint():
    assert run_node({'clp_theme': 'dark'})['boot'] == {'theme': 'dark', 'pref': 'dark', 'color': '#171e1a'}
    # an unknown stored value (older builds stored only light|dark) means system
    assert run_node({'clp_theme': 'sepia'})['boot']['pref'] == 'system'


def test_app_shell_uses_preferences_and_t():
    app = read(STATIC / 'app.js')
    for needle in ("apiRequest('/me/preferences')", "apiRequest('/me/preferences','PUT',patch)",
                   'window.KatmanPrefs.apply(', 'function uiLandingTab()', 'else if(!deep)tab=uiLandingTab();',
                   'await uiAfterLogin();await load()', 'window.KatmanTheme.next()',
                   "UI_THEME_LABELS={system:N_('Sistem'),light:N_('Açık'),dark:N_('Koyu')}",
                   'label:t(g.label)', 'label:t(it.label)', 'function uiLazyT(map)',
                   "t('Tema: {ad}'", 'window.KatmanI18n.onChange(', 'window.KatmanPrefsUi='):
        assert needle in app, needle
    # theme storage lives in i18n.js only
    assert "localStorage.setItem('clp_theme'" not in app and "localStorage.getItem('clp_theme'" not in app
    # user menu: theme toggle shows the current mode and cycles
    assert 'data-theme-toggle title="${esc(t(\'Sistem → Açık → Koyu\'))}">${esc(uiThemeMenuLabel())}' in app


def test_profile_preferences_form():
    view = read(STATIC / 'views' / 'profile.js')
    for needle in ('id="prof-prefs"', 'name="theme"', 'name="language"', 'name="page_size"',
                   'name="landing_page"', 'window.KatmanPrefsUi.save(patch)', "t('Tercihler')",
                   "t('Varsayılan (Anasayfa)')", 'ui.landingOptions()'):
        assert needle in view, needle
    assert not re.search(r'\bon[a-z]+\s*=\s*["\']', view)


def test_dark_theme_coverage_rules():
    theme = read(STATIC / 'theme.css')
    block = theme.split('Dark theme coverage (2026-12-16)', 1)[1]
    for selector in ('.form-error', '.dns-status-warn', '.mail-status-ok', '.health-banner',
                     'button.danger', '.dns-btn-ghost', '.km-danger', '.log-raw', '.deployment-log',
                     '.hosting-service', '.ssl-expiry-bad', '.wizard-steps span'):
        assert selector in block, selector
    # the dark block never introduces a light surface
    assert not re.search(r'background:\s*(#fff\b|#ffffff|white|rgba\(255,\s*255,\s*255)', block)
    skin = read(STATIC / 'skin-v2.css')
    # the entry pages take both themes from the tokens
    assert '.login{--lg:var(--p-primary)' in skin and 'background:var(--sk-surface);color:var(--sk-ink)}' in skin
    assert 'html[data-theme="dark"] :where(button:not(.primary)' in skin
    assert 'prefers-color-scheme:dark' in read(STATIC / 'invoice.css')


def test_deploy_ships_i18n_files():
    deploy = read(ROOT / 'ops' / 'deploy-control-api.sh')
    assert "'services/control-api/static/i18n.js|/opt/cloudpanel-control/api/static/i18n.js'" in deploy
    assert "'services/control-api/static/i18n/en.js|/opt/cloudpanel-control/api/static/i18n/en.js'" in deploy
    assert 'install -d -m 755 /opt/cloudpanel-control/api/static/i18n' in deploy
    assert 'install -m 644 services/control-api/static/i18n/*.js /opt/cloudpanel-control/api/static/i18n/' in deploy
    for path in (STATIC / 'i18n').glob('*.js'):
        assert 'static/i18n/%s|' % path.name in deploy, path.name


def load_extractor():
    spec = importlib.util.spec_from_file_location('i18n_extract', ROOT / 'scripts' / 'i18n-extract.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_extractor_finds_strings_and_en_is_complete_before_it_is_offered(capsys):
    extractor = load_extractor()
    found = extractor.extract(extractor.source_files())
    for msgid in ('Anasayfa', 'Profil ve Tercihler', 'Çıkış yap', 'Tema: {ad}', 'Tercihler',
                  'Oturum bulunamadı veya süresi doldu. Yeniden giriş yapın.', 'Giriş yap'):
        assert msgid in found, msgid
    # Lowercase keys of the shadowed t() helpers in app.js are not msgids.
    assert not any(re.fullmatch(r'[a-z][a-z0-9_-]*', k) for k, files in found.items() if 'app.js' in files)
    # ... but the view modules use real one-word msgids and the T() alias.
    assert 'kapat' in found and 'Komut paleti' in found
    # English is not offered yet (SUPPORTED_LANGUAGES), so gaps are reported,
    # not fatal; the dictionary must be complete before 'en' is enabled.
    complete = extractor.main(['--lang', 'en', '--strict']) == 0
    assert 'eksik' in capsys.readouterr().out
    if "'en'" in read(API / 'preferences_api.py').split('SUPPORTED_LANGUAGES = ', 1)[1].split('\n', 1)[0]:
        assert complete


def test_extractor_parsing_rules(tmp_path):
    extractor = load_extractor()
    sample = tmp_path / 'sample.js'
    sample.write_text("t('A \\'q\\'');x.t('no');split('no');tn('{n} dosya','{n} dosyalar',n);"
                      "t(`şablon`);t(`dinamik ${x}`);N_(\"çift\");window.t('Pencere');t('backups')",
                      encoding='utf-8')
    extractor.STATIC = tmp_path
    found = extractor.extract([sample])
    assert set(found) == {"A 'q'", '{n} dosya', '{n} dosyalar', 'şablon', 'çift', 'Pencere'}


def test_docs_and_supported_languages():
    docs = read(ROOT / 'docs' / 'i18n.md')
    for needle in ('SUPPORTED_LANGUAGES', 'scripts/i18n-extract.py', 'static/i18n/<dil>.js', 'N_('):
        assert needle in docs, needle
    prefs = read(API / 'preferences_api.py')
    assert "SUPPORTED_LANGUAGES = ('tr', 'en')" in prefs


def test_preference_edge_cases_are_wired():
    app = read(STATIC / 'app.js')
    # viewing a customer must never copy the operator's theme into their row,
    # and a second user of the browser must not inherit the first one's theme
    assert 'r.stored===false&&firstRun&&!(me&&me.impersonation)' in app
    # explicit sign-out drops the hash, otherwise the landing page never opens
    assert "'/browser/logout','POST');uiClearHash();clearSession()" in app
    assert 'uiClearHash(); clearSession();' in read(STATIC / 'views' / 'profile.js')


def test_dark_covers_palette_tasks_and_tables():
    block = read(STATIC / 'theme.css').split('Dark theme coverage (2026-12-16)', 1)[1]
    for selector in ('.kp-backdrop', '.nav-scrim', '.tk-badge', '.tk-error', '.kt-sort'):
        assert selector in block, selector
