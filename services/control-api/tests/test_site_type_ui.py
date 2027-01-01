"""views/site-type.js: which tools an address shows, and what the wizards send."""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[1]
MODULE = ROOT / 'static' / 'views' / 'site-type.js'
APPS = ROOT / 'static' / 'views' / 'php-apps.js'
APP = (ROOT / 'static' / 'app.js').read_text()


@pytest.fixture(scope='module')
def ui():
    node = shutil.which('node')
    if not node:
        pytest.skip('node is not installed')
    script = r"""
const vm = require('vm'), fs = require('fs');
const t = (s, p) => String(s).replace(/\{(\w+)\}/g, (m, k) => p && p[k] !== undefined ? p[k] : m);
const box = { window: {}, t, N_: s => s, icon: n => '<svg/>', me: { role: 'superadmin' }, tab: 'domains' };
vm.createContext(box);
vm.runInContext(fs.readFileSync(process.argv[2], 'utf8'), box);
box.KatmanPhpApps = box.window.KatmanPhpApps;
vm.runInContext(fs.readFileSync(process.argv[1], 'utf8'), box);
const api = box.window.KatmanSiteType, site = { id: 'd1', site_id: 's1', kind: 'subdomain' };
const cases = { php: { ...site, runtime: 'php', php_version: '8.4' }, node: { ...site, runtime: 'node' },
  python: { ...site, runtime: 'python' }, dotnet: { ...site, runtime: 'dotnet' },
  docker: { ...site, runtime: 'php', docker_app: 'kuma <b>', docker_app_id: 'a1', subscription_id: 'u1', hostname: 'x.test' },
  waiting: { ...site, runtime: 'php', docker_mode: true, subscription_id: 'u1', hostname: 'x.test' }, alias: { ...site, kind: 'alias', runtime: 'php' },
  mail_only: { id: 'd1', site_id: null, kind: 'primary', runtime: 'mail_only' } };
const tools = ['general', 'dns', 'ssl', 'files', 'databases', 'backups', 'logs', 'redirects', 'stats', 'sftp', 'git', 'php', 'wordpress', 'commands', 'node', 'python', 'dotnet', 'deploy', 'docker'];
const out = { tools: {}, cards: {}, payload: [api.payload({ runtime: 'node', version: '24' }), api.payload({ runtime: 'x', version: '' })] };
const wp = { runtime: 'php', version: '8.4', app: 'wordpress', wp_title: ' M ', wp_user: 'ayse', wp_email: 'a@b.test', wp_locale: 'tr_TR' };
out.apps = [api.payload(wp), api.payload({ ...wp, runtime: 'node' }), api.payload({ ...wp, app: 'laravel' }), api.payload({ ...wp, app: '' })];
out.problems = [wp, { ...wp, wp_user: 'iki kelime' }, { ...wp, wp_email: 'x' }, { ...wp, app: 'laravel', version: '8.1' },
  { ...wp, app: 'laravel', version: '8.2' }, { ...wp, runtime: 'node', wp_user: '' }].map(api.problem);
out.label = api.label(wp);
const info = (runtime, more) => ({ runtime, affected: { cron: 0, workers: 0, git: false, release: false, workdir: '', rewrite: false, databases: 0, ...more } });
out.toPhp = api.changes(info('node', { databases: 1 }), { value: 'php' });
out.nodeToPython = api.changes(info('node', { databases: 1 }), { value: 'python', returning: true });
out.toDocker = api.changes(info('node', { cron: 1, workers: 1 }), { value: 'docker' });
out.dockerBack = api.changes({ ...info('docker'), base: 'php', docker_app: 'kuma <b>' }, { value: 'php', returning: true });
out.dockerToNode = api.changes({ ...info('docker'), base: 'php', docker_app: 'kuma' }, { value: 'node' });
out.toDotnet = api.changes(info('php'), { value: 'dotnet', returning: false });
out.toNode = api.changes(info('php', { cron: 2, workdir: '/a<b' }), { value: 'node', returning: false });
for (const [name, d] of Object.entries(cases)) { out.tools[name] = tools.filter(k => api.has(d, k)); out.cards[name] = api.card(d); }
box.me = { role: 'customer' };
out.customer = api.card(cases.php) + api.card(cases.node);
out.switchable = api.SWITCHABLE;
process.stdout.write(JSON.stringify(out));
"""
    result = subprocess.run([node, '-e', script, str(MODULE), str(APPS)], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


COMMON = {'general', 'dns', 'ssl', 'files', 'databases', 'backups', 'logs', 'redirects', 'stats'}


@pytest.mark.parametrize('kind,own', [
    ('php', {'sftp', 'git', 'php', 'wordpress', 'commands', 'deploy'}),
    ('node', {'sftp', 'git', 'node'}),
    ('python', {'sftp', 'git', 'python'}), ('dotnet', {'sftp', 'git', 'dotnet'}),
    ('docker', {'sftp'}), ('waiting', {'sftp'})])
def test_each_type_shows_only_its_own_tools(ui, kind, own):
    assert set(ui['tools'][kind]) == COMMON | own


@pytest.mark.parametrize('kind', ['alias', 'mail_only'])
def test_an_address_without_a_site_has_no_site_tools(ui, kind):
    assert set(ui['tools'][kind]) == {'general', 'dns', 'ssl'}
    assert ui['cards'][kind] == ''


def test_cards_name_the_type_and_escape_names(ui):
    assert 'PHP 8.4' in ui['cards']['php'] and 'data-sub-tool="php"' in ui['cards']['php']
    assert 'kuma &lt;b&gt;' in ui['cards']['docker'] and 'PHP' not in ui['cards']['docker']
    for kind in ('node', 'python', 'dotnet'):
        assert 'data-st-layout="%s"' % kind in ui['cards'][kind] and 'data-sub-tool="%s"' % kind in ui['cards'][kind]


def test_the_type_of_an_existing_site_is_changed_from_the_card(ui):
    import site_type_api
    assert ui['switchable'] == list(site_type_api.SWITCHABLE)
    for kind in ('php', 'node', 'python', 'dotnet'):
        assert 'data-st-change="d1"' in ui['cards'][kind]
    assert 'data-st-change="d1"' in ui['cards']['docker'] and 'data-st-change="d1"' in ui['cards']['waiting']
    assert 'data-st-change' not in ui['customer']


def test_the_window_says_what_changes(ui):
    assert '.env' in ui['toPhp'] and 'localhost' in ui['toPhp'] and 'index.php' in ui['toPhp']
    assert '2 zamanlanmış görev' in ui['toNode'] and '/a&lt;b' in ui['toNode'] and 'kendiliğinden başlamaz' in ui['toNode']
    assert '.NET sayfasından başlatın' in ui['toDotnet'] and 'paketleri kur' not in ui['toDotnet']
    # Both reach the database on 127.0.0.1, and neither opens the folder to a browser.
    assert 'Node.js uygulaması durur' in ui['nodeToPython'] and '127.0.0.1' not in ui['nodeToPython'] and '.env' not in ui['nodeToPython']
    assert all('panel hiçbirine dokunmaz' in ui[key] for key in ('toPhp', 'toNode', 'nodeToPython'))


def test_docker_opens_its_window_on_the_page(ui):
    docker, waiting = ui['cards']['docker'], ui['cards']['waiting']
    assert docker.count('data-st-docker="manage"') == 2 and 'data-st-app="a1"' in docker      # the name and the button
    assert 'data-st-docker="install"' in waiting and 'data-st-docker="bind"' in waiting and 'manage' not in waiting
    assert 'Node.js uygulaması durur' in ui['toDocker'] and 'henüz hazır değil' in ui['toDocker']
    assert 'silinmez' in ui['dockerBack'] and 'kuma &lt;b&gt;' in ui['dockerBack'] and 'önceki haliyle' in ui['dockerBack']
    assert 'silinmez' in ui['dockerToNode'] and 'paketleri kurup' in ui['dockerToNode']


def test_create_payload(ui):
    assert ui['payload'] == [{'runtime': 'node', 'version': '24'}, {'runtime': 'php'}]


def test_wordpress_and_laravel_belong_to_php(ui):
    import php_apps_api
    wordpress, node, laravel, empty = ui['apps']
    assert wordpress == {'runtime': 'php', 'version': '8.4', 'app': {
        'app': 'wordpress', 'title': 'M', 'admin_user': 'ayse', 'admin_email': 'a@b.test', 'locale': 'tr_TR'}}
    php_apps_api.PhpAppIn(**wordpress['app'])
    assert 'app' not in node and 'app' not in empty and laravel['app'] == {'app': 'laravel'}
    assert [bool(text) for text in ui['problems']] == [False, True, True, True, False, False]
    assert ui['label'] == 'PHP 8.4 · WordPress'
    assert "LARAVEL_PHP = '%d.%d'" % php_apps_api.LARAVEL_PHP in APPS.read_text()
    assert re.search(r'\sstyle=|\son[a-z]+="', APPS.read_text()) is None


def test_the_page_asks_one_list():
    # A second `runtime === 'php'` somewhere else would bring the old mix back.
    body = APP[APP.index('function uiSubTools(d,which)'):APP.index('function uiSubRowBody')]
    assert 'KatmanSiteType.has(d,key)' in body and "runtime==='php'" not in body
    assert 'KatmanSiteType.mountAll(c)' in APP and "domTab='dash';" in APP


def test_module_is_csp_safe_and_served():
    source = MODULE.read_text()
    assert 'javascript:' not in source and re.search(r'\sstyle=|\son[a-z]+="', source) is None
    assert "'site-type.js'" in (ROOT / 'browser.py').read_text()
    index = (ROOT / 'static' / 'index.html').read_text()
    assert index.index('/ui/views/site-type.js') < index.index('/ui/app.js')
