"""Static navigation contract: server MENU_TREE == client UI_MENU tree.

The shell renders from static/app.js UI_MENU, while /ui/menu is the API the
same shell consumes. A divergence in group or item keys silently breaks deep
links, so this test pins the exact five groups / twenty-four items, the disabled
flag, the badge mapping, the group/item hash shape and the role filtering.
"""
import re
from pathlib import Path

from subscription_api import MENU_TREE

BASE = Path(__file__).parents[1]
STATIC = BASE / 'static'
JS = (STATIC / 'app.js').read_text(encoding='utf-8')
API = (BASE / 'subscription_api.py').read_text(encoding='utf-8')
INDEX = (STATIC / 'index.html').read_text(encoding='utf-8')
BROWSER = (BASE / 'browser.py').read_text(encoding='utf-8')
UI_API = (BASE / 'ui_api.py').read_text(encoding='utf-8')
DEPLOY = (BASE.parents[1] / 'ops' / 'deploy-control-api.sh').read_text(
    encoding='utf-8')

EXPECTED = [
    ('Anasayfa', [('dashboard', 'Anasayfa', False, None),
                  ('alerts', 'Uyarılar', False, 'site_alerts'),
                  ('usage', 'Kaynak kullanımı', False, None)]),
    ('Barındırma Hizmetleri', [
        ('customers', 'Müşteriler', False, 'customers'),
        ('resellers', 'Bayiler', False, 'resellers'),
        ('domains', 'Alan Adları', False, 'domains'),
        ('subscriptions', 'Abonelikler', False, 'subscriptions'),
        ('plans', 'Servis Planları', False, None),
        ('billing', 'Ödemeler', False, None)]),
    ('Servis Bağlantıları', [
        ('jobs', 'İşlem Listesi', False, 'jobs_open')]),
    ('Sunucu Yönetimi', [
        ('settings', 'Araçlar ve Ayarlar', False, None),
        ('metrics', 'İstatistikler', False, None),
        ('extensions', 'Uzantılar', False, None),
        ('wordpress', 'WordPress', False, None),
        ('health', 'Monitoring', False, None),
        ('security-overview', 'Güvenlik Özeti', False, None),
        ('firewall', 'Güvenlik Duvarı', False, None),
        ('host-services', 'Servisler', False, None),
        ('updates', 'Güvenlik ve Güncellemeler', False, None),
        ('email-notifications', 'E-posta Bildirimleri', False, None),
        ('nodejs', 'Node.js', False, None),
        ('python', 'Python', False, None),
        ('dotnet', '.NET', False, None),
        ('docker', 'Docker', False, None),
        ('files', 'Dosya Yöneticisi', False, None)]),
    ('Profilim', [
        ('profile', 'Profil ve Tercihler', False, None),
        ('password', 'Şifre Değiştir', False, None)]),
]


def _roles(text):
    hit = re.search(r'roles:\s*\[([^\]]*)\]', text)
    return tuple(re.findall(r"'([^']+)'", hit.group(1))) if hit else ()


def client_menu():
    block = JS.split('const UI_MENU=[', 1)[1].split('\n];', 1)[0]
    groups = []
    current = None
    for line in block.splitlines():
        group = re.search(r"\{id:'([^']+)',label:'([^']+)'(.*)", line)
        if group:
            current = {'key': group.group(1), 'label': group.group(2),
                       'roles': _roles(group.group(3)), 'items': []}
            groups.append(current)
            continue
        item = re.search(r"\{key:'([^']+)',label:'([^']+)'(.*)", line)
        if item and current is not None:
            rest = item.group(3)
            badge = re.search(r"badge:'([^']+)'", rest)
            current['items'].append({
                'key': item.group(1), 'label': item.group(2),
                'disabled': 'disabled:true' in rest,
                'badge': badge.group(1) if badge else None,
                'roles': _roles(rest)})
    return groups


def server_menu():
    return [{'key': group['key'], 'label': group['label'],
             'roles': tuple(group.get('roles') or ()),
             'items': [{'key': item['key'], 'label': item['label'],
                        'disabled': bool(item.get('disabled')),
                        'badge': item.get('count'),
                        'roles': tuple(item.get('roles') or ())}
                       for item in group['items']]}
            for group in MENU_TREE]


def _tree(groups):
    return [(group['label'],
             [(item['key'], item['label'], item['disabled'], item['badge'])
              for item in group['items']]) for group in groups]


def test_client_map_matches_plesk_tree():
    groups = client_menu()
    assert len(groups) == 5
    assert sum(len(group['items']) for group in groups) == 27
    assert _tree(groups) == EXPECTED


def test_server_menu_equals_client_map():
    assert _tree(server_menu()) == _tree(client_menu())


def test_no_dead_menu_item_and_muted_rendering_is_wired():
    disabled = [(group['label'], item['label'])
                for group in client_menu() for item in group['items']
                if item['disabled']]
    assert disabled == []
    for marker in ('aria-disabled="true"', 'data-nav-disabled',
                   'UI_DISABLED_TOOLTIP', "class=\"nav-item disabled\""):
        assert marker in JS, marker
    assert "e.target.closest('[data-nav-disabled]')" in JS


def test_badges_only_on_the_six_required_items():
    badges = [(item['key'], item['badge'])
              for group in client_menu() for item in group['items']
              if item['badge']]
    assert badges == [('alerts', 'site_alerts'), ('customers', 'customers'), ('resellers', 'resellers'),
                      ('domains', 'domains'),
                      ('subscriptions', 'subscriptions'),
                      ('jobs', 'jobs_open')]
    assert "if(!uiCounts)return 0" in JS


def test_deep_links_use_group_slash_item_and_fallback_on_unknown():
    assert 'function uiParseHash' in JS
    assert "hit.group.id+'/'+hit.item.key" in JS
    assert 'UI_EXTRA_ROUTES.includes(parts[0])' in JS
    assert 'function uiHashToast' in JS
    assert 'uiHashToast()' in JS
    assert "key='dashboard'" in JS
    prefix = "path': '/#' + group['key'] + '/' + item['key']"
    assert prefix in API


def _visible(groups, role):
    out = []
    for group in groups:
        if group['roles'] and role not in group['roles']:
            continue
        items = [item for item in group['items']
                 if not item['roles'] or role in item['roles']]
        if items:
            out.append((group['label'], [item['label'] for item in items]))
    return out


def test_role_filtering_matches_policy():
    groups = client_menu()
    assert _visible(groups, 'customer') == [
        ('Anasayfa', ['Anasayfa', 'Uyarılar', 'Kaynak kullanımı']),
        ('Barındırma Hizmetleri', ['Alan Adları', 'Abonelikler', 'Ödemeler']),
        ('Profilim', ['Profil ve Tercihler', 'Şifre Değiştir'])]
    reseller = _visible(groups, 'reseller')
    assert [group[0] for group in reseller] == [
        'Anasayfa', 'Barındırma Hizmetleri', 'Servis Bağlantıları',
        'Sunucu Yönetimi', 'Profilim']
    server = dict(reseller)['Sunucu Yönetimi']
    assert server == ['Node.js', 'Python', '.NET']
    assert 'Monitoring' not in server and 'İstatistikler' not in server


def test_new_pages_are_wired_and_servable():
    for name in ('wordpress-page.js', 'php-apps.js', 'docker-page.js', 'customers.js',
                 'site-alerts.js', 'resellers.js', 'menu.js', 'updates.js', 'billing.js',
                 'notifications.js'):
        assert (STATIC / 'views' / name).is_file(), name
        assert '/ui/views/' + name in INDEX, name
        assert name in BROWSER, name
        assert 'static/views/' + name in DEPLOY, name
    assert "@app.get('/admin/wordpress')" in UI_API
    assert "'/admin/wordpress'" in (STATIC / 'views' / 'wordpress-page.js').read_text(
        encoding='utf-8')
    assert 'KatmanDockerAdmin' in (STATIC / 'views' / 'docker-page.js').read_text(encoding='utf-8')


def test_menu_routes_stay_reachable_spa_hash_routes():
    for group in MENU_TREE:
        for item in group['items']:
            assert item['key']
            assert item['label']
    assert "path': '/#' + group['key'] + '/' + item['key']" in API


def test_domains_list_uses_single_endpoint():
    assert "api('/domains?page='+page+'&page_size=100')" in JS
    assert "'/subscriptions/'+encodeURIComponent(s.id)+'/domains'" not in JS
    assert "@app.get('/domains')" in API
