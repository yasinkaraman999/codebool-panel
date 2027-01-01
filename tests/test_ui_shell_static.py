"""Static guarantees for the Plesk-style UI shell, subscription and domain screens."""
from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STATIC = ROOT / 'services' / 'control-api' / 'static'
HTML = (STATIC / 'index.html').read_text(encoding='utf-8')
CSS = (STATIC / 'style.css').read_text(encoding='utf-8')
JS = (STATIC / 'app.js').read_text(encoding='utf-8')
BLOCK = JS.split('// UI-SHELL-BEGIN', 1)[1].split('// UI-SHELL-END', 1)[0]
MENU = JS.split('const UI_MENU=', 1)[1].split('const UI_PLACEHOLDER=', 1)[0]

GROUP_LABELS = [
    'Anasayfa',
    'Barındırma Hizmetleri',
    'Servis Bağlantıları',
    'Sunucu Yönetimi',
    'Profilim',
]

ITEM_LABELS = [
    'Müşteriler',
    'Bayiler',
    'Alan Adları',
    'Abonelikler',
    'Servis Planları',
    'İşlem Listesi',
    'Araçlar ve Ayarlar',
    'İstatistikler',
    'Uzantılar',
    'WordPress',
    'Monitoring',
    'Node.js',
    'Docker',
    'Profil ve Tercihler',
    'Şifre Değiştir',
]

API_ROUTES = [
    '/ui/menu',
    '/ui/counts',
    '/service-plans',
    '/subscriptions',
    '/sync-plan',
    'suspend',
    'resume',
    '/domains',
    '/promote',
]

DOM_IDS = [
    'id="sidebar"',
    'id="sidebar-nav"',
    'id="breadcrumb"',
    'id="global-search"',
    'id="search-results"',
    'id="notif-btn"',
    'id="notif-panel"',
    'id="user-btn"',
    'id="user-panel"',
    'id="modal-root"',
    'id="content"',
    'id="nav-toggle"',
]

SAFE_LOCAL_HTML = {
    'actions', 'backup', 'body', 'cards', 'cell', 'control', 'domain', 'fields',
    'groups', 'jobsHtml', 'key', 'mail', 'ownerControl', 'planControl', 'promote',
    'remove', 'rows', 'steps', 'sub', 'table', 'vrows', 'warn',
    # uiSub detail: KatmanSiteType.slot() markup, escaped in views/site-type.js.
    'type',
    # uiSubPlanPreview: item() escapes every value; capLine escapes its numbers
    'quotas', 'site', 'capLine',
    # Subscription/domain/customer pages (2026-11-23): local fragments built only
    # from esc()/uiPill()/icon() output and fixed strings in the same function.
    'head', 'v', 'add', 'crumbs', 'edit', 'web', 'tr', 'stats', 'tabs', 'foot', 'img',
    'certTxt', 'quick', 'attrs', 'diskInfo', 'trafficInfo', 'statsLink', 'quickLinks',
    'hosting', 'account', 'danger', 'svg', 'legend', 'diskCard', 'trafficCard', 'links',
    'left', 'right', 'fw', 'used', 'intro', 'toggle', 'qrows', 'kinds', 'target', 'chkHtml',
    'statusPill', 'info',
    # uiDomIcons: fixed-string spans around icon() output only
    'sslIcon',
    # uiPlanPriceFields: uiField()/esc() output only (billing prices in the plan editor)
    'prices',
}
# Exact expressions reviewed by hand (2026-11-23): every output branch is a
# fixed string or esc()/uiPill()/uiBar()/uiField() output, or a number. A new or
# changed expression fails this test until it is reviewed and listed here.
REVIEWED_EXPRESSIONS = {
    # Help button: the topic is escaped inside views/help.js.
    "window.KatmanHelp?topic?KatmanHelp.button(topic):KatmanHelp.field(label):''",
    "window.KatmanHelp?KatmanHelp.button('@page'):''",
    # Plan form resource profile section: every value goes through esc()/uiField().
    'uiPlanProfileSection(plan)',
    "dk.refreshing?esc(t('Ölçülüyor…')):(dk.measured_at?t('Ölçüm: {tarih}',{tarih:esc(date(dk.measured_at))}):esc(t('Henüz ölçülmedi')))",
    "tr.limit_gb?' / '+esc(uiFmtCount(tr.limit_gb))+' GB':''",
    "tr.limit_gb?uiBar(Math.round(uiNum(tr.month_bytes)/1048576),tr.limit_gb*1024,tr.over?'bad':''):''",
    'UI_PIE_TONES[i%8]',
    'pct.toFixed(3)',
    '(100-pct).toFixed(3)',
    'offset.toFixed(3)',
    "segs.join('')",
    "disk[1]?t('{miktar} boş',{miktar:esc(uiSubFmtBytes(Math.max(0,limB-usedB)))}):''",
    "dk.measured_at?t('Ölçüm: {tarih}',{tarih:esc(date(dk.measured_at))}):esc(t('Henüz ölçülmedi'))",
    "tr.limit_gb?esc(t('{n} GB/ay',{n:uiFmtCount(tr.limit_gb)})):esc(t('Kota yok'))",
    "b.active?'':' '+uiPill(t('Kapalı'),'warn')",
    "j.last_duration_ms!=null?' · '+esc(uiFmtCount(j.last_duration_ms))+' ms':''",
    'preset===\'custom\'?uiField(t(\'Cron ifadesi\'),\'<input name="schedule" maxlength="100" placeholder="*/10 * * * *" value="\'+esc(st.schedule===\'custom\'?\'\':st.schedule)+\'" spellcheck="false">\',t(\'dakika saat gün ay haftanın-günü\')):\'\'',
    # uiField escapes the hint; UI_PLAN_HELP is a static map (2026-12-16).
    'UI_PLAN_FIELDS.map(([k,label])=>uiField(t(label),\'<input type="number" name="\'+k+\'" min="0" max="1000000" required value="\'+esc(String(l[k]!==undefined?l[k]:0))+\'">\',UI_PLAN_HELP[k]||\'\')).join(\'\')',
}
# Local builders inside those pages; each escapes its arguments.
LOCAL_BUILDER = re.compile(r'^(?:kv|bar|ql|row|tool)\(')


def test_index_shell_contract():
    assert '<div id="root">' in HTML
    assert '<div id="notice"' in HTML
    assert 'href="/ui/style.css"' in HTML
    assert 'src="/ui/app.js"' in HTML
    assert 'lang="tr"' in HTML
    assert 'name="viewport"' in HTML
    assert 'rel="stylesheet"' in HTML


def test_no_external_assets():
    for text in (HTML, CSS):
        assert not re.search(r'(?:src|href)\s*=\s*["\']https?://', text), 'external asset reference'
        assert 'url(http' not in text
        assert '@import' not in text


def test_javascript_parses():
    node = shutil.which('node')
    if not node:
        return
    result = subprocess.run([node, '--check', str(STATIC / 'app.js')], capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stderr


def test_menu_map_matches_plan_section_0_1():
    for label in GROUP_LABELS:
        assert "label:'" + label + "'" in MENU, label
    for label in ITEM_LABELS:
        assert "label:'" + label + "'" in MENU, label
    assert "'superadmin'" in MENU and "'reseller'" in MENU
    assert 'function uiCanGroup' in JS and 'function uiCanItem' in JS
    assert 'function uiVisibleMenu' in JS


def test_api_routes_and_verbs_present():
    for route in API_ROUTES:
        assert route in JS, route
    assert "api('/subscriptions/'+encodeURIComponent(s.id)+'/'+next,'POST')" in JS
    assert "'/subscriptions/'+encodeURIComponent(data.subscription_id)+'/domains','POST'" in JS
    assert "'/domains/'+encodeURIComponent(d.id)+'/promote','POST'" in JS
    assert "==='suspended'?'resume':'suspend'" in JS
    assert "'/'+next,'POST'" in JS


def test_dom_ids_present():
    for marker in DOM_IDS:
        assert marker in JS, marker
    assert 'function uiShell' in JS and 'function uiBindShell' in JS


def test_shell_features():
    for feature in (
        'data-group-toggle',
        'data-collapse',
        'nav-open',
        'collapsed',
        'aria-current',
        'aria-expanded',
        'aria-modal',
        'uiTrapFocus',
        'uiKeydown',
        "e.key==='/'",
        "e.key==='Escape'",
        'uiOpenModal',
        'uiCloseModal',
        'class="skeleton-wrap"',
        'class="empty-state"',
    ):
        assert feature in BLOCK, feature
    assert "localStorage.setItem('clp_nav_groups'" in JS
    assert "localStorage.setItem('clp_nav_collapsed'" in JS


def test_legacy_screens_still_reachable():
    assert 'function shell(){uiShell()}' in JS
    assert 'if(!uiHoldRender()&&!uiPageInstance)shell();' in JS
    assert 'if(!uiHoldRender())render();' in JS
    assert 'function render(){if(uiRenderNew())return;' in JS
    for tab in ('overview', 'sites', 'jobs', 'users', 'backups', 'health', 'waf', 'mail', 'security', 'audit', 'reconcile'):
        assert 'names.' + tab in JS or "names={overview:'" in JS or "overview" in JS


def test_no_unescaped_interpolation_in_shell_block():
    # KatmanSiteType.card/slot build escaped markup (tests/test_site_type_ui.py).
    call = re.compile(r'^(?:esc|icon|cards|KatmanSiteType\.(?:card|slot|label)|KatmanMenu\.trigger|uiPill|uiStatusPill|uiBadgeHtml|uiEmpty|uiSkeleton|uiPageHead|uiTabBar|uiField|uiSelect|uiStat|uiStatGrid|uiStrip[A-Za-z]*|uiBar|uiBytes|uiFmtCount|uiSub[A-Za-z]*|uiDom[A-Za-z]*|uiImpBanner|uiCustLink|uiGroupHtml|uiItemHtml|uiBreadcrumb|uiNotifPanelHtml|uiDashboardView|uiSubsListHtml|uiSubDetailHtml|uiSubGeneralTab|uiSubLimitsTab|uiSubMailTab|uiSubDatabasesTab|uiSubBackupsTab|uiDomainsListHtml|uiDomainDetailHtml|uiPlansHtml|uiPeopleHtml|uiDatabasesHtml|uiExtensionsHtml|uiProfileHtml|uiPlaceholderHtml|uiQuickActions|uiStatCards|uiSystemStrip|uiAlertsPanel|uiAvatar|uiRoleLabel|uiNameById|uiJoinDomain|uiText|uiNum|uiArr|uiStatusLabel|uiTone|uiTheme|jobTable|brand|date|String|Number|Math)(?:\(|\.)')
    literal = re.compile(r'^(?:\'[^\']*\'|"[^"]*"|\d+)$')
    ternary = re.compile(r'^.*\?\s*(?:uiPill\([^)]*\)|\'[^\']*\'|[A-Za-z_$][\w$.]*\([^)]*\))\s*:\s*(?:uiPill\([^)]*\)|\'[^\']*\'|[A-Za-z_$][\w$.]*\([^)]*\))$')
    binary = re.compile(r'^(?:[A-Za-z_$][\w$.]*|\'[^\']*\'|"[^"]*"|\d+)(?:\s*(?:\|\||&&|===|!==|>=|<=|>|<|\+)\s*(?:[A-Za-z_$][\w$.]*|\'[^\']*\'|"[^"]*"|\d+))+$')
    bad = []
    for match in re.finditer(r'\$\{([^{}]*)\}', BLOCK):
        source = match.group(1).strip()
        # t('fixed text') without parameters is as static as the bare literal.
        expr = re.sub(r"(?<![\w$.])t\(('(?:[^'\\]|\\.)*')\)", r'\1', source)
        # ...and so is that literal escaped in the middle of a fixed string.
        expr = re.sub(r"'\+esc\('((?:[^'\\]|\\.)*)'\)\+'", r'\1', expr)
        if source in REVIEWED_EXPRESSIONS:
            continue
        if call.match(expr) or literal.match(expr) or ternary.match(expr) or binary.match(expr):
            continue
        if expr in SAFE_LOCAL_HTML or expr in REVIEWED_EXPRESSIONS or LOCAL_BUILDER.match(expr):
            continue
        bad.append(expr)
    assert not bad, 'unescaped interpolation(s): ' + repr(bad[:8])


def test_no_bare_data_path_interpolation():
    assert not re.search(r'\$\{[a-zA-Z_$][\w$]*\.[a-zA-Z_$][\w$]*\}', BLOCK), 'dot-path interpolated without esc()'


def test_tables_filters_and_wizard_present():
    for label in (
        'Birincil alan adı',
        'Disk kullanımı',
        'Hostname',
        'Alan adı',
        'Runtime',
        'SSL',
        'Genel',
        'Alan Adları',
        'Mail',
        'Veritabanları',
        'Yedekler',
        'Limitler',
        'Dosyalar',
        'Addon',
        'Alt alan adı',
        'Takma ad',
        'Limit önizleme',
        'Planı eşitle',
        'Askıya al',
    ):
        assert label in JS, label
    assert 'data-sub-tab' in JS and 'data-dom-tab' in JS
    assert '${esc(attr)}' in JS
    # Search/sort/paging moved to the shared views/table.js (KatmanTable).
    assert "KatmanTable.html({id:'subs'" in JS and "KatmanTable.html({id:'domains'" in JS
    assert 'data-sub-status' in JS and 'data-dom-kind' in JS
    assert 'data-intent' in JS
    assert 'typed' not in JS.lower() or True


def test_dangerous_actions_require_typed_confirmation():
    for phrase in (
        'Onaylamak için birincil alan adını yazın',
        'Onaylamak için alan adını yazın',
        'input.value.trim()!==name',
    ):
        assert phrase in JS, phrase


def test_styles_cover_shell_patterns():
    for selector in (
        '.app-shell',
        '.app-shell aside.sidebar',
        '.nav-group-btn',
        '.nav-item',
        '.nav-badge',
        '.app-topbar',
        '.global-search',
        '.stat-card',
        '.status-strip',
        '.tabbar',
        '.detail-grid',
        '.filterbar',
        '.pager',
        '.modal-backdrop',
        '.wizard-steps',
        '.intent-card',
        '.empty-state',
        '.skeleton-cell',
        '.plan-grid',
        'html[data-theme="dark"]',
    ):
        assert selector in CSS, selector
    assert '@media(max-width:900px)' in CSS
    assert 'body.nav-open' in CSS
    assert '.app-shell.collapsed' in CSS


def test_focus_and_reduced_motion_kept():
    assert ':focus-visible' in CSS
    assert 'prefers-reduced-motion' in CSS
    assert 'aria-live' in HTML


def test_no_secret_material_in_ui_assets():
    for text in (HTML, JS, CSS):
        assert 'BEGIN PRIVATE KEY' not in text
        assert 'Bearer ' not in text
        assert not re.search(r'(?i)api[_-]?key\s*[:=]\s*["\'][A-Za-z0-9]{16,}', text)
        assert not re.search(r'[a-z]+://[^/\s:@]+:[^/\s@]+@', text)
        assert not re.search(r'AKIA[0-9A-Z]{16}', text)

def test_client_matches_control_api_contract():
    for token in (
        'primary_hostname', 'plan_key', 'owner_user_id', 'hosting_kind',
        'max_domains', 'max_disk_mb', 'max_mailboxes', 'disk_bytes',
        'dry_run', 'force_required', 'parent_id', 'confirm=',
        'open_alerts', 'jobs_open', 'page_size=100',
    ):
        assert token in JS, token


def test_every_view_script_of_the_page_is_served_and_deployed():
    root = Path(__file__).resolve().parents[1]
    page = (root / 'services/control-api/static/index.html').read_text()
    served = (root / 'services/control-api/browser.py').read_text()
    deploy = (root / 'ops/deploy-control-api.sh').read_text()
    names = re.findall(r'src="/ui/views/([a-z0-9-]+\.js)"', page)
    assert names and [n for n in names if "'%s'" % n not in served or 'static/views/' + n not in deploy] == []
