"""Shared list table (views/table.js) and in-app dialogs (window.KatmanUI).

Static checks plus a node-driven run of KatmanTable.html(): sorting by type,
search, pagination counter, page-size default from KatmanPrefs and the
data-label on every cell that the mobile card layout reads.
"""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
API = ROOT / 'services' / 'control-api'
STATIC = API / 'static'
TABLE = STATIC / 'views' / 'table.js'
APP = STATIC / 'app.js'

NATIVE = re.compile(r'(?<![\w.$])(?:window\.)?(alert|confirm|prompt)\s*\(')


def _scripts():
    yield APP
    yield from sorted((STATIC / 'views').glob('*.js'))


def test_no_native_alert_confirm_prompt_left():
    hits = []
    for path in _scripts():
        for number, line in enumerate(path.read_text(encoding='utf-8').splitlines(), 1):
            if NATIVE.search(line):
                hits.append('%s:%d: %s' % (path.name, number, line.strip()[:100]))
    assert not hits, 'native dialog calls remain:\n' + '\n'.join(hits)


def test_dialog_api_exported_and_safe():
    js = APP.read_text(encoding='utf-8')
    assert 'function uiDialog(kind,raw){' in js
    assert 'window.KatmanUI=Object.assign(window.KatmanUI||{},{confirm:uiConfirm,alert:uiAlert,prompt:uiPrompt});' in js
    body = js[js.index('function uiDialog(kind,raw){'):js.index('const uiConfirm=')]
    # Text goes through textContent; Esc/backdrop cancel; requireText gates the button.
    assert "text.textContent=T(o.body||'')" in body and 'innerHTML=o.' not in body
    assert "e.key==='Escape'" in body and 'dismiss()' in body
    assert 'e.target===layer' in body
    assert 'ok.disabled=input.value.trim()!==need' in body
    assert "window.addEventListener('keydown',onKey,true)" in body
    css = (STATIC / 'views.css').read_text(encoding='utf-8')
    assert '.ui-dialog-layer{' in css and '.kt-foot{' in css


def test_typed_confirmations_kept_for_destructive_deletes():
    js = APP.read_text(encoding='utf-8')
    assert "requireText:d.name,requireLabel:N_('Onay için veritabanı adını yazın:'" in js
    assert "requireText:host,requireLabel:N_('Silmek için ana makine adını birebir yazın:'" in js
    mail = (STATIC / 'views' / 'mail.js').read_text(encoding='utf-8')
    assert mail.count('requireText:') >= 5 and 'danger: true' in mail


def test_table_module_wired_and_servable():
    index = (STATIC / 'index.html').read_text(encoding='utf-8')
    assert '/ui/views/table.js' in index
    assert index.index('/ui/views/table.js') < index.index('/ui/app.js')
    assert "'table.js'" in (API / 'browser.py').read_text(encoding='utf-8')
    assert 'static/views/table.js' in (ROOT / 'ops' / 'deploy-control-api.sh').read_text(encoding='utf-8')


def test_table_module_contract():
    js = TABLE.read_text(encoding='utf-8')
    assert 'window.KatmanTable' in js
    assert 'window.KatmanPrefs.pageSize' in js and 'var SIZES = [10, 25, 50, 100];' in js
    assert 'aria-sort=' in js and 'data-label="' in js
    assert 'style="' not in js and 'eval(' not in js and 'new Function' not in js
    assert not re.search(r'\son[a-z]+="', js), 'inline event handler'


def test_main_list_pages_use_the_table():
    app = APP.read_text(encoding='utf-8')
    for table_id in ('subs', 'domains', 'plans', 'databases', 'users', 'health-alerts'):
        assert "KatmanTable.html({id:'%s'" % table_id in app, table_id
    assert "KatmanTable.html({id:'cron-'+subDetail" in app
    assert "KatmanTable.html({id:'sub-mailboxes-'+subDetail" in app
    views = STATIC / 'views'
    for name, table_id in (('customers.js', 'customers'), ('resellers.js', 'resellers'),
                           ('billing.js', 'invoices'), ('operations.js', 'operations'),
                           ('backups.js', 'backup-runs'), ('site-alerts.js', 'site-alerts')):
        assert "id: '%s'" % table_id in (views / name).read_text(encoding='utf-8'), name
    assert "id: 'mailboxes-' + domainId" in (views / 'mail.js').read_text(encoding='utf-8')
    # Server-paged endpoints keep paging on the server.
    assert 'server: fetchOps' in (views / 'operations.js').read_text(encoding='utf-8')
    assert 'server: fetchInvoices' in (views / 'billing.js').read_text(encoding='utf-8')



def test_customer_select_all_is_limited_to_visible_rows():
    # Search is client-side: hidden customers must never join a bulk suspend.
    js = (STATIC / 'views' / 'customers.js').read_text(encoding='utf-8')
    assert 'boxes.forEach(function (b) { state.selected[b.dataset.cuCheck] = true; });' in js
    assert '(state.list || []).forEach(function (c) { state.selected[c.id] = true; })' not in js


HARNESS = r"""
const fs = require('fs');
const vm = require('vm');
const ctx = { window: {}, console };
ctx.window.KatmanPrefs = { pageSize: () => 10 };
vm.createContext(ctx);
vm.runInContext(fs.readFileSync(process.argv[2], 'utf8'), ctx);
const KT = ctx.window.KatmanTable;
const rows = [];
for (let i = 1; i <= 23; i++) rows.push({ id: i, name: 'site' + i, size: (i % 5) + ' MB', n: 100 - i, when: '2026-12-' + String(i).padStart(2, '0') });
rows.push({ id: 99, name: '<b>x</b>', size: null, n: null, when: null });
const cols = [
  { key: 'name', label: 'Ad' },
  { key: 'size', label: 'Boyut', type: 'bytes' },
  { key: 'n', label: 'Sayı', type: 'number' },
  { key: 'when', label: 'Tarih', type: 'date' },
  { key: '', label: '', mobileLabel: 'İşlemler', render: r => '<button data-x="' + r.id + '">x</button>' }
];
const out = {};
let html = KT.html({ id: 't', rows, columns: cols });
out.first = html;
const e = KT._internal.registry.t;
out.size = e.size;
e.sort = 'n'; e.dir = 'asc';
out.sortedNum = KT._internal.view(e).rows.map(r => r.id).slice(0, 3);
e.dir = 'desc';
out.sortedNumDesc = KT._internal.view(e).rows.map(r => r.id).slice(0, 3);
e.sort = 'size'; e.dir = 'desc';
out.sortedBytes = KT._internal.view(e).rows.map(r => r.size).slice(0, 2);
out.lastIsNull = (() => { e.size = 100; const v = KT._internal.view(e).rows; return v[v.length - 1].id; })();
e.size = 10; e.sort = ''; e.page = 3;
out.page3 = KT.html({ id: 't', rows, columns: cols });
e.page = 1; e.q = 'site1';
out.search = KT._internal.view(e).total;
e.q = 'yok-boyle-bir-sey';
out.empty = KT.html({ id: 't', rows, columns: cols });
out.parse = [KT._internal.parseBytes('1,5 KB'), KT._internal.parseBytes('2 MiB'), KT._internal.parseBytes(7)];
console.log(JSON.stringify(out));
"""


def test_table_renders_sorts_and_pages_in_node(tmp_path):
    node = shutil.which('node')
    if not node:
        pytest.skip('node is not installed')
    check = subprocess.run([node, '--check', str(TABLE)], capture_output=True, text=True)
    assert check.returncode == 0, check.stderr
    harness = tmp_path / 'harness.js'
    harness.write_text(HARNESS, encoding='utf-8')
    result = subprocess.run([node, str(harness), str(TABLE)], capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stderr
    out = json.loads(result.stdout)
    first = out['first']
    # Page size comes from KatmanPrefs.pageSize(); counter "x–y / n".
    assert out['size'] == 10
    assert '1–10 / 24' in first
    assert first.count('<tr') == 11  # header + 10 rows
    # Every body cell carries data-label; untitled columns use mobileLabel.
    body = first.split('<tbody>', 1)[1]
    assert body.count('<td') == body.count('data-label="') == 50
    assert 'data-label="İşlemler"' in body and 'data-label="Boyut"' in body
    assert 'aria-sort="none"' in first and 'data-kt-sort="name"' in first
    assert 'data-kt-q' in first and 'data-kt-size' in first
    for n in (10, 25, 50, 100):
        assert '<option value="%d"' % n in first
    assert '&lt;b&gt;x&lt;/b&gt;' in out['page3'] and '<b>x</b>' not in out['page3']
    assert '21–24 / 24' in out['page3']
    assert out['sortedNum'] == [23, 22, 21]
    assert out['sortedNumDesc'] == [1, 2, 3]
    assert out['sortedBytes'] == ['4 MB', '4 MB']
    assert out['lastIsNull'] == 99  # empty values sort last in both directions
    assert out['search'] == 11  # site1, site10..site19
    assert 'Aramayla eşleşen kayıt yok.' in out['empty']
    assert out['parse'] == [1536, 2097152, 7]
