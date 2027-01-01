/* Katman · Müşteriler (Plesk düzeni).
 *
 * Liste: seçim kutuları, toplu durum değiştirme, arama/filtre, abonelik ve
 * alan adı özetleri. Detay: "Alan Adları" ve "Abonelikler" sekmeleri, sağda
 * kişi bilgileri kartı (düzenle, askıya al, parola, müşteriyi kaldır).
 * Silme yalnızca detayda ve tek tek yapılır; her şeyi kalıcı olarak siler.
 */
(function () {
  'use strict';

  /* Onay diyaloğu: window.KatmanUI (app.js). Yoksa güvenli taraf: işlem yapılmaz. */
  function ask(opts) {
    return window.KatmanUI ? window.KatmanUI.confirm(opts) : Promise.resolve(false);
  }

  var RUNTIME = { php: N_('PHP'), node: N_('Node.js'), python: N_('Python'), dotnet: '.NET' };

  function fmtBytes(n) {
    if (n === null || n === undefined) return '—';
    if (n < 1048576) return (n / 1024).toFixed(1).replace('.', ',') + ' KB';
    if (n < 1073741824) return (n / 1048576).toFixed(1).replace('.', ',') + ' MB';
    return (n / 1073741824).toFixed(2).replace('.', ',') + ' GB';
  }
  function day(v) { return v ? new Date(v).toLocaleDateString('tr-TR') : '—'; }
  function display(c) { return c.contact_name || c.username; }

  function createView(ctx) {
    var me = (ctx && ctx.me) || {};
    var admin = me.role === 'superadmin';
    var state = {
      list: null, error: '', loading: false, q: '', status: '', selected: {},
      detailId: null, detail: null, detailError: '', tab: 'domains', destroyed: false
    };
    var root = null;
    var timer = null;

    function loadList() {
      state.loading = true;
      var qs = [];
      if (state.q) qs.push('q=' + encodeURIComponent(state.q));
      if (state.status) qs.push('status=' + encodeURIComponent(state.status));
      return api('/customers' + (qs.length ? '?' + qs.join('&') : '')).then(function (d) {
        state.list = d.customers || []; state.error = '';
      }).catch(function (e) { state.error = e.message; }).then(function () {
        state.loading = false;
        var keep = {};
        (state.list || []).forEach(function (c) { if (state.selected[c.id]) keep[c.id] = true; });
        state.selected = keep;
        if (!state.destroyed && !state.detailId) paint();
      });
    }

    function loadDetail(id) {
      state.detailId = id; state.detail = null; state.detailError = '';
      paint();
      return api('/customers/' + encodeURIComponent(id)).then(function (d) {
        if (state.detailId === id) state.detail = d;
      }).catch(function (e) { if (state.detailId === id) state.detailError = e.message; }).then(function () {
        if (!state.destroyed && state.detailId === id) paint();
      });
    }

    /* ------------------------------------------------------------ list */
    function quotaHtml(c) {
      if (!c.subscriptions) return '<span class="muted">—</span>';
      var used = (Number(c.disk_used_bytes) || 0) / 1048576;
      if (c.disk_unlimited || !(Number(c.disk_limit_mb) > 0)) {
        return '<div class="usage"><small>' + esc(uiBytes(Math.round(used))) + ' / ' + esc(t('Sınırsız')) + '</small></div>';
      }
      var tone = used >= c.disk_limit_mb ? 'danger' : used >= c.disk_limit_mb * 0.9 ? 'warn' : '';
      return uiBar(Math.round(used), c.disk_limit_mb, tone);
    }

    /* Satır menüsü: merkezi KatmanMenu (views/menu.js). */
    function menuButton(c) {
      return KatmanMenu.trigger(t('{ad} işlemleri', { ad: display(c) }), ' data-cu-more="' + esc(c.id) + '"');
    }

    function rowItems(c) {
      var items = [
        { label: t('Aç'), onSelect: function () { rowAction('open', c.id); } },
        { label: c.enabled ? t('Askıya al') : t('Etkinleştir'), onSelect: function () { rowAction(c.enabled ? 'off' : 'on', c.id); } }
      ];
      if (c.enabled && window.KatmanImpersonate) {
        items.push({ separator: true });
        items.push({ label: t('Müşteri olarak giriş'), onSelect: function () { rowAction('login', c.id); } });
      }
      if (admin) {
        items.push({ separator: true });
        items.push({ label: t('Sil'), danger: true, onSelect: function () { rowAction('delete', c.id); } });
      }
      return items;
    }

    function rowAction(act, id) {
      var c = (state.list || []).filter(function (x) { return x.id === id; })[0];
      if (!c) { paint(); return; }
      if (act === 'open') { loadDetail(id); return; }
      if (act === 'login') { window.KatmanImpersonate(c.id, c.username); return; }
      if (act === 'on' || act === 'off') {
        api('/customers/' + encodeURIComponent(id), 'PATCH', { enabled: act === 'on' }).then(function () {
          tell(act === 'on' ? t('Müşteri etkinleştirildi.') : t('Müşteri askıya alındı.')); loadList();
        }).catch(function (e) { tell(e.message, true); paint(); });
        return;
      }
      if (act === 'delete') {
        api('/customers/' + encodeURIComponent(id)).then(function (d) { openDelete(d); })
          .catch(function (e) { tell(e.message, true); });
      }
    }

    function statsHtml(rows) {
      if (!rows.length) return '';
      var n = function (v) { return Number(v) || 0; };
      var active = rows.filter(function (c) { return c.enabled; }).length;
      var direct = rows.filter(function (c) { return !c.reseller_username; }).length;
      var subs = rows.reduce(function (a, c) { return a + n(c.subscriptions); }, 0);
      var doms = rows.reduce(function (a, c) { return a + n(c.domains); }, 0);
      var used = rows.reduce(function (a, c) { return a + n(c.disk_used_bytes); }, 0) / 1048576;
      var limited = rows.filter(function (c) { return !c.disk_unlimited && n(c.disk_limit_mb) > 0; });
      var limit = limited.reduce(function (a, c) { return a + n(c.disk_limit_mb); }, 0);
      var warn = limit > 0 && used >= limit * 0.9;
      return uiStatGrid([
        [t('Toplam müşteri'), uiFmtCount(rows.length), t('{n} etkin', { n: uiFmtCount(active) }), 'users', ''],
        [t('Doğrudan'), uiFmtCount(direct), t('{n} bayiye bağlı', { n: uiFmtCount(rows.length - direct) }), 'user', ''],
        [t('Toplam abonelik'), uiFmtCount(subs), t('{n} alan adı', { n: uiFmtCount(doms) }), 'layers', ''],
        [t('Disk kullanımı'), uiBytes(used), limit > 0 ? t('/ {boyut} kota', { boyut: uiBytes(limit) }) : t('Kota tanımlı değil'), 'chart', warn ? 'warn' : '']
      ]);
    }

    function listHtml() {
      var rows = state.list || [];
      var selectedIds = Object.keys(state.selected);
      var actions = (me.role !== 'customer' ? '<button type="button" class="primary" data-cu-new>' + esc(t('Müşteri Ekle')) + '</button>' : '') +
        '<button type="button" class="quiet" data-cu-refresh>' + icon('refresh') + ' ' + esc(t('Yenile')) + '</button>';
      var table = state.loading && !state.list ? uiSkeleton(4, 8) : KatmanTable.html({
        id: 'customers', rows: rows, caption: N_('Müşteriler'), tableClass: 'cu-table',
        search: { placeholder: N_('Ad, firma, e-posta veya alan adı ara') },
        toolbar: uiSelect('cu-status', [['', t('Tüm durumlar')], ['active', t('Etkin')], ['disabled', t('Askıda')]], state.status, 'data-cu-status aria-label="' + esc(t('Duruma göre filtrele')) + '"'),
        searchText: function (c) { return [c.username, c.contact_name, c.company, c.email, (c.primary_hostnames || []).join(' '), c.reseller_username].join(' '); },
        rowAttrs: function (c) { return 'class="row-link" data-cu-open="' + esc(c.id) + '"'; },
        onPaint: function () { bindList(); },
        empty: uiEmpty(t('Müşteri bulunamadı'), state.status ? t('Filtreleri değiştirin.') : t('İlk müşteriyi ekleyin; abonelik sihirbazından da oluşturabilirsiniz.'), ''),
        columns: [
          { key: '', className: 'check-cell', mobileLabel: N_('Seç'), headHtml: '<input type="checkbox" data-cu-all aria-label="' + esc(t('Bu sayfadakileri seç')) + '">',
            render: function (c) { return '<input type="checkbox" data-cu-check="' + esc(c.id) + '" aria-label="' + esc(t('{ad} seç', { ad: c.username })) + '"' + (state.selected[c.id] ? ' checked' : '') + '>'; } },
          { key: 'name', label: N_('Müşteri'), value: display, render: function (c) {
            var sub = [c.username !== display(c) ? c.username : '', c.company || ''].filter(Boolean).join(' · ');
            return '<strong>' + esc(display(c)) + '</strong>' + (sub ? '<br><small>' + esc(sub) + '</small>' : '');
          } },
          { key: 'subscriptions', label: N_('Abonelik'), type: 'number', searchable: false, render: function (c) {
            var subs = (c.primary_hostnames || []).slice(0, 2).join(', ') + (c.subscriptions > 2 ? ' +' + (c.subscriptions - 2) : '');
            return subs ? esc(subs) : '<span class="muted">' + esc(t('Abonelik yok')) + '</span>';
          } },
          { key: 'domains', label: N_('Alan adı'), type: 'number', searchable: false },
          { key: 'disk_used_bytes', label: N_('Kota'), type: 'bytes', searchable: false, className: 'cu-quota', render: quotaHtml },
          { key: 'reseller', label: N_('Bayi'), value: function (c) { return c.reseller_username || t('Doğrudan'); } },
          { key: 'created_at', label: N_('Kurulum tarihi'), type: 'date', searchable: false, render: function (c) { return esc(day(c.created_at)); } },
          { key: 'enabled', label: N_('Durum'), type: 'number', searchable: false, value: function (c) { return c.enabled ? 1 : 0; },
            render: function (c) { return uiPill(c.enabled ? t('Etkin') : t('Askıda'), c.enabled ? 'ok' : 'warn'); } },
          { key: '', className: 'km-cell', srLabel: N_('İşlemler'), mobileLabel: N_('İşlemler'), render: menuButton }
        ]
      });
      var bulk = '<div class="cu-bulk"' + (selectedIds.length ? '' : ' hidden') + '><span>' + esc(t('{n} müşteri seçili', { n: selectedIds.length })) + '</span>' +
        '<button type="button" class="quiet" data-cu-bulk="on">' + esc(t('Etkinleştir')) + '</button><button type="button" class="quiet" data-cu-bulk="off">' + esc(t('Askıya al')) + '</button></div>';
      return uiPageHead(t('MÜŞTERİLER'), t('Müşteriler'), t('Müşteri hesapları, abonelikleri ve iletişim bilgileri. Bir satıra tıklayınca müşterinin alan adları ve abonelikleri açılır.'), actions) +
        (state.error ? '<div class="notice"><strong>' + esc(t('Müşteriler yüklenemedi.')) + '</strong><p>' + esc(state.error) + '</p></div>' : '') +
        statsHtml(rows) +
        '<section class="panel">' + bulk + table + '</section>';
    }

    function bindList() {
      KatmanMenu.bind(root, '[data-cu-more]', function (b) {
        var c = (state.list || []).filter(function (x) { return x.id === b.dataset.cuMore; })[0];
        return c ? rowItems(c) : [];
      });
      on('[data-cu-new]', openCreate);
      on('[data-cu-refresh]', function () { loadList(); });
      var st = root.querySelector('[data-cu-status]');
      if (st) st.onchange = function () { state.status = st.value; loadList(); };
      var all = root.querySelector('[data-cu-all]');
      // Yalnız görünen satırlar: arama/sayfa dışında kalan müşteri toplu işleme girmez.
      var boxes = Array.prototype.slice.call(root.querySelectorAll('[data-cu-check]'));
      if (all) all.checked = boxes.length > 0 && boxes.every(function (b) { return b.checked; });
      if (all) all.onchange = function () {
        state.selected = {};
        if (all.checked) boxes.forEach(function (b) { state.selected[b.dataset.cuCheck] = true; });
        paint();
      };
      root.querySelectorAll('[data-cu-check]').forEach(function (box) {
        box.onclick = function (e) { e.stopPropagation(); };
        box.onchange = function () {
          if (box.checked) state.selected[box.dataset.cuCheck] = true; else delete state.selected[box.dataset.cuCheck];
          paint();
        };
      });
      root.querySelectorAll('[data-cu-open]').forEach(function (row) {
        row.onclick = function (e) { if (e.target.closest('input,button,a')) return; loadDetail(row.dataset.cuOpen); };
      });
      root.querySelectorAll('[data-cu-bulk]').forEach(function (b) {
        b.onclick = function () { bulkStatus(b.dataset.cuBulk === 'on', b); };
      });
    }

    async function bulkStatus(enabled, btn) {
      var ids = Object.keys(state.selected);
      if (!ids.length) return;
      if (!enabled && !await ask({ body: t('{n} müşteri askıya alınsın mı? Panele giriş yapamazlar ve açık oturumları kapanır.', { n: ids.length }), confirmLabel: t('Askıya al'), danger: true })) return;
      btn.disabled = true;
      var failed = 0;
      ids.reduce(function (p, id) {
        return p.then(function () {
          return api('/customers/' + encodeURIComponent(id), 'PATCH', { enabled: enabled }).catch(function () { failed++; });
        });
      }, Promise.resolve()).then(function () {
        tell(failed ? t('{n} müşteri güncellenemedi.', { n: failed }) : (enabled ? t('Müşteriler etkinleştirildi.') : t('Müşteriler askıya alındı.')), Boolean(failed));
        state.selected = {};
        loadList();
      });
    }

    /* ---------------------------------------------------------- detail */
    function detailHtml() {
      var back = '<nav class="crumbs"><a href="#customers" data-cu-back>' + esc(t('Müşteriler')) + '</a> ›</nav>';
      if (state.detailError) return back + uiPageHead(t('MÜŞTERİ'), t('Müşteri'), '', '') + '<div class="notice"><strong>' + esc(t('Müşteri yüklenemedi.')) + '</strong><p>' + esc(state.detailError) + '</p></div>';
      var c = state.detail;
      if (!c) return back + uiPageHead(t('MÜŞTERİ'), t('Müşteri'), t('Yükleniyor…'), '') + '<section class="panel">' + uiSkeleton(5, 3) + '</section>';
      var tabs = uiTabBar([['domains', t('Alan Adları')], ['subscriptions', t('Abonelikler')]], state.tab, 'data-cu-tab');
      var main = state.tab === 'subscriptions' ? subsTable(c) : domainsTable(c);
      return back + '<div class="pagehead cu-head"><div><h1>' + esc(display(c)) + ' ' + uiPill(c.enabled ? t('Etkin') : t('Askıda'), c.enabled ? 'ok' : 'warn') + '</h1><p class="muted">' +
        esc((c.company ? c.company + ' · ' : '') + c.username + ' · ' + (c.reseller_username ? t('Bayi: {ad}', { ad: c.reseller_username }) : t('Doğrudan müşteri'))) + '</p></div></div>' +
        '<div class="cu-layout"><section class="panel cu-main">' + tabs + '<div class="tab-panel" role="tabpanel">' + main + '</div></section>' + sideHtml(c) + '</div>';
    }

    function domainsTable(c) {
      var newSub = me.role !== 'customer' ? '<button type="button" class="primary" data-cu-newsub>' + esc(t('Abonelik Ekle')) + '</button>' : '';
      var intro = '<div class="cu-tab-head"><p class="muted">' + esc(t('Müşterinin tüm aboneliklerindeki web siteleri ve alan adları.')) + '</p>' + newSub + '</div>';
      if (!c.domain_list.length) return intro + uiEmpty(t('Alan adı yok'), t('Bu müşterinin henüz aboneliği veya alan adı yok.'), '');
      return intro + '<div class="tablewrap"><table><thead><tr><th>' + esc(t('Alan adı')) + '</th><th>' + esc(t('Barındırma tipi')) + '</th><th>' + esc(t('Kurulum tarihi')) + '</th><th>' + esc(t('Disk')) + '</th><th>' + esc(t('Durum')) + '</th><th></th></tr></thead><tbody>' +
        c.domain_list.map(function (d) {
          var type = t(UI_DOMAIN_KINDS[d.kind] || d.kind) + (d.runtime ? ' · ' + t(RUNTIME[d.runtime] || d.runtime) : (d.site_id ? '' : ' · ' + t('site yok')));
          return '<tr class="row-link" data-cu-domain="' + esc(d.id) + '"><td><strong>' + esc(d.hostname) + '</strong>' + (d.mail_enabled ? ' <small class="muted">· ' + esc(t('posta')) + '</small>' : '') + '</td>' +
            '<td>' + esc(type) + '</td><td>' + esc(day(d.created_at)) + '</td><td>' + esc(fmtBytes(d.disk_bytes)) + '</td><td>' + uiStatusPill(d.status) + '</td>' +
            '<td class="cu-links"><a href="https://' + esc(d.hostname) + '/" target="_blank" rel="noopener noreferrer">' + esc(t('Aç')) + '</a><button type="button" class="linkish" data-cu-domain-go="' + esc(d.id) + '">' + esc(t('Yönet')) + '</button></td></tr>';
        }).join('') + '</tbody></table></div>';
    }

    function subsTable(c) {
      var newSub = me.role !== 'customer' ? '<button type="button" class="primary" data-cu-newsub>' + esc(t('Abonelik Ekle')) + '</button>' : '';
      var intro = '<div class="cu-tab-head"><p class="muted">' + esc(t('Bu müşteriye ait barındırma abonelikleri.')) + '</p>' + newSub + '</div>';
      if (!c.subscription_list.length) return intro + uiEmpty(t('Abonelik yok'), t('Müşteri için ilk aboneliği oluşturun.'), '');
      return intro + '<div class="tablewrap"><table><thead><tr><th>' + esc(t('Abonelik')) + '</th><th>' + esc(t('Plan')) + '</th><th>' + esc(t('Disk')) + '</th><th>' + esc(t('Kurulum tarihi')) + '</th><th>' + esc(t('Durum')) + '</th></tr></thead><tbody>' +
        c.subscription_list.map(function (s) {
          var usage = s.usage || {}, limits = s.limits || {};
          var used = Math.round((usage.disk_bytes || 0) / 1048576);
          return '<tr class="row-link" data-cu-sub="' + esc(s.id) + '"><td><strong>' + esc(s.primary_hostname || s.id) + '</strong></td><td>' + esc(s.plan_name || s.plan_key) + '</td>' +
            '<td class="cell-usage">' + uiBar(used, limits.max_disk_mb || 0) + '</td><td>' + esc(day(s.created_at)) + '</td><td>' + uiStatusPill(s.status) + '</td></tr>';
        }).join('') + '</tbody></table></div>';
    }

    function sideHtml(c) {
      function row(label, value) { return '<div class="cu-kv"><small>' + esc(label) + '</small><span>' + value + '</span></div>'; }
      var canEdit = me.role !== 'customer';
      var info = '<section class="panel cu-card"><h2>' + esc(t('Kişi bilgileri')) + '</h2>' +
        row(t('İrtibat adı'), esc(c.contact_name || '—')) +
        row(t('Firma'), esc(c.company || '—')) +
        row(t('E-posta'), c.email ? '<a href="mailto:' + esc(c.email) + '">' + esc(c.email) + '</a>' : '—') +
        row(t('Telefon'), esc(c.phone || '—')) +
        row(t('Kullanıcı adı'), '<code>' + esc(c.username) + '</code>') +
        row(t('Oluşturulma'), esc(day(c.created_at))) +
        row(t('Durum'), uiPill(c.enabled ? t('Etkin') : t('Askıda'), c.enabled ? 'ok' : 'warn') +
          (canEdit ? ' <button type="button" class="linkish" data-cu-toggle>' + esc(c.enabled ? t('Askıya al') : t('Etkinleştir')) + '</button>' : '')) +
        row(t('Bağlı olduğu'), esc(c.reseller_username ? t('Bayi · {ad}', { ad: c.reseller_username }) : t('Yönetici (doğrudan)'))) +
        (c.note ? row(t('Not'), '<span class="cu-note">' + esc(c.note) + '</span>') : '') +
        (canEdit ? '<div class="cu-actions"><button type="button" class="quiet" data-cu-edit>' + esc(t('Kişi bilgilerini düzenle')) + '</button><button type="button" class="quiet" data-cu-pass>' + esc(t('Parolayı değiştir')) + '</button>' + (c.enabled && window.KatmanImpersonate ? '<button type="button" class="quiet" data-cu-impersonate>' + esc(t('Müşteri olarak oturum aç')) + '</button>' : '') + '</div>' : '') +
        '</section>';
      var danger = admin ? '<section class="panel cu-card cu-danger"><button type="button" class="danger" data-cu-delete>' + esc(t('Müşteriyi kaldır')) + '</button><small class="muted">' + esc(t('Tüm abonelikleri, siteleri, veritabanları, posta kutuları ve DNS bölgeleriyle birlikte kalıcı olarak silinir.')) + '</small></section>' : '';
      return '<div class="cu-side">' + info + danger + '</div>';
    }

    function bindDetail() {
      on('[data-cu-back]', function (e) { if (e) e.preventDefault(); state.detailId = null; state.detail = null; loadList(); paint(); });
      root.querySelectorAll('[data-cu-tab]').forEach(function (b) { b.onclick = function () { state.tab = b.dataset.tabKey; paint(); }; });
      on('[data-cu-impersonate]', function () { if (state.detail) window.KatmanImpersonate(state.detail.id, state.detail.username); });
      root.querySelectorAll('[data-cu-domain],[data-cu-domain-go]').forEach(function (el) {
        el.onclick = function (e) {
          if (e.target.closest('a')) return;
          e.stopPropagation();
          domDetail = el.dataset.cuDomain || el.dataset.cuDomainGo; domDetailData = null; domDetailError = ''; domTab = 'general';
          uiGo('domains', { keepDetail: true });
        };
      });
      root.querySelectorAll('[data-cu-sub]').forEach(function (el) {
        el.onclick = function () { subDetail = el.dataset.cuSub; subDetailData = null; subDetailError = ''; subTab = 'general'; uiGo('subscriptions', { keepDetail: true }); };
      });
      root.querySelectorAll('[data-cu-newsub]').forEach(function (b) {
        b.onclick = function () { uiGo('subscription-new'); };
      });
      on('[data-cu-toggle]', function () { toggle(state.detail); });
      on('[data-cu-edit]', function () { openEdit(state.detail); });
      on('[data-cu-pass]', function () { openPassword(state.detail); });
      on('[data-cu-delete]', function () { openDelete(state.detail); });
    }

    async function toggle(c) {
      var next = !c.enabled;
      if (!next && !await ask({ body: t('{ad} askıya alınsın mı? Panele giriş yapamaz ve açık oturumları kapanır.', { ad: display(c) }), confirmLabel: t('Askıya al'), danger: true })) return;
      api('/customers/' + encodeURIComponent(c.id), 'PATCH', { enabled: next }).then(function () {
        tell(next ? t('Müşteri etkinleştirildi.') : t('Müşteri askıya alındı.'));
        loadDetail(c.id);
      }).catch(function (e) { tell(e.message, true); });
    }

    /* ---------------------------------------------------------- modals */
    function contactFields(c) {
      c = c || {};
      return '<div class="wizard-grid">' +
        uiField(t('İrtibat adı'), '<input name="contact_name" maxlength="120" autocomplete="off" value="' + esc(c.contact_name || '') + '">', t('Örn. Kafkas Börek Web Site')) +
        uiField(t('Firma'), '<input name="company" maxlength="120" autocomplete="off" value="' + esc(c.company || '') + '">', '') +
        uiField(t('E-posta'), '<input name="email" type="email" maxlength="254" autocomplete="off" value="' + esc(c.email || '') + '">', t('Bildirimler için; giriş adı değildir.')) +
        uiField(t('Telefon'), '<input name="phone" maxlength="40" autocomplete="off" value="' + esc(c.phone || '') + '">', '') +
        '</div>' + uiField(t('Not'), '<textarea name="note" maxlength="1000" rows="3">' + esc(c.note || '') + '</textarea>', t('Yalnızca yönetici ve bayi görür.'));
    }
    function readContact(form) {
      var out = {};
      ['contact_name', 'company', 'email', 'phone', 'note'].forEach(function (k) { out[k] = form.elements[k].value; });
      return out;
    }

    function openEdit(c) {
      uiOpenModal({
        eyebrow: t('MÜŞTERİ'), title: t('Kişi bilgilerini düzenle'),
        body: '<form data-modal-form id="cu-edit">' + contactFields(c) + '<p class="form-error" role="alert" hidden></p></form>',
        footer: '<button type="button" class="quiet" data-modal-action="cancel">' + esc(t('Vazgeç')) + '</button><button type="submit" form="cu-edit" class="primary">' + esc(t('Kaydet')) + '</button>',
        onAction: function (a) { if (a === 'cancel') uiCloseModal(); },
        onSubmit: function (form, host) {
          api('/customers/' + encodeURIComponent(c.id), 'PATCH', readContact(form)).then(function () {
            uiCloseModal(); tell(t('Kişi bilgileri kaydedildi.')); loadDetail(c.id);
          }).catch(function (e) { uiFormError(host, e.message); });
        }
      });
    }

    function openPassword(c) {
      uiOpenModal({
        eyebrow: t('MÜŞTERİ'), title: t('Parolayı değiştir'),
        body: '<form data-modal-form id="cu-pass"><p class="muted">' + esc(t('{ad} için yeni giriş parolası. Müşterinin açık oturumları kapanır.', { ad: c.username })) + '</p>' +
          uiField(t('Yeni parola'), '<input name="password" type="password" minlength="12" maxlength="256" required autocomplete="new-password">', t('En az 12 karakter.')) +
          '<p class="form-error" role="alert" hidden></p></form>',
        footer: '<button type="button" class="quiet" data-modal-action="cancel">' + esc(t('Vazgeç')) + '</button><button type="submit" form="cu-pass" class="primary">' + esc(t('Parolayı değiştir')) + '</button>',
        onAction: function (a) { if (a === 'cancel') uiCloseModal(); },
        onSubmit: function (form, host) {
          api('/users/' + encodeURIComponent(c.id), 'PATCH', { password: form.elements.password.value }).then(function () {
            uiCloseModal(); tell(t('Parola değiştirildi; müşterinin oturumları kapatıldı.'));
          }).catch(function (e) { uiFormError(host, e.message); });
        }
      });
    }

    function openCreate() {
      var resellers = admin ? (users || []).filter(function (u) { return u.role === 'reseller' && u.enabled; }) : [];
      var owner = admin
        ? uiField(t('Bağlı olduğu'), uiSelect('reseller_id', [['', t('Yönetici (doğrudan)')]].concat(resellers.map(function (u) { return [u.id, t('Bayi · {ad}', { ad: u.username })]; })), '', ''), '')
        : '<input type="hidden" name="reseller_id" value="' + esc(me.id || '') + '">';
      uiOpenModal({
        eyebrow: t('YENİ MÜŞTERİ'), title: t('Müşteri ekle'), size: 'wide',
        body: '<form data-modal-form id="cu-new"><div class="wizard-grid">' +
          uiField(t('Kullanıcı adı'), '<input name="username" required maxlength="64" pattern="[A-Za-z0-9._\\-]+" autocomplete="off" spellcheck="false">', t('Panel girişi için. Harf, rakam, nokta, tire, alt çizgi.')) +
          uiField(t('Parola'), '<input name="password" type="password" required minlength="12" maxlength="256" autocomplete="new-password">', t('En az 12 karakter.')) +
          '</div>' + owner + contactFields({}) + '<p class="form-error" role="alert" hidden></p></form>',
        footer: '<button type="button" class="quiet" data-modal-action="cancel">' + esc(t('Vazgeç')) + '</button><button type="submit" form="cu-new" class="primary">' + esc(t('Müşteriyi oluştur')) + '</button>',
        onAction: function (a) { if (a === 'cancel') uiCloseModal(); },
        onSubmit: function (form, host) {
          var btn = host.querySelector('button[type="submit"]'); if (btn) btn.disabled = true;
          api('/users', 'POST', {
            username: form.elements.username.value.trim(), password: form.elements.password.value,
            role: 'customer', reseller_id: form.elements.reseller_id.value || null
          }).then(function (created) {
            users = (users || []).concat([created]);
            return api('/customers/' + encodeURIComponent(created.id), 'PATCH', readContact(form)).catch(function (e) {
              tell(t('Müşteri oluşturuldu ama kişi bilgileri kaydedilemedi: {hata}', { hata: e.message }), true);
            }).then(function () { return created; });
          }).then(function (created) {
            uiCloseModal(); tell(t('Müşteri oluşturuldu.')); loadDetail(created.id);
          }).catch(function (e) { uiFormError(host, e.message); if (btn) btn.disabled = false; });
        }
      });
    }

    function openDelete(c) {
      var subs = c.subscription_list.map(function (s) { return s.primary_hostname; }).filter(Boolean);
      uiOpenModal({
        eyebrow: t('MÜŞTERİ SİLME'), title: t('Müşteriyi kaldır'),
        body: '<div class="notice danger"><strong>' + esc(t('Bu işlem geri alınamaz.')) + '</strong><p>' + esc(subs.length
            ? t('{ad} ve {n} aboneliği ({liste}) sunucudan kalıcı olarak silinir: site dosyaları, veritabanları, konteynerler, posta kutuları, DNS bölgeleri. Arşiv tutulmaz.', { ad: display(c), n: subs.length, liste: subs.join(', ') })
            : t('{ad} ve tüm kaynakları sunucudan kalıcı olarak silinir: site dosyaları, veritabanları, konteynerler, posta kutuları, DNS bölgeleri. Arşiv tutulmaz.', { ad: display(c) })) + '</p></div>' +
          '<label class="field"><span>' + esc(t('Onaylamak için kullanıcı adını yazın:')) + ' <code>' + esc(c.username) + '</code></span><input name="confirm" autocomplete="off" spellcheck="false"></label><p class="form-error" role="alert" hidden></p>',
        footer: '<button type="button" class="quiet" data-modal-action="cancel">' + esc(t('Vazgeç')) + '</button><button type="button" class="danger" data-modal-action="apply">' + esc(t('Kalıcı olarak sil')) + '</button>',
        onAction: function (action, host) {
          if (action === 'cancel') { uiCloseModal(); return; }
          var input = host.querySelector('input[name="confirm"]');
          if (!input || input.value.trim() !== c.username) { uiFormError(host, t('Onay metni kullanıcı adıyla birebir eşleşmeli.')); return; }
          var apply = host.querySelector('[data-modal-action="apply"]'); if (apply) { apply.disabled = true; apply.textContent = t('Siliniyor…'); }
          api('/customers/' + encodeURIComponent(c.id) + '?confirm=' + encodeURIComponent(c.username), 'DELETE').then(function () {
            uiCloseModal(); tell(t('Müşteri ve tüm kaynakları silindi.'));
            users = (users || []).filter(function (u) { return u.id !== c.id; });
            state.detailId = null; state.detail = null; loadList(); paint();
          }).catch(function (e) { uiFormError(host, e.message); if (apply) { apply.disabled = false; apply.textContent = t('Kalıcı olarak sil'); } });
        }
      });
    }

    /* ----------------------------------------------------------- paint */
    function on(sel, fn) { var el = root && root.querySelector(sel); if (el) el.onclick = fn; }

    function paint() {
      if (!root || state.destroyed) return;
      if (state.detailId) { root.innerHTML = detailHtml(); bindDetail(); }
      else { root.innerHTML = listHtml(); bindList(); }
      uiPaintBars();
    }

    return {
      render: function (element) {
        root = element;
        var wanted = window.KatmanCustomerOpen; window.KatmanCustomerOpen = null;
        if (wanted) loadDetail(wanted); else { paint(); loadList(); }
        return { destroy: function () { state.destroyed = true; clearTimeout(timer); KatmanMenu.close(); } };
      }
    };
  }

  var page = {
    key: 'customers',
    label: N_('Müşteriler'),
    render: function (element, ctx) { return createView(ctx || {}).render(element); }
  };
  if (window.KatmanPages && typeof window.KatmanPages.register === 'function') {
    window.KatmanPages.register('customers', page);
  }
}());
