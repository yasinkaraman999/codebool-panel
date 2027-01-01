/* Codebool · Bayiler.
 *
 * Liste: özet kartları (bayi, müşteri, abonelik, kota doluluğu) ve her bayi için
 * müşteri / site / RAM / disk kullanımı; satır menüsü merkezi KatmanMenu ile.
 * Detay: kota kullanım kartları, kotayı düzenleme, bayinin müşterileri ve
 * abonelikleri. Veri: GET /resellers, GET /resellers/{id}.
 */
(function () {
  'use strict';

  /* Onay diyaloğu: window.KatmanUI (app.js). Yoksa güvenli taraf: işlem yapılmaz. */
  function ask(opts) {
    return window.KatmanUI ? window.KatmanUI.confirm(opts) : Promise.resolve(false);
  }

  var DIMS = [
    { key: 'max_customers', label: N_('Müşteri'), unit: 'count' },
    { key: 'max_sites', label: N_('Site'), unit: 'count' },
    { key: 'ram_mb', label: N_('RAM'), unit: 'mb' },
    { key: 'cpu_millis', label: N_('CPU'), unit: 'cpu' }
  ];

  function day(v) { return v ? new Date(v).toLocaleDateString('tr-TR') : '—'; }
  function num(v) { var n = Number(v); return isFinite(n) ? n : 0; }
  function count(v) { return num(v).toLocaleString('tr-TR'); }
  function display(r) { return r.company || r.contact_name || r.username; }
  function fmt(unit, v) {
    v = num(v);
    if (unit === 'mb') return typeof uiBytes === 'function' ? uiBytes(Math.round(v)) : v + ' MB';
    if (unit === 'cpu') return (v / 1000).toLocaleString('tr-TR', { maximumFractionDigits: 2 }) + ' vCPU';
    return count(v);
  }
  function tone(used, max) {
    if (max <= 0) return used > 0 ? 'danger' : '';
    return used >= max ? 'danger' : used >= max * 0.9 ? 'warn' : '';
  }
  function bar(unit, used, max) {
    used = num(used); max = num(max);
    var pct = max > 0 ? Math.min(100, Math.round(used / max * 100)) : (used > 0 ? 100 : 0);
    return '<div class="usage"><div class="usage-track"><span class="usage-fill ' + esc(tone(used, max)) + '" data-pct="' + esc(String(pct)) + '"></span></div><small>' +
      esc(fmt(unit, used)) + ' / ' + esc(max > 0 ? fmt(unit, max) : t('kota yok')) + '</small></div>';
  }
  function diskHtml(o) {
    var used = num(o.disk_used_bytes) / 1048576;
    if (!o.subscriptions) return '<span class="muted">—</span>';
    if (o.disk_unlimited || !(num(o.disk_limit_mb) > 0)) {
      return '<div class="usage"><small>' + esc(fmt('mb', Math.round(used))) + ' / ' + esc(t('Sınırsız')) + '</small></div>';
    }
    return bar('mb', Math.round(used), o.disk_limit_mb);
  }
  function pill(r) { return uiPill(r.enabled ? t('Etkin') : t('Askıda'), r.enabled ? 'ok' : 'warn'); }
  function fillOf(totals) {
    var best = { pct: 0, label: '—' };
    DIMS.forEach(function (d) {
      var max = num(totals.limits[d.key]);
      if (max <= 0) return;
      var pct = Math.round(num(totals.usage[d.key]) / max * 100);
      if (pct >= best.pct) best = { pct: pct, label: t(d.label) };
    });
    return best;
  }

  function createView(ctx) {
    var me = (ctx && ctx.me) || {};
    var admin = me.role === 'superadmin';
    var state = {
      list: null, totals: null, error: '', loading: false, q: '',
      detailId: null, detail: null, detailError: '', tab: 'customers', destroyed: false
    };
    var root = null;

    function find(id) {
      var found = (state.list || []).filter(function (r) { return r.id === id; })[0];
      return found || (state.detail && state.detail.id === id ? state.detail : null);
    }

    /* ------------------------------------------------------------ data */
    function loadList() {
      state.loading = true;
      return api('/resellers').then(function (d) {
        state.list = d.resellers || []; state.totals = d.totals || null; state.error = '';
      }).catch(function (e) { state.error = e.message; }).then(function () {
        state.loading = false;
        if (!state.destroyed && !state.detailId) paint();
      });
    }

    function loadDetail(id) {
      state.detailId = id; state.detail = null; state.detailError = '';
      paint();
      return api('/resellers/' + encodeURIComponent(id)).then(function (d) {
        if (state.detailId === id) state.detail = d;
      }).catch(function (e) { if (state.detailId === id) state.detailError = e.message; }).then(function () {
        if (!state.destroyed && state.detailId === id) paint();
      });
    }

    function back() {
      state.detailId = null; state.detail = null; state.detailError = '';
      paint(); loadList();
    }

    function refresh() { return state.detailId ? loadDetail(state.detailId) : loadList(); }

    /* ------------------------------------------------------------ list */
    function statsHtml() {
      var totals = state.totals;
      if (!totals) return '';
      var fill = fillOf(totals);
      return '<div class="stat-grid">' +
        uiStat(t('Toplam bayi'), count(totals.resellers), t('{n} etkin', { n: count(totals.active) }), 'user', '') +
        uiStat(t('Bayi müşterisi'), count(totals.customers), t('Bayilere bağlı hesaplar'), 'users', '') +
        uiStat(t('Toplam abonelik'), count(totals.subscriptions), t('{n} alan adı', { n: count(totals.domains) }), 'layers', '') +
        uiStat(t('Kota doluluğu'), fill.pct ? '%' + count(fill.pct) : '—', fill.pct ? t('En yüksek: {ad}', { ad: fill.label }) : t('Tanımlı kota yok'), 'chart', fill.pct >= 90 ? 'warn' : '') +
        '</div>';
    }

    function listHtml() {
      var rows = state.list || [];
      var actions = (admin ? '<button type="button" class="primary" data-rs-new>' + esc(t('Bayi Ekle')) + '</button>' : '') +
        '<button type="button" class="quiet" data-rs-refresh>' + icon('refresh') + ' ' + esc(t('Yenile')) + '</button>';
      var table = state.loading && !state.list ? uiSkeleton(4, 7) : KatmanTable.html({
        id: 'resellers', rows: rows, caption: N_('Bayiler'), tableClass: 'rs-table',
        search: { placeholder: N_('Bayi adı, firma veya e-posta ara') },
        searchText: function (r) { return [r.username, r.company, r.contact_name, r.email].join(' '); },
        rowAttrs: function (r) { return 'class="row-link" data-rs-row="' + esc(r.id) + '"'; },
        onPaint: function () { bindList(); },
        empty: uiEmpty(t('Henüz bayi yok'), t('İlk bayiyi ekleyin; müşteri, site ve kaynak kotası bayi bazında tanımlanır.'), ''),
        emptyFiltered: uiEmpty(t('Eşleşen bayi yok'), t('Aramayı değiştirin.'), ''),
        columns: [
          { key: 'name', label: N_('Bayi'), value: display, render: function (r) {
            var sub = [r.username !== display(r) ? r.username : '', t('Kurulum {tarih}', { tarih: day(r.created_at) })].filter(Boolean).join(' · ');
            return '<button type="button" class="linkish rs-name" data-rs-open="' + esc(r.id) + '"><strong>' + esc(display(r)) + '</strong></button><br><small class="muted">' + esc(sub) + '</small>';
          } },
          { key: 'enabled', label: N_('Durum'), type: 'number', searchable: false, value: function (r) { return r.enabled ? 1 : 0; }, render: pill },
          { key: 'customers', label: N_('Müşteriler'), type: 'number', searchable: false, className: 'rs-quota', value: function (r) { return r.usage.max_customers; },
            render: function (r) { return bar('count', r.usage.max_customers, r.limits.max_customers); } },
          { key: 'sites', label: N_('Siteler'), type: 'number', searchable: false, className: 'rs-quota', value: function (r) { return r.usage.max_sites; },
            render: function (r) { return bar('count', r.usage.max_sites, r.limits.max_sites); } },
          { key: 'ram', label: N_('RAM'), type: 'number', searchable: false, className: 'rs-quota', value: function (r) { return r.usage.ram_mb; },
            render: function (r) { return bar('mb', r.usage.ram_mb, r.limits.ram_mb); } },
          { key: 'disk', label: N_('Disk'), searchable: false, sortable: false, className: 'rs-quota', render: diskHtml },
          { key: '', className: 'cu-menu-cell', srLabel: N_('İşlemler'), mobileLabel: N_('İşlemler'),
            render: function (r) { return window.KatmanMenu.trigger(t('{ad} işlemleri', { ad: display(r) }), ' data-rs-more="' + esc(r.id) + '"'); } }
        ]
      });
      return uiPageHead(t('BAYİLER'), t('Bayiler'), t('Bayi hesapları, kota kullanımları ve müşteri ile abonelik özetleri. Bir satıra tıklayınca bayinin müşterileri ve abonelikleri açılır.'), actions) +
        (state.error ? '<div class="notice"><strong>' + esc(t('Bayiler yüklenemedi.')) + '</strong><p>' + esc(state.error) + '</p></div>' : '') +
        statsHtml() +
        '<section class="panel">' + table + '</section>';
    }

    function menuItems(r) {
      return [
        { label: t('Ayrıntılar'), onSelect: function () { loadDetail(r.id); } },
        { label: t('Kotayı düzenle'), onSelect: function () { openQuota(r); } },
        { label: t('İzinli planlar'), onSelect: function () { openPlans(r); } },
        r.enabled && window.KatmanImpersonate ? { label: t('Bayi olarak oturum aç'), onSelect: function () { window.KatmanImpersonate(r.id, r.username); } } : null,
        { label: r.enabled ? t('Askıya al') : t('Etkinleştir'), onSelect: function () { toggle(r); } },
        { separator: true },
        { label: t('Sil'), danger: true, onSelect: function () { openDelete(r); } }
      ];
    }

    function bindList() {
      on('[data-rs-new]', openCreate);
      on('[data-rs-refresh]', function () { loadList(); });
      window.KatmanMenu.bind(root, '[data-rs-more]', function (btn) { var r = find(btn.dataset.rsMore); return r ? menuItems(r) : []; });
      root.querySelectorAll('[data-rs-open]').forEach(function (b) {
        b.onclick = function (e) { e.stopPropagation(); loadDetail(b.dataset.rsOpen); };
      });
      root.querySelectorAll('[data-rs-row]').forEach(function (row) {
        row.onclick = function (e) { if (e.target.closest('input,button,a')) return; loadDetail(row.dataset.rsRow); };
      });
    }

    /* ---------------------------------------------------------- detail */
    function quotaCards(r) {
      return '<div class="rs-quota-grid">' + DIMS.map(function (d) {
        var used = r.usage[d.key], max = r.limits[d.key];
        return '<article class="rs-quota-card"><span class="rs-quota-label">' + esc(t(d.label)) + '</span>' +
          '<strong class="rs-quota-value">' + esc(fmt(d.unit, used)) + ' <small>/ ' + esc(max > 0 ? fmt(d.unit, max) : 'kota yok') + '</small></strong>' +
          bar(d.unit, used, max) + '</article>';
      }).join('') + '</div>';
    }

    function factsHtml(r) {
      function item(label, value) { return '<div class="detail-item"><small>' + esc(label) + '</small><strong>' + value + '</strong></div>'; }
      return '<div class="detail-grid rs-facts">' +
        item(t('Abonelik'), esc(count(r.subscriptions))) +
        item(t('Alan adı'), esc(count(r.domains))) +
        item(t('Disk (müşteriler)'), diskHtml(r)) +
        item(t('Kullanıcı adı'), '<code>' + esc(r.username) + '</code>') +
        (r.email ? item(t('E-posta'), '<a href="mailto:' + esc(r.email) + '">' + esc(r.email) + '</a>') : '') +
        (r.phone ? item(t('Telefon'), esc(r.phone)) : '') +
        '</div>';
    }

    function customersTable(r) {
      var list = r.customer_list || [];
      if (!list.length) return uiEmpty(t('Müşteri yok'), t('Bu bayinin henüz müşterisi yok.'), '');
      return '<div class="tablewrap"><table><thead><tr><th>' + esc(t('Müşteri')) + '</th><th>' + esc(t('Abonelik')) + '</th><th>' + esc(t('Alan adı')) + '</th><th>' + esc(t('Disk')) + '</th><th>' + esc(t('Durum')) + '</th></tr></thead><tbody>' +
        list.map(function (c) {
          var name = c.contact_name || c.company || c.username;
          return '<tr class="row-link" data-rs-customer="' + esc(c.id) + '"><td><strong>' + esc(name) + '</strong>' + (name !== c.username ? '<br><small class="muted">' + esc(c.username) + '</small>' : '') + '</td>' +
            '<td>' + esc(count(c.subscriptions)) + '</td><td>' + esc(count(c.domains)) + '</td><td class="rs-quota">' + diskHtml(c) + '</td><td>' + pill(c) + '</td></tr>';
        }).join('') + '</tbody></table></div>';
    }

    function subsTable(r) {
      var list = r.subscription_list || [];
      if (!list.length) return uiEmpty(t('Abonelik yok'), t('Bu bayinin müşterilerine ait abonelik yok.'), '');
      return '<div class="tablewrap"><table><thead><tr><th>' + esc(t('Abonelik')) + '</th><th>' + esc(t('Müşteri')) + '</th><th>' + esc(t('Plan')) + '</th><th>' + esc(t('Disk')) + '</th><th>' + esc(t('Kurulum tarihi')) + '</th><th>' + esc(t('Durum')) + '</th></tr></thead><tbody>' +
        list.map(function (s) {
          var used = Math.round(num((s.usage || {}).disk_bytes) / 1048576);
          return '<tr class="row-link" data-rs-sub="' + esc(s.id) + '"><td><strong>' + esc(s.primary_hostname || s.id) + '</strong></td><td>' + esc(s.customer_username) + '</td>' +
            '<td>' + esc(s.plan_name || s.plan_key) + '</td><td class="rs-quota">' + bar('mb', used, (s.limits || {}).max_disk_mb || 0) + '</td>' +
            '<td>' + esc(day(s.created_at)) + '</td><td>' + uiStatusPill(s.status) + '</td></tr>';
        }).join('') + '</tbody></table></div>';
    }

    function detailHtml() {
      var crumbs = admin ? '<nav class="crumbs"><a href="#resellers" data-rs-back>' + esc(t('Bayiler')) + '</a> ›</nav>' : '';
      if (state.detailError) return crumbs + uiPageHead(t('BAYİ'), t('Bayi'), '', '') + '<div class="notice"><strong>' + esc(t('Bayi yüklenemedi.')) + '</strong><p>' + esc(state.detailError) + '</p></div>';
      var r = state.detail;
      if (!r) return crumbs + uiPageHead(t('BAYİ'), t('Bayi'), t('Yükleniyor…'), '') + '<section class="panel">' + uiSkeleton(5, 3) + '</section>';
      var actions = admin ? '<button type="button" class="primary" data-rs-quota>' + esc(t('Kotayı düzenle')) + '</button>' +
        (r.enabled && window.KatmanImpersonate ? '<button type="button" class="quiet" data-rs-imp>' + esc(t('Bayi olarak oturum aç')) + '</button>' : '') +
        '<button type="button" class="quiet" data-rs-toggle>' + esc(r.enabled ? t('Askıya al') : t('Etkinleştir')) + '</button>' +
        '<button type="button" class="quiet" data-rs-refresh>' + icon('refresh') + ' ' + esc(t('Yenile')) + '</button>' : '';
      var tabs = uiTabBar([['customers', t('Müşteriler ({n})', { n: count(r.customers) })], ['subscriptions', t('Abonelikler ({n})', { n: count(r.subscriptions) })]], state.tab, 'data-rs-tab');
      var danger = admin ? '<section class="panel rs-danger"><div><strong>' + esc(t('Bayiyi kaldır')) + '</strong><p class="muted">' + esc(t('Bayinin müşterisi ve aboneliği kalmamış olmalı; hesap kalıcı olarak silinir.')) + '</p></div><button type="button" class="danger" data-rs-delete>' + esc(t('Bayiyi sil')) + '</button></section>' : '';
      return crumbs + '<div class="pagehead cu-head"><div><h1>' + esc(display(r)) + ' ' + pill(r) + '</h1><p class="muted">' +
        esc((r.username !== display(r) ? r.username + ' · ' : '') + t('Kurulum {tarih}', { tarih: day(r.created_at) })) + '</p></div><div class="page-actions">' + actions + '</div></div>' +
        '<section class="panel"><div class="panel-head"><h2>' + esc(t('Kota kullanımı')) + '</h2><span class="muted">' + esc(t('Kullanım, bayinin müşterilerinin siteleri üzerinden hesaplanır.')) + '</span></div>' + quotaCards(r) + factsHtml(r) + '</section>' +
        '<section class="panel">' + tabs + '<div class="tab-panel" role="tabpanel">' + (state.tab === 'subscriptions' ? subsTable(r) : customersTable(r)) + '</div></section>' + danger;
    }

    function bindDetail() {
      on('[data-rs-back]', function (e) { if (e) e.preventDefault(); back(); });
      on('[data-rs-refresh]', function () { loadDetail(state.detailId); });
      root.querySelectorAll('[data-rs-tab]').forEach(function (b) { b.onclick = function () { state.tab = b.dataset.tabKey; paint(); }; });
      on('[data-rs-quota]', function () { openQuota(state.detail); });
      on('[data-rs-imp]', function () { window.KatmanImpersonate(state.detail.id, state.detail.username); });
      on('[data-rs-toggle]', function () { toggle(state.detail); });
      on('[data-rs-delete]', function () { openDelete(state.detail); });
      root.querySelectorAll('[data-rs-customer]').forEach(function (row) {
        row.onclick = function () { window.KatmanCustomerOpen = row.dataset.rsCustomer; uiGo('customers'); };
      });
      root.querySelectorAll('[data-rs-sub]').forEach(function (row) {
        row.onclick = function () { subDetail = row.dataset.rsSub; subDetailData = null; subDetailError = ''; subTab = 'general'; uiGo('subscriptions', { keepDetail: true }); };
      });
    }

    /* --------------------------------------------------------- actions */
    async function toggle(r) {
      var next = !r.enabled;
      if (!next && !await ask({ body: t('{ad} askıya alınsın mı? Bayi ve müşterileri panele giriş yapamaz, açık oturumları kapanır.', { ad: display(r) }), confirmLabel: t('Askıya al'), danger: true })) return;
      api('/users/' + encodeURIComponent(r.id), 'PATCH', { enabled: next }).then(function () {
        tell(next ? t('Bayi etkinleştirildi.') : t('Bayi askıya alındı.'));
        (users || []).forEach(function (u) { if (u.id === r.id) u.enabled = next; });
        refresh();
      }).catch(function (e) { tell(e.message, true); });
    }

    function quotaField(d, r) {
      var used = num(r.usage[d.key]);
      return uiField(t(d.label) + (d.unit === 'mb' ? ' (MB)' : d.unit === 'cpu' ? ' (milli-vCPU)' : ''),
        '<input name="' + esc(d.key) + '" type="number" inputmode="numeric" min="' + esc(String(used)) + '" max="' + (d.unit === 'count' ? 10000 : 1000000) + '" step="1" required value="' + esc(String(r.limits[d.key])) + '">',
        t('Şu an kullanılan: {deger}. Bunun altına inilemez.', { deger: fmt(d.unit, used) }));
    }

    function readQuota(form) {
      var out = {};
      DIMS.forEach(function (d) { out[d.key] = parseInt(form.elements[d.key].value, 10); });
      return out;
    }

    function openQuota(r) {
      uiOpenModal({
        eyebrow: t('BAYİ KOTASI'), title: t('{ad} · Kotayı düzenle', { ad: display(r) }), size: 'wide',
        body: '<form data-modal-form id="rs-quota-form"><p class="muted">' + esc(t('Bayinin toplam müşteri, site ve kaynak sınırı. 0 yazılırsa o kalemde yeni kayıt açılamaz. CPU değeri milli-vCPU cinsindendir (1000 = 1 vCPU).')) + '</p><div class="wizard-grid">' +
          DIMS.map(function (d) { return quotaField(d, r); }).join('') + '</div><p class="form-error" role="alert" hidden></p></form>',
        footer: '<button type="button" class="quiet" data-modal-action="cancel">' + esc(t('Vazgeç')) + '</button><button type="submit" form="rs-quota-form" class="primary">' + esc(t('Kaydet')) + '</button>',
        onAction: function (a) { if (a === 'cancel') uiCloseModal(); },
        onSubmit: function (form, host) {
          var body = readQuota(form);
          for (var i = 0; i < DIMS.length; i++) {
            if (!isFinite(body[DIMS[i].key])) { uiFormError(host, t('{ad} için geçerli bir sayı girin.', { ad: t(DIMS[i].label) })); return; }
          }
          var btn = host.querySelector('button[type="submit"]'); if (btn) btn.disabled = true;
          api('/resellers/' + encodeURIComponent(r.id) + '/quota', 'PUT', body).then(function () {
            uiCloseModal(); tell(t('Kota kaydedildi.')); refresh();
          }).catch(function (e) {
            uiFormError(host, e.message === 'Reseller quota exceeded' ? t('Kota mevcut kullanımın altına indirilemez.') : e.message);
            if (btn) btn.disabled = false;
          });
        }
      });
    }

    function openPlans(r) {
      api('/resellers/' + encodeURIComponent(r.id) + '/plans').then(function (data) {
        var chosen = {}; (data.plan_keys || []).forEach(function (k) { chosen[k] = true; });
        uiOpenModal({
          eyebrow: t('BAYİ PLANLARI'), title: t('{ad} · İzinli planlar', { ad: display(r) }),
          body: '<form data-modal-form id="rs-plans-form"><p class="muted">' + esc(t('Bayinin abonelik açarken seçebileceği servis planları. Hiçbiri işaretli değilse bayi gizli legacy planı dışındaki tüm planları kullanabilir.')) + '</p>' +
            (data.plans || []).map(function (p) {
              return '<label class="check-field"><input type="checkbox" name="plan" value="' + esc(p.key) + '"' + (chosen[p.key] ? ' checked' : '') + '> ' + esc(p.name) + ' <small class="muted">(' + esc(p.key) + ')</small></label>';
            }).join('') + '<p class="form-error" role="alert" hidden></p></form>',
          footer: '<button type="button" class="quiet" data-modal-action="cancel">' + esc(t('Vazgeç')) + '</button><button type="submit" form="rs-plans-form" class="primary">' + esc(t('Kaydet')) + '</button>',
          onAction: function (a) { if (a === 'cancel') uiCloseModal(); },
          onSubmit: function (form, host) {
            var keys = Array.prototype.slice.call(form.querySelectorAll('input[name="plan"]:checked')).map(function (i) { return i.value; });
            var btn = host.querySelector('button[type="submit"]'); if (btn) btn.disabled = true;
            api('/resellers/' + encodeURIComponent(r.id) + '/plans', 'PUT', { plan_keys: keys }).then(function () {
              uiCloseModal(); tell(keys.length ? t('İzinli planlar kaydedildi.') : t('Bayi tüm planları kullanabilir.'));
            }).catch(function (e) { uiFormError(host, e.message); if (btn) btn.disabled = false; });
          }
        });
      }).catch(function (e) { tell(t('Planlar yüklenemedi: {hata}', { hata: e.message }), true); });
    }

    function openCreate() {
      var defaults = { max_customers: 10, max_sites: 20, ram_mb: 2048, cpu_millis: 2000 };
      uiOpenModal({
        eyebrow: t('YENİ BAYİ'), title: t('Bayi ekle'), size: 'wide',
        body: '<form data-modal-form id="rs-new"><div class="wizard-grid">' +
          uiField(t('Kullanıcı adı'), '<input name="username" required maxlength="64" pattern="[A-Za-z0-9._\\-]+" autocomplete="off" spellcheck="false">', t('Panel girişi için. Harf, rakam, nokta, tire, alt çizgi.')) +
          uiField(t('Parola'), '<input name="password" type="password" required minlength="12" maxlength="256" autocomplete="new-password">', t('En az 12 karakter.')) +
          '</div><h3 class="rs-form-title">' + esc(t('Kota')) + '</h3><div class="wizard-grid">' +
          DIMS.map(function (d) {
            return uiField(t(d.label) + (d.unit === 'mb' ? ' (MB)' : d.unit === 'cpu' ? ' (milli-vCPU)' : ''),
              '<input name="' + esc(d.key) + '" type="number" inputmode="numeric" min="0" max="' + (d.unit === 'count' ? 10000 : 1000000) + '" step="1" required value="' + esc(String(defaults[d.key])) + '">', '');
          }).join('') + '</div><p class="form-error" role="alert" hidden></p></form>',
        footer: '<button type="button" class="quiet" data-modal-action="cancel">' + esc(t('Vazgeç')) + '</button><button type="submit" form="rs-new" class="primary">' + esc(t('Bayiyi oluştur')) + '</button>',
        onAction: function (a) { if (a === 'cancel') uiCloseModal(); },
        onSubmit: function (form, host) {
          var quota = readQuota(form);
          for (var i = 0; i < DIMS.length; i++) {
            if (!isFinite(quota[DIMS[i].key])) { uiFormError(host, t('{ad} için geçerli bir sayı girin.', { ad: t(DIMS[i].label) })); return; }
          }
          var btn = host.querySelector('button[type="submit"]'); if (btn) btn.disabled = true;
          api('/users', 'POST', {
            username: form.elements.username.value.trim(), password: form.elements.password.value, role: 'reseller'
          }).then(function (created) {
            users = (users || []).concat([created]);
            return api('/resellers/' + encodeURIComponent(created.id) + '/quota', 'PUT', quota).then(function () { return true; }, function (e) {
              tell(t('Bayi oluşturuldu ama kota kaydedilemedi: {hata}', { hata: e.message }), true); return false;
            }).then(function (ok) { return { created: created, ok: ok }; });
          }).then(function (res) {
            uiCloseModal(); if (res.ok) tell(t('Bayi oluşturuldu.'));
            loadDetail(res.created.id);
          }).catch(function (e) { uiFormError(host, e.message); if (btn) btn.disabled = false; });
        }
      });
    }

    function openDelete(r) {
      var blocked = num(r.customers) > 0 || num(r.subscriptions) > 0;
      uiOpenModal({
        eyebrow: t('BAYİ SİLME'), title: t('Bayiyi kaldır'),
        body: (blocked
          ? '<div class="notice danger"><strong>' + esc(t('Bu bayi şu an silinemez.')) + '</strong><p>' + esc(t('{ad} bayisinin {musteri} müşterisi ve {abonelik} aboneliği var. Önce müşterileri silin ya da başka bir bayiye taşıyın.', { ad: display(r), musteri: count(r.customers), abonelik: count(r.subscriptions) })) + '</p></div>'
          : '<div class="notice danger"><strong>' + esc(t('Bu işlem geri alınamaz.')) + '</strong><p>' + esc(t('{ad} bayi hesabı ve kotası kalıcı olarak silinir.', { ad: display(r) })) + '</p></div>') +
          '<label class="field"><span>' + esc(t('Onaylamak için kullanıcı adını yazın:')) + ' <code>' + esc(r.username) + '</code></span><input name="confirm" autocomplete="off" spellcheck="false"' + (blocked ? ' disabled' : '') + '></label><p class="form-error" role="alert" hidden></p>',
        footer: '<button type="button" class="quiet" data-modal-action="cancel">' + esc(t('Vazgeç')) + '</button><button type="button" class="danger" data-modal-action="apply"' + (blocked ? ' disabled' : '') + '>' + esc(t('Kalıcı olarak sil')) + '</button>',
        onAction: function (action, host) {
          if (action === 'cancel') { uiCloseModal(); return; }
          var input = host.querySelector('input[name="confirm"]');
          if (!input || input.value.trim() !== r.username) { uiFormError(host, t('Onay metni kullanıcı adıyla birebir eşleşmeli.')); return; }
          var apply = host.querySelector('[data-modal-action="apply"]'); if (apply) { apply.disabled = true; apply.textContent = t('Siliniyor…'); }
          api('/resellers/' + encodeURIComponent(r.id) + '?confirm=' + encodeURIComponent(r.username), 'DELETE').then(function () {
            uiCloseModal(); tell(t('{ad} kaldırıldı.', { ad: r.username }));
            users = (users || []).filter(function (u) { return u.id !== r.id; });
            state.detailId = null; state.detail = null; state.list = null; paint(); loadList();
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
        var wanted = window.KatmanResellerOpen; window.KatmanResellerOpen = null;
        if (!admin) { loadDetail(me.id); }
        else if (wanted) { loadDetail(wanted); }
        else { paint(); loadList(); }
        return { destroy: function () { state.destroyed = true; if (window.KatmanMenu) window.KatmanMenu.close(); } };
      }
    };
  }

  var page = {
    key: 'resellers',
    label: N_('Bayiler'),
    render: function (element, ctx) { return createView(ctx || {}).render(element); }
  };
  if (window.KatmanPages && typeof window.KatmanPages.register === 'function') {
    window.KatmanPages.register('resellers', page);
  }
}());
