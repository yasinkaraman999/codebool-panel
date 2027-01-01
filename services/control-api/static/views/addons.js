/* Codebool · Ek paketler, plan değişikliği ve "Kotaya yaklaşan abonelikler".
 *
 * window.KatmanAddons:
 *  - mountPlans(host, me): Servis Planları sayfasının altına "Ek paketler"
 *    yönetimi (süper yönetici: ekle / düzenle / sil; bayi: salt okunur liste)
 *    ve "Kotaya yaklaşan abonelikler" raporu (süper yönetici tümü, bayi kendi
 *    müşterileri).
 *  - mountSubscription(host, id, me, reload): abonelik Hesap sekmesinde bağlı
 *    ek paketler; süper yönetici ekler / adet değiştirir / kaldırır ve planı
 *    değiştirir.
 *  - forceDialog(detail, retry): sınırın altına düşüren değişiklikte aşım
 *    listesi; "Yine de geçir" yalnız süper yöneticiye görünür.
 * Veri: /service-addons, /subscriptions/{id}/addons, PATCH /subscriptions/{id},
 * /subscription-reports/near-quota (subscription_api.py, migration 067).
 * Dinamik her değer esc() ile yazılır; satır içi stil ve olay özniteliği yok (CSP).
 */
(function () {
  'use strict';

  var LIMIT_LABELS = {
    max_sites: N_('Site'), max_domains: N_('Alan adı (toplam)'), max_addon: N_('Ek alan adı'),
    max_subdomains: N_('Alt alan adı'), max_aliases: N_('Takma alan adı'), max_disk_mb: N_('Disk (MB)'),
    max_mailboxes: N_('Posta kutusu'), max_databases: N_('Veritabanı'), max_traffic_gb: N_('Aylık trafik (GB)'),
    max_db_mb: N_('Veritabanı alanı (MB)'), max_mail_mb: N_('Posta alanı (MB)'),
    max_cron: N_('Zamanlanmış görev'), max_ftp_users: N_('FTP/SFTP hesabı'), max_apps: N_('Uygulama (Node/Python/.NET)'),
    max_containers: N_('Docker uygulaması'), max_public_ports: N_('İnternete açık Docker portu'), max_docker_ram_mb: N_('Docker RAM havuzu (MB)')
  };
  var RESOURCE_LABELS = {
    sites: N_('Site'), domains: N_('Alan adı'), addon: N_('Ek alan adı'), subdomains: N_('Alt alan adı'),
    aliases: N_('Takma alan adı'), databases: N_('Veritabanı'), mailboxes: N_('Posta kutusu'), disk_mb: N_('Disk'),
    db_mb: N_('Veritabanı alanı'), mail_mb: N_('Posta alanı'), cron: N_('Zamanlanmış görev'),
    ftp_users: N_('FTP/SFTP hesabı'), apps: N_('Uygulama'), containers: N_('Docker uygulaması'), docker_ram_mb: N_('Docker RAM havuzu')
  };

  function num(v) { var n = Number(v); return isFinite(n) ? n : 0; }
  function count(v) { return num(v).toLocaleString('tr-TR'); }
  function isSize(key) { return /_(mb|gb)$/.test(String(key)); }
  function amount(key, v) {
    if (key === 'max_traffic_gb') return count(v) + ' GB';
    if (isSize(key)) return typeof uiBytes === 'function' ? uiBytes(num(v)) : count(v) + ' MB';
    return count(v);
  }
  function limitsText(limits) {
    return Object.keys(limits || {}).map(function (k) {
      return '+' + amount(k, limits[k]) + ' ' + t(LIMIT_LABELS[k] || k).replace(/ \((MB|GB)\)$/, '').toLowerCase();
    }).join(', ') || '—';
  }
  function money(v, cur) {
    if (v === null || v === undefined || v === '') return '—';
    return t('{tutar}/ay', { tutar: num(v).toLocaleString('tr-TR', { minimumFractionDigits: 2, maximumFractionDigits: 2 }) + ' ' + (cur || '') });
  }

  /* fetch with the structured 409 detail kept (api() flattens it to text). */
  function request(path, method, body) {
    return fetch(path, {
      method: method || 'GET', credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf },
      body: body === undefined ? undefined : JSON.stringify(body)
    }).then(function (r) {
      if (r.status === 204) return null;
      return r.json().catch(function () { return {}; }).then(function (data) {
        if (r.ok) return data;
        var detail = data && data.detail;
        var message = typeof detail === 'string' ? detail
          : detail && detail.message ? detail.message
          : Array.isArray(detail) ? t('Girilen değerler geçersiz.') : t('İşlem tamamlanamadı ({kod}).', { kod: r.status });
        var err = new Error(message);
        err.status = r.status; err.detail = detail;
        throw err;
      });
    });
  }

  function violationRows(list) {
    return (list || []).map(function (v) {
      var key = v.limit || '';
      var unit = key === 'max_disk_mb' || isSize(key);
      return '<tr><td>' + esc(t(RESOURCE_LABELS[v.resource] || LIMIT_LABELS[key] || key)) + '</td><td>' +
        esc(unit ? amount(key, v.current) : count(v.current)) + '</td><td>' +
        esc(unit ? amount(key, v.max) : count(v.max)) + '</td></tr>';
    }).join('');
  }

  /* Downgrade rule dialog: the overage list, and "Yine de geçir" for the
     superadmin only. retry() repeats the request with force=true. */
  function forceDialog(detail, retry, done) {
    var list = (detail && detail.violations) || [];
    if (detail && detail.subscriptions) {
      list = [];
      detail.subscriptions.forEach(function (s) { list = list.concat(s.violations || []); });
    }
    var admin = me && me.role === 'superadmin' && detail && detail.force_allowed !== false;
    var body = '<div class="notice danger"><strong>' + esc(t('Mevcut kullanım yeni sınırların üzerinde.')) + '</strong>' +
      '<p>' + esc(t('Geçiş yapılırsa çalışan hiçbir şey silinmez; yalnız sınır altına inene kadar yeni ekleme yapılamaz. Disk için yeni sert kota hemen uygulanır: sınırın üzerindeki yazmalar normal kota gibi başarısız olur.')) + '</p></div>' +
      '<div class="tablewrap"><table><thead><tr><th>' + esc(t('Kaynak')) + '</th><th>' + esc(t('Kullanım')) + '</th><th>' + esc(t('Yeni sınır')) + '</th></tr></thead><tbody>' +
      violationRows(list) + '</tbody></table></div>' +
      (admin ? '' : '<p class="muted">' + esc(t('Bu geçişi yalnız süper yönetici zorlayabilir.')) + '</p>') +
      '<p class="form-error" role="alert" hidden></p>';
    uiOpenModal({
      eyebrow: t('SINIR AŞIMI'), title: t('Kullanım yeni sınırların üzerinde'), body: body,
      footer: '<button type="button" class="quiet" data-modal-action="cancel">' + esc(t('Vazgeç')) + '</button>' +
        (admin ? '<button type="button" class="danger" data-modal-action="force">' + esc(t('Yine de geçir')) + '</button>' : ''),
      onAction: function (action, host, btn) {
        if (action !== 'force') { uiCloseModal(); return; }
        if (btn) btn.disabled = true;
        retry().then(function (out) { uiCloseModal(); if (done) done(out); })
          .catch(function (e) { uiFormError(host, e.message); if (btn) btn.disabled = false; });
      }
    });
  }

  /* Run a request; a 409 usage_over_limits opens the force dialog. */
  function withForce(run, done, onError) {
    return run(false).then(done).catch(function (e) {
      if (e.status === 409 && e.detail && e.detail.code === 'usage_over_limits') {
        if (onError) onError(null);
        forceDialog(e.detail, function () { return run(true); }, done);
        return;
      }
      if (onError) onError(e); else tell(e.message, true);
    });
  }

  // ------------------------------------------------------------ plans page
  function addonEditor(addon, onSaved) {
    var keys = Object.keys(LIMIT_LABELS);
    var limits = (addon && addon.limits) || {};
    var fields = keys.map(function (k) {
      return uiField(t(LIMIT_LABELS[k]), '<input type="number" name="lim_' + esc(k) + '" min="0" max="1000000" placeholder="0" value="' +
        esc(limits[k] ? String(limits[k]) : '') + '">', '');
    }).join('');
    var body = '<form data-modal-form class="wizard-grid">' +
      uiField(t('Paket adı'), '<input name="name" maxlength="80" required value="' + esc(addon ? addon.name : '') + '" placeholder="' + esc(t('+5 GB disk')) + '">') +
      uiField(t('Aylık fiyat'), '<input name="price" inputmode="decimal" maxlength="16" value="' + esc(addon && addon.price !== null ? addon.price : '') + '" placeholder="' + esc(t('boş = fiyatsız')) + '">',
        t('Doluysa dönemsel ödeme bildirimine ek satır olarak girer (yıllık dönemde ×12). Yalnız aboneliğin para birimiyle aynıysa ücretlendirilir.')) +
      uiField(t('Para birimi'), '<input name="currency" maxlength="3" value="' + esc(addon && addon.currency ? addon.currency : 'TRY') + '">') +
      '<label class="check-field"><input type="checkbox" name="active" ' + (!addon || addon.active ? 'checked' : '') + '> ' + esc(t('Aktif (yeni aboneliklere eklenebilir)')) + '</label>' +
      '<fieldset class="plan-kinds"><legend>' + esc(t('Birim başına eklenen sınırlar (boş = eklemez)')) + '</legend><div class="wizard-grid">' + fields + '</div></fieldset>' +
      '</form><p class="muted">' + esc(t('Etkin sınır = abonelik sınırı + bağlı paketlerin toplamı. Sınırsız bir sınır sınırsız kalır.')) + '</p><p class="form-error" role="alert" hidden></p>';
    uiOpenModal({
      eyebrow: t('EK PAKET'), title: addon ? addon.name : t('Yeni ek paket'), size: 'wide', body: body,
      footer: '<button type="button" class="quiet" data-modal-action="cancel">' + esc(t('Vazgeç')) + '</button><button type="button" class="primary" data-modal-action="save">' + esc(t('Kaydet')) + '</button>',
      onAction: function (action, host, btn) {
        if (action === 'cancel') { uiCloseModal(); return; }
        var f = function (n) { return host.querySelector('[name="' + n + '"]'); };
        var out = {};
        for (var i = 0; i < keys.length; i++) {
          var raw = f('lim_' + keys[i]).value.trim();
          if (!raw || raw === '0') continue;
          var v = Number(raw);
          if (!Number.isInteger(v) || v < 1) { uiFormError(host, t('Sınır değerleri pozitif tam sayı olmalı.')); return; }
          out[keys[i]] = v;
        }
        if (!Object.keys(out).length) { uiFormError(host, t('En az bir sınır ekleyin.')); return; }
        var name = f('name').value.trim();
        if (!name) { uiFormError(host, t('Paket adı girin.')); return; }
        var price = f('price').value.trim().replace(',', '.');
        if (price && !/^\d{1,12}(\.\d{1,2})?$/.test(price)) { uiFormError(host, t('Fiyat geçerli bir tutar olmalı.')); return; }
        var payload = { name: name, limits: out, price: price || null,
          currency: price ? f('currency').value.trim().toUpperCase() : null, active: f('active').checked };
        btn.disabled = true;
        var run = function (force) {
          return addon ? request('/service-addons/' + encodeURIComponent(addon.key) + (force ? '?force=true' : ''), 'PATCH', payload)
            : request('/service-addons', 'POST', payload);
        };
        withForce(run, function () { uiCloseModal(); tell(addon ? t('Ek paket güncellendi.') : t('Ek paket eklendi.')); onSaved(); },
          function (e) { btn.disabled = false; if (e) uiFormError(host, e.message); });
      }
    });
  }

  function addonsSection(state, me) {
    var admin = me.role === 'superadmin';
    var rows = (state.addons || []).map(function (a) {
      return '<tr><td><strong>' + esc(a.name) + '</strong><br><small class="muted">' + esc(a.key) + '</small></td><td>' +
        esc(limitsText(a.limits)) + '</td><td>' + esc(money(a.price, a.currency)) + '</td><td>' +
        uiPill(a.active ? t('Aktif') : t('Pasif'), a.active ? '' : 'warn') + '</td><td>' + esc(count(a.subscriptions)) + '</td><td>' +
        (admin ? '<button type="button" class="quiet" data-addon-edit="' + esc(a.key) + '">' + esc(t('Düzenle')) + '</button> ' +
          '<button type="button" class="quiet" data-addon-delete="' + esc(a.key) + '">' + esc(t('Sil')) + '</button>' : '') + '</td></tr>';
    }).join('');
    return '<section class="panel" data-addons-section><div class="panel-head"><div><h2>' + esc(t('Ek paketler')) + '</h2>' +
      '<p class="muted">' + esc(t('Aboneliğe plan dışında eklenen sınırlar (ör. +1 site, +5 GB disk). Etkin sınır = abonelik sınırı + paketler.')) + '</p></div>' +
      (admin ? '<button type="button" class="primary" data-addon-new>' + icon('plus') + ' ' + esc(t('Ek paket ekle')) + '</button>' : '') + '</div>' +
      (state.error ? '<div class="notice"><p>' + esc(state.error) + '</p></div>' : '') +
      (rows ? '<div class="tablewrap"><table><thead><tr><th>' + esc(t('Paket')) + '</th><th>' + esc(t('Ekler')) + '</th><th>' + esc(t('Fiyat')) + '</th><th>' + esc(t('Durum')) + '</th><th>' + esc(t('Abonelik')) + '</th><th></th></tr></thead><tbody>' + rows + '</tbody></table></div>'
        : '<p class="muted">' + esc(t('Henüz ek paket tanımlanmadı.')) + '</p>') + '</section>';
  }

  function reportSection(state) {
    var rows = (state.report || []).map(function (s) {
      var items = s.resources.map(function (r) {
        var unit = r.resource === 'disk_mb' || r.resource === 'db_mb' || r.resource === 'mail_mb';
        return '<li>' + esc(t(RESOURCE_LABELS[r.resource] || r.resource)) + ': ' +
          esc(unit ? amount('x_mb', r.used) + ' / ' + amount('x_mb', r.max) : count(r.used) + ' / ' + count(r.max)) +
          ' ' + uiPill('%' + Math.round(num(r.percent) >= 1000 ? 100 : num(r.percent)) + (num(r.percent) > 100 ? '+' : ''), num(r.percent) >= 100 ? 'bad' : 'warn') + '</li>';
      }).join('');
      return '<tr><td><button type="button" class="linkish" data-nq-open="' + esc(s.subscription_id) + '">' + esc(s.primary_hostname || s.subscription_id) +
        '</button></td><td>' + esc(s.owner_username || '—') + '</td><td>' + esc(s.plan_name || s.plan_key) + '</td><td><ul class="nq-list">' + items + '</ul></td></tr>';
    }).join('');
    return '<section class="panel" data-near-quota><div class="panel-head"><div><h2>' + esc(t('Kotaya yaklaşan abonelikler')) + '</h2>' +
      '<p class="muted">' + esc(t('Herhangi bir kaynağı etkin sınırının %80 veya üzerinde olan abonelikler; en dolu olan üstte.')) + '</p></div>' +
      '<button type="button" class="quiet" data-nq-refresh>' + icon('refresh') + ' ' + esc(t('Yenile')) + '</button></div>' +
      (state.reportError ? '<div class="notice"><p>' + esc(state.reportError) + '</p></div>' : '') +
      (state.report === null ? '<p class="muted">' + esc(t('Yükleniyor…')) + '</p>' : rows ?
        '<div class="tablewrap"><table><thead><tr><th>' + esc(t('Abonelik')) + '</th><th>' + esc(t('Sahip')) + '</th><th>' + esc(t('Plan')) + '</th><th>' + esc(t('Kaynak (kullanılan / sınır)')) + '</th></tr></thead><tbody>' + rows + '</tbody></table></div>'
        : '<p class="muted">' + esc(t('Kotaya yaklaşan abonelik yok.')) + '</p>') + '</section>';
  }

  function mountPlans(host, me) {
    var state = { addons: [], error: '', report: null, reportError: '' };
    function paint() {
      if (!host.isConnected) return;
      host.innerHTML = addonsSection(state, me) + reportSection(state);
      var bind = function (sel, fn) { host.querySelectorAll(sel).forEach(function (b) { b.onclick = function () { fn(b); }; }); };
      bind('[data-addon-new]', function () { addonEditor(null, load); });
      bind('[data-addon-edit]', function (b) {
        addonEditor((state.addons || []).filter(function (a) { return a.key === b.dataset.addonEdit; })[0], load);
      });
      bind('[data-addon-delete]', function (b) {
        request('/service-addons/' + encodeURIComponent(b.dataset.addonDelete), 'DELETE')
          .then(function () { tell(t('Ek paket silindi.')); load(); })
          .catch(function (e) { tell(e.message, true); });
      });
      bind('[data-nq-refresh]', function () { state.report = null; paint(); loadReport(); });
      bind('[data-nq-open]', function (b) {
        if (typeof uiGo === 'function') { subDetail = b.dataset.nqOpen; subDetailData = null; uiGo('subscriptions', { keepDetail: true }); }
      });
    }
    function load() {
      request('/service-addons').then(function (d) { state.addons = d.addons || []; state.error = ''; paint(); })
        .catch(function (e) { state.error = e.message; paint(); });
    }
    function loadReport() {
      request('/subscription-reports/near-quota').then(function (d) { state.report = d.subscriptions || []; state.reportError = ''; paint(); })
        .catch(function (e) { state.report = []; state.reportError = e.message; paint(); });
    }
    paint(); load(); loadReport();
  }

  // ------------------------------------------------------- subscription tab
  function mountSubscription(host, subscriptionId, me, reload) {
    var admin = me && me.role === 'superadmin';
    var state = { addons: null, catalog: [], plans: [], error: '' };
    function paint() {
      if (!host.isConnected) return;
      var rows = (state.addons || []).map(function (a) {
        return '<tr><td><strong>' + esc(a.name) + '</strong></td><td>' + esc(limitsText(a.limits)) + '</td><td>' + esc(count(a.quantity)) +
          '</td><td>' + esc(money(a.price, a.currency)) + '</td><td>' +
          (admin ? '<button type="button" class="quiet" data-sa-remove="' + esc(a.addon_key) + '">' + esc(t('Kaldır')) + '</button>' : '') + '</td></tr>';
      }).join('');
      var options = state.catalog.filter(function (a) { return a.active; }).map(function (a) { return [a.key, a.name + ' (' + limitsText(a.limits) + ')']; });
      var form = admin && options.length ? '<form class="sub-limit-form inline" data-sa-form>' + uiSelect('addon_key', options, options[0][0], 'aria-label="' + esc(t('Ek paket')) + '"') +
        '<input type="number" name="quantity" min="1" max="1000" value="1" aria-label="' + esc(t('Adet')) + '"><button type="submit" class="quiet">' + esc(t('Ekle / adedi ayarla')) + '</button></form>' : '';
      var planForm = admin && state.plans.length ? '<form class="sub-limit-form inline" data-sa-plan>' +
        uiSelect('plan_key', state.plans.map(function (p) { return [p.key, p.name]; }), state.planKey || '', 'aria-label="' + esc(t('Servis planı')) + '"') +
        '<button type="submit" class="quiet">' + esc(t('Planı değiştir')) + '</button></form>' : '';
      host.innerHTML = '<section class="panel sub-addons"><div class="panel-head"><h2>' + esc(t('Ek paketler')) + '</h2></div>' +
        (state.error ? '<div class="notice"><p>' + esc(state.error) + '</p></div>' : '') +
        (state.addons === null ? '<p class="muted">' + esc(t('Yükleniyor…')) + '</p>' : rows ?
          '<div class="tablewrap"><table><thead><tr><th>' + esc(t('Paket')) + '</th><th>' + esc(t('Ekler (birim)')) + '</th><th>' + esc(t('Adet')) + '</th><th>' + esc(t('Fiyat')) + '</th><th></th></tr></thead><tbody>' + rows + '</tbody></table></div>'
          : '<p class="muted">' + esc(t('Bu aboneliğe bağlı ek paket yok.')) + '</p>') + form +
        (planForm ? '<h3>' + esc(t('Servis planı')) + '</h3><p class="muted">' + esc(t('Yeni plan mevcut kullanımın altındaysa aşım listesi gösterilir.')) + '</p>' + planForm : '') + '</section>';
      var f = host.querySelector('[data-sa-form]');
      if (f) f.onsubmit = function (e) {
        e.preventDefault();
        var key = f.querySelector('[name="addon_key"]').value, qty = Number(f.querySelector('[name="quantity"]').value);
        if (!Number.isInteger(qty) || qty < 1) { tell(t('Adet pozitif tam sayı olmalı.'), true); return; }
        withForce(function (force) {
          return request('/subscriptions/' + encodeURIComponent(subscriptionId) + '/addons', 'POST', { addon_key: key, quantity: qty, force: force });
        }, function () { tell(t('Ek paket kaydedildi.')); reload(); });
      };
      host.querySelectorAll('[data-sa-remove]').forEach(function (b) {
        b.onclick = function () {
          withForce(function (force) {
            return request('/subscriptions/' + encodeURIComponent(subscriptionId) + '/addons/' + encodeURIComponent(b.dataset.saRemove) + (force ? '?force=true' : ''), 'DELETE');
          }, function () { tell(t('Ek paket kaldırıldı.')); reload(); });
        };
      });
      var pf = host.querySelector('[data-sa-plan]');
      if (pf) pf.onsubmit = function (e) {
        e.preventDefault();
        var key = pf.querySelector('[name="plan_key"]').value;
        if (key === state.planKey) { tell(t('Abonelik zaten bu planda.')); return; }
        withForce(function (force) {
          return request('/subscriptions/' + encodeURIComponent(subscriptionId), 'PATCH', { plan_key: key, force: force });
        }, function (r) {
          tell(t('Servis planı değiştirildi.'));
          /* Ödeme bildirimleri: plan farkı (billing_ledger.plan_change). */
          var p = r && r.proration;
          if (p && p.status === 'invoiced') tell(t('Plan farkı için ödeme bildirimi oluşturuldu: {no} · {tutar} {birim}', { no: p.number || '', tutar: p.total, birim: p.currency }));
          else if (p && p.status === 'credited') tell(t('Plan farkı müşterinin bakiyesine eklendi: {tutar} {birim}', { tutar: p.amount, birim: p.currency }));
          else if (p && p.message) tell(p.message, p.status === 'error');
          reload();
        });
      };
    }
    request('/subscriptions/' + encodeURIComponent(subscriptionId) + '/addons')
      .then(function (d) { state.addons = d.addons || []; paint(); })
      .catch(function (e) { state.addons = []; state.error = e.message; paint(); });
    if (admin) {
      request('/service-addons').then(function (d) { state.catalog = d.addons || []; paint(); }).catch(function () {});
      request('/subscriptions/' + encodeURIComponent(subscriptionId)).then(function (s) {
        state.planKey = s.plan_key;
        return request('/service-plans');
      }).then(function (d) { state.plans = (d && d.plans) || []; paint(); }).catch(function () {});
    }
    paint();
  }

  window.KatmanAddons = { mountPlans: mountPlans, mountSubscription: mountSubscription,
    forceDialog: forceDialog, withForce: withForce };
})();
