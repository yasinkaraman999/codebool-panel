/* Codebool · Ödemeler (ödeme bildirimleri; resmî fatura değildir).
 *
 * Superadmin: fatura listesi (durum filtreleri, para birimi bazında
 * ödenmemiş/gecikmiş toplamlar), fatura detayı (satırlar, ara toplam / vergi /
 * genel toplam, ödemeler, "Ödeme kaydet", iptal, vade uzatma, yazdır), yeni
 * manuel fatura ve Ayarlar (firma/IBAN, numara öneki, gün ayarları, para
 * birimleri, vergi oranları).
 * Bayi: kendi müşterilerinin faturaları (salt okunur). Müşteri: Faturalarım +
 * ödenmemiş fatura bandı.
 *
 * Ayrıca window.KatmanBilling: abonelik detayındaki "Faturalama" sekmesi
 * (mountSubscription) ve müşteri anasayfası bandı (mountBanner).
 * Veri: /billing/* (billing_api.py). Dinamik her değer esc() ile yazılır;
 * satır içi stil ve olay özniteliği yok (CSP).
 */
(function () {
  'use strict';

  /* Onay diyaloğu: window.KatmanUI (app.js). Yoksa güvenli taraf: işlem yapılmaz. */
  function ask(opts) {
    return window.KatmanUI ? window.KatmanUI.confirm(opts) : Promise.resolve(false);
  }

  var STATE = {
    draft: [N_('Taslak'), ''], paid: [N_('Ödendi'), 'ok'], cancelled: [N_('İptal'), ''],
    open: [N_('Ödenmedi'), ''], due: [N_('Vadesi geldi'), 'warn'], warned: [N_('Gecikmiş'), 'warn'],
    suspend: [N_('Gecikmiş · askı'), 'bad']
  };
  var METHODS = [['bank_transfer', N_('Havale / EFT')], ['cash', N_('Nakit')], ['card', N_('Kredi kartı')], ['other', N_('Diğer')]];
  var FILTERS = [['', N_('Tümü')], ['unpaid', N_('Ödenmemiş')], ['overdue', N_('Gecikmiş')], ['paid', N_('Ödenmiş')], ['cancelled', N_('İptal')], ['draft', N_('Taslak')]];
  var PERIODS = [['monthly', N_('Aylık')], ['yearly', N_('Yıllık')]];

  function num(v) { var n = Number(v); return isFinite(n) ? n : 0; }
  function money(v, cur) {
    if (v === null || v === undefined || v === '') return '—';
    return num(v).toLocaleString('tr-TR', { minimumFractionDigits: 2, maximumFractionDigits: 2 }) + ' ' + (cur || '');
  }
  function day(v) {
    if (!v) return '—';
    var s = String(v).slice(0, 10).split('-');
    return s.length === 3 ? s[2] + '.' + s[1] + '.' + s[0] : String(v);
  }
  function todayIso() {
    var d = new Date(); var m = d.getMonth() + 1, dd = d.getDate();
    return d.getFullYear() + '-' + (m < 10 ? '0' : '') + m + '-' + (dd < 10 ? '0' : '') + dd;
  }
  function statePill(inv) { var s = STATE[inv.state] || [inv.status, '']; return uiPill(t(s[0]), s[1]); }
  function periodLabel(p) { return p === 'yearly' ? t('Yıllık') : p === 'monthly' ? t('Aylık') : '—'; }
  function amountValue(v) { return String(v || '').trim().replace(/\s/g, '').replace(',', '.'); }
  function validAmount(v) { return /^\d{1,12}(\.\d{1,2})?$/.test(v); }
  function multiline(text) { return esc(text || '').replace(/\n/g, '<br>'); }
  function options(list, selected) {
    return list.map(function (o) { return '<option value="' + esc(o[0]) + '"' + (String(o[0]) === String(selected) ? ' selected' : '') + '>' + esc(o[1]) + '</option>'; }).join('');
  }
  function labelled(list) { return list.map(function (o) { return [o[0], t(o[1])]; }); }
  function taxOptions(list) { return list.map(function (x) { return [x.id, x.name + ' (%' + num(x.rate) + ')']; }); }
  function printLink(inv) {
    // A button, not a link: the top bar lifts only page-head buttons.
    return '<button type="button" class="quiet bl-print" data-bl-act="print">' + esc(t('Yazdır')) + '</button>' +
      '<button type="button" class="quiet" data-bl-act="pdf">' + esc(t('PDF indir')) + '</button>';
  }
  /* Server-rendered PDF (GET /billing/invoices/{id}/pdf, same scope as print).
     Same-origin fetch carries the session cookie; blob + temporary <a download>
     like the database export in app.js. */
  function downloadPdf(inv, button) {
    if (button) button.disabled = true;
    fetch('/billing/invoices/' + encodeURIComponent(inv.id) + '/pdf', { credentials: 'same-origin' }).then(function (r) {
      if (!r.ok) {
        return r.json().catch(function () { return {}; }).then(function (j) {
          throw new Error(typeof j.detail === 'string' ? j.detail : t('PDF indirilemedi (HTTP {kod}).', { kod: r.status }));
        });
      }
      var cd = r.headers.get('content-disposition') || '';
      var m = /filename="?([^";]+)"?/.exec(cd);
      return r.blob().then(function (blob) {
        var a = document.createElement('a');
        a.href = URL.createObjectURL(blob);
        a.setAttribute('download', m ? m[1] : (inv.number || 'odeme-bildirimi') + '.pdf');
        document.body.appendChild(a); a.click();
        setTimeout(function () { URL.revokeObjectURL(a.href); a.remove(); }, 2000);
      });
    }).catch(function (e) { tell(e.message, true); }).then(function () { if (button) button.disabled = false; });
  }
  function totalsStats(totals) {
    if (!totals || !totals.length) return '';
    return '<div class="stat-grid tight">' + totals.map(function (x) {
      return uiStat(t('Ödenmemiş · {birim}', { birim: x.currency }), money(x.unpaid, x.currency), t('{n} bildirim', { n: x.count }), 'chart', '') +
        uiStat(t('Gecikmiş · {birim}', { birim: x.currency }), money(x.overdue, x.currency), t('{n} bildirim', { n: x.overdue_count }), 'bell', num(x.overdue) > 0 ? 'warn' : '');
    }).join('') + '</div>';
  }

  /* ------------------------------------------------------ banner (shared) */
  function bannerHtml(s, withLink) {
    if (!s || !s.count) return '';
    var tone = s.suspended && s.suspended.length ? 'danger' : (s.warned || s.overdue) ? 'warn' : '';
    var amounts = (s.totals || []).map(function (x) { return money(x.unpaid, x.currency); }).join(' + ');
    var head = s.suspended && s.suspended.length
      ? t('Ödenmemiş ödeme nedeniyle askıya alınan hizmet: {liste}', { liste: s.suspended.map(function (x) { return x.hostname || t('abonelik'); }).join(', ') })
      : s.overdue ? t('Gecikmiş ödemeniz var') : t('Ödenmemiş ödemeniz var');
    var rows = (s.invoices || []).slice(0, 3).map(function (inv) {
      return '<li><strong>' + esc(inv.number || '') + '</strong> · ' + esc(money(inv.balance, inv.currency)) + ' · ' + esc(t('son ödeme {tarih}', { tarih: day(inv.due_at) })) + ' ' + statePill(inv) + '</li>';
    }).join('');
    var pay = s.seller && s.seller.payment_info ? '<div class="bl-payinfo"><small>' + esc(t('Ödeme bilgileri')) + (s.seller.company_name ? ' · ' + esc(s.seller.company_name) : '') + '</small><p>' + multiline(s.seller.payment_info) + '</p></div>' : '';
    var note = s.overdue && !(s.suspended && s.suspended.length) ? '<p class="muted">' + esc(t('Son ödeme tarihinden {n} gün sonra hizmet otomatik olarak askıya alınır. Ödemeniz kaydedildiğinde hizmet kendiliğinden açılır.', { n: s.suspend_days })) + '</p>' : '';
    return '<div class="notice bl-banner ' + esc(tone) + '"><strong>' + esc(head) + '</strong><p>' + esc(t('Toplam {tutar} · {n} bildirim', { tutar: amounts, n: s.count })) + '</p><ul class="bl-banner-list">' + rows + '</ul>' + note + pay +
      (withLink ? '<button type="button" class="quiet" data-bl-go>' + esc(t('Ödemelerim')) + '</button>' : '') + '</div>';
  }

  function mountBanner(host) {
    if (!host) return;
    api('/billing/summary').then(function (s) {
      if (!document.contains(host)) return;
      host.innerHTML = bannerHtml(s, true);
      host.hidden = !s.count;
      var b = host.querySelector('[data-bl-go]');
      if (b) b.onclick = function () { uiGo('billing'); };
    }).catch(function () { host.hidden = true; });
  }

  /* ---------------------------------------------------- shared modals */
  function openPayment(inv, done) {
    uiOpenModal({
      eyebrow: t('ÖDEME KAYDET'), title: t('{fatura} · {tutar} kalan', { fatura: inv.number || t('Ödeme bildirimi'), tutar: money(inv.balance, inv.currency) }), size: 'wide',
      body: '<form data-modal-form id="bl-pay"><div class="wizard-grid">' +
        uiField(t('Tutar ({birim})', { birim: inv.currency }), '<input name="amount" required inputmode="decimal" maxlength="16" value="' + esc(inv.balance) + '">', t('Kısmi ödeme girilebilir; kalan tutarı aşan kısım müşterinin bakiyesine aktarılır.')) +
        uiField(t('Yöntem'), '<select name="method">' + options(labelled(METHODS), 'bank_transfer') + '</select>') +
        uiField(t('Ödeme tarihi'), '<input name="paid_at" type="date" required value="' + esc(todayIso()) + '">') +
        uiField(t('Referans'), '<input name="reference" maxlength="120" placeholder="' + esc(t('Dekont / işlem no')) + '" autocomplete="off">') +
        '</div>' + uiField(t('Not'), '<textarea name="note" maxlength="500" rows="2"></textarea>') +
        '<p class="form-error" role="alert" hidden></p></form>',
      footer: '<button type="button" class="quiet" data-modal-action="cancel">' + esc(t('Vazgeç')) + '</button><button type="submit" form="bl-pay" class="primary">' + esc(t('Ödemeyi kaydet')) + '</button>',
      onAction: function (a) { if (a === 'cancel') uiCloseModal(); },
      onSubmit: function (form, host) {
        var amount = amountValue(form.elements.amount.value);
        if (!validAmount(amount) || num(amount) <= 0) { uiFormError(host, t('Geçerli bir tutar girin (en çok 2 ondalık).')); return; }
        var btn = host.querySelector('button[type="submit"]'); if (btn) btn.disabled = true;
        api('/billing/invoices/' + encodeURIComponent(inv.id) + '/payments', 'POST', {
          amount: amount, method: form.elements.method.value, paid_at: form.elements.paid_at.value,
          reference: form.elements.reference.value.trim(), note: form.elements.note.value.trim()
        }).then(function (r) {
          uiCloseModal();
          tell(r.status === 'paid' ? (r.resumed ? t('Ödeme kaydedildi; bildirim ödendi ve abonelik yeniden etkinleştirildi.') : t('Ödeme kaydedildi; bildirim ödendi.')) : t('Kısmi ödeme kaydedildi.'));
          if (num(r.credited) > 0) tell(t('Fazla ödenen {tutar} müşterinin bakiyesine aktarıldı.', { tutar: money(r.credited, inv.currency) }));
          if (done) done(r);
        }).catch(function (e) { uiFormError(host, e.message); if (btn) btn.disabled = false; });
      }
    });
  }

  function openDueDate(inv, done) {
    uiOpenModal({
      eyebrow: t('VADE'), title: t('{fatura} · Son ödeme tarihi', { fatura: inv.number || t('Ödeme bildirimi') }),
      body: '<form data-modal-form id="bl-due">' + uiField(t('Yeni son ödeme tarihi'), '<input name="due_at" type="date" required value="' + esc(inv.due_at || todayIso()) + '">', t('Uyarı ve askıya alma günleri bu tarihten sayılır.')) +
        '<p class="form-error" role="alert" hidden></p></form>',
      footer: '<button type="button" class="quiet" data-modal-action="cancel">' + esc(t('Vazgeç')) + '</button><button type="submit" form="bl-due" class="primary">' + esc(t('Kaydet')) + '</button>',
      onAction: function (a) { if (a === 'cancel') uiCloseModal(); },
      onSubmit: function (form, host) {
        api('/billing/invoices/' + encodeURIComponent(inv.id), 'PATCH', { due_at: form.elements.due_at.value }).then(function (r) {
          uiCloseModal(); tell(t('Son ödeme tarihi güncellendi.')); if (done) done(r);
        }).catch(function (e) { uiFormError(host, e.message); });
      }
    });
  }

  function cancelInvoice(inv, done) {
    ask({ title: t('Ödeme bildirimi iptal edilsin mi?'), body: t('{fatura} iptal edilsin mi? İptal edilen bildirim tahsil edilmez ve yeniden oluşturulmaz.', { fatura: inv.number || t('Ödeme bildirimi') }), confirmLabel: t('Bildirimi iptal et'), danger: true }).then(function (ok) {
      if (!ok) return;
      api('/billing/invoices/' + encodeURIComponent(inv.id) + '/cancel', 'POST').then(function (r) {
        tell(t('Ödeme bildirimi iptal edildi.')); if (done) done(r);
      }).catch(function (e) { tell(e.message, true); });
    });
  }

  /* -------------------------------------------------------- the page */
  function createView(ctx) {
    var me = (ctx && ctx.me) || {};
    var admin = me.role === 'superadmin';
    var reseller = me.role === 'reseller';
    /* Bayi kendi müşterilerinin ödeme takibini yapıyorsa (sellerOn) bildirim
     * oluşturur ve kendi bildirimlerinde ödeme/iade kaydeder. */
    var biller = function () { return admin || (reseller && state.sellerOn); };
    var canBillInv = function (inv) { return admin || (reseller && state.sellerOn && inv.seller_id === me.id); };
    var state = {
      sellerOn: false,
      tab: 'invoices', status: '', q: '', page: 1, list: null, totals: null, pages: 1, total: 0,
      error: '', detailId: null, detail: null, detailError: '', summary: null,
      settings: null, settingsError: '', destroyed: false, ran: null
    };
    var root = null;

    /* Fatura listesi sunucu sayfalı: KatmanTable (views/table.js) arama ve
     * sayfa değişince fetchInvoices'ı çağırır; toplamlar yerinde güncellenir. */
    var SORT_KEYS = { number: 'number', period: 'issued_at', due_at: 'due_at', total: 'total', status: 'status' };
    function fetchInvoices(p) {
      var qs = '?page=' + p.page + '&page_size=' + p.pageSize + (state.status ? '&status=' + encodeURIComponent(state.status) : '') + (p.q ? '&q=' + encodeURIComponent(p.q.trim()) : '') +
        (p.sort && SORT_KEYS[p.sort] ? '&sort=' + SORT_KEYS[p.sort] + '&dir=' + (p.dir === 'desc' ? 'desc' : 'asc') : '');
      return api('/billing/invoices' + qs).then(function (d) {
        state.list = d.invoices || []; state.totals = d.totals || []; state.pages = d.pages || 1; state.total = d.total || 0; state.error = '';
        var box = root && root.querySelector('[data-bl-totals]');
        if (box) box.innerHTML = totalsStats(state.totals);
        return { rows: state.list, total: state.total };
      });
    }
    function loadList() {
      if (!state.detailId && window.KatmanTable) window.KatmanTable.reload('invoices');
      return Promise.resolve();
    }
    function loadSummary() {
      if (me.role !== 'customer') return Promise.resolve();
      return api('/billing/summary').then(function (s) { state.summary = s; if (!state.detailId) paint(); }).catch(function () {});
    }
    function loadDetail(id) {
      state.detailId = id; state.detail = null; state.detailError = ''; paint();
      return api('/billing/invoices/' + encodeURIComponent(id)).then(function (d) {
        if (state.detailId === id) state.detail = d;
      }).catch(function (e) { if (state.detailId === id) state.detailError = e.message; }).then(function () { if (state.detailId === id) paint(); });
    }
    function loadSettings() {
      return api('/billing/settings').then(function (d) { state.settings = d; state.settingsError = ''; })
        .catch(function (e) { state.settingsError = e.message; }).then(paint);
    }
    function back() { state.detailId = null; state.detail = null; paint(); }

    /* ---------------------------------------------------------- list */
    function invoicesTable() {
      var cust = me.role !== 'customer';
      var cols = [
        { key: 'number', label: N_('Ödeme bildirimi'), render: function (inv) { return '<strong>' + esc(inv.number || t('Taslak')) + '</strong><br><small class="muted">' + esc(inv.kind === 'renewal' ? t('Dönem bildirimi') : t('Manuel')) + '</small>'; } },
        cust ? { key: 'customer_username', label: N_('Müşteri'), sortable: false } : null,
        { key: 'primary_hostname', label: N_('Abonelik'), sortable: false },
        { key: 'period', label: N_('Dönem / tarih'), render: function (inv) { return esc(inv.period_start ? day(inv.period_start) + ' – ' + day(inv.period_end) : day(inv.issued_at || inv.created_at)); } },
        { key: 'due_at', label: N_('Son ödeme'), render: function (inv) { return esc(day(inv.due_at)); } },
        { key: 'total', label: N_('Tutar'), className: 'bl-num', render: function (inv) { return esc(money(inv.total, inv.currency)); } },
        { key: 'balance', label: N_('Kalan'), className: 'bl-num', sortable: false, render: function (inv) { return esc(inv.status === 'unpaid' ? money(inv.balance, inv.currency) : '—'); } },
        { key: 'status', label: N_('Durum'), render: statePill }
      ].filter(Boolean);
      return KatmanTable.html({
        id: 'invoices', server: fetchInvoices, columns: cols, caption: N_('Ödeme bildirimleri'), tableClass: 'bl-table',
        search: { placeholder: N_('Bildirim no, müşteri veya alan adı') },
        rowAttrs: function (inv) { return 'class="row-link" data-bl-row="' + esc(inv.id) + '"'; },
        onPaint: function () { bindList(); },
        empty: uiEmpty(t('Ödeme bildirimi yok'), state.status ? t('Bu filtreyle eşleşen bildirim yok.') : t('Henüz ödeme bildirimi oluşturulmamış.'), ''),
        emptyFiltered: uiEmpty(t('Ödeme bildirimi yok'), t('Bu filtreyle eşleşen bildirim yok.'), '')
      });
    }

    function listHtml() {
      var title = admin ? t('Ödemeler') : me.role === 'customer' ? t('Ödemelerim') : t('Müşteri ödemeleri');
      var desc = admin ? t('Dönem ve manuel ödeme bildirimleri ile ödemeler. Bildirimler resmî fatura değildir; resmî faturayı muhasebe ayrıca düzenler. Ödenmeyen bildirimde uyarı ve otomatik askıya alma yalnız ödeme takibi açık aboneliklerde çalışır.')
        : me.role === 'customer' ? t('Hizmet ödeme bildirimleriniz, ödeme durumları ve ödeme bilgileri. Ödeme bildirimi fatura yerine geçmez.') : (state.sellerOn ? t('Müşterilerinizin ödeme bildirimleri; ödeme takibini siz yapıyorsunuz.') : t('Müşterilerinizin ödeme bildirimleri (salt okunur).'));
      var actions = (biller() ? '<button type="button" class="primary" data-bl-new>' + icon('plus') + ' ' + esc(t('Yeni ödeme bildirimi')) + '</button>' : '') +
        (admin ? '<button type="button" class="quiet" data-bl-run>' + esc(t('Kontrolü şimdi çalıştır')) + '</button>' : '') +
        '<button type="button" class="quiet" data-bl-refresh>' + icon('refresh') + ' ' + esc(t('Yenile')) + '</button>';
      var tabs = admin || reseller ? uiTabBar([['invoices', t('Ödeme bildirimleri')], ['report', t('Rapor')], ['settings', t('Ayarlar')]], state.tab, 'data-bl-tab') : '';
      var head = uiPageHead(t('ÖDEMELER'), title, desc, actions);
      if ((admin || reseller) && state.tab === 'report') return head + tabs + '<div data-bl-report></div>';
      if (reseller && state.tab === 'settings') return head + tabs + '<div data-bl-reseller></div>';
      if (admin && state.tab === 'settings') return head + tabs + settingsHtml();
      var chips = '<div class="su-chips" role="group" aria-label="' + esc(t('Durum filtresi')) + '">' + FILTERS.filter(function (f) { return biller() || f[0] !== 'draft'; }).map(function (f) {
        return '<button type="button" class="su-chip' + (state.status === f[0] ? ' active' : '') + '" data-bl-filter="' + esc(f[0]) + '">' + esc(t(f[1])) + '</button>';
      }).join('') + '</div>';
      var ran = state.ran ? '<div class="notice"><strong>' + esc(t('Kontrol çalıştı.')) + '</strong><p>' + esc(t('Kesilen: {kesilen} · uyarılan: {uyarilan} · askıya alınan: {askida} · yeniden açılan: {acilan}', { kesilen: state.ran.issued.length, uyarilan: state.ran.warned.length, askida: state.ran.suspended.length, acilan: state.ran.resumed.length })) + '</p></div>' : '';
      var credit = me.role === 'customer' && state.summary && (state.summary.credit || []).length
        ? '<div class="notice"><strong>' + esc(t('Bakiyeniz')) + '</strong><p>' + state.summary.credit.map(function (c) { return esc(money(c.amount, c.currency)); }).join(' · ') + '</p><p class="muted">' + esc(t('Bakiyeniz yeni ödeme bildirimlerinden otomatik düşülür.')) + '</p></div>' : '';
      return head + tabs + (me.role === 'customer' ? bannerHtml(state.summary, false) + credit : '') + ran +
        (state.error ? '<div class="notice danger"><strong>' + esc(t('Ödeme bildirimleri yüklenemedi.')) + '</strong><p>' + esc(state.error) + '</p></div>' : '') +
        '<div data-bl-totals>' + totalsStats(state.totals) + '</div>' +
        '<section class="panel"><div class="filterbar">' + chips + '</div>' + invoicesTable() + '</section>';
    }

    function bindList() {
      on('[data-bl-refresh]', function () { loadList(); loadSummary(); });
      on('[data-bl-new]', openCreate);
      on('[data-bl-run]', function (e) {
        var b = e.currentTarget; b.disabled = true;
        api('/billing/run', 'POST').then(function (r) { state.ran = r; tell(t('Ödeme kontrolü tamamlandı.')); paint(); })
          .catch(function (err) { tell(err.message, true); b.disabled = false; });
      });
      root.querySelectorAll('[data-bl-tab]').forEach(function (b) {
        b.onclick = function () { state.tab = b.dataset.tabKey; paint(); if (admin && state.tab === 'settings' && !state.settings) loadSettings(); };
      });
      root.querySelectorAll('[data-bl-filter]').forEach(function (b) {
        b.onclick = function () {
          state.status = b.dataset.blFilter;
          root.querySelectorAll('[data-bl-filter]').forEach(function (x) { x.classList.toggle('active', x === b); });
          window.KatmanTable.reload('invoices', true);
        };
      });
      root.querySelectorAll('[data-bl-row]').forEach(function (row) { row.onclick = function () { loadDetail(row.dataset.blRow); }; });
      if (admin && state.tab === 'settings') bindSettings();
      var X = window.KatmanBillingExtra;
      if (X) {
        var rep = root.querySelector('[data-bl-report]'); if (rep) X.mountReport(rep, me);
        var rs = root.querySelector('[data-bl-reseller]'); if (rs) X.mountResellerSettings(rs, me.id, me, loadSeller);
        var sw = root.querySelector('[data-bl-reseller-switches]'); if (sw) X.mountResellerSwitches(sw, me);
      }
    }
    function loadSeller() {
      if (!reseller) return Promise.resolve();
      return api('/billing/resellers/' + encodeURIComponent(me.id) + '/settings').then(function (d) {
        var on = !!(d.settings && d.settings.enabled);
        if (on !== state.sellerOn) { state.sellerOn = on; if (state.tab !== 'settings') paint(); }
      }).catch(function () {});
    }

    /* -------------------------------------------------------- detail */
    function partyHtml(title, p, extra) {
      p = p || {};
      var name = p.company || p.company_name || p.contact_name || p.username || '—';
      var lines = [p.company ? p.contact_name : '', p.company_address, p.tax_office ? t('Vergi dairesi: {ad}', { ad: p.tax_office }) : '', p.tax_number ? t('Vergi no: {no}', { no: p.tax_number }) : '', p.email, p.phone, extra]
        .filter(Boolean).map(function (v) { return esc(v); }).join('<br>');
      return '<div class="bl-party"><small>' + esc(title) + '</small><strong>' + esc(name) + '</strong><p>' + lines + '</p></div>';
    }

    function detailHtml() {
      var crumbs = '<nav class="crumbs"><a href="#billing" data-bl-back>' + esc(me.role === 'customer' ? t('Ödemelerim') : t('Ödemeler')) + '</a> ›</nav>';
      if (state.detailError) return crumbs + uiPageHead(t('ÖDEME BİLDİRİMİ'), t('Ödeme bildirimi'), '', '') + '<div class="notice danger"><strong>' + esc(t('Ödeme bildirimi yüklenemedi.')) + '</strong><p>' + esc(state.detailError) + '</p></div>';
      var inv = state.detail;
      if (!inv) return crumbs + uiPageHead(t('ÖDEME BİLDİRİMİ'), t('Ödeme bildirimi'), t('Yükleniyor…'), '') + '<section class="panel">' + uiSkeleton(5, 4) + '</section>';
      var actions = '';
      var canBill = canBillInv(inv);
      if (canBill) {
        if (inv.status === 'unpaid') actions += '<button type="button" class="primary" data-bl-act="pay">' + esc(t('Ödeme kaydet')) + '</button><button type="button" class="quiet" data-bl-act="due">' + esc(t('Vade değiştir')) + '</button>' + (num(inv.paid_amount) === 0 ? '<button type="button" class="quiet" data-bl-act="cancel">' + esc(t('İptal et')) + '</button>' : '');
        if (inv.status === 'draft') actions += '<button type="button" class="primary" data-bl-act="issue">' + esc(t('Bildirimi kesinleştir')) + '</button><button type="button" class="quiet" data-bl-act="delete">' + esc(t('Taslağı sil')) + '</button>';
      }
      if (inv.status !== 'draft') actions += printLink(inv);
      var lines = (inv.lines || []).map(function (l) {
        return '<tr><td>' + esc(l.description) + '</td><td class="bl-num">' + esc(l.quantity) + '</td><td class="bl-num">' + esc(money(l.unit_price, inv.currency)) + '</td><td class="bl-num">' + esc(money(l.amount, inv.currency)) + '</td></tr>';
      }).join('');
      var taxLabel = (inv.tax_name || t('Vergi')) + (inv.tax_name && inv.tax_name.indexOf('%') >= 0 ? '' : ' (%' + num(inv.tax_rate) + ')');
      var totals = '<table class="bl-totals"><tbody>' +
        '<tr><th>' + esc(t('Ara toplam')) + '</th><td>' + esc(money(inv.subtotal, inv.currency)) + '</td></tr>' +
        '<tr><th>' + esc(taxLabel) + '</th><td>' + esc(money(inv.tax_amount, inv.currency)) + '</td></tr>' +
        '<tr class="bl-grand"><th>' + esc(t('Genel toplam')) + '</th><td>' + esc(money(inv.total, inv.currency)) + '</td></tr>' +
        (num(inv.credit_applied) > 0 ? '<tr><th>' + esc(t('Bakiyeden düşülen')) + '</th><td>' + esc(money(inv.credit_applied, inv.currency)) + '</td></tr>' : '') +
        '<tr><th>' + esc(t('Ödenen')) + '</th><td>' + esc(money(inv.paid_amount, inv.currency)) + '</td></tr>' +
        '<tr><th>' + esc(t('Kalan')) + '</th><td>' + esc(money(inv.balance, inv.currency)) + '</td></tr></tbody></table>';
      var payments = (inv.payments || []).length ? '<div class="tablewrap"><table><thead><tr><th>' + esc(t('Tarih')) + '</th><th>' + esc(t('Yöntem')) + '</th><th>' + esc(t('Referans')) + '</th><th>' + esc(t('Not')) + '</th><th class="bl-num">' + esc(t('Tutar')) + '</th>' + (canBill ? '<th class="cu-menu-cell"><span class="sr-only">' + esc(t('İşlemler')) + '</span></th>' : '') + '</tr></thead><tbody>' +
        inv.payments.map(function (p) {
          return '<tr><td>' + esc(day(p.paid_at)) + '</td><td>' + esc(p.method_label) + '</td><td>' + esc(p.reference || '—') + '</td><td>' + esc(p.note || '') + (p.recorded_by ? '<br><small class="muted">' + esc(t('Kaydeden: {ad}', { ad: p.recorded_by })) + '</small>' : '') + '</td><td class="bl-num">' + esc(money(p.amount, p.currency)) + (num(p.credited) > 0 ? '<br><small class="muted">' + esc(t('{tutar} bakiyeye aktarıldı', { tutar: money(p.credited, p.currency) })) + '</small>' : '') + '</td>' +
            (canBill && inv.status !== 'cancelled' ? '<td class="cu-menu-cell"><button type="button" class="linkish" data-bl-paydel="' + esc(p.id) + '">' + esc(t('Sil')) + '</button></td>' : (canBill ? '<td></td>' : '')) + '</tr>';
        }).join('') + '</tbody></table></div>' : uiEmpty(t('Ödeme yok'), t('Bu bildirime henüz ödeme kaydedilmedi.'), '');
      var seller = inv.seller || {};
      var payInfo = inv.status === 'unpaid' && seller.payment_info ? '<section class="panel"><h2>' + esc(t('Ödeme bilgileri')) + '</h2><div class="bl-payinfo"><p>' + multiline(seller.payment_info) + '</p></div><p class="muted">' + esc(t('Açıklamaya bildirim numarasını ({no}) yazın.', { no: inv.number || '' })) + '</p></section>' : '';
      var facts = '<div class="detail-grid">' +
        '<div class="detail-item"><small>' + esc(t('Düzenleme')) + '</small><strong>' + esc(day(inv.issued_at)) + '</strong></div>' +
        '<div class="detail-item"><small>' + esc(t('Son ödeme')) + '</small><strong>' + esc(day(inv.due_at)) + '</strong></div>' +
        (inv.period_start ? '<div class="detail-item"><small>' + esc(t('Dönem')) + '</small><strong>' + esc(day(inv.period_start) + ' – ' + day(inv.period_end)) + '</strong></div>' : '') +
        '<div class="detail-item"><small>' + esc(t('Abonelik')) + '</small><strong>' + esc(inv.primary_hostname || '—') + '</strong></div>' +
        (inv.paid_at ? '<div class="detail-item"><small>' + esc(t('Ödendi')) + '</small><strong>' + esc(day(inv.paid_at)) + '</strong></div>' : '') +
        (inv.warned_at ? '<div class="detail-item"><small>' + esc(t('Gecikme uyarısı')) + '</small><strong>' + esc(day(inv.warned_at)) + '</strong></div>' : '') +
        '</div>';
      return crumbs + '<div class="pagehead cu-head"><div><h1>' + esc(inv.number || t('Taslak bildirim')) + ' ' + statePill(inv) + '</h1><p class="muted">' +
        esc((inv.customer_username ? inv.customer_username + ' · ' : '') + money(inv.total, inv.currency)) + '</p></div><div class="page-actions">' + actions + '</div></div>' +
        '<section class="panel"><div class="bl-parties">' + partyHtml(t('Düzenleyen'), seller) + partyHtml(t('Müşteri'), inv.buyer, inv.primary_hostname) + '</div>' + facts + '</section>' +
        '<section class="panel"><h2>' + esc(t('Kalemler')) + '</h2><div class="tablewrap"><table class="bl-lines"><thead><tr><th>' + esc(t('Açıklama')) + '</th><th class="bl-num">' + esc(t('Miktar')) + '</th><th class="bl-num">' + esc(t('Birim fiyat')) + '</th><th class="bl-num">' + esc(t('Tutar')) + '</th></tr></thead><tbody>' + lines + '</tbody></table></div>' + totals +
        (inv.notes ? '<p class="muted bl-notes">' + multiline(inv.notes) + '</p>' : '') + '</section>' +
        payInfo + '<section class="panel"><h2>' + esc(t('Ödemeler')) + '</h2>' + payments + '</section>' +
        (window.KatmanBillingExtra ? window.KatmanBillingExtra.refundsHtml(inv, canBill) : '');
    }

    function bindDetail() {
      on('[data-bl-back]', function (e) { if (e) e.preventDefault(); back(); });
      var inv = state.detail; if (!inv) return;
      var reload = function () { loadDetail(inv.id); };
      if (window.KatmanBillingExtra) window.KatmanBillingExtra.bindRefunds(root, inv, reload);
      root.querySelectorAll('[data-bl-act]').forEach(function (b) {
        b.onclick = function () {
          var a = b.dataset.blAct;
          if (a === 'pay') openPayment(inv, reload);
          else if (a === 'due') openDueDate(inv, reload);
          else if (a === 'cancel') cancelInvoice(inv, reload);
          else if (a === 'print') window.open('/billing/invoices/' + encodeURIComponent(inv.id) + '/print', '_blank', 'noopener');
          else if (a === 'pdf') downloadPdf(inv, b);
          else if (a === 'issue') api('/billing/invoices/' + encodeURIComponent(inv.id) + '/issue', 'POST').then(function () { tell(t('Ödeme bildirimi oluşturuldu.')); reload(); }).catch(function (e) { tell(e.message, true); });
          else if (a === 'delete') {
            ask({ body: t('Taslak bildirim silinsin mi?'), danger: true }).then(function (ok) {
              if (!ok) return;
              api('/billing/invoices/' + encodeURIComponent(inv.id), 'DELETE').then(function () { tell(t('Taslak silindi.')); back(); }).catch(function (e) { tell(e.message, true); });
            });
          }
        };
      });
      root.querySelectorAll('[data-bl-paydel]').forEach(function (b) {
        b.onclick = function () {
          ask({ body: t('Bu ödeme kaydı silinsin mi? Yalnız yanlış girilmiş kayıtlar için kullanın; bildirim yeniden ödenmemiş duruma düşebilir.'), danger: true }).then(function (ok) {
            if (!ok) return;
            api('/billing/payments/' + encodeURIComponent(b.dataset.blPaydel), 'DELETE').then(function () { tell(t('Ödeme kaydı silindi.')); reload(); }).catch(function (e) { tell(e.message, true); });
          });
        };
      });
    }

    /* ------------------------------------------------- new invoice */
    function lineRow() {
      return '<div class="bl-line-row"><input name="desc" maxlength="300" placeholder="' + esc(t('Açıklama')) + '" aria-label="' + esc(t('Açıklama')) + '" required><input name="qty" inputmode="decimal" value="1" aria-label="' + esc(t('Miktar')) + '" maxlength="10"><input name="price" inputmode="decimal" placeholder="' + esc(t('Birim fiyat')) + '" aria-label="' + esc(t('Birim fiyat')) + '" maxlength="16"><button type="button" class="linkish" data-bl-line-del>' + esc(t('Kaldır')) + '</button></div>';
    }

    function openCreate() {
      Promise.all([api('/subscriptions?page_size=100'), api('/billing/currencies'), api('/billing/tax-rates')]).then(function (res) {
        var subs = res[0].subscriptions || [], curs = res[1].currencies || [], taxes = (res[2].tax_rates || []).filter(function (x) { return x.active; });
        var def = (taxes.filter(function (x) { return x.is_default; })[0] || {}).id;
        uiOpenModal({
          eyebrow: t('YENİ ÖDEME BİLDİRİMİ'), title: t('Manuel ödeme bildirimi'), size: 'wide',
          body: '<form data-modal-form id="bl-new"><div class="wizard-grid">' +
            uiField(t('Abonelik'), '<select name="subscription" required><option value="">' + esc(t('Abonelik seçin')) + '</option>' + subs.map(function (s) { return '<option value="' + esc(s.id) + '">' + esc((s.primary_hostname || s.id) + ' · ' + (s.owner_username || '')) + '</option>'; }).join('') + '</select>', t('Müşteri ve bayi abonelikten alınır.')) +
            uiField(t('Para birimi'), '<select name="currency">' + options(curs.map(function (c) { return [c.code, c.code + ' · ' + c.name]; }), res[1].default) + '</select>') +
            uiField(t('Vergi'), '<select name="tax">' + options(taxOptions(taxes), def) + '</select>', t('Vergi fiyatın üzerine eklenir.')) +
            uiField(t('Son ödeme tarihi'), '<input name="due_at" type="date" required value="' + esc(todayIso()) + '">') +
            '</div><fieldset class="bl-lines-edit"><legend>' + esc(t('Kalemler')) + '</legend><div data-bl-lines>' + lineRow() + '</div><button type="button" class="quiet" data-bl-line-add>' + icon('plus') + ' ' + esc(t('Kalem ekle')) + '</button></fieldset>' +
            uiField(t('Not'), '<textarea name="notes" maxlength="1000" rows="2"></textarea>') +
            '<label class="check-field"><input type="checkbox" name="draft"> ' + esc(t('Taslak olarak kaydet (numara verilmez, müşteri görmez)')) + '</label>' +
            '<p class="form-error" role="alert" hidden></p></form>',
          footer: '<button type="button" class="quiet" data-modal-action="cancel">' + esc(t('Vazgeç')) + '</button><button type="submit" form="bl-new" class="primary">' + esc(t('Bildirimi oluştur')) + '</button>',
          onAction: function (a) { if (a === 'cancel') uiCloseModal(); },
          onSubmit: function (form, host) {
            var lines = [], bad = '';
            host.querySelectorAll('.bl-line-row').forEach(function (r) {
              var d = r.querySelector('[name="desc"]').value.trim(), q = amountValue(r.querySelector('[name="qty"]').value), p = amountValue(r.querySelector('[name="price"]').value);
              if (!d && !p) return;
              if (!d || !validAmount(q) || num(q) <= 0 || !validAmount(p)) bad = t('Her kalemde açıklama, pozitif miktar ve geçerli birim fiyat olmalı.');
              lines.push({ description: d, quantity: q, unit_price: p });
            });
            if (bad || !lines.length) { uiFormError(host, bad || t('En az bir kalem girin.')); return; }
            if (!form.elements.subscription.value) { uiFormError(host, t('Abonelik seçin.')); return; }
            var btn = host.querySelector('button[type="submit"]'); if (btn) btn.disabled = true;
            api('/billing/invoices', 'POST', {
              subscription_id: form.elements.subscription.value, currency: form.elements.currency.value,
              tax_rate_id: form.elements.tax.value ? Number(form.elements.tax.value) : null, due_at: form.elements.due_at.value,
              lines: lines, notes: form.elements.notes.value.trim(), issue: !form.elements.draft.checked
            }).then(function (inv) { uiCloseModal(); tell(inv.number ? t('{fatura} oluşturuldu.', { fatura: inv.number }) : t('Taslak kaydedildi.')); loadDetail(inv.id); })
              .catch(function (e) { uiFormError(host, e.message); if (btn) btn.disabled = false; });
          }
        });
        var modal = document.querySelector('#modal-root');
        var box = modal && modal.querySelector('[data-bl-lines]');
        var bindDel = function () { box.querySelectorAll('[data-bl-line-del]').forEach(function (b) { b.onclick = function () { if (box.children.length > 1) b.parentNode.remove(); }; }); };
        if (box) {
          bindDel();
          modal.querySelector('[data-bl-line-add]').onclick = function () { if (box.children.length < 50) { box.insertAdjacentHTML('beforeend', lineRow()); bindDel(); } };
        }
      }).catch(function (e) { tell(e.message, true); });
    }

    /* ------------------------------------------------------ settings */
    function settingsHtml() {
      if (state.settingsError) return '<div class="notice danger"><strong>' + esc(t('Ayarlar yüklenemedi.')) + '</strong><p>' + esc(state.settingsError) + '</p></div>';
      var d = state.settings;
      if (!d) return '<section class="panel">' + uiSkeleton(6, 2) + '</section>';
      var s = d.settings, curs = d.currencies || [], taxes = d.tax_rates || [];
      var text = function (name, label, max, hint) { return uiField(label, '<input name="' + esc(name) + '" maxlength="' + max + '" value="' + esc(s[name] || '') + '">', hint || ''); };
      var dayField = function (name, label, min, max, hint) { return uiField(label, '<input name="' + esc(name) + '" type="number" min="' + min + '" max="' + max + '" required value="' + esc(String(s[name])) + '">', hint); };
      var company = '<section class="panel"><h2>' + esc(t('Firma ve ödeme bilgileri')) + '</h2><form id="bl-settings" class="bl-settings"><div class="wizard-grid">' +
        text('company_name', t('Firma adı'), 160) + text('tax_office', t('Vergi dairesi'), 80) + text('tax_number', t('Vergi numarası'), 40) +
        uiField(t('Bildirim numarası öneki'), '<input name="invoice_prefix" maxlength="8" pattern="[A-Z0-9]{1,8}" required value="' + esc(s.invoice_prefix) + '">', t('Örnek: {ornek}', { ornek: s.invoice_prefix + '-2026-000001' })) +
        '</div>' + uiField(t('Adres'), '<textarea name="company_address" maxlength="500" rows="2">' + esc(s.company_address) + '</textarea>') +
        uiField(t('Ödeme bilgileri (IBAN, banka)'), '<textarea name="payment_info" maxlength="1000" rows="3">' + esc(s.payment_info) + '</textarea>', t('Ödeme bildiriminde ve müşterinin ödenmemiş ödeme bandında gösterilir.')) +
        uiField(t('Bildirim alt notu'), '<textarea name="invoice_note" maxlength="500" rows="2">' + esc(s.invoice_note) + '</textarea>') +
        '<h3 class="bl-h3">' + esc(t('Zamanlama ve varsayılanlar')) + '</h3><div class="wizard-grid">' +
        dayField('issue_days_before', t('Bildirim kaç gün önce oluşturulsun'), 0, 60, t('Dönem başlangıcından önce.')) +
        dayField('warn_days', t('Gecikme uyarısı (gün)'), 0, 60, t('Son ödeme tarihinden sonra; panelde uyarı.')) +
        dayField('suspend_days', t('Otomatik askıya alma (gün)'), 1, 120, t('Son ödeme tarihinden sonra.')) +
        dayField('long_suspension_days', t('Uzun askı uyarısı (gün)'), 0, 365, t('Ödenmediği için bu kadar gündür askıdaki abonelik için yöneticiye uyarı; 0 = kapalı. Hiçbir şey otomatik silinmez.')) +
        uiField(t('Varsayılan para birimi'), '<select name="default_currency">' + options(curs.filter(function (c) { return c.enabled; }).map(function (c) { return [c.code, c.code + ' · ' + c.name]; }), s.default_currency) + '</select>') +
        uiField(t('Varsayılan vergi'), '<select name="default_tax_rate_id">' + options(taxOptions(taxes.filter(function (x) { return x.active; })), s.default_tax_rate_id) + '</select>') +
        '</div><p class="form-error" role="alert" hidden></p><button type="submit" class="primary">' + esc(t('Ayarları kaydet')) + '</button></form></section>';
      var curRows = curs.map(function (c) {
        return '<tr><td><strong>' + esc(c.code) + '</strong></td><td>' + esc(c.name) + '</td><td>' + esc(c.symbol) + '</td><td>' + uiPill(c.enabled ? t('Açık') : t('Kapalı'), c.enabled ? 'ok' : '') + (c.code === s.default_currency ? ' ' + uiPill(t('Varsayılan'), '') : '') + '</td>' +
          '<td>' + (c.code === s.default_currency ? '' : '<button type="button" class="quiet" data-bl-cur="' + esc(c.code) + '" data-on="' + (c.enabled ? '1' : '0') + '">' + esc(c.enabled ? t('Kapat') : t('Aç')) + '</button>') + '</td></tr>';
      }).join('');
      var currencies = '<section class="panel"><h2>' + esc(t('Para birimleri')) + '</h2><p class="muted">' + esc(t('Kur çevrimi yoktur: her plan için açık para birimlerinde ayrı fiyat girilir.')) + '</p><div class="tablewrap"><table><thead><tr><th>' + esc(t('Kod')) + '</th><th>' + esc(t('Ad')) + '</th><th>' + esc(t('Simge')) + '</th><th>' + esc(t('Durum')) + '</th><th></th></tr></thead><tbody>' + curRows + '</tbody></table></div>' +
        '<form id="bl-cur-new" class="bl-inline-form"><input name="code" maxlength="3" pattern="[A-Z]{3}" placeholder="' + esc(t('Kod (GBP)')) + '" aria-label="' + esc(t('Para birimi kodu')) + '" required><input name="name" maxlength="40" placeholder="' + esc(t('Ad')) + '" aria-label="' + esc(t('Para birimi adı')) + '" required><input name="symbol" maxlength="4" placeholder="' + esc(t('Simge')) + '" aria-label="' + esc(t('Simge')) + '"><button type="submit" class="quiet">' + icon('plus') + ' ' + esc(t('Para birimi ekle')) + '</button></form></section>';
      var taxRows = taxes.map(function (x) {
        return '<tr><td><strong>' + esc(x.name) + '</strong></td><td>%' + esc(String(num(x.rate))) + '</td><td>' + (x.is_default ? uiPill(t('Varsayılan'), 'ok') : '') + (x.active ? '' : ' ' + uiPill(t('Pasif'), 'warn')) + '</td>' +
          '<td class="cu-menu-cell">' + (x.is_default ? '' : window.KatmanMenu.trigger(t('{ad} işlemleri', { ad: x.name }), ' data-bl-tax="' + esc(String(x.id)) + '"')) + '</td></tr>';
      }).join('');
      var taxesHtml = '<section class="panel"><h2>' + esc(t('Vergi oranları')) + '</h2><p class="muted">' + esc(t('Vergi fiyatın üzerine eklenir ve bildirimde ayrı satırda gösterilir. Yurt dışı müşteriler için %0 oranı kullanılabilir. Oluşturulmuş bildirimler kendi oranını saklar.')) + '</p><div class="tablewrap"><table><thead><tr><th>' + esc(t('Ad')) + '</th><th>' + esc(t('Oran')) + '</th><th>' + esc(t('Durum')) + '</th><th class="cu-menu-cell"><span class="sr-only">' + esc(t('İşlemler')) + '</span></th></tr></thead><tbody>' + taxRows + '</tbody></table></div>' +
        '<form id="bl-tax-new" class="bl-inline-form"><input name="name" maxlength="60" placeholder="' + esc(t('Ad (KDV %10)')) + '" aria-label="' + esc(t('Vergi adı')) + '" required><input name="rate" inputmode="decimal" maxlength="6" placeholder="' + esc(t('Oran (%)')) + '" aria-label="' + esc(t('Oran')) + '" required><button type="submit" class="quiet">' + icon('plus') + ' ' + esc(t('Oran ekle')) + '</button></form></section>';
      return company + currencies + taxesHtml + '<div data-bl-reseller-switches></div>';
    }

    function bindSettings() {
      var form = root.querySelector('#bl-settings');
      if (form) form.onsubmit = function (e) {
        e.preventDefault();
        var f = form.elements, body = {};
        ['company_name', 'company_address', 'tax_office', 'tax_number', 'payment_info', 'invoice_note'].forEach(function (k) { body[k] = f[k].value.trim(); });
        body.invoice_prefix = f.invoice_prefix.value.trim().toUpperCase();
        ['issue_days_before', 'warn_days', 'suspend_days', 'long_suspension_days'].forEach(function (k) { body[k] = parseInt(f[k].value, 10); });
        body.default_currency = f.default_currency.value;
        body.default_tax_rate_id = f.default_tax_rate_id.value ? Number(f.default_tax_rate_id.value) : null;
        var err = form.querySelector('.form-error');
        if (body.warn_days > body.suspend_days) { err.textContent = t('Uyarı günü askıya alma gününden büyük olamaz.'); err.hidden = false; return; }
        api('/billing/settings', 'PUT', body).then(function () { err.hidden = true; tell(t('Ödeme ayarları kaydedildi.')); loadSettings(); })
          .catch(function (x) { err.textContent = x.message; err.hidden = false; });
      };
      root.querySelectorAll('[data-bl-cur]').forEach(function (b) {
        b.onclick = function () {
          api('/billing/currencies/' + encodeURIComponent(b.dataset.blCur), 'PATCH', { enabled: b.dataset.on !== '1' })
            .then(function () { tell(t('Para birimi güncellendi.')); loadSettings(); }).catch(function (e) { tell(e.message, true); });
        };
      });
      var cur = root.querySelector('#bl-cur-new');
      if (cur) cur.onsubmit = function (e) {
        e.preventDefault();
        api('/billing/currencies', 'POST', { code: cur.elements.code.value.trim().toUpperCase(), name: cur.elements.name.value.trim(), symbol: cur.elements.symbol.value.trim(), enabled: true })
          .then(function () { tell(t('Para birimi eklendi.')); loadSettings(); }).catch(function (x) { tell(x.message, true); });
      };
      var tax = root.querySelector('#bl-tax-new');
      if (tax) tax.onsubmit = function (e) {
        e.preventDefault();
        var rate = amountValue(tax.elements.rate.value);
        if (!validAmount(rate) || num(rate) > 100) { tell(t('Oran 0 ile 100 arasında olmalı.'), true); return; }
        api('/billing/tax-rates', 'POST', { name: tax.elements.name.value.trim(), rate: rate })
          .then(function () { tell(t('Vergi oranı eklendi.')); loadSettings(); }).catch(function (x) { tell(x.message, true); });
      };
      window.KatmanMenu.bind(root, '[data-bl-tax]', function (btn) {
        var id = Number(btn.dataset.blTax);
        var tax = ((state.settings || {}).tax_rates || []).filter(function (x) { return x.id === id; })[0];
        if (!tax) return [];
        var patch = function (body, msg) { api('/billing/tax-rates/' + id, 'PATCH', body).then(function () { tell(msg); loadSettings(); }).catch(function (e) { tell(e.message, true); }); };
        return [
          tax.active ? { label: t('Varsayılan yap'), onSelect: function () { patch({ is_default: true }, t('Varsayılan vergi oranı değişti.')); } } : null,
          { label: tax.active ? t('Pasifleştir') : t('Etkinleştir'), onSelect: function () { patch({ active: !tax.active }, t('Vergi oranı güncellendi.')); } },
          { separator: true },
          { label: t('Sil'), danger: true, onSelect: function () {
            ask({ body: t('{ad} silinsin mi? Oluşturulmuş bildirimler etkilenmez.', { ad: tax.name }), danger: true }).then(function (ok) {
              if (!ok) return;
              api('/billing/tax-rates/' + id, 'DELETE').then(function () { tell(t('Vergi oranı silindi.')); loadSettings(); }).catch(function (e) { tell(e.message, true); });
            });
          } }
        ];
      });
    }

    /* ---------------------------------------------------------- paint */
    function on(sel, fn) { var el = root && root.querySelector(sel); if (el) el.onclick = fn; }

    function paint() {
      if (!root || state.destroyed) return;
      if (state.detailId) { root.innerHTML = detailHtml(); bindDetail(); }
      else { root.innerHTML = listHtml(); bindList(); }
    }

    return {
      render: function (element) {
        root = element;
        var open = window.KatmanBillingOpen; window.KatmanBillingOpen = null;
        if (open) loadDetail(open); else { paint(); loadSummary(); }
        loadSeller();
        return { destroy: function () { state.destroyed = true; if (window.KatmanMenu) window.KatmanMenu.close(); } };
      }
    };
  }

  /* ------------------------------------- subscription "Faturalama" tab */
  var subCache = {};

  function subTabHtml(d, me, lists) {
    var admin = !!d.can_bill;  /* superadmin, or the reseller that bills this subscription */
    var kv = function (k, v) { return '<div class="sub-acc-kv"><span>' + esc(k) + '</span><span>' + v + '</span></div>'; };
    var priceTxt = d.price ? esc(money(d.price, d.currency)) + ' <small class="muted">(' + esc(d.price_source === 'override' ? t('özel fiyat') : t('plan fiyatı')) + ')</small>' : '<span class="form-error-inline">' + esc(t('Fiyat yok')) + '</span>';
    var notice = '';
    if (d.status === 'suspended' && d.suspend_source === 'billing') notice = '<div class="notice danger"><strong>' + esc(t('Ödenmemiş ödeme nedeniyle askıda.')) + '</strong><p>' + esc(d.suspend_reason || '') + ' ' + esc(t('Ödeme tamamlandığında abonelik kendiliğinden yeniden açılır.')) + '</p></div>';
    else if (!d.billing_enabled) notice = '<div class="notice"><strong>' + esc(t('Ödeme takibi kapalı.')) + '</strong><p>' + esc(t('Bu abonelik için otomatik ödeme bildirimi oluşturulmaz, uyarı ve askıya alma uygulanmaz.')) + (admin ? ' ' + esc(t('Açmak için ilk vade tarihini girip kaydedin.')) : '') + '</p></div>';
    else if (!d.price) notice = '<div class="notice warn"><strong>' + esc(t('Fiyat tanımlı değil.')) + '</strong><p>' + esc(t('{plan} planı için {birim} / {donem} fiyat yok; otomatik ödeme bildirimi oluşturulmaz. Servis Planları’ndan fiyat girin veya özel fiyat tanımlayın.', { plan: d.plan_name || d.plan_key, birim: d.currency, donem: periodLabel(d.period).toLowerCase() })) + '</p></div>';
    var info = '<div class="sub-acc-cols"><div>' +
      kv(t('Durum'), uiPill(d.billing_enabled ? t('Ödeme takibi açık') : t('Kapalı'), d.billing_enabled ? 'ok' : '')) +
      kv(t('Para birimi / dönem'), esc(d.currency + ' · ' + periodLabel(d.period))) +
      kv(t('Fiyat'), priceTxt) +
      kv(d.tax_name || t('Vergi'), esc(d.tax_amount !== null ? money(d.tax_amount, d.currency) : '—')) +
      kv(t('Dönem toplamı'), '<strong>' + esc(d.total !== null ? money(d.total, d.currency) : '—') + '</strong>') +
      '</div><div>' +
      kv(t('İlk vade'), esc(day(d.first_due_date))) +
      kv(t('Ödendiği tarih'), esc(day(d.paid_until))) +
      kv(t('Sonraki dönem'), esc(d.next_period_start ? day(d.next_period_start) + ' – ' + day(d.next_period_end) : '—')) +
      kv(t('Sonraki bildirim'), esc(d.billing_enabled ? day(d.next_invoice_date) : '—')) +
      kv(t('Kurallar'), esc(t('bildirim {fatura} gün önce · uyarı +{uyari} gün · askı +{aski} gün', { fatura: d.settings.issue_days_before, uyari: d.settings.warn_days, aski: d.settings.suspend_days }))) +
      '</div></div>';
    var form = '';
    if (admin && lists) {
      var curs = lists.currencies.map(function (c) { return [c.code, c.code + ' · ' + c.name]; });
      var taxes = [['', t('Varsayılan')]].concat(taxOptions(lists.taxes.filter(function (x) { return x.active; })));
      form = '<form class="bl-sub-form" data-bl-sub-form><h3 class="bl-h3">' + esc(t('Ödeme takibi ayarı')) + '</h3><div class="wizard-grid">' +
        '<label class="check-field"><input type="checkbox" name="enabled"' + (d.billing_enabled ? ' checked' : '') + '> ' + esc(t('Ödeme takibi açık (otomatik bildirim, uyarı ve askıya alma)')) + '</label>' +
        uiField(t('İlk vade tarihi'), '<input type="date" name="first_due" value="' + esc(d.first_due_date || '') + '">', t('İlk dönemin başlangıcı; bu tarihe kadar hizmet ödenmiş sayılır.')) +
        uiField(t('Para birimi'), '<select name="currency">' + options(curs, d.currency) + '</select>') +
        uiField(t('Dönem'), '<select name="period">' + options(labelled(PERIODS), d.period) + '</select>') +
        uiField(t('Özel fiyat ({birim}, KDV hariç)', { birim: d.currency }), '<input name="price" inputmode="decimal" maxlength="16" value="' + esc(d.price_override || '') + '" placeholder="' + esc(d.plan_price ? t('Plan fiyatı: {fiyat}', { fiyat: d.plan_price }) : t('Plan fiyatı yok')) + '">', t('Boş bırakılırsa plan fiyatı uygulanır.')) +
        uiField(t('Vergi'), '<select name="tax">' + options(taxes, d.tax_rate_id === null ? '' : d.tax_rate_id) + '</select>') +
        '</div><p class="form-error" role="alert" hidden></p><div class="bl-sub-actions"><button type="submit" class="primary">' + esc(t('Kaydet')) + '</button><button type="button" class="quiet" data-bl-sub-issue' + (d.billing_enabled ? '' : ' disabled') + '>' + esc(t('Sonraki dönem bildirimini şimdi oluştur')) + '</button><button type="button" class="quiet" data-bl-sub-open>' + esc(t('Ödemeler sayfası')) + '</button></div></form>';
    }
    var rows = (d.invoices || []).map(function (inv) {
      return '<tr class="row-link" data-bl-sub-inv="' + esc(inv.id) + '"><td><strong>' + esc(inv.number || t('Taslak')) + '</strong></td><td>' + esc(inv.period_start ? day(inv.period_start) + ' – ' + day(inv.period_end) : day(inv.issued_at)) + '</td><td>' + esc(day(inv.due_at)) + '</td><td class="bl-num">' + esc(money(inv.total, inv.currency)) + '</td><td>' + statePill(inv) + '</td></tr>';
    }).join('');
    var table = '<h3 class="bl-h3">' + esc(t('Ödeme bildirimleri')) + '</h3>' + (rows ? '<div class="tablewrap"><table><thead><tr><th>' + esc(t('Ödeme bildirimi')) + '</th><th>' + esc(t('Dönem / tarih')) + '</th><th>' + esc(t('Son ödeme')) + '</th><th class="bl-num">' + esc(t('Tutar')) + '</th><th>' + esc(t('Durum')) + '</th></tr></thead><tbody>' + rows + '</tbody></table></div>' : uiEmpty(t('Ödeme bildirimi yok'), t('Bu abonelik için henüz ödeme bildirimi oluşturulmadı.'), ''));
    var credit = d.customer_id ? '<div data-bl-sub-credit></div>' : '';
    return notice + info + form + table + credit;
  }

  function mountSubscription(host, subId, me) {
    if (!host || !subId) return;
    var admin = me && (me.role === 'superadmin' || me.role === 'reseller');  /* lists for the edit form */
    var cached = subCache[subId];
    if (cached) { host.innerHTML = subTabHtml(cached.data, me, cached.lists); bindSub(host, subId, me, cached.lists); }
    if (cached && Date.now() - cached.at < 15000) return;
    var reqs = [api('/billing/subscriptions/' + encodeURIComponent(subId))];
    if (admin) reqs.push(api('/billing/currencies'), api('/billing/tax-rates'));
    Promise.all(reqs).then(function (res) {
      var lists = admin ? { currencies: res[1].currencies || [], taxes: res[2].tax_rates || [] } : null;
      subCache[subId] = { data: res[0], lists: lists, at: Date.now() };
      if (!document.contains(host)) return;
      host.innerHTML = subTabHtml(res[0], me, lists);
      bindSub(host, subId, me, lists);
    }).catch(function (e) {
      if (document.contains(host)) host.innerHTML = '<div class="notice danger"><strong>' + esc(t('Ödemeler yüklenemedi.')) + '</strong><p>' + esc(e.message) + '</p></div>';
    });
  }

  function bindSub(host, subId, me) {
    var refresh = function () { delete subCache[subId]; mountSubscription(host, subId, me); };
    var creditHost = host.querySelector('[data-bl-sub-credit]');
    var data = subCache[subId] && subCache[subId].data;
    if (creditHost && data && window.KatmanBillingExtra) window.KatmanBillingExtra.mountCredit(creditHost, data.customer_id, me);
    host.querySelectorAll('[data-bl-sub-inv]').forEach(function (r) { r.onclick = function () { window.KatmanBillingOpen = r.dataset.blSubInv; uiGo('billing'); }; });
    var open = host.querySelector('[data-bl-sub-open]'); if (open) open.onclick = function () { uiGo('billing'); };
    var issue = host.querySelector('[data-bl-sub-issue]');
    if (issue) issue.onclick = function () {
      issue.disabled = true;
      api('/billing/subscriptions/' + encodeURIComponent(subId) + '/invoice', 'POST').then(function (inv) { tell(t('{fatura} oluşturuldu.', { fatura: inv.number })); refresh(); })
        .catch(function (e) { tell(e.message, true); issue.disabled = false; });
    };
    var form = host.querySelector('[data-bl-sub-form]');
    if (form) form.onsubmit = function (e) {
      e.preventDefault();
      var f = form.elements, err = form.querySelector('.form-error');
      var price = amountValue(f.price.value);
      if (price && !validAmount(price)) { err.textContent = t('Fiyat geçerli bir tutar olmalı (en çok 2 ondalık).'); err.hidden = false; return; }
      if (f.enabled.checked && !f.first_due.value) { err.textContent = t('Ödeme takibini açmak için ilk vade tarihi girin.'); err.hidden = false; return; }
      var body = { currency: f.currency.value, period: f.period.value, price_override: price || null, tax_rate_id: f.tax.value ? Number(f.tax.value) : null, billing_enabled: f.enabled.checked };
      if (f.first_due.value) body.first_due_date = f.first_due.value;
      api('/billing/subscriptions/' + encodeURIComponent(subId), 'PATCH', body).then(function (r) {
        tell(r.resumed ? t('Kaydedildi; abonelik yeniden etkinleştirildi.') : t('Ödeme takibi ayarı kaydedildi.')); refresh();
      }).catch(function (x) { err.textContent = x.message; err.hidden = false; });
    };
  }

  window.KatmanBilling = { mountBanner: mountBanner, mountSubscription: mountSubscription, openPayment: openPayment };

  var page = {
    key: 'billing',
    label: N_('Ödemeler'),
    render: function (element, ctx) { return createView(ctx || {}).render(element); }
  };
  if (window.KatmanPages && typeof window.KatmanPages.register === 'function') {
    window.KatmanPages.register('billing', page);
  }
}());
