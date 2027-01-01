/* Codebool · Ödemeler, ek bölümler (window.KatmanBillingExtra).
 *
 * billing.js'in çağırdığı, kendi durumunu taşıyan parçalar (migration 069):
 *   mountCredit(host, customerId, me)   müşteri bakiyesi (para birimi başına) +
 *                                        hareketler; yetkiliye "Bakiye düzelt"
 *   refundsHtml(inv, canBill) / bindRefunds(root, inv, done)
 *                                        bildirim detayında iadeler + "İade kaydet"
 *   mountReport(host, me)                Rapor sekmesi: tarih aralığı, gruplama,
 *                                        tablo, "CSV indir" (fetch + blob)
 *   mountResellerSettings(host, rid, me) bayinin satıcı bilgileri, öneki,
 *                                        günleri ve plan fiyatları
 *   mountResellerSwitches(host)          süper yönetici: bayi ödeme takibi listesi
 * Veri: /billing/* (billing_api.py, billing_ledger.py). Dinamik her değer
 * esc() ile yazılır; satır içi stil ve olay özniteliği yok (CSP).
 */
(function () {
  'use strict';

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
  function iso(d) {
    var m = d.getMonth() + 1, dd = d.getDate();
    return d.getFullYear() + '-' + (m < 10 ? '0' : '') + m + '-' + (dd < 10 ? '0' : '') + dd;
  }
  function amountValue(v) { return String(v || '').trim().replace(/\s/g, '').replace(',', '.'); }
  function options(list, selected) {
    return list.map(function (o) { return '<option value="' + esc(o[0]) + '"' + (String(o[0]) === String(selected) ? ' selected' : '') + '>' + esc(o[1]) + '</option>'; }).join('');
  }
  var METHODS = [['bank_transfer', N_('Havale / EFT')], ['cash', N_('Nakit')], ['card', N_('Kredi kartı')], ['other', N_('Diğer')]];
  /* Sunucudan gelen etiketler (billing_ledger.CREDIT_LABELS, DESTINATION_LABELS,
   * billing_core.METHOD_LABELS) t() ile çevrilir; çıkarıcı bulsun diye burada. */
  var SERVER_LABELS = [N_('Fazla ödeme'), N_('İade'), N_('Bildirime uygulandı'), N_('Elle düzeltme'),
    N_('Plan farkı alacağı'), N_('Bakiyeye aktarıldı'), N_('Müşteriye iade edildi'), N_('Bakiyeden düşülen')];
  void SERVER_LABELS;
  function methodOptions(sel) { return options(METHODS.map(function (m) { return [m[0], t(m[1])]; }), sel); }
  function errBox(host, message) {
    var box = host.querySelector('.form-error');
    if (box) { box.textContent = message; box.hidden = !message; }
  }

  /* Oturum çerezli GET + blob indirme (billing.js PDF indirme ile aynı yol). */
  function download(path, fallbackName, button) {
    if (button) button.disabled = true;
    return fetch(path, { credentials: 'same-origin' }).then(function (r) {
      if (!r.ok) {
        return r.json().catch(function () { return {}; }).then(function (j) {
          throw new Error(typeof j.detail === 'string' ? j.detail : t('İndirilemedi (HTTP {kod}).', { kod: r.status }));
        });
      }
      var m = /filename="?([^";]+)"?/.exec(r.headers.get('content-disposition') || '');
      return r.blob().then(function (blob) {
        var a = document.createElement('a');
        a.href = URL.createObjectURL(blob);
        a.setAttribute('download', m ? m[1] : fallbackName);
        document.body.appendChild(a); a.click();
        setTimeout(function () { URL.revokeObjectURL(a.href); a.remove(); }, 2000);
      });
    }).catch(function (e) { tell(e.message, true); }).then(function () { if (button) button.disabled = false; });
  }

  /* ------------------------------------------------------ müşteri bakiyesi */
  function mountCredit(host, customerId, me) {
    if (!host || !customerId) return;
    host.innerHTML = '<p class="muted">' + esc(t('Bakiye yükleniyor…')) + '</p>';
    api('/billing/customers/' + encodeURIComponent(customerId) + '/credit').then(function (d) {
      if (!document.contains(host)) return;
      var pills = (d.balances || []).length ? (d.balances || []).map(function (b) { return uiPill(money(b.amount, b.currency), num(b.amount) > 0 ? 'ok' : ''); }).join(' ') : '<span class="muted">' + esc(t('Bakiye yok')) + '</span>';
      var rows = (d.entries || []).slice(0, 50).map(function (e) {
        return '<tr><td>' + esc(day(e.created_at)) + '</td><td>' + esc(t(e.kind_label)) + '</td><td class="bl-num">' + esc(money(e.amount, e.currency)) + '</td><td>' + esc(e.invoice_number || '—') + '</td><td>' + esc(e.note || '') + (e.actor ? '<br><small class="muted">' + esc(e.actor) + '</small>' : '') + '</td></tr>';
      }).join('');
      host.innerHTML = '<h3 class="bl-h3">' + esc(t('Müşteri bakiyesi')) + '</h3>' +
        '<p>' + pills + (d.can_adjust ? ' <button type="button" class="quiet" data-bx-adjust>' + esc(t('Bakiye düzelt')) + '</button>' : '') + '</p>' +
        '<p class="muted">' + esc(t('Fazla ödemeler, bakiyeye aktarılan iadeler ve plan düşürme farkları bakiyeye eklenir; yeni ödeme bildiriminde aynı para birimindeki bakiye otomatik düşülür.')) + '</p>' +
        (rows ? '<div class="tablewrap"><table><thead><tr><th>' + esc(t('Tarih')) + '</th><th>' + esc(t('Tür')) + '</th><th class="bl-num">' + esc(t('Tutar')) + '</th><th>' + esc(t('Bildirim')) + '</th><th>' + esc(t('Not')) + '</th></tr></thead><tbody>' + rows + '</tbody></table></div>' : '');
      var b = host.querySelector('[data-bx-adjust]');
      if (b) b.onclick = function () { openAdjust(customerId, (d.balances || [])[0], function () { mountCredit(host, customerId, me); }); };
    }).catch(function (e) {
      if (document.contains(host)) host.innerHTML = '<div class="notice danger"><strong>' + esc(t('Bakiye yüklenemedi.')) + '</strong><p>' + esc(e.message) + '</p></div>';
    });
  }

  function openAdjust(customerId, first, done) {
    api('/billing/currencies').then(function (cur) {
      var curs = (cur.currencies || []).map(function (c) { return [c.code, c.code + ' · ' + c.name]; });
      uiOpenModal({
        eyebrow: t('BAKİYE'), title: t('Bakiye düzelt'),
        body: '<form data-modal-form id="bx-adjust"><div class="wizard-grid">' +
          uiField(t('Para birimi'), '<select name="currency">' + options(curs, first ? first.currency : cur.default) + '</select>') +
          uiField(t('Tutar (+ ekler, − düşer)'), '<input name="amount" required inputmode="decimal" maxlength="17" placeholder="-25,00">') +
          '</div>' + uiField(t('Not (zorunlu)'), '<textarea name="note" required maxlength="500" rows="2"></textarea>') +
          '<label class="check-field"><input type="checkbox" name="payout"> ' + esc(t('Müşteriye geri ödendi (bakiyeden iade; tahsilat raporunda iade sayılır)')) + '</label>' +
          '<p class="form-error" role="alert" hidden></p></form>',
        footer: '<button type="button" class="quiet" data-modal-action="cancel">' + esc(t('Vazgeç')) + '</button><button type="submit" form="bx-adjust" class="primary">' + esc(t('Kaydet')) + '</button>',
        onAction: function (a) { if (a === 'cancel') uiCloseModal(); },
        onSubmit: function (form, host) {
          var amount = amountValue(form.elements.amount.value), note = form.elements.note.value.trim();
          if (!/^-?\d{1,12}(\.\d{1,2})?$/.test(amount) || num(amount) === 0) { uiFormError(host, t('Geçerli, sıfırdan farklı bir tutar girin (en çok 2 ondalık).')); return; }
          if (!note) { uiFormError(host, t('Not zorunlu.')); return; }
          api('/billing/customers/' + encodeURIComponent(customerId) + '/credit', 'POST', {
            currency: form.elements.currency.value, amount: amount, note: note, payout: form.elements.payout.checked
          }).then(function () { uiCloseModal(); tell(t('Bakiye güncellendi.')); if (done) done(); })
            .catch(function (e) { uiFormError(host, e.message); });
        }
      });
    }).catch(function (e) { tell(e.message, true); });
  }

  /* ------------------------------------------------------------- iadeler */
  function refundsHtml(inv, canBill) {
    var refunds = inv.refunds || [];
    var refundable = (inv.payments || []).filter(function (p) { return num(p.refundable) > 0; });
    var button = canBill && refundable.length && inv.status !== 'cancelled' && inv.status !== 'draft'
      ? '<button type="button" class="quiet" data-bx-refund>' + esc(t('İade kaydet')) + '</button>' : '';
    if (!refunds.length && !button) return '';
    var rows = refunds.map(function (r) {
      return '<tr><td>' + esc(day(r.refunded_at)) + '</td><td>' + esc(t(r.destination_label)) + '</td><td>' + esc(t(r.method_label)) + '</td><td>' + esc(r.reference || '—') + '</td><td>' + esc(r.note || '') + (r.recorded_by ? '<br><small class="muted">' + esc(t('Kaydeden: {ad}', { ad: r.recorded_by })) + '</small>' : '') + '</td><td class="bl-num">' + esc(money(r.amount, r.currency)) + '</td></tr>';
    }).join('');
    return '<section class="panel"><h2>' + esc(t('İadeler')) + '</h2>' + (button ? '<p>' + button + '</p>' : '') +
      (rows ? '<div class="tablewrap"><table><thead><tr><th>' + esc(t('Tarih')) + '</th><th>' + esc(t('Tür')) + '</th><th>' + esc(t('Yöntem')) + '</th><th>' + esc(t('Referans')) + '</th><th>' + esc(t('Not')) + '</th><th class="bl-num">' + esc(t('Tutar')) + '</th></tr></thead><tbody>' + rows + '</tbody></table></div>'
        : '<p class="muted">' + esc(t('Bu bildirimde iade yok.')) + '</p>') + '</section>';
  }

  function bindRefunds(root, inv, done) {
    var b = root && root.querySelector('[data-bx-refund]');
    if (b) b.onclick = function () { openRefund(inv, done); };
  }

  function openRefund(inv, done) {
    var pays = (inv.payments || []).filter(function (p) { return num(p.refundable) > 0; });
    if (!pays.length) return;
    var payOpts = pays.map(function (p) { return [p.id, day(p.paid_at) + ' · ' + t(p.method_label) + ' · ' + money(p.amount, p.currency) + ' · ' + t('iade edilebilir {tutar}', { tutar: money(p.refundable, p.currency) })]; });
    uiOpenModal({
      eyebrow: t('İADE'), title: t('{no} · İade kaydet', { no: inv.number || t('Ödeme bildirimi') }), size: 'wide',
      body: '<form data-modal-form id="bx-refund"><div class="wizard-grid">' +
        uiField(t('Ödeme'), '<select name="payment">' + options(payOpts, pays[0].id) + '</select>') +
        uiField(t('Tutar ({birim})', { birim: inv.currency }), '<input name="amount" required inputmode="decimal" maxlength="16" value="' + esc(pays[0].refundable) + '">') +
        uiField(t('Yöntem'), '<select name="method">' + methodOptions('bank_transfer') + '</select>') +
        uiField(t('İade tarihi'), '<input name="refunded_at" type="date" required value="' + esc(iso(new Date())) + '">') +
        uiField(t('Referans'), '<input name="reference" maxlength="120" autocomplete="off">') +
        '</div><fieldset class="bl-lines-edit"><legend>' + esc(t('İade nereye')) + '</legend>' +
        '<label class="check-field"><input type="radio" name="destination" value="balance" checked> ' + esc(t('Bakiyeye aktar (bildirim ödenmiş kalır; tutar sonraki bildirimden düşülür)')) + '</label>' +
        '<label class="check-field"><input type="radio" name="destination" value="customer"> ' + esc(t('Müşteriye iade edildi (ödenen tutar düşer; bildirim yeniden ödenmemiş olabilir)')) + '</label></fieldset>' +
        uiField(t('Not'), '<textarea name="note" maxlength="500" rows="2"></textarea>') +
        '<p class="form-error" role="alert" hidden></p></form>',
      footer: '<button type="button" class="quiet" data-modal-action="cancel">' + esc(t('Vazgeç')) + '</button><button type="submit" form="bx-refund" class="primary">' + esc(t('İadeyi kaydet')) + '</button>',
      onAction: function (a) { if (a === 'cancel') uiCloseModal(); },
      onSubmit: function (form, host) {
        var amount = amountValue(form.elements.amount.value);
        if (!/^\d{1,12}(\.\d{1,2})?$/.test(amount) || num(amount) <= 0) { uiFormError(host, t('Geçerli bir tutar girin (en çok 2 ondalık).')); return; }
        var dest = form.querySelector('input[name="destination"]:checked');
        api('/billing/payments/' + encodeURIComponent(form.elements.payment.value) + '/refunds', 'POST', {
          amount: amount, destination: dest ? dest.value : 'balance', method: form.elements.method.value,
          refunded_at: form.elements.refunded_at.value, reference: form.elements.reference.value.trim(), note: form.elements.note.value.trim()
        }).then(function (r) {
          uiCloseModal();
          tell(r.unpaid_again ? t('İade kaydedildi; bildirim yeniden ödenmemiş duruma düştü.') : t('İade kaydedildi.'));
          if (done) done(r);
        }).catch(function (e) { uiFormError(host, e.message); });
      }
    });
  }

  /* --------------------------------------------------------------- rapor */
  var reportState = { from: '', to: '', group: 'month', currency: '', data: null, error: '' };

  function reportQuery() {
    return '?from=' + encodeURIComponent(reportState.from) + '&to=' + encodeURIComponent(reportState.to);
  }

  function reportTable(d) {
    if (!d) return '<section class="panel">' + uiSkeleton(4, 6) + '</section>';
    if (!d.rows.length) return uiEmpty(t('Kayıt yok'), t('Bu aralıkta ödeme bildirimi veya ödeme yok.'), '');
    var line = function (r, strong) {
      var cell = function (v) { return '<td class="bl-num">' + (strong ? '<strong>' : '') + esc(money(v, r.currency)) + (strong ? '</strong>' : '') + '</td>'; };
      return '<tr><td>' + esc(strong ? t('Toplam') : r.period) + '</td><td>' + esc(r.currency) + '</td>' + cell(r.issued) + '<td class="bl-num">' + esc(String(r.count)) + '</td>' + cell(r.collected) + cell(r.refunded) + cell(r.outstanding) + '<td class="bl-num">' + esc(String(r.overdue_count)) + '</td></tr>';
    };
    return '<div class="tablewrap"><table class="bl-table"><thead><tr><th>' + esc(t('Dönem')) + '</th><th>' + esc(t('Para birimi')) + '</th><th class="bl-num">' + esc(t('Oluşturulan')) + '</th><th class="bl-num">' + esc(t('Bildirim')) + '</th><th class="bl-num">' + esc(t('Tahsil edilen')) + '</th><th class="bl-num">' + esc(t('İade')) + '</th><th class="bl-num">' + esc(t('Açık')) + '</th><th class="bl-num">' + esc(t('Gecikmiş')) + '</th></tr></thead><tbody>' +
      d.rows.map(function (r) { return line(r, false); }).join('') + '</tbody><tfoot>' + d.totals.map(function (r) { return line(r, true); }).join('') + '</tfoot></table></div>';
  }

  function mountReport(host, me) {
    if (!host) return;
    if (!reportState.from) {
      var now = new Date();
      reportState.from = now.getFullYear() + '-01-01'; reportState.to = iso(now);
    }
    var paint = function (curs) {
      if (!document.contains(host)) return;
      host.innerHTML = '<section class="panel"><form class="bl-inline-form" data-bx-report>' +
        uiField(t('Başlangıç'), '<input type="date" name="from" required value="' + esc(reportState.from) + '">') +
        uiField(t('Bitiş'), '<input type="date" name="to" required value="' + esc(reportState.to) + '">') +
        uiField(t('Gruplama'), '<select name="group">' + options([['month', t('Ay')], ['year', t('Yıl')]], reportState.group) + '</select>') +
        uiField(t('Para birimi'), '<select name="currency">' + options([['', t('Tümü')]].concat(curs), reportState.currency) + '</select>') +
        '<button type="submit" class="primary">' + esc(t('Göster')) + '</button>' +
        '<button type="button" class="quiet" data-bx-csv="payments">' + esc(t('Ödemeler CSV indir')) + '</button>' +
        '<button type="button" class="quiet" data-bx-csv="invoices">' + esc(t('Bildirimler CSV indir')) + '</button></form>' +
        '<p class="muted">' + esc(t('Oluşturulan: aralıkta düzenlenen bildirimlerin toplamı (iptaller hariç). Tahsil edilen: ödemeler eksi müşteriye yapılan iadeler; bakiyeden düşülen tutarlar sayılmaz. Açık ve gecikmiş: bu dönemde düzenlenip hâlâ ödenmemiş bildirimler. CSV: noktalı virgül ayraçlı, ondalık virgül (Türkçe Excel), UTF-8.')) + '</p>' +
        (reportState.error ? '<div class="notice danger"><p>' + esc(reportState.error) + '</p></div>' : reportTable(reportState.data)) + '</section>';
      var form = host.querySelector('[data-bx-report]');
      form.onsubmit = function (e) {
        e.preventDefault();
        reportState.from = form.elements.from.value; reportState.to = form.elements.to.value;
        reportState.group = form.elements.group.value; reportState.currency = form.elements.currency.value;
        load(curs);
      };
      host.querySelectorAll('[data-bx-csv]').forEach(function (b) {
        b.onclick = function () {
          var kind = b.dataset.bxCsv;
          var path = kind === 'payments' ? '/billing/reports/payments.csv' : '/billing/invoices.csv';
          download(path + reportQuery(), (kind === 'payments' ? 'odemeler' : 'odeme-bildirimleri') + '.csv', b);
        };
      });
    };
    var load = function (curs) {
      reportState.data = null; reportState.error = ''; paint(curs);
      api('/billing/reports/collections' + reportQuery() + '&group=' + encodeURIComponent(reportState.group) + (reportState.currency ? '&currency=' + encodeURIComponent(reportState.currency) : ''))
        .then(function (d) { reportState.data = d; }).catch(function (e) { reportState.error = e.message; }).then(function () { paint(curs); });
    };
    api('/billing/currencies').then(function (c) {
      load((c.currencies || []).map(function (x) { return [x.code, x.code]; }));
    }).catch(function () { load([]); });
  }

  /* ---------------------------------------------- bayi ödeme takibi ayarı */
  function mountResellerSettings(host, resellerId, me, onSaved) {
    if (!host || !resellerId) return;
    host.innerHTML = '<section class="panel">' + uiSkeleton(5, 2) + '</section>';
    api('/billing/resellers/' + encodeURIComponent(resellerId) + '/settings').then(function (d) {
      if (!document.contains(host)) return;
      var s = d.settings, p = d.panel;
      var text = function (name, label, max) { return uiField(label, '<input name="' + esc(name) + '" maxlength="' + max + '" value="' + esc(s[name] || '') + '">'); };
      var days = function (name, label, min, max) { return uiField(label, '<input name="' + esc(name) + '" type="number" min="' + min + '" max="' + max + '" value="' + esc(s[name] === null || s[name] === undefined ? '' : String(s[name])) + '" placeholder="' + esc(t('Panelden: {n}', { n: p[name] })) + '">', t('Boş bırakılırsa panelin değeri kullanılır.')); };
      var status = d.can_toggle
        ? '<label class="check-field"><input type="checkbox" name="enabled"' + (s.enabled ? ' checked' : '') + '> ' + esc(t('Bu bayi kendi müşterilerinin ödeme takibini yapar (kapalıyken panel yapar)')) + '</label>'
        : '<p>' + uiPill(s.enabled ? t('Ödeme takibini siz yapıyorsunuz') : t('Ödeme takibini panel yapıyor'), s.enabled ? 'ok' : '') + '</p>' + (s.enabled ? '' : '<p class="muted">' + esc(t('Açmak için panel yöneticisine başvurun. Bilgilerinizi şimdiden kaydedebilirsiniz.')) + '</p>');
      var plans = d.plans || [], curs = d.currencies || [];
      var priceOf = function (plan, cur, period) {
        var hit = (d.prices || []).filter(function (x) { return x.plan_key === plan && x.currency === cur && x.period === period; })[0];
        return hit ? hit.amount : '';
      };
      var priceRows = plans.map(function (pl) {
        return '<tr data-bx-plan="' + esc(pl.key) + '"><td><strong>' + esc(pl.name) + '</strong></td>' + curs.map(function (c) {
          return '<td><input data-cur="' + esc(c.code) + '" data-period="monthly" inputmode="decimal" maxlength="16" aria-label="' + esc(t('{plan} aylık {birim}', { plan: pl.name, birim: c.code })) + '" value="' + esc(priceOf(pl.key, c.code, 'monthly')) + '" placeholder="' + esc(t('Aylık')) + '">' +
            '<input data-cur="' + esc(c.code) + '" data-period="yearly" inputmode="decimal" maxlength="16" aria-label="' + esc(t('{plan} yıllık {birim}', { plan: pl.name, birim: c.code })) + '" value="' + esc(priceOf(pl.key, c.code, 'yearly')) + '" placeholder="' + esc(t('Yıllık')) + '"></td>';
        }).join('') + '<td><button type="button" class="quiet" data-bx-price-save>' + esc(t('Kaydet')) + '</button></td></tr>';
      }).join('');
      host.innerHTML = '<section class="panel"><h2>' + esc(t('Satıcı bilgileri ({ad})', { ad: d.username })) + '</h2><form data-bx-rs><div class="wizard-grid">' + status +
        text('company_name', t('Firma adı'), 160) + text('tax_office', t('Vergi dairesi'), 80) + text('tax_number', t('Vergi numarası'), 40) +
        uiField(t('Bildirim numarası öneki'), '<input name="invoice_prefix" maxlength="8" pattern="[A-Z0-9]{1,8}" value="' + esc(s.invoice_prefix || '') + '">', t('Panelin önekinden ({onek}) ve diğer bayilerden farklı olmalı; yıl başına ayrı sıra.', { onek: p.invoice_prefix })) +
        days('warn_days', t('Gecikme uyarısı (gün)'), 0, 60) + days('suspend_days', t('Otomatik askıya alma (gün)'), 1, 120) +
        '</div>' + uiField(t('Adres'), '<textarea name="company_address" maxlength="500" rows="2">' + esc(s.company_address) + '</textarea>') +
        uiField(t('Ödeme bilgileri (IBAN, banka)'), '<textarea name="payment_info" maxlength="1000" rows="3">' + esc(s.payment_info) + '</textarea>', t('Müşterilerinizin ödeme bildirimlerinde ve e-postalarında gösterilir.')) +
        uiField(t('Bildirim alt notu'), '<textarea name="invoice_note" maxlength="500" rows="2">' + esc(s.invoice_note) + '</textarea>') +
        '<p class="form-error" role="alert" hidden></p><button type="submit" class="primary">' + esc(t('Kaydet')) + '</button></form></section>' +
        '<section class="panel"><h2>' + esc(t('Plan fiyatları')) + '</h2><p class="muted">' + esc(t('KDV hariç; kendi müşterilerinizin bildirimlerinde kullanılır. Fiyatı olmayan plan için otomatik bildirim oluşturulmaz. Vergi oranları ve para birimleri panelden gelir.')) + '</p>' +
        (plans.length && curs.length ? '<div class="tablewrap"><table class="bl-table"><thead><tr><th>' + esc(t('Plan')) + '</th>' + curs.map(function (c) { return '<th>' + esc(c.code) + '</th>'; }).join('') + '<th></th></tr></thead><tbody>' + priceRows + '</tbody></table></div>' : uiEmpty(t('Plan yok'), t('Satabileceğiniz plan veya açık para birimi yok.'), '')) + '</section>';
      var form = host.querySelector('[data-bx-rs]');
      form.onsubmit = function (e) {
        e.preventDefault();
        var f = form.elements, body = {};
        ['company_name', 'company_address', 'tax_office', 'tax_number', 'payment_info', 'invoice_note'].forEach(function (k) { body[k] = f[k].value.trim(); });
        body.invoice_prefix = f.invoice_prefix.value.trim().toUpperCase() || null;
        ['warn_days', 'suspend_days'].forEach(function (k) { body[k] = f[k].value === '' ? null : parseInt(f[k].value, 10); });
        if (f.enabled) body.enabled = f.enabled.checked;
        api('/billing/resellers/' + encodeURIComponent(resellerId) + '/settings', 'PUT', body).then(function () {
          tell(t('Satıcı bilgileri kaydedildi.')); if (onSaved) onSaved(); else mountResellerSettings(host, resellerId, me);
        }).catch(function (x) { errBox(form, x.message); });
      };
      host.querySelectorAll('[data-bx-price-save]').forEach(function (b) {
        b.onclick = function () {
          var row = b.closest('[data-bx-plan]'), prices = [], bad = false;
          row.querySelectorAll('input[data-cur]').forEach(function (inp) {
            var v = amountValue(inp.value);
            if (v && !/^\d{1,12}(\.\d{1,2})?$/.test(v)) bad = true;
            prices.push({ currency: inp.dataset.cur, period: inp.dataset.period, amount: v || null });
          });
          if (bad) { tell(t('Fiyat geçerli bir tutar olmalı (en çok 2 ondalık).'), true); return; }
          api('/billing/resellers/' + encodeURIComponent(resellerId) + '/prices/' + encodeURIComponent(row.dataset.bxPlan), 'PUT', { prices: prices })
            .then(function () { tell(t('Plan fiyatları kaydedildi.')); }).catch(function (x) { tell(x.message, true); });
        };
      });
    }).catch(function (e) {
      if (document.contains(host)) host.innerHTML = '<div class="notice danger"><strong>' + esc(t('Satıcı bilgileri yüklenemedi.')) + '</strong><p>' + esc(e.message) + '</p></div>';
    });
  }

  function mountResellerSwitches(host, me) {
    if (!host) return;
    api('/billing/resellers').then(function (d) {
      if (!document.contains(host)) return;
      var rows = (d.resellers || []).map(function (r) {
        return '<tr><td><strong>' + esc(r.username) + '</strong>' + (r.company_name ? '<br><small class="muted">' + esc(r.company_name) + '</small>' : '') + '</td><td>' + esc(r.invoice_prefix || '—') + '</td><td>' + uiPill(r.enabled ? t('Bayi yapıyor') : t('Panel yapıyor'), r.enabled ? 'ok' : '') + '</td><td><button type="button" class="quiet" data-bx-reseller="' + esc(r.id) + '">' + esc(t('Düzenle')) + '</button></td></tr>';
      }).join('');
      host.innerHTML = '<section class="panel"><h2>' + esc(t('Bayi ödeme takibi')) + '</h2><p class="muted">' + esc(t('Açık olan bayi kendi müşterilerine kendi satıcı bilgileri, öneki, numara sırası ve fiyatlarıyla ödeme bildirimi oluşturur ve ödemelerini kaydeder. Kapalıyken (varsayılan) bu müşterilerin ödeme takibini panel yapar.')) + '</p>' +
        (rows ? '<div class="tablewrap"><table><thead><tr><th>' + esc(t('Bayi')) + '</th><th>' + esc(t('Önek')) + '</th><th>' + esc(t('Ödeme takibi')) + '</th><th></th></tr></thead><tbody>' + rows + '</tbody></table></div>' : uiEmpty(t('Bayi yok'), t('Henüz bayi tanımlı değil.'), '')) + '</section>';
      host.querySelectorAll('[data-bx-reseller]').forEach(function (b) {
        b.onclick = function () {
          uiOpenModal({
            eyebrow: t('BAYİ'), title: t('Bayi ödeme takibi'), size: 'wide',
            body: '<div data-bx-rs-host></div>',
            footer: '<button type="button" class="quiet" data-modal-action="cancel">' + esc(t('Kapat')) + '</button>',
            onAction: function (a) { if (a === 'cancel') { uiCloseModal(); mountResellerSwitches(host, me); } }
          });
          var modal = document.querySelector('#modal-root');
          mountResellerSettings(modal && modal.querySelector('[data-bx-rs-host]'), b.dataset.bxReseller, me);
        };
      });
    }).catch(function (e) {
      if (document.contains(host)) host.innerHTML = '<div class="notice danger"><p>' + esc(e.message) + '</p></div>';
    });
  }

  window.KatmanBillingExtra = {
    mountCredit: mountCredit, refundsHtml: refundsHtml, bindRefunds: bindRefunds,
    mountReport: mountReport, mountResellerSettings: mountResellerSettings,
    mountResellerSwitches: mountResellerSwitches, download: download
  };
}());
