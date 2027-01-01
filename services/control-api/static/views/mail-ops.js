/* Katman · Posta işlemleri: posta kutusu geri yükleme, teslim günlüğü,
 * kuyruk ve kara liste (RBL) durumu.
 *
 * window.KatmanMailOps
 *   restoreMailbox({domainId, mailbox})  yedek seç → birleştirme onayı → iş
 *   deliveryLog({domainId})              alan adı Mail sekmesi kartı (DOM düğümü)
 *   mountAdmin(element)                  süper yönetici: RBL + kuyruk + günlük
 *
 * Yalnızca DOM API'si (textContent); satır içi stil/olay yok. Sunucu metinleri
 * HTML olarak yorumlanmaz. API çağrıları app.js'deki api() üzerinden gider.
 */
(function () {
  'use strict';

  var HOURS = [1, 6, 24, 72, 168];
  var STATUS_LABELS = {
    sent: N_('Teslim edildi'), bounced: N_('Geri döndü'),
    deferred: N_('Ertelendi'), rejected: N_('Reddedildi')
  };
  var STATUS_KIND = { sent: '', bounced: 'bad', deferred: 'warn', rejected: 'bad' };
  var RBL_RESULT = {
    listed: N_('Listede'), clean: N_('Temiz'), refused: N_('Sorgu reddedildi'), error: N_('Yanıt yok')
  };
  var RBL_STATUS = {
    clean: N_('Kara listede değil'), listed: N_('Kara listede'),
    partial: N_('Bazı listeler yanıt vermedi'), error: N_('Kontrol edilemedi')
  };
  var RBL_ERRORS = {
    no_public_ip: N_('Sunucunun genel IP adresi bulunamadı.'),
    resolver_unavailable: N_('Yerel DNS çözücüsüne (127.0.0.1:5335) ulaşılamadı; rspamd çözücüsünü kurun.'),
    refused: N_('Listeler sorguyu reddetti (genel çözücü kullanılıyor olabilir).')
  };
  var RESTORE_STATUS = {
    queued: N_('Sırada'), running: N_('Çalışıyor'), succeeded: N_('Tamamlandı'), failed: N_('Başarısız')
  };

  function request(path, method, body) {
    if (typeof api === 'function') return api(path, method || 'GET', body);
    return Promise.reject(new Error(t('İşlem tamamlanamadı.')));
  }

  function notify(message, error) {
    if (typeof tell === 'function') tell(message, Boolean(error));
  }

  function el(tag, attrs) {
    var node = document.createElement(tag);
    if (attrs) {
      Object.keys(attrs).forEach(function (key) {
        var value = attrs[key];
        if (value === null || value === undefined || value === false) return;
        if (key === 'class') node.className = value;
        else if (key === 'text') node.textContent = String(value);
        else if (key === 'value') node.value = value;
        else if (key === 'selected' || key === 'disabled') node[key] = Boolean(value);
        else if (key.indexOf('on') === 0 && typeof value === 'function') {
          node.addEventListener(key.slice(2).toLowerCase(), value);
        } else node.setAttribute(key, String(value));
      });
    }
    for (var i = 2; i < arguments.length; i += 1) {
      var child = arguments[i];
      if (child === null || child === undefined || child === false) continue;
      if (Array.isArray(child)) child.forEach(function (item) { if (item) node.appendChild(item); });
      else if (child instanceof Node) node.appendChild(child);
      else node.appendChild(document.createTextNode(String(child)));
    }
    return node;
  }

  function when(value) {
    if (value === null || value === undefined || value === '') return '—';
    var date = typeof value === 'number' ? new Date(value * 1000) : new Date(value);
    if (isNaN(date.getTime())) return String(value);
    return date.toLocaleString();
  }

  function age(seconds) {
    if (seconds === null || seconds === undefined) return '—';
    if (seconds < 3600) return t('{n} dk', { n: Math.max(1, Math.round(seconds / 60)) });
    if (seconds < 86400) return t('{n} sa', { n: Math.round(seconds / 3600) });
    return t('{n} gün', { n: Math.round(seconds / 86400) });
  }

  function bytes(value) {
    var n = Number(value || 0);
    if (n < 1024) return n + ' B';
    if (n < 1048576) return (n / 1024).toFixed(1).replace('.', ',') + ' KB';
    return (n / 1048576).toFixed(1).replace('.', ',') + ' MB';
  }

  function pill(text, kind) {
    return el('span', { class: 'pill ' + (kind || ''), text: text });
  }

  function table(headers, rows, empty) {
    if (!rows.length) return el('p', { class: 'empty', text: empty });
    return el('div', { class: 'table-wrap' },
      el('table', { class: 'data-table' },
        el('thead', {}, el('tr', {}, headers.map(function (h) { return el('th', { text: h }); }))),
        el('tbody', {}, rows)));
  }

  /* ------------------------------------------------------- mailbox restore */
  function modal(title, body, actions) {
    var layer = el('div', { class: 'modal-backdrop ui-dialog-layer' });
    var close = function () { layer.remove(); };
    var box = el('div', { class: 'modal ui-dialog', role: 'dialog', 'aria-modal': 'true' },
      el('header', { class: 'modal-head' }, el('h2', { text: title }),
        el('button', { type: 'button', class: 'quiet', 'aria-label': t('Kapat'), text: '×', onclick: close })),
      el('div', { class: 'modal-body' }, body),
      el('footer', { class: 'modal-foot' }, actions(close)));
    layer.appendChild(box);
    layer.addEventListener('mousedown', function (event) { if (event.target === layer) close(); });
    layer.addEventListener('keydown', function (event) { if (event.key === 'Escape') close(); });
    document.body.appendChild(layer);
    return close;
  }

  function pollRestore(domainId, jobId, mailbox, onDone) {
    var tries = 0;
    function tick() {
      tries += 1;
      request('/domains/' + encodeURIComponent(domainId) + '/mail/restores?limit=20').then(function (data) {
        var job = (data.jobs || []).find(function (item) { return item.id === jobId; });
        if (job && (job.status === 'succeeded' || job.status === 'failed')) {
          var result = job.result || {};
          if (job.status === 'succeeded') {
            var merge = result.merge || {};
            notify(t('{kutu}: {n} ileti geri yüklendi, {m} ileti zaten vardı.', {
              kutu: mailbox, n: merge.added || 0, m: merge.present || 0 }));
          } else {
            notify(t('{kutu} geri yüklenemedi: {neden}', {
              kutu: mailbox, neden: result.message || t('bilinmeyen hata') }), true);
          }
          if (typeof onDone === 'function') onDone(job);
          return;
        }
        if (tries < 400) window.setTimeout(tick, 3000);
      }).catch(function () { if (tries < 400) window.setTimeout(tick, 6000); });
    }
    window.setTimeout(tick, 2000);
  }

  function restoreMailbox(opts) {
    var domainId = String(opts.domainId || '');
    var mailbox = opts.mailbox || {};
    return request('/domains/' + encodeURIComponent(domainId) + '/mail/mailboxes/' +
        encodeURIComponent(mailbox.id) + '/backups').then(function (data) {
      var runs = data.runs || [];
      var email = (data.mailbox && data.mailbox.email) || mailbox.email || mailbox.local_part;
      var local = (data.mailbox && data.mailbox.local_part) || mailbox.local_part;
      if (!data.can_restore) {
        notify(t('Bu posta kutusu için geri yükleme şu an kullanılamıyor.'), true);
        return;
      }
      if (!runs.length) {
        notify(t('Bu alan adının postasını içeren yedek yok.'), true);
        return;
      }
      var select = el('select', { name: 'run' }, runs.map(function (run, index) {
        var label = when(run.started_at) + ' · ' + (run.backup_type === 'incremental' ? t('artımlı') : t('tam')) +
          (run.storage === 'remote' ? ' · ' + t('uzak depo') : '');
        return el('option', { value: run.id, selected: index === 0, text: label });
      }));
      var confirm = el('input', { type: 'text', autocomplete: 'off', spellcheck: 'false', placeholder: local });
      var error = el('p', { class: 'form-error', role: 'alert' });
      error.hidden = true;
      var body = [
        el('p', { class: 'ui-dialog-text', text: t('{kutu} posta kutusu seçilen yedekten geri yüklenecek.', { kutu: email }) }),
        el('p', { class: 'ui-dialog-text', text: t('Birleştirme yapılır: yedekte olup şu an kutuda olmayan iletiler eklenir. Mevcut iletiler silinmez ve üzerine yazılmaz; yedekten sonra silinen iletiler geri gelir.') }),
        el('label', { class: 'ui-dialog-field' }, el('span', { text: t('Yedek') }), select),
        el('label', { class: 'ui-dialog-field' },
          el('span', {}, t('Onaylamak için yerel bölümü yazın:') + ' ', el('code', { text: local })), confirm),
        error
      ];
      modal(t('Yedekten geri yükle'), body, function (close) {
        var start = el('button', { type: 'button', class: 'primary', text: t('Geri yükle'), disabled: true });
        confirm.addEventListener('input', function () { start.disabled = confirm.value.trim() !== local; });
        start.addEventListener('click', function () {
          start.disabled = true;
          request('/domains/' + encodeURIComponent(domainId) + '/mail/mailboxes/' +
              encodeURIComponent(mailbox.id) + '/restore', 'POST',
            { run_id: select.value, confirm: confirm.value.trim() }).then(function (job) {
            close();
            notify(t('{kutu} için geri yükleme başlatıldı.', { kutu: email }));
            pollRestore(domainId, job.id, email, opts.onDone);
          }).catch(function (failure) {
            error.textContent = failure.message;
            error.hidden = false;
            start.disabled = false;
          });
        });
        return [el('button', { type: 'button', class: 'quiet', text: t('Vazgeç'), onclick: close }), start];
      });
    }).catch(function (failure) { notify(failure.message, true); });
  }

  /* --------------------------------------------------------- delivery log */
  function logRows(entries) {
    return entries.map(function (row) {
      return el('tr', {},
        el('td', { text: when(row.time) }),
        el('td', {}, el('code', { text: row.queue_id || '' })),
        el('td', { text: row.from || '<>' }),
        el('td', { text: row.to || '—' }),
        el('td', {}, pill(t(STATUS_LABELS[row.status] || row.status), STATUS_KIND[row.status])),
        el('td', { text: [row.dsn, row.relay].filter(Boolean).join(' · ') || '—' }),
        el('td', { class: 'muted', text: row.reason || '' }));
    });
  }

  function logCard(opts) {
    var output = el('div', {});
    var hours = el('select', { name: 'hours' }, HOURS.map(function (h) {
      return el('option', { value: String(h), selected: h === 24,
        text: h < 24 ? t('Son {n} saat', { n: h }) : t('Son {n} gün', { n: h / 24 }) });
    }));
    var status = el('select', { name: 'status' },
      el('option', { value: '', text: t('Tüm durumlar') }),
      Object.keys(STATUS_LABELS).map(function (key) {
        return el('option', { value: key, text: t(STATUS_LABELS[key]) });
      }));
    var query = el('input', { type: 'search', maxlength: '254', placeholder: t('Adres veya kuyruk kimliği'),
      autocomplete: 'off', spellcheck: 'false' });
    var domain = opts.admin ? el('input', { type: 'text', maxlength: '253', placeholder: t('Alan adı (isteğe bağlı)'),
      autocomplete: 'off', spellcheck: 'false' }) : null;
    function load() {
      var params = ['hours=' + encodeURIComponent(hours.value), 'limit=300'];
      if (status.value) params.push('status=' + encodeURIComponent(status.value));
      if (query.value.trim()) params.push('q=' + encodeURIComponent(query.value.trim().toLowerCase()));
      if (domain && domain.value.trim()) params.push('domain=' + encodeURIComponent(domain.value.trim().toLowerCase()));
      var path = opts.admin ? '/admin/mail/log' : '/domains/' + encodeURIComponent(opts.domainId) + '/mail/log';
      output.replaceChildren(el('p', { class: 'muted', role: 'status', text: t('Günlük okunuyor…') }));
      request(path + '?' + params.join('&')).then(function (data) {
        var entries = data.entries || [];
        output.replaceChildren(
          table([t('Zaman'), t('Kuyruk'), t('Gönderen'), t('Alıcı'), t('Durum'), t('DSN / relay'), t('Neden')],
            logRows(entries), t('Bu aralıkta kayıt yok.')),
          el('p', { class: 'footnote', text: t('Kaynak: {kaynak}', { kaynak: data.source === 'file' ? '/var/log/mail.log' : 'journald' }) +
            (data.truncated ? ' · ' + t('Sonuçlar sınırlandı; aralığı daraltın.') : '') }));
      }).catch(function (failure) {
        output.replaceChildren(el('p', { class: 'form-error', role: 'alert', text: failure.message }));
      });
    }
    var form = el('form', { class: 'formgrid mail-ops-filters', onsubmit: function (event) { event.preventDefault(); load(); } },
      el('label', {}, t('Aralık'), hours), el('label', {}, t('Durum'), status),
      domain ? el('label', {}, t('Alan adı'), domain) : null,
      el('label', {}, t('Ara'), query),
      el('button', { type: 'submit', class: 'primary', text: t('Göster') }));
    return el('section', { class: opts.admin ? 'panel mail-ops-log' : 'mail-card mail-ops-log' },
      el('h3', { text: t('Teslim günlüğü') }),
      el('p', { class: 'muted', text: opts.admin
        ? t('Postfix teslim kayıtları (en fazla 7 gün).')
        : t('Bu alan adından giden ve bu alan adına gelen iletilerin teslim kayıtları (en fazla 7 gün).') }),
      form, output);
  }

  function deliveryLog(opts) {
    return logCard({ domainId: opts.domainId, admin: false });
  }

  /* ------------------------------------------------------------- admin */
  function rblCard(state, rerender) {
    var last = state.rbl && state.rbl.last;
    var head = el('div', { class: 'row' },
      el('div', {}, el('h3', { text: t('Kara liste (RBL) kontrolü') }),
        el('p', { class: 'muted', text: last
          ? t('Son kontrol: {zaman}', { zaman: when(last.checked_at) })
          : t('Henüz kontrol yapılmadı.') })),
      last ? pill(t(RBL_STATUS[last.status] || last.status),
        last.status === 'clean' ? '' : last.status === 'listed' ? 'bad' : 'warn') : null,
      el('button', { type: 'button', class: 'quiet', text: state.rblBusy ? t('Kontrol ediliyor…') : t('Şimdi kontrol et'),
        disabled: state.rblBusy, onclick: function () {
          state.rblBusy = true; rerender();
          request('/admin/mail/rbl/check', 'POST').then(function (data) {
            state.rbl = data; state.rblBusy = false; rerender();
          }).catch(function (failure) { state.rblBusy = false; rerender(); notify(failure.message, true); });
        } }));
    var rows = ((last && last.results) || []).map(function (row) {
      return el('tr', {}, el('td', {}, el('code', { text: row.ip })), el('td', { text: row.name || row.zone }),
        el('td', {}, pill(t(RBL_RESULT[row.result] || row.result),
          row.result === 'clean' ? '' : row.result === 'listed' ? 'bad' : 'warn')));
    });
    return el('section', { class: 'panel mail-ops-rbl' }, head,
      last && last.error && RBL_ERRORS[last.error] ? el('div', { class: 'notice warn', text: t(RBL_ERRORS[last.error]) }) : null,
      table([t('IP adresi'), t('Liste'), t('Sonuç')], rows, t('Sonuç yok.')),
      el('p', { class: 'footnote', text: t('Günde bir kez otomatik kontrol edilir. Listede çıkan adres için uyarı açılır ve listeden çıkınca kapanır.') }));
  }

  function queueCard(state, reload) {
    var queue = state.queue;
    function act(action, id) {
      var go = function () {
        request('/admin/mail/queue', 'POST', id ? { action: action, queue_id: id } : { action: action }).then(function () {
          notify(action === 'flush' ? t('Kuyruktaki tüm iletiler yeniden deneniyor.') : t('Kuyruk işlemi uygulandı.'));
          reload();
        }).catch(function (failure) { notify(failure.message, true); });
      };
      if (action === 'delete' && window.KatmanUI) {
        window.KatmanUI.confirm({ title: N_('İleti kuyruktan silinsin mi?'),
          body: t('{id} kimlikli ileti teslim edilmeden kalıcı olarak silinir.', { id: id }), danger: true })
          .then(function (ok) { if (ok) go(); });
      } else go();
    }
    var rows = ((queue && queue.items) || []).map(function (item) {
      var held = item.queue === 'hold';
      return el('tr', {},
        el('td', {}, el('code', { text: item.id })),
        el('td', { text: item.queue }),
        el('td', { text: item.sender || '<>' }),
        el('td', { text: (item.recipients || []).slice(0, 3).join(', ') +
          (item.recipient_count > 3 ? ' +' + (item.recipient_count - 3) : '') }),
        el('td', { text: bytes(item.size) }),
        el('td', { text: age(item.age_seconds) }),
        el('td', { class: 'muted', text: item.reason || '' }),
        el('td', {}, el('div', { class: 'row-actions' },
          el('button', { type: 'button', class: 'quiet', text: t('Yeniden dene'), onclick: function () { act('retry', item.id); } }),
          el('button', { type: 'button', class: 'quiet', text: held ? t('Serbest bırak') : t('Beklet'),
            onclick: function () { act(held ? 'release' : 'hold', item.id); } }),
          el('button', { type: 'button', class: 'quiet danger', text: t('Sil'), onclick: function () { act('delete', item.id); } }))));
    });
    return el('section', { class: 'panel mail-ops-queue' },
      el('div', { class: 'row' },
        el('div', {}, el('h3', { text: t('Posta kuyruğu') }),
          el('p', { class: 'muted', text: queue ? t('{n} ileti kuyrukta', { n: queue.total || 0 }) : t('Yükleniyor…') })),
        el('button', { type: 'button', class: 'quiet', text: t('Yenile'), onclick: reload }),
        el('button', { type: 'button', class: 'primary', text: t('Tümünü yeniden dene'),
          disabled: !queue || !queue.total, onclick: function () { act('flush'); } })),
      state.queueError ? el('p', { class: 'form-error', role: 'alert', text: state.queueError }) : null,
      table([t('Kimlik'), t('Kuyruk'), t('Gönderen'), t('Alıcılar'), t('Boyut'), t('Yaş'), t('Neden'), ''],
        rows, t('Kuyruk boş.')),
      queue && queue.truncated ? el('p', { class: 'footnote', text: t('Yalnızca en yeni 500 ileti gösteriliyor.') }) : null);
  }

  function mountAdmin(host) {
    if (!host) return;
    var state = { rbl: null, queue: null, queueError: '', rblBusy: false };
    var rblHost = el('div', {});
    var queueHost = el('div', {});
    var log = logCard({ admin: true });
    host.replaceChildren(rblHost, queueHost, log);
    function paintRbl() { rblHost.replaceChildren(rblCard(state, paintRbl)); }
    function loadQueue() {
      request('/admin/mail/queue').then(function (data) {
        state.queue = data; state.queueError = ''; paintQueue();
      }).catch(function (failure) { state.queueError = failure.message; paintQueue(); });
    }
    function paintQueue() { queueHost.replaceChildren(queueCard(state, loadQueue)); }
    paintRbl();
    paintQueue();
    request('/admin/mail/rbl').then(function (data) { state.rbl = data; paintRbl(); }).catch(function () {});
    loadQueue();
  }

  window.KatmanMailOps = {
    restoreMailbox: restoreMailbox,
    deliveryLog: deliveryLog,
    mountAdmin: mountAdmin
  };
}());
