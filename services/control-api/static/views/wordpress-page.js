/* Katman · WordPress envanter sayfası.
 *
 * `GET /admin/wordpress` tek sınırlı okumadır: site_wordpress satırları,
 * son tarama özeti ve güncelleme bayrağı. Her satır kendi alan adı kartının
 * WordPress sekmesine bağlanır; sekme yoksa bağlantı üretilmez. Tüm dinamik
 * metin `esc()` ile yazılır.
 */
(function () {
  'use strict';

  function fmtDate(value) {
    if (!value) return '—';
    var date = new Date(value);
    return isNaN(date.getTime()) ? String(value) : date.toLocaleString('tr-TR', { hour12: false });
  }

  function updateCell(row) {
    if (row.update_available === null || row.update_available === undefined) {
      return '<span class="pill warn">' + esc(t('Taranmadı')) + '</span>';
    }
    if (!row.update_available) return '<span class="pill">' + esc(t('Güncel')) + '</span>';
    var label = row.pending_updates ? t('Var ({n})', { n: row.pending_updates }) : t('Var');
    var core = row.core_update ? '<small class="muted">' + esc(row.core_update) + '</small>' : '';
    return '<span class="pill warn">' + esc(label) + '</span>' + core;
  }

  function rowsHtml(rows) {
    return rows.map(function (row) {
      var link = row.domain_id
        ? '<button type="button" class="quiet" data-wp-open="' + esc(row.domain_id) + '">' + esc(t('Site kartı · WordPress')) + '</button>'
        : '<span class="muted">—</span>';
      return '<tr><td><strong>' + esc(row.hostname || row.site_domain || row.site_id) + '</strong>' +
        '<small class="muted">' + esc(row.kind || '') + ' · ' + esc(row.state || '') + '</small></td>' +
        '<td>' + esc(row.version || '—') + '</td>' +
        '<td>' + (row.locale ? esc(row.locale) : '—') + '</td>' +
        '<td>' + updateCell(row) + '</td>' +
        '<td>' + esc(fmtDate(row.last_scan)) + '</td>' +
        '<td>' + link + '</td></tr>';
    }).join('');
  }

  function page(host) {
    var state = { loading: true, error: '', rows: [], destroyed: false };

    function paint() {
      if (state.destroyed || !host) return;
      var head = '<div class="pagehead"><div><p class="eyebrow">' + esc(t('SUNUCU YÖNETİMİ')) + '</p><h1>WordPress</h1>' +
        '<p class="muted">' + esc(t('Sitelerde algılanan WordPress kurulumları, sürümler ve güncelleme durumu.')) + '</p></div>' +
        '<div class="page-actions"><button type="button" class="quiet" data-wp-refresh>' + esc(t('Yenile')) + '</button></div></div>';
      var body;
      if (state.loading) {
        body = '<section class="panel"><p class="muted">' + esc(t('WordPress kurulumları yükleniyor…')) + '</p></section>';
      } else if (state.error) {
        body = '<section class="panel"><div class="notice"><strong>' + esc(t('Kurulumlar yüklenemedi.')) + '</strong><p>' + esc(state.error) + '</p>' +
          '<button type="button" class="quiet" data-wp-refresh>' + esc(t('Tekrar dene')) + '</button></div></section>';
      } else if (!state.rows.length) {
        body = uiEmpty(t('WordPress kurulumu yok'),
          t('Algılanan bir WordPress kurulumu bulunmuyor. Kurulum, alan adı kartındaki WordPress sekmesinden yapılır.'),
          '<button type="button" class="quiet" data-go="domains">' + esc(t('Alan adlarını aç')) + '</button>');
      } else {
        body = '<section class="panel"><h2>' + esc(t('Kurulumlar')) + ' <span class="pill">' + state.rows.length + '</span></h2>' +
          '<div class="tablewrap"><table><thead><tr><th>' + esc(t('Site')) + '</th><th>' + esc(t('Sürüm')) + '</th><th>' + esc(t('Dil')) + '</th>' +
          '<th>' + esc(t('Güncelleme')) + '</th><th>' + esc(t('Son tarama')) + '</th><th>' + esc(t('İşlem')) + '</th></tr></thead><tbody>' +
          rowsHtml(state.rows) + '</tbody></table></div></section>';
      }
      host.innerHTML = head + body;
      var refresh = host.querySelector('[data-wp-refresh]');
      if (refresh) refresh.onclick = load;
      host.querySelectorAll('[data-wp-open]').forEach(function (button) {
        button.onclick = function () {
          if (typeof window.KatmanOpenDomainTab === 'function') {
            window.KatmanOpenDomainTab(button.dataset.wpOpen, 'wordpress');
          }
        };
      });
    }

    function load() {
      state.loading = true;
      state.error = '';
      paint();
      api('/admin/wordpress').then(function (data) {
        if (state.destroyed) return;
        state.rows = Array.isArray(data.installs) ? data.installs : [];
        state.loading = false;
        paint();
      }).catch(function (error) {
        if (state.destroyed) return;
        state.loading = false;
        state.error = (error && error.message) || t('WordPress kurulumları alınamadı.');
        paint();
      });
    }

    paint();
    load();
    return { destroy: function () { state.destroyed = true; } };
  }

  var view = {
    key: 'wordpress',
    label: 'WordPress',
    render: function (element) { return page(element); }
  };

  if (typeof window !== 'undefined') {
    if (window.KatmanPages && typeof window.KatmanPages.register === 'function') {
      window.KatmanPages.register('wordpress', view);
    } else {
      window.KatmanViews = window.KatmanViews || {};
      window.KatmanViews.wordpressPage = view;
    }
  }
}());
