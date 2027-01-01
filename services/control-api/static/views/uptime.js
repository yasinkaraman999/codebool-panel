/* Katman · Erişilebilirlik (site uptime).
 *
 * Süper yönetici Sağlık sayfası: GET /admin/uptime?days=30 tablosu.
 * Müşteri / bayi alan adı panosu: GET /sites/{id}/uptime?days=30 kartı.
 * Yüzde, site_down uyarı geçmişinden hesaplanır; anlık durum kök toplayıcının
 * dakikalık yerel HTTP kontrolünden gelir. Satır içi stil ve olay yok.
 */
(function () {
  'use strict';

  var STATUS = {
    up: [N_('Açık'), ''],
    down: [N_('Yanıt vermiyor'), 'bad'],
    failing: [N_('Kontrol ediliyor'), 'warn'],
    stopped: [N_('Kontrol edilmiyor: durduruldu'), ''],
    suspended: [N_('Kontrol edilmiyor: askıda'), 'warn'],
    not_ready: [N_('Kurulum tamamlanmadı'), 'warn'],
    unknown: [N_('Bilinmiyor'), 'warn']
  };
  var ERRORS = {
    timeout: N_('zaman aşımı'), refused: N_('bağlantı reddedildi'), connect: N_('bağlantı hatası'),
    tls: N_('TLS hatası'), protocol: N_('geçersiz yanıt'), http_5xx: N_('sunucu hatası'), error: N_('hata')
  };
  var cache = { admin: null, adminAt: 0, sites: {} };

  function e(value) {
    return String(value == null ? '' : value).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }

  function pill(status) {
    var s = STATUS[status] || STATUS.unknown;
    return '<span class="pill ' + s[1] + '">' + e(t(s[0])) + '</span>';
  }

  function pct(value) {
    if (value == null || isNaN(Number(value))) return '—';
    return '%' + Number(value).toLocaleString('tr-TR', { maximumFractionDigits: 2 });
  }

  function when(value) {
    if (!value) return '—';
    var d = new Date(value);
    return isNaN(d.getTime()) ? '—' : d.toLocaleString('tr-TR', { hour12: false });
  }

  function duration(seconds) {
    var s = Math.max(0, Number(seconds) || 0);
    if (s < 60) return t('{n} sn', { n: s });
    if (s < 3600) return t('{n} dk', { n: Math.round(s / 60) });
    if (s < 86400) return t('{n} sa', { n: (s / 3600).toLocaleString('tr-TR', { maximumFractionDigits: 1 }) });
    return t('{n} gün', { n: (s / 86400).toLocaleString('tr-TR', { maximumFractionDigits: 1 }) });
  }

  function reason(item) {
    if (item.http_status && item.http_status >= 500) return 'HTTP ' + item.http_status;
    return ERRORS[item.error] ? t(ERRORS[item.error]) : '—';
  }

  function request(path) {
    /* global api */
    if (typeof api === 'function') return api(path);
    return fetch(path, { credentials: 'same-origin', headers: { Accept: 'application/json' } })
      .then(function (response) {
        if (!response.ok) throw new Error('HTTP ' + response.status);
        return response.json();
      });
  }

  function adminHtml(data, error) {
    var head = '<div class="row health-heading"><h2>' + e(t('Erişilebilirlik')) + '</h2></div>';
    if (error && !data) {
      return head + '<div class="notice"><strong>' + e(t('Erişilebilirlik verisi alınamadı.')) + '</strong><p>' + e(error) + '</p></div>';
    }
    if (!data) return head + '<p class="empty">' + e(t('Erişilebilirlik verisi yükleniyor…')) + '</p>';
    var sites = data.sites || [];
    var rows = sites.length ? sites.map(function (s) {
      return '<tr><td>' + e(s.domain) + '</td><td>' + pill(s.status) +
        (s.status === 'down' || s.status === 'failing' ? ' <span class="muted">' + e(reason(s)) + '</span>' : '') +
        '</td><td>' + e(pct(s.uptime_percent)) + '</td><td>' + e(s.outages || 0) +
        '</td><td>' + e(duration(s.downtime_seconds)) + '</td><td>' + e(when(s.last_check)) + '</td></tr>';
    }).join('') : '<tr><td colspan="6">' + e(t('Site yok.')) + '</td></tr>';
    var note = data.probe_available ? '' : '<p class="footnote">' + e(t('Güncel kontrol sonucu yok; toplayıcı çalışmıyor olabilir.')) + '</p>';
    return head + '<div class="tablewrap"><table><thead><tr><th>' + e(t('Site')) + '</th><th>' + e(t('Durum')) + '</th><th>' + e(t('Son {n} gün', { n: data.days || 30 })) + '</th><th>' + e(t('Kesinti sayısı')) + '</th><th>' + e(t('Toplam kesinti')) + '</th><th>' + e(t('Son kontrol')) + '</th></tr></thead><tbody>' +
      rows + '</tbody></table></div>' + note +
      '<p class="footnote">' + e(t('Her site dakikada bir sunucunun içinden kontrol edilir; 500 altı her HTTP yanıtı “açık” sayılır. Art arda 2 başarısız kontrol kesinti açar, 2 başarılı kontrol kapatır. Askıdaki siteler kontrol edilmez.')) + '</p>';
  }

  function mountAdmin(host) {
    if (!host) return;
    host.className = 'panel uptime-panel';
    host.innerHTML = adminHtml(cache.admin, '');
    if (cache.admin && Date.now() - cache.adminAt < 30000) return;
    request('/admin/uptime?days=30').then(function (data) {
      cache.admin = data;
      cache.adminAt = Date.now();
      if (host.isConnected) host.innerHTML = adminHtml(data, '');
    }).catch(function (err) {
      if (host.isConnected) host.innerHTML = adminHtml(cache.admin, err.message);
    });
  }

  function siteHtml(data, error) {
    var head = '<h2>' + e(t('Erişilebilirlik')) + '</h2>';
    if (error && !data) return head + '<p class="muted">' + e(t('Erişilebilirlik verisi alınamadı.')) + '</p>';
    if (!data) return head + '<p class="empty">' + e(t('Yükleniyor…')) + '</p>';
    var kv = function (k, v) { return '<div class="cu-kv"><small>' + e(k) + '</small><span>' + v + '</span></div>'; };
    var outages = (data.recent_outages || []).slice(0, 5);
    var list = outages.length ? '<ul class="uptime-outages">' + outages.map(function (o) {
      return '<li><span>' + e(when(o.start)) + '</span> <span class="muted">' +
        e(o.ongoing ? t('sürüyor') : duration(o.duration_seconds)) + ' · ' + e(reason(o)) + '</span></li>';
    }).join('') + '</ul>' : '<p class="muted">' + e(t('Son {n} günde kesinti yok.', { n: data.days || 30 })) + '</p>';
    return head + kv(t('Durum'), pill(data.status)) +
      kv(t('Son {n} gün', { n: data.days || 30 }), e(pct(data.uptime_percent))) +
      kv(t('Son kontrol'), e(when(data.last_check))) +
      '<h3>' + e(t('Son kesintiler')) + '</h3>' + list;
  }

  function mountSite(host, siteId) {
    if (!host || !siteId) return;
    var cached = cache.sites[siteId];
    host.innerHTML = siteHtml(cached, '');
    request('/sites/' + encodeURIComponent(siteId) + '/uptime?days=30').then(function (data) {
      cache.sites[siteId] = data;
      if (host.isConnected) host.innerHTML = siteHtml(data, '');
    }).catch(function (err) {
      if (host.isConnected) host.innerHTML = siteHtml(cached, err.message);
    });
  }

  /* Fills every [data-uptime-site] placeholder below root (domain pano). */
  function mountAll(root) {
    var scope = root || document;
    Array.prototype.forEach.call(scope.querySelectorAll('[data-uptime-site]'), function (el) {
      mountSite(el, el.getAttribute('data-uptime-site'));
    });
  }

  window.KatmanUptime = { mountAdmin: mountAdmin, mountSite: mountSite, mountAll: mountAll, STATUS: STATUS };
})();
