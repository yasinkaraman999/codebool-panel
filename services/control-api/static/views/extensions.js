/* Katman · Uzantılar sayfası.
 *
 * Kartlar tamamen sunucudan gelen gerçek duruma dayanır; burada bir anahtar
 * veya "etkinleştir" düğmesi yoktur. Her kart mevcut bir uç noktanın özetini
 * gösterir ve ilgili ekrana derin bağlantı verir.
 */
(function () {
  'use strict';

  var BADGE = {
    ready: [N_('Etkin'), ''], configured: [N_('Yapılandırıldı'), ''],
    setup: [N_('Kurulum gerekli'), 'warn'], off: [N_('Kapalı'), 'warn'],
    unknown: [N_('Bilinmiyor'), 'warn']
  };

  function createView(ctx) {
    var state = { data: {}, error: '', destroyed: false, loading: true };
    var root = null;

    function grab(name, path, fallback) {
      var existing = null;
      try {
        if (name === 'sites' && typeof sites !== 'undefined' && sites && sites.length) existing = { sites: sites };
        if (name === 'waf' && typeof waf !== 'undefined' && waf) existing = waf;
        if (name === 'health' && typeof health !== 'undefined' && health) existing = health;
        if (name === 'backups' && typeof backups !== 'undefined' && backups) existing = backups;
      } catch (e) { existing = null; }
      if (existing) return Promise.resolve([name, existing]);
      return api(path).then(function (data) { return [name, data]; })
        .catch(function () { return [name, fallback === undefined ? null : fallback]; });
    }

    function load() {
      state.loading = true;
      return Promise.all([
        grab('counts', '/ui/counts'),
        grab('domains', '/domains?page=1&page_size=100', { domains: [] }),
        grab('sites', '/sites', { sites: [] }),
        grab('waf', '/admin/waf'),
        grab('mail', '/admin/mail/status'),
        grab('backups', '/admin/backups'),
        grab('health', '/admin/health/overview'),
        grab('server', '/admin/server/stats?range=1h'),
        grab('deploys', '/ui/operations?kind=deploy&page_size=1', { total: 0 })
      ]).then(function (results) {
        if (state.destroyed) return;
        var data = {};
        results.forEach(function (pair) { data[pair[0]] = pair[1]; });
        state.data = data;
        state.error = '';
      }).catch(function (error) {
        state.error = (error && error.message) || t('Durum bilgisi alınamadı.');
      }).then(function () {
        state.loading = false;
        if (!state.destroyed && root) paint();
      });
    }

    function statusOf(value) {
      var entry = BADGE[value] || BADGE.unknown;
      return '<span class="pill ' + entry[1] + '">' + esc(t(entry[0])) + '</span>';
    }

    function card(options) {
      return '<article class="ext-card"><div class="ext-head"><span class="ext-icon">' + icon(options.icon) +
        '</span><div><h3>' + esc(options.title) + '</h3><small>' + esc(options.subtitle || '') + '</small></div>' +
        statusOf(options.state) + '</div><p class="muted">' + esc(options.desc) + '</p>' +
        '<dl class="ext-meta">' + (options.meta || []).map(function (row) {
          return '<div><dt>' + esc(row[0]) + '</dt><dd>' + esc(row[1]) + '</dd></div>';
        }).join('') + '</dl>' +
        '<div class="ext-actions"><button type="button" class="quiet" data-go="' + esc(options.route) + '">' +
        esc(options.action || t('Modülü aç')) + '</button></div></article>';
    }

    function cards() {
      var counts = state.data.counts || {};
      var domains = (state.data.domains && state.data.domains.domains) || [];
      var waf = state.data.waf || {};
      var mail = state.data.mail || {};
      var backups = state.data.backups || {};
      var health = state.data.health || {};
      var server = state.data.server || {};
      var deploys = state.data.deploys || {};
      var sslCount = domains.filter(function (domain) { return domain.ssl_enabled; }).length;
      var dnsCount = domains.filter(function (domain) { return domain.dns_enabled; }).length;
      var cf = server.cloudflare || {};
      var stack = mail.stack || {};
      var fresh = backups.backup_freshness || backups.status || {};
      var countsObj = counts.counts || counts;

      return [
        card({
          title: t('DNS'), subtitle: t('Yerel yetkili DNS'), icon: 'domain',
          state: dnsCount > 0 ? 'configured' : 'setup',
          desc: t('Alan adı bazlı bölgeler, kayıtlar ve site CNAME eşitlemesi.'),
          meta: [[t('DNS etkin alan adı'), dnsCount + ' / ' + domains.length]],
          route: 'domains', action: t('Alan adı DNS')
        }),
        card({
          title: t('SSL'), subtitle: t('Yerel CA ve sertifika'), icon: 'lock',
          state: sslCount > 0 ? 'configured' : 'setup',
          desc: t('Alan adı sertifikaları, yenileme ve TLS doğrulaması.'),
          meta: [[t('SSL etkin alan adı'), sslCount + ' / ' + domains.length]],
          route: 'domains', action: t('SSL yönetimi')
        }),
        card({
          title: t('Mail'), subtitle: t('Posta yığını'), icon: 'mail',
          state: stack.healthy ? 'ready' : (stack.desired ? 'setup' : 'off'),
          desc: t('SMTP/IMAP, DKIM, posta kutuları ve teslim edilebilirlik.'),
          meta: [[t('Yığın'), stack.detail || '—'], [t('Mod'), mail.mode || '—']],
          route: 'mail', action: t('Mail servisleri')
        }),
        card({
          title: t('Dosyalar'), subtitle: t('Dosya yöneticisi'), icon: 'layers',
          state: 'ready',
          desc: t('Alan adı docroot\'unda sınırlı yükleme, indirme ve düzenleme.'),
          meta: [[t('Kapsam'), t('Alan adı sekmesi')], [t('Sınır'), t('Yol doğrulamalı')]],
          route: 'domains', action: t('Dosyalar sekmesi')
        }),
        card({
          title: t('WordPress'), subtitle: t('WP Toolkit (M1)'), icon: 'puzzle',
          state: 'ready',
          desc: t('Tespit, güncelleme, tarama ve staging klonu alan adı sekmesinde.'),
          meta: [[t('Erişim'), t('Alan adı sekmesi')], [t('Sürüm'), t('PHP 8.3 runtime')]],
          route: 'domains', action: t('WordPress sekmesi')
        }),
        card({
          title: t('Yedek'), subtitle: t('Gece yedeği ve doğrulama'), icon: 'backups',
          state: fresh.last_status === 'failed' ? 'off' : (fresh.stale ? 'setup' : 'ready'),
          desc: t('Yerel şifreli yedek, saklama sınıfları ve doğrulama provası.'),
          meta: [[t('Son başarılı'), fresh.last_success_at ? date(fresh.last_success_at) : t('Kayıt yok')],
            [t('Sonraki'), backups.next_run ? date(backups.next_run) : '—']],
          route: 'backups', action: t('Yedekler')
        }),
        card({
          title: t('WAF'), subtitle: t('ModSecurity + CRS'), icon: 'waf',
          state: waf.mode === 'active' ? 'ready' : (waf.mode === 'detection' ? 'configured' : (waf.mode ? 'off' : 'unknown')),
          desc: t('Mod, CRS sürümü, kural isabetleri ve geçici istisnalar.'),
          meta: [[t('Mod'), waf.mode || '—'], [t('CRS'), waf.crs_version || '—']],
          route: 'waf', action: t('WAF')
        }),
        card({
          title: t('İzleme'), subtitle: t('Metrik ve uyarılar'), icon: 'health',
          state: health.exporter === 'up' ? 'ready' : 'unknown',
          desc: t('CPU, bellek, disk serileri; uyarı kuralları ve webhook durumu.'),
          meta: [[t('Dışa aktarıcı'), health.exporter === 'up' ? t('Çalışıyor') : health.exporter ? t('Yanıt vermiyor') : '—'],
            [t('Açık uyarı'), String((health.counts && health.counts.open) || 0)]],
          route: 'health', action: t('Sağlık & İzleme')
        }),
        card({
          title: t('Cloudflare'), subtitle: t('Tünel ve DNS'), icon: 'cloud',
          state: cf.tunnel_token_configured ? 'configured' : 'setup',
          desc: t('Dışa bağlantılı tünel; gelen port açılmaz. Token değerleri gösterilmez.'),
          meta: [[t('API token'), cf.api_token_configured ? t('Var') : t('Yok')],
            [t('Tünel token'), cf.tunnel_token_configured ? t('Var') : t('Yok')]],
          route: 'cloudflare', action: t('Cloudflare ayarları')
        }),
        card({
          title: t('Git / CI'), subtitle: t('Sürüm dağıtımı'), icon: 'layers',
          state: Number(deploys.total || 0) > 0 ? 'ready' : 'setup',
          desc: t('ZIP veya GitHub kaynağından sürüm dağıtımı ve geri alma.'),
          meta: [[t('Dağıtım kaydı'), String(deploys.total || 0)], [t('Kaynak'), 'zip · github · rollback']],
          route: 'jobs', action: t('İşlem listesi')
        })
      ].join('');
    }

    function paint() {
      if (!root) return;
      root.innerHTML = uiPageHead(t('UZANTILAR'), t('Uzantılar'),
        t('Birinci taraf modüller ve gerçek durumları. Üçüncü taraf imzalı katalog bu sürümde kapalı.'),
        '<button type="button" class="quiet" data-ext-reload>' + icon('refresh') + ' ' + esc(t('Yenile')) + '</button>') +
        (state.error ? '<div class="notice"><strong>' + esc(t('Durum alınamadı.')) + '</strong><p>' + esc(state.error) + '</p></div>' : '') +
        (state.loading && !Object.keys(state.data).length
          ? '<section class="panel">' + uiSkeleton(4, 3) + '</section>'
          : '<div class="ext-grid">' + cards() + '</div>') +
        '<p class="footnote">' + esc(t('Durum rozetleri mevcut uç noktalardan türetilir; bu sayfa hiçbir yapılandırmayı değiştirmez.')) + '</p>';
      var reload = root.querySelector('[data-ext-reload]');
      if (reload) reload.onclick = function () { load(); };
      uiPaintBars();
    }

    return {
      render: function (element) {
        root = element;
        paint();
        load();
        return { destroy: function () { state.destroyed = true; }, reload: function () { return load(); } };
      }
    };
  }

  var page = {
    key: 'extensions',
    label: N_('Uzantılar'),
    render: function (element, ctx) { return createView(ctx || {}).render(element); }
  };

  if (typeof window !== 'undefined') {
    if (window.KatmanPages && typeof window.KatmanPages.register === 'function') {
      window.KatmanPages.register('extensions', page);
    } else {
      window.KatmanViews = window.KatmanViews || {};
      window.KatmanViews.extensions = page;
    }
  }
}());
