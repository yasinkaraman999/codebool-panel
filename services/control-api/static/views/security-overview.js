/* Katman · Güvenlik Özeti (süper yönetici).
 * GET /admin/security/overview: puan, yapılacaklar, sorunsuz olanlar.
 */
(function () {
  'use strict';

  var GROUPS = [['login', N_('Girişler')], ['server', N_('Sunucu')], ['sites', N_('Siteler')], ['protection', N_('Koruma')]];
  var PILL = { bad: ['bad', N_('Önemli')], warn: ['warn', N_('Düzeltin')], tip: ['', N_('Öneri')], unknown: ['', N_('Okunamadı')], ok: ['', N_('Tamam')] };

  /* Written by the server; listed here for the translation. */
  var SERVER_TEXT = [N_('Beklenmeyen root komutu'), N_('Bekleyen güvenlik güncellemeleri'), N_('Bir site yasak bağlantı denedi'), N_('Bir site çok fazla e-posta gönderiyor'), N_('CloudPanel arayüzü açık'), N_('Desteği bitmek üzere olan PHP'), N_('Desteği bitmiş PHP'), N_('Doğru parola, izinsiz adres'), N_('Doğrulanmamış CloudPanel sürümü'), N_('Güvenlik duvarı'), N_('Hatalı panel girişleri'), N_('Nginx'), N_('Otomatik güvenlik güncellemeleri'), N_('PHP sürümleri'), N_('Paket listesi yaşı'), N_('Panele giriş adresleri'), N_('Root SSH girişi'), N_('SSH parola girişi'), N_('SSL sertifikasının süresi doluyor'), N_('SSL’i olmayan alan adları'), N_('Site sıkılaştırması eksik'), N_('Siteler arası duvar'), N_('Siteler arası duvar bozuk'), N_('Sunucu denetimi'), N_('Sunucu sıkılaştırması eksik'), N_('Uyarı bildirimleri'), N_('Web güvenlik duvarı (WAF)'), N_('WordPress güvenliği'), N_('Yedek'), N_('Yedeğin sunucu dışında kopyası'), N_('Yeni ya da değişmiş PHP dosyası'), N_('Yeniden başlatma'), N_('Yönetici iki adımlı doğrulama'), N_('Zararlı dosya taraması'), N_('Zararlı dosya taraması yarım kaldı'), N_('Zararlı dosya şüphesi')];

  function go(link) {
    var parts = link.split(':');
    if (parts[0] === 'settings' && parts[1]) window.KatmanSettingsSection = parts[1];
    uiGo(parts[0]);
  }

  function row(item) {
    var status = PILL[item.status] || PILL.unknown;
    return '<li class="su-check ' + esc(item.status === 'tip' ? 'unknown' : item.status) + '"><div class="so-text"><strong>' + esc(t(item.label)) +
      '</strong><small>' + esc(t(item.detail)) + '</small></div>' +
      (item.status === 'ok' ? '' : '<span class="pill ' + status[0] + '">' + esc(t(status[1])) + (item.weight ? ' −' + Number(item.weight) : '') + '</span>') +
      (item.link && item.status !== 'ok' ? '<button type="button" class="quiet" data-so-go="' + esc(item.link) + '">' + esc(t('Aç')) + '</button>' : '') + '</li>';
  }

  function createView(request) {
    var root = null, data = null, error = '', busy = false;

    function load() {
      busy = true; paint();
      request('/admin/security/overview').then(function (d) { data = d; error = ''; })
        .catch(function (e) { error = e.message; })
        .then(function () { busy = false; paint(); });
    }

    function paint() {
      if (!root) return;
      if (!data) {
        root.innerHTML = '<section class="panel"><p class="' + (error ? 'notice danger' : 'empty') + '">' + esc(error || t('Yükleniyor…')) + '</p></section>';
        return;
      }
      var open = data.findings.filter(function (x) { return x.status !== 'ok'; });
      var fine = data.findings.filter(function (x) { return x.status === 'ok'; });
      var bad = open.some(function (x) { return x.status === 'bad'; });
      var tone = data.score >= 85 && !bad ? 'good' : data.score >= 60 ? 'mid' : 'low';
      root.innerHTML = '<section class="panel so-head"><div class="so-score ' + tone + '"><strong>' + Number(data.score) + '</strong><span>/ 100</span></div><div><h2>' +
        esc(tone === 'good' ? t('Durum iyi') : tone === 'mid' ? t('Düzeltilecek şeyler var') : t('Dikkat gerekiyor')) + '</h2><p class="muted">' +
        esc(open.length ? t('{n} madde bekliyor, en önemlisi en üstte. Her madde puandan düştüğü kadar yazar.', { n: open.length }) : t('Bekleyen madde yok.')) + '</p></div>' +
        '<button type="button" class="quiet" data-so-reload' + (busy ? ' disabled' : '') + '>' + esc(busy ? t('Yükleniyor…') : t('Yenile')) + '</button></section>' +
        (error ? '<p class="notice danger">' + esc(error) + '</p>' : '') +
        (open.length ? '<section class="panel"><h3>' + esc(t('Yapılacaklar')) + '</h3><ul class="su-checks">' + open.map(row).join('') + '</ul></section>' : '') +
        '<section class="panel"><h3>' + esc(t('Sorunsuz')) + '</h3><div class="so-groups">' + GROUPS.map(function (g) {
          var items = fine.filter(function (x) { return x.group === g[0]; });
          return items.length ? '<div><h4>' + esc(t(g[1])) + '</h4><ul class="su-checks">' + items.map(row).join('') + '</ul></div>' : '';
        }).join('') + '</div></section>';
      root.querySelectorAll('[data-so-go]').forEach(function (b) { b.onclick = function () { go(b.dataset.soGo); }; });
      root.querySelector('[data-so-reload]').onclick = load;
    }

    return { render: function (element) { root = element; load(); return { destroy: function () { root = null; } }; } };
  }

  void SERVER_TEXT;
  window.KatmanPages.register('security-overview', { key: 'security-overview', label: N_('Güvenlik Özeti'),
    render: function (element, ctx) { return createView((ctx && ctx.request) || api).render(element); } });
}());
