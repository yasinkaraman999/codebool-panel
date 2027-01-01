/* Katman · Servisler (süper yönetici). GET /admin/host/services (host_api.py). */
(function () {
  'use strict';

  var STATE = { active: ['', N_('Çalışıyor')], partial: ['warn', N_('Bir kısmı çalışıyor')], inactive: ['bad', N_('Durdu')], failed: ['bad', N_('Hata')] };
  var EFFECT = {
    nginx: N_('Bütün siteler ve panel 1–2 saniye yanıt vermez. Ayar değişikliği için “Yeniden yükle” yeter ve kesinti yapmaz.'),
    php: N_('PHP siteleri 1–2 saniye yanıt vermez.'),
    mariadb: N_('Veritabanı kullanan siteler 5–15 saniye hata verir.'),
    postgresql: N_('Panel yaklaşık 10 saniye açılmaz; siteler etkilenmez.'),
    docker: N_('Node.js, Python ve Docker uygulamalarının hepsi kapanıp yeniden açılır; bir dakika sürebilir.'),
    redis: N_('Redis kullanan sitelerin önbelleği boşalabilir, ziyaretçiler yeniden giriş yapmak zorunda kalabilir.'),
    panel: N_('Panel 5–10 saniye kapanır; siteler etkilenmez.'),
    sftp: N_('Açık FTP bağlantıları kesilir.')
  };

  /* Written by the server; listed here for the translation. */
  var SERVER_TEXT = [N_('Alan adı kayıtları'), N_('Bu panel; 5–10 saniye kapanır'), N_('Bütün siteler ve panel'), N_('E-posta gönderme ve alma'), N_('E-posta imzası'), N_('FTP hesapları (port 2222)'), N_('Node.js, Python ve Docker uygulamaları'), N_('PHP (siteler)'), N_('Panel'), N_('Panelin açtığı PHP siteleri'), N_('Panelin kendi veritabanı'), N_('Parola deneyenleri engeller'), N_('Posta kutularına giriş'), N_('Sitelerin cron işleri'), N_('Sitelerin veritabanları'), N_('Sunucunun komut satırı'), N_('Veritabanı yönetim ekranı'), N_('Zamanlanmış görevler'), N_('Önbellek'), N_('Önbellek ve oturumlar'), N_('İstenmeyen posta süzgeci')];

  function span(s) {
    if (s === null || s === undefined) return '—';
    if (s < 120) return t('{n} saniye', { n: s });
    if (s < 7200) return t('{n} dakika', { n: Math.round(s / 60) });
    if (s < 172800) return t('{n} saat', { n: Math.round(s / 3600) });
    return t('{n} gün', { n: Math.round(s / 86400) });
  }

  function createView(request) {
    var root = null, state = { services: null, error: '', busy: '', log: null };

    function load() {
      return request('/admin/host/services').then(function (r) {
        state.services = r.services;
      }).catch(function (e) { state.error = e.message; }).then(paint);
    }

    function act(key, promise, done) {
      state.busy = key; state.error = ''; paint();
      return promise.then(function (d) { state.busy = ''; if (done) done(d); return load(); })
        .catch(function (e) { state.busy = ''; state.error = e.message; paint(); });
    }

    function restart(s, action) {
      var run = function () {
        act(s.key, request('/admin/host/services/' + s.key, 'POST', { action: action }), function (d) {
          tell(d.detached ? t('{ad} birkaç saniye içinde yeniden başlayacak.', { ad: s.label }) : t('{ad}: tamam, çalışıyor.', { ad: s.label }));
        });
      };
      if (action !== 'restart') { run(); return; }
      uiConfirm({ title: t('{ad} yeniden başlatılsın mı?', { ad: s.label }), body: t(EFFECT[s.key] || N_('Bu servis birkaç saniye çalışmaz.')), confirmLabel: N_('Yeniden başlat') })
        .then(function (ok) { if (ok) run(); });
    }

    function servicesHtml() {
      return '<section class="panel"><h2>' + esc(t('Servisler')) + '</h2><div class="tablewrap so-full"><table><thead><tr><th>' + esc(t('Servis')) + '</th><th>' + esc(t('Durum')) + '</th><th>' +
        esc(t('Açık kaldığı süre')) + '</th><th>' + esc(t('Bellek')) + '</th><th>' + esc(t('İşlem')) + '</th></tr></thead><tbody>' + state.services.map(function (s) {
          var st = STATE[s.state] || STATE.failed;
          return '<tr><td><strong>' + esc(t(s.label)) + '</strong><br><small class="muted">' + esc(t(s.purpose)) + '</small></td><td><span class="pill ' + st[0] + '">' + esc(t(st[1])) + '</span>' +
            (s.total > 1 ? ' <small class="muted">' + Number(s.running) + '/' + Number(s.total) + '</small>' : '') +
            '</td><td>' + esc(span(s.seconds)) + '</td><td>' + (s.memory ? Math.round(s.memory / 1048576) + ' MB' : '—') + '</td><td><div class="row">' +
            (s.state !== 'active' ? '<button type="button" class="quiet" data-act="start" data-key="' + esc(s.key) + '">' + esc(t('Başlat')) + '</button>' : '') +
            s.actions.map(function (a) {
              return '<button type="button" class="quiet" data-act="' + esc(a) + '" data-key="' + esc(s.key) + '">' + esc(state.busy === s.key ? t('Uygulanıyor…') : a === 'reload' ? t('Yeniden yükle') : t('Yeniden başlat')) + '</button>';
            }).join('') + '<button type="button" class="quiet" data-log="' + esc(s.key) + '">' + esc(t('Günlük')) + '</button></div></td></tr>' +
            (state.log && state.log.key === s.key ? '<tr><td colspan="5"><pre class="cmd-out">' + esc(state.log.text || t('Günlük boş.')) + '</pre></td></tr>' : '');
        }).join('') + '</tbody></table></div></section>';
    }

    function paint() {
      if (!root) return;
      var problem = state.error ? '<p class="notice danger" role="alert">' + esc(state.error) + '</p>' : '';
      if (!state.services) { root.innerHTML = '<section class="panel">' + (problem || '<p class="empty">' + esc(t('Yükleniyor…')) + '</p>') + '</section>'; return; }
      root.innerHTML = problem + servicesHtml();
      bind();
    }

    function bind() {
      var find = function (key) { return state.services.filter(function (s) { return s.key === key; })[0]; };
      root.querySelectorAll('[data-act]').forEach(function (b) { b.disabled = Boolean(state.busy); b.onclick = function () { restart(find(b.dataset.key), b.dataset.act); }; });
      root.querySelectorAll('[data-log]').forEach(function (b) {
        b.onclick = function () {
          if (state.log && state.log.key === b.dataset.log) { state.log = null; paint(); return; }
          request('/admin/host/services/' + b.dataset.log + '/log').then(function (d) { state.log = { key: b.dataset.log, text: d.log }; paint(); })
            .catch(function (e) { state.error = e.message; paint(); });
        };
      });
    }

    return { render: function (element) { root = element; paint(); load(); return { destroy: function () { root = null; } }; } };
  }

  void SERVER_TEXT;
  window.KatmanPages.register('host-services', { key: 'host-services', label: N_('Servisler'),
    render: function (element, ctx) { return createView((ctx && ctx.request) || api).render(element); } });
}());
