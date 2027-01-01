/* Katman · Sunucu › Node.js, Python ve .NET: bütün uygulamalar ve kurulu sürümler.
 *
 * GET /node/apps (süper yönetici, bayi), GET/POST/DELETE /node/versions
 * (yalnız süper yönetici) — node_api.py, docs/node-apps.md.
 */
(function () {
  'use strict';

  var STATES = { running: [N_('Çalışıyor'), ''], starting: [N_('Başlıyor'), 'warn'], stopped: [N_('Durduruldu'), 'neutral'],
    crashing: [N_('Çöküyor'), 'bad'], no_port: [N_('Porta cevap vermiyor'), 'bad'] };

  function day(text) { return text ? new Date(text + 'T12:00:00').toLocaleDateString('tr-TR', { day: 'numeric', month: 'long', year: 'numeric' }) : ''; }

  function page(host, me, kind) {
    var python = kind === 'python', net = kind === 'dotnet', title = python ? 'Python' : net ? '.NET' : 'Node.js';
    var gone = false, timer = null, apps = null, info = null, error = '', busy = '', all = false;
    var boss = me && me.role === 'superadmin';

    function appRows() {
      return apps.map(function (a) {
        var label = STATES[a.live.state] || STATES.stopped, id = esc(a.domain_id);
        return '<tr><td><button type="button" class="linkish" data-open="' + id + '">' + esc(a.hostname) + '</button><small class="node-sub">' + esc(a.owner || '') + '</small></td>' +
          '<td>' + uiPill(t(label[0]), label[1]) + '</td><td class="node-num">' + esc(a.live.version || (net ? a.version || '—' : python ? a.version : a.node_major)) + '</td><td>' + esc(a.port) + '</td>' +
          '<td class="node-num">' + esc(a.live.memory ? uiSubFmtBytes(a.live.memory) + (a.live.cpu === null || a.live.cpu === undefined ? '' : ' · %' + String(a.live.cpu).replace('.', ',')) : '—') + '</td>' +
          '<td><div class="wr-actions">' + (a.enabled ? '<button type="button" class="quiet" data-do="restart" data-id="' + id + '">' + esc(t('Yeniden başlat')) + '</button><button type="button" class="quiet danger" data-do="stop" data-id="' + id + '">' + esc(t('Durdur')) + '</button>'
            : '<button type="button" class="quiet" data-do="start" data-id="' + id + '">' + esc(t('Başlat')) + '</button>') + '</div></td></tr>';
      }).join('');
    }
    function table(heads, rows) {
      return '<div class="tablewrap node-page"><table><thead><tr>' + heads.map(function (h) { return '<th>' + esc(h) + '</th>'; }).join('') + '</tr></thead><tbody>' + rows + '</tbody></table></div>';
    }

    function name(major) { return major === 'sdk' ? t('Derleme aracı (SDK)') : title + ' ' + major; }
    function support(v) {
      if (net && v.ends && Date.parse(v.ends) < Date.now()) return uiPill(t('Desteği bitti'), 'neutral') + ' <small class="muted">' + esc(day(v.ends)) + '</small>';
      if (python) return Date.parse(v.ends) < Date.now() ? uiPill(t('Desteği bitti'), 'bad') : '<small class="muted">' + esc(t('{tarih} tarihine kadar', { tarih: day(v.ends) })) + '</small>';
      if (!v.ends) return v.lts ? uiPill(t('Uzun destekli'), '') : uiPill(t('Kısa destekli'), 'warn');
      if (Date.parse(v.ends) < Date.now()) return uiPill(t('Desteği bitti'), 'bad');
      return uiPill(v.lts ? t('Uzun destekli') : t('Yeni'), v.lts ? '' : 'neutral') + ' <small class="muted">' + esc(t('{tarih} tarihine kadar', { tarih: day(v.ends) })) + '</small>';
    }
    function versionRows(running) {
      return info.versions.filter(function (v) { return all || net || v.installed || (python || v.lts) && !(v.ends && Date.parse(v.ends) < Date.now()); }).map(function (v) {
        var held = net && info.sdk && info.sdk.installed && parseFloat(info.sdk.installed) === parseFloat(v.major);
        var newer = v.installed && v.version && v.installed !== v.version;
        var button = !v.installed ? '<button type="button" class="quiet" data-install="' + v.major + '"' + (running ? ' disabled' : '') + '>' + esc(t('Kur')) + '</button>'
          : (newer ? '<button type="button" class="primary" data-install="' + v.major + '"' + (running ? ' disabled' : '') + '>' + esc(t('{surum} sürümüne güncelle', { surum: v.version })) + '</button>' : '') +
            '<button type="button" class="quiet danger" data-remove="' + v.major + '"' + (running || v.sites || held ? ' disabled' : '') + (v.sites ? ' title="' + esc(t('Bu sürümü kullanan site var')) + '"' : held ? ' title="' + esc(t('Derleme aracı bu sürümü kullanıyor')) + '"' : '') + '>' + esc(t('Kaldır')) + '</button>';
        return '<tr><td><strong>' + title + ' ' + esc(v.major) + '</strong></td><td class="node-num">' + esc(v.installed || '—') + '</td><td>' + support(v) + '</td><td>' + esc(v.sites || '—') + '</td><td><div class="wr-actions">' + button + '</div></td></tr>';
      }).join('');
    }

    /* .NET: what builds source code; compiled uploads run without it. */
    function sdkRow(running) {
      var s = info.sdk, off = running ? ' disabled' : '';
      if (!net || !s) return '';
      return '<tr><td><strong>' + esc(t('Derleme aracı (SDK)')) + '</strong><small class="node-sub">' + esc(t('kaynak koddan derlemek için, yaklaşık 540 MB')) + '</small></td><td class="node-num">' + esc(s.installed || '—') + '</td><td><small class="muted">' + esc(t('6.0’dan yenisine bütün sürümleri derler')) + '</small></td><td>—</td><td><div class="wr-actions">' +
        (!s.installed ? '<button type="button" class="quiet" data-install="sdk"' + off + '>' + esc(t('Kur')) + '</button>'
          : (s.version && s.version !== s.installed ? '<button type="button" class="primary" data-install="sdk"' + off + '>' + esc(t('{surum} sürümüne güncelle', { surum: s.version })) + '</button>' : '') +
            '<button type="button" class="quiet danger" data-remove="sdk"' + off + '>' + esc(t('Kaldır')) + '</button>') + '</div></td></tr>';
    }

    function versions() {
      if (!boss) return '';
      if (!info) return '<section class="panel"><h2>' + esc(t('Sürümler')) + '</h2>' + uiSkeleton(3, 4) + '</section>';
      var job = info.job, running = job && job.status === 'running';
      var note = running ? '<div class="notice"><p>' + esc(job.verb === 'install' ? t('{ad} kuruluyor; bir iki dakika sürer.', { ad: name(job.major) }) : t('{ad} kaldırılıyor.', { ad: name(job.major) })) + '</p></div>'
        : job && job.status === 'failed' ? '<div class="notice danger"><strong>' + esc(t('Son sürüm işlemi tamamlanamadı')) + '</strong><p>' + esc(job.message || '') + '</p></div>' : '';
      return '<section class="panel"><div class="panel-head"><h2>' + esc(t('Sürümler')) + '</h2>' + (net ? '' : '<button type="button" class="quiet" data-all>' + esc(all ? t('Az göster') : t('Eski sürümleri de göster')) + '</button>') + '</div>' +
        '<p class="muted">' + esc(net ? t('Hangi sürümün gerektiğini proje kendisi söyler; eski ve yeni sürümler yan yana kurulu durabilir. Desteği biten sürüm çalışır ama artık güvenlik düzeltmesi almaz. Güncelleme, o sürümü kullanan uygulamaları yeniden başlatır.') : t('Bütün siteler buradaki sürümleri ortak kullanır; her site kendi sürümünü seçer. Güncelleme, o sürümü kullanan uygulamaları yeniden başlatır.')) + '</p>' + note +
        table([t('Sürüm'), t('Kurulu'), t('Destek'), t('Site'), ''], sdkRow(running) + versionRows(running)) + '</section>';
    }

    function paint() {
      if (gone) return;
      var list = apps === null ? uiSkeleton(4, 6) : apps.length ? table([t('Site'), t('Durum'), t('Sürüm'), t('Port'), t('Kullanım'), ''], appRows())
        : uiEmpty(t('{ad} uygulaması yok', { ad: title }), t('Alan adı eklerken site türü olarak {ad} seçin ya da var olan bir sitenin türünü değiştirin.', { ad: title }), '<button type="button" class="quiet" data-go="subscriptions">' + esc(t('Abonelikleri aç')) + '</button>');
      host.innerHTML = uiPageHead(t('SUNUCU YÖNETİMİ'), title, t('Sitelerdeki {ad} uygulamaları ve sunucuda kurulu sürümler.', { ad: title }), '<button type="button" class="quiet" data-refresh>' + esc(t('Yenile')) + '</button>') +
        (error ? '<div class="notice danger" role="alert"><p>' + esc(error) + '</p></div>' : '') +
        '<section class="panel"><h2>' + esc(t('Uygulamalar')) + '</h2>' + list + '</section>' + versions();
      if (busy) host.querySelectorAll('button').forEach(function (b) { b.disabled = true; });
    }

    function load() {
      clearTimeout(timer);
      if (gone || !host.isConnected) return Promise.resolve();
      return Promise.all([api('/' + kind + '/apps'), boss ? api('/' + kind + '/versions') : null]).then(function (r) { apps = r[0].apps; info = r[1]; })
        .catch(function (e) { error = e.message; apps = apps || []; }).then(function () {
          paint();
          if (!gone) timer = setTimeout(load, info && info.job && info.job.status === 'running' ? 4000 : 15000);
        });
    }
    function act(work) {
      busy = '1'; error = ''; paint();
      work.catch(function (e) { error = e.message; }).then(function () { busy = ''; return load(); });
    }

    host.onclick = function (e) {
      var b = e.target.closest('button');
      if (!b || b.disabled) return;
      var d = b.dataset;
      if (d.open) window.KatmanOpenDomainTab(d.open, kind);
      else if (d.go) uiGo(d.go);
      else if (d.refresh !== undefined) { error = ''; load(); }
      else if (d.all !== undefined) { all = !all; paint(); }
      else if (d.install) act(api('/' + kind + '/versions', 'POST', { major: kind === 'node' ? Number(d.install) : d.install }));
      else if (d.remove) uiConfirm({ title: N_('Sürüm kaldırılsın mı?'), body: t('{ad} sunucudan silinir. İsterseniz sonra yeniden kurabilirsiniz.', { ad: name(d.remove) }), confirmLabel: N_('Kaldır'), danger: true })
        .then(function (ok) { if (ok) act(api('/' + kind + '/versions/' + d.remove, 'DELETE')); });
      else if (d.do === 'stop') uiConfirm({ title: N_('Uygulama durdurulsun mu?'), body: t('Ziyaretçiler siteyi açamaz. Siz başlatana kadar kapalı kalır.'), confirmLabel: N_('Durdur'), danger: true })
        .then(function (ok) { if (ok) act(api('/domains/' + d.id + '/' + kind + '/stop', 'POST', {})); });
      else if (d.do) act(api('/domains/' + d.id + '/' + kind + '/' + d.do, 'POST', {}));
    };
    paint();
    load();
    return { destroy: function () { gone = true; clearTimeout(timer); host.onclick = null; } };
  }

  window.KatmanPages.register('nodejs', { key: 'nodejs', label: 'Node.js', render: function (element, ctx) { return page(element, ctx && ctx.me, 'node'); } });
  window.KatmanPages.register('dotnet', { key: 'dotnet', label: '.NET', render: function (element, ctx) { return page(element, ctx && ctx.me, 'dotnet'); } });
  window.KatmanPages.register('python', { key: 'python', label: 'Python', render: function (element, ctx) { return page(element, ctx && ctx.me, 'python'); } });
}());
