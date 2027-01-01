/* Katman · Dosya Yöneticisi › Disk kullanımı (yalnız süper yönetici).
 *
 * GET /admin/disk-usage          müşteri, abonelik ve sistem dağılımı
 * GET /admin/disk-usage/folder   bir klasörün içi (ad ve boyut; içerik okunmaz)
 * Ölçümü root işi yapar (cloudpanel-disk-usage, iki saatte bir). docs/disk-usage.md
 */
(function () {
  'use strict';

  /* Written by the server; listed here for the translation. */
  void [N_('İşletim sistemi ve programlar'), N_('Ubuntu, nginx, PHP sürümleri ve kurulu paketler.'),
    N_('Takas alanı (swap)'), N_('Bellek dolunca kullanılan ayrılmış alan; dosyaların boyu sabittir.'),
    N_('Snap uygulamaları'), N_('Ubuntu\'nun snap ile kurduğu programlar ve indirdiği paketler.'),
    N_('CloudPanel programı ve kendi günlük yedekleri.'), N_('Bu panel'), N_('Panelin programı, önceki sürümleri ve kendi verisi.'),
    N_('Docker imajları ve konteynerler'), N_('Uygulamaların indirilen imajları; kalıcı dosyaları aboneliklerinde sayılır.'),
    N_('Yedekler'), N_('Bu sunucuda duran site, veritabanı ve posta yedekleri.'),
    N_('Veritabanı sunucuları'), N_('MariaDB ve PostgreSQL\'in ortak dosyaları; müşteri veritabanları aboneliklerinde sayılır.'),
    N_('Posta servisi'), N_('Posta sunucusunun kendi dosyaları; kutular aboneliklerinde sayılır.'),
    N_('Sistem günlükleri'), N_('Sunucunun ve servislerin günlükleri.'),
    N_('Önbellek ve geçici dosyalar'), N_('Paket önbelleği ve geçici klasörler.'),
    N_('Yönetici klasörü (/root)'), N_('root kullanıcısının dosyaları.'),
    N_('Sahipsiz klasörler'), N_('Hiçbir aboneliğe bağlı olmayan site, veritabanı ve posta klasörleri.'),
    N_('Diğer'), N_('Yukarıdakilerin dışında kalanlar.'),
    N_('Disk henüz ölçülmedi. “Şimdi ölç” ile başlatın.'), N_('Bu klasör son ölçümde yok ya da 1 MB\'tan küçük.'), N_('Ölçüm başlatılamadı.')];
  var PARTS = [['files', N_('Dosyalar')], ['databases', N_('Veritabanı')], ['mail', N_('Posta')], ['apps', N_('Uygulamalar')], ['logs', N_('Günlükler')]];
  /* The coloured bar: a fixed order, so a colour always means the same thing. */
  var GROUPS = [['customers', N_('Müşteriler ve siteler')], ['system', N_('Sistem')], ['swap', N_('Takas alanı (swap)')], ['docker', N_('Docker imajları ve konteynerler')],
    ['database', N_('Veritabanı sunucuları')], ['cloudpanel', 'CloudPanel'], ['panel', N_('Bu panel')], ['backups', N_('Yedekler')]];
  var FILE = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><path d="M6 3h8l4 4v14H6zM14 3v4h4"/></svg>';

  function size(n) { return n < 1024 ? '—' : uiSubFmtBytes(n); }
  function share(n, all) {
    var p = all > 0 ? n * 100 / all : 0;
    return p > 0 && p < 1 ? '<%1' : '%' + Math.round(p);
  }
  function groupOf(key) { return GROUPS.some(function (g) { return g[0] === key; }) ? key : 'system'; }

  /* One row everywhere: mark, name with a line under it, bar, size, share. */
  function row(o) {
    var inside = '<span class="du-mark">' + o.mark + '</span><span class="du-name"><b title="' + esc(o.name) + '">' + esc(o.name) + '</b>' + (o.note ? '<small title="' + esc(o.note) + '">' + esc(o.note) + '</small>' : '') + '</span>' +
      (o.top ? '<span class="du-bar" aria-hidden="true"><i data-pct="' + Math.max(1, Math.round(o.bytes * 100 / o.top)) + '"></i></span>' : '') +
      '<span class="du-size"><b>' + esc(size(o.bytes)) + '</b>' + (o.side ? '<small>' + esc(o.side) + '</small>' : '') + '</span><span class="du-go">' + (o.open ? icon('chevron') : '') + '</span>';
    return o.open ? '<button type="button" class="du-row ' + (o.cls || '') + '" ' + o.open + '>' + inside + '</button>' : '<div class="du-row ' + (o.cls || '') + '">' + inside + '</div>';
  }
  function dot(group) { return '<i class="du-dot du-c-' + group + '"></i>'; }

  /* mount(host, {onSite(siteId), onData(data)}) */
  function mount(host, ctx) {
    var gone = false, data = null, error = '', view = { kind: 'home' }, inside = null, unfolded = {}, allFiles = false, busy = 0, timer = null;

    function groups() {
      var sums = { customers: data.customers_bytes, system: data.unmeasured };
      data.server.forEach(function (b) { var g = groupOf(b.key); sums[g] = (sums[g] || 0) + b.bytes; });
      return GROUPS.map(function (g) { return { key: g[0], name: t(g[1]), bytes: sums[g[0]] || 0 }; });
    }

    function strip() {
      var d = data.disk, open = d.used + d.free, full = Math.round(d.used * 100 / open);
      return '<section class="panel du-strip"><div class="du-top"><div><strong>' + esc(size(d.used)) + '</strong> <span>' + esc(t('dolu')) + '</span></div><div><strong>' + esc(size(d.free)) + '</strong> <span>' + esc(t('boş')) + '</span></div>' +
        '<div class="du-when"><small>' + esc(busy ? t('Ölçülüyor…') : uiAgo(new Date(data.measured_at * 1000).toISOString())) + '</small><button type="button" data-measure' + (busy ? ' disabled' : '') + '>' + icon('refresh') + esc(t('Şimdi ölç')) + '</button></div></div>' +
        '<div class="du-stack" role="img" aria-label="' + esc(t('Diskin %{n} kadarı dolu', { n: full })) + '">' + groups().filter(function (g) { return g.bytes; }).map(function (g) {
          return '<i class="du-c-' + g.key + '" data-pct="' + (g.bytes * 100 / open) + '" title="' + esc(g.name + ' · ' + size(g.bytes) + ' · ' + share(g.bytes, d.used)) + '"></i>';
        }).join('') + '</div></section>';
    }

    function subscriptions() {
      var html = data.subscriptions.map(function (s) {
        var on = !!unfolded[s.id];
        var parts = PARTS.filter(function (p) { return s.parts[p[0]] >= 102400; }).sort(function (a, b) { return s.parts[b[0]] - s.parts[a[0]]; }).map(function (p) { return t(p[1]) + ' ' + size(s.parts[p[0]]); });
        return row({ mark: icon('user'), name: s.name || t('Adsız abonelik'), note: [s.customer || t('Müşterisiz')].concat(parts).join(' · '), bytes: s.bytes,
          side: t('plan {n}', { n: s.limit_mb ? uiBytes(s.limit_mb) : t('Sınırsız') }), cls: 'du-fold', open: s.sites.length ? 'data-fold="' + esc(s.id) + '" aria-expanded="' + on + '"' : '' }) + (on ? '<div class="du-sites">' + s.sites.map(site).join('') + '</div>' : '');
      }).join('') + data.loose_sites.map(site).join('');
      return html || '<p class="muted">' + esc(t('Henüz abonelik yok.')) + '</p>';
    }
    function site(i) { return row({ mark: icon('folder'), name: i.name, bytes: i.bytes, open: 'data-open-site="' + esc(i.id) + '"' }); }

    function card(title, group, bytes, body) {
      return '<section class="panel du-card"><header>' + (group ? dot(group) : '') + '<h2>' + esc(title) + '</h2>' + (bytes ? '<b>' + esc(size(bytes)) + '</b>' : '') + '</header>' + body + '</section>';
    }

    function home() {
      var used = data.disk.used, server = groups().filter(function (g) { return g.key !== 'customers' && g.bytes; }).sort(function (a, b) { return b.bytes - a.bytes; });
      var files = data.files.slice(0, allFiles ? 40 : 6);
      var serverCard = card(t('Sunucu'), '', used - data.customers_bytes, server.map(function (g) {
          return row({ mark: dot(g.key), name: g.name, bytes: g.bytes, side: share(g.bytes, used), top: server[0].bytes, open: 'data-group="' + g.key + '"' });
        }).join(''));
      return '<div class="du-cols"><div>' + card(t('Müşteriler ve abonelikler'), 'customers', data.customers_bytes, subscriptions()) +
        card(t('En büyük dosyalar'), '', 0, files.map(function (f) {
          var cut = f.path.lastIndexOf('/');
          return row({ mark: FILE, name: f.path.slice(cut + 1), note: t(f.owner) + ' · ' + (f.path.slice(0, cut) || '/'), bytes: f.bytes, open: 'data-folder="' + esc(f.path.slice(0, cut) || '/') + '"' });
        }).join('') + (data.files.length > 6 ? '<button type="button" class="linkish du-more" data-all>' + esc(allFiles ? t('Daha az göster') : t('Tümünü göster ({n})', { n: data.files.length })) + '</button>' : '')) + '</div><div>' + serverCard + '</div></div>';
    }

    /* What a group is made of: its parts first, the folders of a part next. */
    function group() {
      var found = data.server.filter(function (b) { return view.bucket ? b.key === view.bucket : groupOf(b.key) === view.key; });
      var name = view.bucket ? t(found[0].name) : t(GROUPS.filter(function (g) { return g[0] === view.key; })[0][1]);
      var items = [];
      if (found.length > 1) {
        items = found.map(function (b) { return { mark: icon('layers'), name: t(b.name), note: t(b.note), bytes: b.bytes, open: 'data-bucket="' + esc(b.key) + '"' }; });
        if (data.unmeasured >= 1048576) items.push({ mark: icon('layers'), name: t('Dosyalarda görünmeyen'), note: t('Silinmiş ama hâlâ açık dosyalar ve dosya sisteminin kendi kayıtları.'), bytes: data.unmeasured });
      } else if (found.length) {
        items = found[0].folders.map(function (f) { return { mark: f.folder ? icon('folder') : FILE, name: f.path === '/' ? t('Kalan klasörler') : f.path, bytes: f.bytes, open: f.folder ? 'data-folder="' + esc(f.path) + '"' : '' }; });
      }
      var trail = view.bucket && groupOf(view.bucket) === 'system' ? [['data-group="system"', t('Sistem')]] : [];
      var page = found.length === 1 && found[0].page;
      return drill(trail, name, found.length === 1 ? t(found[0].note) : '', items, page ? '<button type="button" data-page="' + esc(page) + '">' + esc(page === 'docker' ? t('Docker sayfasını aç') : t('Yedekler sayfasını aç')) + '</button>' : '');
    }

    function folder() {
      var parts = view.path === '/' ? [] : view.path.slice(1).split('/'), at = '', trail = [];
      if (parts.length) trail.push(['data-folder="/"', '/']);
      parts.slice(0, -1).forEach(function (p) { at += '/' + p; trail.push(['data-folder="' + esc(at) + '"', p]); });
      var items = !inside ? null : inside.items.map(function (i) {
        return { mark: i.folder ? icon('folder') : FILE, name: i.name, note: i.owner && i.owner !== inside.owner ? t(i.owner) : '', bytes: i.bytes, open: i.opens ? 'data-folder="' + esc(i.path) + '"' : '' };
      }).concat(inside.rest >= 1048576 ? [{ mark: icon('layers'), name: t('Küçük klasör ve dosyalar'), bytes: inside.rest }] : []);
      return drill(trail, parts[parts.length - 1] || '/', inside ? [size(inside.bytes), t('{n} dosya', { n: uiFmtCount(inside.files) }), t(inside.owner)].filter(Boolean).join(' · ') : '', items, '');
    }

    function drill(trail, name, note, items, action) {
      var all = 0, top = 1;
      (items || []).forEach(function (i) { all += i.bytes; top = Math.max(top, i.bytes); });
      return '<section class="panel du-card du-drill"><nav class="du-path" aria-label="' + esc(t('Konum')) + '">' + [['data-home', t('Disk kullanımı')]].concat(trail).map(function (x) { return '<button type="button" class="linkish" ' + x[0] + '>' + esc(x[1]) + '</button>'; }).join('<i>/</i>') + '<i>/</i><strong>' + esc(name) + '</strong></nav>' +
        (note || action ? '<div class="du-about"><p>' + esc(note) + '</p>' + action + '</div>' : '') +
        (items ? items.map(function (i) { return row(Object.assign({ side: share(i.bytes, all), top: top }, i)); }).join('') || '<p class="muted">' + esc(t('İçinde 1 MB\'tan büyük klasör ya da 10 MB\'tan büyük dosya yok.')) + '</p>' : error ? '<div class="notice warn">' + esc(t(error)) + '</div>' : uiSkeleton(6, 3)) + '</section>';
    }

    function paint() {
      if (gone) return;
      host.innerHTML = '<div class="du">' + (data ? strip() + (view.kind === 'group' ? group() : view.kind === 'folder' ? folder() : home()) :
        '<section class="panel">' + (error ? '<div class="notice warn">' + esc(t(error)) + '</div><button type="button" data-measure' + (busy ? ' disabled' : '') + '>' + esc(busy ? t('Ölçülüyor…') : t('Şimdi ölç')) + '</button>' : uiSkeleton(8, 3)) + '</section>') + '</div>';
      host.querySelectorAll('[data-pct]').forEach(function (el) { el.style.width = el.dataset.pct + '%'; });
    }
    function show(next) {
      view = next; inside = null; error = ''; paint();
      if (next.kind !== 'folder') return;
      api('/admin/disk-usage/folder?path=' + encodeURIComponent(next.path)).then(function (d) { if (view === next) { inside = d; paint(); } })
        .catch(function (e) { if (view === next) { error = e.message; paint(); } });
    }
    function load() {
      return api('/admin/disk-usage').then(function (d) {
        if (gone) return null;
        data = d; error = '';
        if (ctx.onData) ctx.onData(d);
        return d;
      });
    }
    function wait(before, tries) {
      timer = setTimeout(function () {
        load().catch(function () { return null; }).then(function (d) {
          if (gone) return;
          if (d && d.measured_at !== before) { busy = 0; show(view); tell(t('Disk yeniden ölçüldü.')); }
          else if (tries > 0) wait(before, tries - 1);
          else { busy = 0; paint(); tell(t('Ölçüm sürüyor; biraz sonra sayfayı yenileyin.'), true); }
        });
      }, 4000);
    }

    host.onclick = function (e) {
      var b = e.target.closest('button');
      if (!b || b.disabled) return;
      var d = b.dataset;
      if (d.measure !== undefined) {
        busy = 1; paint();
        api('/admin/disk-usage/measure', 'POST', {}).then(function () { wait(data ? data.measured_at : 0, 60); })
          .catch(function (x) { busy = 0; paint(); tell(t(x.message), true); });
      } else if (d.home !== undefined) show({ kind: 'home' });
      else if (d.folder) show({ kind: 'folder', path: d.folder });
      else if (d.group) show({ kind: 'group', key: d.group });
      else if (d.bucket) show({ kind: 'group', key: groupOf(d.bucket), bucket: d.bucket });
      else if (d.page) uiGo(d.page);
      else if (d.openSite) ctx.onSite(d.openSite);
      else if (d.all !== undefined) { allFiles = !allFiles; paint(); }
      else if (d.fold) { unfolded[d.fold] = !unfolded[d.fold]; paint(); var again = host.querySelector('[data-fold="' + d.fold + '"]'); if (again) again.focus(); }
    };
    paint();
    load().then(paint).catch(function (e) { if (!gone) { error = e.message; paint(); } });
    return { destroy: function () { gone = true; clearTimeout(timer); host.onclick = null; } };
  }

  window.KatmanDiskUsage = { mount: mount };
})();
