/* Katman · Kaynak kullanımı (Sağlık & İzleme sayfasının bölümü).
 *
 * /admin/resources: kök toplayıcının dakikalık ölçümü (systemd cgroup v2:
 * servis, konteyner ve site başına RAM, takas, CPU) + abonelik eşlemesi.
 * Sağlık sayfası her 60 sn yeniden çizildiğinde bu bölüm önbellekten anında
 * boyanır, ardından arka planda tazelenir; seçilen aralık korunur.
 */
(function () {
  'use strict';

  var CATEGORY_ORDER = ['site', 'database', 'mail', 'web', 'panel', 'dns', 'system'];
  var CATEGORY = {
    site: N_('Abonelikler'), database: N_('Veritabanı'), mail: N_('Posta'), web: N_('Web sunucu'),
    panel: N_('Panel'), dns: N_('DNS'), system: N_('Sistem')
  };
  var RANGES = [['1h', N_('1 saat')], ['24h', N_('24 saat')], ['7d', N_('7 gün')], ['30d', N_('30 gün')]];
  var KIND = { php: N_('PHP'), node: N_('Node.js'), python: N_('Python'), dotnet: '.NET', static: N_('Statik') };
  var state = { range: '1h', data: null, error: '', loading: false, at: 0, showAll: false, open: {}, summary: null };
  var host = null;

  function e(value) {
    return String(value == null ? '' : value).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }

  function mb(bytes) {
    var value = (Number(bytes) || 0) / 1048576;
    if (value >= 1024) return (value / 1024).toLocaleString('tr-TR', { maximumFractionDigits: 2 }) + ' GB';
    return value.toLocaleString('tr-TR', { maximumFractionDigits: value < 10 ? 1 : 0 }) + ' MB';
  }

  function pct(value, digits) {
    if (value == null || isNaN(Number(value))) return '—';
    return '%' + Number(value).toLocaleString('tr-TR', { maximumFractionDigits: digits == null ? 1 : digits });
  }

  function swatch(category) {
    return '<span class="res-swatch res-c-' + e(category) + '" aria-hidden="true"></span>';
  }

  function spark(points, label, unit) {
    if (!points || points.length < 2) return '<span class="muted res-nodata">' + e(t('veri birikiyor')) + '</span>';
    var values = points.map(function (p) { return Number(p[1]) || 0; });
    var max = Math.max.apply(null, values), min = Math.min.apply(null, values);
    var range = max - min || 1, width = 120, height = 28;
    var step = width / (points.length - 1);
    var path = points.map(function (p, i) {
      var y = height - 3 - ((Number(p[1]) - min) / range) * (height - 6);
      return (i ? 'L' : 'M') + (i * step).toFixed(1) + ',' + y.toFixed(1);
    }).join(' ');
    var fmt = unit === 'bytes' ? mb : function (v) { return pct(v, 2); };
    var hits = points.map(function (p, i) {
      var when = new Date(Number(p[0]) * 1000).toLocaleString('tr-TR', { hour12: false });
      return '<rect x="' + Math.max(0, i * step - step / 2).toFixed(1) + '" y="0" width="' +
        Math.max(step, 1).toFixed(1) + '" height="' + height + '"><title>' + e(when) + ' · ' +
        e(fmt(p[1])) + '</title></rect>';
    }).join('');
    return '<svg class="res-spark" viewBox="0 0 ' + width + ' ' + height + '" role="img" aria-label="' +
      e(t('{ad}: en düşük {min}, en yüksek {max}, son {son}', { ad: label, min: fmt(min), max: fmt(max), son: fmt(values[values.length - 1]) })) +
      '"><path d="' + path + '" fill="none" stroke="currentColor" stroke-width="2" stroke-linejoin="round"' +
      ' stroke-linecap="round"/><g class="res-hit">' + hits + '</g></svg>';
  }

  /* CSP refuses style attributes in markup, so sizes are set after paint. */
  function paintBars(root) {
    root.querySelectorAll('[data-w]').forEach(function (el) { el.style.width = el.dataset.w + '%'; });
    root.querySelectorAll('[data-basis]').forEach(function (el) { el.style.flexBasis = el.dataset.basis + '%'; });
  }

  function meter(value, max, category) {
    var width = max > 0 ? Math.max(1.5, Math.min(100, (value / max) * 100)) : 0;
    return '<span class="res-meter" aria-hidden="true"><span class="res-c-' + e(category) +
      '" data-w="' + width.toFixed(1) + '"></span></span>';
  }

  function compositionBar(data) {
    var hostInfo = data.host || {};
    var total = Number(hostInfo.memory_total) || 0;
    var cats = data.categories || {};
    if (!total) return '';
    var parts = [];
    var accounted = 0;
    CATEGORY_ORDER.forEach(function (key) {
      var value = cats[key] ? Number(cats[key].memory_bytes) || 0 : 0;
      accounted += value;
      parts.push({ key: key, label: t(CATEGORY[key]), value: value });
    });
    var cache = Math.max(0, Number(hostInfo.cache) || 0);
    var free = Math.max(0, Number(hostInfo.memory_free) || 0);
    var other = Math.max(0, total - accounted - cache - free);
    parts.push({ key: 'other', label: t('Çekirdek ve diğer'), value: other });
    parts.push({ key: 'cache', label: t('Dosya önbelleği'), value: cache });
    parts.push({ key: 'free', label: t('Boş'), value: free });
    var sum = parts.reduce(function (acc, p) { return acc + p.value; }, 0) || total;
    var segments = parts.filter(function (p) { return p.value > 0; }).map(function (p) {
      var share = p.value / sum * 100;
      return '<span class="res-seg res-c-' + e(p.key) + '" data-basis="' + share.toFixed(2) +
        '" title="' + e(p.label + ': ' + mb(p.value) + ' (' + pct(share) + ')') + '">' +
        (share >= 9 ? '<span>' + e(pct(share, 0)) + '</span>' : '') + '</span>';
    }).join('');
    var legend = parts.map(function (p) {
      return '<li>' + swatch(p.key) + '<span class="res-legend-name">' + e(p.label) + '</span>' +
        '<strong>' + e(mb(p.value)) + '</strong><span class="muted">' + e(pct(p.value / sum * 100)) + '</span></li>';
    }).join('');
    return '<div class="res-composition"><div class="res-bar" role="img" aria-label="' +
      e(t('RAM dağılımı, toplam {toplam}', { toplam: mb(total) })) + '">' + segments + '</div><ul class="res-legend">' + legend + '</ul></div>';
  }

  function tiles(data) {
    var hostInfo = data.host || {};
    var total = Number(hostInfo.memory_total) || 0;
    var used = total - (Number(hostInfo.memory_available) || 0);
    var cats = data.categories || {};
    var cpu = 0;
    Object.keys(cats).forEach(function (key) { cpu += Number(cats[key].cpu_percent) || 0; });
    var subs = data.subscriptions || [];
    var subMem = subs.reduce(function (acc, s) { return acc + (Number(s.memory_bytes) || 0); }, 0);
    var services = (data.services || []).slice().sort(function (a, b) { return (b.memory_bytes || 0) - (a.memory_bytes || 0); });
    var top = services[0];
    function tile(label, value, note) {
      return '<div class="card res-tile"><span class="muted">' + e(label) + '</span><strong class="number">' +
        e(value) + '</strong><small>' + e(note) + '</small></div>';
    }
    return '<div class="cards res-tiles">' +
      tile(t('Kullanılan RAM'), total ? mb(used) : '—', total ? t('Toplam {toplam} · {oran}', { toplam: mb(total), oran: pct(used / total * 100, 0) }) : '') +
      tile(t('Aboneliklerin RAM\'i'), mb(subMem), t('{n} abonelik · {oran} RAM', { n: subs.length, oran: total ? pct(subMem / total * 100) : '—' })) +
      tile(t('CPU (ölçülen)'), pct(cpu), t('{n} çekirdeğin toplamına göre', { n: data.cpus || '?' })) +
      tile(t('Takas'), hostInfo.swap_total ? mb(hostInfo.swap_used) : t('Yok'),
        hostInfo.swap_total ? t('Toplam {toplam}', { toplam: mb(hostInfo.swap_total) }) : t('Takas alanı tanımlı değil')) +
      (top ? tile(t('En çok RAM kullanan servis'), top.label, mb(top.memory_bytes) + ' · ' + t(CATEGORY[top.category])) : '') +
      '</div>';
  }

  function subscriptionTable(data) {
    var subs = data.subscriptions || [];
    var orphans = data.unassigned_sites || [];
    if (!subs.length && !orphans.length) return '<p class="empty">' + e(t('Ölçülen abonelik yok.')) + '</p>';
    var max = Math.max.apply(null, subs.map(function (s) { return Number(s.memory_bytes) || 0; }).concat([1]));
    var rows = subs.map(function (sub) {
      var open = !!state.open[sub.id];
      var owner = sub.contact_name || sub.company || sub.owner_username || '';
      var head = '<tr class="res-sub"><td><button type="button" class="res-toggle" data-res-toggle="' + e(sub.id) +
        '" aria-expanded="' + open + '">' + (open ? '▾' : '▸') + '</button></td><td><strong>' + e(sub.label) +
        '</strong>' + (owner ? '<br><small class="muted">' + e(owner) + '</small>' : '') + '</td><td>' +
        e(sub.site_count) + '</td><td class="res-ram">' + meter(sub.memory_bytes, max, 'site') + '<span>' +
        e(mb(sub.memory_bytes)) + '</span></td><td>' + e(pct(sub.cpu_percent, 2)) + '</td><td>' +
        e(mb(sub.swap_bytes)) + '</td><td>' + spark(sub.memory_points, sub.label + ' RAM', 'bytes') + '</td></tr>';
      if (!open) return head;
      var detail = (sub.sites || []).map(function (site) {
        var limit = site.ram_limit_mb ? ' / ' + site.ram_limit_mb + ' MB' : '';
        return '<tr class="res-site"><td></td><td>' + e(site.label) + ' <small class="muted">' +
          e(t(KIND[site.kind] || site.kind || '')) + (site.runtime === 'container' ? ' · ' + e(t('konteyner')) : site.runtime === 'php-fpm' && site.kind !== 'node' ? ' · PHP-FPM' : '') +
          '</small></td><td></td><td class="res-ram">' + meter(site.memory_bytes, max, 'site') + '<span>' +
          e(mb(site.memory_bytes)) + '<small class="muted">' + e(limit) + '</small></span></td><td>' +
          e(pct(site.cpu_percent, 2)) + '</td><td>' + e(mb(site.swap_bytes)) + '</td><td>' +
          spark(site.memory_points, site.label + ' RAM', 'bytes') + '</td></tr>';
      }).join('');
      return head + detail;
    }).join('');
    rows += orphans.map(function (site) {
      return '<tr class="res-site"><td></td><td>' + e(site.label) + '</td><td></td><td class="res-ram">' +
        meter(site.memory_bytes, max, 'site') + '<span>' + e(mb(site.memory_bytes)) + '</span></td><td>' +
        e(pct(site.cpu_percent, 2)) + '</td><td>' + e(mb(site.swap_bytes)) + '</td><td></td></tr>';
    }).join('');
    return '<div class="tablewrap"><table class="res-table"><thead><tr><th><span class="sr-only">' + e(t('Aç')) + '</span></th>' +
      '<th>' + e(t('Abonelik')) + '</th><th>' + e(t('Site')) + '</th><th>RAM</th><th>CPU</th><th>' + e(t('Takas')) + '</th><th>' + e(t('RAM eğilimi')) + '</th></tr></thead><tbody>' +
      rows + '</tbody></table></div>';
  }

  function serviceTable(data) {
    var services = (data.services || []).slice();
    services.sort(function (a, b) {
      var ca = CATEGORY_ORDER.indexOf(a.category), cb = CATEGORY_ORDER.indexOf(b.category);
      return ca - cb || (b.memory_bytes || 0) - (a.memory_bytes || 0);
    });
    var small = 2 * 1048576;
    var hidden = 0;
    var visible = services.filter(function (s) {
      var keep = state.showAll || (s.memory_bytes || 0) >= small || (s.cpu_percent || 0) >= 0.5;
      if (!keep) hidden += 1;
      return keep;
    });
    var max = Math.max.apply(null, services.map(function (s) { return Number(s.memory_bytes) || 0; }).concat([1]));
    var last = '';
    var rows = visible.map(function (s) {
      var group = '';
      if (s.category !== last) {
        last = s.category;
        var cat = (data.categories || {})[s.category] || {};
        group = '<tr class="res-group"><th colspan="5" scope="rowgroup">' + swatch(s.category) + e(t(CATEGORY[s.category])) +
          ' <span class="muted">' + e(mb(cat.memory_bytes)) + ' · CPU ' + e(pct(cat.cpu_percent, 2)) + '</span></th></tr>';
      }
      return group + '<tr><td>' + e(s.label) + '</td><td class="res-ram">' + meter(s.memory_bytes, max, s.category) +
        '<span>' + e(mb(s.memory_bytes)) + '</span></td><td>' + e(pct(s.cpu_percent, 2)) + '</td><td>' +
        e(mb(s.swap_bytes)) + '</td><td>' + spark(s.memory_points, s.label + ' RAM', 'bytes') + '</td></tr>';
    }).join('');
    var toggle = hidden || state.showAll ? '<button type="button" class="quiet" data-res-all>' +
      e(state.showAll ? t('Küçükleri gizle') : t('Küçük servisleri de göster ({n})', { n: hidden })) + '</button>' : '';
    return '<div class="tablewrap"><table class="res-table"><thead><tr><th>' + e(t('Servis')) + '</th><th>RAM</th><th>CPU</th>' +
      '<th>' + e(t('Takas')) + '</th><th>' + e(t('RAM eğilimi')) + '</th></tr></thead><tbody>' + rows + '</tbody></table></div>' + toggle;
  }

  /* Sunucu eğilimi: /admin/metrics/summary (1h/24h/7d exporter; 30d ve
     exporter yeniden başladığında PostgreSQL geçmişi). */
  var TRENDS = [
    ['host_cpu_percent', { core: 'all' }, N_('İşlemci'), 'pct'],
    ['host_mem_used_percent', {}, N_('Bellek'), 'pct'],
    ['host_load1', {}, N_('Yük (1 dk)'), 'num'],
    ['host_disk_used_percent', { mount: '/' }, N_('Disk'), 'pct'],
    ['host_swap_used_percent', {}, N_('Takas'), 'pct'],
    ['host_net_receive_bytes_per_second', { iface: 'all' }, N_('Ağ gelen'), 'rate'],
    ['host_net_transmit_bytes_per_second', { iface: 'all' }, N_('Ağ giden'), 'rate']
  ];

  function fmtValue(kind, value) {
    if (value == null || isNaN(Number(value))) return '—';
    if (kind === 'pct') return pct(value);
    if (kind === 'rate') return t('{deger}/sn', { deger: mb(value) });
    if (kind === 'bytes') return mb(value);
    return Number(value).toLocaleString('tr-TR', { maximumFractionDigits: 2 });
  }

  function findSeries(summary, name, labels) {
    var list = (summary && summary.series) || [];
    for (var i = 0; i < list.length; i++) {
      var item = list[i];
      if (item.name !== name) continue;
      var ok = Object.keys(labels).every(function (k) { return String((item.labels || {})[k]) === labels[k]; });
      if (ok) return item;
    }
    return null;
  }

  function stamp(point) {
    if (!point) return '—';
    return new Date(Number(point[0]) * 1000).toLocaleString('tr-TR', { hour12: false, day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' });
  }

  function trendCard(title, points, kind) {
    if (!points || points.length < 2) {
      return '<figure class="res-trend"><figcaption><span>' + e(title) + '</span><strong>—</strong></figcaption>' +
        '<p class="muted res-nodata">' + e(t('veri birikiyor')) + '</p></figure>';
    }
    var values = points.map(function (p) { return Number(p[1]) || 0; });
    var max = Math.max.apply(null, values), min = Math.min.apply(null, values);
    if (kind === 'pct') { min = Math.min(min, 0); }
    var span = max - min || 1, width = 300, height = 60;
    var step = width / (points.length - 1);
    var path = values.map(function (v, i) {
      return (i ? 'L' : 'M') + (i * step).toFixed(1) + ',' + (height - 2 - ((v - min) / span) * (height - 4)).toFixed(1);
    }).join(' ');
    return '<figure class="res-trend"><figcaption><span>' + e(title) + '</span><strong>' +
      e(fmtValue(kind, values[values.length - 1])) + '</strong></figcaption>' +
      '<svg class="res-trend-svg" viewBox="0 0 ' + width + ' ' + height + '" preserveAspectRatio="none" role="img" aria-label="' +
      e(t('{ad}: en düşük {min}, en yüksek {max}', { ad: title, min: fmtValue(kind, Math.min.apply(null, values)), max: fmtValue(kind, max) })) +
      '"><path d="' + path + '" fill="none" stroke="currentColor" stroke-width="2"/></svg>' +
      '<div class="res-axis" aria-hidden="true"><span>' + e(stamp(points[0])) + '</span><span>' +
      e(stamp(points[points.length - 1])) + '</span></div></figure>';
  }

  function hostTrends(summary) {
    if (!summary) return '';
    var cards = TRENDS.map(function (item) {
      var series = findSeries(summary, item[0], item[1]);
      return trendCard(t(item[2]), series && series.points, item[3]);
    }).join('');
    var note = summary.source === 'history' ? t('Kalıcı geçmişten (5 dakikalık kayıtlar).') :
      summary.source === 'exporter+history' ? t('İzleme servisi yakın zamanda yeniden başladı; eksik kısım kalıcı geçmişten tamamlandı.') : '';
    return '<h3>' + e(t('Sunucu eğilimi')) + '</h3><div class="res-trend-grid">' + cards + '</div>' +
      (note ? '<p class="footnote">' + e(note) + '</p>' : '');
  }

  function paint() {
    if (!host || !host.isConnected) return;
    var ranges = RANGES.map(function (r) {
      return '<button type="button" class="' + (state.range === r[0] ? 'primary' : 'quiet') + '" data-res-range="' +
        r[0] + '" aria-pressed="' + (state.range === r[0]) + '">' + e(t(r[1])) + '</button>';
    }).join('');
    var head = '<div class="row res-head"><div><p class="eyebrow">' + e(t('KAYNAK KULLANIMI')) + '</p><h2>' + e(t('Kim ne kadar RAM ve CPU kullanıyor')) + '</h2></div>' +
      '<div class="res-ranges" role="group" aria-label="' + e(t('Zaman aralığı')) + '">' + ranges + '</div></div>';
    var data = state.data;
    var body;
    if (!data && state.error) {
      body = '<div class="notice"><strong>' + e(t('Kaynak verisi alınamadı.')) + '</strong><p>' + e(state.error) + '</p></div>';
    } else if (!data) {
      body = '<p class="empty">' + e(t('Kaynak verisi yükleniyor…')) + '</p>';
    } else if (data.status !== 'ok') {
      body = '<div class="notice"><strong>' + e(t('Ölçüm henüz yok.')) + '</strong><p>' + e(t('Toplayıcı dakikada bir ölçer; ilk değerler bir iki dakika içinde gelir.')) + '</p></div>';
    } else {
      var when = data.collected_at ? new Date(data.collected_at).toLocaleTimeString('tr-TR', { hour12: false }) : '—';
      body = tiles(data) + hostTrends(state.summary) + '<h3>' + e(t('RAM dağılımı')) + '</h3>' + compositionBar(data) +
        '<h3>' + e(t('Abonelikler')) + '</h3>' + subscriptionTable(data) +
        '<h3>' + e(t('Sistem bileşenleri')) + '</h3>' + serviceTable(data) +
        '<p class="footnote">' + e(t('Son ölçüm {saat} (dakikada bir). RAM, systemd cgroup ölçümüdür: geri alınabilir dosya önbelleği hariç, paylaşılan bellek dahil. CPU, son ölçüm aralığındaki ortalamadır ve tüm çekirdeklerin toplamına oranlanır. Her site kendi servisiyle ölçülür.', { saat: when })) +
        (state.range === '30d' ? ' ' + e(t('30 günlük eğilim 5 dakikalık kayıtlardan gelir; yalnız sunucu ve siteler için tutulur.')) : '') +
        '</p>';
    }
    host.innerHTML = '<section class="panel res-panel">' + head + body + '</section>';
    paintBars(host);
    host.querySelectorAll('[data-res-range]').forEach(function (button) {
      button.onclick = function () {
        if (state.range === button.dataset.resRange) return;
        state.range = button.dataset.resRange;
        state.data = null;
        paint();
        refresh(true);
      };
    });
    host.querySelectorAll('[data-res-toggle]').forEach(function (button) {
      button.onclick = function () {
        var id = button.dataset.resToggle;
        state.open[id] = !state.open[id];
        paint();
      };
    });
    var all = host.querySelector('[data-res-all]');
    if (all) all.onclick = function () { state.showAll = !state.showAll; paint(); };
  }

  function refresh(force) {
    if (state.loading) return;
    if (!force && state.data && Date.now() - state.at < 30000) return;
    state.loading = true;
    var range = state.range;
    var summary = api('/admin/metrics/summary?range=' + encodeURIComponent(range)).catch(function () { return null; });
    Promise.all([api('/admin/resources?range=' + encodeURIComponent(range)), summary]).then(function (both) {
      var data = both[0];
      if (range !== state.range) return;
      state.summary = both[1];
      state.data = data;
      state.error = '';
      state.at = Date.now();
    }).catch(function (error) {
      state.error = (error && error.message) || t('Bilinmeyen hata');
    }).then(function () {
      state.loading = false;
      paint();
    });
  }

  var view = {
    mount: function (element) {
      host = element;
      paint();
      refresh(false);
    }
  };

  /* Eşikler (Sağlık & İzleme → Eşikler): GET/PUT /admin/monitoring/thresholds,
     POST …/reset. Değerler depoda saniye/yüzde; arayüzde factor ile bölünür
     (yedek yaşı saat, takılan iş dakika). */
  function num(value) {
    return Number(Number(value).toFixed(4)).toString();
  }

  function thresholdBody(data) {
    var rows = (data.groups || []).map(function (g) {
      var f = Number(g.factor) || 1;
      var unit = g.display_unit ? ' ' + g.display_unit : '';
      function input(level) {
        var item = g[level];
        return '<input type="number" step="any" name="' + e(item.key) + '" min="' + e(num(g.min / f)) + '" max="' +
          e(num(g.max / f)) + '" value="' + e(num(item.value / f)) + '" data-factor="' + e(f) + '" data-default="' +
          e(num(item.default / f)) + '" aria-label="' + e(level === 'warn' ? t('{ad} uyarı', { ad: g.label }) : t('{ad} kritik', { ad: g.label })) + '" required>';
      }
      var changed = g.warn.overridden || g.crit.overridden;
      return '<tr><th scope="row">' + e(g.label) + (g.direction === 'low' ? '<br><small class="muted">' + e(t('düşük değer kötüdür')) + '</small>' : '') +
        '</th><td>' + input('warn') + '</td><td>' + input('crit') + '</td><td class="muted">' +
        e(num(g.warn.default / f) + ' / ' + num(g.crit.default / f) + unit) + '</td><td>' +
        '<button type="button" class="quiet" data-thr-default="' + e(g.key) + '"' + (changed ? '' : ' disabled') +
        '>' + e(t('Varsayılana dön')) + '</button></td></tr>';
    }).join('');
    return '<form id="thr-form" data-modal-form class="thr-form"><p class="muted">' + e(t('Uyarı ve kritik eşikler; bir kural iki ardışık ihlalden sonra açılır. Değişiklik izleme servisine en geç bir dakikada ulaşır.')) + '</p>' +
      '<div class="tablewrap"><table class="thr-table"><thead><tr><th>' + e(t('Ölçüm')) + '</th><th>' + e(t('Uyarı')) + '</th><th>' + e(t('Kritik')) + '</th>' +
      '<th>' + e(t('Varsayılan')) + '</th><th><span class="sr-only">' + e(t('İşlem')) + '</span></th></tr></thead><tbody>' + rows + '</tbody></table></div>' +
      '<p class="form-error" role="alert" hidden></p>' +
      (data.updated_at ? '<p class="footnote">' + e(t('Son değişiklik: {tarih}', { tarih: new Date(data.updated_at).toLocaleString('tr-TR') })) + '</p>' : '') +
      '</form>';
  }

  function openThresholds() {
    if (typeof uiOpenModal !== 'function') return;
    api('/admin/monitoring/thresholds').then(function (data) {
      var current = data.values || {};
      uiOpenModal({
        eyebrow: t('İZLEME'), title: t('Uyarı eşikleri'), size: 'wide', body: thresholdBody(data),
        footer: '<button type="button" class="quiet" data-modal-action="reset-all">' + e(t('Tümünü varsayılana dön')) + '</button>' +
          '<button type="submit" class="primary" form="thr-form">' + e(t('Kaydet')) + '</button>',
        onAction: function (action, root, button) {
          if (action !== 'reset-all') return;
          button.disabled = true;
          api('/admin/monitoring/thresholds/reset', 'POST', {}).then(function () {
            if (typeof tell === 'function') tell(t('Eşikler varsayılana döndü.'));
            if (typeof uiCloseModal === 'function') uiCloseModal();
          }).catch(function (error) {
            button.disabled = false;
            if (typeof tell === 'function') tell(error.message, true);
          });
        },
        onSubmit: function (form) {
          var error = form.querySelector('.form-error');
          var values = {};
          Array.prototype.forEach.call(form.querySelectorAll('input[type=number]'), function (input) {
            var stored = Number(input.value) * Number(input.dataset.factor || 1);
            if (!isNaN(stored) && Math.abs(stored - Number(current[input.name])) > 1e-9) values[input.name] = stored;
          });
          if (!Object.keys(values).length) { if (typeof uiCloseModal === 'function') uiCloseModal(); return; }
          error.hidden = true;
          api('/admin/monitoring/thresholds', 'PUT', { values: values }).then(function () {
            if (typeof tell === 'function') tell(t('Eşikler kaydedildi.'));
            if (typeof uiCloseModal === 'function') uiCloseModal();
          }).catch(function (err) {
            error.textContent = (err && err.message) || t('Kaydedilemedi');
            error.hidden = false;
          });
        }
      });
      var root = document.querySelector('#modal-root');
      if (!root) return;
      Array.prototype.forEach.call(root.querySelectorAll('[data-thr-default]'), function (button) {
        button.onclick = function () {
          var row = button.closest('tr');
          Array.prototype.forEach.call(row.querySelectorAll('input[type=number]'), function (input) {
            input.value = input.dataset.default;
          });
        };
      });
    }).catch(function (error) {
      if (typeof tell === 'function') tell((error && error.message) || t('Eşikler alınamadı'), true);
    });
  }

  /* Müşteri/bayi "Kaynak kullanımı" sayfası: GET /resources (yalnız kendi
     siteleri; sunucu servisleri ve başka müşteriler yok). */
  function limitBar(bytes, limitMb) {
    if (!limitMb) return '';
    var share = Math.max(0, Math.min(100, (Number(bytes) || 0) / (limitMb * 1048576) * 100));
    var tone = share >= 95 ? ' bad' : share >= 80 ? ' warn' : '';
    return '<svg class="res-limit" viewBox="0 0 100 8" preserveAspectRatio="none" aria-hidden="true">' +
      '<rect class="res-limit-track" x="0" y="0" width="100" height="8"/><rect class="res-limit-fill' + tone +
      '" x="0" y="0" width="' + share.toFixed(2) + '" height="8"/></svg>';
  }

  function usageSiteRow(site) {
    var limit = site.ram_limit_mb ? ' / ' + mb(site.ram_limit_mb * 1048576) : '';
    var ram = site.measured ? mb(site.memory_bytes) + limit : t('ölçüm yok');
    return '<tr><td><strong>' + e(site.label) + '</strong><br><small class="muted">' +
      e(t(KIND[site.kind] || site.kind || '')) + (site.runtime === 'container' ? ' · ' + e(t('konteyner')) : site.runtime === 'php-fpm' && site.kind !== 'node' ? ' · PHP-FPM' : '') +
      '</small></td><td class="res-ram">' + (site.measured ? limitBar(site.memory_bytes, site.ram_limit_mb) : '') +
      '<span>' + e(ram) + '</span></td><td>' + e(pct(site.cpu_percent, 2)) + '</td><td>' + e(site.measured ? mb(site.swap_bytes) : '—') +
      '</td><td>' + spark(site.memory_points, site.label + ' RAM', 'bytes') + '</td><td>' +
      spark(site.cpu_points, site.label + ' CPU', 'pct') + '</td></tr>';
  }

  function usageBody(data) {
    var subs = data.subscriptions || [];
    if (!subs.length) return '<div class="panel"><p class="empty">' + e(t('Ölçülecek siteniz yok.')) + '</p></div>';
    var totals = data.totals || {};
    function tile(label, value, note) {
      return '<div class="card res-tile"><span class="muted">' + e(label) + '</span><strong class="number">' +
        e(value) + '</strong><small>' + e(note) + '</small></div>';
    }
    var tilesHtml = '<div class="cards res-tiles">' +
      tile(t('RAM'), mb(totals.memory_bytes), totals.ram_limit_mb ? t('Tavan toplamı {boyut}', { boyut: mb(totals.ram_limit_mb * 1048576) }) : t('Tavan tanımlı değil')) +
      tile(t('CPU'), pct(totals.cpu_percent, 2), t('{n} çekirdeğin toplamına göre', { n: data.cpus || '?' })) +
      tile(t('Takas'), mb(totals.swap_bytes), t('Diske taşan bellek')) +
      tile(t('Site'), String(totals.site_count || 0), t('{n} abonelik', { n: subs.length })) + '</div>';
    var tables = subs.map(function (sub) {
      return '<section class="panel res-panel"><div class="row res-head"><h2>' + e(sub.label) + '</h2><span class="muted">' +
        e(mb(sub.memory_bytes) + (sub.ram_limit_mb ? ' / ' + mb(sub.ram_limit_mb * 1048576) : '') + ' · CPU ' + pct(sub.cpu_percent, 2)) +
        '</span></div><div class="tablewrap"><table class="res-table"><thead><tr><th>' + e(t('Site')) + '</th><th>' + e(t('RAM / tavan')) + '</th><th>CPU</th>' +
        '<th>' + e(t('Takas')) + '</th><th>' + e(t('RAM eğilimi')) + '</th><th>' + e(t('CPU eğilimi')) + '</th></tr></thead><tbody>' +
        (sub.sites || []).map(usageSiteRow).join('') + '</tbody></table></div></section>';
    }).join('');
    var when = data.collected_at ? new Date(data.collected_at).toLocaleTimeString('tr-TR', { hour12: false }) : '—';
    return tilesHtml + tables + '<p class="footnote">' + e(t('Son ölçüm {saat} (dakikada bir). RAM, sitenizin servis grubunun kullandığı bellektir (dosya önbelleği hariç); tavan, planınızın siteye ayırdığı en yüksek bellektir. CPU, sunucudaki tüm çekirdeklerin toplamına oranlanır.', { saat: when })) +
      (data.status !== 'ok' ? ' ' + e(t('Ölçüm servisi şu an yanıt vermiyor; değerler kısa süre içinde gelir.')) : '') + '</p>';
  }

  function createUsageView() {
    var st = { range: '24h', data: null, error: '', timer: null };
    var root = null;
    function paintUsage() {
      if (!root || !root.isConnected) return;
      var ranges = RANGES.map(function (r) {
        return '<button type="button" class="' + (st.range === r[0] ? 'primary' : 'quiet') + '" data-usage-range="' +
          r[0] + '" aria-pressed="' + (st.range === r[0]) + '">' + e(t(r[1])) + '</button>';
      }).join('');
      var body = st.error && !st.data ? '<div class="notice danger"><strong>' + e(t('Kaynak verisi alınamadı.')) + '</strong><p>' + e(st.error) + '</p></div>' :
        !st.data ? '<p class="empty">' + e(t('Kaynak verisi yükleniyor…')) + '</p>' : usageBody(st.data);
      root.innerHTML = '<section class="res-usage"><div class="row res-head"><div><h1>' + e(t('Kaynak kullanımı')) + '</h1>' +
        '<p class="muted">' + e(t('Sitelerinizin RAM ve CPU kullanımı, plan tavanıyla birlikte.')) + '</p></div>' +
        '<div class="res-ranges" role="group" aria-label="' + e(t('Zaman aralığı')) + '">' + ranges + '</div></div>' + body + '</section>';
      Array.prototype.forEach.call(root.querySelectorAll('[data-usage-range]'), function (button) {
        button.onclick = function () {
          if (st.range === button.dataset.usageRange) return;
          st.range = button.dataset.usageRange;
          st.data = null;
          paintUsage();
          loadUsage();
        };
      });
    }
    function loadUsage() {
      var range = st.range;
      api('/resources?range=' + encodeURIComponent(range)).then(function (data) {
        if (range !== st.range) return;
        st.data = data;
        st.error = '';
      }).catch(function (error) {
        st.error = (error && error.message) || t('Bilinmeyen hata');
      }).then(paintUsage);
    }
    return {
      render: function (element) {
        root = element;
        paintUsage();
        loadUsage();
        st.timer = window.setInterval(function () { if (root && root.isConnected && !document.hidden) loadUsage(); }, 60000);
      },
      destroy: function () { root = null; if (st.timer) window.clearInterval(st.timer); }
    };
  }

  var usagePage = {
    key: 'usage',
    label: N_('Kaynak kullanımı'),
    render: function (element) {
      var page = createUsageView();
      page.render(element);
      return page;
    }
  };

  if (typeof window !== 'undefined') {
    window.KatmanResources = view;
    window.KatmanThresholds = { open: openThresholds };
    if (window.KatmanPages && typeof window.KatmanPages.register === 'function') {
      window.KatmanPages.register('usage', usagePage);
    }
  }
}());
