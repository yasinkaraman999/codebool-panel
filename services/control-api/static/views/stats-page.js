/* Katman · Sunucu İstatistikleri sayfası.
 *
 * `window.KatmanPages.register('metrics' | 'capacity', …)`. Sistem yöneticisi
 * `GET /admin/server/stats` (tek sınırlı okuma) kullanır; diğer roller yalnızca
 * kendi abonelik/site sayılarını ve RBAC kapsamlı alan adı listesini görür.
 * Grafikler harici kütüphane olmadan satır içi SVG ile çizilir.
 */
(function () {
  'use strict';

  var RANGES = [['1h', N_('1 saat')], ['24h', N_('24 saat')], ['7d', N_('7 gün')]];
  var SVG_NS = 'http://www.w3.org/2000/svg';
  var CHART_W = 320, CHART_H = 74, PAD = 4;
  var SERVICE_LABELS = {
    'nginx': N_('Nginx'), 'clp-nginx': N_('Panel Nginx'), 'postgresql@16-main': N_('PostgreSQL'),
    'mariadb': N_('MariaDB'), 'docker': N_('Docker'), 'cloudflared': N_('Cloudflare Tünel'),
    'cloudpanel-control': N_('Kontrol API'), 'cloudpanel-metrics': N_('Metrik Toplayıcı')
  };
  var ERRORS = {
    403: N_('Sunucu istatistikleri yalnızca sistem yöneticisine açıktır.'),
    429: N_('Çok sık istek gönderildi; birkaç saniye bekleyin.')
  };

  function svg(tag, attrs) {
    var element = document.createElementNS(SVG_NS, tag);
    Object.keys(attrs || {}).forEach(function (key) {
      if (attrs[key] === null || attrs[key] === undefined || attrs[key] === false) return;
      element.setAttribute(key, String(attrs[key]));
    });
    return element;
  }

  function pointsFor(series, name) {
    var picked = null;
    (series || []).forEach(function (item) {
      if (item.name !== name) return;
      var labels = item.labels || {};
      var preferred = labels.core === 'all' || labels.mount === '/' || !Object.keys(labels).length;
      if (!picked || preferred) picked = item;
    });
    return picked;
  }

  /* Installed but not needed on every server: inactive is not a fault. */
  var OPTIONAL_SERVICES = ['clp-nginx', 'cloudflared'];
  var SERVICE_STATE = { active: N_('Çalışıyor'), inactive: N_('Durdu'), failed: N_('Hata'), activating: N_('Başlıyor'), unknown: N_('Bilinmiyor') };
  var WAF_MODE = { active: N_('Engelleme'), detection: N_('İzleme'), off: N_('Kapalı') };

  function num(value) {
    var parsed = Number(value);
    return Number.isFinite(parsed) ? parsed : null;
  }

  function fmt(value, suffix, digits) {
    var parsed = num(value);
    if (parsed === null) return '—';
    var text = parsed.toFixed(digits === undefined ? 1 : digits).replace('.', ',');
    return suffix === '%' ? '%' + text : text + (suffix || '');
  }

  function uptime(seconds) {
    var total = num(seconds);
    if (total === null) return '—';
    var days = Math.floor(total / 86400);
    var hours = Math.floor((total % 86400) / 3600);
    if (days) return t('{gun} gün {saat} saat', { gun: days, saat: hours });
    return t('{saat} saat {dakika} dk', { saat: hours, dakika: Math.floor((total % 3600) / 60) });
  }

  function mb(rssKb) {
    var value = num(rssKb);
    if (value === null) return '—';
    if (value >= 1024 * 1024) return (value / 1048576).toFixed(1).replace('.', ',') + ' GB';
    return (value / 1024).toFixed(1).replace('.', ',') + ' MB';
  }

  function bytes(value) {
    var parsed = num(value);
    if (parsed === null) return '—';
    if (parsed >= 1099511627776) return (parsed / 1099511627776).toFixed(1).replace('.', ',') + ' TB';
    if (parsed >= 1073741824) return (parsed / 1073741824).toFixed(1).replace('.', ',') + ' GB';
    if (parsed >= 1048576) return (parsed / 1048576).toFixed(1).replace('.', ',') + ' MB';
    return Math.round(parsed) + ' B';
  }

  function emptyChart() {
    return '<p class="muted chart-empty">' + esc(t('Bu aralık için seri yok.')) + '</p>';
  }

  function chart(item, options) {
    if (!item || !item.points || !item.points.length) return emptyChart();
    var opts = options || {};
    var values = item.points.map(function (point) { return num(point[1]); }).filter(function (value) { return value !== null; });
    if (!values.length) return emptyChart();
    var min = Math.min.apply(null, values);
    var max = Math.max.apply(null, values);
    var span = (max - min) || 1;
    var step = item.points.length > 1 ? (CHART_W - PAD * 2) / (item.points.length - 1) : 0;
    var coords = item.points.map(function (point, index) {
      var value = num(point[1]) || 0;
      var x = PAD + index * step;
      var y = CHART_H - PAD - ((value - min) / span) * (CHART_H - PAD * 2);
      return [x, y];
    });
    var line = coords.map(function (pair, index) {
      return (index ? 'L' : 'M') + pair[0].toFixed(1) + ' ' + pair[1].toFixed(1);
    }).join(' ');
    var area = line + ' L' + (coords[coords.length - 1][0]).toFixed(1) + ' ' + (CHART_H - PAD) +
      ' L' + (coords[0][0]).toFixed(1) + ' ' + (CHART_H - PAD) + ' Z';
    var host = document.createElement('div');
    host.className = 'spark ' + (opts.tone || '');
    var art = svg('svg', {
      viewBox: '0 0 ' + CHART_W + ' ' + CHART_H,
      role: 'img',
      'aria-label': t('{ad} grafiği', { ad: opts.label || item.name }),
      preserveAspectRatio: 'none'
    });
    art.appendChild(svg('path', { d: area, 'class': 'spark-area' }));
    art.appendChild(svg('path', { d: line, 'class': 'spark-line', fill: 'none' }));
    host.appendChild(art);
    var foot = document.createElement('p');
    foot.className = 'spark-foot';
    foot.textContent = t('min {min} · en yüksek {max} · son {son}', {
      min: opts.format ? opts.format(min) : fmt(min),
      max: opts.format ? opts.format(max) : fmt(max),
      son: opts.format ? opts.format(num(item.last) === null ? values[values.length - 1] : item.last) : fmt(num(item.last) === null ? values[values.length - 1] : item.last)
    });
    host.appendChild(foot);
    return host;
  }

  function chartCard(title, series, name, opts) {
    var card = document.createElement('article');
    card.className = 'chart-card';
    var head = document.createElement('div');
    head.className = 'panel-head';
    var h = document.createElement('h3');
    h.textContent = title;
    head.appendChild(h);
    card.appendChild(head);
    var body = chart(pointsFor(series, name), opts);
    if (typeof body === 'string') card.insertAdjacentHTML('beforeend', body);
    else card.appendChild(body);
    return card;
  }

  function card(label, value, note, iconName, tone) {
    var host = document.createElement('div');
    host.innerHTML = uiStat(label, value, note, iconName, tone);
    return host.firstElementChild;
  }

  function section(title, children) {
    var panel = document.createElement('section');
    panel.className = 'panel';
    var h = document.createElement('h2');
    h.textContent = title;
    panel.appendChild(h);
    (children || []).forEach(function (child) {
      if (typeof child === 'string') {
        var wrap = document.createElement('div');
        wrap.innerHTML = child;
        while (wrap.firstChild) panel.appendChild(wrap.firstChild);
      } else panel.appendChild(child);
    });
    return panel;
  }

  function createView(ctx) {
    var state = { range: '1h', data: null, counts: null, domains: [], loading: false, error: '', destroyed: false, timer: null };
    var root = null;

    function load(silent) {
      if (state.loading) return;
      state.loading = true;
      if (!silent) paint();
      var admin = ctx.me && ctx.me.role === 'superadmin';
      var calls = admin
        ? [api('/admin/server/stats?range=' + encodeURIComponent(state.range))]
        : [api('/ui/counts').catch(function () { return null; }),
          api('/domains?page=1&page_size=100').catch(function () { return null; })];
      return Promise.all(calls).then(function (results) {
        if (state.destroyed) return;
        if (admin) state.data = results[0];
        else {
          state.counts = results[0] ? (results[0].counts || results[0]) : null;
          state.domains = (results[1] && results[1].domains) || [];
        }
        state.error = '';
      }).catch(function (error) {
        if (error && error.name === 'AbortError') return;
        state.error = (error && ERRORS[error.status] && t(ERRORS[error.status])) || (error && error.message) || t('İstatistikler alınamadı.');
      }).then(function () {
        state.loading = false;
        if (!state.destroyed && root) paint();
      });
    }

    function schedule() {
      if (state.timer) clearInterval(state.timer);
      state.timer = null;
      if (state.destroyed || !(ctx.me && ctx.me.role === 'superadmin')) return;
      state.timer = setInterval(function () {
        if (document.hidden) return;
        load(true);
      }, 30000);
    }

    function rangeBar() {
      return '<div class="tabbar range-bar" role="tablist">' + RANGES.map(function (item) {
        return '<button type="button" class="tab ' + (state.range === item[0] ? 'active' : '') +
          '" role="tab" aria-selected="' + (state.range === item[0] ? 'true' : 'false') +
          '" data-st-range="' + item[0] + '">' + esc(t(item[1])) + '</button>';
      }).join('') + '</div>';
    }

    function adminCards(data) {
      var latest = data.latest || {};
      var metrics = [
        [t('İşlemci'), fmt(latest.host_cpu_percent, '%'), t('Tüm çekirdekler'), 'chart'],
        [t('Bellek'), fmt(latest.host_mem_used_percent, '%'), data.latest.host_mem_total_bytes ? t('Toplam {toplam}', { toplam: bytes(data.latest.host_mem_total_bytes) }) : t('Kullanım'), 'server'],
        [t('Takas'), fmt(latest.host_swap_used_percent, '%'), t('Swap doluluk'), 'layers'],
        [t('Disk'), fmt(latest.host_disk_used_percent, '%'), data.disk && data.disk.used_percent !== null ? t('Boş {boyut}', { boyut: bytes(data.disk.free_bytes) }) : t('Kök dosya sistemi'), 'database'],
        [t('Inode'), fmt(latest.host_inode_used_percent, '%'), t('Dosya sistemi inode'), 'files'],
        [t('Yük'), fmt(latest.host_load1, '', 2), t('1 / 5 / 15 dk: {yuk5} / {yuk15}', { yuk5: fmt(latest.host_load5, '', 2), yuk15: fmt(latest.host_load15, '', 2) }), 'health']
      ];
      var grid = document.createElement('div');
      grid.className = 'stat-grid';
      metrics.forEach(function (m) {
        var tone = m[3] === 'health' && num(latest.host_load1) !== null && num(latest.host_load1) > 2 ? 'warn' : '';
        grid.appendChild(card(m[0], m[1], m[2], m[3], tone));
      });
      return grid;
    }

    function capacityBlock(data) {
      var cap = data.capacity || {};
      var max = num(cap.recommended_max) || 8;
      var sites = num(cap.sites) || 0;
      var pct = max ? Math.min(100, Math.round(sites / max * 100)) : 0;
      var tone = pct >= 100 ? 'bad' : pct >= 75 ? 'warn' : '';
      var box = document.createElement('div');
      box.className = 'capacity-block';
      box.innerHTML = '<div class="usage"><div class="usage-track"><span class="usage-fill ' + tone +
        '" data-pct="' + pct + '"></span></div><small>' + esc(t('{n} etkin site / önerilen üst sınır {ust} (alt sınır {alt})', {
          n: sites, ust: cap.recommended_max || 8, alt: cap.recommended_min || 6 })) + '</small></div>' +
        '<div class="kv-grid">' +
        '<div><small>' + esc(t('Rezerve RAM')) + '</small><strong>' + esc(cap.reserved_ram_mb || 0) + ' MB</strong></div>' +
        '<div><small>' + esc(t('Rezerve CPU')) + '</small><strong>' + esc(cap.reserved_cpu_millis || 0) + ' m</strong></div>' +
        '<div><small>' + esc(t('Çalışma süresi')) + '</small><strong>' + esc(uptime((data.host || {}).uptime_seconds)) + '</strong></div>' +
        '<div><small>' + esc(t('Sunucu')) + '</small><strong>' + esc((data.host || {}).hostname || '—') + '</strong></div>' +
        '</div><p class="footnote">' + esc(t('Öneri 6–8 site bandıdır; rezervasyon değerleri tahsistir, anlık kullanım değildir.')) + '</p>';
      return box;
    }

    function servicesBlock(data) {
      var list = document.createElement('div');
      list.className = 'svc-list';
      (data.services || []).forEach(function (item) {
        var ok = item.state === 'active';
        var unused = OPTIONAL_SERVICES.indexOf(item.name) >= 0 && item.state === 'inactive';
        var row = document.createElement('div');
        row.className = 'svc-row';
        var dot = document.createElement('span');
        dot.className = 'status-dot ' + (ok ? 'ok' : unused ? 'off' : 'warn');
        var name = document.createElement('span');
        name.textContent = t(SERVICE_LABELS[item.name] || item.name);
        var stateEl = document.createElement('span');
        stateEl.className = 'pill ' + (ok ? '' : unused ? 'neutral' : 'warn');
        stateEl.textContent = unused ? t('Kullanılmıyor') : t(SERVICE_STATE[item.state] || item.state);
        row.append(dot, name, stateEl);
        list.appendChild(row);
      });
      return list;
    }

    function processesBlock(data) {
      var table = document.createElement('div');
      table.className = 'tablewrap';
      var rows = (data.processes || []).map(function (proc) {
        return '<tr><td>' + esc(proc.name) + '</td><td><code>' + esc(proc.pid) + '</code></td><td>' + esc(mb(proc.rss_kb)) + '</td></tr>';
      }).join('');
      table.innerHTML = rows ? '<table><thead><tr><th> ' + esc(t('Süreç')) + '</th><th>' + esc(t('PID')) + '</th><th>' + esc(t('RSS')) + '</th></tr></thead><tbody>' + rows + '</tbody></table>'
        : '<p class="muted">' + esc(t('Süreç bilgisi okunamadı.')) + '</p>';
      return table;
    }

    function backupBlock(data) {
      var backup = data.backup || {};
      var tone = backup.stale ? 'warn' : '';
      var box = document.createElement('div');
      box.className = 'kv-grid';
      box.innerHTML = '<div><small>' + esc(t('Son başarılı yedek')) + '</small><strong>' + esc(backup.last_success_at ? date(backup.last_success_at) : t('Kayıt yok')) + '</strong></div>' +
        '<div><small>' + esc(t('Yaş')) + '</small><strong>' + esc(backup.age_seconds !== null && backup.age_seconds !== undefined ? t('{n} saat', { n: Math.round(backup.age_seconds / 3600) }) : '—') + '</strong></div>' +
        '<div><small>' + esc(t('Son durum')) + '</small><span class="pill ' + esc(tone) + '">' + esc(backup.last_status ? uiStatusLabel(backup.last_status) : '—') + '</span></div>' +
        '<div><small>' + esc(t('Hata')) + '</small><strong>' + esc(backup.last_error_code || '—') + '</strong></div>';
      return box;
    }

    function mailBlock(data) {
      var mail = data.mail || {};
      var queue = mail.queue || {};
      var pending = num(queue.pending) || 0;
      var box = document.createElement('div');
      box.className = 'kv-grid';
      box.innerHTML = '<div><small>' + esc(t('Bekleyen')) + '</small><strong>' + esc(pending) + '</strong></div>' +
        '<div><small>' + esc(t('Gönderilen')) + '</small><strong>' + esc(queue.sent || 0) + '</strong></div>' +
        '<div><small>' + esc(t('Başarısız')) + '</small><strong>' + esc(queue.failed || 0) + '</strong></div>' +
        '<div><small>' + esc(t('En eski bekleyen')) + '</small><strong>' + esc(mail.oldest_pending_seconds ? t('{n} dk', { n: Math.round(mail.oldest_pending_seconds / 60) }) : '—') + '</strong></div>';
      return box;
    }

    function wafBlock(data) {
      var waf = data.waf || {};
      var box = document.createElement('div');
      box.className = 'kv-grid';
      box.innerHTML = '<div><small>' + esc(t('24 saatte engellenen')) + '</small><strong>' + esc(uiFmtCount(waf.blocked_24h || 0)) + '</strong></div>' +
        '<div><small>' + esc(t('24 saatte kural isabeti')) + '</small><strong>' + esc(uiFmtCount(waf.hits_24h || 0)) + '</strong></div>' +
        '<div><small>' + esc(t('Etkin istisna')) + '</small><strong>' + esc(uiFmtCount(waf.exceptions_active || 0)) + '</strong></div>' +
        '<div><small>' + esc(t('Mod')) + '</small><strong>' + esc(waf.mode ? t(WAF_MODE[waf.mode] || waf.mode) : '—') + '</strong></div>';
      return box;
    }

    function adminView() {
      var data = state.data;
      var frag = document.createDocumentFragment();
      frag.appendChild(adminCards(data));
      var charts = document.createElement('div');
      charts.className = 'chart-grid';
      charts.appendChild(chartCard(t('İşlemci kullanımı'), data.series, 'host_cpu_percent', { tone: 'accent', format: function (v) { return fmt(v, '%'); } }));
      charts.appendChild(chartCard(t('Bellek kullanımı'), data.series, 'host_mem_used_percent', { format: function (v) { return fmt(v, '%'); } }));
      charts.appendChild(chartCard(t('Disk doluluk'), data.series, 'host_disk_used_percent', { tone: 'warn', format: function (v) { return fmt(v, '%'); } }));
      charts.appendChild(chartCard(t('Yük (1 dk)'), data.series, 'host_load1', { format: function (v) { return fmt(v, '', 2); } }));
      frag.appendChild(charts);
      frag.appendChild(section(t('Kapasite ve doluluk'), [capacityBlock(data)]));
      var grid = document.createElement('div');
      grid.className = 'dash-grid';
      grid.appendChild(section(t('Servisler'), [servicesBlock(data)]));
      grid.appendChild(section(t('Yedek tazeliği'), [backupBlock(data)]));
      frag.appendChild(grid);
      grid = document.createElement('div');
      grid.className = 'dash-grid';
      grid.appendChild(section(t('Posta kuyruğu'), [mailBlock(data)]));
      grid.appendChild(section(t('WAF'), [wafBlock(data)]));
      frag.appendChild(grid);
      frag.appendChild(section(t('En yüksek RSS süreçleri'), [processesBlock(data)]));
      return frag;
    }

    function scopedView() {
      var counts = state.counts || {};
      var frag = document.createDocumentFragment();
      var grid = document.createElement('div');
      grid.className = 'stat-grid';
      grid.appendChild(card(t('Siteler'), uiFmtCount(counts.sites), t('Erişiminize açık'), 'sites'));
      grid.appendChild(card(t('Alan adları'), uiFmtCount(counts.domains), t('Abonelik kapsamı'), 'domain'));
      grid.appendChild(card(t('Abonelikler'), uiFmtCount(counts.subscriptions), t('Aktif'), 'layers'));
      grid.appendChild(card(t('Veritabanları'), uiFmtCount(counts.databases), t('Tanımlı'), 'database'));
      frag.appendChild(grid);
      var rows = state.domains.map(function (domain) {
        return '<tr><td><strong>' + esc(domain.hostname || domain.domain) + '</strong></td><td>' +
          esc(domain.kind || '—') + '</td><td>' + esc(domain.ssl_status || '—') + '</td>' +
          '<td><button type="button" class="quiet" data-st-domain="' + esc(domain.id) + '">' + esc(t('Trafik sekmesi')) + '</button></td></tr>';
      }).join('');
      frag.appendChild(section(t('Alan adı trafiği'), [rows
        ? '<div class="tablewrap"><table><thead><tr><th>' + esc(t('Alan adı')) + '</th><th>' + esc(t('Tür')) + '</th><th>SSL</th><th>' + esc(t('İşlem')) + '</th></tr></thead><tbody>' + rows + '</tbody></table></div>'
        : uiEmpty(t('Alan adı yok'), t('Aboneliğinize bağlı bir alan adı bulunmuyor.'), '')]));
      var note = document.createElement('p');
      note.className = 'footnote';
      note.textContent = t('Sunucu geneli CPU, bellek ve disk metrikleri yalnızca sistem yöneticisine açıktır. Alan adı bazlı trafik için alan adı sekmesindeki İstatistikler bölümünü kullanın.');
      frag.appendChild(note);
      return frag;
    }

    function paint() {
      if (!root) return;
      var admin = ctx.me && ctx.me.role === 'superadmin';
      var actions = admin ? rangeBar() + '<button type="button" class="quiet" data-st-reload>' + icon('refresh') + ' ' + esc(t('Yenile')) + '</button>' : '';
      root.innerHTML = uiPageHead(t('İSTATİSTİKLER'), t('Sunucu İstatistikleri'),
        admin ? t('CPU, bellek, disk, servisler, kapasite ve operasyon sayaçları.') : t('Erişebildiğiniz sitelerin ve alan adlarının özeti.'),
        actions);
      var host = document.createElement('div');
      host.className = 'stats-page-body';
      if (state.error) {
        host.innerHTML = '<div class="notice"><strong>' + esc(t('İstatistikler alınamadı.')) + '</strong><p>' + esc(state.error) +
          '</p><button type="button" class="quiet" data-st-reload>' + esc(t('Tekrar dene')) + '</button></div>';
      } else if (state.loading && !state.data && !state.counts) {
        host.innerHTML = uiSkeleton(4, 4);
      } else if (admin) {
        if (!state.data) host.innerHTML = uiSkeleton(4, 4);
        else host.appendChild(adminView());
      } else {
        host.appendChild(scopedView());
      }
      root.appendChild(host);
      bind();
      if (admin && state.data) {
        var stamp = document.createElement('p');
        stamp.className = 'footnote';
        stamp.textContent = t('Toplandı: {tarih} · dışa aktarıcı: {ad}', { tarih: date(state.data.generated_at), ad: String(state.data.exporter) });
        root.appendChild(stamp);
      }
      uiPaintBars();
    }

    function bind() {
      if (!root) return;
      root.querySelectorAll('[data-st-range]').forEach(function (button) {
        button.onclick = function () { state.range = button.dataset.stRange; load(); };
      });
      var reload = root.querySelector('[data-st-reload]');
      if (reload) reload.onclick = function () { load(); };
      root.querySelectorAll('[data-st-domain]').forEach(function (button) {
        button.onclick = function () {
          uiGo('domains');
        };
      });
    }

    return {
      render: function (element) {
        root = element;
        paint();
        load(true);
        schedule();
        return {
          destroy: function () {
            state.destroyed = true;
            if (state.timer) clearInterval(state.timer);
            state.timer = null;
          },
          reload: function () { return load(true); }
        };
      }
    };
  }

  var page = {
    key: 'metrics',
    label: N_('Sunucu İstatistikleri'),
    render: function (element, ctx) { return createView(ctx || { key: 'metrics' }).render(element); }
  };

  if (typeof window !== 'undefined') {
    if (window.KatmanPages && typeof window.KatmanPages.register === 'function') {
      window.KatmanPages.register('metrics', page);
      window.KatmanPages.register('capacity', {
        key: 'capacity', label: N_('Kapasite'),
        render: function (element, ctx) { return createView({ key: 'capacity', me: ctx && ctx.me }).render(element); }
      });
    } else {
      window.KatmanViews = window.KatmanViews || {};
      window.KatmanViews.metrics = page;
    }
  }
}());
