/* Katman · ortak tablo (window.KatmanTable).
 *
 * Liste sayfaları için arama kutusu, başlığa tıklayarak sıralama (aria-sort),
 * sayfalama (10/25/50/100; varsayılan KatmanPrefs.pageSize() || 25),
 * "x–y / n" sayacı ve boş durum. Her <td> data-label="<sütun adı>" taşır;
 * mobil CSS tabloyu bu etiketle karta çevirir.
 *
 * İki kullanım:
 *   KatmanTable.html(opts)        → HTML dizgesi (şablon dizgesi kuran sayfalar)
 *   KatmanTable.mount(el, opts)   → el.innerHTML'i doldurur
 * Durum (arama, sıralama, sayfa) opts.id altında saklanır; sayfa yeniden
 * çizilse de korunur. Arama/sıralama/sayfa değişince yalnızca tablo gövdesi
 * yeniden çizilir (arama kutusu odağını kaybetmez) ve opts.onPaint(el)
 * çağrılır. Satır düğmeleri için sayfalar olay delegasyonu kullanmalıdır.
 *
 * Sunucu sayfalı mod: opts.server({page, pageSize, q, sort, dir}) bir Promise
 * döner → {rows, total}. Arama/sıralama/sayfa parametreleri sunucuya gider.
 *
 * Sütun: {key, label, type: text|number|date|bytes, sortable (vars. true),
 *         searchable (vars. true), render(row) → HTML, value(row) → sıralama /
 *         arama değeri, className, thClass, headHtml (ham başlık, ör. "tümünü
 *         seç" kutusu), mobileLabel/srLabel (başlıksız sütunlar için)}
 *         node(row) → DOM düğümü: HTML dizgesi kullanmayan modüller için
 *         render yerine; yalnız mount() ile çalışır.
 * CSP: satır içi stil/olay yok; tüm metin esc() ile kaçırılır, render()
 * çıktısı çağıranın sorumluluğundadır.
 */
(function () {
  'use strict';

  var T = function (s, p) {
    if (window.t) return window.t(s, p);
    return p ? s.replace(/\{(\w+)\}/g, function (m, k) { return p[k] === undefined ? m : String(p[k]); }) : s;
  };
  var N_ = window.N_ || function (s) { return s; };
  var SIZES = [10, 25, 50, 100];
  var registry = Object.create(null);
  var seq = 0;

  function esc(v) {
    return String(v === null || v === undefined ? '' : v).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }

  function defaultSize() {
    var n = 0;
    try { n = Number(window.KatmanPrefs && window.KatmanPrefs.pageSize && window.KatmanPrefs.pageSize()); } catch (e) { n = 0; }
    return n > 0 ? Math.floor(n) : 25;
  }

  function lower(v) { return String(v === null || v === undefined ? '' : v).toLocaleLowerCase('tr'); }

  var UNITS = { b: 1, k: 1024, kb: 1024, kib: 1024, m: 1048576, mb: 1048576, mib: 1048576, g: 1073741824, gb: 1073741824, gib: 1073741824, t: 1099511627776, tb: 1099511627776, tib: 1099511627776 };
  function parseBytes(v) {
    if (typeof v === 'number') return v;
    var m = /^\s*([\d.,]+)\s*([a-z]*)\s*$/i.exec(String(v || ''));
    if (!m) return NaN;
    return parseFloat(m[1].replace(',', '.')) * (UNITS[m[2].toLowerCase()] || 1);
  }

  function rawValue(col, row) {
    if (typeof col.value === 'function') return col.value(row);
    return col.key ? row[col.key] : '';
  }

  /* Karşılaştırma anahtarı; boş değerler (null) her yönde sona gider. */
  function sortKey(col, row) {
    var v = rawValue(col, row);
    if (v === null || v === undefined || v === '') return null;
    var type = col.type || 'text';
    if (type === 'number') { var n = Number(v); return isNaN(n) ? null : n; }
    if (type === 'bytes') { var b = parseBytes(v); return isNaN(b) ? null : b; }
    if (type === 'date') { var d = v instanceof Date ? v.getTime() : Date.parse(v); return isNaN(d) ? null : d; }
    return lower(v);
  }

  function compare(a, b) {
    if (a === null && b === null) return 0;
    if (a === null) return 1;
    if (b === null) return -1;
    if (typeof a === 'number' && typeof b === 'number') return a - b;
    return String(a).localeCompare(String(b), 'tr', { numeric: true, sensitivity: 'base' });
  }

  function searchText(opts, row) {
    var parts = [];
    opts.columns.forEach(function (col) {
      if (col.searchable === false) return;
      var v = rawValue(col, row);
      if (v !== null && v !== undefined && typeof v !== 'object') parts.push(v);
    });
    if (typeof opts.searchText === 'function') parts.push(opts.searchText(row));
    return lower(parts.join(' '));
  }

  function getEntry(opts) {
    var id = opts.id || ('kt' + (++seq));
    var entry = registry[id];
    if (!entry) {
      entry = registry[id] = {
        id: id, q: '', page: 1, size: 0,
        sort: opts.sort && opts.sort.key ? opts.sort.key : '',
        dir: opts.sort && opts.sort.dir === 'desc' ? 'desc' : 'asc',
        server: null, loading: false, error: '', token: 0
      };
    }
    entry.opts = opts;
    if (!entry.size) entry.size = opts.pageSize || defaultSize();
    return entry;
  }

  /* İstemci tarafı: filtrele → sırala → dilimle. */
  function view(entry) {
    var opts = entry.opts;
    if (opts.server) {
      var res = entry.server || { rows: [], total: 0 };
      return { rows: res.rows || [], total: Number(res.total) || 0, all: Number(res.total) || 0 };
    }
    var rows = (opts.rows || []).slice();
    var all = rows.length;
    var q = lower(entry.q).trim();
    if (q) rows = rows.filter(function (r) { return searchText(opts, r).indexOf(q) >= 0; });
    var col = colByKey(opts, entry.sort);
    if (col) {
      var sign = entry.dir === 'desc' ? -1 : 1;
      var keyed = rows.map(function (r, i) { return { r: r, k: sortKey(col, r), i: i }; });
      keyed.sort(function (a, b) {
        if (a.k === null || b.k === null) return compare(a.k, b.k) || a.i - b.i;
        return sign * compare(a.k, b.k) || a.i - b.i;
      });
      rows = keyed.map(function (x) { return x.r; });
    }
    var total = rows.length;
    var pages = Math.max(1, Math.ceil(total / entry.size));
    if (entry.page > pages) entry.page = pages;
    if (entry.page < 1) entry.page = 1;
    var start = (entry.page - 1) * entry.size;
    return { rows: rows.slice(start, start + entry.size), total: total, all: all };
  }

  function colByKey(opts, key) {
    if (!key) return null;
    for (var i = 0; i < opts.columns.length; i++) if (opts.columns[i].key === key) return opts.columns[i];
    return null;
  }

  /* Sunucu sayfalı modda sıralama yalnız opts.serverSort ile açılır (uç nokta
   * sıralama parametresini desteklemiyorsa yanlış izlenim vermesin). */
  function sortable(col, opts) {
    if (opts && opts.server && !opts.serverSort) return false;
    return col.sortable !== false && Boolean(col.key);
  }

  function headHtml(entry) {
    return '<thead><tr>' + entry.opts.columns.map(function (col) {
      var cls = [col.thClass || col.className || ''];
      var label = esc(T(col.label || ''));
      if (col.headHtml) return '<th' + (cls[0] ? ' class="' + esc(cls[0]) + '"' : '') + ' scope="col">' + col.headHtml + '</th>';
      if (!sortable(col, entry.opts)) {
        return '<th' + (cls[0] ? ' class="' + esc(cls[0]) + '"' : '') + ' scope="col">' + (col.label ? label : '<span class="sr-only">' + esc(T(col.srLabel || N_('İşlemler'))) + '</span>') + '</th>';
      }
      var state = entry.sort === col.key ? (entry.dir === 'desc' ? 'descending' : 'ascending') : 'none';
      var arrow = state === 'ascending' ? '▲' : state === 'descending' ? '▼' : '↕';
      cls.push('kt-sortable');
      return '<th class="' + esc(cls.join(' ').trim()) + '" scope="col" aria-sort="' + state + '">' +
        '<button type="button" class="kt-sort" data-kt-sort="' + esc(col.key) + '">' + label +
        ' <span class="kt-arrow" aria-hidden="true">' + arrow + '</span></button></th>';
    }).join('') + '</tr></thead>';
  }

  function cellHtml(col, row) {
    var inner;
    if (typeof col.node === 'function') inner = '';
    else if (typeof col.render === 'function') inner = col.render(row);
    else { var v = rawValue(col, row); inner = v === null || v === undefined || v === '' ? '—' : esc(v); }
    var label = T(col.label || col.mobileLabel || '');
    return '<td' + (col.className ? ' class="' + esc(col.className) + '"' : '') + ' data-label="' + esc(label) + '">' + inner + '</td>';
  }

  function emptyHtml(entry, filtered) {
    var opts = entry.opts;
    var span = opts.columns.length;
    var content;
    if (entry.loading && !entry.server) content = typeof window.uiSkeleton === 'function' ? window.uiSkeleton(3, Math.min(span, 6)) : '<p class="empty">' + esc(T('Yükleniyor…')) + '</p>';
    else if (entry.error) content = '<div class="notice"><strong>' + esc(T('Liste yüklenemedi.')) + '</strong><p>' + esc(entry.error) + '</p></div>';
    else if (filtered) content = opts.emptyFiltered || '<p class="empty">' + esc(T('Aramayla eşleşen kayıt yok.')) + '</p>';
    else content = opts.empty || '<p class="empty">' + esc(T('Kayıt yok.')) + '</p>';
    return '<tr class="kt-empty"><td colspan="' + span + '">' + content + '</td></tr>';
  }

  function footHtml(entry, v) {
    var pages = Math.max(1, Math.ceil(v.total / entry.size));
    var from = v.total ? (entry.page - 1) * entry.size + 1 : 0;
    var to = Math.min(v.total, entry.page * entry.size);
    var sizes = SIZES.slice();
    if (sizes.indexOf(entry.size) < 0) { sizes.push(entry.size); sizes.sort(function (a, b) { return a - b; }); }
    var counter = v.all !== v.total && !entry.opts.server
      ? T('{ilk}–{son} / {n} (toplam {hepsi})', { ilk: from, son: to, n: v.total, hepsi: v.all })
      : from + '–' + to + ' / ' + v.total;
    return '<div class="kt-foot"><span class="kt-count" aria-live="polite">' + esc(counter) + '</span>' +
      '<div class="kt-pager"><label class="kt-size"><span class="sr-only">' + esc(T('Sayfa başına satır')) + '</span><select data-kt-size aria-label="' + esc(T('Sayfa başına satır')) + '">' +
      sizes.map(function (n) { return '<option value="' + n + '"' + (n === entry.size ? ' selected' : '') + '>' + esc(T('{n} / sayfa', { n: n })) + '</option>'; }).join('') + '</select></label>' +
      '<button type="button" class="quiet" data-kt-page="prev"' + (entry.page <= 1 ? ' disabled' : '') + ' aria-label="' + esc(T('Önceki sayfa')) + '">‹</button>' +
      '<span class="kt-pageno">' + entry.page + ' / ' + pages + '</span>' +
      '<button type="button" class="quiet" data-kt-page="next"' + (entry.page >= pages ? ' disabled' : '') + ' aria-label="' + esc(T('Sonraki sayfa')) + '">›</button></div></div>';
  }

  function bodyHtml(entry) {
    var opts = entry.opts;
    var v = view(entry);
    var rows = v.rows.length ? v.rows.map(function (row) {
      var attrs = typeof opts.rowAttrs === 'function' ? (opts.rowAttrs(row) || '') : '';
      return '<tr' + (attrs ? ' ' + attrs : '') + '>' + opts.columns.map(function (col) { return cellHtml(col, row); }).join('') + '</tr>';
    }).join('') : emptyHtml(entry, Boolean(entry.q) || (v.all > 0 && !opts.server));
    var hidePager = opts.pager === false || (!opts.server && v.all <= SIZES[0] && !entry.q && opts.pager !== true);
    return '<div class="tablewrap"><table class="kt-table' + (opts.tableClass ? ' ' + esc(opts.tableClass) : '') + '"' +
      (opts.caption ? ' aria-label="' + esc(T(opts.caption)) + '"' : '') + '>' + headHtml(entry) + '<tbody>' + rows + '</tbody></table></div>' +
      (hidePager ? (v.total ? '<div class="kt-foot"><span class="kt-count">' + esc(T('{n} kayıt', { n: v.total })) + '</span></div>' : '') : footHtml(entry, v));
  }

  function barHtml(entry) {
    var opts = entry.opts;
    if (opts.search === false && !opts.toolbar) return '';
    var ph = T((opts.search && opts.search.placeholder) || N_('Ara'));
    var search = opts.search === false ? '' :
      '<div class="filter-search"><span>' + (typeof icon === 'function' ? icon('search') : '') + '</span>' +
      '<input type="search" data-kt-q value="' + esc(entry.q) + '" placeholder="' + esc(ph) + '" aria-label="' + esc(ph) + '" maxlength="120"></div>';
    return '<div class="kt-bar filterbar">' + search + (opts.toolbar ? '<div class="kt-extra">' + opts.toolbar + '</div>' : '') + '</div>';
  }

  function html(opts) {
    var entry = getEntry(opts);
    // Sunucu modunda her tam çizimde liste tazelenir (önbellekteki satırlar
    // o arada gösterilir); yalnız gövde yeniden çizildiği için döngü olmaz.
    if (opts.server && !entry.loading) schedule(entry);
    return '<div class="kt" data-kt="' + esc(entry.id) + '">' + barHtml(entry) + '<div data-kt-body>' + bodyHtml(entry) + '</div></div>';
  }

  function containerOf(entry) {
    var all = document.querySelectorAll('[data-kt]');
    for (var i = 0; i < all.length; i++) if (all[i].getAttribute('data-kt') === entry.id) return all[i];
    return null;
  }

  /* node(row) sütunları: düğümler gövde çizildikten sonra hücrelere eklenir. */
  function fillNodes(el, entry) {
    var cols = entry.opts.columns;
    if (!cols.some(function (c) { return typeof c.node === 'function'; })) return;
    var rows = view(entry).rows;
    var trs = el.querySelectorAll('[data-kt-body] tbody tr:not(.kt-empty)');
    rows.forEach(function (row, i) {
      cols.forEach(function (col, j) {
        var child = trs[i] && typeof col.node === 'function' ? col.node(row) : null;
        if (child) trs[i].children[j].appendChild(child);
      });
    });
  }

  function repaint(entry) {
    var el = containerOf(entry);
    if (!el) return;
    var body = el.querySelector('[data-kt-body]');
    if (body) body.innerHTML = bodyHtml(entry);
    fillNodes(el, entry);
    if (typeof entry.opts.onPaint === 'function') entry.opts.onPaint(el, entry);
  }

  function schedule(entry) {
    entry.loading = true;
    window.setTimeout(function () { fetchServer(entry); }, 0);
  }

  function fetchServer(entry) {
    var token = ++entry.token;
    entry.loading = true;
    var p;
    try {
      p = Promise.resolve(entry.opts.server({ page: entry.page, pageSize: entry.size, q: entry.q, sort: entry.sort, dir: entry.dir }));
    } catch (e) { p = Promise.reject(e); }
    p.then(function (res) {
      if (token !== entry.token) return;
      entry.retries = 0;
      // Liste kısaldıysa son sayfaya dön.
      var last = Math.max(1, Math.ceil(((res && res.total) || 0) / entry.size));
      if (entry.page > last) { entry.page = last; fetchServer(entry); return; }
      entry.server = { rows: (res && res.rows) || [], total: (res && res.total) || 0 };
      entry.error = '';
    }).catch(function (e) {
      if (token !== entry.token) return;
      if (e && e.name === 'AbortError') {
        // app.js load() yoklaması süren istekleri iptal eder; sınırlı sayıda yeniden dene.
        entry.retries = (entry.retries || 0) + 1;
        if (entry.retries <= 5 && containerOf(entry)) window.setTimeout(function () { if (token === entry.token) fetchServer(entry); }, 300);
        return;
      }
      entry.error = (e && e.message) || T('Bilinmeyen hata.');
    }).then(function () {
      if (token !== entry.token) return;
      entry.loading = false;
      repaint(entry);
    });
  }

  function changed(entry) {
    if (entry.opts.server) fetchServer(entry);
    else repaint(entry);
  }

  function entryFor(target) {
    var el = target && target.closest ? target.closest('[data-kt]') : null;
    return el ? registry[el.getAttribute('data-kt')] || null : null;
  }

  var qTimer = null;
  function bindGlobal() {
    document.addEventListener('click', function (e) {
      var btn = e.target && e.target.closest ? e.target.closest('[data-kt-sort],[data-kt-page]') : null;
      if (!btn) return;
      var entry = entryFor(btn);
      if (!entry) return;
      if (btn.hasAttribute('data-kt-sort')) {
        var key = btn.getAttribute('data-kt-sort');
        if (entry.sort === key) entry.dir = entry.dir === 'asc' ? 'desc' : 'asc';
        else { entry.sort = key; entry.dir = 'asc'; }
        entry.page = 1;
        changed(entry);
        var again = containerOf(entry);
        var focus = again && again.querySelector('[data-kt-sort="' + key.replace(/"/g, '') + '"]');
        if (focus) focus.focus();
      } else {
        entry.page += btn.getAttribute('data-kt-page') === 'next' ? 1 : -1;
        if (entry.page < 1) entry.page = 1;
        changed(entry);
        var c = containerOf(entry);
        var b = c && c.querySelector('[data-kt-page="' + btn.getAttribute('data-kt-page') + '"]:not([disabled])');
        if (b) b.focus();
      }
    });
    document.addEventListener('change', function (e) {
      if (!e.target || !e.target.matches || !e.target.matches('[data-kt-size]')) return;
      var entry = entryFor(e.target);
      if (!entry) return;
      entry.size = Number(e.target.value) || defaultSize();
      entry.page = 1;
      changed(entry);
      var c = containerOf(entry);
      var s = c && c.querySelector('[data-kt-size]');
      if (s) s.focus();
    });
    document.addEventListener('input', function (e) {
      if (!e.target || !e.target.matches || !e.target.matches('[data-kt-q]')) return;
      var entry = entryFor(e.target);
      if (!entry) return;
      entry.q = e.target.value;
      entry.page = 1;
      clearTimeout(qTimer);
      qTimer = setTimeout(function () { changed(entry); }, entry.opts.server ? 300 : 120);
    });
  }

  /* Dönüştürülmemiş tablolar için: thead başlığını her <td>'ye data-label
   * olarak yazar (yalnız eksikse). Mobil kart görünümü bunu okur. */
  function labelCells(root) {
    var scope = root || document;
    scope.querySelectorAll('table').forEach(function (table) {
      var heads = table.querySelectorAll('thead th');
      if (!heads.length) return;
      var names = Array.prototype.map.call(heads, function (th) { return (th.textContent || '').replace(/[▲▼↕]/g, '').trim(); });
      table.querySelectorAll('tbody tr').forEach(function (tr) {
        var cells = tr.children;
        if (cells.length === 1 && cells[0].hasAttribute('colspan')) return;
        var col = 0;
        for (var i = 0; i < cells.length; i++) {
          var td = cells[i];
          if (td.tagName === 'TD' && !td.hasAttribute('data-label') && names[col] !== undefined) td.setAttribute('data-label', names[col]);
          col += Number(td.getAttribute('colspan')) || 1;
        }
      });
    });
  }

  var labelQueued = false;
  function watchLabels() {
    if (typeof MutationObserver !== 'function' || !document.body) return;
    new MutationObserver(function () {
      if (labelQueued) return;
      labelQueued = true;
      (window.requestAnimationFrame || window.setTimeout)(function () { labelQueued = false; labelCells(document); });
    }).observe(document.body, { childList: true, subtree: true });
    labelCells(document);
  }

  function mount(el, opts) {
    el.innerHTML = html(opts);
    var entry = registry[el.querySelector('[data-kt]').getAttribute('data-kt')];
    fillNodes(el, entry);
    if (typeof opts.onPaint === 'function') opts.onPaint(el.querySelector('[data-kt]'), entry);
    return {
      update: function (rows) { entry.opts.rows = rows; repaint(entry); },
      reload: function () { if (entry.opts.server) fetchServer(entry); else repaint(entry); },
      state: function () { return { q: entry.q, page: entry.page, pageSize: entry.size, sort: entry.sort, dir: entry.dir }; }
    };
  }

  /* Sunucu sayfalı tabloyu dışarıdan tazele (ör. yoklama/polling). */
  function reload(id, firstPage) {
    var e = registry[id];
    if (!e) return;
    if (firstPage) e.page = 1;
    if (e.opts.server) fetchServer(e); else repaint(e);
  }
  function reset(id) { delete registry[id]; }

  window.KatmanTable = {
    html: html, mount: mount, reload: reload, reset: reset, labelCells: labelCells,
    _internal: { view: view, sortKey: sortKey, compare: compare, parseBytes: parseBytes, getEntry: getEntry, registry: registry }
  };

  if (typeof document !== 'undefined' && document.addEventListener) {
    bindGlobal();
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', watchLabels);
    else watchLabels();
  }
}());
