/* Codebool · Günlükler sekmesi (bağımsız görünüm modülü).
 *
 * app.js bu dosyayı yüklerse `window.KatmanDomainTabs.register('logs', …)`
 * ile kaydolur. Plesk'in günlük tarayıcısı gibi çalışır: seçilen tüm kaynaklar
 * (erişim, hata, PHP, uygulama) zamana göre tek tabloda birleşir; en yeni satır
 * altta durur. Tüm veri DOM API'si ile metin düğümü olarak yazılır; dinamik
 * içerik için innerHTML kullanılmaz. Canlı mod her kaynak için byte-offset
 * cursor'ını saklar ve 3 saniyede bir `/logs/tail` çağırır.
 */
(function () {
  'use strict';

  var SOURCES = [
    ['access', N_('Nginx erişim')],
    ['error', N_('Nginx hata')],
    ['php', 'PHP'],
    ['app', N_('Uygulama')]
  ];
  var LEVELS = [
    ['all', N_('Tüm seviyeler')],
    ['error', N_('Hata')],
    ['warn', N_('Uyarı')],
    ['info', N_('Bilgi')],
    ['debug', N_('Hata ayıklama')]
  ];
  var ERRORS = {
    403: N_('Bu alan adının günlüklerini görme yetkiniz yok.'),
    404: N_('Bu kaynak için günlük dosyası bulunamadı.'),
    413: N_('Günlük dosyası indirme sınırını aşıyor.'),
    429: N_('Çok sık istek gönderildi; birkaç saniye bekleyin.')
  };
  var READ_LINES = 300;
  var MAX_ROWS = 2000;
  var POLL_MS = 3000;
  var COLUMNS = 6;

  function node(tag, attrs, children) {
    var element = document.createElement(tag);
    if (attrs) {
      Object.keys(attrs).forEach(function (key) {
        var value = attrs[key];
        if (value === null || value === undefined || value === false) return;
        if (key === 'class') element.className = value;
        else if (key === 'text') element.textContent = String(value);
        else if (key.indexOf('on') === 0 && typeof value === 'function') {
          element.addEventListener(key.slice(2).toLowerCase(), value);
        } else element.setAttribute(key, String(value));
      });
    }
    append(element, children);
    return element;
  }

  function append(parent, children) {
    if (children === null || children === undefined) return;
    if (Array.isArray(children)) {
      children.forEach(function (child) { append(parent, child); });
      return;
    }
    if (children instanceof Node) parent.appendChild(children);
    else parent.appendChild(document.createTextNode(String(children)));
  }

  function clear(element) {
    while (element.firstChild) element.removeChild(element.firstChild);
  }

  function pad(value) { return value < 10 ? '0' + value : String(value); }

  function fmtDate(ms) {
    if (ms === null || ms === undefined) return '';
    var d = new Date(ms);
    return d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate()) + ' ' +
      pad(d.getHours()) + ':' + pad(d.getMinutes()) + ':' + pad(d.getSeconds());
  }

  function fmtSize(value) {
    if (value === null || value === undefined) return '';
    var n = Number(value);
    if (!isFinite(n) || n < 0) return '';
    if (n < 1024) return n + ' B';
    if (n < 1048576) return (n / 1024).toFixed(2) + ' K';
    if (n < 1073741824) return (n / 1048576).toFixed(2) + ' M';
    return (n / 1073741824).toFixed(2) + ' G';
  }

  function message(status, text) {
    return t(ERRORS[status] || '') || text || t('İstek tamamlanamadı.');
  }

  function sourceLabel(id) {
    for (var i = 0; i < SOURCES.length; i += 1) {
      if (SOURCES[i][0] === id) return SOURCES[i][1];
    }
    return id;
  }

  /* Access satırında istek, diğerlerinde zaman damgası/seviye öneki atılmış
   * ham mesaj gösterilir. */
  var PREFIXES = [
    /^\d{4}\/\d{2}\/\d{2} \d{2}:\d{2}:\d{2} \[[A-Za-z]+\]\s*/,
    /^\[[^\]]+\]\s*(?:PHP\s+)?/,
    /^\d{4}-\d{2}-\d{2}T[\d:.]+Z\s+/
  ];

  function stripPrefix(raw) {
    for (var i = 0; i < PREFIXES.length; i += 1) {
      if (PREFIXES[i].test(raw)) return raw.replace(PREFIXES[i], '');
    }
    return raw;
  }

  function parseRequest(request) {
    var match = /^(\S+)\s+(.*?)(?:\s+(HTTP\/[\d.]+))?$/.exec(request);
    if (!match) return { method: '', path: request, proto: '' };
    return { method: match[1], path: match[2], proto: (match[3] || '').replace(/\.0$/, '') };
  }

  /* Her giriş bir kez normalleştirilir; satır çizimi ve süzme aynı alanları
   * kullanır. */
  function normalise(src, entry, seq) {
    var data = entry || {};
    var raw = data.raw ? String(data.raw) : '';
    var ms = data.ts ? Date.parse(data.ts) : NaN;
    var item = {
      src: src,
      ts: isNaN(ms) ? null : ms,
      level: data.level || 'info',
      status: typeof data.status === 'number' ? data.status : null,
      bytes: typeof data.bytes === 'number' ? data.bytes : null,
      ip: data.ip ? String(data.ip) : '',
      raw: raw,
      seq: seq,
      method: '', path: '', proto: '', text: ''
    };
    if (data.request) {
      var parts = parseRequest(String(data.request));
      item.method = parts.method;
      item.path = parts.path;
      item.proto = parts.proto;
      item.text = [parts.method, parts.path, parts.proto].join(' ').replace(/\s+/g, ' ').trim();
    } else {
      item.text = stripPrefix(raw);
    }
    item.lower = item.text.toLowerCase();
    return item;
  }

  /* Zaman damgası olmayan devam satırları (yığın izi vb.) komşusunun zamanını
   * devralır; böylece birleşik sıralamada yerinde kalır. */
  function fillTimes(batch) {
    var last = null;
    var i;
    for (i = 0; i < batch.length; i += 1) {
      if (batch[i].ts === null) batch[i].sortTs = last;
      else { last = batch[i].ts; batch[i].sortTs = last; }
    }
    last = null;
    for (i = batch.length - 1; i >= 0; i -= 1) {
      if (batch[i].sortTs === null) batch[i].sortTs = last === null ? 0 : last;
      else last = batch[i].sortTs;
    }
  }

  function createView(ctx) {
    var api = ctx && ctx.api && typeof ctx.api.request === 'function'
      ? function (method, path, body) { return ctx.api.request(method, path, body); }
      : function (method, path, body) {
        var options = { method: method, credentials: 'same-origin', headers: {} };
        if (body !== undefined) {
          options.headers['content-type'] = 'application/json';
          options.body = JSON.stringify(body);
        }
        return fetch(path, options).then(function (response) {
          return response.json().then(function (data) {
            if (!response.ok) {
              var error = new Error(data && data.detail ? data.detail : t('İstek başarısız'));
              error.status = response.status;
              throw error;
            }
            return data;
          });
        });
      };

    var domainId = String((ctx && (ctx.domainId || ctx.id)) || '');
    var hostname = String((ctx && ctx.hostname) || '');
    var root = null;
    var el = {};
    var state = {
      sources: null, selected: {}, entries: [], cursors: {}, seq: 0, gen: 0,
      level: 'all', filters: { from: '', ip: '', code: '', msg: '' },
      live: false, busy: false, loading: false, error: '', notes: [],
      atTop: true, updated: null, menuOpen: false, destroyed: false
    };
    var timers = { live: null, filter: null, select: null };

    function base(path) {
      return '/domains/' + encodeURIComponent(domainId) + path;
    }

    function availableIds() {
      return (state.sources || []).filter(function (item) { return item.available; })
        .map(function (item) { return item.id; });
    }

    function selectedIds() {
      return availableIds().filter(function (id) { return state.selected[id]; });
    }

    /* ---------- iskelet ---------- */

    function build() {
      clear(root);
      if (!domainId) {
        root.appendChild(node('p', { class: 'empty', text: t('Alan adı kimliği yok.') }));
        return;
      }
      el.live = node('button', {
        type: 'button', class: 'lg-btn lg-live', 'aria-pressed': 'false',
        onclick: function () { setLive(!state.live); }
      }, [node('span', { class: 'lg-dot', 'aria-hidden': 'true' }),
        node('span', { class: 'lg-live-text' })]);
      el.refresh = node('button', {
        type: 'button', class: 'lg-btn', text: t('Yenile'), onclick: reload
      });
      el.download = node('button', {
        type: 'button', class: 'lg-btn', text: t('Günlük dosyalarını indir'),
        'aria-haspopup': 'menu', onclick: onDownload
      });
      el.pickLabel = node('span', { class: 'lg-pick-label', text: t('Tüm günlükler') });
      el.pick = node('button', {
        type: 'button', class: 'lg-btn lg-pick', 'aria-haspopup': 'true',
        'aria-expanded': 'false', 'aria-label': t('Günlük kaynakları'),
        onclick: function (event) { event.stopPropagation(); toggleMenu(); }
      }, [el.pickLabel, node('span', { class: 'lg-caret', 'aria-hidden': 'true' })]);
      el.menu = node('div', { class: 'lg-menu', role: 'group', 'aria-label': t('Günlük kaynakları') });
      el.menu.hidden = true;

      el.from = node('input', {
        type: 'datetime-local', class: 'lg-in', name: 'from',
        'aria-label': t('Kimden'), title: t('Kimden: bu tarih ve saatten sonrası')
      });
      el.ip = node('input', {
        type: 'search', class: 'lg-in', name: 'ip', placeholder: 'IP',
        'aria-label': t('IP süz'), autocomplete: 'off', maxlength: '45'
      });
      el.code = node('input', {
        type: 'search', class: 'lg-in', name: 'code', placeholder: t('Kod'),
        'aria-label': t('Kod süz'), autocomplete: 'off', maxlength: '3', inputmode: 'numeric'
      });
      el.msg = node('input', {
        type: 'search', class: 'lg-in', name: 'msg', placeholder: t('Mesaj'),
        'aria-label': t('Mesaj süz'), autocomplete: 'off', maxlength: '200'
      });
      el.level = node('select', { class: 'lg-in', name: 'level', 'aria-label': t('Seviye') },
        LEVELS.map(function (item) {
          return node('option', { value: item[0], text: t(item[1]) });
        }));
      [el.from, el.ip, el.code, el.msg].forEach(function (input) {
        input.addEventListener('input', onFilter);
        input.addEventListener('change', onFilter);
      });
      el.level.addEventListener('change', function () {
        state.level = el.level.value;
        reload();
      });

      el.body = node('tbody');
      el.scroll = node('div', { class: 'lg-scroll', role: 'log', 'aria-live': 'off', tabindex: '0' }, [
        node('table', { class: 'lg-table' }, [
          node('colgroup', null, ['lg-c-date', 'lg-c-ip', 'lg-c-code', 'lg-c-msg', 'lg-c-size', 'lg-c-src']
            .map(function (name) { return node('col', { class: name }); })),
          node('thead', null, [
            node('tr', { class: 'lg-heads' }, [t('Tarih'), 'IP', t('Kod'), t('Mesaj'), t('Boyut'), t('Kaynak')]
              .map(function (title) { return node('th', { scope: 'col', text: title }); })),
            node('tr', { class: 'lg-filters' }, [
              node('th', null, el.from), node('th', null, el.ip), node('th', null, el.code),
              node('th', null, el.msg), node('th', { colspan: '2' }, el.level)
            ])
          ]),
          el.body
        ])
      ]);
      el.scroll.addEventListener('scroll', function () {
        state.atTop = el.scroll.scrollTop < 28;
      });

      el.status = node('span', { class: 'lg-status', role: 'status' });
      el.clearFilters = node('button', {
        type: 'button', class: 'lg-link', text: t('Filtreleri temizle'), onclick: clearFilters
      });
      el.clearFilters.hidden = true;

      root.appendChild(node('section', { class: 'panel lg' }, [
        node('div', { class: 'lg-top' }, [
          node('h2', { class: 'lg-title', text: hostname ? t('{ad} günlükleri', { ad: hostname }) : t('günlükleri') }),
          node('div', { class: 'lg-bar' }, [
            node('div', { class: 'lg-actions' }, [el.live, el.refresh, el.download]),
            node('div', { class: 'lg-source' }, [el.pick, el.menu])
          ])
        ]),
        el.scroll,
        node('div', { class: 'lg-foot' }, [el.status, el.clearFilters])
      ]));
      updateLive();
      renderRows();
    }

    /* ---------- kaynak seçimi ---------- */

    function pickSummary() {
      var all = availableIds();
      var chosen = selectedIds();
      if (!all.length) return t('Günlük yok');
      if (!chosen.length) return t('Günlük seçilmedi');
      if (chosen.length === all.length) return t('Tüm günlükler');
      if (chosen.length === 1) return sourceLabel(chosen[0]);
      return t('{n} günlük seçili', { n: chosen.length });
    }

    function renderMenu() {
      if (!el.menu) return;
      clear(el.menu);
      el.pickLabel.textContent = pickSummary();
      var all = availableIds();
      var chosen = selectedIds();
      var allBox = node('input', { type: 'checkbox', class: 'lg-check', 'aria-label': t('Tüm günlükler') });
      allBox.checked = all.length > 0 && chosen.length === all.length;
      allBox.indeterminate = chosen.length > 0 && chosen.length < all.length;
      allBox.disabled = !all.length;
      allBox.addEventListener('change', function () {
        all.forEach(function (id) { state.selected[id] = allBox.checked; });
        selectionChanged();
      });
      el.menu.appendChild(node('label', { class: 'lg-opt lg-opt-all' }, [
        allBox, node('span', { class: 'lg-opt-name', text: t('Tüm günlükler') })
      ]));
      (state.sources || []).forEach(function (item) {
        var box = node('input', { type: 'checkbox', class: 'lg-check', name: 'source', value: item.id });
        box.checked = Boolean(item.available && state.selected[item.id]);
        box.disabled = !item.available;
        box.addEventListener('change', function () {
          state.selected[item.id] = box.checked;
          selectionChanged();
        });
        el.menu.appendChild(node('label', { class: 'lg-opt' + (item.available ? '' : ' lg-off') }, [
          box,
          node('span', { class: 'lg-opt-name', text: sourceLabel(item.id) }),
          node('span', { class: 'lg-opt-hint', text: item.available ? fmtSize(item.size) : t('yok') })
        ]));
      });
    }

    function selectionChanged() {
      renderMenu();
      clearTimeout(timers.select);
      timers.select = setTimeout(reload, 250);
    }

    function onOutside(event) {
      if (el.menu && !el.menu.contains(event.target) && !el.pick.contains(event.target)) closeMenu();
    }

    function onKey(event) {
      if (event.key === 'Escape') { closeMenu(); el.pick.focus(); }
    }

    function toggleMenu() {
      if (state.menuOpen) closeMenu(); else openMenu();
    }

    function openMenu() {
      state.menuOpen = true;
      el.menu.hidden = false;
      el.pick.setAttribute('aria-expanded', 'true');
      document.addEventListener('pointerdown', onOutside, true);
      document.addEventListener('keydown', onKey, true);
    }

    function closeMenu() {
      state.menuOpen = false;
      if (el.menu) el.menu.hidden = true;
      if (el.pick) el.pick.setAttribute('aria-expanded', 'false');
      document.removeEventListener('pointerdown', onOutside, true);
      document.removeEventListener('keydown', onKey, true);
    }

    /* ---------- süzme ve tablo ---------- */

    function onFilter() {
      clearTimeout(timers.filter);
      timers.filter = setTimeout(function () {
        state.filters.from = el.from.value;
        state.filters.ip = el.ip.value.trim();
        state.filters.code = el.code.value.trim();
        state.filters.msg = el.msg.value.trim().toLowerCase();
        renderRows();
      }, 120);
    }

    function filtersActive() {
      var f = state.filters;
      return Boolean(f.from || f.ip || f.code || f.msg);
    }

    function clearFilters() {
      clearTimeout(timers.filter);
      state.filters = { from: '', ip: '', code: '', msg: '' };
      el.from.value = '';
      el.ip.value = '';
      el.code.value = '';
      el.msg.value = '';
      renderRows();
    }

    function visibleEntries() {
      var f = state.filters;
      var from = f.from ? new Date(f.from).getTime() : NaN;
      return state.entries.filter(function (entry) {
        if (!isNaN(from) && entry.sortTs < from) return false;
        if (f.ip && entry.ip.indexOf(f.ip) === -1) return false;
        if (f.code && (entry.status === null || String(entry.status).indexOf(f.code) !== 0)) return false;
        if (f.msg && entry.lower.indexOf(f.msg) === -1 && entry.raw.toLowerCase().indexOf(f.msg) === -1) return false;
        return true;
      });
    }

    function codeClass(status) {
      if (status === null) return '';
      if (status >= 500) return ' lg-5xx';
      if (status >= 400) return ' lg-4xx';
      if (status >= 300) return ' lg-3xx';
      return ' lg-2xx';
    }

    function messageCell(entry) {
      var cell = node('td', { class: 'lg-msg', title: entry.raw });
      if (entry.path) {
        append(cell, [
          entry.method ? node('span', { class: 'lg-method', text: entry.method + ' ' }) : null,
          node('span', { class: 'lg-path', text: entry.path }),
          entry.proto ? node('span', { class: 'lg-proto', text: ' - ' + entry.proto }) : null
        ]);
      } else {
        cell.appendChild(node('span', { class: 'lg-text', text: entry.text }));
      }
      return cell;
    }

    function rowFor(entry) {
      var level = entry.level === 'error' || entry.level === 'warn' ? ' lg-lv-' + entry.level : '';
      var row = node('tr', { class: 'lg-row' + level }, [
        node('td', { class: 'lg-date', text: fmtDate(entry.ts) }),
        node('td', { class: 'lg-ip', text: entry.ip }),
        node('td', { class: 'lg-code' + codeClass(entry.status),
          text: entry.status === null ? '' : String(entry.status) }),
        messageCell(entry),
        node('td', { class: 'lg-size', text: fmtSize(entry.bytes) }),
        node('td', { class: 'lg-src', text: sourceLabel(entry.src) })
      ]);
      row.addEventListener('click', function () {
        if (window.getSelection && String(window.getSelection())) return;
        row.classList.toggle('lg-open');
      });
      return row;
    }

    function placeholder(text, tone) {
      return node('tr', { class: 'lg-empty' }, [
        node('td', { colspan: String(COLUMNS), class: tone || '', text: text })
      ]);
    }

    function renderRows() {
      if (!el.body) return;
      var keep = state.atTop;
      var previous = el.scroll.scrollTop;
      var oldHeight = el.scroll.scrollHeight;
      var shown = visibleEntries();
      var fragment = document.createDocumentFragment();
      if (state.loading && !state.entries.length) {
        fragment.appendChild(placeholder(t('Günlükler yükleniyor…')));
      } else if (state.error && !state.entries.length) {
        fragment.appendChild(placeholder(state.error, 'lg-bad'));
      } else if (state.sources && !availableIds().length) {
        fragment.appendChild(placeholder(t('Bu alan adı için günlük dosyası bulunmuyor.')));
      } else if (state.sources && !selectedIds().length) {
        fragment.appendChild(placeholder(t('Görüntülenecek günlük seçilmedi. Sağ üstteki listeden seçin.')));
      } else if (!state.entries.length) {
        fragment.appendChild(placeholder(t('Seçili günlüklerde kayıt yok.')));
      } else if (!shown.length) {
        fragment.appendChild(placeholder(t('Filtrelerle eşleşen kayıt yok.')));
      } else {
        shown.forEach(function (entry) { fragment.appendChild(rowFor(entry)); });
      }
      clear(el.body);
      el.body.appendChild(fragment);
      // Newest first: stay pinned to the top; if the user scrolled down,
      // keep their rows in place while new ones are prepended above.
      if (keep) el.scroll.scrollTop = 0;
      else el.scroll.scrollTop = previous + (el.scroll.scrollHeight - oldHeight);
      renderStatus(shown.length);
    }

    function renderStatus(shown) {
      var parts = [];
      if (state.loading) parts.push(t('Yükleniyor…'));
      else if (state.error) parts.push(state.error);
      else if (state.entries.length) {
        parts.push(filtersActive()
          ? t('{n} / {toplam} kayıt', { n: shown, toplam: state.entries.length })
          : t('{n} kayıt', { n: state.entries.length }));
        if (state.updated) parts.push(t('Son güncelleme {saat}', { saat: fmtDate(state.updated).slice(11) }));
      }
      state.notes.forEach(function (note) { parts.push(note); });
      el.status.textContent = parts.join(' · ');
      el.clearFilters.hidden = !filtersActive();
    }

    /* ---------- veri ---------- */

    function levelQuery() {
      return '&level=' + encodeURIComponent(state.level);
    }

    function readSource(id) {
      var query = '?source=' + encodeURIComponent(id) +
        '&lines=' + encodeURIComponent(READ_LINES) + levelQuery();
      return api('GET', base('/logs') + query).then(function (data) {
        return { id: id, data: data };
      }, function (error) { return { id: id, error: error }; });
    }

    function tailSource(id) {
      var cursor = state.cursors[id];
      var query = '?source=' + encodeURIComponent(id) +
        '&lines=' + encodeURIComponent(READ_LINES) + levelQuery();
      if (cursor) query += '&cursor=' + encodeURIComponent(cursor);
      return api('GET', base('/logs/tail') + query).then(function (data) {
        return { id: id, data: data, fresh: !cursor };
      }, function (error) { return { id: id, error: error }; });
    }

    function sortEntries() {
      state.entries.sort(function (a, b) { return (b.sortTs - a.sortTs) || (b.seq - a.seq); });
      if (state.entries.length > MAX_ROWS) state.entries = state.entries.slice(-MAX_ROWS);
    }

    function failureNotes(results) {
      var notes = [];
      var failed = results.filter(function (item) { return item.error; });
      failed.forEach(function (item) {
        notes.push(sourceLabel(item.id) + ': ' + message(item.error.status, item.error.message));
      });
      return { notes: notes, allFailed: failed.length > 0 && failed.length === results.length };
    }

    function reload() {
      if (state.destroyed || !domainId || !state.sources) return;
      clearTimeout(timers.select);
      state.gen += 1;
      var gen = state.gen;
      var ids = selectedIds();
      state.entries = [];
      state.cursors = {};
      state.notes = [];
      state.error = '';
      state.atTop = true;
      if (!ids.length) {
        state.loading = false;
        renderRows();
        return;
      }
      state.loading = true;
      renderRows();
      Promise.all(ids.map(readSource)).then(function (results) {
        if (state.destroyed || gen !== state.gen) return;
        results.forEach(function (item) {
          if (item.error) return;
          var batch = (item.data.entries || []).map(function (entry) {
            state.seq += 1;
            return normalise(item.id, entry, state.seq);
          });
          fillTimes(batch);
          state.entries = state.entries.concat(batch);
        });
        sortEntries();
        var failures = failureNotes(results);
        state.notes = failures.allFailed ? [] : failures.notes;
        state.error = failures.allFailed ? failures.notes[0] : '';
        state.loading = false;
        state.updated = Date.now();
        renderRows();
      });
    }

    function loadSources() {
      state.loading = true;
      renderRows();
      api('GET', base('/logs/sources')).then(function (data) {
        if (state.destroyed) return;
        state.sources = Array.isArray(data.sources) ? data.sources : [];
        state.sources.forEach(function (item) { state.selected[item.id] = Boolean(item.available); });
        renderMenu();
        reload();
      }, function (error) {
        if (state.destroyed) return;
        state.loading = false;
        state.error = message(error.status, error.message);
        renderRows();
      });
    }

    /* ---------- canlı mod ---------- */

    function updateLive() {
      if (!el.live) return;
      el.live.classList.toggle('lg-on', state.live);
      el.live.setAttribute('aria-pressed', state.live ? 'true' : 'false');
      el.live.querySelector('.lg-live-text').textContent = state.live
        ? t('Gerçek zamanlı güncellemeleri durdur')
        : t('Gerçek zamanlı güncellemeleri başlat');
    }

    function setLive(enabled) {
      state.live = Boolean(enabled);
      clearTimeout(timers.live);
      timers.live = null;
      updateLive();
      if (state.live) liveTick();
    }

    function scheduleTick() {
      clearTimeout(timers.live);
      timers.live = null;
      if (state.live && !state.destroyed) timers.live = setTimeout(liveTick, POLL_MS);
    }

    function liveTick() {
      if (state.destroyed || !state.live) return;
      var ids = selectedIds();
      if (state.busy || state.loading || !ids.length) { scheduleTick(); return; }
      state.busy = true;
      var gen = state.gen;
      Promise.all(ids.map(tailSource)).then(function (results) {
        state.busy = false;
        if (!state.destroyed && gen === state.gen) applyTail(results);
        scheduleTick();
      });
    }

    function entryKey(entry) { return (entry.ts === null ? '' : entry.ts) + '\u0001' + entry.raw; }

    /* İlk tail (cursor yok) ve konteyner günlüğü (cursor hep boş) mevcut
     * pencereyi yeniden döndürür; aynı satırlar sayılarak elenir, böylece
     * aynı saniyedeki gerçek tekrarlar korunur. */
    function applyTail(results) {
      var added = 0;
      var notes = [];
      results.forEach(function (item) {
        if (item.error) {
          notes.push(sourceLabel(item.id) + ': ' + message(item.error.status, item.error.message));
          return;
        }
        var data = item.data;
        var counts = null;
        if (item.fresh) {
          counts = {};
          state.entries.forEach(function (entry) {
            if (entry.src !== item.id) return;
            var key = entryKey(entry);
            counts[key] = (counts[key] || 0) + 1;
          });
        }
        var batch = [];
        (data.entries || []).forEach(function (raw) {
          state.seq += 1;
          var entry = normalise(item.id, raw, state.seq);
          if (counts) {
            var key = entryKey(entry);
            if (counts[key] > 0) { counts[key] -= 1; return; }
          }
          batch.push(entry);
        });
        fillTimes(batch);
        state.entries = state.entries.concat(batch);
        added += batch.length;
        state.cursors[item.id] = typeof data.cursor === 'string' ? data.cursor : '';
        if (data.rotated) notes.push(t('{ad}: günlük dosyası döndü, baştan okunuyor', { ad: sourceLabel(item.id) }));
      });
      state.notes = notes;
      state.error = '';
      state.updated = Date.now();
      if (added) {
        sortEntries();
        renderRows();
      } else {
        renderStatus(visibleEntries().length);
      }
    }

    /* ---------- indirme ---------- */

    function downloadSource(id) {
      var link = node('a', {
        href: base('/logs/download') + '?source=' + encodeURIComponent(id),
        download: 'log.txt'
      });
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
    }

    function onDownload() {
      var available = (state.sources || []).filter(function (item) { return item.available; });
      if (!available.length) return;
      if (available.length === 1 || !(window.KatmanMenu && typeof window.KatmanMenu.open === 'function')) {
        var chosen = selectedIds();
        downloadSource(chosen.length ? chosen[0] : available[0].id);
        return;
      }
      var items = [{ heading: t('Günlük dosyasını indir') }];
      available.forEach(function (item) {
        items.push({
          label: sourceLabel(item.id),
          hint: fmtSize(item.size),
          onSelect: function () { downloadSource(item.id); }
        });
      });
      window.KatmanMenu.open(el.download, items);
    }

    return {
      render: function (element) {
        root = element;
        build();
        if (domainId) loadSources();
      },
      destroy: function () {
        state.destroyed = true;
        state.live = false;
        state.gen += 1;
        Object.keys(timers).forEach(function (key) { clearTimeout(timers[key]); timers[key] = null; });
        closeMenu();
        if (window.KatmanMenu && typeof window.KatmanMenu.close === 'function') window.KatmanMenu.close();
      }
    };
  }

  var view = {
    key: 'logs',
    label: N_('Günlükler'),
    render: function (element, ctx) {
      var instance = createView(ctx || {});
      instance.render(element);
      return instance;
    }
  };

  if (typeof window !== 'undefined') {
    if (window.KatmanDomainTabs &&
        typeof window.KatmanDomainTabs.register === 'function') {
      window.KatmanDomainTabs.register('logs', { label: N_('Günlükler'), render: view.render });
    } else {
      window.KatmanViews = window.KatmanViews || {};
      window.KatmanViews.logs = view;
    }
  }
}());
