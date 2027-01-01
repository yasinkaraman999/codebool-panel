/* Codebool · Ctrl+K komut paleti.
 *
 * Üst çubuktaki arama kutusu (#global-search) yalnızca tetikleyicidir; Ctrl+K /
 * Cmd+K, '/' ya da kutuya tıklama paleti açar. Palet:
 *   - menü sayfalarını ve rolün izin verdiği birkaç işlemi istemcide süzer,
 *   - 2+ karakterde GET /ui/search?q= ile rol kapsamlı sunucu sonuçlarını
 *     (alan adı, abonelik, müşteri, satıcı, posta kutusu, veritabanı) getirir,
 *   - son açılanları kullanıcıya özel localStorage anahtarında tutar.
 * Klavye: ↑/↓ gezin, Enter aç, Esc kapat. Odak her zaman giriş kutusunda kalır;
 * etkin seçenek aria-activedescendant ile duyurulur (combobox + listbox).
 * CSP: satır içi stil/script yok; tüm metin esc() ile kaçışlanır.
 */
(function () {
  'use strict';

  var T = function (s, p) {
    if (window.t) return window.t(s, p);
    return p ? s.replace(/\{(\w+)\}/g, function (m, k) { return p[k] === undefined ? m : String(p[k]); }) : s;
  };
  var N_ = window.N_ || function (s) { return s; };
  var DEBOUNCE_MS = 180;
  var MIN_CHARS = 2;
  var RECENT_MAX = 8;
  var LOCAL_MAX = 6;

  var root = null, input = null, list = null, prevFocus = null;
  var options = [], active = -1, seq = 0, timer = null;
  var server = { q: '', groups: [], busy: false, failed: false };

  function escHtml(value) {
    return String(value === null || value === undefined ? '' : value)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  }
  function role() { return (typeof me !== 'undefined' && me && me.role) || ''; }
  function userId() { return (typeof me !== 'undefined' && me && me.id) || 'anon'; }
  function norm(s) { return String(s || '').toLocaleLowerCase('tr'); }
  function isMac() { return /Mac|iPhone|iPad/.test(navigator.platform || navigator.userAgent || ''); }

  /* ------------------------------------------------------------ recent */
  function recentKey() { return 'clp_palette_recent:' + userId(); }
  function recentLoad() {
    try {
      var raw = JSON.parse(localStorage.getItem(recentKey()) || '[]');
      return Array.isArray(raw) ? raw.filter(function (x) { return x && x.label && x.route; }).slice(0, RECENT_MAX) : [];
    } catch (e) { return []; }
  }
  function recentPush(item) {
    if (!item || !item.route || item.kind === 'action') return;
    var key = item.kind + ':' + (item.id || item.route.page);
    var next = [{ kind: item.kind, id: item.id || '', label: item.label, sub: item.sub || '', group: item.group || '', route: item.route }]
      .concat(recentLoad().filter(function (x) { return (x.kind + ':' + (x.id || x.route.page)) !== key; }))
      .slice(0, RECENT_MAX);
    try { localStorage.setItem(recentKey(), JSON.stringify(next)); } catch (e) { /* storage full / private mode */ }
  }

  /* ------------------------------------------------------- local items */
  function pages() {
    var out = [];
    try {
      (typeof uiVisibleMenu === 'function' ? uiVisibleMenu() : []).forEach(function (g) {
        g.items.forEach(function (it) {
          if (it.disabled) return;
          out.push({ kind: 'page', id: it.key, label: T(it.label), sub: T(g.label), route: { page: it.key } });
        });
      });
    } catch (e) { /* menu not ready */ }
    return out;
  }
  function actions() {
    var r = role(), out = [];
    if (r === 'superadmin' || r === 'reseller') {
      out.push({ kind: 'action', id: 'subscription-new', label: T('Yeni abonelik'), sub: T('Abonelik sihirbazını aç'), run: function () { uiGo('subscription-new'); } });
      out.push({ kind: 'action', id: 'domain-new', label: T('Yeni alan adı'), sub: T('Alan adı sihirbazını aç'), run: function () { uiGo('domain-new'); } });
    }
    if (typeof uiToggleTheme === 'function') {
      out.push({ kind: 'action', id: 'theme', label: T('Tema değiştir'), sub: T('Sistem / açık / koyu'), run: function () { uiToggleTheme(); } });
    }
    out.push({ kind: 'action', id: 'logout', label: T('Çıkış yap'), sub: T('Oturumu kapat'), run: function () { var b = document.querySelector('#logout'); if (b) b.click(); } });
    return out;
  }
  function filterLocal(items, q) {
    var needle = norm(q);
    if (!needle) return items;
    return items.filter(function (it) { return norm(it.label).indexOf(needle) !== -1 || norm(it.sub).indexOf(needle) !== -1; })
      .sort(function (a, b) { return (norm(a.label).indexOf(needle) === 0 ? 0 : 1) - (norm(b.label).indexOf(needle) === 0 ? 0 : 1); });
  }

  /* ------------------------------------------------------------ server */
  function fetchServer(q) {
    var mine = ++seq;
    server = { q: q, groups: [], busy: true, failed: false };
    paint();
    api('/ui/search?q=' + encodeURIComponent(q)).then(function (body) {
      if (mine !== seq || !root || root.hidden) return;
      server = { q: q, groups: (body && body.groups) || [], busy: false, failed: false };
      paint();
    }).catch(function (e) {
      if (mine !== seq || !root || root.hidden) return;
      server = { q: q, groups: [], busy: false, failed: !(e && e.name === 'AbortError') };
      paint();
    });
  }
  function schedule() {
    clearTimeout(timer);
    var q = input.value.trim();
    if (q.length < MIN_CHARS) { seq++; server = { q: '', groups: [], busy: false, failed: false }; paint(); return; }
    if (q === server.q && !server.failed) { paint(); return; }
    server.busy = true; paint();
    timer = setTimeout(function () { fetchServer(q); }, DEBOUNCE_MS);
  }

  /* ------------------------------------------------------------- paint */
  var KIND = { domains: 'domain', subscriptions: 'subscription', customers: 'customer', resellers: 'reseller', mailboxes: 'mailbox', databases: 'database' };
  var KIND_LABEL = { page: N_('Sayfa'), action: N_('İşlem'), domain: N_('Alan adı'), subscription: N_('Abonelik'), customer: N_('Müşteri'), reseller: N_('Bayi'), mailbox: N_('Posta'), database: N_('Veritabanı') };

  function sections() {
    var q = input ? input.value.trim() : '';
    var out = [];
    if (!q) {
      var recent = recentLoad();
      if (recent.length) out.push({ key: 'recent', label: T('Son açılanlar'), items: recent });
      out.push({ key: 'actions', label: T('İşlemler'), items: actions() });
      out.push({ key: 'pages', label: T('Sayfalar'), items: pages() });
      return out;
    }
    (server.q === q ? server.groups : []).forEach(function (g) {
      var kind = KIND[g.key] || 'item';
      var items = (g.items || []).filter(function (it) { return it.route; }).map(function (it) {
        return { kind: kind, id: it.id, label: it.label, sub: it.sub, status: it.status, route: it.route, group: g.label };
      });
      if (items.length) out.push({ key: g.key, label: T(g.label), items: items, more: g.more });
    });
    var acts = filterLocal(actions(), q).slice(0, LOCAL_MAX);
    var pgs = filterLocal(pages(), q).slice(0, LOCAL_MAX);
    if (pgs.length) out.push({ key: 'pages', label: T('Sayfalar'), items: pgs });
    if (acts.length) out.push({ key: 'actions', label: T('İşlemler'), items: acts });
    return out;
  }

  function paint() {
    if (!list) return;
    var q = input.value.trim();
    var secs = sections();
    options = [];
    var html = '';
    secs.forEach(function (sec, si) {
      var gid = 'kp-g-' + si;
      html += '<div class="kp-group" role="group" aria-labelledby="' + gid + '"><p class="kp-group-label" id="' + gid + '">' + escHtml(sec.label) +
        (sec.more ? ' <small>' + escHtml(T('daha fazlası var; aramayı daraltın')) + '</small>' : '') + '</p>';
      sec.items.forEach(function (it) {
        var idx = options.length;
        options.push(it);
        html += '<div class="kp-opt" role="option" id="kp-opt-' + idx + '" data-kp-idx="' + idx + '" aria-selected="false">' +
          '<span class="kp-kind">' + escHtml(T(KIND_LABEL[it.kind] || '')) + '</span>' +
          '<span class="kp-label">' + escHtml(it.label) + '</span>' +
          (it.sub ? '<small class="kp-sub">' + escHtml(it.sub) + '</small>' : '') + '</div>';
      });
      html += '</div>';
    });
    var status = '';
    if (q.length >= MIN_CHARS && server.busy) status = T('Aranıyor…');
    else if (q.length >= MIN_CHARS && server.failed) status = T('Sunucu sonuçları yüklenemedi. Yeniden yazmayı deneyin.');
    else if (q.length > 0 && q.length < MIN_CHARS) status = T('Kayıt aramak için en az 2 karakter yazın.');
    else if (q && !options.length) status = T('Sonuç bulunamadı.');
    if (status) html += '<p class="kp-status" role="status">' + escHtml(status) + '</p>';
    list.innerHTML = html;
    setActive(options.length ? Math.min(Math.max(active, 0), options.length - 1) : -1);
  }

  function setActive(i) {
    active = i;
    var nodes = list.querySelectorAll('[data-kp-idx]');
    for (var n = 0; n < nodes.length; n++) {
      var on = Number(nodes[n].getAttribute('data-kp-idx')) === i;
      nodes[n].setAttribute('aria-selected', on ? 'true' : 'false');
      nodes[n].classList.toggle('active', on);
      if (on && nodes[n].scrollIntoView) nodes[n].scrollIntoView({ block: 'nearest' });
    }
    if (i >= 0) input.setAttribute('aria-activedescendant', 'kp-opt-' + i);
    else input.removeAttribute('aria-activedescendant');
  }

  /* ------------------------------------------------------------- route */
  function go(item) {
    if (!item) return;
    close(false);
    if (item.kind === 'action') { try { item.run(); } catch (e) { tell(e.message || T('İşlem başlatılamadı.'), true); } return; }
    recentPush(item);
    var r = item.route || {};
    var page = r.page;
    if (!page) return;
    if (page === 'domains' && r.id && window.KatmanOpenDomainTab) { window.KatmanOpenDomainTab(r.id, r.tab || 'dash'); return; }
    if (page === 'subscriptions' && r.id && window.KatmanOpenSubscription) { window.KatmanOpenSubscription(r.id, r.tab || ''); return; }
    if (page === 'customers' && r.id) window.KatmanCustomerOpen = r.id;
    if (page === 'resellers' && r.id) window.KatmanResellerOpen = r.id;
    if (typeof uiRouteKeyValid === 'function' && !uiRouteKeyValid(page)) { tell(T('Bu sayfa hesabınızda açık değil.'), true); return; }
    /* Same page again: drop the mounted module so it re-reads the open hint. */
    if (r.id && typeof tab !== 'undefined' && tab === page && typeof uiDestroyPage === 'function') uiDestroyPage();
    uiGo(page);
  }

  /* -------------------------------------------------------------- open */
  function build() {
    root = document.createElement('div');
    root.className = 'kp-backdrop';
    root.hidden = true;
    root.innerHTML = '<div class="kp" role="dialog" aria-modal="true" aria-label="' + escHtml(T('Komut paleti')) + '">' +
      '<div class="kp-head"><span class="kp-icon" aria-hidden="true">' + (typeof icon === 'function' ? icon('search') : '') + '</span>' +
      '<input type="text" class="kp-input" role="combobox" aria-expanded="true" aria-controls="kp-list" aria-autocomplete="list" autocomplete="off" spellcheck="false" maxlength="64" placeholder="' +
      escHtml(T('Alan adı, abonelik, müşteri, sayfa veya işlem ara…')) + '" aria-label="' + escHtml(T('Genel arama')) + '">' +
      '<button type="button" class="kp-close" data-kp-close aria-label="' + escHtml(T('Kapat')) + '">Esc</button></div>' +
      '<div class="kp-list" id="kp-list" role="listbox" aria-label="' + escHtml(T('Arama sonuçları')) + '"></div>' +
      '<p class="kp-foot" aria-hidden="true"><span><kbd>↑</kbd><kbd>↓</kbd> ' + escHtml(T('gezin')) + '</span><span><kbd>Enter</kbd> ' + escHtml(T('aç')) +
      '</span><span><kbd>Esc</kbd> ' + escHtml(T('kapat')) + '</span></p></div>';
    document.body.appendChild(root);
    input = root.querySelector('.kp-input');
    list = root.querySelector('.kp-list');
    input.addEventListener('input', function () { active = 0; schedule(); });
    root.addEventListener('keydown', onKey);
    root.addEventListener('mousedown', function (e) { if (e.target === root) { e.preventDefault(); close(true); } });
    root.querySelector('[data-kp-close]').addEventListener('click', function () { close(true); });
    list.addEventListener('mousedown', function (e) { if (e.target.closest('[data-kp-idx]')) e.preventDefault(); });
    list.addEventListener('click', function (e) {
      var opt = e.target.closest('[data-kp-idx]');
      if (opt) go(options[Number(opt.getAttribute('data-kp-idx'))]);
    });
    list.addEventListener('mousemove', function (e) {
      var opt = e.target.closest('[data-kp-idx]');
      if (opt) { var i = Number(opt.getAttribute('data-kp-idx')); if (i !== active) setActive(i); }
    });
  }

  function onKey(e) {
    /* Keep the shell's global key handler (Esc closes drawers, arrows drive
       the legacy list) out of the palette. */
    e.stopPropagation();
    if (e.key === 'Escape') { e.preventDefault(); close(true); return; }
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault();
      if (!options.length) return;
      var next = e.key === 'ArrowDown' ? (active + 1) % options.length : (active <= 0 ? options.length - 1 : active - 1);
      setActive(next);
      return;
    }
    if (e.key === 'Home' && options.length && !input.value) { e.preventDefault(); setActive(0); return; }
    if (e.key === 'End' && options.length && !input.value) { e.preventDefault(); setActive(options.length - 1); return; }
    if (e.key === 'Enter') { e.preventDefault(); if (active >= 0) go(options[active]); return; }
    if (e.key === 'Tab') { e.preventDefault(); input.focus(); }
  }

  function open(initial) {
    if (typeof me === 'undefined' || !me) return;
    if (typeof uiModal !== 'undefined' && uiModal) return;
    if (!root) build();
    if (typeof uiClosePopovers === 'function') uiClosePopovers();
    if (!root.hidden) { input.focus(); input.select(); return; }
    prevFocus = document.activeElement;
    root.hidden = false;
    document.body.classList.add('kp-open');
    input.value = initial || '';
    active = 0;
    seq++;
    server = { q: '', groups: [], busy: false, failed: false };
    schedule();
    input.focus();  // now, so keys typed right after the shortcut are not lost
    setTimeout(function () { input.focus(); if (input.value) input.setSelectionRange(input.value.length, input.value.length); }, 0);
  }

  function close(restore) {
    if (!root || root.hidden) return;
    clearTimeout(timer); seq++;
    root.hidden = true;
    document.body.classList.remove('kp-open');
    list.innerHTML = '';
    options = [];
    var trigger = document.querySelector('#global-search');
    if (trigger) trigger.value = '';
    if (restore && prevFocus && prevFocus.focus && prevFocus !== trigger && document.contains(prevFocus)) prevFocus.focus();
    prevFocus = null;
  }

  /* The top-bar input stays visible as the entry point; typing in it or
     clicking it opens the palette with what was typed. */
  function bindTrigger(el) {
    if (!el || el.dataset.kpBound === '1') return;
    el.dataset.kpBound = '1';
    el.setAttribute('aria-haspopup', 'dialog');
    el.setAttribute('placeholder', T('Ara veya komut çalıştır'));
    var kbd = el.parentNode && el.parentNode.querySelector('.search-kbd');
    if (kbd) kbd.textContent = isMac() ? '⌘K' : 'Ctrl K';
    el.addEventListener('focus', function () { var v = el.value; el.blur(); open(v); });
    el.addEventListener('input', function () { var v = el.value; el.value = ''; open(v); });
    el.addEventListener('mousedown', function (e) { e.preventDefault(); open(el.value); });
  }

  document.addEventListener('keydown', function (e) {
    if ((e.ctrlKey || e.metaKey) && !e.altKey && !e.shiftKey && (e.key === 'k' || e.key === 'K')) {
      if (typeof me === 'undefined' || !me) return;
      e.preventDefault();
      e.stopPropagation();
      if (root && !root.hidden) close(true); else open('');
    }
  }, true);

  window.KatmanPalette = { open: open, close: close, bindTrigger: bindTrigger, isOpen: function () { return Boolean(root && !root.hidden); } };

  /* app.js binds the trigger when it paints the shell; cover a shell that was
     painted before this deferred module loaded. */
  var existing = document.querySelector('#global-search');
  if (existing) bindTrigger(existing);
})();
