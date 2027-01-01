/* Codebool · üst çubuk görev göstergesi (çalışan işlemler).
 *
 * GET /ui/operations/active rol kapsamlı (müşteri kendi siteleri, bayi kendi
 * müşterileri, süper yönetici hepsi) kuyruktaki/çalışan işlemleri ve son
 * dakikalarda bitenleri döner. Bu modül:
 *   - #tasks-wrap içine sayaç rozetli bir düğme ve açılır liste çizer,
 *   - bir işlem sürerken 5 sn, boştayken 30 sn'de bir sorar; sekme gizliyken
 *     durur, görünür olunca hemen yeniler,
 *   - çalışırken gördüğü bir işlem bitince bir kez "… tamamlandı" /
 *     "… başarısız" bildirimi gösterir (sessionStorage ile tekrarsız),
 *   - app.js'teki api() her yazma isteğinden sonra kick() çağırır, böylece
 *     kullanıcının başlattığı kısa işlemler de görülür.
 * CSP: satır içi stil/script yok; ilerleme çubuğu <progress> ile çizilir.
 */
(function () {
  'use strict';

  var T = function (s, p) {
    if (window.t) return window.t(s, p);
    return p ? s.replace(/\{(\w+)\}/g, function (m, k) { return p[k] === undefined ? m : String(p[k]); }) : s;
  };
  var N_ = window.N_ || function (s) { return s; };
  var BUSY_MS = 5000, IDLE_MS = 30000, KICK_MS = 1500;

  var host = null, btn = null, panel = null;
  var data = { active: [], recent: [] };
  var timer = null, inflight = false, loaded = false, failures = 0;
  var seen = null, toasted = null, owner = '';

  function escHtml(value) {
    return String(value === null || value === undefined ? '' : value)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  }
  function signedIn() { return typeof me !== 'undefined' && me && me.id !== undefined; }
  function uid() { return signedIn() ? String(me.id || 'legacy') : ''; }

  /* ids seen while active / already toasted, per user and per tab session */
  function store(name) { return 'clp_tasks_' + name + ':' + uid(); }
  function loadSet(name) {
    try { var raw = JSON.parse(sessionStorage.getItem(store(name)) || '[]'); return new Set(Array.isArray(raw) ? raw.slice(-200) : []); }
    catch (e) { return new Set(); }
  }
  function saveSet(name, set) {
    try { sessionStorage.setItem(store(name), JSON.stringify(Array.from(set).slice(-200))); } catch (e) { /* private mode */ }
  }
  function ensureUser() {
    if (owner === uid() && seen) return;
    owner = uid();
    seen = loadSet('seen'); toasted = loadSet('toasted');
    data = { active: [], recent: [] }; loaded = false;
  }

  /* ------------------------------------------------------------- poll */
  function schedule(ms) {
    clearTimeout(timer);
    if (document.hidden || !signedIn()) return;
    timer = setTimeout(poll, ms);
  }
  function poll() {
    clearTimeout(timer);
    if (!signedIn() || document.hidden) return;
    if (inflight) { schedule(KICK_MS); return; }
    ensureUser();
    inflight = true;
    var who = uid();
    fetch('/ui/operations/active', { credentials: 'same-origin', headers: { Accept: 'application/json' } })
      .then(function (r) {
        if (r.status === 401 || r.status === 403) { var e = new Error('auth'); e.stop = true; throw e; }
        if (!r.ok) throw new Error('http ' + r.status);
        return r.json();
      })
      .then(function (body) {
        inflight = false;
        if (who !== uid()) { schedule(KICK_MS); return; }
        failures = 0;
        apply(body || {});
        schedule(data.active.length ? BUSY_MS : IDLE_MS);
      })
      .catch(function (e) {
        inflight = false;
        if (e && e.stop) { clearTimeout(timer); return; }
        failures = Math.min(failures + 1, 4);
        schedule(IDLE_MS * failures);
      });
  }

  function apply(body) {
    var active = Array.isArray(body.active) ? body.active : [];
    var recent = Array.isArray(body.recent) ? body.recent : [];
    loaded = true;
    active.forEach(function (item) { seen.add(item.id); });
    recent.forEach(function (item) {
      if (!seen.has(item.id) || toasted.has(item.id)) return;
      toasted.add(item.id);
      seen.delete(item.id);
      toast(item);
    });
    saveSet('seen', seen); saveSet('toasted', toasted);
    data = { active: active, recent: recent };
    paint();
  }

  function toast(item) {
    var name = T(item.title || N_('İşlem')) + (item.site ? ' (' + item.site + ')' : '');
    if (typeof tell !== 'function') return;
    if (item.state === 'failed') tell(item.error ? T('{ad} başarısız: {hata}', { ad: name, hata: String(item.error).slice(0, 140) }) : T('{ad} başarısız.', { ad: name }), true);
    else tell(T('{ad} tamamlandı.', { ad: name }));
  }

  /* ------------------------------------------------------------ paint */
  var STATE = { queued: N_('Sırada'), running: N_('Çalışıyor'), succeeded: N_('Tamamlandı'), failed: N_('Başarısız') };

  function ago(iso) {
    var at = Date.parse(iso || '');
    if (!at) return '';
    var s = Math.max(0, Math.round((Date.now() - at) / 1000));
    if (s < 60) return T('{n} sn', { n: s });
    if (s < 3600) return T('{n} dk', { n: Math.round(s / 60) });
    return T('{n} sa', { n: Math.round(s / 3600) });
  }

  function row(item, index, kind) {
    var state = item.state || 'running';
    var meta = [item.site, item.stage, kind === 'active' ? ago(item.created_at) : ago(item.finished_at)].filter(Boolean).join(' · ');
    var progress = typeof item.progress === 'number'
      ? '<progress class="tk-progress" max="100" value="' + escHtml(Math.round(item.progress)) + '">' + escHtml(Math.round(item.progress)) + '%</progress>'
      : (state === 'running' ? '<progress class="tk-progress"></progress>' : '');
    var tag = item.route ? 'button type="button"' : 'div';
    var end = item.route ? 'button' : 'div';
    return '<li class="tk-item tk-' + escHtml(state) + '"><' + tag + ' class="tk-row" role="menuitem"' + (item.route ? ' data-tk-open="' + escHtml(kind + ':' + index) + '"' : '') + '>' +
      '<span class="tk-head"><strong class="tk-title">' + escHtml(T(item.title || N_('İşlem'))) + '</strong>' +
      '<span class="tk-state">' + escHtml(T(STATE[state] || state)) + '</span></span>' +
      (meta ? '<small class="tk-meta">' + escHtml(meta) + '</small>' : '') +
      (item.error && state === 'failed' ? '<small class="tk-error">' + escHtml(String(item.error).slice(0, 160)) + '</small>' : '') +
      progress + '</' + end + '></li>';
  }

  function panelHtml() {
    var a = data.active, r = data.recent;
    var html = '<p class="pop-head"><strong>' + escHtml(T('Çalışan işlemler')) + '</strong><small>' +
      escHtml(a.length ? T('{n} etkin', { n: a.length }) : T('Şu an çalışan işlem yok')) + '</small></p>';
    if (!loaded) html += '<p class="pop-empty">' + escHtml(T('Yükleniyor…')) + '</p>';
    if (a.length) html += '<ul class="tk-list">' + a.map(function (it, i) { return row(it, i, 'active'); }).join('') + '</ul>';
    if (r.length) {
      html += '<p class="tk-sub">' + escHtml(T('Son biten')) + '</p><ul class="tk-list">' +
        r.slice(0, 6).map(function (it, i) { return row(it, i, 'recent'); }).join('') + '</ul>';
    }
    if (loaded && !a.length && !r.length) html += '<p class="pop-empty">' + escHtml(T('Son 10 dakikada işlem yok.')) + '</p>';
    var r0 = (typeof me !== 'undefined' && me && me.role) || '';
    if (r0 === 'superadmin' || r0 === 'reseller') html += '<button type="button" class="tk-all" role="menuitem" data-tk-all>' + escHtml(T('Tüm işlemleri gör')) + '</button>';
    return html;
  }

  function paint() {
    if (!host || !btn) return;
    var n = data.active.length;
    var badge = btn.querySelector('.tk-badge');
    badge.textContent = n > 99 ? '99+' : String(n);
    badge.hidden = !n;
    btn.classList.toggle('busy', n > 0);
    var label = n ? T('Çalışan işlemler: {n}', { n: n }) : T('Çalışan işlem yok');
    btn.setAttribute('aria-label', label);
    btn.title = label;
    if (!panel.hidden) panel.innerHTML = panelHtml();
  }

  function openItem(key) {
    var parts = String(key || '').split(':');
    var list = parts[0] === 'active' ? data.active : data.recent;
    var item = list[Number(parts[1])];
    if (!item || !item.route) return;
    toggle(false);
    var r = item.route;
    if (r.page === 'domains' && r.id && window.KatmanOpenDomainTab) { window.KatmanOpenDomainTab(r.id, r.tab || 'dash'); return; }
    if (typeof uiRouteKeyValid === 'function' && !uiRouteKeyValid(r.page)) return;
    uiGo(r.page);
  }

  function toggle(open) {
    if (!panel) return;
    var want = open === undefined ? panel.hidden : open;
    if (want && typeof uiClosePopovers === 'function') uiClosePopovers();
    panel.hidden = !want;
    btn.setAttribute('aria-expanded', want ? 'true' : 'false');
    if (want) { panel.innerHTML = panelHtml(); poll(); }
  }

  function onDocClick(e) {
    if (!panel || panel.hidden) return;
    if (host && host.contains(e.target)) return;
    toggle(false);
  }
  function onDocKey(e) {
    if (e.key === 'Escape' && panel && !panel.hidden) { toggle(false); if (btn) btn.focus(); }
  }

  /* Called by app.js each time it paints the shell (the top bar is rebuilt). */
  function mount(el) {
    if (!el || !signedIn()) return;
    ensureUser();
    host = el;
    if (el.dataset.tkMounted !== '1') {
      el.dataset.tkMounted = '1';
      el.innerHTML = '<button type="button" class="icon-btn tk-btn" id="tasks-btn" aria-haspopup="menu" aria-expanded="false" aria-controls="tasks-panel">' +
        (typeof icon === 'function' ? icon('clock') : '') + '<span class="tk-badge" hidden>0</span></button>' +
        '<div class="popover tk-pop" id="tasks-panel" role="menu" aria-label="' + escHtml(T('Çalışan işlemler')) + '" hidden></div>';
    }
    btn = el.querySelector('#tasks-btn');
    panel = el.querySelector('#tasks-panel');
    btn.onclick = function (e) { e.stopPropagation(); toggle(); };
    panel.onclick = function (e) {
      var open = e.target.closest('[data-tk-open]');
      if (open) { e.preventDefault(); openItem(open.getAttribute('data-tk-open')); return; }
      if (e.target.closest('[data-tk-all]')) { toggle(false); uiGo('jobs'); }
    };
    paint();
    if (!loaded && !inflight) poll();
    else if (!timer && !inflight) schedule(data.active.length ? BUSY_MS : IDLE_MS);
  }

  function kick() {
    if (!signedIn()) return;
    clearTimeout(timer);
    timer = setTimeout(poll, KICK_MS);
  }

  document.addEventListener('click', onDocClick, true);
  document.addEventListener('keydown', onDocKey);
  document.addEventListener('visibilitychange', function () {
    if (document.hidden) clearTimeout(timer);
    else if (signedIn()) poll();
  });

  window.KatmanTasks = { mount: mount, kick: kick, refresh: poll };

  var existing = document.querySelector('#tasks-wrap');
  if (existing) mount(existing);
})();
