/* Codebool · üst çubuktaki sürüm numarası, "Sürüm notları" penceresi ve panel
 * güncellemesi (docs/panel-update.md).
 *
 * Yalnız süper yönetici görür. GET /system/panel/releases kurulu sürümü, yeni
 * sürümü ve notları döner; saatte bir tazelenir. Not metinleri sürümle gelen
 * içeriktir, arayüz metni değildir: çevrilmez. Kurulum sunucuda ayrı bir iş
 * olarak sürer; panel yeniden başlarken istekler boşa düşer, pencere bekler.
 * CSP: satır içi stil/script yok.
 */
(function () {
  'use strict';

  var T = function (s, p) { return window.t ? window.t(s, p) : s; };
  var N_ = window.N_ || function (s) { return s; };
  var GROUPS = [['added', 'ok'], ['improved', 'info'], ['fixed', 'warn']];
  var STALE_MS = 3600000, POLL_MS = 1500, JOB_KEY = 'clp_panel_update';
  /* Names of the steps come from the server in Turkish (ops/panel_update.py). */
  var STEPS = [N_('Ön kontrol'), N_('İmza kontrolü'), N_('Paket indirme'), N_('Yedek alma'), N_('Kurulum'),
    N_('Panelin yeniden başlaması'), N_('Son kontrol'), N_('Eski sürüme dönüş')];
  var data = null, loadedAt = 0, pending = null, host = null;

  function escHtml(value) {
    return String(value === null || value === undefined ? '' : value)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  }
  function allowed() { return typeof me !== 'undefined' && me && me.role === 'superadmin'; }
  function label(group) {
    return group === 'added' ? T('Eklenen') : group === 'improved' ? T('İyileştirilen') : T('Düzeltilen');
  }
  function fold(s) { return String(s).toLocaleLowerCase('tr'); }
  function day(iso) {
    var p = String(iso).split('-').map(Number);
    return new Date(p[0], p[1] - 1, p[2]).toLocaleDateString(document.documentElement.lang || 'tr', { day: 'numeric', month: 'long', year: 'numeric' });
  }

  function load() {
    if (data && Date.now() - loadedAt < STALE_MS) return Promise.resolve(data);
    if (!pending) {
      pending = api('/system/panel/releases').then(function (body) { data = body; loadedAt = Date.now(); pending = null; return body; },
        function (e) { pending = null; throw e; });
    }
    return pending;
  }

  function paint() {
    if (!host || !host.isConnected) return;
    if (!allowed() || !data) { host.innerHTML = ''; return; }
    if (data.latest) {
      host.innerHTML = '<button type="button" class="pv-btn pv-new" aria-label="' +
        escHtml(T('Yeni sürüm {surum} var, notları ve kurulumu aç', { surum: data.latest })) + '"><span class="pv-dot"></span>' +
        escHtml(T('Yeni sürüm')) + ' v' + escHtml(data.latest) + '</button>';
      host.firstChild.onclick = open;
      return;
    }
    host.innerHTML = '<button type="button" class="pv-btn" title="' + escHtml(T('Sürüm notları')) + '" aria-label="' +
      escHtml(T('Panel sürümü {surum}, sürüm notlarını aç', { surum: data.version })) + '">v' + escHtml(data.version) + '</button>';
    host.firstChild.onclick = open;
  }
  function mount(el) {
    host = el;
    if (!host || !allowed()) { if (host) host.innerHTML = ''; return; }
    paint();
    load().then(paint, function () { /* the number stays hidden; the menu entry still reports the error */ });
  }

  function rows(query, group) {
    var q = fold(query.trim());
    return data.releases.map(function (r) {
      var whole = q && fold(r.version + ' ' + r.title).indexOf(q) >= 0;
      var groups = GROUPS.filter(function (g) { return !group || g[0] === group; }).map(function (g) {
        return [g, r[g[0]].filter(function (line) { return !q || whole || fold(line).indexOf(q) >= 0; })];
      }).filter(function (x) { return x[1].length; });
      if (!groups.length) return '';
      return '<li class="pv-release"><div class="pv-head"><strong>v' + escHtml(r.version) + '</strong>' +
        (r.version === data.version ? '<span class="pv-tag">' + escHtml(T('Kurulu sürüm')) + '</span>' :
          data.latest && data.releases.indexOf(r) < data.releases.findIndex(function (x) { return x.version === data.version; })
            ? '<span class="pv-tag pv-tag-new">' + escHtml(T('Yeni')) + '</span>' : '') +
        '<time datetime="' + escHtml(r.date) + '">' + escHtml(day(r.date)) + '</time></div>' +
        (r.title ? '<p class="pv-title">' + escHtml(r.title) + '</p>' : '') +
        groups.map(function (x) {
          return '<section class="pv-group pv-' + x[0][1] + '"><h3>' + escHtml(label(x[0][0])) + '</h3><ul>' +
            x[1].map(function (line) { return '<li>' + escHtml(line) + '</li>'; }).join('') + '</ul></section>';
        }).join('') + '</li>';
    }).join('');
  }

  function open() {
    var job = storedJob();
    if (job) { progress(job); return; }
    load().then(show, function (e) { tell(e.message, true); });
  }
  function storedJob() { try { return sessionStorage.getItem(JOB_KEY); } catch (e) { return null; } }
  function storeJob(id) { try { if (id) sessionStorage.setItem(JOB_KEY, id); else sessionStorage.removeItem(JOB_KEY); } catch (e) { /* private mode */ } }

  function updateHtml() {
    if (data.latest) {
      return '<div class="pv-update pv-has-new"><div><strong>' + escHtml(T('v{surum} yüklenmeye hazır', { surum: data.latest })) + '</strong><p>' +
        escHtml(T('Kurulum sırasında panel bir iki dakika açılmaz. Siteler çalışmaya devam eder. Sorun çıkarsa eski sürüme kendiliğinden dönülür.')) + '</p>' +
        (data.reboot ? '<p class="pv-reboot">' + escHtml(T('Bu sürüm, kurulumdan sonra sunucunun yeniden başlatılmasını istiyor. Zamanını siz seçersiniz.')) + '</p>' : '') +
        '</div><button type="button" class="primary" data-install>' + escHtml(T('Şimdi yükle')) + '</button></div>';
    }
    var when = data.checked ? T('Son denetim: {zaman}', { zaman: new Date(data.checked).toLocaleString(document.documentElement.lang || 'tr', { dateStyle: 'medium', timeStyle: 'short' }) }) : T('Henüz denetlenmedi.');
    return '<div class="pv-update"><div><strong>' + escHtml(data.check_failed ? T('Yeni sürüm denetlenemedi') : data.checked ? T('Panel güncel') : 'v' + data.version) +
      '</strong><p>' + escHtml(when) + '</p></div><button type="button" class="quiet" data-check>' + escHtml(T('Şimdi denetle')) + '</button></div>';
  }
  function check(button) {
    button.disabled = true; button.textContent = T('Denetleniyor…');
    api('/system/panel/check', 'POST', {}).then(function (r) {
      if (!r.new) tell(T('Panel güncel.'));
    }, function (e) { tell(e.message, true); }).then(function () {
      loadedAt = 0;
      return load();
    }).then(function () {
      paint();
      var layer = document.querySelector('.pv-layer:not(.pv-run)');
      if (layer) layer.redraw();
    }, function () { button.disabled = false; button.textContent = T('Şimdi denetle'); });
  }
  function install(button) {
    button.disabled = true; button.textContent = T('Başlatılıyor…');
    api('/system/panel/update', 'POST', {}).then(function (r) {
      var layer = document.querySelector('.pv-layer'); if (layer) layer.shut();
      progress(r.job_id);
    }, function (e) { tell(e.message, true); button.disabled = false; button.textContent = T('Şimdi yükle'); });
  }

  /* Live view of a running (or finished) panel update. */
  function progress(id) {
    if (document.querySelector('.pv-layer')) return;
    storeJob(id);
    var target = data && data.latest, job = null, log = '', down = false, timer = null, closed = false;
    var layer = document.createElement('div');
    layer.className = 'modal-backdrop pv-layer pv-run';
    layer.innerHTML = '<div class="modal wide pv" role="dialog" aria-modal="true" aria-labelledby="pv-title" tabindex="-1">' +
      '<header class="modal-head"><h2 id="pv-title">' + escHtml(T('Panel güncelleniyor')) + '</h2>' +
      '<button type="button" class="icon-btn" data-close aria-label="' + escHtml(T('Kapat')) + '">' + icon('close') + '</button></header>' +
      '<div class="modal-body"><div data-state role="status"></div><ol class="pv-steps"></ol><pre class="pv-log" tabindex="0" aria-label="' +
      escHtml(T('Kurulum günlüğü')) + '"></pre></div><footer class="modal-foot"></footer></div>';
    document.body.appendChild(layer);
    var box = layer.firstChild;
    layer.shut = close;
    function close() {
      closed = true; clearTimeout(timer);
      document.removeEventListener('keydown', onKey, true);
      layer.remove();
    }
    function onKey(e) { if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); close(); } }
    document.addEventListener('keydown', onKey, true);
    box.querySelector('[data-close]').onclick = close;
    box.focus();
    function note(tone, title, text) {
      return '<div class="pv-note pv-note-' + tone + '"><strong>' + escHtml(title) + '</strong>' + (text ? '<p>' + escHtml(text) + '</p>' : '') + '</div>';
    }
    function stateHtml() {
      var sum = (job && job.summary) || {};
      if (!job || job.state === 'running') {
        return down ? note('wait', T('Panel yeniden başlıyor'), T('Kurulum sunucuda sürüyor; bağlantı gelince buradan devam eder.'))
          : note('run', T('Kurulum sürüyor'), T('Bu pencereyi kapatsanız da kurulum sunucuda devam eder.'));
      }
      if (job.state === 'ok') {
        return note('ok', T('v{surum} kuruldu', { surum: sum.to || target || '' }), sum.release_reboot
          ? T('Güncellemenin tamamlanması için sunucunun yeniden başlatılması gerekiyor. Bu sırada siteler de bir iki dakika açılmaz.') : '');
      }
      if (sum.rolled_back) return note('bad', T('Kurulum başarısız, eski sürüme dönüldü'), T('Panel v{surum} ile çalışıyor. Neden başarısız olduğu aşağıdaki adımda yazıyor.', { surum: sum.from }));
      if (sum.unchanged) return note('bad', T('Kurulum başlamadı'), T('Sunucuda hiçbir şey değişmedi. Nedeni aşağıdaki adımda yazıyor.'));
      return note('bad', T('Güncelleme tamamlanamadı'), (sum.attention || [])[0] || T('Ayrıntı için günlüğe bakın; gerekirse sunucuya SSH ile bağlanın.'));
    }
    function draw() {
      var done = job && job.state !== 'running', sum = (job && job.summary) || {};
      box.querySelector('[data-state]').innerHTML = stateHtml();
      if (done) box.querySelector('#pv-title').textContent = T('Panel güncellemesi');
      box.querySelector('.pv-steps').innerHTML = ((job && job.steps) || []).map(function (s) {
        return '<li class="pv-step pv-' + escHtml(s.state) + '"><span class="pv-mark" aria-hidden="true"></span><div><strong>' +
          escHtml(STEPS.indexOf(s.name) >= 0 ? T(s.name) : s.name) + '</strong>' + (s.detail ? '<small>' + escHtml(s.detail) + '</small>' : '') + '</div></li>';
      }).join('');
      var pre = box.querySelector('.pv-log'), stick = pre.scrollHeight - pre.scrollTop - pre.clientHeight < 40;
      pre.textContent = log || T('Günlük bekleniyor…');
      if (stick) pre.scrollTop = pre.scrollHeight;
      var foot = box.querySelector('.modal-foot');
      if (!done) { foot.innerHTML = ''; return; }
      foot.innerHTML = (job.state === 'ok' && sum.release_reboot ? '<button type="button" class="quiet" data-boot>' + escHtml(T('Yeniden başlatma sayfasını aç')) + '</button>' : '') +
        '<button type="button" class="primary" data-reload>' + escHtml(T('Paneli yenile')) + '</button>';
      foot.querySelector('[data-reload]').onclick = function () { location.reload(); };
      var boot = foot.querySelector('[data-boot]');
      if (boot) boot.onclick = function () { close(); uiGo('updates'); };
    }
    function poll() {
      /* A request caught by the restart can hang; give up early and say so. */
      var stop = new AbortController(), limit = setTimeout(function () { stop.abort(); }, 5000);
      fetch('/system/updates/jobs/' + encodeURIComponent(id), { credentials: 'same-origin', headers: { Accept: 'application/json' }, signal: stop.signal }).then(function (r) {
        if (r.status === 404 || r.status === 400) { storeJob(null); close(); return null; }
        if (r.status === 401) { storeJob(null); location.reload(); return null; }
        if (!r.ok) throw new Error('http');
        return r.json();
      }).then(function (body) {
        clearTimeout(limit);
        if (!body || closed) return;
        down = false; job = body.job; log = body.log;
        draw();
        if (job.state === 'running') timer = setTimeout(poll, POLL_MS);
        else { storeJob(null); loadedAt = 0; }
      }).catch(function () {
        clearTimeout(limit);
        if (closed) return;
        down = true; draw(); timer = setTimeout(poll, POLL_MS);
      });
    }
    draw(); poll();
  }

  function show() {
    paint();
    if (document.querySelector('.pv-layer')) return;
    var before = document.activeElement;
    var layer = document.createElement('div');
    layer.className = 'modal-backdrop pv-layer';
    layer.innerHTML = '<div class="modal wide pv" role="dialog" aria-modal="true" aria-labelledby="pv-title" tabindex="-1">' +
      '<header class="modal-head"><h2 id="pv-title">' + escHtml(T('Sürüm notları')) + '</h2>' +
      '<button type="button" class="icon-btn" data-close aria-label="' + escHtml(T('Kapat')) + '">' + icon('close') + '</button></header>' +
      '<div class="modal-body"><div data-update></div><div class="pv-tools"><input type="search" autocomplete="off" maxlength="100" placeholder="' +
      escHtml(T('Notlarda ara')) + '" aria-label="' + escHtml(T('Notlarda ara')) + '"><select aria-label="' + escHtml(T('Değişiklik türü')) +
      '"><option value="">' + escHtml(T('Tümü')) + '</option>' + GROUPS.map(function (g) {
        return '<option value="' + g[0] + '">' + escHtml(label(g[0])) + '</option>';
      }).join('') + '</select></div><ol class="pv-list"></ol><p class="empty" hidden>' + escHtml(T('Aramaya uyan not yok.')) + '</p></div></div>';
    document.body.appendChild(layer);
    var box = layer.firstChild, input = box.querySelector('input'), select = box.querySelector('select');
    function draw() {
      var html = rows(input.value, select.value);
      box.querySelector('.pv-list').innerHTML = html;
      box.querySelector('.empty').hidden = Boolean(html);
    }
    function close() {
      document.removeEventListener('keydown', onKey, true);
      layer.remove();
      if (before && document.contains(before)) before.focus();
    }
    function onKey(e) {
      if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); close(); return; }
      if (e.key !== 'Tab') return;
      var nodes = box.querySelectorAll('button,input,select'), first = nodes[0], last = nodes[nodes.length - 1];
      if (e.shiftKey && (document.activeElement === first || document.activeElement === box)) { e.preventDefault(); last.focus(); }
      else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
    }
    function drawUpdate() {
      var area = box.querySelector('[data-update]');
      area.innerHTML = updateHtml();
      var go = area.querySelector('[data-install]'), look = area.querySelector('[data-check]');
      if (go) go.onclick = function () { install(go); };
      if (look) look.onclick = function () { check(look); };
    }
    layer.redraw = function () { drawUpdate(); draw(); };
    layer.shut = close;
    input.oninput = draw; select.onchange = draw;
    box.querySelector('[data-close]').onclick = close;
    layer.addEventListener('mousedown', function (e) { if (e.target === layer) close(); });
    document.addEventListener('keydown', onKey, true);
    layer.redraw();
    box.focus();
  }

  document.addEventListener('click', function (e) {
    if (e.target.closest && e.target.closest('[data-panel-version]')) { uiClosePopovers(); open(); }
  });

  window.KatmanVersion = { mount: mount, open: open };
  var existing = document.querySelector('#version-wrap');
  if (existing) mount(existing);
})();
