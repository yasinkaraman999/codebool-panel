/* Katman · Compose panosu (window.KatmanDockerBoard).
 *
 * Solda projeler, ortada seçilenin düğmeleri, konteynerleri ve canlı günlüğü,
 * sağda dosyası. Abonelik › Docker (docker-apps.js) ve Sunucu › Docker
 * (docker-admin.js) aynı panoyu kullanır. Yenilenen yalnız liste ve durumdur;
 * yazılmakta olan dosyaya ve günlüğe dokunulmaz.
 */
(function () {
  'use strict';

  var D = window.KatmanDocker;

  /* ------------------------------------------------ satır numaralı editör */
  function paintYaml(line) {
    var m = /^(\s*(?:- )?)([\w.\/-]+|"[^"]*")(:)(?=\s|$)(.*)$/.exec(line);
    var value = function (text) {
      var cut = /(^|\s)#.*$/.exec(text), body = cut ? text.slice(0, cut.index) : text;
      return (/^\s*(?:- )?(["']).*\1\s*$/.test(body) ? '<b class="s">' + esc(body) + '</b>' : /^\s*(?:- )?(true|false|null|[\d.]+)\s*$/.test(body) ? '<b class="n">' + esc(body) + '</b>' : esc(body)) + (cut ? '<b class="c">' + esc(text.slice(cut.index)) + '</b>' : '');
    };
    return m ? esc(m[1]) + '<b class="k">' + esc(m[2] + m[3]) + '</b>' + value(m[4]) : value(line);
  }
  function paintEnv(line) {
    if (/^\s*#/.test(line)) return '<b class="c">' + esc(line) + '</b>';
    var i = line.indexOf('=');
    return i < 0 ? esc(line) : '<b class="k">' + esc(line.slice(0, i)) + '</b>=<b class="s">' + esc(line.slice(i + 1)) + '</b>';
  }
  function editor(area, paint) {
    var box = document.createElement('div');
    box.className = 'dk-editor';
    box.innerHTML = '<pre class="dk-gutter" aria-hidden="true"></pre><div><pre class="dk-paint" aria-hidden="true"></pre></div>';
    area.replaceWith(box); box.lastChild.append(area);
    var gutter = box.firstChild, back = box.querySelector('.dk-paint');
    function scroll() { gutter.scrollTop = area.scrollTop; back.scrollTop = area.scrollTop; back.scrollLeft = area.scrollLeft; }
    function draw() {
      var lines = area.value.split('\n');
      gutter.textContent = lines.map(function (_, i) { return i + 1; }).join('\n') + '\n\n';
      back.innerHTML = lines.map(paint).join('\n') + '\n\n';
      scroll();
    }
    area.addEventListener('input', draw);
    area.addEventListener('scroll', scroll);
    draw();
  }
  function editors(root) {
    var yaml = root.querySelector('textarea[name="yaml"]'), env = root.querySelector('textarea[name="env"]');
    if (yaml) editor(yaml, paintYaml);
    if (env) editor(env, paintEnv);
  }

  /* Satır başındaki UTC saat, bakanın saatine çevrilir. */
  function clock(d) {
    return { text: d.text.replace(/\| (\d{4}-\d\d-\d\dT[\d:]+)\.\d+Z/gm, function (_, at) { return '| ' + new Date(at + 'Z').toLocaleString('tr-TR', { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit' }); }) };
  }

  /* ------------------------------------------------ pano */
  /* o: {memory: {project}, top (düğmeler), empty, projects() → [{name, state: [yazı, ton], meta, actions,
     containers: [html], editable}], file(box, project, picked(name)), logs(name)} */
  function mount(pane, o) {
    var shown = null, query = '';
    pane.innerHTML = '<div class="dkb"><aside class="dkb-card dkb-list"><div class="dkb-top">' + o.top + '</div><input type="search" placeholder="' + esc(t('Proje ara')) + '" aria-label="' + esc(t('Proje ara')) + '"><nav aria-label="' + esc(t('Compose projeleri')) + '"></nav></aside><div class="dkb-body"></div></div>';
    var nav = pane.querySelector('nav'), body = pane.querySelector('.dkb-body'), search = pane.querySelector('input[type="search"]');
    search.oninput = function () { query = search.value.trim().toLowerCase(); update(); };
    function dirty() { return Array.prototype.some.call(body.querySelectorAll('[data-file] textarea'), function (x) { return x.value !== x.defaultValue; }); }
    function find(name) { return o.projects().filter(function (p) { return p.name === name; })[0]; }
    function html(node, text) { if (node && node.dataset.html !== text) { node.innerHTML = text; node.dataset.html = text; } }

    function choose(name) {
      if (name === shown) return;
      (dirty() ? uiConfirm({ title: N_('Kaydedilmemiş değişiklik var'), body: t('{ad} dosyasındaki değişiklik kaydedilmedi. Yine de çıkılsın mı?', { ad: shown }), confirmLabel: N_('Kaydetmeden çık') }) : Promise.resolve(true)).then(function (ok) { if (ok) open(name); });
    }
    function open(name) {
      var p = find(name);
      shown = name; o.memory.project = name;
      body.className = 'dkb-body' + (p && p.editable ? '' : ' plain');
      body.innerHTML = !p ? '<div class="dkb-card">' + o.empty + '</div>' : '<header class="dkb-card dkb-head"><div data-head></div><div class="dkb-actions" data-actions></div></header>' +
        '<section class="dkb-card dkb-containers"><h3>' + esc(t('Konteynerler')) + '</h3><div data-containers></div></section>' +
        (o.logs && p.editable ? '<section class="dkb-card dkb-logs"><h3>' + esc(t('Canlı günlük')) + '</h3><div data-logs></div></section>' : '') +
        (p.editable ? '<section class="dkb-card dkb-file"><h3>' + esc(t('Yapılandırma dosyası')) + '</h3><div data-file>' + uiSkeleton(5, 1) + '</div></section>' : '');
      if (p && p.editable) {
        D.logs(body.querySelector('[data-logs]'), function () { return o.logs(name).then(clock); }, name, false, true);
        // Ad değişmiş olsa bile kaydettikten sonra aynı proje açık kalır.
        o.file(body.querySelector('[data-file]'), name, function (next) { o.memory.project = next; shown = null; });
      }
      update();
    }
    function update() {
      var list = o.projects(), current = find(o.memory.project) || (shown && find(shown)) || list[0];
      html(nav, list.filter(function (p) { return p.name.toLowerCase().indexOf(query) >= 0; }).map(function (p) {
        return '<button type="button" data-project="' + esc(p.name) + '"' + (current === p ? ' class="active" aria-current="true"' : '') + '><strong>' + esc(p.name) + '</strong>' + uiPill(p.state[0], p.state[1]) + '</button>';
      }).join('') || '<p class="muted">' + esc(t('Proje yok.')) + '</p>');
      search.hidden = list.length < 6;
      if (!body.firstChild || (current ? current.name : null) !== shown) {
        // Açık dosyada yazılmış değişiklik varken proje listeden düşse bile yazılan silinmez.
        if (!(shown && dirty())) return open(current ? current.name : null);
      }
      var p = shown && find(shown);
      if (!p) return;
      html(body.querySelector('[data-head]'), '<h2>' + esc(p.name) + ' ' + uiPill(p.state[0], p.state[1]) + '</h2><p class="muted">' + p.meta + '</p>');
      html(body.querySelector('[data-actions]'), p.actions);
      html(body.querySelector('[data-containers]'), p.containers.join('') || '<p class="muted">' + esc(t('Çalışan konteyner yok.')) + '</p>');
    }
    nav.onclick = function (e) { var b = e.target.closest('[data-project]'); if (b) choose(b.dataset.project); };
    update();
    return { update: update, open: function (name) { o.memory.project = name; shown = null; } };
  }

  window.KatmanDockerBoard = { mount: mount, editors: editors };
})();
