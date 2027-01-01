/* Katman · Docker ekranlarının ortak parçaları (window.KatmanDocker).
 *
 * Abonelik › Docker (docker-apps.js) ve yöneticinin sunucu geneli Docker
 * sayfası (docker-admin.js) aynı sekmeleri, uygulama mağazasını, Docker Hub
 * aramasını, terminali ve günlük penceresini kullanır. Satır içi stil ve olay
 * özniteliği yok (CSP); dinamik her değer esc() ile yazılır.
 */
(function () {
  'use strict';

  var ABOUT = {
    wordpress: N_('Site ve blog; veritabanıyla birlikte kurulur'), nginx: N_('Statik web sunucusu'), apache: N_('Statik web sunucusu'),
    ghost: N_('Yayın ve bülten sitesi'), postgres: N_('Veritabanı (diğer uygulamalar için)'), mysql: N_('Veritabanı (diğer uygulamalar için)'),
    mariadb: N_('Veritabanı (diğer uygulamalar için)'), mongo: N_('Belge veritabanı (diğer uygulamalar için)'),
    redis: N_('Önbellek (diğer uygulamalar için)'), memcached: N_('Önbellek (diğer uygulamalar için)'), rabbitmq: N_('Mesaj kuyruğu'),
    meilisearch: N_('Arama motoru'), phpmyadmin: N_('Veritabanı yönetim ekranı'), adminer: N_('Veritabanı yönetim ekranı'),
    nocodb: N_('Tablo arayüzlü veritabanı'), vaultwarden: N_('Parola kasası (Bitwarden uyumlu)'), freshrss: N_('RSS okuyucu'),
    'it-tools': N_('Geliştirici araç kutusu'), actual: N_('Kişisel bütçe'), ntfy: N_('Telefona bildirim gönderme'),
    nextcloud: N_('Dosya ve takvim bulutu; veritabanıyla birlikte kurulur'), n8n: N_('İş akışı otomasyonu'),
    'node-red': N_('Akış tabanlı otomasyon'), 'uptime-kuma': N_('Site izleme'), grafana: N_('Panel ve grafikler'),
    changedetection: N_('Sayfa değişikliği takibi'), gitea: N_('Git sunucusu'), mailpit: N_('Test e-posta kutusu')
  };
  var CATEGORY = { web: N_('Web sitesi'), database: N_('Veritabanı'), tools: N_('Araçlar'), storage: N_('Depolama'), ai: N_('Otomasyon ve yapay zekâ'), monitor: N_('İzleme'), dev: N_('Geliştirme') };

  function request(path, method, body) {
    return fetch(path, {
      method: method || 'GET', credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf },
      body: body === undefined ? undefined : JSON.stringify(body)
    }).then(function (r) {
      return r.json().catch(function () { return {}; }).then(function (data) {
        if (r.ok) return data;
        var detail = data && data.detail;
        var error = new Error(typeof detail === 'string' ? detail : detail && detail.message ? detail.message
          : Array.isArray(detail) ? t('Girilen değerler geçersiz.') : t('İşlem tamamlanamadı ({kod}).', { kod: r.status }));
        error.code = detail && detail.code;
        throw error;
      });
    });
  }
  function randomSecret() {
    var bytes = crypto.getRandomValues(new Uint8Array(24));
    return Array.prototype.map.call(bytes, function (b) { return ('0' + b.toString(16)).slice(-2); }).join('');
  }
  function bytes(n) { return n === null || n === undefined ? '—' : uiBytes(Number(n) / 1048576); }
  function when(value) {
    var d = typeof value === 'number' ? new Date(value * 1000) : new Date(value || NaN);
    return isNaN(d) || d.getFullYear() < 2000 ? '—' : d.toLocaleString(document.documentElement.lang || 'tr', { dateStyle: 'short', timeStyle: 'short' });
  }
  function short(id) { return String(id || '').replace('sha256:', '').slice(0, 12); }

  /* ------------------------------------------------ metin <-> dizi */
  function splitWords(text) {
    var out = [], cur = '', quote = '', open = false;
    for (var i = 0; i < text.length; i++) {
      var c = text[i];
      if (quote) {
        if (c === quote) quote = '';
        else if (c === '\\' && quote === '"' && /["\\$`]/.test(text[i + 1] || '')) cur += text[++i];
        else cur += c;
      } else if (c === '"' || c === "'") { quote = c; open = true; }
      else if (c === '\\' && i + 1 < text.length) { i++; if (text[i] !== '\n') { cur += text[i]; open = true; } }
      else if (/\s/.test(c)) { if (open || cur) out.push(cur); cur = ''; open = false; }
      else { cur += c; open = true; }
    }
    if (open || cur) out.push(cur);
    return out;
  }
  function joinWords(words) {
    return (words || []).map(function (w) { return /^[\w@%+=:,.\/-]+$/.test(w) ? w : "'" + w.replace(/'/g, "'\\''") + "'"; }).join(' ');
  }
  /* "docker run …" satırını forma çevirir; tanınmayan seçenekler listelenir. */
  function parseRun(text) {
    var words = splitWords(text.trim()), out = { env: [], ports: [], volumes: [], command: [], skipped: [], publish: [], mounts: [], entrypoint: [] };
    if (words[0] === 'sudo') words.shift();
    if (words[0] !== 'docker' || words[1] !== 'run') return null;
    var flags = /^(-d|-i|-t|-it|-dit|-itd|--rm|--detach|--init|--interactive|--tty)$/;
    var short = { '-e': '--env', '-p': '--publish', '-v': '--volume', '-m': '--memory' };
    for (var i = 2; i < words.length; i++) {
      var w = words[i];
      if (w[0] !== '-') { out.image = w; out.command = words.slice(i + 1); break; }
      if (flags.test(w)) continue;
      var name = w, value, eq = w.indexOf('=');
      if (/^-[epvm]./.test(w)) { name = w.slice(0, 2); value = w.slice(2); }
      else if (w.indexOf('--') === 0 && eq > 0) { name = w.slice(0, eq); value = w.slice(eq + 1); }
      else if (/^--(privileged|read-only|publish-all|no-healthcheck)$/.test(w)) { out.skipped.push(w); continue; }
      else value = words[++i] || '';
      name = short[name] || name;
      if (name === '--env') { var k = value.indexOf('='); out.env.push({ key: k < 0 ? value : value.slice(0, k), value: k < 0 ? '' : value.slice(k + 1) }); }
      else if (name === '--publish') { var m = /(\d+)(?:\/(tcp|udp))?$/.exec(value); if (m) { out.ports.push({ container: Number(m[1]), proto: m[2] || 'tcp' }); var h = /(\d+):\d+(?:\/\w+)?$/.exec(value); out.publish.push({ container: Number(m[1]), host: h ? Number(h[1]) : Number(m[1]), named: Boolean(h), proto: m[2] || 'tcp', public: !/^(127\.|localhost|\[::1\])/.test(value) }); } }
      else if (name === '--volume') { var parts = value.split(':'); var path = parts.length > 1 ? parts[1] : parts[0]; if (/docker\.sock$/.test(path)) out.skipped.push(value); else { out.volumes.push(path); out.mounts.push({ source: parts.length > 1 ? parts[0] : '', target: path, readonly: parts[2] === 'ro' }); } }
      else if (name === '--entrypoint') out.entrypoint = splitWords(value);
      else if (name === '--name') out.name = value.toLowerCase().replace(/[^a-z0-9-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 32);
      else if (name === '--memory') { var n = /^(\d+)([mg])/i.exec(value); if (n) out.memory_mb = Number(n[1]) * (n[2].toLowerCase() === 'g' ? 1024 : 1); }
      else if (name === '--restart') out.restart_policy = value === 'no' ? 'no' : value.indexOf('on-failure') === 0 ? 'on-failure' : 'unless-stopped';
      else out.skipped.push(name);
    }
    return out.image ? out : null;
  }


  function envLines(text) {
    var out = [];
    String(text || '').split('\n').forEach(function (line) {
      var m = /^\s*(?:export\s+)?([A-Za-z_][\w.-]*)\s*=\s*(.*?)\s*$/.exec(line);
      if (m) out.push({ key: m[1], value: m[2].replace(/^(['"])(.*)\1$/, '$2') });
    });
    return out;
  }

  /* Bağlantı görünümlü satır işlemi; ekranlar [data-act] tıklamasını dinler. */
  function link(act, label, data, cls) {
    return '<button type="button" class="dk-link ' + (cls || '') + '" data-act="' + esc(act) + '"' +
      Object.keys(data || {}).map(function (k) { return ' data-' + k + '="' + esc(String(data[k])) + '"'; }).join('') + '>' + esc(label) + '</button>';
  }
  function links(list) { return '<span class="dk-links">' + list.filter(Boolean).join('') + '</span>'; }
  function button(act, label, cls, disabled) { return '<button type="button" class="' + (cls || 'quiet') + '" data-act="' + esc(act) + '"' + (disabled ? ' disabled' : '') + '>' + esc(label) + '</button>'; }
  function chips(list) { return list.length ? '<span class="dk-chips">' + list.map(function (x) { return '<code>' + esc(x) + '</code>'; }).join('') + '</span>' : '<span class="muted">—</span>'; }

  /* Sekme çubuğu ve tek pano; panonun içeriğini ekran doldurur. */
  function shell(host, tabs, active, onOpen) {
    host.innerHTML = '<div class="dk"><div class="tabbar dk-tabs" role="tablist">' + tabs.map(function (x) {
      return '<button type="button" class="tab" role="tab" data-dk-tab="' + esc(x[0]) + '">' + esc(t(x[1])) + '</button>';
    }).join('') + '<span class="dk-help"></span></div><div class="dk-pane" role="tabpanel"></div></div>';
    var root = host.firstChild, view = { pane: root.querySelector('.dk-pane'), tab: active };
    view.go = function (key) {
      view.tab = key;
      root.querySelectorAll('[data-dk-tab]').forEach(function (b) {
        var on = b.dataset.dkTab === key;
        b.classList.toggle('active', on); b.setAttribute('aria-selected', String(on));
        if (on && b.scrollIntoView && b.parentNode.scrollWidth > b.parentNode.clientWidth) b.scrollIntoView({ block: 'nearest', inline: 'center' });
      });
      // Her sekme temiz bir pano alır: eski sekmenin geç gelen cevabı boşa düşer.
      var pane = document.createElement('div'); pane.className = 'dk-pane'; pane.setAttribute('role', 'tabpanel');
      view.pane.replaceWith(pane); view.pane = pane;
      root.querySelector('.dk-help').innerHTML = KatmanHelp.button('docker.' + key.replace(/^networks$/, 'network'));
      onOpen(key, pane);
    };
    root.querySelector('.dk-tabs').onclick = function (e) { var b = e.target.closest('[data-dk-tab]'); if (b) view.go(b.dataset.dkTab); };
    return view;
  }

  function cards(items) {
    return '<div class="dk-cardwrap"><div class="dk-cards">' + items.map(function (x) {
      return '<button type="button" class="dk-card" data-act="tab" data-tab="' + esc(x.tab) + '"><span>' + esc(x.label) + '</span><strong>' + esc(String(x.value)) + '</strong><small>' + esc(x.note || '') + '</small><i>' + icon(x.icon) + '</i></button>';
    }).join('') + '</div></div>';
  }
  /* Genel bakıştaki konteyner kutuları: [{id, name, image, created, tone, state, cpu, cpuMax, mem, memMax}] */
  function boxes(items) {
    return '<div class="dk-boxes">' + items.map(function (x) {
      var bar = function (label, text, value, max) { return '<div class="dk-meter"><span>' + esc(label) + '</span><b>' + esc(text) + '</b><progress class="quota-bar" max="' + (max || 1) + '" value="' + Math.min(value || 0, max || 1) + '" aria-label="' + esc(label) + '"></progress></div>'; };
      return '<button type="button" class="dk-box" data-act="manage" data-id="' + esc(x.id) + '"><header>' + icon('server') + '<div><strong>' + esc(x.name) + '</strong><small>' + esc(x.image) + '</small><small>' + esc(t('Oluşturulma: {tarih}', { tarih: x.created })) + '</small></div><i class="dk-dot ' + esc(x.tone || '') + '" title="' + esc(x.state) + '"></i></header>' +
        bar('CPU', x.cpu === null || x.cpu === undefined ? '—' : '%' + x.cpu, x.cpu, x.cpuMax) + bar('RAM', bytes(x.mem) + (x.memMax ? ' / ' + bytes(x.memMax) : ''), x.mem, x.memMax) + '</button>';
    }).join('') + '</div>';
  }

  /* ------------------------------------------------ mağaza ve arama */
  function store(pane, templates, installed, onInstall, extra) {
    var state = { q: '', cat: '' };
    pane.innerHTML = '<div class="dk-bar"><input type="search" data-store-q placeholder="' + esc(t('Uygulama ara')) + '" aria-label="' + esc(t('Uygulama ara')) + '">' + (extra || '') + '</div><div class="dk-cats" role="group" aria-label="' + esc(t('Kategori')) + '"></div><div class="dk-store"></div>';
    var cats = [['', t('Tümü')], ['installed', t('Kurulu')]].concat(Object.keys(CATEGORY).filter(function (k) { return templates.some(function (x) { return x.category === k; }); }).map(function (k) { return [k, t(CATEGORY[k])]; }));
    function paint() {
      pane.querySelector('.dk-cats').innerHTML = cats.map(function (c) { return '<button type="button" class="' + (c[0] === state.cat ? 'active' : '') + '" aria-pressed="' + (c[0] === state.cat) + '" data-cat="' + c[0] + '">' + esc(c[1]) + '</button>'; }).join('');
      var rows = templates.filter(function (x) {
        return (!state.cat || (state.cat === 'installed' ? installed(x) : x.category === state.cat)) && (x.name + ' ' + t(ABOUT[x.key] || '')).toLocaleLowerCase('tr').indexOf(state.q) >= 0;
      });
      pane.querySelector('.dk-store').innerHTML = rows.length ? rows.map(function (x) {
        return '<article class="dk-tpl"><i class="dk-logo dk-c-' + esc(x.category) + '" aria-hidden="true">' + esc(x.name.slice(0, 2)) + '</i><div><h3>' + esc(x.name) + (installed(x) ? ' ' + uiPill(t('Kurulu'), '') : '') + '</h3><p>' + esc(t(ABOUT[x.key] || '')) + '</p><span class="dk-tag">' + esc(t(CATEGORY[x.category] || '')) + '</span></div><button type="button" class="primary" data-install="' + esc(x.key) + '" aria-label="' + esc(t('{ad} kur', { ad: x.name })) + '">' + esc(t('Kur')) + '</button></article>';
      }).join('') : '<p class="empty">' + esc(t('Uygulama bulunamadı. Bulut İmajı sekmesinden Docker Hub’da arayabilirsiniz.')) + '</p>';
    }
    pane.querySelector('[data-store-q]').oninput = function (e) { state.q = e.target.value.trim().toLocaleLowerCase('tr'); paint(); };
    pane.addEventListener('click', function (e) {
      var c = e.target.closest('[data-cat]'), b = e.target.closest('[data-install]');
      if (c) { state.cat = c.dataset.cat; paint(); }
      if (b) onInstall(templates.filter(function (x) { return x.key === b.dataset.install; })[0]);
    });
    paint();
  }

  function hub(pane, actions) {
    var state = { q: 'nginx', page: 1 }, serial = 0;
    pane.innerHTML = '<form class="dk-bar"><input type="search" name="q" minlength="2" maxlength="100" required placeholder="' + esc(t('Docker Hub’da imaj ara')) + '" aria-label="' + esc(t('Docker Hub’da imaj ara')) + '"><button type="submit" class="primary">' + esc(t('Ara')) + '</button></form><div data-hub>' + uiSkeleton(5, 4) + '</div>';
    function load() {
      var mine = ++serial;
      request('/docker-hub/search?q=' + encodeURIComponent(state.q) + '&page=' + state.page).then(function (d) {
        if (mine !== serial) return;
        var pages = Math.min(100, Math.ceil(d.total / 25)) || 1;
        pane.querySelector('[data-hub]').innerHTML = d.results.length ? '<div class="tablewrap"><table><thead><tr><th>' + esc(t('İmaj adı')) + '</th><th>' + esc(t('Yıldız')) + '</th><th>' + esc(t('Kaynak')) + '</th><th>' + esc(t('Açıklama')) + '</th><th>' + esc(t('İşlem')) + '</th></tr></thead><tbody>' + d.results.map(function (x) {
          return '<tr><td><strong>' + esc(x.name) + '</strong></td><td>' + x.stars.toLocaleString() + '</td><td>' + (x.official ? uiPill(t('Resmî'), '') : esc(t('Topluluk'))) + '</td><td>' + esc(x.description || '—') + '</td><td>' + links(actions.map(function (a) { return link('hub-' + a[0], a[1], { image: x.name }); })) + '</td></tr>';
        }).join('') + '</tbody></table></div><div class="kt-foot"><span class="kt-count">' + esc(t('{n} sonuç', { n: d.total.toLocaleString() })) + '</span><div class="kt-pager"><button type="button" class="quiet" data-hub-page="-1"' + (state.page <= 1 ? ' disabled' : '') + ' aria-label="' + esc(t('Önceki sayfa')) + '">‹</button><span>' + state.page + ' / ' + pages + '</span><button type="button" class="quiet" data-hub-page="1"' + (state.page >= pages ? ' disabled' : '') + ' aria-label="' + esc(t('Sonraki sayfa')) + '">›</button></div></div>'
          : '<p class="empty">' + esc(t('Sonuç yok.')) + '</p>';
      }).catch(function (e) { if (mine === serial) pane.querySelector('[data-hub]').innerHTML = '<div class="notice danger"><p>' + esc(e.message) + '</p></div>'; });
    }
    pane.querySelector('form').onsubmit = function (e) { e.preventDefault(); state = { q: e.target.q.value.trim(), page: 1 }; load(); };
    pane.addEventListener('click', function (e) { var b = e.target.closest('[data-hub-page]'); if (b) { state.page += Number(b.dataset.hubPage); load(); } });
    load();
  }

  /* ------------------------------------------------ terminal ve günlük */
  var MARK = '__KATMAN_CWD__';
  /* Komutlar ayrı ayrı çalışır; `cd` ile gidilen klasör bir sonrakine taşınır. */
  function terminal(pane, run) {
    var cwd = '', past = [], at = 0;
    pane.innerHTML = '<pre class="dka-output" tabindex="0"></pre><form class="dka-console"><input name="script" maxlength="7000" spellcheck="false" autocomplete="off" autocapitalize="off" placeholder="ls -la" aria-label="' + esc(t('Komut')) + '"><button type="submit" class="primary">' + esc(t('Çalıştır')) + '</button></form><p class="muted">' + esc(t('Komutlar konteynerin içinde tek tek çalışır, klasör değişikliği korunur. vi ve top gibi etkileşimli programlar açılmaz.')) + '</p>';
    var box = pane.querySelector('pre'), form = pane.querySelector('form'), input = form.script, btn = form.querySelector('button');
    form.onsubmit = function (e) {
      e.preventDefault();
      var script = input.value.trim();
      if (!script || btn.disabled) return;
      if (script === 'clear') { box.textContent = ''; input.value = ''; return; }
      past.push(script); at = past.length; btn.disabled = true;
      var quoted = "'" + cwd.replace(/'/g, "'\\''") + "'";
      run((cwd ? 'cd ' + quoted + ' 2>/dev/null\n' : '') + script + '\n__katman_rc=$?\nprintf "\\n' + MARK + '%s" "$PWD"\nexit $__katman_rc').then(function (d) {
        var text = d.text || '', cut = text.lastIndexOf('\n' + MARK), shown = cwd || '';
        if (cut >= 0) { cwd = text.slice(cut + MARK.length + 1).trim(); text = text.slice(0, cut); }
        return shown + '# ' + script + '\n' + text + (text && text.slice(-1) !== '\n' ? '\n' : '') + (d.timed_out ? t('[süre doldu, komut kesildi]') + '\n' : d.exit_code ? t('[çıkış kodu {n}]', { n: d.exit_code }) + '\n' : '');
      }).catch(function (err) { return '# ' + script + '\n' + err.message + '\n'; }).then(function (text) {
        box.textContent += text; box.scrollTop = box.scrollHeight; btn.disabled = false; input.value = ''; input.focus();
      });
    };
    input.onkeydown = function (e) {
      if (e.key !== 'ArrowUp' && e.key !== 'ArrowDown') return;
      e.preventDefault(); at = Math.max(0, Math.min(past.length, at + (e.key === 'ArrowUp' ? -1 : 1))); input.value = past[at] || '';
    };
    input.focus();
  }

  /* `ranged`: load({since, until, search}) süzgeçleri sunucuda uygulanır. */
  function logs(pane, load, name, ranged, follow) {
    pane.innerHTML = '<div class="dk-logbar">' + (ranged ? '<form class="dk-bar dk-logfilter">' + uiSelect('range', [['', t('Tümü')], ['1', t('Son 1 saat')], ['24', t('Son 24 saat')], ['168', t('Son 7 gün')], ['720', t('Son 30 gün')], ['own', t('Özel tarih aralığı')]], '', 'aria-label="' + esc(t('Zaman aralığı')) + '"') +
      '<span data-own hidden><input type="datetime-local" name="from" aria-label="' + esc(t('Başlangıç')) + '"> – <input type="datetime-local" name="to" aria-label="' + esc(t('Bitiş')) + '"></span><input type="search" name="search" maxlength="200" spellcheck="false" placeholder="' + esc(t('Günlükte ara')) + '" aria-label="' + esc(t('Günlükte ara')) + '"><button type="submit" class="quiet">' + esc(t('Uygula')) + '</button></form>' : '') +
      '<div class="dk-bar">' + '<button type="button" class="quiet" data-log="refresh">' + esc(t('Yenile')) + '</button><button type="button" class="quiet" data-log="download">' + esc(t('İndir')) + '</button><label class="check-field"><input type="checkbox" data-log-live> ' + esc(t('Canlı izle')) + '</label></div></div><pre class="dka-output" tabindex="0">' + esc(t('Yükleniyor…')) + '</pre>' +
      (ranged ? '<p class="footnote">' + esc(t('En yeni satırlar gösterilir. Eski günlük boyut sınırı dolunca, uygulama yeniden kurulunca silinir.')) + '</p>' : '');
    var box = pane.querySelector('pre'), live = pane.querySelector('[data-log-live]'), form = pane.querySelector('.dk-logfilter'), turn = 0;
    function filter() {
      if (!form) return {};
      var iso = function (d) { return d && !isNaN(d) ? d.toISOString().slice(0, 19) + 'Z' : ''; }, range = form.range.value, out = { search: form.search.value.trim() };
      if (range === 'own') { out.since = form.from.value && iso(new Date(form.from.value)); out.until = form.to.value && iso(new Date(form.to.value)); }
      else if (range) out.since = iso(new Date(Date.now() - Number(range) * 3600000));
      Object.keys(out).forEach(function (k) { if (!out[k]) delete out[k]; });
      return out;
    }
    function read() {
      var mine = ++turn, q = filter();
      return load(q).then(function (d) {
        if (mine !== turn) return;
        var end = box.scrollHeight - box.scrollTop - box.clientHeight < 40, first = !box.dataset.ready;
        box.textContent = d.text || (Object.keys(q).length ? t('Bu süzgece uyan satır yok.') : t('Henüz günlük yok.')); box.dataset.ready = '1';
        if (end || first) box.scrollTop = box.scrollHeight;
      }).catch(function (e) { if (mine !== turn) return; box.textContent = e.message; live.checked = false; });
    }
    function tick() { if (!box.isConnected || !live.checked) return; (document.hidden ? Promise.resolve() : read()).then(function () { setTimeout(tick, 3000); }); }
    live.onchange = tick;
    if (form) {
      form.onsubmit = function (e) { e.preventDefault(); delete box.dataset.ready; read(); };
      form.range.onchange = function () { var own = form.range.value === 'own'; form.querySelector('[data-own]').hidden = !own; if (!own) form.onsubmit({ preventDefault: function () {} }); };
    }
    pane.querySelector('[data-log="refresh"]').onclick = read;
    pane.querySelector('[data-log="download"]').onclick = function () {
      var a = document.createElement('a'); a.href = URL.createObjectURL(new Blob([box.textContent], { type: 'text/plain' }));
      a.download = name + '.log'; a.click(); setTimeout(function () { URL.revokeObjectURL(a.href); }, 1000);
    };
    if (follow) { live.checked = true; tick(); } else read();
  }

  /* ------------------------------------------------ ayrıntılar: tablo ya da dosya */
  /* load() → {details: cloudpanel-apps describe(), raw: dosya görünümü} */
  function details(pane, load) {
    pane.innerHTML = uiSkeleton(3, 2);
    load().then(function (r) {
      if (!pane.isConnected) return;
      var d = r.details, code = function (v) { return v ? '<code>' + esc(v) + '</code>' : '—'; }, words = function (v) { return code(joinWords(v)); };
      pane.innerHTML = '<div class="sub-row-tabs dk-modes" role="tablist"><button type="button" role="tab" data-view="table">' + esc(t('Tablo')) + '</button><button type="button" role="tab" data-view="file">' + esc(t('Dosya')) + '</button></div><div data-body></div>';
      var body = pane.querySelector('[data-body]');
      function show(view) {
        pane.querySelectorAll('[data-view]').forEach(function (b) { var on = b.dataset.view === view; b.classList.toggle('active', on); b.setAttribute('aria-selected', on); });
        if (view === 'file') { body.innerHTML = '<pre class="dka-output" tabindex="0"></pre>'; body.firstChild.textContent = JSON.stringify(r.raw || d, null, 2); return; }
        body.innerHTML = facts([[t('İmaj'), code(d.image)], [t('İmaj kimliği'), code(short(d.image_id))], [t('İmajın tarihi'), esc(when(d.image_created))], [t('Komut'), words(d.command)], [t('Başlangıç programı (entrypoint)'), words(d.entrypoint)], [t('Çalışma klasörü'), code(d.workdir)], [t('Kullanıcı'), code(d.user)], [t('İmajın portları'), chips(d.exposed)], [t('Sağlık denetimi'), words(d.health)], [t('Yeniden başlatma'), code(d.restart) + ' · ' + esc(t('{n} kez yeniden başladı', { n: d.restarts }))], [t('Günlük sınırı'), esc(d.log['max-size'] ? d.log['max-size'] + ' × ' + (d.log['max-file'] || 1) : t('Sınırsız'))]]) +
          '<h3>' + esc(t('Ortam değişkenleri')) + '</h3>' + (d.env.length ? '<div class="tablewrap"><table class="dk-env"><thead><tr><th>' + esc(t('Ad')) + '</th><th>' + esc(t('Değer')) + '</th></tr></thead><tbody>' + d.env.map(function (x) { return '<tr><td><code>' + esc(x.key) + '</code></td><td>' + (x.value === null ? '<span class="muted">' + esc(t('••• gizli')) + '</span>' : '<code>' + esc(x.value) + '</code>') + '</td></tr>'; }).join('') + '</tbody></table></div><p class="footnote">' + esc(t('Kurulumda girilen değerler parola olabileceği için gizlidir; imajın kendi değerleri gösterilir.')) + '</p>' : '<p class="muted">—</p>');
      }
      pane.querySelector('.dk-modes').onclick = function (e) { var b = e.target.closest('[data-view]'); if (b) show(b.dataset.view); };
      show('table');
    }).catch(function (e) { if (pane.isConnected) pane.innerHTML = '<div class="notice danger"><p>' + esc(e.message) + '</p></div>'; });
  }

  /* ------------------------------------------------ sertifika kartı */
  function ssl(box, host) {
    var path = '/domains/' + encodeURIComponent(host.domain_id) + '/ssl';
    box.innerHTML = '<p class="muted">' + esc(t('Sertifika okunuyor…')) + '</p>';
    return request(path).then(function (d) {
      if (!box.isConnected) return;
      var real = d.available && d.chain_valid && d.source !== 'local-ca' && !(d.days_left < 0), le = d.letsencrypt || {};
      box.classList.toggle('on', Boolean(real));
      box.innerHTML = '<h4>SSL · ' + esc(host.hostname) + '</h4><p>' + (real ? uiPill(t('Geçerli'), '') + ' ' + esc((d.source === 'letsencrypt' ? 'Let’s Encrypt' : d.issuer || '') + ' · ' + t('{n} gün kaldı', { n: d.days_left }))
        : uiPill(t('Genel sertifika yok'), 'warn') + ' ' + esc(t('Tarayıcı uyarı verir; Cloudflare “Full (strict)” 526 hatası gösterir.'))) + '</p>' +
        (real ? '' : !d.editable ? '<p class="muted">' + esc(t('Sertifikayı yöneticiniz ya da bayiniz alabilir.')) + '</p>'
          : le.eligible ? '<form>' + uiField(t('İletişim e-postası'), '<input type="email" name="email" required maxlength="254" autocomplete="email">', t('Let’s Encrypt hesabı için kullanılır.')) + '<button type="submit" class="primary">' + esc(t('Ücretsiz SSL al (Let’s Encrypt)')) + '</button></form><p class="dk-sslnote" role="status"></p>'
            : '<p class="muted">' + esc(le.detail || t('Alan adı henüz bu sunucuya yönlenmiyor. DNS kaydını ekleyip birkaç dakika sonra yeniden bakın.')) + '</p>') ;
      var form = box.querySelector('form');
      if (!form) return;
      var note = box.querySelector('.dk-sslnote'), btn = form.querySelector('button');
      form.onsubmit = function (e) {
        e.preventDefault(); btn.disabled = true; note.className = 'dk-sslnote muted'; note.textContent = t('Sertifika alınıyor; bir iki dakika sürebilir…');
        request(path + '/letsencrypt', 'POST', { email: form.email.value.trim(), include_aliases: false, confirm: host.hostname }).then(function (r) { return wait(r.job_id, 0); })
          .then(function () { tell(t('Sertifika alındı: {ad}', { ad: host.hostname })); return ssl(box, host); })
          .catch(function (x) { btn.disabled = false; note.className = 'dk-sslnote dk-bad'; note.textContent = x.message; });
      };
      function wait(job, n) {
        return new Promise(function (ok) { setTimeout(ok, 2500); }).then(function () { return request(path + '/jobs/' + encodeURIComponent(job)); }).then(function (j) {
          if (j.status === 'failed') throw new Error(j.detail || t('Sertifika alınamadı.'));
          if (j.done) return j;
          if (n > 120) throw new Error(t('İşlem beklenenden uzun sürdü; birazdan yeniden bakın.'));
          return wait(job, n + 1);
        });
      }
    }).catch(function (e) { if (box.isConnected) box.innerHTML = '<p class="dk-bad">' + esc(e.message) + '</p>'; });
  }

  /* Sunucu tarafında süren işi (imaj oluşturma) bitene kadar izler. */
  function watch(task) {
    setTimeout(function () {
      request('/docker-admin/tasks').then(function (d) {
        var x = d.tasks.filter(function (y) { return y.id === task.id; })[0];
        if (x && x.state === 'running') return watch(task);
        if (x) tell(x.state === 'failed' ? x.text : t('Tamamlandı: {ad}', { ad: t(x.title) + ' ' + x.target }), x.state === 'failed');
      }).catch(function () {});
    }, 2000);
  }

  /* Solunda bölüm listesi olan yönetim penceresi: [[anahtar, etiket, simge, çiz(pano)]] */
  function manage(title, sections, first) {
    uiOpenModal({
      eyebrow: t('KONTEYNER YÖNETİMİ'), title: title, size: 'wide dk-window',
      body: '<div class="dk-manage"><nav>' + sections.map(function (s) { return '<button type="button" data-sec="' + s[0] + '">' + icon(s[2]) + '<span>' + esc(s[1]) + '</span></button>'; }).join('') + '</nav><div class="dk-sec"></div></div>',
      footer: '<button type="button" class="quiet" data-modal-action="close">' + esc(t('Kapat')) + '</button>', onAction: uiCloseModal
    });
    var root = document.querySelector('#modal-root .dk-manage');
    function open(key) {
      root.querySelectorAll('[data-sec]').forEach(function (b) { b.classList.toggle('active', b.dataset.sec === key); });
      var pane = document.createElement('div'); pane.className = 'dk-sec'; root.querySelector('.dk-sec').replaceWith(pane);
      sections.filter(function (s) { return s[0] === key; })[0][3](pane);
    }
    root.querySelector('nav').onclick = function (e) { var b = e.target.closest('[data-sec]'); if (b) open(b.dataset.sec); };
    open(first || sections[0][0]);
    // uiOpenModal ilk düğmeye odaklanır; odak açılan bölümde olmalı.
    setTimeout(function () { var at = root.querySelector('.dka-console input') || root.querySelector('nav .active'); if (at) at.focus(); }, 40);
    return { open: open, root: root };
  }

  /* ------------------------------------------------ alan adı seçimi */
  var NEW = '__new';
  /* Dolu adresler seçilemez; ana site seçilirse açık onay istenir. */
  function domainField(domains, value, none) {
    return uiField(t('Alan adı'), '<select name="domain_id"><option value="">' + esc(none) + '</option>' + (domains.some(function (d) { return d.kind !== 'subdomain'; }) ? '<option value="' + NEW + '">' + esc(t('+ Yeni alt alan adı aç')) + '</option>' : '') + domains.map(function (d) {
      return '<option value="' + esc(d.id) + '"' + (d.id === value ? ' selected' : '') + (d.used_by && d.id !== value ? ' disabled' : '') + '>' + esc(d.hostname + (d.used_by && d.id !== value ? ' · ' + t('{ad} kullanıyor', { ad: d.used_by }) : '')) + '</option>';
    }).join('') + '</select>', '', 'docker.domain') + '<div class="dk-domain" data-domain-extra></div>';
  }
  function bindDomain(form, domains, onPick) {
    var select = form.domain_id, box = form.querySelector('[data-domain-extra]'), first = select.value;
    function paint() {
      var d = domains.filter(function (x) { return x.id === select.value; })[0], parents = domains.filter(function (x) { return x.kind !== 'subdomain'; });
      if (select.value === NEW) box.innerHTML = '<div class="dk-newdomain"><input name="new_label" required maxlength="63" pattern="[a-z0-9]([a-z0-9\\-]*[a-z0-9])?" spellcheck="false" autocapitalize="off" placeholder="app" aria-label="' + esc(t('Alt alan adı etiketi')) + '" value="' + esc(form.name.value.replace(/[^a-z0-9-]/g, '')) + '"><b>.</b>' + uiSelect('new_parent', parents.map(function (x) { return [x.id, x.hostname]; }), '', 'aria-label="' + esc(t('Üst alan adı')) + '"') + '</div><small>' + esc(t('Alt alan adını, web ayarını ve SSL’i panel hazırlar; ilk açılış birkaç dakika sürebilir. DNS’i dışarıda yönetiyorsanız A kaydını siz eklersiniz.')) + '</small>';
      else if (d && d.kind !== 'subdomain' && d.id !== first) box.innerHTML = '<label class="check-field dk-replace"><input type="checkbox" required> ' + esc(t('{ad} sitesinin yerine bu uygulama açılsın. Site dosyaları silinmez.', { ad: d.hostname })) + '</label>';
      else box.innerHTML = '<small>' + esc(d ? t('Bu adresteki site yerine uygulama açılır; dosyalar silinmez.') : t('Dışarıya kapalı kalır. Alan adını sonradan da bağlayabilirsiniz.')) + '</small>';
      if (onPick) onPick(address(form, domains));
    }
    select.onchange = paint;
    box.addEventListener('input', function () { if (onPick) onPick(address(form, domains)); });
    paint();
  }
  function address(form, domains) {
    var find = function (id) { return (domains.filter(function (x) { return x.id === id; })[0] || {}).hostname || ''; };
    return form.domain_id.value === NEW ? form.new_label.value.trim() + '.' + find(form.new_parent.value) : find(form.domain_id.value);
  }
  /* Seçilen alan adının kimliği; yeni alt alan adı istendiyse önce açar. */
  function resolveDomain(form, domains, subscription) {
    if (form.domain_id.value !== NEW) return Promise.resolve(form.domain_id.value || null);
    var host = address(form, domains), parent = domains.filter(function (x) { return x.id === form.new_parent.value; })[0];
    return request('/subscriptions/' + encodeURIComponent(subscription || parent.subscription_id) + '/domains', 'POST', { hostname: host, kind: 'subdomain', parent_id: parent.id, mail_enabled: false, runtime: 'php' }).then(function (d) {
      // Sonraki adım hata verirse aynı adı ikinci kez açmaya kalkmasın.
      var made = { id: d.id, hostname: host, kind: 'subdomain', subscription_id: parent.subscription_id };
      domains.push(made);
      form.domain_id.insertAdjacentHTML('beforeend', '<option value="' + esc(d.id) + '">' + esc(host) + '</option>');
      form.domain_id.value = d.id; form.domain_id.onchange();
      return d.id;
    });
  }

  /* ------------------------------------------------ portlar */
  var DB_PORTS = { 1433: 'SQL Server', 3306: 'MySQL', 5432: 'PostgreSQL', 5984: 'CouchDB', 6379: 'Redis', 9200: 'Elasticsearch', 11211: 'Memcached', 27017: 'MongoDB' };
  /* İnternete açılan veritabanı portu için onay; diğerlerinde sessizce geçer. */
  function confirmPorts(ports) {
    var risky = ports.filter(function (p) { return p.public && DB_PORTS[p.container]; });
    if (!risky.length) return Promise.resolve(true);
    return uiConfirm({ title: N_('Veritabanı internete açılsın mı?'), body: t('{liste} portu bütün dünyaya açılacak. Bu servisler dakikalar içinde taranır ve parola denemesi başlar. Siteleriniz ve diğer konteynerler için buna gerek yoktur.', { liste: risky.map(function (p) { return DB_PORTS[p.container] + ' (' + p.container + ')'; }).join(', ') }), confirmLabel: N_('Yine de aç'), danger: true });
  }
  function known(templates, image) {
    var repo = function (x) { return String(x || '').replace(/^docker\.io\//, '').replace(/^library\//, '').split('@')[0].replace(/:[^/]*$/, ''); };
    return (templates || []).filter(function (x) { return x.image && repo(x.image) === repo(image); })[0];
  }

  /* ------------------------------------------------ erişim ekranı */
  /* app: {running, web_port, listening, bound}; en çok bir sorun döner. */
  function problem(app) {
    if (!app.running || !app.listening) return null;
    var open = app.listening, web = app.web_port, hit = open.filter(function (x) { return x.port === web; })[0];
    if (!web) return null;
    if (!open.length) return { text: t('Uygulama henüz hiçbir portu dinlemiyor. Yeni açıldıysa bekleyin; sürerse günlüğe bakın.'), wait: true };
    if (hit && !hit.local) return null;
    if (hit) return { text: t('Uygulama {port} portunu yalnız kendi içinden (127.0.0.1) dinliyor; dışarıdan gelen istek ulaşamaz. Uygulamanın dinleme adresini 0.0.0.0 yapın (çoğunda HOST=0.0.0.0 ortam değişkeni).', { port: web }) };
    var usable = open.filter(function (x) { return !x.local; }).map(function (x) { return x.port; });
    return { text: t('Web portu {yazili} yazılmış ama uygulama {acik} portunu dinliyor.', { yazili: web, acik: open.map(function (x) { return x.port; }).join(', ') }), fix: usable };
  }
  function snippet(p) {
    var at = '127.0.0.1', n = p.host, c = Number(p.container);
    if (c === 6379) return 'REDIS_HOST=' + at + '\nREDIS_PORT=' + n;
    if (c === 3306 || c === 5432) return 'DB_HOST=' + at + '\nDB_PORT=' + n;
    if (c === 11211) return 'MEMCACHED_HOST=' + at + '\nMEMCACHED_PORT=' + n;
    return at + ':' + n;
  }
  var STEP = { app: N_('Uygulama'), dns: 'DNS', tls: 'SSL', site: N_('Web sunucusu') };
  function stepText(s, ip) {
    if (s.key === 'app') return s.ok ? t('Yanıt veriyor (kod {n}).', { n: s.value }) : s.value === 'timeout' ? t('Süresinde yanıt vermedi. Günlüğe bakın.') : t('Yanıt vermiyor. Çalıştığından ve web portunun doğru olduğundan emin olun.');
    if (s.key === 'dns') return s.ok ? t('Adres bu sunucuyu gösteriyor.') : s.ok === null ? t('Adres {ip} gösteriyor. Cloudflare gibi bir hizmet kullanıyorsanız normaldir; kullanmıyorsanız A kaydını {sunucu} yapın.', { ip: s.value, sunucu: ip || '—' }) : t('Bu adın DNS kaydı yok. A kaydı ekleyin: {sunucu}', { sunucu: ip || '—' });
    if (s.key === 'tls') return s.ok ? t('Sertifika geçerli.') : t('Geçerli sertifika yok. DNS doğruysa alan adının SSL sekmesinden sertifika alın.') + (s.value ? ' (' + s.value + ')' : '');
    return s.ok ? t('Adres açılıyor (kod {n}).', { n: s.value }) : t('Adres hata veriyor{kod}. Yeni bağladıysanız bir dakika bekleyip yeniden sınayın.', { kod: s.value ? ' (' + s.value + ')' : '' });
  }
  /* o: {name, app, hosts:[{hostname, domain_id}], ports, ip, tenant, editable, bind(), unbind(id)?, check(id), expose(port)?, fix(port)?} */
  function access(pane, o) {
    var p = problem(o.app), tcp = o.ports.filter(function (x) { return x.proto === 'tcp' && x.host; }), pub = o.ports.filter(function (x) { return x.public; });
    var service = tcp.length > 0 && tcp.every(function (x) { return DB_PORTS[x.container]; });
    var web = o.hosts[0], row = function (title, body, on) { return '<section class="dk-way' + (on ? ' on' : '') + '"><h4>' + esc(title) + '</h4><div>' + body + '</div></section>'; };
    var closed = function (text) { return '<p class="muted">' + esc(text) + '</p>'; };
    var copy = function (text) { return '<div class="dk-copy"><pre>' + esc(text) + '</pre><button type="button" class="quiet" data-ax="copy" data-value="' + esc(text) + '">' + esc(t('Kopyala')) + '</button></div>'; };
    var missing = (o.app.listening || []).filter(function (x) { return !x.local && !tcp.some(function (y) { return Number(y.container) === x.port; }); });
    pane.innerHTML = '<h3>' + esc(t('Nasıl erişilir?')) + KatmanHelp.button('docker.access') + '</h3>' +
      (p ? '<div class="notice"><p>' + esc(p.text) + '</p>' + (o.editable && o.fix && p.fix ? p.fix.slice(0, 3).map(function (n) { return '<button type="button" class="primary" data-ax="fix" data-value="' + n + '">' + esc(t('Web portunu {n} yap', { n: n })) + '</button> '; }).join('') : '') + '</div>' : '') +
      KatmanHelp.flow(web ? [t('Ziyaretçi'), 'https://' + web.hostname, t('web sunucusu (SSL)'), o.name + ':' + (o.app.web_port || '')] : [t('Ziyaretçi'), t('kapalı'), o.name]) +
      row(t('Tarayıcıdan'), o.hosts.length ? o.hosts.map(function (h) { return '<p><a href="https://' + esc(h.hostname) + '/" target="_blank" rel="noopener">https://' + esc(h.hostname) + '/</a>' + (o.unbind && o.editable ? ' <button type="button" class="dk-link dk-bad" data-ax="unbind" data-value="' + esc(h.domain_id) + '">' + esc(t('Bağlantıyı kaldır')) + '</button>' : '') + '</p>' + (o.editable ? '<button type="button" class="quiet" data-ax="bind">' + esc(t('Alan adı ve SSL')) + '</button> ' : '') + '<button type="button" class="quiet" data-ax="check" data-value="' + esc(h.domain_id) + '">' + esc(t('Bağlantıyı sına')) + '</button><div class="dk-steps" aria-live="polite"></div>'; }).join('')
        : closed(service ? t('Bu bir web uygulaması değil; tarayıcıdan açılması gerekmez.') : t('Alan adı bağlı değil; tarayıcıdan açılmaz.')) + (o.editable && !service ? '<button type="button" class="primary" data-ax="bind">' + esc(t('Alan adı bağla')) + '</button>' : ''), o.hosts.length) +
      (o.tenant ? row(t('Bu abonelikteki PHP sitelerinden'), tcp.map(function (x) { return copy(snippet(x)); }).join('') + (tcp.length ? '' : closed(t('Port eklenmemiş; siteler bağlanamaz.'))) +
        (o.editable && o.expose ? missing.slice(0, 4).map(function (x) { return '<button type="button" class="quiet" data-ax="expose" data-value="' + x.port + '">' + esc(t('{n} portunu sitelere aç', { n: x.port })) + '</button> '; }).join('') : ''), tcp.length)
        : row(t('Sunucunun içinden'), tcp.length ? '<p><code>127.0.0.1:' + tcp.map(function (x) { return x.host; }).join('</code> <code>127.0.0.1:') + '</code></p>' : closed(t('Açık port yok.')), tcp.length)) +
      row(t('Aynı ağdaki konteynerlerden'), '<p><code>' + esc(o.name + ':' + ((o.app.listening || []).filter(function (x) { return !x.local; }).map(function (x) { return x.port; }).join(', ') || o.app.web_port || 'port')) + '</code></p>', true) +
      row(t('İnternetten doğrudan'), pub.length ? '<p>' + pub.map(function (x) { var at = (o.ip || 'IP') + ':' + (x.outer || x.host); return x.proto === 'tcp' && o.ip && !DB_PORTS[x.container] ? '<a href="http://' + esc(at) + '/" target="_blank" rel="noopener">http://' + esc(at) + '/</a>' : '<code>' + esc(at + '/' + x.proto) + '</code>'; }).join(' ') + '</p>' : closed(t('Kapalı. Web uygulamaları için gerekmez.')), pub.length);
    pane.onclick = function (e) {
      var b = e.target.closest('[data-ax]');
      if (!b) return;
      var act = b.dataset.ax, value = b.dataset.value;
      if (act === 'copy') navigator.clipboard.writeText(value).then(function () { tell(t('Kopyalandı.')); }).catch(function () { tell(t('Kopyalanamadı.'), true); });
      else if (act === 'check') {
        var box = b.nextElementSibling;
        b.disabled = true; box.innerHTML = '<p class="muted">' + esc(t('Sınanıyor…')) + '</p>';
        o.check(value).then(function (d) {
          box.innerHTML = '<ul>' + d.steps.map(function (s) { return '<li><i class="dk-dot ' + (s.ok ? 'on' : s.ok === null ? 'warn' : 'bad') + '"></i><span><b>' + esc(t(STEP[s.key])) + ':</b> ' + esc(stepText(s, o.ip)) + '</span></li>'; }).join('') + '</ul>';
        }).catch(function (x) { box.innerHTML = '<p class="dk-bad">' + esc(x.message) + '</p>'; }).then(function () { b.disabled = false; });
      } else o[act](act === 'fix' || act === 'expose' ? Number(value) : value);
    };
  }
  function facts(rows) { return '<dl class="dk-facts">' + rows.map(function (r) { return '<div><dt>' + esc(r[0]) + '</dt><dd>' + r[1] + '</dd></div>'; }).join('') + '</dl>'; }

  /* Seçim kutulu ortak tablo; `picked` küme olarak tutulur. */
  function table(pane, opts, picked) {
    var columns = opts.columns.slice(), all = 'data-all';
    if (picked) columns.unshift({ key: '', label: '', headHtml: '<input type="checkbox" ' + all + ' aria-label="' + esc(t('Tümünü seç')) + '">', sortable: false, searchable: false, render: function (r) { return '<input type="checkbox" data-pick="' + esc(opts.rowId(r)) + '"' + (picked.has(opts.rowId(r)) ? ' checked' : '') + (opts.locked && opts.locked(r) ? ' disabled' : '') + ' aria-label="' + esc(t('Seç: {ad}', { ad: opts.rowName(r) })) + '">'; } });
    var view = KatmanTable.mount(pane, Object.assign({}, opts, { columns: columns }));
    if (picked) pane.onchange = function (e) {
      if (e.target.matches('[data-pick]')) { if (e.target.checked) picked.add(e.target.dataset.pick); else picked.delete(e.target.dataset.pick); }
      else if (e.target.matches('[' + all + ']')) pane.querySelectorAll('[data-pick]:not([disabled])').forEach(function (b) { b.checked = e.target.checked; if (b.checked) picked.add(b.dataset.pick); else picked.delete(b.dataset.pick); });
      else return;
      if (opts.onPick) opts.onPick();
    };
    return view;
  }

  function yamlFields(yaml, env, hint) {
    return '<div class="dk-yaml">' + uiField('compose.yaml', '<textarea name="yaml" rows="18" spellcheck="false" wrap="off" required placeholder="services:\n  web:\n    image: nginx:alpine\n    ports:\n      - &quot;8080:80&quot;">' + esc(yaml || '') + '</textarea>', hint) + uiField('.env', '<textarea name="env" rows="5" spellcheck="false" wrap="off" placeholder="AD=değer">' + esc(env || '') + '</textarea>') + '</div>';
  }

  window.KatmanDocker = {
    request: request, randomSecret: randomSecret, bytes: bytes, when: when, short: short, splitWords: splitWords, joinWords: joinWords,
    parseRun: parseRun, envLines: envLines, link: link, links: links, button: button, chips: chips, shell: shell, cards: cards, boxes: boxes,
    store: store, hub: hub, terminal: terminal, logs: logs, details: details, ssl: ssl, watch: watch, manage: manage, facts: facts, domainField: domainField, bindDomain: bindDomain, resolveDomain: resolveDomain,
    confirmPorts: confirmPorts, dbPorts: DB_PORTS, known: known, problem: problem, access: access, table: table, yamlFields: yamlFields
  };
})();
