/* Katman · Alan adı › Node.js, Python ve .NET sekmeleri.
 *
 * Uygulama PM2 ile sitenin kendi kullanıcısında çalışır (docs/node-apps.md,
 * docs/python-apps.md, docs/dotnet-apps.md). Üç sekme aynı görünümdür; `kind` adresleri seçer:
 * GET/PUT /domains/{id}/{kind}, POST /domains/{id}/{kind}/{start|stop|restart},
 * /{kind}-jobs, /{kind}-modules, /{kind}-env, /{kind}-logs (node_api.py).
 * Çıktılar ve dosya adları metin olarak yazılır.
 */
(function () {
  'use strict';

  var TABS = [['home', N_('Genel')], ['settings', N_('Ayarlar')], ['env', N_('Ortam değişkenleri')], ['modules', N_('Modüller')],
    ['commands', N_('Komutlar')], ['logs', N_('Günlük')]];
  var STATES = { running: [N_('Çalışıyor'), ''], starting: [N_('Başlıyor'), 'warn'], stopped: [N_('Durduruldu'), 'neutral'],
    crashing: [N_('Çöküyor'), 'bad'], no_port: [N_('Porta cevap vermiyor'), 'bad'] };
  var MEMORY = [128, 256, 512, 1024, 2048, 4096, 8192, 16384];

  function node(tag, attrs, children) {
    var el = document.createElement(tag);
    Object.keys(attrs || {}).forEach(function (key) {
      var value = attrs[key];
      if (value === null || value === undefined || value === false) return;
      if (key === 'class') el.className = value;
      else if (key === 'text') el.textContent = String(value);
      else if (key === 'value') el.value = value;
      else if (key.slice(0, 2) === 'on') el.addEventListener(key.slice(2), value);
      else el.setAttribute(key, value === true ? '' : String(value));
    });
    (children || []).forEach(function (child) {
      if (child) el.appendChild(typeof child === 'string' ? document.createTextNode(child) : child);
    });
    return el;
  }
  function field(label, input, hint) {
    return node('label', { class: 'wr-field' }, [node('span', { text: label }), input, hint ? node('small', { class: 'muted', text: hint }) : null]);
  }
  function select(options, value, change) {
    return node('select', { onchange: function (e) { change(e.target.value); } }, options.map(function (o) {
      return node('option', { value: o[0], text: o[1], selected: String(o[0]) === String(value) });
    }));
  }
  function button(label, kind, handler, off) {
    return node('button', { type: 'button', class: kind, text: label, onclick: handler, disabled: off });
  }
  function actions(children) { return node('div', { class: 'wr-actions' }, children); }
  function notice(kind, title, lines, buttons) {
    return node('div', { class: 'notice ' + kind }, [title ? node('strong', { text: title }) : null]
      .concat(lines.map(function (line) { return line ? node('p', { text: line }) : null; }), [buttons && buttons.length ? actions(buttons) : null]));
  }
  function span(seconds) {
    if (seconds < 120) return t('{n} saniye', { n: Math.round(seconds) });
    if (seconds < 7200) return t('{n} dakika', { n: Math.round(seconds / 60) });
    if (seconds < 172800) return t('{n} saat', { n: Math.round(seconds / 3600) });
    return t('{n} gün', { n: Math.round(seconds / 86400) });
  }
  /* htdocs/ornek.com: the way Dosyalar shows it. */
  function place(data) { return (data.project + data.settings.folder).replace(/^\/home\/[^/]+\//, ''); }
  function megabytes(mb) { return mb >= 1024 ? (mb / 1024) + ' GB' : mb + ' MB'; }

  /* Python: how it starts, and the command the panel makes of it. */
  var STARTS = [['auto', N_('Otomatik bul')], ['wsgi', N_('Flask, Django (gunicorn)')], ['asgi', N_('FastAPI (uvicorn)')],
    ['file', N_('Python dosyası')], ['command', N_('Kendi komutum')]];
  /* .NET: the project decides the version; what can start is found in the folder. */
  var NET_STARTS = [['auto', N_('Otomatik bul')], ['dll', N_('DLL dosyası')], ['exe', N_('Çalıştırılabilir dosya')], ['command', N_('Kendi komutum')]];
  var NET_PROBLEMS = { framework: N_('Bu proje .NET Framework 4.x ile yazılmış; yalnız Windows’ta çalışır.'),
    windows: N_('Bu dosyalar Windows için hazırlanmış. Projeyi “linux-x64” ya da “taşınabilir” (portable) olarak yeniden yayınlayıp yükleyin.'),
    wasm: N_('Bu proje tarayıcıda çalışan Blazor WebAssembly; sunucuda çalışacak bir uygulaması yok. PHP sitesine statik dosya olarak koyabilirsiniz.') };
  function netStart(kind, value) { return kind === 'dll' ? 'dotnet ' + value : kind === 'exe' ? './' + value : value; }
  function pythonStart(kind, value) { return kind === 'wsgi' ? 'gunicorn ' + value : kind === 'asgi' ? 'uvicorn ' + value : kind === 'file' ? 'python ' + value : value; }

  function createView(ctx, kind) {
    var root = null, timer = null, py = kind === 'python', net = kind === 'dotnet', title = py ? 'Python' : net ? '.NET' : 'Node.js';
    var request = (ctx.api && ctx.api.request) || ctx.request;
    var base = '/domains/' + encodeURIComponent(ctx.domainId);
    var state = { tab: 'home', data: null, error: '', busy: '', form: null, env: null, envText: '', modules: null, filter: '',
      add: '', dev: false, command: '', which: 'out', log: null };

    function running() { return Boolean(state.data && state.data.run && state.data.run.status === 'running'); }
    function project(path) {
      return state.data.folders.filter(function (f) { return f.path === (path === undefined ? state.data.settings.folder : path); })[0]
        || { path: path || '', missing: true, scripts: [], files: [], locks: [], uses: [], needs: 0 };
    }

    function schedule() {
      clearTimeout(timer);
      if (!root || !state.data) return;
      var soon = running() || ['starting', 'crashing'].indexOf(state.data.state) >= 0 || state.tab === 'logs';
      timer = setTimeout(function () { load(false); }, soon ? 3000 : 12000);
    }

    /* full: also reads the folders; polling leaves that out. */
    function load(full) {
      if (root && !root.isConnected) { root = null; clearTimeout(timer); return Promise.resolve(); }
      var was = running();
      return request('GET', base + '/' + kind + (full ? '' : '?full=false')).then(function (data) {
        if (!root) return null;
        state.data = Object.assign({}, state.data, { tail: null }, data);
        if (!state.form) state.form = Object.assign({}, data.settings);
        if (was && !running()) { state.modules = null; return load(true); }
        return state.tab === 'logs' ? readLog() : null;
      }).then(function () { refresh(); schedule(); })
        .catch(function (e) { state.error = e.message || t('Yüklenemedi'); paint(); schedule(); });
    }

    /* Polling must not take the text or the place of somebody who is typing. */
    function refresh() {
      if (!root) return;
      var form = ['settings', 'env'].indexOf(state.tab) >= 0;
      var typing = root.contains(document.activeElement) && /^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement.tagName);
      if (!form && !typing) { paint(); return; }
      var head = root.querySelector('.node-head');
      if (head) head.replaceWith(header());
      output();
    }

    function act(label, work, done) {
      state.busy = label; state.error = ''; paint();
      return work.then(function (answer) { state.busy = ''; if (done) done(answer); return load(true); })
        .catch(function (e) { state.busy = ''; state.error = e.message; return load(false); }).then(paint);
    }

    function job(action, value, dev) {
      return act(t('Başlatılıyor…'), request('POST', base + '/' + kind + '-jobs', { action: action, value: value || '', dev: Boolean(dev) }));
    }

    function open(tab) {
      state.tab = tab; state.error = '';
      if (tab === 'settings') state.form = Object.assign({}, state.data.settings);
      if (tab === 'env') {
        state.env = null;
        request('GET', base + '/' + kind + '-env').then(function (data) { state.env = data; state.envText = data.text; paint(); }).catch(function (e) { state.error = e.message; paint(); });
      }
      if (tab === 'modules' && !state.modules) readModules();
      if (tab === 'logs') { state.log = null; readLog().then(function () { paint(); schedule(); }); }
      paint();
    }
    function readModules() {
      return request('GET', base + '/' + kind + '-modules').then(function (data) { state.modules = data; paint(); }).catch(function (e) { state.error = e.message; paint(); });
    }
    function readLog() {
      return request('GET', base + '/' + kind + '-logs?which=' + state.which).then(function (data) { state.log = data; }).catch(function (e) { state.error = e.message; });
    }

    var portCode = py ? 'os.environ["PORT"]' : net ? 'ASPNETCORE_URLS' : 'process.env.PORT';
    function boss() { return Boolean(me) && me.role === 'superadmin'; }
    /* .NET: source code that has to be built, and the version nobody installed yet. */
    function unbuilt(p) { return net && Boolean(p.source) && !p.installed; }
    function missingVersion(p) {
      var wanted = p.wanted || state.data.wanted, have = state.data.majors || [];
      if (!wanted || state.data.settings.start_kind === 'command' && !state.data.settings.start_auto || have.indexOf(wanted) >= 0) return null;
      return parseFloat(wanted) < 6 ? have.length ? null : '6.0' : wanted;
    }
    function manifest(p) { return net ? p.source || 'csproj' : py ? 'requirements.txt' : 'package.json'; }
    function deployLabel() {
      if (net) return state.data.enabled ? t('Derle ve yeniden başlat') : t('Derle ve başlat');
      if (!state.data.enabled) return py ? t('Paketleri kur ve başlat') : t('Kur, derle ve başlat');
      return py ? t('Paketleri kur ve yeniden başlat') : t('Kur, derle ve yeniden başlat');
    }

    /* ------------------------------------------------ top line */
    function fact(label, value) { return node('div', {}, [node('dt', { text: label }), node('dd', { text: value })]); }

    function header() {
      var d = state.data, s = d.settings, label = STATES[d.state] || STATES.starting;
      var on = d.processes.filter(function (p) { return p.online; });
      var since = Math.min.apply(null, on.map(function (p) { return p.since || Infinity; }));
      var restarts = d.processes.reduce(function (sum, p) { return sum + (p.restarts || 0); }, 0);
      var off = Boolean(state.busy) || running() || !d.site_active, p = d.folders ? project() : {};
      return node('section', { class: 'panel wr-section node-head' }, [
        node('div', { class: 'node-line' }, [node('span', { class: 'pill ' + label[1], text: t(label[0]) }),
          node('span', { class: 'muted', text: state.busy || (running() ? t('Bir işlem çalışıyor…') : '') }),
          actions([
            d.enabled ? button(t('Yeniden başlat'), 'primary', function () { act(t('Yeniden başlatılıyor…'), request('POST', base + '/' + kind + '/restart')); }, off)
              : unbuilt(p) ? button(deployLabel(), 'primary', function () { job('deploy'); }, off || Boolean(p.problem))
              : button(t('Başlat'), 'primary', function () { act(t('Başlatılıyor…'), request('POST', base + '/' + kind + '/start')); }, off),
            d.enabled ? button(t('Durdur'), 'quiet danger', function () {
              uiConfirm({ title: N_('Uygulama durdurulsun mu?'), body: t('Ziyaretçiler siteyi açamaz. Siz başlatana kadar kapalı kalır.'), confirmLabel: N_('Durdur'), danger: true })
                .then(function (ok) { if (ok) act(t('Durduruluyor…'), request('POST', base + '/' + kind + '/stop')); });
            }, off) : null])]),
        node('dl', { class: 'node-facts' }, [
          fact(title, d.version || (net ? d.wanted || p.wanted ? (d.wanted || p.wanted) + (missingVersion(p) ? ' · ' + t('kurulu değil') : '') : p.start && p.start[0] === 'exe' ? t('projenin içinde') : '—' : (py ? s.version : s.node_major) + ' · ' + t('kurulu değil'))), fact(t('Port'), String(s.port)),
          fact(t('Bellek'), d.memory === null || d.memory === undefined ? '—' : uiSubFmtBytes(d.memory)),
          fact(t('İşlemci'), d.cpu === null || d.cpu === undefined ? '—' : '%' + String(d.cpu).replace('.', ',')),
          fact(t('Açık kaldığı süre'), on.length && since < Infinity ? span(Math.max(0, Date.now() / 1000 - since)) : '—'),
          fact(t('Yeniden açılma'), String(restarts)),
          s.instances > 1 ? fact(t('Kopya'), on.length + ' / ' + s.instances) : null])]);
    }

    /* ------------------------------------------------ what to do next */
    function advice() {
      var d = state.data, s = d.settings, p = project(), out = [];
      if (!d.site_active) return [notice('warn', t('Site askıda'), [t('Abonelik etkinleşince uygulama kendiliğinden açılır.')])];
      if (p.missing) {
        var others = d.folders.filter(function (f) { return !f.missing && f.path !== s.folder; });
        out.push(notice('warn', py ? t('Bu klasörde Python dosyası yok') : net ? t('Bu klasörde .NET projesi yok') : t('Bu klasörde package.json yok'), [others.length ? t('Proje başka bir klasörde bulundu.')
          : net ? t('Derlenmiş dosyalarınızı ya da projenin kaynak kodunu {klasor} klasörüne yükleyin; Git deposu da bağlayabilirsiniz.', { klasor: place(d) })
            : t('Projenizi {klasor} klasörüne yükleyin ya da Git deposunu bağlayın.', { klasor: place(d) })],
          others.slice(0, 4).map(function (f) {
            return button(t('{klasor} klasörünü kullan', { klasor: f.path || '/' }), 'primary', function () {
              act(t('Kaydediliyor…'), request('PUT', base + '/' + kind, Object.assign({}, s, { folder: f.path })), function () { state.form = null; });
            }, Boolean(state.busy));
          }).concat([button(t('Dosyalar'), 'quiet', function () { KatmanOpenDomainTab(ctx.domainId, 'files'); }), button('Git', 'quiet', function () { KatmanOpenDomainTab(ctx.domainId, 'git'); })])));
        return out;
      }
      if (net && !running()) out = out.concat(netAdvice(d, p));
      if (!net && p.needs && !p.installed && !running()) {
        out.push(notice('warn', t('Paketler kurulu değil'), [t('{dosya} {n} paket istiyor. Kurmadan uygulama açılmaz.', { dosya: py ? p.pyproject ? 'pyproject.toml' : 'requirements.txt' : 'package.json', n: p.needs })],
          [button(deployLabel(), 'primary', function () { job('deploy'); }, Boolean(state.busy))]));
      }
      if (py && s.start_auto && !p.start && !p.installed && !p.needs && p.files.indexOf(s.start_value) < 0) {
        out.push(notice('warn', t('Uygulama bulunamadı'), [t('Klasörde Flask, Django ya da FastAPI uygulaması görünmüyor. Nasıl başlayacağını Ayarlar’dan seçin.')],
          [button(t('Ayarlar'), 'primary', function () { open('settings'); })]));
      }
      if (d.state === 'no_port') {
        out.push(notice('danger', t('Uygulama açık ama {port} portuna cevap vermiyor', { port: s.port }), d.listening.length
          ? [t('Uygulama {port} portunu dinliyor. En kolayı panelin portunu ona çevirmek.', { port: d.listening.join(', ') })]
          : [net ? t('Panel adresi ve portu ASPNETCORE_URLS ile verir. Kodda UseUrls, app.Run("http://…") ya da appsettings.json içinde Kestrel adresi varsa kaldırın.')
            : t('Kod portu ortam değişkeninden okumalı: {kod}. Adres olarak 127.0.0.1 kullanılmalı.', { kod: portCode })],
        d.listening.slice(0, 2).map(function (port) {
          return button(t('Portu {port} yap', { port: port }), 'primary', function () {
            act(t('Kaydediliyor…'), request('PUT', base + '/' + kind, Object.assign({}, s, { port: port })), function () { state.form = null; });
          }, Boolean(state.busy));
        })));
      }
      if (d.state === 'crashing') {
        out.push(notice('danger', t('Uygulama açılıp hemen kapanıyor'), [t('Nedeni aşağıdaki son satırlarda yazar. Düzeltince Yeniden başlat’a basın.')]));
      }
      if (d.tail) out.push(node('pre', { class: 'cmd-out', tabindex: '0', text: d.tail }));
      return out;
    }

    /* .NET: a version somebody has to install first, code that is not built yet. */
    function netAdvice(d, p) {
      var out = [], version = missingVersion(p), manual = d.settings.start_kind === 'command' && !d.settings.start_auto;
      var install = function (major, text) {
        return boss() ? [button(text, 'primary', function () {
          act(t('Kurulum başlatılıyor…'), request('POST', '/dotnet/versions', { major: major }), function () { uiGo('dotnet'); });
        }, Boolean(state.busy))] : [];
      };
      if (p.problem && !manual) return [notice('danger', t('Bu proje sunucuda çalışmaz'), [t(NET_PROBLEMS[p.problem] || p.problem)])];
      if (version) {
        out.push(notice('warn', t('.NET {surum} sunucuda kurulu değil', { surum: version }), [boss() ? t('Proje bu sürümü istiyor. Kurulum bir iki dakika sürer; öteki siteleri etkilemez.')
          : t('Proje bu sürümü istiyor. Sunucu yöneticinizden kurmasını isteyin.')], install(version, t('.NET {surum} kur', { surum: version }))));
      }
      if (unbuilt(p) && !d.sdk) {
        out.push(notice('warn', t('Derleme aracı kurulu değil'), [t('Klasörde kaynak kod var. Panelde derlemek için .NET SDK gerekir; ya da projeyi bilgisayarınızda yayınlayıp (publish) çıkan dosyaları yükleyin.')],
          install('sdk', t('Derleme aracını kur'))));
      } else if (unbuilt(p) && !version) {
        out.push(notice('warn', t('Proje henüz derlenmemiş'), [t('“{dugme}” paketleri indirir, projeyi derler ve uygulamayı açar.', { dugme: deployLabel() })]));
      }
      return out;
    }

    /* ------------------------------------------------ running or last job */
    function output() {
      var run = state.data && state.data.run, box = root && root.querySelector('.node-run .cmd-out');
      if (!box || !run) return;
      var end = box.scrollHeight - box.scrollTop - box.clientHeight < 40;
      box.textContent = run.output || (run.status === 'running' ? t('Çalışıyor…') : t('Çıktı yok.'));
      if (end) box.scrollTop = box.scrollHeight;
    }
    function result() {
      var run = state.data.run;
      if (!run) return null;
      var why = { timeout: t('30 dakikayı aştığı için durduruldu.'), 'oom-kill': t('2 GB bellek sınırına takıldı. Projeyi bilgisayarınızda derleyip sonucu yükleyin.'),
        interrupted: t('Sunucu yeniden başladığı için yarım kaldı.') }[run.reason];
      return node('section', { class: 'panel wr-section node-run' }, [
        node('div', { class: 'sftp-head' }, [node('h3', { text: run.status === 'running' ? t('Çalışan işlem') : t('Son işlem') }),
          node('span', { class: 'pill ' + (run.status === 'ok' ? '' : run.status === 'running' ? 'warn' : run.reason === 'signal' ? 'neutral' : 'bad'),
            text: run.status === 'ok' ? t('Tamam') : run.status === 'running' ? t('Çalışıyor') : run.reason === 'signal' ? t('Durduruldu') : t('Hata') + (run.exit ? ' ' + run.exit : '') }),
          run.status === 'running' ? button(t('Durdur'), 'quiet danger', function () { act(t('Durduruluyor…'), request('DELETE', base + '/' + kind + '-jobs')); }) : null]),
        node('p', {}, [node('code', { text: run.text })]),
        why ? node('p', { class: 'form-error', text: why }) : null,
        run.hint ? node('p', { class: 'form-error', text: t('Bir paket bu sunucuda derlenemedi. requirements.txt içinde onun yerine {paket} yazın; hazır derlenmiş gelir.', { paket: run.hint }) }) : null,
        node('pre', { class: 'cmd-out', tabindex: '0' }),
        run.finished_at ? node('small', { class: 'muted', text: new Date(run.finished_at * 1000).toLocaleString('tr-TR') + ' · ' + span(run.finished_at - run.started_at) }) : null]);
    }

    /* ------------------------------------------------ tabs */
    function home() {
      var d = state.data, p = project(), off = Boolean(state.busy) || running() || !d.site_active;
      var auto = net && d.settings.start_auto && p.start;
      var start = net ? netStart(auto ? p.start[0] : d.settings.start_kind, auto ? p.start[1] : d.settings.start_value) + (d.settings.start_auto ? ' · ' + t('otomatik') : '') : py ? pythonStart(d.settings.start_kind, d.settings.start_value) + (d.settings.start_auto ? ' · ' + t('otomatik') : '') : d.settings.start_kind === 'script' ? d.settings.package_manager + ' run ' + d.settings.start_value : d.settings.start_kind === 'file' ? 'node ' + d.settings.start_value : d.settings.start_value;
      var failed = d.run && (d.run.status === 'running' || d.run.status === 'failed' && d.run.reason !== 'signal');
      var done = d.run && d.run.status === 'ok' && ['deploy', 'git'].indexOf(d.run.action) >= 0;
      var tools = [button(t('Dosyalar'), 'quiet', function () { KatmanOpenDomainTab(ctx.domainId, 'files'); }), button('Git', 'quiet', function () { KatmanOpenDomainTab(ctx.domainId, 'git'); })];
      if (net) {
        return advice().concat([node('section', { class: 'panel wr-section' }, [node('h3', { text: t('Proje') }),
          node('dl', { class: 'node-facts' }, [fact(t('Klasör'), place(d)), p.missing || !p.start && d.settings.start_auto ? null : fact(t('Başlatma'), start), p.name ? fact(t('Ad'), p.name) : null,
            p.missing ? null : fact(t('Dosyalar'), p.source ? t('kaynak kod') : t('derlenmiş')), p.wanted ? fact(t('İstediği sürüm'), '.NET ' + p.wanted) : null]),
          node('p', { class: 'muted', text: p.source ? t('Yeni kod yükledikten sonra tek düğme yeter: paketleri indirir, projeyi derler, uygulamayı yeniden başlatır. Derleme bozuksa çalışan sürüm açık kalır.')
            : t('Yeni sürümü yüklemeden önce uygulamayı durdurun, dosyaları değiştirin, sonra başlatın.') }),
          actions([p.source ? button(deployLabel(), d.enabled ? 'quiet' : 'primary', function () { job('deploy'); }, off || Boolean(p.problem)) : null].concat(tools)), lastDeploy(d, done)]), failed ? result() : null]);
      }
      return advice().concat([node('section', { class: 'panel wr-section' }, [node('h3', { text: t('Proje') }),
        node('dl', { class: 'node-facts' }, [fact(t('Klasör'), place(d)), fact(t('Başlatma'), start), p.name ? fact(t('Ad'), p.name) : null,
          p.missing ? null : fact(t('Paketler'), p.needs ? p.installed ? t('{n} paket, kurulu', { n: p.needs }) : t('{n} paket, kurulu değil', { n: p.needs }) : t('Paket istemiyor'))]),
        node('p', { class: 'muted', text: py ? t('Yeni kod yükledikten sonra tek düğme yeter: requirements.txt paketlerini kurar, uygulamayı bulur ve yeniden başlatır.') : t('Yeni kod yükledikten sonra tek düğme yeter: paketleri kurar, build komutu varsa derler, uygulamayı yeniden başlatır.') }),
        actions([button(deployLabel(), d.enabled ? 'quiet' : 'primary', function () { job('deploy'); }, off || p.missing)].concat(tools)),
        lastDeploy(d, done)]), failed ? result() : null]);
    }
    function lastDeploy(d, done) {
      return done ? node('p', { class: 'node-last' }, [node('span', { class: 'pill', text: t('Tamam') }),
          node('span', { class: 'muted', text: t('Son yayın: {tarih}, {sure} sürdü.', { tarih: new Date(d.run.finished_at * 1000).toLocaleString('tr-TR'), sure: span(d.run.finished_at - d.run.started_at) }) })]) : null;
    }

    function publicField(f, key, label, url, example) {
      return field(label, node('input', { value: f[key], maxlength: '200', spellcheck: 'false', autocomplete: 'off', placeholder: example, oninput: function (e) { f[key] = e.target.value.trim(); } }),
        t('{adres} adresini nginx doğrudan bu klasörden verir. Boşsa uygulamaya gider.', { adres: url }));
    }
    function startFields(f, p) {
      var set = function (value) { f.start_value = value; };
      if ((py || net) && f.start_auto) {
        return field(t('Bulunan'), node('input', { value: p.start ? (net ? netStart : pythonStart)(p.start[0], p.start[1]) : net && p.source ? t('derlenince bulunur') : t('henüz bulunamadı'), disabled: true }),
          t('Her kurulumda ve yeniden başlatmada koda yeniden bakılır.'));
      }
      if (net && f.start_kind !== 'command') {
        return field(t('Dosya'), node('input', { value: f.start_value, required: true, maxlength: '200', spellcheck: 'false', autocomplete: 'off', placeholder: f.start_kind === 'dll' ? 'Uygulama.dll' : 'Uygulama', oninput: function (e) { set(e.target.value); } }),
          p.files.length ? t('Klasörde bulunanlar: {liste}', { liste: p.files.slice(0, 8).join(', ') }) : t('Proje klasörüne göre yazın.'));
      }
      if (py && f.start_kind !== 'command') {
        var app = f.start_kind !== 'file';
        return field(app ? t('Uygulama') : t('Dosya'), node('input', { value: f.start_value, required: true, maxlength: '200', spellcheck: 'false', autocomplete: 'off',
          placeholder: app ? f.start_kind === 'asgi' ? 'main:app' : 'proje.wsgi:application' : 'app.py', oninput: function (e) { set(e.target.value); } }),
          app ? t('modül:değişken. Örnek: app.py içindeki app için app:app') : p.files.length ? t('Klasörde bulunanlar: {liste}', { liste: p.files.slice(0, 8).join(', ') }) : t('Proje klasörüne göre yazın.'));
      }
      if (f.start_kind === 'script') {
        var names = p.scripts.map(function (s) { return [s[0], s[0] + '  →  ' + s[1].slice(0, 60)]; });
        if (!names.some(function (n) { return n[0] === f.start_value; })) names.unshift([f.start_value, f.start_value + '  (' + t('package.json içinde yok') + ')']);
        return field(t('Komut'), select(names, f.start_value, set), t('package.json dosyasındaki “scripts” bölümünden.'));
      }
      if (f.start_kind === 'file') {
        return field(t('Dosya'), node('input', { value: f.start_value, required: true, maxlength: '200', spellcheck: 'false', placeholder: 'server.js', list: 'node-files', oninput: function (e) { set(e.target.value); } }),
          p.files.length ? t('Klasörde bulunanlar: {liste}', { liste: p.files.join(', ') }) : t('Proje klasörüne göre yazın.'));
      }
      return field(t('Komut'), node('input', { value: f.start_value, required: true, maxlength: '1000', spellcheck: 'false', autocomplete: 'off', placeholder: net ? 'dotnet Uygulama.dll --ayar=deger' : py ? 'python -m celery -A proje worker' : 'node --import tsx src/server.ts', oninput: function (e) { set(e.target.value); } }),
        t('Her açılışta çalışır. Kurulum ve derlemeyi buraya yazmayın; onlar için ayrı düğme var.'));
    }

    function settings() {
      var d = state.data, f = state.form, p = project(f.folder);
      var lock = { 'yarn.lock': 'yarn', 'pnpm-lock.yaml': 'pnpm', 'package-lock.json': 'npm' }[p.locks[0]];
      var chosen = py ? f.version : f.node_major;
      var majors = net ? [] : d.majors.indexOf(chosen) >= 0 ? d.majors : [chosen].concat(d.majors);
      var folders = d.folders.map(function (x) { return [x.path, (x.path || '/') + (x.missing ? '' : x.name ? '  (' + x.name + ')' : '')]; });
      if (!d.folders.some(function (x) { return x.path === f.folder; })) folders.push([f.folder, f.folder]);
      var memory = MEMORY.filter(function (m) { return m <= d.memory_max || m === d.settings.memory_mb; });
      if (memory.indexOf(f.memory_mb) < 0) memory.push(f.memory_mb);
      return [node('form', { class: 'panel wr-section', onsubmit: function (e) {
        e.preventDefault();
        act(t('Kaydediliyor…'), request('PUT', base + '/' + kind, Object.assign({}, f, { port: Number(f.port) })), function () { state.form = null; tell(d.enabled ? t('Kaydedildi; uygulama yeni ayarla açılıyor.') : t('Kaydedildi.')); state.tab = 'home'; });
      } }, [node('h3', { text: t('Ayarlar') }),
        node('div', { class: 'node-grid' }, [
          net ? field(t('.NET sürümü'), node('input', { value: p.wanted || t('henüz bilinmiyor'), disabled: true }), t('Seçilmez: projenin istediği sürüm kullanılır.')) : field(py ? t('Python sürümü') : t('Node.js sürümü'), select(majors.map(function (m) { return [m, String(m) + (d.majors.indexOf(m) < 0 ? '  (' + t('kurulu değil') + ')' : '')]; }), chosen, function (v) { if (py) f.version = v; else f.node_major = Number(v); }),
            py ? t('Değişince paketler yeni sürüm için yeniden kurulmalı.') : t('Projeniz hangi sürümle yazıldıysa onu seçin.')),
          field(t('Proje klasörü'), select(folders, f.folder, function (v) { f.folder = v; paint(); }), py ? t('app.py, manage.py ya da requirements.txt dosyasının olduğu klasör.') : net ? t('.csproj dosyasının ya da derlenmiş dosyaların olduğu klasör.') : t('package.json dosyasının olduğu klasör.')),
          py || net ? null : field(t('Paket yöneticisi'), select([['npm', 'npm'], ['yarn', 'yarn'], ['pnpm', 'pnpm']], f.package_manager, function (v) { f.package_manager = v; paint(); }),
            lock && lock !== f.package_manager ? t('Klasörde {dosya} var; bu proje {ad} ile yazılmış.', { dosya: p.locks[0], ad: lock }) : null),
          py || net ? field(t('Nasıl başlasın?'), select((net ? NET_STARTS : STARTS).map(function (x) { return [x[0], t(x[1])]; }), f.start_auto ? 'auto' : f.start_kind, function (v) {
            f.start_auto = v === 'auto';
            var same = p.start && p.start[0] === v ? p.start[1] : v === d.settings.start_kind ? d.settings.start_value : v === 'file' ? p.files[0] || 'app.py' : v === 'dll' || v === 'exe' ? p.files.filter(function (x) { return /\.dll$/i.test(x) === (v === 'dll'); })[0] || '' : '';
            if (!f.start_auto) { f.start_kind = v; f.start_value = same; } else { f.start_kind = d.settings.start_kind; f.start_value = d.settings.start_value; }
            paint();
          })) : field(t('Nasıl başlasın?'), select([['script', t('package.json komutu')], ['file', t('JavaScript dosyası')], ['command', t('Kendi komutum')]], f.start_kind, function (v) {
            f.start_kind = v;
            f.start_value = v === d.settings.start_kind ? d.settings.start_value : v === 'script' ? 'start' : v === 'file' ? p.files[0] || 'server.js' : '';
            if (v !== 'file') f.instances = 1;
            paint();
          })),
          startFields(f, p),
          field(t('Port'), node('input', { type: 'number', min: '1024', max: '65535', required: true, value: f.port, oninput: function (e) { f.port = e.target.value; } }),
            net ? t('Uygulamaya {kod} ile verilir; appsettings.json içine port yazmanız gerekmez.', { kod: portCode }) : t('Uygulama bunu {kod} ile alır. Kodda sabit port varsa onu yazın; doluysa panel boş olanı söyler.', { kod: portCode })),
          field(t('Bellek sınırı'), select(memory.map(function (m) { return [m, megabytes(m)]; }), f.memory_mb, function (v) { f.memory_mb = Number(v); }),
            t('Bu sınırı aşarsa uygulama yeniden açılır.')),
          py && (f.start_auto || f.start_kind === 'wsgi' || f.start_kind === 'asgi') ? field(t('İşçi sayısı'), select([1, 2, 3, 4, 6, 8].map(function (n) { return [n, String(n)]; }), f.workers, function (v) { f.workers = Number(v); }),
            t('Aynı anda çalışan süreç. Hepsi bellek sınırını paylaşır; küçük sitede 1 yeter.')) : null,
          py ? publicField(f, 'static_dir', t('Statik dosyalar'), '/static/', '/staticfiles') : null,
          py ? publicField(f, 'media_dir', t('Yüklenen dosyalar'), '/media/', '/media') : null,
          !py && !net && f.start_kind === 'file' ? field(t('Kopya sayısı'), select([1, 2, 3, 4, 6, 8].map(function (n) { return [n, String(n)]; }), f.instances, function (v) { f.instances = Number(v); }),
            t('Yoğun siteler için. Kopyalar bellek paylaşmaz; oturumu bellekte tutan uygulamada 1 kalsın.')) : null]),
        !py && !net && f.start_kind === 'file' ? node('datalist', { id: 'node-files' }, p.files.map(function (x) { return node('option', { value: x }); })) : null,
        actions([node('button', { type: 'submit', class: 'primary', text: state.data.enabled ? t('Kaydet ve yeniden başlat') : t('Kaydet') })])])];
    }

    function env() {
      if (!state.env) return [node('p', { class: 'empty', text: state.error || t('Yükleniyor…') })];
      return [node('form', { class: 'panel wr-section', onsubmit: function (e) {
        e.preventDefault();
        act(t('Kaydediliyor…'), request('PUT', base + '/' + kind + '-env', { text: state.envText }), function () { tell(state.data.enabled ? t('Kaydedildi; uygulama yeniden açılıyor.') : t('Kaydedildi.')); });
      } }, [node('h3', { text: t('Ortam değişkenleri') }),
        node('p', { class: 'muted', text: t('Her satıra bir tane: AD=değer. Uygulamaya, kurulum ve derlemeye verilir; dosya olarak sitenin klasöründe durmaz.') }),
        node('textarea', { rows: '12', spellcheck: 'false', autocomplete: 'off', class: 'node-env', maxlength: '16384', 'aria-label': t('Ortam değişkenleri'), placeholder: net ? 'ConnectionStrings__Default=Server=127.0.0.1;Port=3306;Database=veritabani;User ID=kullanici;Password=parola\nJwt__Key=...' : py ? 'DATABASE_URL=mysql://kullanici:parola@127.0.0.1:3306/veritabani\nSECRET_KEY=...' : 'DATABASE_URL=mysql://kullanici:parola@127.0.0.1:3306/veritabani\nJWT_SECRET=...', value: state.envText, oninput: function (e) { state.envText = e.target.value; } }),
        state.env.files.length ? node('p', { class: 'notice', text: t('Projede {dosya} dosyası da var. Uygulama onu okuyorsa çalışmaya devam eder; aynı ad iki yerde varsa çoğu projede buradaki geçerli olur.', { dosya: state.env.files.join(', ') }) }) : null,
        node('small', { class: 'muted', text: net ? t('appsettings.json’daki bir ayarı değiştirmek için iki alt çizgi kullanın: ConnectionStrings içindeki Default için ConnectionStrings__Default. Adres ve port panelden gelir; bu sunucudaki veritabanı için adres 127.0.0.1’dir.') : py ? t('PORT ve HOST panelden gelir. Bu sunucudaki veritabanı için adres 127.0.0.1’dir.') : t('PORT, HOST ve NODE_ENV=production panelden gelir. Bu sunucudaki veritabanı için adres 127.0.0.1’dir.') }),
        actions([node('button', { type: 'submit', class: 'primary', text: state.data.enabled ? t('Kaydet ve yeniden başlat') : t('Kaydet') })])])];
    }

    function modules() {
      var m = state.modules, off = Boolean(state.busy) || running();
      if (!m) return [running() ? result() : null, node('p', { class: 'empty', text: state.error || t('Yükleniyor…') })];
      if (!m.project && net && !project().missing) {
        return [node('section', { class: 'panel wr-section' }, [node('h3', { text: net ? t('Paketler') : t('Modüller') }),
          node('p', { class: 'muted', text: t('Klasörde derlenmiş dosyalar var; paketler onların içindedir. Paket eklemek ya da kaldırmak için projenin kaynak kodunu (.csproj) yükleyin.') })])];
      }
      if (!m.project) return advice();
      var word = state.filter.trim().toLowerCase();
      var list = m.modules.filter(function (x) { return !word || x.name.toLowerCase().indexOf(word) >= 0; });
      var table = node('table', {}, [node('thead', {}, [node('tr', {}, [t('Paket'), t('Kurulu sürüm'), t('İstenen')].concat(net ? [''] : [t('Açıklama'), '']).map(function (x) { return node('th', { text: x }); }))]),
        node('tbody', {}, list.map(function (x) {
          return node('tr', {}, [node('td', {}, [node('strong', { text: x.name }), x.dev ? node('small', { class: 'node-sub', text: t('geliştirme') }) : null]),
            node('td', { class: 'node-num', text: x.version || t('kurulu değil') }), node('td', { class: 'node-num', text: x.wanted === null ? '—' : x.wanted || t('her sürüm') }), net ? null : node('td', { class: 'node-about', text: x.about || '—' }),
            node('td', {}, [x.wanted === null ? node('small', { class: 'muted', text: t('başka paketle geldi') }) : actions([
              button(t('Güncelle'), 'quiet', function () { job('update', x.name, x.dev); }, off),
              button(t('Kaldır'), 'quiet danger', function () {
                uiConfirm({ title: N_('Paket kaldırılsın mı?'), body: t('{ad} {dosya} dosyasından da silinir. Kod onu kullanıyorsa uygulama açılmaz.', { ad: x.name, dosya: manifest(project()) }), confirmLabel: N_('Kaldır'), danger: true })
                  .then(function (ok) { if (ok) job('remove', x.name); });
              }, off)])])]);
        }))]);
      // Only what was done to the packages; a deployment has its place under Genel.
      var mine = state.data.run && ['add', 'update', 'remove', 'install'].indexOf(state.data.run.action) >= 0;
      return [mine || running() ? result() : null, node('section', { class: 'panel wr-section' }, [node('h3', { text: net ? t('Paketler') : t('Modüller') }),
        node('p', { class: 'muted', text: net ? t('{dosya} dosyasındaki NuGet paketleri. Değişiklik, projeyi yeniden derleyince etkili olur.', { dosya: manifest(project()) }) : t('{dosya} dosyasındaki paketler. Değişiklik uygulama yeniden başlayınca etkili olur.', { dosya: manifest(project()) }) }),
        node('form', { class: 'wr-row', onsubmit: function (e) { e.preventDefault(); var name = state.add.trim(); if (name) { state.add = ''; job('add', name, state.dev); } } }, [
          field(t('Paket ekle'), node('input', { value: state.add, required: true, maxlength: '280', spellcheck: 'false', autocomplete: 'off', placeholder: net ? 'Serilog@4.2.0' : py ? 'flask==3.1' : 'express@5', oninput: function (e) { state.add = e.target.value; } })),
          py || net ? null : node('label', { class: 'node-check' }, [node('input', { type: 'checkbox', checked: state.dev, onchange: function (e) { state.dev = e.target.checked; } }), node('span', { text: t('Yalnız geliştirme için') })]),
          node('button', { type: 'submit', class: 'quiet', text: t('Ekle'), disabled: off }),
          button(t('Paketleri kur'), 'quiet', function () { job('install'); }, off)]),
        m.modules.length > 12 ? node('input', { type: 'search', value: state.filter, placeholder: t('Paket ara'), 'aria-label': t('Paket ara'), oninput: function (e) {
          state.filter = e.target.value; var at = e.target.selectionStart; paint(); var again = root.querySelector('input[type=search]'); again.focus(); again.setSelectionRange(at, at);
        } }) : null,
        list.length ? node('div', { class: 'tablewrap' }, [table]) : node('p', { class: 'empty', text: m.modules.length ? t('Aramaya uyan paket yok.') : t('Bu proje hiç paket istemiyor.') })])];
    }

    function commands() {
      var p = project(), off = Boolean(state.busy) || running(), manager = state.data.settings.package_manager;
      return [node('form', { class: 'panel wr-section', onsubmit: function (e) { e.preventDefault(); if (state.command.trim()) job('command', state.command.trim()); } }, [
        node('h3', { text: t('Komut çalıştır') }),
        node('p', { class: 'muted', text: t('Komut proje klasöründe, sitenin kendi kullanıcısıyla çalışır. En çok 30 dakika sürebilir.') }),
        p.scripts.length ? actions(p.scripts.slice(0, 24).map(function (s) {
          return node('button', { type: 'button', class: 'quiet', text: s[0], title: s[1], disabled: off, onclick: function () { job('script', s[0]); } });
        })) : null,
        field(t('Komut'), node('input', { value: state.command, required: true, maxlength: '1000', spellcheck: 'false', autocomplete: 'off', placeholder: net ? 'dotnet Uygulama.dll --veritabani-hazirla' : py ? 'python manage.py createsuperuser --noinput' : 'npx prisma migrate deploy', oninput: function (e) { state.command = e.target.value; } }),
          !p.scripts.length ? null : py ? t('Yukarıdaki düğmeler manage.py komutlarıdır.') : t('Yukarıdaki düğmeler package.json komutlarıdır ({ad} run …).', { ad: manager })),
        actions([node('button', { type: 'submit', class: 'primary', text: t('Çalıştır'), disabled: off })])]), result()];
    }

    function logs() {
      return [node('section', { class: 'panel wr-section' }, [
        node('div', { class: 'node-line' }, [node('h3', { text: t('Uygulama günlüğü') }), actions([
          select([['out', t('Çıktı')], ['error', t('Hatalar')]], state.which, function (v) { state.which = v; state.log = null; readLog().then(paint); }),
          button(t('Temizle'), 'quiet danger', function () {
            uiConfirm({ title: N_('Günlük temizlensin mi?'), body: t('Çıktı ve hata günlüğü boşaltılır.'), confirmLabel: N_('Temizle'), danger: true }).then(function (ok) { if (ok) act('', request('DELETE', base + '/' + kind + '-logs')); });
          })])]),
        node('pre', { class: 'cmd-out node-log', tabindex: '0', text: state.log ? state.log.text || t('Günlük boş.') : t('Yükleniyor…') }),
        node('small', { class: 'muted', text: t('Üç saniyede bir yenilenir. 10 MB dolunca eski kısım ayrı dosyaya alınır.') })])];
    }

    function paint() {
      if (!root) return;
      if (!state.data) {
        root.replaceChildren(node('p', { class: state.error ? 'notice' : 'empty', text: state.error || t('Yükleniyor…') }));
        return;
      }
      var old = root.querySelector('.node-log'), place = old ? [old.scrollTop, old.scrollHeight - old.scrollTop - old.clientHeight < 40] : null;
      var bar = node('div', { class: 'tabbar', role: 'tablist' }, TABS.map(function (x) {
        return node('button', { type: 'button', role: 'tab', class: 'tab ' + (x[0] === state.tab ? 'active' : ''), 'aria-selected': x[0] === state.tab ? 'true' : 'false', text: net && x[0] === 'modules' ? t('Paketler') : t(x[1]), onclick: function () { open(x[0]); } });
      }));
      var body = { home: home, settings: settings, env: env, modules: modules, commands: commands, logs: logs }[state.tab]();
      root.replaceChildren(node('div', { class: 'wr-form node-app' }, [header(), bar,
        state.error ? node('div', { class: 'notice danger', role: 'alert' }, [node('p', { text: state.error })]) : null].concat(body)));
      output();
      var log = root.querySelector('.node-log');
      if (log) log.scrollTop = !place || place[1] ? log.scrollHeight : place[0];
      if (state.busy) root.querySelectorAll('.node-app button:not(.tab)').forEach(function (b) { b.disabled = true; });
    }

    return { render: function (element) { root = element; paint(); load(true); }, destroy: function () { root = null; clearTimeout(timer); } };
  }

  [['node', 'Node.js'], ['python', 'Python'], ['dotnet', '.NET']].forEach(function (x) {
    window.KatmanDomainTabs.register(x[0], { label: x[1], render: function (element, ctx) {
      var view = createView(ctx || {}, x[0]);
      view.render(element);
      return view;
    } });
  });
}());
