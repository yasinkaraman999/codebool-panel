/* Katman · Site türü (docs/site-type-plan.md).
 *
 * - Seçim alanı: abonelik ve alan adı sihirbazları (GET /site-types).
 * - Düzen: bir alan adının sayfasında hangi aracın çıkacağı tek listede (ONLY).
 * - Kart: türün durumu ve düğmeleri, Pano sekmesinde araçların üstünde.
 * - Değiştir: açılmış bir adresin türü (GET/POST /domains/{id}/site-type).
 */
(function () {
  'use strict';

  var TYPES = {
    php: { label: 'PHP', icon: 'settings', note: N_('WordPress, Laravel ve PHP siteleri') },
    node: { label: 'Node.js', icon: 'server', note: N_('Next.js, Express ve diğer Node uygulamaları') },
    python: { label: 'Python', icon: 'server', note: N_('Django, Flask, FastAPI ve diğer Python uygulamaları') },
    dotnet: { label: '.NET', icon: 'server', note: N_('ASP.NET Core siteleri ve API’leri; .NET 6 ve sonrası') }
  };
  /* Yalnız Değiştir'de: site türü altta kalır, adrese bir Docker uygulaması cevap verir. */
  var ALL = Object.assign({}, TYPES, { docker: { label: 'Docker', icon: 'layers', note: N_('Hazır uygulama ya da kendi imajınız; n8n, Uptime Kuma, WordPress…') } });
  /* Araç → göründüğü düzenler. Burada olmayan araç, sitesi olan her adreste var.
     'docker' düzeni: adrese PHP yerine Docker cevap verir (docker_mode ya da bağlı uygulama). */
  var ONLY = {
    php: ['php'], wordpress: ['php'], commands: ['php'], node: ['node'], python: ['python'], dotnet: ['dotnet'],
    deploy: ['php'], docker: [],
    git: ['php', 'node', 'python', 'dotnet'], sftp: ['php', 'node', 'python', 'dotnet', 'docker']
  };
  var ALWAYS = ['dash', 'general', 'dns', 'ssl', 'mail'];
  var STATES = { running: [N_('Çalışıyor'), ''], starting: [N_('Başlıyor'), 'warn'], stopped: [N_('Durduruldu'), 'neutral'],
    crashing: [N_('Çöküyor'), 'bad'], no_port: [N_('Porta cevap vermiyor'), 'bad'] };

  function e(value) {
    return String(value == null ? '' : value).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }

  function layout(d) {
    if (!d || d.kind === 'alias' || !d.site_id) return '';
    return d.docker_app || d.docker_mode ? 'docker' : (TYPES[d.runtime] ? d.runtime : '');
  }
  /* Does this tool belong on the page of this address? */
  function has(d, tool) {
    if (ALWAYS.indexOf(tool) >= 0) return true;
    var now = layout(d);
    return Boolean(now) && (!ONLY[tool] || ONLY[tool].indexOf(now) >= 0);
  }

  /* -- picker ------------------------------------------------------------- */
  function slot() { return '<div class="st-pick" data-site-type></div>'; }

  /* Paints the choice into the slot; the wizards read the fields `runtime` and
     `version` like any other input. */
  function mount(host, source, state) {
    if (!host) return Promise.resolve();
    var chosen = TYPES[state.runtime] ? state.runtime : 'php', version = state.version || '';
    var inside = { app: state.app, wp_title: state.wp_title, wp_user: state.wp_user, wp_email: state.wp_email || me && me.email || '', wp_locale: state.wp_locale };
    var query = source.subscription_id ? 'subscription_id=' + encodeURIComponent(source.subscription_id)
      : 'plan_key=' + encodeURIComponent(source.plan_key || '');
    var types = Object.keys(TYPES).map(function (key) { return { value: key, allowed: true, versions: [], default: null }; });

    function paint() {
      var current = types.filter(function (x) { return x.value === chosen && x.allowed; })[0] || types[0];
      if (current.value !== chosen) { chosen = current.value; version = ''; }
      if (current.versions.indexOf(version) < 0) version = current.default || current.versions[0] || '';
      var closed = types.filter(function (x) { return !x.allowed; });
      KatmanPhpApps.read(host, inside);
      host.innerHTML = '<span class="st-title">' + e(t('Site türü')) + '</span><div class="intent-grid st-grid">'
        + types.map(function (x) {
          return '<button type="button" class="intent-card' + (x.value === chosen ? ' selected' : '') + '" data-type="' + e(x.value)
            + '" aria-pressed="' + (x.value === chosen) + '"' + (x.allowed ? '' : ' disabled') + '><strong>' + e(TYPES[x.value].label)
            + '</strong><small>' + e(t(TYPES[x.value].note)) + '</small></button>';
        }).join('') + '</div>'
        + (closed.length ? '<p class="muted st-why">' + e(closed.map(function (x) { return TYPES[x.value].label; }).join(', ') + ': ' + closed[0].reason) + '</p>' : '')
        + '<input type="hidden" name="runtime" value="' + e(chosen) + '">'
        + '<div class="st-row">' + (current.versions.length ? '<label class="field st-version"><span>' + e(t('{tur} sürümü', { tur: TYPES[chosen].label })) + '</span><select name="version">'
          + current.versions.map(function (v) { return '<option value="' + e(v) + '"' + (v === version ? ' selected' : '') + '>' + e(v) + '</option>'; }).join('')
          + '</select></label>' : '<input type="hidden" name="version" value="">' + (chosen === 'dotnet' ? '<p class="muted st-why">' + e(t('Sürüm seçilmez; projeniz hangi .NET sürümünü istiyorsa o kullanılır.')) + '</p>' : ''))
        + (chosen === 'php' ? KatmanPhpApps.chooser(inside) : '') + '</div><div data-st-inside>' + (chosen === 'php' ? KatmanPhpApps.details(inside, version) : '') + '</div>';
      host.querySelectorAll('[data-type]').forEach(function (b) {
        b.onclick = function () { chosen = b.dataset.type; version = ''; paint(); var same = host.querySelector('[data-type="' + chosen + '"]'); if (same) same.focus(); };
      });
      var select = host.querySelector('[name="version"]'), app = host.querySelector('[name="app"]');
      var details = function () {
        KatmanPhpApps.read(host, inside);
        host.querySelector('[data-st-inside]').innerHTML = KatmanPhpApps.details(inside, version);
      };
      if (select) select.onchange = function () { version = select.value; if (app) details(); };
      if (app) app.onchange = details;
    }

    paint();
    return api('/site-types?' + query).then(function (data) {
      if (!host.isConnected || !Array.isArray(data.types)) return;
      types = data.types.filter(function (x) { return TYPES[x.value]; });
      paint();
    }).catch(function () { /* The server checks the choice again when the site is added. */ });
  }
  /* What the create calls send. */
  function payload(data) {
    var out = { runtime: TYPES[data.runtime] ? data.runtime : 'php' };
    if (data.version) out.version = data.version;
    var app = out.runtime === 'php' && KatmanPhpApps.order(data);
    if (app) out.app = app;
    return out;
  }
  /* What is missing before the wizard may go on, or ''. */
  function problem(data) { return (data.runtime || 'php') === 'php' ? KatmanPhpApps.problem(data, data.version) : ''; }
  function label(data) {
    var type = TYPES[data.runtime] || TYPES.php;
    var app = type === TYPES.php && KatmanPhpApps.APPS[data.app];
    return type.label + (data.version ? ' ' + data.version : '') + (app ? ' · ' + app : '');
  }

  /* -- card on the domain's page ------------------------------------------- */
  function tool(d, key, text, kind) {
    return '<button type="button" class="' + (kind || 'quiet') + '" data-sub-tool="' + e(key) + '" data-sub-tool-domain="' + e(d.id) + '">' + e(text) + '</button>';
  }
  /* Sunucunun değiştirebildiği türler; site_type_api.SWITCHABLE ile aynı. */
  var SWITCHABLE = ['php', 'node', 'python', 'dotnet'];
  function changer(id) {
    return me && me.role !== 'customer' ? ['<button type="button" class="quiet" data-st-change="' + e(id) + '">' + e(t('Değiştir')) + '</button>'] : [];
  }
  function pill(state) { return state ? '<span class="pill ' + state[1] + '">' + e(t(state[0])) + '</span>' : ''; }
  function frame(d, now, title, state, facts, buttons) {
    return '<section class="st-card" data-st-card="' + e(d.id) + '" data-st-layout="' + e(now) + '"><span class="sub-tool-icon">'
      + icon(ALL[now].icon) + '</span><div class="st-main"><div class="st-head">' + (title.html || '<strong>' + e(title) + '</strong>') + pill(state) + '</div>'
      + '<small>' + facts.filter(Boolean).map(e).join(' · ') + '</small></div><div class="st-actions">' + buttons.join('') + '</div></section>';
  }
  /* A Node.js, Python or .NET application, all run by cloudpanel-node. */
  function appCard(d, now, live, busy) {
    var staff = me && me.role !== 'customer', on = live && live.state !== 'stopped', off = busy ? ' disabled' : '';
    var verb = function (key, text, kind) {
      return '<button type="button" class="' + kind + '" data-st-verb="' + key + '"' + off + '>' + e(text) + '</button>';
    };
    var facts = live ? [t('Port {port}', { port: live.settings.port }),
      live.memory ? t('Bellek {n} MB', { n: Math.round(live.memory / 1048576) }) : '', live.message || ''] : [t('Durum okunuyor…')];
    var buttons = live && staff ? (on ? [verb('restart', t('Yeniden başlat'), 'primary'), verb('stop', t('Durdur'), 'quiet')] : [verb('start', t('Başlat'), 'primary')]) : [];
    return frame(d, now, TYPES[now].label + (live && live.version ? ' ' + live.version : ''), live && STATES[live.state], facts,
      buttons.concat([tool(d, now, t('Ayarlar'))], changer(d.id)));
  }
  function card(d) {
    var now = layout(d);
    if (now === 'php') return frame(d, now, 'PHP' + (d.php_version ? ' ' + d.php_version : ''), null, [t('Dosyalar doğrudan web klasöründen çalışır')], [tool(d, 'php', t('PHP Ayarları'))].concat(changer(d.id))) + '<div data-st-install="' + e(d.id) + '"></div>';
    if (now === 'node' || now === 'python' || now === 'dotnet') return appCard(d, now, null);
    if (now === 'docker') {
      var of = '" data-st-domain="' + e(d.id) + '" data-st-sub="' + e(d.subscription_id) + '" data-st-host="' + e(d.hostname) + '"';
      var button = function (key, text, kind) { return '<button type="button" class="' + kind + '" data-st-docker="' + key + of + '>' + e(text) + '</button>'; };
      if (!d.docker_app) {
        return frame(d, now, 'Docker', [N_('Uygulama bekliyor'), 'warn'], [t('Uygulama kurulana kadar ziyaretçi “Site henüz hazır değil” sayfasını görür')],
          [button('install', t('Uygulama kur'), 'primary'), button('bind', t('Var olanı bağla'), 'quiet')].concat(changer(d.id)));
      }
      of += ' data-st-app="' + e(d.docker_app_id) + '" data-st-name="' + e(d.docker_app) + '"';
      return frame(d, now, { html: button('manage', d.docker_app, 'linkish st-name') }, null, [t('Bu adreste Docker uygulaması çalışıyor')],
        [button('manage', t('Yönet'), 'primary')].concat(changer(d.id)));
    }
    return '';
  }

  /* -- changing the type of an address that exists -------------------------- */
  function changes(info, choice) {
    var list = function (title, items) {
      return items.length ? '<h3>' + e(title) + '</h3><ul class="imp-list">' + items.map(function (x) { return '<li>' + e(x) + '</li>'; }).join('') + '</ul>' : '';
    };
    var stays = list(t('Olduğu gibi kalır'), [t('Dosyalar: panel hiçbirine dokunmaz; Dosyalar’dan ya da SFTP ile siz düzenlersiniz'), t('Veritabanları, posta, DNS, SSL, SFTP hesapları ve alt alan adları')]);
    if (choice.value === 'docker') {
      return stays + list(t('Kapanır'), [info.runtime === 'php' ? t('Site bu adresten açılmaz; PHP’ye dönünce olduğu gibi geri gelir')
        : t('{tur} uygulaması durur; bu türe dönünce kaldığı gibi geri gelir', { tur: ALL[info.runtime].label })].concat(info.affected.workers ? t('Kuyruk işçileri durur; türü geri alınca yeniden başlar') : []))
        + list(t('Bilmeniz gereken'), [t('Bir uygulama kurana ya da bağlayana kadar ziyaretçi “Site henüz hazır değil” sayfasını görür')]
          .concat(info.affected.cron ? t('Zamanlanmış görevler çalışmaya devam eder; bu adresi çağıranlar artık Docker uygulamasına ulaşır') : []));
    }
    var freed = info.docker_app ? [t('{ad} uygulaması bu adresten ayrılır ama silinmez; Docker sekmesinde durur', { ad: info.docker_app })] : [];
    if (choice.value === info.base) {
      return stays + list(t('Kapanır'), freed) + list(t('Bilmeniz gereken'), [t('Site Docker’dan önceki haliyle geri gelir')]);
    }
    var a = info.affected, from = info.base || info.runtime, off = freed, know = [], host = choice.value === 'php' ? 'localhost' : '127.0.0.1';
    if (from !== 'php') off.push(t('{tur} uygulaması durur; ayarları ve ortam değişkenleri saklanır, bu türe dönünce geri gelir', { tur: TYPES[from].label }));
    if (a.cron) off.push(t('{n} zamanlanmış görev kapanır (silinmez)', { n: a.cron }));
    if (a.workers) off.push(t('{n} kuyruk işçisi kapanır (silinmez)', { n: a.workers }));
    if (a.git) off.push(t('Git bağlantısı kesilir; gerekirse yeniden bağlarsınız'));
    if (a.release) off.push(t('Dağıtım’dan yayınlanan sürüm yayından kalkar; site ana klasördeki dosyaları kullanır'));
    if (a.workdir) off.push(t('Çalışma dizini ({yol}) kapanır; bu türe dönünce geri gelir', { yol: a.workdir }));
    if (a.rewrite) off.push(t('URL yeniden yazma kuralları kapanır; bu türe dönünce geri gelir'));
    if (choice.value === 'php') know.push(t('Klasörde index.php ya da index.html yoksa ziyaretçi hata sayfası görür'));
    if (choice.value !== 'php') {
      know.push(choice.returning ? t('Uygulama bu türden çıkılırken çalışıyorduysa yeniden başlar; dosyaları yerinde değilse kapalı kalır')
        : choice.value === 'dotnet' ? t('Uygulama kendiliğinden başlamaz: dosyalarınızı yükleyip .NET sayfasından başlatın. O zamana kadar ziyaretçi “Site şu an kapalı” görür')
        : t('Uygulama kendiliğinden başlamaz: dosyalarınızı yükleyin, {tur} sayfasında paketleri kurup başlatın. O zamana kadar ziyaretçi “Site şu an kapalı” görür', { tur: TYPES[choice.value].label }));
    }
    if (a.databases && (from === 'php' || choice.value === 'php')) know.push(t('Veritabanı sunucu adresi {host} olur; ad, kullanıcı ve parola aynı kalır', { host: host }));
    return (choice.value === 'php' ? '<div class="notice warn st-warn">' + e(t('Klasördeki dosyalar tarayıcıdan açılabilir hale gelir (server.js, app.py, config.json gibi). Gizli bilgi olan dosyayı önce kaldırın. .env gibi noktayla başlayanlar kapalı kalır.')) + '</div>' : '')
      + stays + list(t('Kapanır'), off) + list(t('Bilmeniz gereken'), know);
  }
  function openChange(id) {
    var path = '/domains/' + encodeURIComponent(id) + '/site-type';
    var close = '<button type="button" class="quiet" data-modal-action="cancel">' + e(t('Vazgeç')) + '</button>';
    return api(path).then(function (info) {
      var types = info.types.filter(function (x) { return ALL[x.value]; });
      var chosen = types.filter(function (x) { return x.allowed; })[0] || types[0], version = chosen ? chosen.default || chosen.versions[0] || '' : '';
      var closed = info.blocked || (chosen && !chosen.allowed ? chosen.reason : '') || (!chosen ? t('Bu site başka bir türe çevrilemiyor') : '');
      function body() {
        if (closed) return '<div class="notice warn">' + e(closed) + '</div>';
        return (types.length > 1 ? '<div class="intent-grid st-grid">' + types.map(function (x) {
          return '<button type="button" class="intent-card' + (x === chosen ? ' selected' : '') + '" data-type="' + e(x.value) + '" aria-pressed="' + (x === chosen) + '"'
            + (x.allowed ? '' : ' disabled title="' + e(x.reason) + '"') + '><strong>' + e(ALL[x.value].label) + '</strong><small>' + e(t(ALL[x.value].note)) + '</small></button>';
        }).join('') + '</div>' : '')
          + '<p class="st-turn"><strong>' + e(ALL[info.runtime].label) + '</strong><span aria-hidden="true">→</span><strong>' + e(ALL[chosen.value].label) + '</strong>'
          + (!chosen.versions.length ? (chosen.value === 'dotnet' ? '<small class="muted">' + e(t('Sürümü projeniz belirler')) + '</small>' : '') : '<select data-st-version aria-label="' + e(t('{tur} sürümü', { tur: TYPES[chosen.value].label })) + '">' + chosen.versions.map(function (v) {
            return '<option value="' + e(v) + '"' + (v === version ? ' selected' : '') + '>' + e(v) + '</option>';
          }).join('') + '</select>') + '</p><div class="st-changes">' + changes(info, chosen) + '</div>';
      }
      function wire(host) {
        host.querySelectorAll('[data-type]').forEach(function (b) {
          b.onclick = function () {
            chosen = types.filter(function (x) { return x.value === b.dataset.type; })[0];
            version = chosen.default || chosen.versions[0] || '';
            host.querySelector('.modal-body').innerHTML = body();
            wire(host);
          };
        });
        var select = host.querySelector('[data-st-version]');
        if (select) select.onchange = function () { version = select.value; };
      }
      uiOpenModal({
        eyebrow: info.hostname, title: t('Site türünü değiştir'), body: body(),
        footer: closed ? close.replace(e(t('Vazgeç')), e(t('Kapat'))) : close + '<button type="button" class="primary" data-modal-action="go">' + e(t('Türü değiştir')) + '</button>',
        onAction: function (action, host, button) {
          if (action !== 'go') { uiCloseModal(); return; }
          host.querySelectorAll('.modal button,.modal select').forEach(function (x) { x.disabled = true; });
          button.textContent = t('Değiştiriliyor…');
          button.setAttribute('aria-busy', 'true');
          api(path, 'POST', Object.assign({ runtime: chosen.value }, version ? { version: version } : {})).then(function () {
            tell(t('{host} artık {tur} sitesi.', { host: info.hostname, tur: ALL[chosen.value].label + (version ? ' ' + version : '') }));
          }).catch(function (error) { tell(error.message, true); }).then(function () {
            if (button.isConnected) uiCloseModal();
            return refresh(id);
          });
        }
      });
      var host = document.querySelector('#modal-root');
      if (host) wire(host);
    }).catch(function (error) { tell(error.message, true); });
  }
  function refresh(id) {
    domLoaded = false; subDomainsFor = null;
    if (tab === 'domains' && domDetail === id) return uiOpenDomain(id);
    if (tab === 'subscriptions' && subDetail) { subRowTab[id] = 'dash'; return uiLoadSubDetail(subDetail); }
  }
  /* Docker kartının düğmeleri; pencereler docker-apps.js'te. */
  function wireDocker(root) {
    root.querySelectorAll('[data-st-docker]').forEach(function (b) {
      b.onclick = function () {
        var x = b.dataset, domain = { id: x.stDomain, subscription_id: x.stSub, hostname: x.stHost }, done = function () { refresh(domain.id); };
        if (x.stDocker === 'manage') KatmanDockerApps.open(x.stSub, x.stApp, null, done, x.stName);
        else KatmanDockerApps[x.stDocker === 'bind' ? 'bindOn' : 'installOn'](domain, done);
      };
    });
  }
  function wireChange(root) {
    root.querySelectorAll('[data-st-change]').forEach(function (b) {
      b.onclick = function () { b.disabled = true; openChange(b.dataset.stChange).then(function () { b.disabled = false; }); };
    });
  }

  /* Live state of the application cards that are on the page. */
  function mountAll(root) {
    wireChange(root || document);
    wireDocker(root || document);
    (root || document).querySelectorAll('[data-st-install]').forEach(function (box) {
      if (box.dataset.stLive) return;
      box.dataset.stLive = '1';
      KatmanPhpApps.mount(box, box.dataset.stInstall);
    });
    (root || document).querySelectorAll('[data-st-layout="node"],[data-st-layout="python"],[data-st-layout="dotnet"]').forEach(function (first) {
      if (first.dataset.stLive) return;
      var host = first, d = { id: first.dataset.stCard }, now = first.dataset.stLayout,
        base = '/domains/' + encodeURIComponent(d.id) + '/' + now, live = null, timer = null;
      function paint(busy) {
        if (!host.isConnected) return false;
        var box = document.createElement('div');
        box.innerHTML = appCard(d, now, live, busy);
        var next = box.firstChild;
        next.dataset.stLive = '1';
        next.querySelectorAll('[data-st-verb]').forEach(function (b) { b.onclick = function () { act(b.dataset.stVerb); }; });
        wireChange(next);
        var open = next.querySelector('[data-sub-tool]');
        var old = host.querySelector('[data-sub-tool]');
        host.replaceWith(next);
        if (open && old && old.onclick) open.onclick = old.onclick;
        host = next;
        return true;
      }
      function read() {
        clearTimeout(timer);
        if (!host.isConnected) return Promise.resolve();
        return api(base + '?full=false').then(function (data) { live = data; }).catch(function (error) {
          live = live || { state: '', settings: { port: '—' }, message: error.message };
        }).then(function () { if (paint()) timer = setTimeout(read, live && live.state === 'starting' ? 3000 : 20000); });
      }
      function act(verb) {
        clearTimeout(timer);
        paint(true);
        api(base + '/' + verb, 'POST').catch(function (error) { tell(error.message, true); }).then(read);
      }
      first.dataset.stLive = '1';
      read();
    });
  }

  window.KatmanSiteType = { TYPES: TYPES, ONLY: ONLY, layout: layout, has: has, slot: slot, mount: mount, payload: payload, problem: problem, label: label,
    card: card, mountAll: mountAll, SWITCHABLE: SWITCHABLE, changes: changes, openChange: openChange };
})();
