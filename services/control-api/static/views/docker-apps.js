/* Katman · Abonelik › Docker sekmesi (docs/docker-apps.md, docker_apps_api.py).
 *
 * aaPanel'deki Docker bölümünün aboneliğe ait hâli: genel bakış, konteynerler,
 * mağaza, Docker Hub araması, imajlar, Compose, ağ, birimler ve depolar. Ortak
 * parçalar docker-ui.js'te. Formda ortam değişkeni değerleri sunucudan
 * geri gelmez; Compose dosyası yazıldığı gibi saklanır ve düzenlemede geri gelir.
 */
(function () {
  'use strict';

  var D = window.KatmanDocker, Plan = window.KatmanDockerPlan, Board = window.KatmanDockerBoard, request = D.request, splitWords = D.splitWords, joinWords = D.joinWords, randomSecret = D.randomSecret;
  var TABS = [['overview', N_('Genel Bakış')], ['containers', N_('Konteyner')], ['store', N_('Tek Tıkla Kurulum')], ['hub', N_('Bulut İmajı')], ['images', N_('Yerel İmaj')], ['compose', 'Compose'], ['network', N_('Ağ')], ['volumes', N_('Birimler')], ['registries', N_('Depo')]];
  var lastTab = {};

  function appPath(app, tail) { return '/docker-apps/' + encodeURIComponent(app.id) + (tail || ''); }
  function busy(app) { return app.state === 'deploying' || app.state === 'removing'; }
  function running(app) { var s = (app.live || {}).status; return s === 'running' || s === 'restarting'; }

  function status(app) {
    var live = app.live || {};
    if (app.state === 'deploying') return [t('Kuruluyor…'), 'warn'];
    if (app.state === 'removing') return [t('Siliniyor…'), 'warn'];
    if (live.status === 'restarting') return [t('Yeniden başlıyor'), 'bad'];
    if (live.status === 'running') return live.health === 'unhealthy' ? [t('Sağlıksız'), 'bad'] : [t('Çalışıyor'), ''];
    if (app.state === 'failed') return [t('Kurulamadı'), 'bad'];
    if (!app.live) return [t('Durum alınamadı'), 'muted'];
    if (app.desired === 'running' && live.exit_code) return [t('Kapandı (kod {n})', { n: live.exit_code }), 'bad'];
    return [t('Durdu'), 'muted'];
  }

  /* ------------------------------------------------ form */
  function envRow(item, kept) {
    return '<div class="dka-row" data-env-row' + (kept ? ' data-kept' : '') + '><input name="ek" maxlength="128" spellcheck="false" placeholder="' + esc(t('AD')) + '" aria-label="' + esc(t('Değişken adı')) + '" value="' + esc(item.key || '') + '"' + (kept ? ' readonly' : '') + '>' +
      '<input name="ev" maxlength="8192" spellcheck="false" autocomplete="off" aria-label="' + esc(t('Değer')) + '" placeholder="' + esc(kept ? t('kayıtlı · değiştirmek için yazın') : t('değer')) + '" value="' + esc(item.value || '') + '">' +
      '<button type="button" class="icon-btn" data-row-del aria-label="' + esc(t('Kaldır')) + '">' + icon('close') + '</button></div>';
  }
  function portRow(item, canPublic) {
    var named = item.fixed ? item.outer || item.host : item.wanted;
    return '<div class="dka-row dka-port" data-port-row><label>' + esc(t('Sunucu portu')) + '<input type="number" name="ph" min="1024" max="65535" placeholder="' + esc(t('kapalı')) + '" value="' + esc(String(named || '')) + '"></label>' +
      '<label>' + esc(t('Konteyner portu')) + '<input type="number" name="pc" min="1" max="65535" value="' + esc(String(item.container || '')) + '"></label>' +
      uiSelect('pp', [['tcp', 'TCP'], ['udp', 'UDP']], item.proto || 'tcp', 'aria-label="' + esc(t('Protokol')) + '"') +
      (canPublic ? '<label class="check-field"><input type="checkbox" name="pu"' + (item.public ? ' checked' : '') + '> ' + esc(t('İnternete aç')) + '</label>' : '<span></span>') +
      '<button type="button" class="icon-btn" data-row-del aria-label="' + esc(t('Kaldır')) + '">' + icon('close') + '</button></div>';
  }
  /* Kayıtlı bağ: seçeneği olmayan eski kayıtta kullanıcının klasörü sayılır. */
  function mountRows(v) {
    return (v.volumes || []).map(function (path) {
      var rel = (v.folders || {})[path] || '', opt = (v.mount_opts || {})[path] || {};
      return { source: rel, target: path, ro: Boolean(opt.ro), bind: rel ? opt.bind !== false : false };
    });
  }
  function mountRow(m, canPick) {
    return '<div data-mount-row data-bind="' + (m.bind === false ? '' : '1') + '"><div class="dka-row dka-mount"><label>' + esc(t('Depolama’daki klasör')) + '<input name="ms" maxlength="200" spellcheck="false" placeholder="' + esc(t('boş = panel açar')) + '" value="' + esc(m.source || '') + '"></label>' +
      (canPick ? '<button type="button" class="quiet" data-pick>' + esc(t('Klasör seç')) + '</button>' : '<span></span>') +
      '<label>' + esc(t('Konteynerdeki yol')) + '<input name="mt" maxlength="200" spellcheck="false" placeholder="/data" value="' + esc(m.target || '') + '"></label>' +
      '<label class="check-field"><input type="checkbox" name="mr"' + (m.ro ? ' checked' : '') + '> ' + esc(t('Salt okunur')) + '</label>' +
      '<button type="button" class="icon-btn" data-row-del aria-label="' + esc(t('Kaldır')) + '">' + icon('close') + '</button></div><div class="dkp-pick" hidden></div></div>';
  }
  function phpSites(data) { return data.domains.filter(function (d) { return /^(php|node)/.test(d.runtime || ''); }); }
  /* Dosyaların hangi sitenin Depolama alanında duracağı. */
  function siteField(data, value) {
    var homes = phpSites(data);
    if (!homes.length) return '';
    var main = value || (homes.filter(function (d) { return d.kind === 'primary'; })[0] || homes[0]).id;
    return uiField(t('Dosyaların duracağı site'), uiSelect('files_domain', homes.map(function (d) { return [d.id, d.hostname]; }), main), t('Klasörler bu sitenin Depolama alanında açılır.'));
  }

  function openForm(data, preset, app, done) {
    var v = app || preset || {};
    var env = app ? app.env_keys.map(function (k) { return { key: k }; }) : (v.env || []).map(function (e) {
      return { key: e.key, value: e.secret ? randomSecret() : e.value };
    });
    var extra = (v.ports || []).filter(function (p) { return !(p.container === v.web_port && p.proto === 'tcp' && !p.public && !p.fixed && !p.wanted); });
    var picks = phpSites(data).length > 0;
    var secrets = !app && (v.env || []).some(function (e) { return e.secret; });
    var left = data.limits.ram_mb === null ? '' : t('Havuzda kalan: {n} MB', { n: Math.max(0, data.limits.ram_mb - data.limits.ram_used_mb + (app ? app.memory_mb : 0)) });
    var body = (app ? '' : modes('form')) + '<form data-modal-form class="dka-form">' +
      (v.skipped && v.skipped.length ? '<div class="notice"><p>' + esc(t('Aktarılmayan seçenekler: {liste}', { liste: v.skipped.join(', ') })) + '</p></div>' : '') +
      '<div class="wizard-grid">' +
      uiField(t('Uygulama adı'), '<input name="name" maxlength="32" required spellcheck="false" value="' + esc(v.name || '') + '"' + (app ? ' readonly' : '') + '>', t('Diğer uygulamalar ona bu adla ulaşır.')) +
      uiField(t('İmaj'), '<input name="image" maxlength="255" required spellcheck="false" placeholder="redis:7" value="' + esc(v.image || '') + '">', t('Docker Hub ya da ghcr.io gibi herkese açık bir kayıt defteri.')) +
      '<div>' + D.domainField(data.domains, v.domain_id || !app && data.domain_id || '', t('Dışarıya açma')) + '</div>' +
      uiField(t('Web portu'), '<input type="number" name="web_port" min="1" max="65535" value="' + esc(String(v.web_port || '')) + '">', t('Uygulamanın konteyner içinde dinlediği port.')) +
      uiField(t('RAM sınırı (MB)'), '<input type="number" name="memory_mb" min="64" max="16384" value="' + esc(String(v.memory_mb || '')) + '">', t('Boş = planın havuzunu paylaşır.') + ' ' + left) +
      uiField(t('CPU sınırı (çekirdek)'), '<input type="number" name="cpu" min="0.1" max="8" step="0.1" value="' + esc(v.cpu_millis ? String(v.cpu_millis / 1000) : '') + '">', t('Boş = kendi sınırı yok.')) +
      siteField(data, app ? app.files_domain_id : '') +
      '</div><fieldset class="dka-set"><legend>' + esc(t('Ortam değişkenleri')) + KatmanHelp.button('docker.env') + '</legend>' +
      (secrets ? '<p class="muted">' + esc(t('Parolalar rastgele üretildi. Şimdi not alın; kurulumdan sonra gösterilmez.')) + '</p>' : '') +
      '<div data-env>' + env.map(function (e) { return envRow(e, Boolean(app)); }).join('') + '</div>' +
      '<button type="button" class="quiet" data-env-add>' + icon('plus') + ' ' + esc(t('Değişken ekle')) + '</button> <button type="button" class="quiet" data-env-paste>' + esc(t('.env yapıştır')) + '</button>' +
      '<div data-env-bulk hidden><textarea rows="4" spellcheck="false" aria-label="' + esc(t('.env içeriği')) + '" placeholder="AD=değer"></textarea><button type="button" class="quiet" data-env-apply>' + esc(t('Listeye aktar')) + '</button></div></fieldset>' +
      '<fieldset class="dka-set"><legend>' + esc(t('Kalıcı klasörler')) + KatmanHelp.button('docker.volumes') + '</legend><div data-mounts>' + mountRows(v).concat(v.mounts || []).map(function (m) { return mountRow(m, picks); }).join('') + '</div>' +
      '<button type="button" class="quiet" data-mount-add>' + icon('plus') + ' ' + esc(t('Klasör ekle')) + '</button></fieldset>' +
      '<fieldset class="dka-set"><legend>' + esc(t('Portlar')) + KatmanHelp.button('docker.extraports') + '</legend><div data-ports>' + extra.map(function (p) { return portRow(p, data.can_public); }).join('') + '</div>' +
      '<button type="button" class="quiet" data-port-add>' + icon('plus') + ' ' + esc(t('Port ekle')) + '</button>' + Plan.ports(data) +
      '<p class="muted">' + esc(data.can_public ? t('Alan adı bağlayacaksanız gerekmez. Sunucu portu boşsa uygulamaya yalnız siteleriniz ve alan adı ulaşır.') : t('Portu internete açmaya planınız izin vermiyor; alan adı bağlayabilirsiniz. Siteleriniz buradaki portlara içeriden ulaşır.')) + '</p></fieldset>' +
      '<details class="dka-more"' + ((v.command || []).length || (v.entrypoint || []).length || (v.restart_policy && v.restart_policy !== 'unless-stopped') ? ' open' : '') + '><summary>' + esc(t('Gelişmiş')) + '</summary>' +
      '<div class="wizard-grid">' + uiField(t('Komut (boş = imajın kendi komutu)'), '<input name="command" spellcheck="false" value="' + esc(joinWords(v.command)) + '">') +
      uiField(t('Başlangıç programı (entrypoint)'), '<input name="entrypoint" spellcheck="false" value="' + esc(joinWords(v.entrypoint)) + '">') +
      uiField(t('Kapanırsa'), uiSelect('restart_policy', [['unless-stopped', t('Her zaman yeniden başlat')], ['on-failure', t('Yalnız hata verirse (5 deneme)')], ['no', t('Yeniden başlatma')]], v.restart_policy || 'unless-stopped')) + '</div>' +
      '</details><div data-plan-box></div>' +
      '</form><p class="form-error" role="alert" hidden></p>';
    uiOpenModal({
      eyebrow: t('DOCKER UYGULAMASI'), title: app ? t('{ad} ayarları', { ad: app.name }) : t('Konteyner oluştur'), size: 'wide', body: body,
      footer: '<button type="button" class="quiet" data-modal-action="cancel">' + esc(t('Vazgeç')) + '</button><button type="button" class="primary" data-modal-action="save">' + esc(app ? t('Kaydet ve yeniden kur') : t('Kur')) + '</button>',
      onSubmit: function (form, host) { save(host, host.querySelector('[data-modal-action="save"]')); },
      onAction: function (action, host, btn) { if (action === 'save') save(host, btn); else uiCloseModal(); }
    });
    var root = document.querySelector('#modal-root'), formEl = root.querySelector('[data-modal-form]'), plan = null;
    if (!app) bindModes(root, data, done);
    function bindRows() {
      root.querySelectorAll('[data-row-del]').forEach(function (b) { b.onclick = function () { (b.closest('[data-mount-row]') || b.parentNode).remove(); if (plan) plan.touch(); }; });
      root.querySelectorAll('[data-pick]').forEach(function (b) {
        b.onclick = function () {
          var row = b.closest('[data-mount-row]');
          Plan.pick(row.querySelector('.dkp-pick'), formEl.files_domain.value, function (path) { row.querySelector('[name="ms"]').value = path; row.dataset.bind = '1'; plan.touch(); });
        };
      });
    }
    function add(sel, html) {
      root.querySelector(sel).insertAdjacentHTML('beforeend', html);
      bindRows();
      root.querySelector(sel).lastElementChild.querySelector('input').focus();
    }
    bindRows();
    root.querySelector('[data-env-add]').onclick = function () { add('[data-env]', envRow({}, false)); };
    root.querySelector('[data-port-add]').onclick = function () { add('[data-ports]', portRow({}, data.can_public)); };
    /* Boş port kutusuna yazar; kutu yoksa web portuyla yeni satır açar. */
    Plan.bindPorts(root, function (n) {
      var box = Array.prototype.filter.call(root.querySelectorAll('[data-port-row] [name="ph"]'), function (x) { return !x.value; })[0];
      if (box) box.value = n; else add('[data-ports]', portRow({ wanted: n, container: root.querySelector('[data-port-row]') ? '' : formEl.web_port.value }, data.can_public));
      plan.touch();
    });
    root.querySelector('[data-mount-add]').onclick = function () { add('[data-mounts]', mountRow({}, picks)); };
    var bulk = root.querySelector('[data-env-bulk]');
    root.querySelector('[data-env-paste]').onclick = function () { bulk.hidden = !bulk.hidden; if (!bulk.hidden) bulk.querySelector('textarea').focus(); };
    root.querySelector('[data-env-apply]').onclick = function () {
      D.envLines(bulk.querySelector('textarea').value).forEach(function (item) {
        var row = Array.prototype.filter.call(root.querySelectorAll('[data-env-row]'), function (r) { return r.querySelector('[name="ek"]').value === item.key; })[0];
        if (row) row.querySelector('[name="ev"]').value = item.value;
        else root.querySelector('[data-env]').insertAdjacentHTML('beforeend', envRow(item, false));
      });
      bulk.querySelector('textarea').value = ''; bulk.hidden = true; bindRows();
    };
    /* n8n gibi uygulamalar dış adreslerini ortam değişkeninden okur. */
    var domainKey = !app && (v.env || []).filter(function (e) { return e.domain; })[0];
    D.bindDomain(formEl, data.domains, function (host) {
      formEl.web_port.required = Boolean(host);
      if (domainKey) root.querySelectorAll('[data-env-row]').forEach(function (r) {
        if (r.querySelector('[name="ek"]').value === domainKey.key) r.querySelector('[name="ev"]').value = host ? 'https://' + host + '/' : '';
      });
    });
    /* Bilinen bir imaj elle yazılırsa portu ve veri klasörü boş kalmasın. */
    var asked = '';
    formEl.image.onchange = function () {
      var name = formEl.image.value.trim(), x = D.known(data.templates, name);
      if (app || !name || name === asked) return;
      asked = name;
      if (x) return fill({ volumes: x.volumes, ports: x.ports, web_port: x.web_port });
      request('/subscriptions/' + encodeURIComponent(data.subscription) + '/docker/image?image=' + encodeURIComponent(name)).then(function (d) {
        if (formEl.isConnected && formEl.image.value.trim() === name) fill({ volumes: d.volumes, ports: [], web_port: (d.ports.filter(function (p) { return p.proto === 'tcp' && !D.dbPorts[p.container]; })[0] || {}).container });
      }).catch(function () { /* yalnız kolaylık; asıl hata kurulumda söylenir */ });
    };
    function fill(x) {
      if (!formEl.web_port.value && x.web_port) formEl.web_port.value = x.web_port;
      if (!formEl.querySelector('[data-mount-row]')) x.volumes.forEach(function (path) { root.querySelector('[data-mounts]').insertAdjacentHTML('beforeend', mountRow({ target: path, bind: false }, picks)); });
      if (!formEl.querySelector('[data-port-row]')) x.ports.forEach(function (p) { root.querySelector('[data-ports]').insertAdjacentHTML('beforeend', portRow(p, data.can_public)); });
      bindRows(); plan.touch();
    }
    formEl.addEventListener('input', function (e) {
      var row = e.target.name === 'ms' && e.target.closest('[data-mount-row]');
      if (row) row.dataset.bind = '1';
      // Sunucu portu yazan kişi onu dışarıdan açmak ister; işareti kaldırırsa yalnız içeride kalır.
      if (e.target.name === 'ph' && e.target.value.length === 1) { var pub = e.target.closest('[data-port-row]').querySelector('[name="pu"]'); if (pub) pub.checked = true; }
      plan.touch();
    });
    formEl.addEventListener('change', function () { plan.touch(); });
    plan = Plan.watch(root.querySelector('[data-plan-box]'), {
      subscription: data.subscription, ip: data.server_ip, hint: t('Adı ve imajı yazınca kurulumda ne olacağını burada görürsünüz.'),
      body: function () { var p = read(formEl); return p.name && p.image ? { app_id: app ? app.id : null, app: p } : null; },
      usePort: function (service, container, proto, from, to) {
        return Array.prototype.some.call(formEl.querySelectorAll('[data-port-row]'), function (r) {
          if (Number(r.querySelector('[name="pc"]').value) !== container || r.querySelector('[name="pp"]').value !== proto) return false;
          r.querySelector('[name="ph"]').value = to; return true;
        });
      }
    });
    if (!app) formEl.image.onchange();

    function read(form) {
      var f = function (n) { return form.querySelector('[name="' + n + '"]').value.trim(); };
      var out = { name: f('name'), image: f('image'), command: splitWords(f('command')), entrypoint: splitWords(f('entrypoint')), env: [], ports: [], volumes: [], folders: {}, mount_opts: {},
        memory_mb: Number(f('memory_mb')) || null, cpu_millis: Math.round(Number(f('cpu')) * 1000) || null,
        restart_policy: f('restart_policy'), domain_id: null, web_port: Number(f('web_port')) || null, template: app ? app.template : (v.key || null) };
      if (form.files_domain && !(app && form.files_domain.value === app.files_domain_id)) out.files_domain = form.files_domain.value;
      form.querySelectorAll('[data-env-row]').forEach(function (r) {
        var key = r.querySelector('[name="ek"]').value.trim(), value = r.querySelector('[name="ev"]').value;
        if (key) out.env.push({ key: key, value: r.hasAttribute('data-kept') && value === '' ? null : value });
      });
      form.querySelectorAll('[data-port-row]').forEach(function (r) {
        var port = Number(r.querySelector('[name="pc"]').value), pub = r.querySelector('[name="pu"]'), host = Number(r.querySelector('[name="ph"]').value);
        if (port || host) out.ports.push({ container: port || host, proto: r.querySelector('[name="pp"]').value, public: Boolean(pub && pub.checked), host: host || null });
      });
      form.querySelectorAll('[data-mount-row]').forEach(function (r) {
        var path = r.querySelector('[name="mt"]').value.trim(), source = r.querySelector('[name="ms"]').value.trim(), ro = r.querySelector('[name="mr"]').checked;
        path = path.length > 1 ? path.replace(/\/$/, '') : path;
        if (!path) return;
        out.volumes.push(path);
        if (source) { out.folders[path] = source; out.mount_opts[path] = { ro: ro, bind: r.dataset.bind === '1' }; }
        else if (ro) out.mount_opts[path] = { ro: true, bind: false };
      });
      return out;
    }

    function save(host, btn) {
      var form = host.querySelector('[data-modal-form]');
      if (!form.reportValidity()) return;
      if (plan.blocked) return uiFormError(host, t('Kırmızı ✕ işaretli satırı düzeltin; kurulum başlamadı.'));
      var payload = read(form), ports = payload.ports;
      btn.disabled = true;
      D.confirmPorts(ports).then(function (ok) {
        if (!ok) { btn.disabled = false; return null; }
        return D.resolveDomain(form, data.domains, data.subscription).then(function (id) {
          payload.domain_id = id;
          return Plan.send(app ? appPath(app) : '/subscriptions/' + encodeURIComponent(data.subscription) + '/docker', app ? 'PUT' : 'POST', payload);
        }).then(function () { uiCloseModal(); tell(t('Kurulum başladı; bitince adresi “Yönet › Erişim” ekranında görürsünüz.')); done(); });
      })
        .catch(function (e) { uiFormError(host, e.message); btn.disabled = false; });
    }
  }

  /* aaPanel gibi: elle, komutla ya da Compose ile oluşturma. */
  function modes(active) {
    return '<div class="sub-row-tabs dk-modes" role="tablist">' + [['form', t('Elle oluştur')], ['run', t('Komutla oluştur')], ['compose', 'Compose']].map(function (m) {
      return '<button type="button" role="tab" data-mode="' + m[0] + '" aria-selected="' + (m[0] === active) + '" class="' + (m[0] === active ? 'active' : '') + '">' + esc(m[1]) + '</button>';
    }).join('') + '</div>';
  }
  function bindModes(root, data, done) {
    root.querySelector('.dk-modes').onclick = function (e) {
      var b = e.target.closest('[data-mode]');
      if (b) ({ form: function () { openForm(data, {}, null, done); }, run: function () { openRun(data, done); }, compose: function () { openCompose(data, null, done); } })[b.dataset.mode]();
    };
  }

  function openRun(data, done) {
    uiOpenModal({
      eyebrow: t('DOCKER UYGULAMASI'), title: t('Konteyner oluştur'), size: 'wide',
      body: modes('run') + '<form data-modal-form class="dka-run">' + uiField(t('“docker run” komutu'), '<textarea name="run" rows="6" spellcheck="false" placeholder="docker run -d -p 8080:80 -e AD=değer nginx:alpine"></textarea>', t('Komut çalıştırılmaz; forma aktarılır, siz denetleyip kurarsınız.')) + '</form><p class="form-error" role="alert" hidden></p>',
      footer: '<button type="button" class="quiet" data-modal-action="cancel">' + esc(t('Vazgeç')) + '</button><button type="button" class="primary" data-modal-action="next">' + esc(t('Forma aktar')) + '</button>',
      onAction: function (action, host) { if (action === 'next') next(host); else uiCloseModal(); }, onSubmit: function (form, host) { next(host); }
    });
    bindModes(document.querySelector('#modal-root'), data, done);
    function next(host) {
      var parsed = D.parseRun(host.querySelector('[name="run"]').value);
      if (!parsed) uiFormError(host, t('Komut anlaşılamadı. “docker run … imaj” biçiminde olmalı.'));
      else {
        parsed.volumes = [];
        parsed.ports = parsed.publish.map(function (p) { return { container: p.container, proto: p.proto, public: p.public && data.can_public, wanted: p.named ? p.host : null }; });
        parsed.mounts = parsed.mounts.map(function (m) { var path = /^[./~]/.test(m.source); return { source: m.source && !path ? './' + m.source : m.source, target: m.target, ro: m.readonly, bind: path }; });
        openForm(data, parsed, null, done);
      }
    }
  }

  /* preset: {name, yaml, template?} yeni proje; name + edit: kayıtlı proje. */
  /* Projenin alanları; v: {edit, name, yaml, env, as_written, files_domain, template}. */
  function composeFields(data, v) {
    var tpl = v.template, place = '<div class="wizard-grid">' + uiField(t('Proje adı'), '<input name="name" maxlength="32" required spellcheck="false" value="' + esc(v.name || '') + '">', v.edit ? t('Yalnız ad değişir; konteynerler, portlar ve dosyalar yerinde kalır.') : '') +
      siteField(data, v.files_domain) + (tpl ? '<div>' + D.domainField(data.domains, data.domain_id || '', t('Dışarıya açma')) + '</div>' : '') + '</div>';
    return (v.edit ? '' : place) +
      D.yamlFields(v.yaml, v.env, v.edit ? (v.as_written ? t('Dosya yazdığınız gibi saklanır.') : t('Değeri boş görünen ortam değişkenleri kayıtlıdır; boş bırakırsanız korunur.')) : t('Her servis ayrı bir uygulama olur ve plan sınırlarına sayılır. Servisler birbirine adıyla ulaşır.')) +
      (v.edit ? '<details class="dka-more"><summary>' + esc(t('Proje adı ve dosyaların yeri')) + '</summary>' + place + '</details>' : '') + Plan.ports(data, true) + '<div data-plan-box></div>';
  }
  /* Alanları çalıştırır; save(düğme) kaydeder. fail(mesaj), done(yeni ad). */
  function composeBind(formEl, data, v, fail, done, folder) {
    var tpl = v.template;
    window.KatmanDockerBoard.editors(formEl);
    if (tpl) D.bindDomain(formEl, data.domains);
    function read() { return { previous: v.edit ? v.name : null, name: formEl.name.value.trim(), yaml: formEl.yaml.value, env: formEl.env.value, files_domain: formEl.files_domain && formEl.files_domain.value !== v.files_domain ? formEl.files_domain.value : null }; }
    var plan = Plan.watch(formEl.querySelector('[data-plan-box]'), {
      subscription: data.subscription, ip: data.server_ip, folder: folder, hint: t('Proje adını ve dosyayı yazınca her satırın ne yapacağını burada görürsünüz.'),
      body: function () { var c = read(); return c.name && c.yaml.trim() ? { compose: c } : null; },
      usePort: function (service, container, proto, from, to) {
        var text = formEl.yaml.value, next = text.replace(new RegExp('(^|[^0-9])' + from + '(?=:' + container + '(?![0-9]))'), '$1' + to);
        if (next === text) next = text.replace(new RegExp('(published:\\s*["\']?)' + from + '(?![0-9])'), '$1' + to);
        if (next === text) return false;
        formEl.yaml.value = next; formEl.yaml.dispatchEvent(new Event('input', { bubbles: true })); return true;
      }
    });
    Plan.bindPorts(formEl, function (n) {
      var text = (data.can_public ? '' : '127.0.0.1:') + n + ':80';
      navigator.clipboard.writeText(text).then(function () { tell(t('{metin} kopyalandı; dosyada ports satırına yapıştırın. 80 yerine konteynerin portunu yazın.', { metin: text })); }).catch(function () { tell(t('Kopyalanamadı.'), true); });
    });
    formEl.addEventListener('input', plan.touch);
    formEl.addEventListener('change', plan.touch);
    return function save(btn) {
      if (!formEl.reportValidity()) return;
      if (plan.blocked) return fail(t('Kırmızı ✕ işaretli satırı düzeltin; kurulum başlamadı.'));
      btn.disabled = true;
      (tpl ? D.resolveDomain(formEl, data.domains, data.subscription) : Promise.resolve(null)).then(function (id) {
        var body = Object.assign(read(), { domain_id: id, domain_service: id ? tpl.web : null });
        return Plan.send('/subscriptions/' + encodeURIComponent(data.subscription) + '/docker/compose', 'POST', body).then(function (d) {
          btn.disabled = false; done(body.name);
          tell(d.changed ? t('Kurulum başladı; {n} uygulama hazırlanıyor.', { n: d.changed }) : body.previous && body.previous !== body.name ? t('Projenin adı değişti.') : t('Değişiklik yok.'));
          if (d.warnings.length) uiAlert({ title: N_('Bazı ayarlar uygulanmadı'), body: d.warnings.join('\n') });
          if (d.orphans.length) uiConfirm({ title: N_('Dosyadan çıkarılan servisler'), body: t('{liste} artık dosyada yok. Bu uygulamalar silinsin mi? Depolama alanındaki dosyaları kalır.', { liste: d.orphans.map(function (o) { return o.name; }).join(', ') }), confirmLabel: N_('Sil'), danger: true })
            .then(function (ok) { if (ok) each(d.orphans, function (o) { return request(appPath(o, '?confirm=' + encodeURIComponent(o.name)), 'DELETE'); }).then(function () { done(body.name); }); });
        });
      }).catch(function (e) { fail(e.message); btn.disabled = false; });
    };
  }
  function openCompose(data, preset, done) {
    var v = preset || {}, tpl = v.template, save;
    uiOpenModal({
      eyebrow: 'COMPOSE', title: v.edit ? t('{ad} projesi', { ad: v.name }) : tpl ? t('{ad} kur', { ad: tpl.name }) : t('Konteyner oluştur'), size: 'wide',
      body: (v.edit || tpl ? '' : modes('compose')) + (tpl ? '<div class="notice"><p>' + esc(t('Parolalar rastgele üretildi. Şimdi not alın; kurulumdan sonra gösterilmez.')) + '</p></div>' : '') +
        '<form data-modal-form>' + composeFields(data, v) + '</form><p class="form-error" role="alert" hidden></p>',
      footer: '<button type="button" class="quiet" data-modal-action="cancel">' + esc(t('Vazgeç')) + '</button><button type="button" class="primary" data-modal-action="save">' + esc(v.edit ? t('Kaydet ve uygula') : t('Kur')) + '</button>',
      onAction: function (action, host, btn) { if (action === 'save') save(btn); else uiCloseModal(); },
      onSubmit: function (form, host) { save(host.querySelector('[data-modal-action="save"]')); }
    });
    var root = document.querySelector('#modal-root');
    if (!v.edit && !tpl) bindModes(root, data, done);
    save = composeBind(root.querySelector('[data-modal-form]'), data, v, function (message) { uiFormError(root, message); }, function (name) { uiCloseModal(); done(name); });
  }

  /* Sırayla çalıştırır; hataları toplayıp tek bildirimde gösterir. */
  function each(list, fn) {
    var errors = [];
    return list.reduce(function (p, x) { return p.then(function () { return fn(x); }).catch(function (e) { errors.push(x.name + ': ' + e.message); }); }, Promise.resolve())
      .then(function () { if (errors.length) tell(errors.join(' · '), true); return errors.length === 0; });
  }

  function failed(pane) { return function (e) { if (pane.isConnected) pane.innerHTML = '<div class="notice danger"><p>' + esc(e.message) + '</p></div>'; }; }
  function submit(form, send) {
    form.onsubmit = function (e) {
      e.preventDefault();
      var btn = form.querySelector('[type="submit"]'); btn.disabled = true;
      send().catch(function (x) { tell(x.message, true); }).then(function () { btn.disabled = false; });
    };
  }

  /* Silme onayı; dosyalar kullanıcı istemedikçe sitenin Depolama alanında kalır. */
  function erase(apps, word) {
    return new Promise(function (done) {
      var kept = apps.some(function (a) { return a.files_hostname; }), lost = apps.filter(function (a) { return !a.files_hostname && (a.volumes.length || ((a.image_info || {}).auto_volumes || []).length); });
      uiOpenModal({
        eyebrow: 'DOCKER', title: apps.length > 1 ? t('Uygulamalar silinsin mi?') : t('Uygulama silinsin mi?'),
        body: '<form data-modal-form><p>' + esc(t('Silinecek: {liste}', { liste: apps.map(function (a) { return a.name; }).join(', ') })) + '</p>' +
          (kept ? '<label class="check-field"><input type="checkbox" name="files"> ' + esc(t('Depolama › docker içindeki dosyalarını da sil (geri alınamaz)')) + '</label><p class="muted">' + esc(t('İşaretlemezseniz dosyalar kalır ve kotadan sayılmaya devam eder. Aynı adla yeniden kurarsanız uygulama onları kullanır.')) + '</p>' : '') +
          (lost.length ? '<div class="notice danger"><p>' + esc(t('{liste}: dosyaları panelin kapalı alanındadır ve uygulamayla birlikte silinir.', { liste: lost.map(function (a) { return a.name; }).join(', ') })) + '</p></div>' : '') +
          uiField(t('Onaylamak için “{kelime}” yazın', { kelime: word }), '<input name="word" required autocomplete="off" spellcheck="false">') + '</form><p class="form-error" role="alert" hidden></p>',
        footer: '<button type="button" class="quiet" data-modal-action="cancel">' + esc(t('Vazgeç')) + '</button><button type="button" class="danger" data-modal-action="go">' + esc(t('Sil')) + '</button>',
        onAction: function (action, host) { if (action === 'go') go(host); else { uiCloseModal(); done(null); } },
        onSubmit: function (form, host) { go(host); }
      });
      function go(host) {
        var form = host.querySelector('[data-modal-form]');
        if (form.word.value.trim() !== word) { uiFormError(host, t('Yazdığınız kelime eşleşmiyor.')); return; }
        var files = Boolean(form.files && form.files.checked);
        uiCloseModal(); done({ files: files });
      }
    });
  }

  /* Tek uygulamanın yönetim penceresi. Abonelik sekmesi ve Sunucu › Docker aynı
     pencereyi kullanır; işlemler hep aboneliğin yolundan geçer (plan sınırı, kayıt). */
  function windows(get, load) {
    function address(app) { return app.hostname ? '<a href="https://' + esc(app.hostname) + '/" target="_blank" rel="noopener">' + esc(app.hostname) + '</a>' : '<span class="muted">' + esc(t('Dışarıya kapalı')) + '</span>'; }
    function reach(app) { return { running: running(app) && !busy(app), web_port: app.web_port, listening: (app.live || {}).listening }; }
    function ports(app) { return app.ports.map(function (p) { return p.container + '/' + p.proto + (p.public ? ' → ' + t('internet:{n}', { n: p.outer || p.host }) : ''); }); }

    function manage(app, first) {
      var data = get();
      var live = app.live || {}, info = app.image_info || {}, st = status(app), dash = function (v) { return esc(v || '—'); };
      var sections = [['status', t('Durum'), 'chart', function (pane) {
        pane.innerHTML = (app.detail ? '<pre class="dka-detail">' + esc(app.detail) + '</pre>' : '') + '<div class="dk-state"><div>' + uiPill(st[0], st[1]) + '</div>' + (data.can_edit && !busy(app) ? '<div class="dk-bar">' + (app.live ? (running(app) ? D.button('m-stop', t('Durdur')) + D.button('m-restart', t('Yeniden başlat')) : D.button('m-start', t('Başlat'), 'primary')) : '') + D.button('m-edit', t('Düzenle')) + D.button('m-redeploy', t('İmajı güncelle')) + '</div>' : '') + '</div>' +
          D.facts([[t('Konteyner ID'), '<code>' + dash(live.container_id) + '</code>'], [t('İmaj'), dash(app.image)], [t('Adres'), address(app)], [t('RAM'), esc(D.bytes(live.memory_bytes) + ' / ' + (app.memory_mb ? uiBytes(app.memory_mb) : t('ortak havuz')))], ['CPU', esc((live.cpu_percent === null || live.cpu_percent === undefined ? '—' : '%' + live.cpu_percent) + ' / ' + (app.cpu_millis ? t('{n} çekirdek', { n: app.cpu_millis / 1000 }) : t('sınır yok')))], [t('Oluşturulma'), esc(D.when(app.created_at))], [t('Başlatma zamanı'), esc(D.when(live.started_at))], [t('Yeniden başlama sayısı'), dash(live.restarts === undefined ? '' : String(live.restarts))], [t('Portlar'), D.chips(ports(app))], ['IP', dash(live.ip)], [t('Ortam değişkenleri'), D.chips(app.env_keys)]]);
        pane.onclick = function (e) { var b = e.target.closest('[data-act]'); if (!b) return; var act = b.dataset.act.slice(2); uiCloseModal(); run(act, app); };
      }]];
      sections.push(['access', t('Erişim'), 'link', function (pane) {
        D.access(pane, {
          name: app.name, app: reach(app), hosts: app.hostname ? [{ hostname: app.hostname, domain_id: app.domain_id }] : [], ports: app.ports, ip: data.server_ip, tenant: true, editable: data.can_edit && !busy(app),
          bind: function () { document.querySelector('#modal-root [data-sec="proxy"]').click(); },
          check: function () { return request(appPath(app, '/check')); },
          fix: function (port) { adjust(app, { web_port: port, ports: app.ports.filter(function (p) { return p.container !== app.web_port || p.public || p.fixed; }) }); },
          expose: function (port) { adjust(app, { ports: app.ports.concat([{ container: port, proto: 'tcp', public: false }]) }); }
        });
      }]);
      if (data.can_edit && running(app)) sections.push(['terminal', t('Terminal'), 'terminal', function (pane) { D.terminal(pane, function (script) { return request(appPath(app, '/console/run'), 'POST', { script: script }); }); }]);
      if (app.live) sections.push(['logs', t('Günlük'), 'plan', function (pane) { D.logs(pane, function (q) { return request(appPath(app, '/logs?' + new URLSearchParams(Object.assign({ lines: 1000 }, q)))); }, app.name, true); }]);
      if (app.live) sections.push(['detail', t('Ayrıntılar'), 'info', function (pane) { D.details(pane, function () { return request(appPath(app, '/inspect')); }); }]);
      if (app.files_domain_id && app.live && (app.volumes.length || (info.auto_volumes || []).length)) sections.push(['files', t('Dosyalar'), 'folder', function (pane) {
        pane.innerHTML = '<div class="notice"><p>' + esc(t('Dosyayı değiştirince uygulamanın görmesi için yeniden başlatın. Veritabanı dosyalarına dokunmadan önce uygulamayı durdurun.')) + '</p></div><div data-files></div>';
        var dirs = app.volumes.concat(info.auto_volumes || []), own = Object.keys(app.folders || {});
        window.KatmanFilesView.mount(pane.querySelector('[data-files]'), { domainId: app.files_domain_id, hostname: app.files_hostname, area: 'storage', path: openAt || (dirs.length === own.length ? app.folders[own[0]] : app.data_dir) });
      }]);
      var openAt = '';
      sections.push(['volumes', t('Birimler'), 'database', function (pane) {
        var homes = data.domains.filter(function (d) { return /^(php|node)/.test(d.runtime || ''); });
        pane.innerHTML = '<h3>' + esc(t('Kalıcı klasörler')) + '</h3><div data-list>' + uiSkeleton(2, 2) + '</div>' +
          (app.files_hostname ? '<p class="footnote">' + esc(t('Klasörler {site} sitesinin Depolama alanındadır. Dosyayı değiştirince yeniden başlatmak yeter; yeniden kurmak gerekmez.', { site: app.files_hostname })) + '</p>' : '') +
          (data.can_edit && !busy(app) && homes.length > 1 && app.files_hostname && !app.stack ? '<section class="dk-way"><h4>' + esc(t('Dosyaların durduğu siteyi değiştir')) + '</h4><p class="muted">' + esc(t('Dosyalar kendiliğinden taşınmaz. Önce uygulamayı durdurup “{klasor}” klasörünü yeni sitenin Depolama alanına aynı adla taşıyın, sonra burada o siteyi seçin.', { klasor: app.data_dir })) + '</p><form class="dk-bar">' + uiSelect('files_domain', homes.map(function (d) { return [d.id, d.hostname]; }), app.files_domain_id || '', 'aria-label="' + esc(t('Dosyaların durduğu site')) + '"') + '<button type="submit" class="quiet">' + esc(t('Uygula')) + '</button></form></section>' : '');
        var move = pane.querySelector('form');
        if (move) submit(move, function () { return move.files_domain.value === app.files_domain_id ? Promise.resolve(tell(t('Dosyalar zaten bu sitede.'))) : adjust(app, { files_domain: move.files_domain.value }); });
        pane.onclick = function (e) {
          var b = e.target.closest('[data-act="dir"]'), tab = b && document.querySelector('#modal-root [data-sec="files"]');
          if (tab) { openAt = b.dataset.dir; tab.click(); openAt = ''; }
        };
        request('/subscriptions/' + encodeURIComponent(app.subscription_id) + '/docker/volumes').then(function (d) {
          var list = d.volumes.filter(function (x) { return x.app_id === app.id && x.path; }), box = pane.querySelector('[data-list]');
          if (box) box.innerHTML = list.length ? '<div class="tablewrap"><table><thead><tr><th>' + esc(t('Konteynerde')) + '</th><th>' + esc(t('Depolama klasörü')) + '</th><th>' + esc(t('Boyut')) + '</th><th></th></tr></thead><tbody>' + list.map(function (x) { return '<tr><td><code>' + esc(x.path) + '</code>' + (x.ro ? ' ' + uiPill(t('Salt okunur'), 'muted') : '') + '</td><td>' + (x.storage ? '<code>' + esc(x.dir) + '</code>' : '<span class="muted">' + esc(t('Panelin kapalı alanı')) + '</span>') + '</td><td>' + esc(D.bytes(x.bytes)) + '</td><td>' + (x.storage && !x.file ? D.link('dir', t('Aç'), { dir: x.dir }) : '') + '</td></tr>'; }).join('') + '</tbody></table></div>' : '<p class="muted">' + esc(t('Bu uygulamanın kalıcı klasörü yok; konteyner yeniden kurulunca içindeki dosyalar sıfırlanır.')) + '</p>';
        }).catch(function (e) { var box = pane.querySelector('[data-list]'); if (box) box.innerHTML = '<p class="dk-bad">' + esc(e.message) + '</p>'; });
      }]);
      if (app.live) sections.push(['network', t('Ağ'), 'network', function (pane) {
        pane.innerHTML = uiSkeleton(2, 2);
        request(appPath(app, '/inspect')).then(function (d) {
          pane.innerHTML = d.details.networks.map(function (n) { return D.facts([[t('Ağ'), '<code>' + esc(n.name) + '</code>'], [t('Ağdaki adı'), '<code>' + esc(app.name) + '</code>'], ['IP', '<code>' + dash(n.ip) + '</code>'], [t('Ağ geçidi'), '<code>' + dash(n.gateway) + '</code>'], ['MAC', '<code>' + dash(n.mac) + '</code>']]); }).join('') + '<p class="footnote">' + esc(t('Uygulama yalnız kendi aboneliğinin ağındadır; abonelikler birbirinden ayrı kalsın diye başka ağa bağlanamaz.')) + '</p>';
        }).catch(failed(pane));
      }]);
      if (data.can_edit && !busy(app)) {
        sections.push(['proxy', t('Alan adı ve SSL'), 'domain', function (pane) {
          pane.innerHTML = '<form><input type="hidden" name="name" value="' + esc(app.name) + '"><div>' + D.domainField(data.domains, app.domain_id || '', t('Dışarıya açma')) + '</div>' + uiField(t('Web portu'), '<input type="number" name="web_port" min="1" max="65535" value="' + esc(String(app.web_port || '')) + '">', t('Uygulamanın konteyner içinde dinlediği port.')) + '<button type="submit" class="primary">' + esc(t('Kaydet')) + '</button></form>' + (app.domain_id ? '<section class="dk-way dk-ssl"></section>' : '');
          var form = pane.querySelector('form');
          D.bindDomain(form, data.domains, function (host) { form.web_port.required = Boolean(host); });
          submit(form, function () { return D.resolveDomain(form, data.domains, data.subscription).then(function (id) { var port = Number(form.web_port.value) || null; return adjust(app, { domain_id: id, web_port: port, ports: app.ports.filter(function (p) { return p.container !== app.web_port || port === app.web_port || p.public || p.fixed; }) }); }); });
          if (app.domain_id) D.ssl(pane.querySelector('.dk-ssl'), app);
        }]);
        sections.push(['limits', t('Sınırlar ve yeniden başlatma'), 'sliders', function (pane) {
          if (app.stack) { pane.innerHTML = '<p class="muted">' + esc(t('Bu servisin sınırları Compose dosyasından gelir. Değiştirmek için projeyi düzenleyin.')) + '</p>'; return; }
          pane.innerHTML = '<form>' + uiField(t('RAM sınırı (MB)'), '<input type="number" name="memory_mb" min="64" max="16384" value="' + (app.memory_mb || '') + '">', data.limits.ram_mb === null ? '' : t('Havuzda kalan: {n} MB', { n: Math.max(0, data.limits.ram_mb - data.limits.ram_used_mb + app.memory_mb) })) + uiField(t('CPU sınırı (çekirdek)'), '<input type="number" name="cpu" min="0.1" max="8" step="0.1" value="' + (app.cpu_millis ? app.cpu_millis / 1000 : '') + '">') +
            uiField(t('Kapanırsa'), uiSelect('restart', [['unless-stopped', t('Her zaman yeniden başlat')], ['on-failure', t('Yalnız hata verirse (5 deneme)')], ['no', t('Yeniden başlatma')]], app.restart_policy)) + '<button type="submit" class="primary">' + esc(t('Kaydet')) + '</button></form>';
          var form = pane.querySelector('form');
          submit(form, function () { return adjust(app, { memory_mb: Number(form.memory_mb.value) || null, cpu_millis: Math.round(Number(form.cpu.value) * 1000) || null, restart_policy: form.restart.value }); });
        }]);
        sections.push(['rename', t('Yeniden adlandır'), 'edit', function (pane) {
          if (app.stack) { pane.innerHTML = '<p class="muted">' + esc(t('Bu servisin adı Compose dosyasından gelir. Adı değiştirmek için projeyi düzenleyin.')) + '</p>'; return; }
          pane.innerHTML = '<form>' + uiField(t('Yeni ad'), '<input name="name" required maxlength="32" pattern="[a-z0-9]([a-z0-9\\-]*[a-z0-9])?" spellcheck="false" value="' + esc(app.name) + '">', t('Küçük harf, rakam ve tire. Diğer uygulamalar ona yeni adıyla ulaşır; ayarlarında eski ad yazıyorsa güncelleyin.')) + '<button type="submit" class="primary">' + esc(t('Kaydet')) + '</button></form>';
          var form = pane.querySelector('form');
          submit(form, function () { return adjust(app, { name: form.name.value.trim() }); });
        }]);
      }
      if (data.can_public && app.live) sections.push(['commit', t('İmaj oluştur'), 'layers', function (pane) {
        pane.innerHTML = '<form>' + uiField(t('İmaj adı'), '<input name="image" required maxlength="255" spellcheck="false" placeholder="' + esc(app.name) + ':yedek">', t('Konteynerin şu anki dosyalarından imaj oluşturur; kalıcı klasörler ve girilen parolalar dahil değildir. İşlem sürerken uygulama kısa süre duraklar.')) + '<button type="submit" class="primary">' + esc(t('Oluştur')) + '</button></form><p class="footnote">' + esc(t('Yalnız süper yönetici görür. Oluşan imaj Sunucu › Docker › Yerel İmaj’dan sunucuda dosyaya aktarılabilir ya da depoya gönderilebilir.')) + '</p>';
        var form = pane.querySelector('form');
        submit(form, function () { return request('/docker-admin/container-commit', 'POST', { id: 'kapp-' + app.id.replace(/-/g, ''), image: form.image.value.trim() }).then(function (d) { uiCloseModal(); tell(t('İşlem başladı.')); D.watch(d.task); }); });
      }]);
      D.manage(app.name, sections, first && sections.some(function (s) { return s[0] === first; }) ? first : null);
    }

    /* Kayıtlı ayarları koruyup tek bir şeyi değiştirir (değeri null olan değişken aynı kalır). */
    function adjust(app, change) {
      return uiConfirm({ body: t('{ad} yeni ayarla birkaç saniyede yeniden açılacak. Kalıcı klasörler korunur.', { ad: app.name }), confirmLabel: N_('Uygula') }).then(function (ok) {
        if (!ok) return;
        var body = Object.assign({ name: app.name, image: app.image, command: app.command, entrypoint: app.entrypoint, env: app.env_keys.map(function (k) { return { key: k, value: null }; }), ports: app.ports, volumes: app.volumes, folders: app.folders || {}, mount_opts: app.mount_opts || {}, memory_mb: app.memory_mb, cpu_millis: app.cpu_millis, restart_policy: app.restart_policy, domain_id: app.domain_id, web_port: app.web_port, template: app.template }, change);
        body.ports = body.ports.map(function (p) { return { container: p.container, proto: p.proto, public: p.public, host: p.fixed ? p.outer || p.host : null }; });
        return Plan.send(appPath(app), 'PUT', body).then(function () { uiCloseModal(); tell(t('Uygulanıyor…')); load(); }).catch(function (e) { tell(e.message, true); });
      });
    }
    function send(path, method, message) { return request(path, method).then(function () { tell(message); }).catch(function (e) { tell(e.message, true); }).then(load); }
    function run(action, app) {
      if (!app) return;
      if (action === 'edit' && app.stack) request('/subscriptions/' + encodeURIComponent(app.subscription_id) + '/docker/compose/' + encodeURIComponent(app.stack)).then(function (d) { openCompose(get(), Object.assign({ edit: true }, d), load); }).catch(function (e) { tell(e.message, true); });
      else if (action === 'edit') openForm(get(), null, app, load);
      else if (action === 'redeploy') uiConfirm({ body: t('{ad} için {imaj} yeniden indirilsin ve uygulama yeni sürümle açılsın mı? Kalıcı klasörler korunur.', { ad: app.name, imaj: app.image }), confirmLabel: N_('İmajı güncelle') })
        .then(function (ok) { if (ok) send(appPath(app, '/redeploy'), 'POST', t('Güncelleme başladı.')); });
      else if (action === 'delete') erase([app], app.name).then(function (go) { if (go) send(appPath(app, '?confirm=' + encodeURIComponent(app.name) + '&files=' + go.files), 'DELETE', t('Uygulama silindi.')); });
      else send(appPath(app, '/' + action), 'POST', { start: t('Uygulama başlatıldı.'), stop: t('Uygulama durduruldu.'), restart: t('Uygulama yeniden başlatıldı.') }[action]);
    }
    return { manage: manage, run: run, address: address, reach: reach, ports: ports };
  }
  /* Pencere hemen açılır, bilgiler gelince dolar; bu arada kapatılırsa açılmaz. */
  function waiting(title) {
    uiOpenModal({ eyebrow: t('KONTEYNER YÖNETİMİ'), title: title, size: 'wide dk-window', body: '<div data-dk-wait>' + uiSkeleton(5, 3) + '</div>',
      footer: '<button type="button" class="quiet" data-modal-action="close">' + esc(t('Kapat')) + '</button>', onAction: uiCloseModal });
    var box = document.querySelector('#modal-root [data-dk-wait]');
    return function () { return Boolean(box && box.isConnected); };
  }
  function open(subscriptionId, appId, action, done, title) {
    var there = title ? waiting(title) : null;
    return request('/subscriptions/' + encodeURIComponent(subscriptionId) + '/docker').then(function (d) {
      var app = d.apps.filter(function (a) { return a.id === appId; })[0], w = windows(function () { return d; }, done);
      if (there && !there()) return;
      d.subscription = subscriptionId;
      if (!app) throw new Error(t('Uygulama bulunamadı.'));
      if (action === 'delete') w.run('delete', app); else w.manage(app, action);
    }).catch(function (e) { if (there && there()) uiCloseModal(); tell(e.message, true); });
  }

  function nameFor(data, key) {
    var names = data.apps.map(function (a) { return a.name; }).concat(data.apps.map(function (a) { return a.stack; })), name = key;
    for (var i = 2; names.indexOf(name) >= 0; i++) name = key + '-' + i;
    return name;
  }
  function installed(data) {
    return function (x) { return data.apps.some(function (a) { return a.template === x.key || (x.compose && a.stack && a.stack.indexOf(x.key) === 0); }); };
  }
  /* Hazır uygulamanın kurulum formu. */
  function setup(data, tpl, done) {
    if (!tpl.compose) return openForm(data, Object.assign({}, tpl, { name: nameFor(data, tpl.key) }), null, done);
    var secrets = {};
    openCompose(data, { name: nameFor(data, tpl.key), template: tpl, yaml: tpl.compose.replace(/\{\{(\w+)\}\}/g, function (_, k) { return secrets[k] = secrets[k] || randomSecret(); }) }, done);
  }

  /* Docker türündeki adres (site-type.js): uygulama kur ya da var olanı bağla. */
  function forDomain(domain, title, fill, done) {
    var there = waiting(title);
    return request('/subscriptions/' + encodeURIComponent(domain.subscription_id) + '/docker').then(function (d) {
      if (!there()) return;
      if (!d.can_edit) throw new Error(t('Abonelik askıda; önce etkinleştirin'));
      d.subscription = domain.subscription_id; d.domain_id = domain.id;
      fill(d, done);
    }).catch(function (e) { if (there()) uiCloseModal(); tell(e.message, true); });
  }
  function installOn(domain, done) {
    return forDomain(domain, t('Uygulama kur'), function (data, after) {
      uiOpenModal({ eyebrow: domain.hostname, title: t('Uygulama kur'), size: 'wide', body: '<div data-dk-store></div>',
        footer: '<button type="button" class="quiet" data-modal-action="close">' + esc(t('Kapat')) + '</button><button type="button" class="quiet" data-modal-action="own">' + esc(t('Kendi imajım')) + '</button>',
        onAction: function (action) { if (action === 'own') openForm(data, {}, null, after); else uiCloseModal(); } });
      D.store(document.querySelector('#modal-root [data-dk-store]'), data.templates, installed(data), function (tpl) { setup(data, tpl, after); });
      // uiOpenModal alttaki düğmeye odaklanır ve pencere en alttan açılırdı.
      setTimeout(function () { var q = document.querySelector('#modal-root [data-store-q]'); if (q) q.focus(); }, 40);
    }, done);
  }
  function bindOn(domain, done) {
    return forDomain(domain, t('Var olanı bağla'), function (data, after) {
      var web = function (a) { return a.ports.filter(function (p) { return p.proto === 'tcp'; }).map(function (p) { return p.container; }); };
      var free = data.apps.filter(function (a) { return !a.domain_id && a.state === 'ready' && web(a).length; });
      uiOpenModal({ eyebrow: domain.hostname, title: t('Var olanı bağla'),
        body: free.length ? '<form data-modal-form>' + uiField(t('Uygulama'), uiSelect('app', free.map(function (a) { return [a.id, a.name + ' · ' + a.image]; }), free[0].id)) + '<div data-bind-port></div></form><p class="muted">' + esc(t('Uygulama yeniden kurulmaz; yalnız bu adresten açılmaya başlar.')) + '</p>'
          : '<div class="notice"><p>' + esc(t('Bağlanabilecek uygulama yok. Bir adrese bağlı olmayan ve portu olan uygulamalar burada listelenir.')) + '</p></div>',
        footer: '<button type="button" class="quiet" data-modal-action="cancel">' + esc(free.length ? t('Vazgeç') : t('Kapat')) + '</button>' + (free.length ? '<button type="button" class="primary" data-modal-action="bind">' + esc(t('Bağla')) + '</button>' : ''),
        onAction: function (action, host, btn) { if (action === 'bind') send(host, btn); else uiCloseModal(); },
        onSubmit: function (form, host) { send(host, host.querySelector('[data-modal-action="bind"]')); } });
      var form = document.querySelector('#modal-root [data-modal-form]');
      if (!form) return;
      function ports() {
        var app = free.filter(function (a) { return a.id === form.app.value; })[0], list = web(app);
        form.querySelector('[data-bind-port]').innerHTML = uiField(t('Web portu'), uiSelect('web_port', list.map(function (n) { return [String(n), String(n)]; }), String(list.indexOf(app.web_port) >= 0 ? app.web_port : list[0])), t('Uygulamanın konteyner içinde dinlediği port.'));
      }
      form.app.onchange = ports; ports();
      function send(host, btn) {
        btn.disabled = true;
        request('/domains/' + encodeURIComponent(domain.id) + '/docker-app', 'POST', { app_id: form.app.value, web_port: Number(form.web_port.value) }).then(function (r) {
          uiCloseModal(); tell(t('{ad} artık {host} adresinde açılıyor.', { ad: r.app, host: domain.hostname })); after();
        }).catch(function (e) { uiFormError(host, e.message); btn.disabled = false; });
      }
    }, done);
  }

  function mountSubscription(host, subscriptionId) {
    var data = null, last = '', timer = null, view, grid = null, board = null, picked = new Set(), memory = {};
    var base = '/subscriptions/' + encodeURIComponent(subscriptionId) + '/docker';
    var own = windows(function () { return data; }, load), manage = own.manage, run = own.run, address = own.address, reach = own.reach, ports = own.ports;

    function find(id) { return data.apps.filter(function (a) { return a.id === id; })[0]; }
    function newButton() { return data.can_edit ? D.button('new', t('Konteyner oluştur'), 'primary', data.limits.apps !== null && data.limits.apps_used >= data.limits.apps) : ''; }
    function warn(app) { var p = D.problem(reach(app)); return p && !p.wait ? '<br>' + D.link('access', t('Erişim sorunu · çöz'), { id: app.id }, 'dk-bad') : ''; }
    function empty() { return uiEmpty(t('Henüz Docker uygulaması yok'), t('Hazır uygulamalardan birini ya da istediğiniz imajı kurup bir alan adınıza bağlayabilirsiniz.'), D.button('tab-store', t('Uygulamalara göz at'), 'primary')); }
    function notices() {
      var l = data.limits;
      return (l.apps !== null && l.apps_used >= l.apps ? '<div class="notice"><p>' + esc(t('Planınızdaki Docker uygulaması sınırına ulaşıldı.')) + '</p></div>' : '') + (data.live_error ? '<div class="notice"><p>' + esc(data.live_error) + '</p></div>' : '');
    }
    function images() {
      var map = {};
      data.apps.forEach(function (a) { (map[a.image] = map[a.image] || { image: a.image, info: a.image_info || {}, apps: [] }).apps.push(a); });
      return Object.keys(map).map(function (k) { return map[k]; });
    }
    function stacks() {
      var map = {};
      data.apps.forEach(function (a) { if (a.stack) (map[a.stack] = map[a.stack] || { name: a.stack, apps: [] }).apps.push(a); });
      return Object.keys(map).map(function (k) { return map[k]; });
    }
    function put(pane, html) { pane.innerHTML = html; }
    /* Compose panosunun satırları. */
    function projects() {
      return stacks().map(function (s) {
        var up = s.apps.filter(running).length, acting = memory.acting === s.name, wait = acting || s.apps.some(busy), n = s.apps.length, act = function (name, label, cls) { return '<button type="button" class="' + (cls || 'quiet') + '" data-act="stack-' + name + '" data-stack="' + esc(s.name) + '"' + (wait ? ' disabled' : '') + '>' + esc(label) + '</button>'; };
        var made = s.apps.map(function (a) { return a.created_at; }).sort()[0];
        return {
          name: s.name, editable: Boolean(data.can_edit), state: acting ? [t('Uygulanıyor…'), 'warn'] : wait ? [t('Hazırlanıyor…'), 'warn'] : up === n ? [t('Çalışıyor'), ''] : up ? [t('{a} / {b} çalışıyor', { a: up, b: n }), 'warn'] : [t('Durdu'), 'muted'],
          meta: esc(t('Oluşturulma: {tarih}', { tarih: D.when(made) }) + ' · ' + t('{n} konteyner', { n: n })),
          actions: data.can_edit ? (up < n ? act('start', t('Başlat'), 'primary') : '') + (up ? act('stop', t('Durdur')) : '') + act('restart', t('Yeniden başlat')) + act('redeploy', t('İmajı güncelle')) + act('delete', t('Sil'), 'danger') : '',
          containers: s.apps.map(function (a) {
            var st = status(a), out = a.ports.filter(function (p) { return p.public; }).map(function (p) { return data.server_ip + ':' + (p.outer || p.host); });
            return '<div class="dkb-row"><div><p><strong>' + esc(a.name) + '</strong> ' + uiPill(st[0], st[1]) + '</p><p><code>' + esc((a.live || {}).container_id || '—') + '</code> <span class="muted">' + esc(a.image) + '</span></p><p>' + D.chips(a.ports.map(function (p) { return (p.public ? '' : '127.0.0.1:') + (p.public ? p.outer || p.host : p.host) + ' → ' + p.container + '/' + p.proto; })) + '</p>' +
              (a.hostname || out.length ? '<p>' + (a.hostname ? address(a) + ' ' : '') + out.map(function (x) { return '<a href="http://' + esc(x) + '/" target="_blank" rel="noopener">' + esc(x) + '</a>'; }).join(' ') + '</p>' : '') + (a.detail ? '<small class="dk-bad">' + esc(a.detail.slice(0, 300)) + '</small>' : '') + '</div>' +
              '<div class="dkb-actions">' + [['terminal', t('Terminal'), 'terminal', data.can_edit && running(a)], ['logs', t('Günlük'), 'plan', a.live], ['manage', t('Yönet'), 'sliders', true]].filter(function (x) { return x[3]; }).map(function (x) { return '<button type="button" class="quiet" data-act="' + x[0] + '" data-id="' + esc(a.id) + '">' + icon(x[2]) + ' ' + esc(x[1]) + '</button>'; }).join('') + '</div></div>';
          })
        };
      });
    }
    /* Projenin klasörünü ayrı pencerede açar; kapanınca açıklama tablosu tazelenir. */
    function folder(project, rel, refresh) {
      var close = function () { uiCloseModal(); refresh(); };
      uiOpenModal({ eyebrow: 'COMPOSE', title: 'Depolama › ' + rel, size: 'wide', body: '<div data-files></div>', footer: '<button type="button" class="quiet" data-modal-action="cancel">' + esc(t('Kapat')) + '</button>', onAction: close });
      window.KatmanFilesView.mount(document.querySelector('#modal-root [data-files]'), { domainId: project.domain_id, hostname: project.hostname, area: 'storage', path: rel });
    }

    var panes = {
      overview: function (pane) {
        var l = data.limits, up = data.apps.filter(running).length;
        put(pane, notices() + D.cards([
          { tab: 'containers', label: t('Konteyner'), value: l.apps === null ? l.apps_used : l.apps_used + ' / ' + l.apps, note: t('{n} çalışıyor', { n: up }), icon: 'server' },
          { tab: 'containers', label: t('Ayrılan RAM'), value: uiBytes(l.ram_used_mb), note: l.ram_mb === null ? t('Sınırsız') : t('Havuz: {n}', { n: uiBytes(l.ram_mb) }), icon: 'chart' },
          { tab: 'compose', label: 'Compose', value: stacks().length, note: t('Proje'), icon: 'layers' },
          { tab: 'images', label: t('İmaj'), value: images().length, note: D.bytes(images().reduce(function (n, i) { return n + (i.info.size_bytes || 0); }, 0)), icon: 'plan' },
          { tab: 'volumes', label: t('Birimler'), value: data.apps.reduce(function (n, a) { return n + a.volumes.length + ((a.image_info || {}).auto_volumes || []).length; }, 0), note: t('Kalıcı klasör'), icon: 'database' }
        ]) + '<h2>' + esc(t('Konteynerler')) + '</h2>' + (data.apps.length ? D.boxes(data.apps.map(function (a) {
          var live = a.live || {}, st = status(a);
          return { id: a.id, name: a.name, image: a.image, created: D.when(a.created_at), tone: running(a) && st[1] !== 'bad' ? 'on' : st[1], state: st[0], cpu: live.cpu_percent, cpuMax: a.cpu_millis / 10, mem: live.memory_bytes, memMax: a.memory_mb * 1048576 };
        })) : empty()));
      },
      containers: function (pane) {
        if (!data.apps.length) return put(pane, notices() + empty());
        put(pane, notices() + '<div data-grid></div><div class="dk-bulk"></div>');
        grid = D.table(pane.querySelector('[data-grid]'), {
          id: 'sub-docker-' + subscriptionId, rows: data.apps, rowId: function (a) { return a.id; }, rowName: function (a) { return a.name; }, onPick: bulk,
          search: { placeholder: N_('Ad, imaj ya da adres ara') }, toolbar: newButton(),
          columns: [
            { key: 'name', label: N_('Ad'), render: function (a) { return D.link('manage', a.name, { id: a.id }, 'dk-name') + (a.stack ? '<br><small>Compose: ' + esc(a.stack) + '</small>' : '') + (a.detail ? '<br><small class="dk-bad">' + esc(a.detail.slice(0, 140)) + '</small>' : ''); } },
            { key: 'state', label: N_('Durum'), value: function (a) { return status(a)[0]; }, render: function (a) { var s = status(a); return uiPill(s[0], s[1]); } },
            { key: 'image', label: N_('İmaj'), render: function (a) { return '<code>' + esc(a.image) + '</code>'; } },
            { key: 'hostname', label: N_('Adres'), render: function (a) { return address(a) + warn(a); } },
            { key: 'cpu', label: 'CPU / RAM', searchable: false, value: function (a) { return (a.live || {}).memory_bytes || 0; }, type: 'number', render: function (a) { var l = a.live || {}; return running(a) ? '%' + esc(String(l.cpu_percent === null || l.cpu_percent === undefined ? '—' : l.cpu_percent)) + '<br><small>' + esc(D.bytes(l.memory_bytes) + ' / ' + uiBytes(a.memory_mb)) + '</small>' : '<span class="muted">—</span>'; } },
            { key: 'ports', label: N_('Portlar'), sortable: false, value: function (a) { return ports(a).join(' '); }, render: function (a) { return D.chips(ports(a)); } },
            { key: 'created_at', label: N_('Oluşturulma'), type: 'date', searchable: false, render: function (a) { return esc(D.when(a.created_at)); } },
            { key: '', label: N_('İşlem'), sortable: false, searchable: false, render: function (a) {
              return busy(a) ? '<span class="muted">' + esc(t('İşlem sürüyor…')) + '</span>' : D.links([D.link('manage', t('Yönet'), { id: a.id }), D.link('access', t('Erişim'), { id: a.id }), data.can_edit && running(a) ? D.link('terminal', t('Terminal'), { id: a.id }) : '', D.link('logs', t('Günlük'), { id: a.id }), D.link('delete', t('Sil'), { id: a.id }, 'dk-bad')]);
            } }
          ]
        }, picked);
        bulk();
      },
      store: function (pane) {
        D.store(pane, data.templates, installed(data), install);
      },
      hub: function (pane) { D.hub(pane, data.can_edit ? [['create', t('Konteyner oluştur')]] : []); },
      images: function (pane) {
        if (!data.apps.length) return put(pane, empty());
        KatmanTable.mount(pane, { id: 'sub-docker-img', rows: images(), search: false, columns: [
          { key: 'image', label: N_('İmaj adı'), render: function (i) { return '<strong>' + esc(i.image) + '</strong>'; } },
          { key: 'id', label: 'ID', sortable: false, render: function (i) { return '<code>' + esc(i.info.image_id || '—') + '</code>'; } },
          { key: 'size', label: N_('Boyut'), type: 'number', value: function (i) { return i.info.size_bytes; }, render: function (i) { return esc(D.bytes(i.info.size_bytes)); } },
          { key: 'apps', label: N_('Kullanan konteynerler'), sortable: false, value: function () { return ''; }, render: function (i) { return D.chips(i.apps.map(function (a) { return a.name; })); } },
          { key: '', label: N_('İşlem'), sortable: false, render: function (i) { return data.can_edit ? D.links([D.link('hub-create', t('Konteyner oluştur'), { image: i.image }), D.link('image-update', t('Güncelle'), { image: i.image })]) : ''; } }
        ] });
        pane.insertAdjacentHTML('beforeend', '<p class="footnote">' + esc(t('İmajlar kurulumda kendiliğinden indirilir; kullanan konteyner kalmayınca silinir.')) + '</p>');
      },
      compose: function (pane) {
        board = Board.mount(pane, {
          memory: memory, projects: projects, top: data.can_edit ? D.button('compose-new', t('Compose ekle'), 'primary') : '',
          empty: uiEmpty(t('Compose projesi yok'), t('docker-compose.yml dosyanızı yapıştırıp bütün servisleri birlikte kurabilirsiniz.'), ''),
          logs: function (name) {
            return request(base + '/compose/' + encodeURIComponent(name) + '/logs');
          },
          file: function (box, name, picked) {
            request(base + '/compose/' + encodeURIComponent(name)).then(function (d) {
              if (!box.isConnected) return;
              box.innerHTML = '<form>' + composeFields(data, Object.assign({ edit: true }, d)) + '<p class="form-error" role="alert" hidden></p><div class="dkb-save"><button type="submit" class="primary">' + esc(t('Kaydet ve uygula')) + '</button></div></form>';
              var form = box.querySelector('form');
              var save = composeBind(form, data, Object.assign({ edit: true }, d), function (message) { uiFormError(box, message); }, function (next) {
                form.querySelectorAll('textarea').forEach(function (x) { x.defaultValue = x.value; });
                picked(next); load();
              }, folder);
              form.onsubmit = function (e) { e.preventDefault(); save(form.querySelector('[type="submit"]')); };
            }).catch(function (e) { if (box.isConnected) box.innerHTML = '<p class="dk-bad">' + esc(e.message) + '</p>'; });
          }
        });
      },
      network: function (pane) {
        put(pane, '<p>' + esc(t('Aboneliğin uygulamaları tek bir özel ağdadır ve birbirine uygulama adıyla ulaşır (ör. {ornek}). Diğer aboneliklerden ve sunucunun iç servislerinden yalıtılmıştır.', { ornek: (data.apps[0] || { name: 'postgres' }).name + ':' + ((data.apps[0] && data.apps[0].ports[0]) || { container: 5432 }).container })) + '</p><div data-grid></div>');
        KatmanTable.mount(pane.querySelector('[data-grid]'), { id: 'sub-docker-net', rows: data.apps, search: false, columns: [
          { key: 'name', label: N_('Ağdaki adı'), render: function (a) { return '<strong>' + esc(a.name) + '</strong>'; } },
          { key: 'ip', label: 'IPv4', value: function (a) { return (a.live || {}).ip; }, render: function (a) { return '<code>' + esc((a.live || {}).ip || '—') + '</code>'; } },
          { key: 'inner', label: N_('Konteyner portları'), sortable: false, render: function (a) { return D.chips(ports(a).length ? ports(a) : (a.image_info || {}).exposed || []); } },
          { key: 'hostname', label: N_('Alan adı'), render: address }] });
      },
      volumes: function (pane) {
        put(pane, uiSkeleton(3, 4));
        request(base + '/volumes').then(function (d) {
          if (!pane.isConnected) return;
          KatmanTable.mount(pane, { id: 'sub-docker-vol', rows: d.volumes, search: false, columns: [
            { key: 'app', label: N_('Konteyner'), render: function (x) { return '<strong>' + esc(x.app) + '</strong>'; } },
            { key: 'path', label: N_('Konteyner içindeki yol'), render: function (x) { return x.path ? '<code>' + esc(x.path) + '</code>' : uiPill(t('Kullanılmıyor'), 'warn') + ' <code>' + esc(x.dir) + '</code>'; } },
            { key: 'dir', label: N_('Depolama klasörü'), render: function (x) { return x.storage ? '<code>' + esc(x.dir) + '</code>' : '<span class="muted">' + esc(t('Panelin kapalı alanı')) + '</span>'; } },
            { key: 'bytes', label: N_('Boyut'), type: 'number', render: function (x) { return esc(D.bytes(x.bytes)); } },
            { key: '', label: N_('İşlem'), sortable: false, render: function (x) { return x.path || !data.can_edit ? '' : D.link('volume-delete', t('Sil'), { id: x.app_id, dir: x.dir }, 'dk-bad'); } }] });
          pane.insertAdjacentHTML('beforeend', '<p class="footnote">' + esc(t('Boyutlar abonelik diskinden sayılır ve gece yedeğine girer. Yeni klasör eklemek için konteyneri düzenleyin.')) + '</p>');
        }).catch(function (e) { put(pane, '<div class="notice danger"><p>' + esc(e.message) + '</p></div>'); });
      },
      registries: function (pane) { registries(pane, base + '/registries', data.can_edit); }
    };

    function bulk() {
      var bar = view.pane.querySelector('.dk-bulk');
      if (!bar) return;
      Array.from(picked).forEach(function (id) { if (!find(id)) picked.delete(id); });
      bar.innerHTML = picked.size && data.can_edit ? '<span>' + esc(t('{n} seçili', { n: picked.size })) + '</span>' + [['start', t('Başlat')], ['stop', t('Durdur')], ['restart', t('Yeniden başlat')], ['delete', t('Sil')]].map(function (a) { return D.button('bulk-' + a[0], a[1], a[0] === 'delete' ? 'danger' : 'quiet'); }).join('') : '';
    }

    function freeName(key) { return nameFor(data, key); }
    function install(tpl) { if (data.can_edit) setup(data, tpl, load); }

    function many(action, apps, name) {
      var go = function (files) { if (board && name) { memory.acting = name; board.update(); } return each(apps, function (a) { return action === 'delete' ? request(appPath(a, '?confirm=' + encodeURIComponent(a.name) + '&files=' + files), 'DELETE') : request(appPath(a, '/' + action), 'POST'); }).then(function (ok) { if (ok) tell(t('İşlem tamamlandı.')); picked.clear(); return load(); }).then(function () { memory.acting = null; if (board) board.update(); }); };
      if (action !== 'delete') return go();
      erase(apps, name || t('SİL')).then(function (x) { if (x) go(x.files); });
    }

    host.onclick = function (e) {
      var b = e.target.closest('[data-act]');
      if (!b || !data) return;
      var act = b.dataset.act, app = b.dataset.id && find(b.dataset.id), stack = b.dataset.stack && stacks().filter(function (s) { return s.name === b.dataset.stack; })[0];
      if (act === 'tab') view.go(b.dataset.tab);
      else if (act === 'tab-store') view.go('store');
      else if (act === 'new') openForm(data, {}, null, load);
      else if (act === 'hub-create') openForm(data, { image: b.dataset.image, name: freeName(b.dataset.image.split('/').pop().split(/[:@]/)[0].toLowerCase().replace(/[^a-z0-9-]+/g, '-').slice(0, 28)) }, null, load);
      else if (act === 'image-update') many('redeploy', data.apps.filter(function (a) { return a.image === b.dataset.image; }));
      else if (act === 'manage') manage(app);
      else if (act === 'terminal' || act === 'logs' || act === 'access') manage(app, act);
      else if (act === 'delete') run('delete', app);
      else if (act === 'compose-new') openCompose(data, null, function (name) { if (name) memory.project = name; load(); });
      else if (act.indexOf('stack-') === 0) many(act.slice(6), stack.apps, stack.name);
      else if (act.indexOf('bulk-') === 0) many(act.slice(5), data.apps.filter(function (a) { return picked.has(a.id) && !busy(a); }));
      else if (act === 'volume-delete') uiConfirm({ title: N_('Klasör silinsin mi?'), body: t('{ad} klasörü ve içindekiler kalıcı olarak silinir.', { ad: b.dataset.dir }), confirmLabel: N_('Sil'), danger: true }).then(function (ok) { if (ok) send(appPath({ id: b.dataset.id }, '/volumes/' + encodeURIComponent(b.dataset.dir)), 'DELETE', t('Klasör silindi.')).then(function () { if (view.tab === 'volumes') view.go('volumes'); }); });
    };

    function load() {
      clearTimeout(timer);
      if (!host.isConnected) return;
      return request(base).then(function (d) {
        if (!host.isConnected) return;
        var first = !data, shot = JSON.stringify([d.apps, d.limits, d.live_error]);
        d.subscription = subscriptionId; data = d;
        if (first) { view = D.shell(host, TABS, null, function (key, pane) { lastTab[subscriptionId] = key; grid = null; board = null; panes[key](pane); }); view.go(lastTab[subscriptionId] || 'overview'); }
        // Yazılan aramayı bozmamak için yalnız canlı durumu gösteren sekmeler yenilenir.
        else if (shot !== last) {
          if (view.tab === 'containers' && grid && data.apps.length) { grid.update(data.apps); bulk(); }
          else if (view.tab === 'compose' && board) board.update();
          else if (['overview', 'containers', 'images', 'network'].indexOf(view.tab) >= 0) panes[view.tab](view.pane);
        }
        last = shot;
      }).catch(function (e) { if (!data) host.innerHTML = '<div class="notice danger"><p>' + esc(e.message) + '</p></div>'; }).then(function () {
        clearTimeout(timer);
        if (host.isConnected) timer = setTimeout(load, data && data.apps.some(busy) ? 3000 : 15000);
      });
    }
    host.innerHTML = uiSkeleton(3, 4); load();
  }

  /* Özel depo girişleri; yönetici sayfası da kullanır. */
  function registries(pane, path, editable, calls) {
    calls = calls || {
      list: function () { return request(path); }, add: function (v) { return request(path, 'POST', v); },
      remove: function (host) { return request(path + '/' + encodeURIComponent(host), 'DELETE'); }
    };
    function paint(d) {
      if (!pane.isConnected) return;
      pane.innerHTML = '<div class="dk-bar">' + (editable ? '<button type="button" class="primary" data-reg-add>' + esc(t('Depo ekle')) + '</button>' : '') + '</div><p class="muted">' + esc(t('Herkese açık imajlar için giriş gerekmez. Özel imaj kurmak ya da Docker Hub indirme sınırını yükseltmek için hesabınızı ekleyin.')) + '</p><div data-grid></div>';
      KatmanTable.mount(pane.querySelector('[data-grid]'), { id: 'docker-reg', rows: d.registries, search: false, columns: [
        { key: 'host', label: N_('Adres'), render: function (x) { return '<strong>' + esc(x.host) + '</strong>'; } },
        { key: 'username', label: N_('Kullanıcı adı'), render: function (x) { return esc(x.username || t('girişsiz')); } },
        { key: '', label: N_('İşlem'), sortable: false, render: function (x) { return editable && x.username ? '<button type="button" class="dk-link dk-bad" data-reg-del="' + esc(x.host) + '">' + esc(t('Sil')) + '</button>' : ''; } }] });
      var add = pane.querySelector('[data-reg-add]');
      if (add) add.onclick = form;
      pane.querySelectorAll('[data-reg-del]').forEach(function (b) { b.onclick = function () {
        uiConfirm({ body: t('{ad} girişi silinsin mi? Çalışan uygulamalar etkilenmez, özel imajlar güncellenemez.', { ad: b.dataset.regDel }), confirmLabel: N_('Sil'), danger: true }).then(function (ok) { if (ok) calls.remove(b.dataset.regDel).then(paint).catch(function (e) { tell(e.message, true); }); });
      }; });
    }
    function form() {
      uiOpenModal({
        eyebrow: 'DOCKER', title: t('Depo ekle'),
        body: '<form data-modal-form>' + uiField(t('Adres'), '<input name="host" required maxlength="253" spellcheck="false" list="dk-hosts" value="docker.io"><datalist id="dk-hosts"><option value="docker.io"><option value="ghcr.io"><option value="quay.io"><option value="registry.gitlab.com"></datalist>') + uiField(t('Kullanıcı adı'), '<input name="username" required maxlength="128" spellcheck="false" autocomplete="off">') + uiField(t('Parola ya da erişim anahtarı'), '<input type="password" name="password" required maxlength="4096" autocomplete="new-password">', t('Parola yerine yalnız okuma yetkili bir erişim anahtarı kullanmanız önerilir.')) + '</form><p class="form-error" role="alert" hidden></p>',
        footer: '<button type="button" class="quiet" data-modal-action="cancel">' + esc(t('Vazgeç')) + '</button><button type="button" class="primary" data-modal-action="save">' + esc(t('Giriş yap ve ekle')) + '</button>',
        onAction: function (action, host, btn) { if (action === 'save') save(host, btn); else uiCloseModal(); },
        onSubmit: function (f, host) { save(host, host.querySelector('[data-modal-action="save"]')); }
      });
      function save(host, btn) {
        var f = host.querySelector('form');
        if (!f.reportValidity()) return;
        btn.disabled = true;
        calls.add({ host: f.host.value.trim().toLowerCase(), username: f.username.value.trim(), password: f.password.value }).then(function (d) { uiCloseModal(); tell(t('Depo eklendi.')); paint(d); }).catch(function (e) { uiFormError(host, e.message); btn.disabled = false; });
      }
    }
    pane.innerHTML = uiSkeleton(2, 3);
    calls.list().then(paint).catch(function (e) { pane.innerHTML = '<div class="notice danger"><p>' + esc(e.message) + '</p></div>'; });
  }

  window.KatmanDockerApps = { mountSubscription: mountSubscription, open: open, installOn: installOn, bindOn: bindOn, registries: registries };
})();
