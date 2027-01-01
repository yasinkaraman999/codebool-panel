/* Katman · Sunucu › Docker (yalnız süper yönetici; docs/docker-manager.md).
 *
 * Sunucudaki bütün Docker: konteynerler, imajlar, Compose, ağlar, birimler,
 * depolar ve servis ayarları. Panelin kendi konteynerleri (siteler, abonelik
 * uygulamaları, webmail) listede görünür ama kendi sayfasından yönetilir.
 */
(function () {
  'use strict';

  var D = window.KatmanDocker;
  var TABS = [['overview', N_('Genel Bakış')], ['containers', N_('Konteyner')], ['store', N_('Tek Tıkla Kurulum')], ['hub', N_('Bulut İmajı')], ['images', N_('Yerel İmaj')], ['compose', 'Compose'], ['networks', N_('Ağ')], ['volumes', N_('Birimler')], ['registries', N_('Depo')], ['settings', N_('Ayarlar')]];
  var KIND = { site: N_('Site'), app: N_('Abonelik uygulaması'), system: N_('Panel'), compose: 'Compose', free: N_('Yönetici') };
  var STATE = { running: [N_('Çalışıyor'), ''], exited: [N_('Durdu'), 'muted'], created: [N_('Başlatılmadı'), 'muted'], paused: [N_('Duraklatıldı'), 'warn'], restarting: [N_('Yeniden başlıyor'), 'bad'], removing: [N_('Siliniyor…'), 'warn'], dead: [N_('Hata'), 'bad'] };
  var POLICY = [['unless-stopped', N_('Durdurulmadıkça yeniden başlat')], ['always', N_('Her zaman yeniden başlat')], ['on-failure', N_('Yalnız hata verirse (5 deneme)')], ['no', N_('Yeniden başlatma')]];
  var active = 'overview';

  function get(verb) { return D.request('/docker-admin/' + verb); }
  function post(verb, body) { return D.request('/docker-admin/' + verb, 'POST', body || {}); }
  function title(c) { return c.owner.label || c.name; }
  function own(c) { return c.owner.kind === 'free' || c.owner.kind === 'compose'; }
  function state(c) {
    if (c.status === 'running' && c.health === 'unhealthy') return [t('Sağlıksız'), 'bad'];
    if (c.status === 'exited' && c.exit_code) return [t('Kapandı (kod {n})', { n: c.exit_code }), 'bad'];
    var s = STATE[c.status] || [c.status || '—', 'warn'];
    return [t(s[0]), s[1]];
  }
  function ports(c) { return c.ports.map(function (p) { return (p.host || '?') + ' → ' + p.container + (p.public ? ' · ' + t('internete açık') : ''); }); }
  function policies() { return POLICY.map(function (p) { return [p[0], t(p[1])]; }); }
  function fail(pane) { return function (e) { if (pane.isConnected) pane.innerHTML = '<div class="notice danger"><p>' + esc(e.message) + '</p></div>'; }; }

  function render(host) {
    var gone = false, timer = null, taskTimer = null, data = {}, grid = null, picked = new Set(), seen = {}, view;
    host.innerHTML = '<div class="pagehead"><div><p class="eyebrow">' + esc(t('SUNUCU YÖNETİMİ')) + '</p><h1>Docker</h1><p class="muted">' + esc(t('Sunucudaki bütün konteynerler, imajlar ve ayarlar.')) + '</p></div></div><div class="dk-tasks" aria-live="polite"></div><div data-shell></div>';

    /* ---------------------------------------- arka plan işlemleri */
    function start(verb, body, message) {
      return post(verb, body).then(function (d) { if (d.task) seen[d.task.id] = 'running'; tell(message || t('İşlem başladı.')); poll(); return d; });
    }
    function poll() {
      clearTimeout(taskTimer);
      if (gone) return;
      get('tasks').then(function (d) {
        if (gone) return;
        var ended = false, live = d.tasks.filter(function (x) { return x.state === 'running'; });
        d.tasks.forEach(function (x) {
          if (x.state !== 'running' && seen[x.id] === 'running') {
            ended = true;
            if (x.state === 'failed') uiAlert({ title: x.title + ' · ' + x.target, body: x.text });
            else tell(t('Tamamlandı: {ad}', { ad: x.title + ' ' + x.target }));
          }
          seen[x.id] = x.state;
        });
        host.querySelector('.dk-tasks').innerHTML = live.map(function (x) { return '<div class="dk-task"><progress aria-label="' + esc(t('Sürüyor')) + '"></progress><strong>' + esc(t(x.title)) + '</strong> <span>' + esc(x.target) + '</span></div>'; }).join('');
        if (ended) refresh();
        if (live.length) taskTimer = setTimeout(poll, 2000);
      }).catch(function () { taskTimer = setTimeout(poll, 5000); });
    }

    /* ---------------------------------------- veri */
    function find(id) { return (data.containers || []).filter(function (c) { return c.id === id; })[0]; }
    function loadContainers() { return get('containers').then(function (d) { data.containers = d.containers; data.busy = d.busy_ports || []; data.ip = d.server_ip; return d; }); }
    function refresh() {
      clearTimeout(timer);
      if (gone || !host.isConnected) return;
      if (view.tab === 'containers' && grid) return loadContainers().then(function () { if (grid) { grid.update(rows()); bulk(); } }).catch(function () {}).then(plan);
      if (view.tab === 'overview') return overview(view.pane, true).then(plan);
      if (['store', 'hub', 'settings', 'registries'].indexOf(view.tab) < 0) panes[view.tab](view.pane);
      plan();
    }
    function plan() { clearTimeout(timer); if (!gone && ['containers', 'overview', 'compose'].indexOf(view.tab) >= 0) timer = setTimeout(refresh, 15000); }
    function act(verb, body, message, silent) {
      return post(verb, body).then(function (d) { if (!silent) tell(message || t('İşlem tamamlandı.')); refresh(); return d; }, function (e) { tell(e.message, true); refresh(); });
    }
    function form(opts) {
      uiOpenModal({
        eyebrow: 'DOCKER', title: opts.title, size: opts.size || '', body: '<form data-modal-form>' + opts.body + '</form><p class="form-error" role="alert" hidden></p>',
        footer: '<button type="button" class="quiet" data-modal-action="cancel">' + esc(t('Vazgeç')) + '</button><button type="button" class="primary" data-modal-action="ok">' + esc(opts.ok || t('Kaydet')) + '</button>',
        onAction: function (action, box, btn) { if (action === 'ok') save(box, btn); else uiCloseModal(); },
        onSubmit: function (f, box) { save(box, box.querySelector('[data-modal-action="ok"]')); }
      });
      if (opts.bind) opts.bind(document.querySelector('#modal-root'));
      function save(box, btn) {
        var f = box.querySelector('[data-modal-form]'), body;
        if (!f.reportValidity()) return;
        try { body = opts.read(f); } catch (e) { uiFormError(box, e.message); return; }
        btn.disabled = true;
        Promise.resolve(opts.send(body, f)).then(function () { uiCloseModal(); refresh(); }).catch(function (e) { uiFormError(box, e.message); btn.disabled = false; });
      }
    }
    function ask(o) { return uiConfirm(o).then(function (ok) { return ok ? true : Promise.reject(null); }); }
    function ignore() {}

    /* ---------------------------------------- genel bakış */
    function overview(pane, quiet) {
      if (!quiet) pane.innerHTML = uiSkeleton(3, 5);
      return get('overview').then(function (o) {
        if (!pane.isConnected) return null;
        if (o.service !== 'active') {
          pane.innerHTML = '<div class="notice danger"><p>' + esc(t('Docker servisi çalışmıyor. Konteynerde çalışan siteler ve uygulamalar kapalı.')) + '</p>' + D.button('service-start', t('Docker’ı başlat'), 'primary') + '</div>';
          return null;
        }
        return loadContainers().then(function () {
          if (!pane.isConnected) return;
          var n = o.counts, used = function (v) { return t('Kullanılan alan: {n}', { n: v || '0B' }); };
          pane.innerHTML = D.cards([
            { tab: 'containers', label: t('Konteyner'), value: n.containers, note: t('{n} çalışıyor', { n: n.running }) + ' · ' + (o.size.containers || '0B'), icon: 'server' },
            { tab: 'compose', label: 'Compose', value: n.compose, note: t('Proje'), icon: 'layers' },
            { tab: 'images', label: t('İmaj'), value: n.images, note: used(o.size.images), icon: 'plan' },
            { tab: 'networks', label: t('Ağ'), value: n.networks, note: t('Oluşturulan ağlar'), icon: 'link' },
            { tab: 'volumes', label: t('Birimler'), value: n.volumes, note: used(o.size.volumes), icon: 'database' },
            { tab: 'registries', label: t('Depo'), value: n.registries, note: t('Tanımlı depolar'), icon: 'cloud' }
          ]) + '<div class="dk-title"><h2>' + esc(t('Konteynerler')) + '</h2><small>' + esc(t('Boş disk: {n}', { n: uiBytes(o.free_mb) })) + '</small></div>' + D.boxes(data.containers.map(function (c) {
            var s = state(c);
            return { id: c.id, name: title(c), image: c.image.split('@')[0], created: D.when(c.created), tone: c.status === 'running' && s[1] !== 'bad' ? 'on' : s[1], state: s[0], cpu: c.cpu_percent, cpuMax: (c.cpus || o.cpus) * 100, mem: c.memory_bytes, memMax: c.memory_limit || o.memory_total };
          }));
        });
      }).catch(fail(pane));
    }

    /* ---------------------------------------- konteynerler */
    function rows() { return data.containers || []; }
    function bulk() {
      var bar = view.pane.querySelector('.dk-bulk');
      if (!bar) return;
      Array.from(picked).forEach(function (id) { if (!find(id)) picked.delete(id); });
      bar.innerHTML = picked.size ? '<span>' + esc(t('{n} seçili', { n: picked.size })) + '</span>' + [['start', t('Başlat')], ['stop', t('Durdur')], ['restart', t('Yeniden başlat')], ['pause', t('Duraklat')], ['unpause', t('Devam ettir')], ['kill', t('Zorla kapat')], ['remove', t('Sil')]].map(function (a) { return D.button('bulk-' + a[0], a[1], a[0] === 'remove' ? 'danger' : 'quiet'); }).join('') : '';
    }
    function rowLinks(c) {
      if (c.owner.kind === 'app' && c.owner.sub) return D.links([D.link('manage', t('Yönet'), { id: c.id }), D.link('access', t('Erişim'), { id: c.id }), c.status === 'running' ? D.link('terminal', t('Terminal'), { id: c.id }) : '', D.link('logs', t('Günlük'), { id: c.id }), D.link('owner', t('Aboneliği'), { id: c.id }), D.link('app-delete', t('Sil'), { id: c.id }, 'dk-bad')]);
      if (!own(c)) return D.links([D.link('manage', t('Ayrıntı'), { id: c.id }), D.link('logs', t('Günlük'), { id: c.id }), c.owner.sub || c.owner.id ? D.link('owner', t('Kendi sayfası'), { id: c.id }) : '']);
      return D.links([D.link('manage', t('Yönet'), { id: c.id }), D.link('access', t('Erişim'), { id: c.id }), c.status === 'running' ? D.link('terminal', t('Terminal'), { id: c.id }) : '', D.link('logs', t('Günlük'), { id: c.id }), D.link('remove', t('Sil'), { id: c.id }, 'dk-bad')]);
    }
    function containerPane(pane) {
      pane.innerHTML = uiSkeleton(4, 6);
      loadContainers().then(function () {
        if (!pane.isConnected) return;
        pane.innerHTML = '<div data-grid></div><div class="dk-bulk"></div>';
        grid = D.table(pane.querySelector('[data-grid]'), {
          id: 'docker-admin-containers', rows: rows(), rowId: function (c) { return c.id; }, rowName: function (c) { return c.name; }, locked: function (c) { return !own(c); }, onPick: bulk,
          search: { placeholder: N_('Ad, ID, imaj ya da port ara') }, searchText: function (c) { return c.id + ' ' + c.name; },
          toolbar: D.button('new', t('Konteyner oluştur'), 'primary') + D.button('all-logs', t('Günlük yönetimi')) + D.button('prune-containers', t('Duranları temizle')),
          columns: [
            { key: 'name', label: N_('Ad'), value: title, render: function (c) { return D.link('manage', title(c), { id: c.id }, 'dk-name') + '<br><small>' + esc(c.owner.label ? c.name.slice(0, 15) + '…' : c.id.slice(0, 12)) + (c.ip ? '<br>IP ' + esc(c.ip) : '') + '</small>'; } },
            { key: 'status', label: N_('Durum'), value: function (c) { return state(c)[0]; }, render: function (c) { var s = state(c); return uiPill(s[0], s[1]); } },
            { key: 'kind', label: N_('Sahibi'), value: function (c) { return t(KIND[c.owner.kind]); }, render: function (c) { return esc(t(KIND[c.owner.kind])) + (c.owner.project ? '<br><small>' + esc(c.owner.project) + '</small>' : ''); } },
            { key: 'image', label: N_('İmaj'), render: function (c) { return '<code class="dk-image" title="' + esc(c.image) + '">' + esc(c.image.split('@')[0]) + '</code>'; } },
            { key: 'memory_bytes', label: 'CPU / RAM', type: 'number', searchable: false, render: function (c) { return c.status === 'running' ? '%' + esc(String(c.cpu_percent === null ? '—' : c.cpu_percent)) + '<br><small>' + esc(D.bytes(c.memory_bytes)) + '</small>' : '<span class="muted">—</span>'; } },
            { key: 'address', label: N_('Adres'), value: function (c) { return c.hostnames.map(function (h) { return h.hostname; }).join(' ') || (c.owner.kind === 'site' ? c.owner.label : ''); }, render: function (c) {
              var hosts = c.hostnames.map(function (h) { return h.hostname; });
              if (!hosts.length && c.owner.kind === 'site' && c.owner.label) hosts = [c.owner.label];
              return hosts.map(function (h) { return '<a href="https://' + esc(h) + '/" target="_blank" rel="noopener">' + esc(h) + '</a>'; }).join('<br>') || (c.ports.some(function (p) { return p.public; }) ? esc(t('İnternete açık port')) : own(c) ? '<span class="muted">' + esc(t('Dışarıya kapalı')) + '</span>' : '<span class="muted">—</span>');
            } },
            { key: 'ports', label: N_('Portlar'), sortable: false, value: function (c) { return ports(c).join(' '); }, render: function (c) { return D.chips(ports(c)); } },
            { key: 'created', label: N_('Oluşturulma'), type: 'date', searchable: false, render: function (c) { return esc(D.when(c.created)); } },
            { key: '', label: N_('İşlem'), sortable: false, searchable: false, render: rowLinks }
          ]
        }, picked);
        bulk(); plan();
      }).catch(fail(pane));
    }
    function openOwner(c) {
      if (c.owner.kind === 'app') window.KatmanOpenSubscription(c.owner.sub, 'docker');
      else api('/domains?page_size=200').then(function (d) {
        var found = (d.domains || []).filter(function (x) { return x.site_id === c.owner.id; })[0];
        if (found) window.KatmanOpenDomainTab(found.id, 'docker'); else tell(t('Bu konteynerin alan adı bulunamadı.'), true);
      }).catch(function (e) { tell(e.message, true); });
    }
    function removeContainer(c) {
      return ask({ title: N_('Konteyner silinsin mi?'), body: t('{ad} durdurulur ve silinir. Adlı birimler ve klasörler kalır; konteynerin içindeki diğer dosyalar geri alınamaz.', { ad: c.name }), requireText: c.name, requireLabel: N_('Onaylamak için konteyner adını yazın:'), confirmLabel: N_('Sil'), danger: true })
        .then(function () { return act('container-remove', { id: c.id }, t('Konteyner silindi.')); }).catch(ignore);
    }

    function manage(c, first) {
      if (!c) return;
      if (c.owner.kind === 'app' && c.owner.sub && c.owner.id) return window.KatmanDockerApps.open(c.owner.sub, c.owner.id, first, refresh);
      var id = { id: c.id }, mine = own(c), s = state(c);
      var after = function (verb, body, message) { return post(verb, Object.assign({ id: c.id }, body)).then(function (d) { tell(message || t('İşlem tamamlandı.')); if (d.task) { seen[d.task.id] = 'running'; poll(); } refresh(); }); };
      var bindForm = function (pane, read) {
        pane.querySelector('form').onsubmit = function (e) {
          e.preventDefault();
          var btn = e.target.querySelector('[type="submit"]'); btn.disabled = true;
          read(e.target).catch(function (x) { tell(x.message, true); }).then(function () { btn.disabled = false; });
        };
      };
      var sections = [['status', t('Durum'), 'chart', function (pane) {
        pane.innerHTML = '<div class="dk-state"><div>' + uiPill(s[0], s[1]) + (mine ? '' : ' <span class="muted">' + esc(t('Bu konteyneri panel yönetiyor.')) + '</span>' + (c.owner.id ? ' <button type="button" class="quiet" data-own>' + esc(t('Kendi sayfası')) + '</button>' : '')) + '</div>' + (mine ? '<div class="dk-bar">' + (c.status === 'running' ? [['stop', t('Durdur')], ['restart', t('Yeniden başlat')], ['pause', t('Duraklat')], ['kill', t('Zorla kapat')]] : c.status === 'paused' ? [['unpause', t('Devam ettir')], ['stop', t('Durdur')]] : [['start', t('Başlat')]]).map(function (a) { return D.button(a[0], a[1], a[0] === 'start' ? 'primary' : 'quiet'); }).join('') + '</div>' : '') + '</div>' +
          D.facts([[t('Ad'), esc(c.name)], ['ID', '<code>' + esc(c.id) + '</code>'], [t('İmaj'), esc(c.image)], [t('Sahibi'), esc(t(KIND[c.owner.kind]))], [t('Oluşturulma'), esc(D.when(c.created))], [t('Başlatma zamanı'), esc(D.when(c.started))], [t('RAM'), esc(D.bytes(c.memory_bytes) + (c.memory_limit ? ' / ' + D.bytes(c.memory_limit) : ''))], ['CPU', esc((c.cpu_percent === null ? '—' : '%' + c.cpu_percent) + (c.cpus ? ' / ' + t('{n} çekirdek', { n: c.cpus }) : ''))], [t('Kalıcı olmayan veri'), esc(D.bytes(c.layer_bytes))], [t('Portlar'), D.chips(ports(c))], ['IP', esc(c.ip || '—')], [t('Ağlar'), D.chips(c.networks)]]);
        pane.onclick = function (e) { if (e.target.closest('[data-own]')) { uiCloseModal(); openOwner(c); return; } var b = e.target.closest('[data-act]'); if (!b) return; uiCloseModal(); act('container-action', { id: c.id, action: b.dataset.act }); };
      }]];
      if (mine) sections.push(['access', t('Erişim'), 'link', function (pane) {
        var ports = c.ports.map(function (p) { return { container: Number(p.container.split('/')[0]), proto: p.container.split('/')[1], host: p.host, public: p.public }; });
        var web = c.hostnames.length ? (ports.filter(function (p) { return Number(p.host) === c.hostnames[0].host_port; })[0] || {}).container : null;
        D.access(pane, {
          name: c.name, app: { running: c.status === 'running', web_port: web || (ports.filter(function (p) { return p.proto === 'tcp'; })[0] || {}).container, listening: c.listening },
          hosts: c.hostnames, ports: ports, ip: data.ip, tenant: false, editable: true,
          bind: function () { document.querySelector('#modal-root [data-sec="proxy"]').click(); },
          unbind: function (id) { D.request('/docker-admin/proxies/' + id, 'DELETE').then(function () { tell(t('Bağlantı kaldırıldı.')); uiCloseModal(); refresh(); }).catch(oops); },
          check: function (id) { return get('check/' + id); }
        });
      }]);
      if (mine && c.status === 'running') sections.push(['terminal', t('Terminal'), 'terminal', function (pane) { D.terminal(pane, function (script) { return post('container-exec', { id: c.id, script: script }); }); }]);
      sections.push(['logs', t('Günlük'), 'plan', function (pane) { D.logs(pane, function (q) { return post('container-logs', Object.assign({ id: c.id, lines: 1000 }, q)); }, c.name, true); }]);
      sections.push(['detail', t('Ayrıntılar'), 'info', function (pane) {
        D.details(pane, function () { return post('container-inspect', id).then(function (d) { return { details: d.details, raw: d.inspect }; }); });
      }]);
      sections.push(['volumes', t('Birimler'), 'database', function (pane) {
        pane.innerHTML = uiSkeleton(2, 2);
        post('container-inspect', id).then(function (d) {
          var list = d.inspect.Mounts || [];
          pane.innerHTML = list.length ? '<div class="tablewrap"><table><thead><tr><th>' + esc(t('Sunucuda')) + '</th><th>' + esc(t('Konteynerde')) + '</th><th>' + esc(t('Yazma')) + '</th></tr></thead><tbody>' + list.map(function (m) { return '<tr><td><code>' + esc(m.Type === 'volume' ? m.Name : m.Source) + '</code></td><td><code>' + esc(m.Destination) + '</code></td><td>' + esc(m.RW ? t('Açık') : t('Salt okunur')) + '</td></tr>'; }).join('') + '</tbody></table></div>' : '<p class="empty">' + esc(t('Bağlı birim yok.')) + '</p>';
        }).catch(fail(pane));
      }]);
      if (mine) {
        sections.push(['network', t('Ağ'), 'network', function (pane) {
          pane.innerHTML = uiSkeleton(2, 2);
          get('networks').then(function (d) {
            var free = d.networks.filter(function (n) { return n.own && c.networks.indexOf(n.name) < 0; });
            pane.innerHTML = '<h3>' + esc(t('Bağlı ağlar')) + '</h3>' + c.networks.map(function (n) { return '<div class="dk-line"><strong>' + esc(n) + '</strong> ' + D.link('disconnect', t('Ayır'), { net: n }, 'dk-bad') + '</div>'; }).join('') + (free.length ? '<form class="dk-bar">' + uiSelect('network', free.map(function (n) { return [n.name, n.name]; }), '', 'aria-label="' + esc(t('Ağ')) + '"') + '<button type="submit" class="primary">' + esc(t('Bağla')) + '</button></form>' : '<p class="muted">' + esc(t('Bağlanabilecek başka ağ yok. Ağ sekmesinden ekleyebilirsiniz.')) + '</p>');
            var go = function (action, net) { return after('container-network', { action: action, network: net }).then(uiCloseModal); };
            if (free.length) bindForm(pane, function (f) { return go('connect', f.network.value); });
            pane.onclick = function (e) { var b = e.target.closest('[data-net]'); if (b) go('disconnect', b.dataset.net).catch(function (x) { tell(x.message, true); }); };
          }).catch(fail(pane));
        }]);
        sections.push(['limits', t('Sınırlar ve yeniden başlatma'), 'sliders', function (pane) {
          pane.innerHTML = '<form>' + uiField(t('RAM sınırı (MB)'), '<input type="number" name="memory_mb" min="16" value="' + (c.memory_limit ? Math.round(c.memory_limit / 1048576) : '') + '">', t('Boş = değiştirme')) + uiField(t('CPU sınırı (çekirdek)'), '<input type="number" name="cpu" min="0.1" step="0.1" value="' + (c.cpus || '') + '">', t('Boş = değiştirme')) + uiField(t('Kapanırsa'), uiSelect('restart', policies(), c.restart)) + '<button type="submit" class="primary">' + esc(t('Kaydet')) + '</button></form>';
          bindForm(pane, function (f) { return after('container-update', { memory_mb: Number(f.memory_mb.value) || null, cpu_millis: Math.round(Number(f.cpu.value) * 1000) || null, restart: f.restart.value }); });
        }]);
        sections.push(['rename', t('Yeniden adlandır'), 'edit', function (pane) {
          pane.innerHTML = '<form>' + uiField(t('Yeni ad'), '<input name="name" required maxlength="63" spellcheck="false" value="' + esc(c.name) + '">') + '<button type="submit" class="primary">' + esc(t('Kaydet')) + '</button></form>';
          bindForm(pane, function (f) { return after('container-rename', { name: f.name.value.trim() }).then(uiCloseModal); });
        }]);
        sections.push(['commit', t('İmaj oluştur'), 'layers', function (pane) {
          pane.innerHTML = '<form>' + uiField(t('İmaj adı'), '<input name="image" required maxlength="255" spellcheck="false" placeholder="' + esc(c.name.toLowerCase()) + ':yedek">', t('Konteynerin şu anki dosyalarından imaj oluşturur; birimlerdeki veriler dahil değildir.')) + '<button type="submit" class="primary">' + esc(t('Oluştur')) + '</button></form>';
          bindForm(pane, function (f) { return after('container-commit', { image: f.image.value.trim() }, t('İşlem başladı.')); });
        }]);
        sections.push(['proxy', t('Alan adı ve SSL'), 'domain', function (pane) {
          pane.innerHTML = uiSkeleton(2, 2);
          get('proxies').then(function (d) {
            var list = c.ports.filter(function (p) { return /\/tcp$/.test(p.container) && p.host; }), mineNow = d.proxies.filter(function (p) { return list.some(function (x) { return Number(x.host) === p.host_port; }); });
            pane.innerHTML = mineNow.map(function (p) { return '<div class="dk-line"><a href="https://' + esc(p.hostname) + '/" target="_blank" rel="noopener">' + esc(p.hostname) + '</a> → ' + p.host_port + ' ' + D.link('unproxy', t('Bağlantıyı kaldır'), { domain: p.domain_id }, 'dk-bad') + '</div><section class="dk-way dk-ssl" data-ssl="' + esc(p.domain_id) + '" data-host="' + esc(p.hostname) + '"></section>'; }).join('') +
              (list.length ? '<form data-bind>' + '<input type="hidden" name="name" value="' + esc(c.name) + '"><div>' + D.domainField(d.domains, '', t('Seçin')) + '</div>' + uiField(t('Port'), uiSelect('host_port', list.map(function (p) { return [p.host, p.host + ' → ' + p.container]; }), '')) + '<button type="submit" class="primary">' + esc(t('Bağla')) + '</button></form>' : '<p class="muted">' + esc(t('Alan adı bağlamak için konteynerin açık bir TCP portu olmalı.')) + '</p>');
            var again = function () { sections.filter(function (x) { return x[0] === 'proxy'; })[0][3](pane); };
            pane.querySelectorAll('[data-ssl]').forEach(function (x) { D.ssl(x, { domain_id: x.dataset.ssl, hostname: x.dataset.host }); });
            if (list.length) { pane.querySelector('form').domain_id.required = true; D.bindDomain(pane.querySelector('form'), d.domains); }
            if (list.length) bindForm(pane, function (f) { return D.resolveDomain(f, d.domains).then(function (id) { return D.request('/docker-admin/proxies', 'POST', { domain_id: id, container: c.name, host_port: Number(f.host_port.value) }); }).then(function () { tell(t('Alan adı bağlandı.')); again(); refresh(); }); });
            pane.onclick = function (e) { var b = e.target.closest('[data-domain]'); if (b) D.request('/docker-admin/proxies/' + b.dataset.domain, 'DELETE').then(function () { tell(t('Bağlantı kaldırıldı.')); again(); }).catch(function (x) { tell(x.message, true); }); };
          }).catch(fail(pane));
        }]);
      }
      D.manage(title(c), sections, first);
    }

    function allLogs() {
      D.manage(t('Konteyner günlükleri'), rows().map(function (c) { return [c.id, title(c), 'server', function (pane) { D.logs(pane, function (q) { return post('container-logs', Object.assign({ id: c.id, lines: 500 }, q)); }, c.name, true); }]; }));
    }

    /* ---------------------------------------- oluşturma */
    function modes(current) {
      return '<div class="sub-row-tabs dk-modes" role="tablist">' + [['form', t('Elle oluştur')], ['run', t('Komutla oluştur')], ['compose', 'Compose']].map(function (m) { return '<button type="button" role="tab" data-mode="' + m[0] + '" aria-selected="' + (m[0] === current) + '" class="' + (m[0] === current ? 'active' : '') + '">' + esc(m[1]) + '</button>'; }).join('') + '</div>';
    }
    function bindModes(root) {
      var bar = root.querySelector('.dk-modes');
      if (bar) bar.onclick = function (e) { var b = e.target.closest('[data-mode]'); if (b) ({ form: function () { create({}); }, run: fromCommand, compose: function () { composeForm(null); } })[b.dataset.mode](); };
    }
    function fromCommand() {
      form({
        title: t('Konteyner oluştur'), size: 'wide', ok: t('Forma aktar'),
        body: modes('run') + uiField(t('“docker run” komutu'), '<textarea name="run" rows="6" spellcheck="false" required placeholder="docker run -d -p 8080:80 -e AD=değer nginx:alpine"></textarea>', t('Komut çalıştırılmaz; forma aktarılır, siz denetleyip kurarsınız.')), bind: bindModes,
        read: function (f) { var p = D.parseRun(f.run.value); if (!p) throw new Error(t('Komut anlaşılamadı. “docker run … imaj” biçiminde olmalı.')); return p; },
        send: function (p) { setTimeout(function () { create({ name: p.name, image: p.image, command: p.command, entrypoint: p.entrypoint, env: p.env, memory_mb: p.memory_mb, restart: p.restart_policy, ports: p.publish, volumes: p.mounts, skipped: p.skipped }); }, 0); }
      });
    }
    function portRow(p) {
      return '<div class="dka-row dk-port" data-port><input type="number" name="ph" min="1" max="65535" required placeholder="8080" aria-label="' + esc(t('Sunucu portu')) + '" value="' + esc(String(p.host || '')) + '"><span>→</span><input type="number" name="pc" min="1" max="65535" required placeholder="80" aria-label="' + esc(t('Konteyner portu')) + '" value="' + esc(String(p.container || '')) + '">' + uiSelect('pp', [['tcp', 'TCP'], ['udp', 'UDP']], p.proto || 'tcp', 'aria-label="' + esc(t('Protokol')) + '"') + uiSelect('pu', [['', t('Yalnız sunucu içi')], ['1', t('İnternete açık')]], p.public ? '1' : '', 'aria-label="' + esc(t('Erişim')) + '"') + '<button type="button" class="icon-btn" data-row-del aria-label="' + esc(t('Kaldır')) + '">' + icon('close') + '</button></div>';
    }
    function mountRow(m) {
      var folder = /^[.\/~]/.test(m.source || '') || m.type === 'folder', source = String(m.source || '').replace(/^[.\/~]+/, '');
      return '<div class="dka-row dk-mount" data-mount>' + uiSelect('mt', [['volume', t('Birim')], ['folder', t('Klasör')]], folder ? 'folder' : 'volume', 'aria-label="' + esc(t('Tür')) + '"') + '<input name="ms" required maxlength="200" spellcheck="false" placeholder="' + esc(t('birim ya da klasör adı')) + '" aria-label="' + esc(t('Kaynak')) + '" value="' + esc(source) + '"><span>→</span><input name="mp" required maxlength="200" spellcheck="false" placeholder="/data" aria-label="' + esc(t('Konteyner yolu')) + '" value="' + esc(m.target || '') + '"><label class="check-field"><input type="checkbox" name="mr"' + (m.readonly ? ' checked' : '') + '> ' + esc(t('Salt okunur')) + '</label><button type="button" class="icon-btn" data-row-del aria-label="' + esc(t('Kaldır')) + '">' + icon('close') + '</button></div>';
    }
    function create(v) {
      Promise.all([get('networks'), get('images'), get('proxies'), get('templates'), loadContainers()]).then(function (all) {
        var nets = all[0].networks.filter(function (n) { return n.own; }).map(function (n) { return [n.name, n.name]; });
        if (!nets.some(function (n) { return n[0] === 'katman-admin'; })) nets.unshift(['katman-admin', 'katman-admin']);
        var local = []; all[1].images.forEach(function (i) { local = local.concat(i.tags); });
        var env = (v.env || []).map(function (e) { return e.key + '=' + (e.secret ? D.randomSecret() : e.value || ''); }).join('\n');
        var secrets = (v.env || []).some(function (e) { return e.secret; });
        form({
          title: v.title || t('Konteyner oluştur'), size: 'wide', ok: t('Oluştur'),
          body: (v.title ? '' : modes('form')) + (v.skipped && v.skipped.length ? '<div class="notice"><p>' + esc(t('Aktarılmayan seçenekler: {liste}', { liste: v.skipped.join(', ') })) + '</p></div>' : '') +
            '<div class="wizard-grid">' + uiField(t('Konteyner adı'), '<input name="name" required maxlength="63" spellcheck="false" value="' + esc(v.name || '') + '">') + uiField(t('İmaj'), '<input name="image" required maxlength="255" spellcheck="false" list="dk-local" placeholder="nginx:alpine" value="' + esc(v.image || '') + '"><datalist id="dk-local">' + local.map(function (x) { return '<option value="' + esc(x) + '">'; }).join('') + '</datalist>', t('Sunucuda yoksa kendiliğinden indirilir.')) + '</div>' +
            '<fieldset class="dka-set"><legend>' + esc(t('Portlar (sunucu → konteyner)')) + KatmanHelp.button('docker.ports') + '</legend><div data-ports>' + (v.ports || []).map(portRow).join('') + '</div><button type="button" class="quiet" data-add="ports">' + icon('plus') + ' ' + esc(t('Port ekle')) + '</button></fieldset>' +
            '<div class="dka-set">' + D.domainField(all[2].domains, '', t('Dışarıya açma')) + '</div>' +
            '<fieldset class="dka-set"><legend>' + esc(t('Birimler ve klasörler')) + KatmanHelp.button('docker.mounts') + '</legend><div data-mounts>' + (v.volumes || []).map(mountRow).join('') + '</div><button type="button" class="quiet" data-add="mounts">' + icon('plus') + ' ' + esc(t('Birim ekle')) + '</button><p class="muted">' + esc(t('Klasörler /var/lib/katman-docker/files altında açılır.')) + '</p></fieldset>' +
            '<div class="wizard-grid">' + uiField(t('Kapanırsa'), uiSelect('restart', policies(), v.restart || 'unless-stopped')) + uiField(t('Ağ'), uiSelect('network', nets, 'katman-admin')) + uiField(t('RAM sınırı (MB)'), '<input type="number" name="memory_mb" min="16" value="' + esc(String(v.memory_mb || '')) + '">', t('Boş = sınırsız')) + uiField(t('CPU sınırı (çekirdek)'), '<input type="number" name="cpu" min="0.1" step="0.1">', t('Boş = sınırsız')) + '</div>' +
            '<div class="dka-set">' + uiField(t('Ortam değişkenleri'), '<textarea name="env" rows="4" spellcheck="false" placeholder="AD=değer">' + esc(env) + '</textarea>', secrets ? t('Parolalar rastgele üretildi. Şimdi not alın; kurulumdan sonra gösterilmez.') : t('Her satıra bir tane.')) + '</div>' +
            '<details class="dka-more"><summary>' + esc(t('Gelişmiş')) + '</summary><div class="wizard-grid">' + uiField(t('Komut (boş = imajın kendi komutu)'), '<input name="command" spellcheck="false" value="' + esc(D.joinWords(v.command)) + '">') + uiField(t('Başlangıç programı (entrypoint)'), '<input name="entrypoint" spellcheck="false" value="' + esc(D.joinWords(v.entrypoint)) + '">') + '</div>' + uiField(t('Etiketler'), '<textarea name="labels" rows="2" spellcheck="false" placeholder="anahtar=değer"></textarea>') + '<label class="check-field"><input type="checkbox" name="tty"> ' + esc(t('Terminal açık kalsın (-it)')) + '</label></details>',
          bind: function (root) {
            bindModes(root);
            var f = root.querySelector('[data-modal-form]');
            /* Alan adı bir porta bağlanır; port yoksa ya da imaj tanınıyorsa satır hazır gelsin. */
            var port = function (n) { if (!f.querySelector('[data-port]')) root.querySelector('[data-ports]').insertAdjacentHTML('beforeend', portRow(n ? { host: freePort(n), container: n } : {})); };
            D.bindDomain(f, all[2].domains, function (host) { var x = D.known(all[3].templates, f.image.value); if (host) port(x && x.web_port); });
            f.image.onchange = function () { var x = D.known(all[3].templates, f.image.value); if (x && x.web_port) port(x.web_port); };
            if (!v.title) f.image.onchange();
            f.addEventListener('click', function (e) {
              var del = e.target.closest('[data-row-del]'), add = e.target.closest('[data-add]');
              if (del) del.parentNode.remove();
              if (add) root.querySelector('[data-' + add.dataset.add + ']').insertAdjacentHTML('beforeend', add.dataset.add === 'ports' ? portRow({}) : mountRow({}));
            });
          },
          read: function (f) {
            var q = function (r, n) { return r.querySelector('[name="' + n + '"]'); }, list = function (text) { var out = {}; D.envLines(text).forEach(function (e) { out[e.key] = e.value; }); return out; };
            return {
              name: f.name.value.trim(), image: f.image.value.trim(), restart: f.restart.value, networks: [f.network.value], memory_mb: Number(f.memory_mb.value) || null, cpu_millis: Math.round(Number(f.cpu.value) * 1000) || null,
              env: list(f.env.value), labels: list(f.labels.value), command: D.splitWords(f.command.value), entrypoint: D.splitWords(f.entrypoint.value), tty: f.tty.checked,
              ports: Array.prototype.map.call(f.querySelectorAll('[data-port]'), function (r) { return { host: Number(q(r, 'ph').value), container: Number(q(r, 'pc').value), proto: q(r, 'pp').value, public: q(r, 'pu').value === '1' }; }),
              volumes: Array.prototype.map.call(f.querySelectorAll('[data-mount]'), function (r) { return { type: q(r, 'mt').value, source: q(r, 'ms').value.trim(), target: q(r, 'mp').value.trim(), readonly: q(r, 'mr').checked }; })
            };
          },
          send: function (body, f) {
            var web = body.ports.filter(function (p) { return p.proto === 'tcp'; })[0];
            if (f.domain_id.value && !web) return Promise.reject(new Error(t('Alan adı bağlamak için bir TCP portu ekleyin.')));
            return D.confirmPorts(body.ports).then(function (ok) {
              if (!ok) throw new Error(t('Kurulum yapılmadı. Portu “Yalnız sunucu içi” yapabilirsiniz.'));
              return D.resolveDomain(f, all[2].domains);
            }).then(function (id) {
              if (id) { body.domain_id = id; body.domain_port = web.host; }
              return start('container-create', body, t('Kurulum başladı; bitince adresi “Yönet › Erişim” ekranında görürsünüz.'));
            });
          }
        });
      }).catch(function (e) { tell(e.message, true); });
    }
    function freeName(key) { var taken = rows().map(function (c) { return c.name; }), name = key; for (var i = 2; taken.indexOf(name) >= 0; i++) name = key + '-' + i; return name; }
    function freePort(want) { var used = (data.busy || []).slice(); rows().forEach(function (c) { c.ports.forEach(function (p) { used.push(Number(p.host)); }); }); var port = want < 1024 ? want + 8000 : want; while (used.indexOf(port) >= 0) port++; return port; }
    function install(x) {
      if (x.compose) {
        var secrets = {}, web = freePort(80);
        composeForm({ name: x.key, title: t('{ad} kur', { ad: x.name }), secret: true, yaml: x.compose.replace(/\{\{(\w+)\}\}/g, function (_, k) { return secrets[k] = secrets[k] || D.randomSecret(); }).replace('ports: ["80"]', 'ports: ["127.0.0.1:' + web + ':80"]').replace(/"(site|db):/g, '"./$1:') });
        return;
      }
      var name = freeName(x.key);
      create({ title: t('{ad} kur', { ad: x.name }), name: name, image: x.image, env: x.env, command: x.command, memory_mb: x.memory_mb, ports: x.web_port ? [{ host: freePort(x.web_port), container: x.web_port }] : [], volumes: x.volumes.map(function (p, i) { return { type: 'volume', source: name + '-data' + (i ? i + 1 : ''), target: p }; }) });
    }

    /* ---------------------------------------- imajlar */
    function pull(image) {
      form({ title: t('Depodan çek'), ok: t('Çek'), body: uiField(t('İmaj adı'), '<input name="image" required maxlength="255" spellcheck="false" placeholder="nginx:alpine" value="' + esc(image || '') + '">', t('Etiket yazılmazsa latest kullanılır. Özel depolar için önce Depo sekmesinden giriş yapın.')), read: function (f) { return { image: f.image.value.trim() }; }, send: function (b) { return start('image-pull', b, t('İmaj indiriliyor.')); } });
    }
    function imagePane(pane) {
      if (!pane.firstChild) pane.innerHTML = uiSkeleton(4, 5);
      get('images').then(function (d) {
        if (!pane.isConnected) return;
        data.images = d.images;
        var chosen = new Set();
        D.table(pane, {
          id: 'docker-admin-images', rows: d.images, rowId: function (i) { return i.id; }, rowName: function (i) { return i.tags[0] || D.short(i.id); }, locked: function (i) { return i.protected || i.containers.length > 0; },
          onPick: function () { pane.querySelector('[data-act="images-remove"]').disabled = !chosen.size; }, search: { placeholder: N_('İmaj adı ya da ID ara') }, searchText: function (i) { return i.id + ' ' + i.tags.join(' ') + ' ' + i.containers.join(' '); },
          toolbar: D.button('pull', t('Depodan çek'), 'primary') + D.button('load', t('İçe aktar')) + D.button('build', t('İmaj derle')) + D.button('prune-images', t('Temizle')) + D.button('images-remove', t('Seçilenleri sil'), 'danger', true),
          columns: [
            { key: 'name', label: N_('İmaj adı'), value: function (i) { return i.tags[0] || i.digest || ''; }, render: function (i) { return (i.tags.length ? i.tags.map(function (x) { return '<strong title="' + esc(x) + '">' + esc(x.replace(/@sha256:([0-9a-f]{12}).*/, '@$1')) + '</strong>'; }).join('<br>') : '<span class="muted">' + esc(i.digest ? i.digest.split('@')[0] : '<none>') + '</span>') + (i.protected ? ' ' + uiPill(t('Panel'), 'muted') : i.tenant ? ' ' + uiPill(t('Abonelik'), 'muted') : ''); } },
            { key: 'id', label: 'ID', render: function (i) { return '<code>' + esc(D.short(i.id)) + '</code>'; } },
            { key: 'size', label: N_('Boyut'), type: 'number', searchable: false, render: function (i) { return esc(D.bytes(i.size)); } },
            { key: 'created', label: N_('Oluşturulma'), type: 'date', searchable: false, render: function (i) { return esc(D.when(i.created)); } },
            { key: 'containers', label: N_('Kullanan konteynerler'), sortable: false, render: function (i) { return D.chips(i.containers); } },
            { key: '', label: N_('İşlem'), sortable: false, searchable: false, render: function (i) { var ref = i.tags[0] || i.id; return D.links([i.tags.length ? D.link('image-create', t('Konteyner oluştur'), { image: ref }) : '', D.link('image-tag', t('Etiketle'), { image: ref }), D.link('image-push', t('Gönder'), { image: ref }), D.link('image-save', t('Dışa aktar'), { image: ref }), i.protected || i.containers.length ? '' : D.link('image-remove', t('Sil'), { image: ref }, 'dk-bad')]); } }
          ]
        }, chosen);
        pane.picked = chosen;
      }).catch(fail(pane));
    }
    function loadForm() {
      get('archives').then(function (d) {
        uiOpenModal({
          eyebrow: 'DOCKER', title: t('İmajı içe aktar'), size: 'wide',
          body: '<p class="muted">' + esc(t('Sunucuda {yol} klasöründeki .tar dosyaları. Dışa aktarılan imajlar da buraya yazılır.', { yol: d.path })) + '</p>' + (d.files.length ? d.files.map(function (f) { return '<div class="dk-line"><strong>' + esc(f.name) + '</strong> <span class="muted">' + esc(D.bytes(f.size) + ' · ' + D.when(f.mtime)) + '</span> ' + D.links([D.link('load', t('İçe aktar'), { file: f.name }), D.link('drop', t('Sil'), { file: f.name }, 'dk-bad')]) + '</div>'; }).join('') : '<p class="empty">' + esc(t('Klasörde dosya yok.')) + '</p>'),
          footer: '<button type="button" class="quiet" data-modal-action="close">' + esc(t('Kapat')) + '</button>', onAction: uiCloseModal
        });
        document.querySelector('#modal-root .modal-body').onclick = function (e) {
          var b = e.target.closest('[data-file]'), file = b && { file: b.dataset.file };
          if (!b) return;
          if (b.dataset.act === 'load') start('image-load', file, t('İçe aktarma başladı.')).then(uiCloseModal).catch(function (x) { tell(x.message, true); });
          else ask({ body: t('{ad} silinsin mi?', { ad: b.dataset.file }), danger: true }).then(function () { return post('archive-remove', file).then(loadForm); }).catch(function (x) { if (x) tell(x.message, true); });
        };
      }).catch(function (e) { tell(e.message, true); });
    }

    /* ---------------------------------------- compose */
    function composeForm(v) {
      v = v || {};
      form({
        title: v.title || t('Konteyner oluştur'), size: 'wide', ok: t('Kaydet ve başlat'), bind: bindModes,
        body: (v.title ? '' : modes('compose')) + (v.secret ? '<div class="notice"><p>' + esc(t('Parolalar rastgele üretildi ve bu dosyada saklanır.')) + '</p></div>' : '') + uiField(t('Proje adı'), '<input name="name" required maxlength="40" pattern="[a-z0-9][a-z0-9_-]*" spellcheck="false" value="' + esc(v.name || '') + '">') + D.yamlFields(v.yaml, v.env, t('“./klasör” yolları projenin kendi klasöründe açılır. Ayrıcalıklı mod, host ağı ve sunucunun diğer klasörleri kullanılamaz.')),
        read: function (f) { return { name: f.name.value.trim(), yaml: f.yaml.value, env: f.env.value, create: true }; },
        send: function (b) { return start('compose-save', b, t('Proje hazırlanıyor.')).then(function () { data.project = b.name; }); }
      });
    }
    /* Aboneliktekiyle aynı pano (docker-board.js). */
    var memory = {}, board = null, stacks = [];
    function projects() {
      return stacks.map(function (p) {
        var n = p.containers.length, up = p.containers.filter(function (c) { return c.status === 'running'; }).length;
        var act = function (name, label, cls) { return '<button type="button" class="' + (cls || 'quiet') + '" data-act="project-' + name + '" data-name="' + esc(p.name) + '">' + esc(label) + '</button>'; };
        return {
          name: p.name, editable: p.own, state: n && up === n ? [t('Çalışıyor'), ''] : up ? [t('{a} / {b} çalışıyor', { a: up, b: n }), 'warn'] : [t('Durdu'), 'muted'],
          meta: esc((p.own ? '' : t('Panelin dışında başlatılmış') + ' · ') + t('{n} konteyner', { n: n })),
          actions: p.own ? (!n || up < n ? act('up', t('Başlat'), 'primary') : '') + (up ? act('stop', t('Durdur')) : '') + act('restart', t('Yeniden başlat')) + act('update', t('İmajı güncelle')) + act('remove', t('Sil'), 'danger') : '',
          containers: p.containers.map(function (c) {
            var st = state(c);
            return '<div class="dkb-row"><div><p><strong>' + esc(c.name) + '</strong> ' + uiPill(st[0], st[1]) + '</p><p><code>' + esc(String(c.id).slice(0, 12)) + '</code> <span class="muted">' + esc(c.image || '') + '</span></p><p>' + D.chips(ports(c)) + '</p></div><div class="dkb-actions">' +
              [['terminal', t('Terminal'), 'terminal', c.status === 'running'], ['logs', t('Günlük'), 'plan', true]].filter(function (x) { return x[3]; }).map(function (x) { return '<button type="button" class="quiet" data-act="' + x[0] + '" data-id="' + esc(c.id) + '">' + icon(x[2]) + ' ' + esc(x[1]) + '</button>'; }).join('') + '</div></div>';
          })
        };
      });
    }
    function composePane(pane) {
      if (!pane.firstChild) { board = null; pane.innerHTML = uiSkeleton(4, 3); }
      get('compose').then(function (d) {
        if (!pane.isConnected) return;
        stacks = d.projects;
        if (data.project) { memory.project = data.project; data.project = null; }
        if (board) return board.update();
        board = window.KatmanDockerBoard.mount(pane, {
          memory: memory, projects: projects, top: D.button('compose-new', t('Compose ekle'), 'primary', !d.available),
          empty: (d.available ? '' : '<div class="notice"><p>' + esc(t('Docker Compose bu sunucuda kurulu değil.')) + '</p></div>') + uiEmpty(t('Compose projesi yok'), t('docker-compose.yml dosyanızı yapıştırıp bütün servisleri birlikte kurabilirsiniz.'), ''),
          logs: function (name) { return post('compose-logs', { name: name }); },
          file: function (box, name) {
            post('compose-read', { name: name }).then(function (f) {
              if (!box.isConnected) return;
              box.innerHTML = '<form>' + D.yamlFields(f.yaml, f.env, t('Proje klasörü: {yol}', { yol: f.path })) + '<div class="dkb-save"><button type="submit" class="primary">' + esc(t('Kaydet ve uygula')) + '</button></div></form>';
              var form = box.querySelector('form'), yaml = form.yaml, env = form.env;
              window.KatmanDockerBoard.editors(form);
              form.onsubmit = function (e) {
                e.preventDefault();
                start('compose-save', { name: name, yaml: yaml.value, env: env.value }, t('Değişiklik uygulanıyor.')).then(function () { yaml.defaultValue = yaml.value; env.defaultValue = env.value; }).catch(function (x) { tell(x.message, true); });
              };
            }).catch(fail(box));
          }
        });
        plan();
      }).catch(fail(pane));
    }

    /* ---------------------------------------- sekmeler */
    var panes = {
      overview: function (pane) { overview(pane).then(plan); },
      containers: containerPane,
      store: function (pane) {
        pane.innerHTML = uiSkeleton(4, 2);
        Promise.all([get('templates'), loadContainers()]).then(function (r) { if (pane.isConnected) D.store(pane, r[0].templates, function (x) { return rows().some(function (c) { return own(c) && (x.compose ? c.owner.project === x.key : c.image === x.image); }); }, install); }).catch(fail(pane));
      },
      hub: function (pane) { D.hub(pane, [['create', t('Konteyner oluştur')], ['pull', t('Çek')]]); },
      images: imagePane, compose: composePane,
      networks: function (pane) {
        if (!pane.firstChild) pane.innerHTML = uiSkeleton(4, 5);
        get('networks').then(function (d) {
          if (!pane.isConnected) return;
          KatmanTable.mount(pane, { id: 'docker-admin-nets', rows: d.networks, search: { placeholder: N_('Ağ ara') }, toolbar: D.button('network-new', t('Ağ ekle'), 'primary') + D.button('prune-networks', t('Boş ağları temizle')), columns: [
            { key: 'name', label: N_('Ağ adı'), render: function (n) { return '<strong>' + esc(n.name) + '</strong>' + (n.internal ? ' ' + uiPill(t('İnternetsiz'), 'muted') : '') + (n.own ? '' : ' ' + uiPill(n.sub ? t('Abonelik') : t('Sistem'), 'muted')); } },
            { key: 'driver', label: N_('Sürücü') }, { key: 'subnet', label: 'IPv4' }, { key: 'gateway', label: N_('Ağ geçidi') },
            { key: 'containers', label: N_('Konteynerler'), sortable: false, render: function (n) { return D.chips(n.containers); } },
            { key: 'created', label: N_('Oluşturulma'), type: 'date', render: function (n) { return esc(D.when(n.created)); } },
            { key: '', label: N_('İşlem'), sortable: false, render: function (n) { return n.own ? D.link('network-remove', t('Sil'), { name: n.name }, 'dk-bad') : ''; } }] });
        }).catch(fail(pane));
      },
      volumes: function (pane) {
        if (!pane.firstChild) pane.innerHTML = uiSkeleton(4, 5);
        get('volumes').then(function (d) {
          if (!pane.isConnected) return;
          data.volumes = d.volumes;
          KatmanTable.mount(pane, { id: 'docker-admin-vols', rows: d.volumes, search: { placeholder: N_('Birim ara') }, toolbar: D.button('volume-new', t('Birim ekle'), 'primary') + D.button('prune-volumes', t('Kullanılmayanları sil')), columns: [
            { key: 'name', label: N_('Birim adı'), render: function (v) { return '<strong title="' + esc(v.name) + '">' + esc(v.name.length > 40 ? v.name.slice(0, 16) + '…' : v.name) + '</strong>'; } },
            { key: 'mountpoint', label: N_('Sunucudaki yer'), render: function (v) { return '<code>' + esc(v.mountpoint) + '</code>'; } },
            { key: 'size', label: N_('Boyut'), type: 'number', render: function (v) { return esc(D.bytes(v.size)); } },
            { key: 'containers', label: N_('Konteynerler'), sortable: false, render: function (v) { return D.chips(v.containers); } },
            { key: 'created', label: N_('Oluşturulma'), type: 'date', render: function (v) { return esc(D.when(v.created)); } },
            { key: '', label: N_('İşlem'), sortable: false, render: function (v) { return v.containers.length ? '' : D.link('volume-remove', t('Sil'), { name: v.name }, 'dk-bad'); } }] });
        }).catch(fail(pane));
      },
      registries: function (pane) {
        window.KatmanDockerApps.registries(pane, '', true, { list: function () { return get('registries'); }, add: function (v) { return post('registry-add', v); }, remove: function (h) { return post('registry-remove', { host: h }); } });
      },
      settings: function (pane) {
        pane.innerHTML = uiSkeleton(4, 2);
        get('settings').then(function (s) {
          if (!pane.isConnected) return;
          var i = s.info, on = s.service === 'active';
          pane.innerHTML = '<section class="dk-stack"><h3>' + esc(t('Docker servisi')) + ' ' + uiPill(on ? t('Çalışıyor') : t('Durdu'), on ? '' : 'bad') + '</h3><div class="dk-bar">' + (on ? D.button('service-restart', t('Yeniden başlat')) + D.button('service-stop', t('Durdur'), 'danger') : D.button('service-start', t('Başlat'), 'primary')) + '</div><p class="muted">' + esc(t('Yeniden başlatma sırasında konteynerde çalışan bütün siteler, uygulamalar ve webmail kısa süre kapanır.')) + '</p></section>' +
            '<section class="dk-stack"><h3>' + esc(t('Ayarlar')) + '</h3><form data-settings><div class="wizard-grid">' + uiField(t('Hızlandırma (mirror) adresleri'), '<textarea name="mirrors" rows="2" spellcheck="false" placeholder="https://mirror.example.com">' + esc(s.mirrors.join('\n')) + '</textarea>', t('Her satıra bir adres; Docker Hub indirmeleri önce buradan denenir.')) + uiField(t('Günlük dosyası sınırı (MB)'), '<input type="number" name="log_max_mb" min="0" max="1000" value="' + s.log_max_mb + '">', t('0 = sınırsız. Yeni konteynerler için, Docker yeniden başlayınca geçerli olur.')) + uiField(t('Saklanacak günlük dosyası'), '<input type="number" name="log_max_file" min="0" max="20" value="' + s.log_max_file + '">') + '</div><label class="check-field"><input type="checkbox" name="live_restore"' + (s.live_restore ? ' checked' : '') + '> ' + esc(t('Docker kapanınca konteynerler çalışmaya devam etsin (live-restore)')) + '</label><p class="muted">' + esc(t('Yapılandırma dosyası: {yol}', { yol: s.config })) + '</p><button type="submit" class="primary">' + esc(t('Kaydet')) + '</button></form></section>' +
            (on ? '<section class="dk-stack"><h3>' + esc(t('Sunucu bilgisi')) + '</h3>' + D.facts([[t('Sunucu adı'), i.hostname], [t('İşletim sistemi'), i.os], [t('Mimari'), i.arch], [t('Çekirdek sürümü'), i.kernel], [t('CPU çekirdeği'), i.cpus], [t('Bellek'), D.bytes(i.memory)], [t('Docker sürümü'), i.version], [t('Compose sürümü'), i.compose || t('kurulu değil')], [t('Veri klasörü'), i.root], [t('Depolama sürücüsü'), i.storage]].map(function (r) { return [r[0], esc(String(r[1]))]; })) + '</section>' : '');
          pane.querySelector('[data-settings]').onsubmit = function (e) {
            e.preventDefault();
            var f = e.target;
            post('settings-save', { mirrors: f.mirrors.value.split('\n').map(function (x) { return x.trim(); }).filter(Boolean), log_max_mb: Number(f.log_max_mb.value), log_max_file: Number(f.log_max_file.value), live_restore: f.live_restore.checked }).then(function () { tell(t('Ayarlar kaydedildi.')); }).catch(function (x) { tell(x.message, true); });
          };
        }).catch(fail(pane));
      }
    };

    /* ---------------------------------------- tıklamalar */
    var clicks = {
      tab: function (b) { view.go(b.tab); }, manage: function (b) { manage(find(b.id)); }, 'app-delete': function (b) { manage(find(b.id), 'delete'); }, owner: function (b) { openOwner(find(b.id)); },
      terminal: function (b) { withContainer(b.id, 'terminal'); }, logs: function (b) { withContainer(b.id, 'logs'); }, access: function (b) { withContainer(b.id, 'access'); }, remove: function (b) { removeContainer(find(b.id)); },
      'new': function () { create({}); }, 'all-logs': allLogs,
      'prune-containers': function () { ask({ title: N_('Duran konteynerler silinsin mi?'), body: N_('Yöneticinin durmuş konteynerleri silinir. Siteler, abonelik uygulamaları ve Compose projeleri etkilenmez; birimler kalır.'), confirmLabel: N_('Temizle'), danger: true }).then(function () { return act('containers-prune', {}, null, true).then(function (d) { if (d) tell(t('{n} konteyner silindi.', { n: d.removed.length })); }); }).catch(ignore); },
      'hub-create': function (b) { create({ image: b.image, name: freeName(b.image.split('/').pop()) }); }, 'hub-pull': function (b) { pull(b.image); }, pull: function () { pull(); },
      'image-create': function (b) { create({ image: b.image, name: freeName(b.image.split('/').pop().split(/[:@]/)[0]) }); },
      'image-remove': function (b) { ask({ body: t('{ad} imajı silinsin mi?', { ad: b.image }), danger: true }).then(function () { return act('image-remove', { id: b.image }, t('İmaj silindi.')); }).catch(ignore); },
      'images-remove': function () { var ids = Array.from(view.pane.picked || []); ask({ body: t('Seçilen {n} imaj silinsin mi?', { n: ids.length }), danger: true }).then(function () { return ids.reduce(function (p, id) { return p.then(function () { return post('image-remove', { id: id }); }); }, Promise.resolve()).then(function () { tell(t('İmajlar silindi.')); }).catch(function (e) { tell(e.message, true); }).then(refresh); }).catch(ignore); },
      'image-tag': function (b) { form({ title: t('Etiketle'), body: uiField(t('Yeni ad'), '<input name="image" required maxlength="255" spellcheck="false" placeholder="ad:etiket">'), read: function (f) { return { id: b.image, image: f.image.value.trim() }; }, send: function (x) { return post('image-tag', x).then(function () { tell(t('Etiket eklendi.')); }); } }); },
      'image-push': function (b) { form({ title: t('Depoya gönder'), ok: t('Gönder'), body: uiField(t('Depodaki ad'), '<input name="image" required maxlength="255" spellcheck="false" placeholder="kullanici/imaj:1.0" value="' + esc(b.image.indexOf('sha256:') === 0 ? '' : b.image) + '">', t('Önce Depo sekmesinden giriş yapın. İmaj deponun görünürlük ayarına göre herkese açık olabilir.')), read: function (f) { return { id: b.image, image: f.image.value.trim() }; }, send: function (x) { return start('image-push', x, t('İmaj gönderiliyor.')); } }); },
      'image-save': function (b) { form({ title: t('Dışa aktar'), ok: t('Dışa aktar'), body: uiField(t('Dosya adı'), '<input name="file" required maxlength="104" pattern="[A-Za-z0-9][A-Za-z0-9._\\-]*\\.tar" spellcheck="false" value="' + esc(D.short(b.image.replace(/[^A-Za-z0-9.]+/g, '-'))) + '.tar">', t('Sunucuda /var/lib/katman-docker/images klasörüne yazılır.')), read: function (f) { return { id: b.image, file: f.file.value.trim() }; }, send: function (x) { return start('image-save', x, t('Dışa aktarma başladı.')); } }); },
      load: loadForm,
      build: function () { form({ title: t('İmaj derle'), size: 'wide', ok: t('Derle'), body: uiField(t('İmaj adı'), '<input name="image" required maxlength="255" spellcheck="false" placeholder="uygulamam:1.0">') + uiField('Dockerfile', '<textarea class="dk-code" name="dockerfile" rows="14" required spellcheck="false" wrap="off" placeholder="FROM alpine:3&#10;RUN apk add --no-cache curl"></textarea>', t('Yalnız Dockerfile derlenir; COPY ile alınacak yerel dosya yoktur, dosyaları RUN ile indirin.')), read: function (f) { return { image: f.image.value.trim(), dockerfile: f.dockerfile.value }; }, send: function (x) { return start('image-build', x, t('Derleme başladı.')); } }); },
      'prune-images': function () { form({ title: t('İmajları temizle'), ok: t('Temizle'), body: '<p>' + esc(t('Hiçbir konteynerin kullanmadığı etiketsiz imajlar ve derleme önbelleği silinir. Panelin ve aboneliklerin imajlarına dokunulmaz.')) + '</p><label class="check-field"><input type="checkbox" name="all"> ' + esc(t('Kullanılmayan etiketli imajları da sil')) + '</label>', read: function (f) { return { all: f.all.checked }; }, send: function (x) { return start('images-prune', x, t('Temizlik başladı.')); } }); },
      'compose-new': function () { composeForm(null); },
      'network-new': function () { form({ title: t('Ağ ekle'), ok: t('Ekle'), body: uiField(t('Ağ adı'), '<input name="name" required maxlength="63" spellcheck="false">') + '<div class="wizard-grid">' + uiField(t('IPv4 alt ağı'), '<input name="subnet" spellcheck="false" placeholder="172.25.0.0/16">', t('Boş = kendiliğinden')) + uiField(t('IPv4 ağ geçidi'), '<input name="gateway" spellcheck="false" placeholder="172.25.0.1">') + uiField(t('IPv4 aralığı'), '<input name="ip_range" spellcheck="false" placeholder="172.25.1.0/24">') + '</div><label class="check-field"><input type="checkbox" name="internal"> ' + esc(t('İnternetsiz (yalnız konteynerler arası)')) + '</label>', read: function (f) { return { name: f.name.value.trim(), subnet: f.subnet.value.trim(), gateway: f.gateway.value.trim(), ip_range: f.ip_range.value.trim(), internal: f.internal.checked }; }, send: function (x) { return post('network-create', x).then(function () { tell(t('Ağ eklendi.')); }); } }); },
      'network-remove': function (b) { ask({ body: t('{ad} ağı silinsin mi?', { ad: b.name }), danger: true }).then(function () { return act('network-remove', { name: b.name }, t('Ağ silindi.')); }).catch(ignore); },
      'prune-networks': function () { ask({ body: N_('Yöneticinin oluşturduğu ve hiçbir konteynerin kullanmadığı ağlar silinsin mi?'), confirmLabel: N_('Temizle'), danger: true }).then(function () { return act('networks-prune', {}); }).catch(ignore); },
      'volume-new': function () { form({ title: t('Birim ekle'), ok: t('Ekle'), body: uiField(t('Birim adı'), '<input name="name" required maxlength="128" spellcheck="false">'), read: function (f) { return { name: f.name.value.trim() }; }, send: function (x) { return post('volume-create', x).then(function () { tell(t('Birim eklendi.')); }); } }); },
      'volume-remove': function (b) { ask({ title: N_('Birim silinsin mi?'), body: t('{ad} ve içindeki bütün veriler silinir. Bu geri alınamaz.', { ad: b.name }), requireText: b.name, confirmLabel: N_('Sil'), danger: true }).then(function () { return act('volume-remove', { name: b.name }, t('Birim silindi.')); }).catch(ignore); },
      'prune-volumes': function () {
        var free = (data.volumes || []).filter(function (v) { return !v.containers.length; });
        if (!free.length) { tell(t('Kullanılmayan birim yok.')); return; }
        ask({ title: N_('Kullanılmayan birimler silinsin mi?'), body: t('{liste} ve içindeki bütün veriler silinir. Bu geri alınamaz.', { liste: free.map(function (v) { return v.name.slice(0, 40); }).join(', ') }), requireText: t('SİL'), confirmLabel: N_('Sil'), danger: true }).then(function () { return free.reduce(function (p, v) { return p.then(function () { return post('volume-remove', { name: v.name }); }); }, Promise.resolve()).then(function () { tell(t('Birimler silindi.')); }).catch(function (e) { tell(e.message, true); }).then(refresh); }).catch(ignore);
      },
      'service-start': function () { start('service', { action: 'start' }).then(later).catch(oops); },
      'service-restart': function () { ask({ title: N_('Docker yeniden başlatılsın mı?'), body: N_('Konteynerde çalışan bütün siteler, abonelik uygulamaları ve webmail kısa süre kapanır.'), confirmLabel: N_('Yeniden başlat'), danger: true }).then(function () { return start('service', { action: 'restart' }).then(later); }).catch(oops); },
      'service-stop': function () { ask({ title: N_('Docker durdurulsun mu?'), body: N_('Konteynerde çalışan BÜTÜN siteler, abonelik uygulamaları ve webmail siz yeniden başlatana kadar kapalı kalır.'), requireText: t('DURDUR'), confirmLabel: N_('Durdur'), danger: true }).then(function () { return start('service', { action: 'stop' }).then(later); }).catch(oops); }
    };
    function oops(e) { if (e) tell(e.message, true); }
    function later() { setTimeout(function () { if (!gone && (view.tab === 'settings' || view.tab === 'overview')) view.go(view.tab); }, 6000); }
    function withContainer(id, section) { var c = find(id); if (c) manage(c, section); else loadContainers().then(function () { if (find(id)) manage(find(id), section); }).catch(oops); }

    host.onclick = function (e) {
      var b = e.target.closest('[data-act]');
      if (!b || b.disabled) return;
      var name = b.dataset.act, m;
      if (clicks[name]) clicks[name](b.dataset);
      else if ((m = /^bulk-(.+)$/.exec(name))) {
        var list = rows().filter(function (c) { return picked.has(c.id); }), go = function () {
          var errors = [];
          return list.reduce(function (p, c) { return p.then(function () { return m[1] === 'remove' ? post('container-remove', { id: c.id }) : post('container-action', { id: c.id, action: m[1] }); }).catch(function (x) { errors.push(c.name + ': ' + x.message); }); }, Promise.resolve()).then(function () { tell(errors.length ? errors.join(' · ') : t('İşlem tamamlandı.'), errors.length > 0); picked.clear(); refresh(); });
        };
        if (m[1] !== 'remove') go();
        else ask({ title: N_('Konteynerler silinsin mi?'), body: t('{liste} silinir. Bu geri alınamaz.', { liste: list.map(function (c) { return c.name; }).join(', ') }), requireText: t('SİL'), confirmLabel: N_('Sil'), danger: true }).then(go).catch(ignore);
      } else if ((m = /^project-(.+)$/.exec(name))) {
        if (m[1] !== 'remove') start('compose-action', { name: b.dataset.name, action: m[1] }).catch(oops);
        else form({ title: t('{ad} projesini sil', { ad: b.dataset.name }), ok: t('Sil'), body: '<p>' + esc(t('Projenin konteynerleri, ağları ve yapılandırma dosyası silinir.')) + '</p><label class="check-field"><input type="checkbox" name="data"> ' + esc(t('Birimleri ve proje klasörünü de sil (veriler geri alınamaz)')) + '</label>', read: function (f) { return { name: b.dataset.name, data: f.data.checked }; }, send: function (x) { return start('compose-remove', x, t('Proje siliniyor.')); } });
      }
    };

    view = D.shell(host.querySelector('[data-shell]'), TABS, active, function (key, pane) { active = key; grid = null; clearTimeout(timer); panes[key](pane); });
    view.go(active); poll();
    return { destroy: function () { gone = true; clearTimeout(timer); clearTimeout(taskTimer); host.onclick = null; } };
  }

  window.KatmanDockerAdmin = { render: render };
})();
