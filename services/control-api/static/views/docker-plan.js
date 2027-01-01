/* Katman · Docker kurulum açıklaması (window.KatmanDockerPlan).
 *
 * Formda ya da Compose dosyasında yazılanın sunucuda ne yapacağını satır satır
 * gösterir (POST /subscriptions/{id}/docker/preview). Yazıyı kendiliğinden
 * değiştirmez; değişiklik yalnız düğmeye basılınca olur.
 */
(function () {
  'use strict';

  var D = window.KatmanDocker, DELAY = 600;
  function act(name, label, data, cls) { return D.link('p-' + name, label, data, cls); }
  function line(tone, left, text, tools) {
    var mark = { ok: '✓', warn: '!', bad: '✕' }[tone], word = { ok: t('Uygun'), warn: t('Dikkat'), bad: t('Engel') }[tone];
    return '<div class="dkp-line ' + tone + '"><i role="img" aria-label="' + esc(word) + '">' + mark + '</i><code>' + esc(left) + '</code><span>' + esc(text) + (tools && tools.length ? ' ' + D.links(tools) : '') + '</span></div>';
  }

  function portLine(p, ip, at) {
    var left = (p.host ? p.host + ' → ' : '') + p.container + (p.proto === 'udp' ? '/udp' : '');
    if (p.message) return line('bad', left, p.message, p.suggest ? [act('port', t('{n} kullan', { n: p.suggest }), Object.assign({ to: p.suggest }, at))] : []);
    if (p.host && p.public) return D.dbPorts[p.container]
      ? line('warn', left, t('{adres} adresinden herkese açılır. {ad} için gerekmez; siteleriniz ve diğer konteynerler zaten ulaşır.', { adres: ip + ':' + p.host, ad: D.dbPorts[p.container] }))
      : line('ok', left, t('{adres} adresinden herkese açılır.', { adres: ip + ':' + p.host }));
    if (p.host) return line('ok', left, t('Yalnız sunucunun içinden açılır: 127.0.0.1:{n}', { n: p.host }));
    return line('ok', left, t('Dışarıya kapalı. Alan adı, siteleriniz ve diğer konteynerler ulaşır.'));
  }

  function mountLine(m, at) {
    var left = (m.source ? m.source + ' → ' : '') + m.target, ro = m.ro ? ' ' + t('Konteyner bu yeri değiştiremez (salt okunur).') : '';
    var where = m.rel ? 'Depolama › ' + m.rel : '', data = Object.assign({ rel: m.rel || '', target: m.target }, at);
    var open = act('open', t('Dosya yükle'), data), sample = act('sample', t('Örnek dosyaları koy'), data);
    if (m.state === 'error') return line('bad', left, m.message);
    if (m.state === 'missing') return line('bad', left, t('“{yer}” dosyası yok.', { yer: where }), [act('sample-file', t('İmajdaki örneğini koy'), data), act('new-file', t('Boş oluştur'), data), act('new-dir', t('Bu aslında klasör'), data)]);
    if (m.state === 'auto') return line('ok', left, t('Yerini panel açar; güncellemede korunur.') + ro);
    if (m.state === 'file') return line('ok', left, t('{yer}: dosya var.', { yer: where }) + ro);
    if (!m.bind) return line('ok', left, (m.state === 'new' ? t('{yer}: kurulumda oluşturulacak, imajın kendi dosyalarıyla başlar.', { yer: where }) : t('{yer}: var, {n} öğe.', { yer: where, n: m.files })) + ro);
    if (m.state === 'new') return line('ok', left, t('{yer}: kurulumda oluşturulacak, boş başlar.', { yer: where }) + ro, [open, sample]);
    if (!m.files) return line('warn', left, t('{yer}: klasör boş. Program dosya bulamazsa açılmayabilir (web sunucusu 403 verir).', { yer: where }) + ro, [open, sample]);
    return line('ok', left, t('{yer}: var, {n} öğe.', { yer: where, n: m.files }) + ro, [act('open', t('Aç'), data)]);
  }

  /* box: tablonun yeri. o: {subscription, ip, body() → istek ya da null, hint,
     usePort(service, container, proto, from, to)}. */
  function watch(box, o) {
    var turn = 0, timer = null, last = null, self = { blocked: false, refresh: function () { clearTimeout(timer); return run(); }, touch: touch };
    box.className = 'dkp';
    box.innerHTML = '<div data-plan aria-live="polite"></div><div data-plan-files hidden></div>';
    var table = box.querySelector('[data-plan]'), files = box.querySelector('[data-plan-files]');

    function touch() { clearTimeout(timer); timer = setTimeout(run, DELAY); }
    function run() {
      var body = o.body(), mine = ++turn;
      if (!body) { last = null; self.blocked = false; table.innerHTML = '<p class="muted">' + esc(o.hint) + '</p>'; return Promise.resolve(); }
      return D.request('/subscriptions/' + encodeURIComponent(o.subscription) + '/docker/preview', 'POST', body).then(function (d) {
        if (mine === turn && box.isConnected) { last = d; self.blocked = d.blocked; paint(d); }
      }).catch(function (e) {
        if (mine === turn && box.isConnected) { last = null; self.blocked = false; table.innerHTML = line('bad', '', e.message); }
      });
    }
    function paint(d) {
      var p = d.project;
      table.innerHTML = '<h3>' + esc(t('Kurunca ne olacak?')) + '</h3>' +
        (p ? '<div class="dkp-home">' + icon('folder') + '<div><strong>' + esc(p.hostname + ' › Depolama › ' + p.dir) + '</strong><small>' + esc(t('Yazdığınız ./ işareti bu klasördür.')) + '</small></div>' + D.links([act('open', t('Aç'), { rel: p.dir }), act('copy', t('Yolu kopyala'), { value: p.path })]) + '</div>' : '') +
        (d.error ? line('bad', 'compose.yaml', d.error) : '') + d.warnings.map(function (w) { return line('warn', '', w); }).join('') +
        d.services.map(function (s) {
          var at = { service: s.name, image: s.image };
          return '<section><h4>' + esc(s.name) + ' <code>' + esc(s.image) + '</code></h4>' +
            (s.renamed_from ? line('ok', s.renamed_from + ' → ' + s.name, t('Adı değişiyor; aynı konteyner güncellenir. Portu, dosyaları ve alan adı kalır.')) : '') +
            s.ports.map(function (x) { return portLine(x, o.ip, Object.assign({ container: x.container, proto: x.proto, from: x.host || '' }, at)); }).join('') +
            s.mounts.map(function (x) { return mountLine(x, at); }).join('') +
            (s.memory_mb ? line('ok', 'RAM', t('En çok {n} MB kullanır.', { n: s.memory_mb })) : line('ok', 'RAM', d.free_mb === null ? t('Sınır yazılmamış; sınırsız uygulamalar sunucunun RAM’inin en çok yarısını paylaşır.') : t('Sınır yazılmamış; planın kalan {n} MB’lık havuzunu paylaşır.', { n: d.free_mb }))) +
            (s.container_name && s.container_name !== s.name ? line('ok', 'container_name', t('Konteynerin adını panel verir; diğer servisler ona “{ad}” adıyla ulaşır.', { ad: s.name })) : '') + '</section>';
        }).join('');
    }
    function show(rel) {
      var p = last && last.project;
      if (!p) return;
      if (o.folder) return o.folder(p, rel, run);
      files.hidden = false;
      files.innerHTML = '<div class="dkp-files"><div class="dk-bar"><strong>' + esc('Depolama › ' + rel) + '</strong><button type="button" class="quiet" data-act="p-close">' + esc(t('Dosyaları kapat')) + '</button></div><div data-files></div></div>';
      window.KatmanFilesView.mount(files.querySelector('[data-files]'), { domainId: p.domain_id, hostname: p.hostname, area: 'storage', path: rel });
      files.scrollIntoView({ block: 'nearest' });
    }
    function make(rel, kind, image, path) {
      return D.request('/subscriptions/' + encodeURIComponent(o.subscription) + '/docker/paths', 'POST',
        Object.assign({ domain_id: last.project.domain_id, rel: rel, kind: kind }, image ? { image: image, path: path } : {}));
    }
    box.addEventListener('click', function (e) {
      var b = e.target.closest('[data-act^="p-"]');
      if (!b) return;
      var name = b.dataset.act.slice(2), x = b.dataset, work = null;
      if (name === 'copy') return void navigator.clipboard.writeText(x.value).then(function () { tell(t('Kopyalandı.')); }).catch(function () { tell(t('Kopyalanamadı.'), true); });
      if (name === 'close') { files.hidden = true; files.innerHTML = ''; return void run(); }
      if (name === 'port') { if (o.usePort(x.service, Number(x.container), x.proto, Number(x.from), Number(x.to))) run(); else tell(t('Portu dosyada bulamadım; {n} yazarak siz değiştirin.', { n: x.to }), true); return; }
      if (name === 'open') work = make(x.rel, 'dir').then(function () { show(x.rel); });
      else if (name === 'sample') work = make(x.rel, 'dir', x.image, x.target);
      else if (name === 'sample-file') work = make(x.rel, 'file', x.image, x.target);
      else if (name === 'new-file') work = make(x.rel, 'file');
      else if (name === 'new-dir') work = make(x.rel, 'dir');
      if (!work) return;
      b.disabled = true;
      work.catch(function (err) { tell(err.message, true); }).then(run);
    });
    run();
    return self;
  }

  /* Hangi sunucu portları yazılabilir, hangileri şu an boş. onPick(port): tıklanınca. */
  function ports(data, compose) {
    return '<div class="dkp-ports"><p>' + esc(t('Seçebileceğiniz sunucu portları:')) + ' ' + data.port_ranges.map(function (r) { return '<strong>' + r[0] + '–' + r[1] + '</strong>'; }).join(', ') + '. ' +
      esc(compose ? (data.can_public ? t('“8082:80” yazarsanız internete açılır, “127.0.0.1:8082:80” yazarsanız yalnız sunucunun içinde kalır.') : t('“127.0.0.1:8082:80” biçiminde yazın; yalnız sunucunun içinden ulaşılır. Dışarıya alan adıyla açın.')) : data.can_public ? t('“İnternete aç” işaretlenirse dışarıdan da ulaşılır.') : t('Yalnız sunucunun içinden ulaşılır; dışarıya alan adıyla açın.')) + '</p><p>' + esc(t('Şu an boş:')) + ' ' +
      data.free_ports.map(function (n) { return '<button type="button" class="quiet" data-free="' + n + '">' + n + '</button>'; }).join(' ') + '</p></div>';
  }
  function bindPorts(root, onPick) {
    root.querySelector('.dkp-ports').onclick = function (e) { var b = e.target.closest('[data-free]'); if (b) onPick(Number(b.dataset.free)); };
  }

  /* Depolama'daki klasörlerden seçtirir; form kapanmadan satırın altında açılır. */
  function pick(box, domainId, done) {
    if (!box.hidden) { box.hidden = true; return; }
    box.hidden = false;
    function go(path) {
      box.innerHTML = '<p class="muted">' + esc(t('Yükleniyor…')) + '</p>';
      D.request('/domains/' + encodeURIComponent(domainId) + '/files?area=storage&path=' + encodeURIComponent(path)).then(function (d) {
        var up = path.split('/').slice(0, -1).join('/');
        box.innerHTML = '<div class="dk-bar"><strong>' + esc('Depolama' + (path ? ' › ' + path : '')) + '</strong>' + (path ? '<button type="button" class="primary" data-take>' + esc(t('Bu klasörü seç')) + '</button>' : '') + '</div><div class="dkp-dirs">' +
          (path ? '<button type="button" class="quiet" data-dir="' + esc(up) + '">‹ ' + esc(t('Üst klasör')) + '</button>' : '') +
          d.entries.filter(function (x) { return x.type === 'dir' && (path || ['sessions', 'tmp', 'cache'].indexOf(x.name) < 0); }).map(function (x) { return '<button type="button" class="quiet" data-dir="' + esc((path ? path + '/' : '') + x.name) + '">' + icon('folder') + ' ' + esc(x.name) + '</button>'; }).join('') + '</div>';
        box.onclick = function (e) {
          var b = e.target.closest('button');
          if (!b) return;
          if (b.hasAttribute('data-take')) { box.hidden = true; done(path); } else go(b.dataset.dir);
        };
      }).catch(function (e) { box.innerHTML = '<p class="dk-bad">' + esc(e.message) + '</p>'; });
    }
    go('');
  }

  /* Veri eski yerde kaldıysa sorar; onaylanırsa aynı istek boş yerle yinelenir. */
  function send(path, method, body) {
    return D.request(path, method, body).catch(function (e) {
      if (e.code !== 'empty_place') throw e;
      return uiConfirm({ title: N_('Boş klasörle başlansın mı?'), body: e.message + ' ' + t('Taşımadan boş mu başlayalım? Eski dosyalar silinmez.'), confirmLabel: N_('Boş başla') }).then(function (ok) {
        if (!ok) throw new Error(t('Değişiklik yapılmadı. Önce dosyaları yeni yere taşıyabilirsiniz.'));
        return D.request(path, method, Object.assign({}, body, { start_empty: true }));
      });
    });
  }

  window.KatmanDockerPlan = { ports: ports, bindPorts: bindPorts, watch: watch, pick: pick, send: send };
})();
