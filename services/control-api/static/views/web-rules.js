/* Katman · Web Kuralları sekmesi (alan adı detayı).
 *
 * Çalışma dizini, URL yeniden yazma, hız sınırı, IP engelleme, parola korumalı dizinler, özel hata sayfaları ve hotlink
 * koruması. GET/PUT /domains/{id}/web-rules (web_rules_api.py). Tüm dinamik
 * içerik DOM API ile metin olarak yazılır; innerHTML kullanılmaz. Şifreler
 * sunucuya yalnız yazıldığında gider ve hiçbir zaman geri okunmaz.
 */
(function () {
  'use strict';

  var CODES = [['400', N_('Hatalı istek')], ['401', N_('Yetkisiz')], ['403', N_('Yasak')], ['404', N_('Bulunamadı')],
    ['500', N_('Sunucu hatası')], ['502', N_('Hatalı ağ geçidi')], ['503', N_('Hizmet kullanılamıyor')],
    ['504', N_('Ağ geçidi zaman aşımı')]];
  var SAMPLE = '<!doctype html>\n<html lang="tr"><meta charset="utf-8">\n<title>Sayfa bulunamadı</title>\n<body style="font-family:sans-serif;text-align:center;padding:10vh 1rem">\n<h1>Aradığınız sayfa bulunamadı</h1>\n<p><a href="/">Ana sayfaya dön</a></p>\n</body></html>\n';

  var TEMPLATES = [
    [N_('Laravel, Symfony, WordPress (index.php)'), 'location / {\n  try_files $uri $uri/ /index.php?$query_string;\n}\n'],
    [N_('React, Vue, Angular (index.html)'), 'location / {\n  try_files $uri $uri/ /index.html;\n}\n'],
    [N_('Adreslerden .php uzantısını kaldır'), 'if (!-e $request_filename) {\n  rewrite ^/(.+?)/?$ /$1.php last;\n}\n'],
    ['CodeIgniter', 'if (!-e $request_filename) {\n  rewrite ^/(.*)$ /index.php/$1 last;\n}\n'],
    ['OpenCart', 'rewrite ^/sitemap.xml$ /index.php?route=extension/feed/google_sitemap last;\nif (!-e $request_filename) {\n  rewrite ^/(.+)$ /index.php?_route_=$1 last;\n}\n'],
    [N_('Eski adresi yenisine yönlendir (301)'), 'rewrite ^/eski-sayfa$ /yeni-sayfa permanent;\n'],
    [N_('Bir klasörü kapat'), 'location /ozel-klasor/ {\n  deny all;\n}\n']
  ];
  var RATE = [['rate', N_('Saniyede istek (ziyaretçi başına)'), 10000], ['burst', N_('Ani yük payı (istek)'), 20000],
    ['per_ip', N_('Aynı anda bağlantı (ziyaretçi başına)'), 10000], ['total', N_('Aynı anda bağlantı (tüm site)'), 100000],
    ['speed_kb', N_('İndirme hızı (KB/sn, bağlantı başına)'), 1048576]];
  var PRESETS = [[N_('Kapalı'), {}], [N_('Normal site'), { rate: 30, burst: 100, per_ip: 60 }],
    [N_('Sıkı (bot ve saldırı altında)'), { rate: 5, burst: 40, per_ip: 20 }]];

  function node(tag, attrs, children) {
    var el = document.createElement(tag);
    Object.keys(attrs || {}).forEach(function (key) {
      var value = attrs[key];
      if (value === null || value === undefined || value === false) return;
      if (key === 'class') el.className = value;
      else if (key === 'text') el.textContent = String(value);
      else if (key === 'value') el.value = value;
      else if (key === 'checked') el.checked = Boolean(value);
      else if (key.slice(0, 2) === 'on') el.addEventListener(key.slice(2), value);
      else el.setAttribute(key, value === true ? '' : String(value));
    });
    (children || []).forEach(function (child) {
      if (child === null || child === undefined || child === false) return;
      el.appendChild(typeof child === 'string' ? document.createTextNode(child) : child);
    });
    return el;
  }

  function field(label, input, hint) {
    return node('label', { class: 'wr-field' }, [node('span', { text: label }), input,
      hint ? node('small', { class: 'muted', text: hint }) : null]);
  }

  function section(title, intro, body) {
    return node('section', { class: 'panel wr-section' }, [node('h3', { text: title }),
      intro ? node('p', { class: 'muted', text: intro }) : null].concat(body));
  }

  function lines(text) {
    return String(text || '').split(/[\s,]+/).map(function (x) { return x.trim(); }).filter(Boolean);
  }

  function createView(ctx) {
    var state = { data: null, error: '', busy: false, message: '', dirs: [], pages: [],
      folders: null, workdir: '', rewrite: '', rate: {}, htaccess: null, notes: [] };
    var root = null;
    var request = (ctx.api && ctx.api.request) || ctx.request;
    var base = '/domains/' + encodeURIComponent(ctx.domainId) + '/web-rules';

    function load() {
      state.error = '';
      return request('GET', base).then(function (data) {
        state.data = data;
        state.workdir = data.workdir || '';
        state.rewrite = data.rewrite || '';
        state.rate = Object.assign({}, data.rate_limit);
        state.dirs = (data.protected || []).map(function (d) {
          return { path: d.path, realm: d.realm, users: d.users.map(function (n) { return { name: n, password: '', existing: true }; }) };
        });
        state.pages = Object.keys(data.error_pages || {}).sort().map(function (code) {
          return { code: code, html: data.error_pages[code] };
        });
        paint();
        if (data.site_kind === 'php' && !state.folders) {
          request('GET', base + '/folders').then(function (d) { state.folders = d.supported ? d.folders : []; })
            .catch(function () { state.folders = []; }).then(function () { fillFolders(); });
        }
      }).catch(function (e) { state.error = e && e.message ? e.message : t('Yüklenemedi'); paint(); });
    }

    function fillFolders() {
      var select = root && root.querySelector('[name="workdir"]');
      if (!select) return;
      var list = (state.folders || []).slice();
      if (!list.some(function (f) { return f.path === '/'; })) list.unshift({ path: '/' });
      if (state.workdir && !list.some(function (f) { return f.path === state.workdir; })) list.push({ path: state.workdir });
      select.replaceChildren.apply(select, list.map(function (f) {
        var note = f.path === '/' ? t('ana klasör') : '';
        if (f.index) note += (note ? ', ' : '') + t('açılış dosyası var');
        return node('option', { value: f.path === '/' ? '' : f.path, text: f.path + (note ? '  (' + note + ')' : '') });
      }));
      select.value = state.workdir;
    }

    function workdirSection() {
      if (state.data.site_kind !== 'php') return null;
      return section(t('Çalışma dizini'), t('Ziyaretçiye açılan klasör. Laravel ve Symfony için /public seçin; proje dosyalarınız dışarıya kapalı kalır. Dosyaların yeri değişmez.'), [
        field(t('Klasör'), node('select', { name: 'workdir', onchange: function (e) { state.workdir = e.target.value; } }),
          t('Listede yoksa klasörü önce Dosyalar bölümünden oluşturun.'))]);
    }

    function rewriteSection() {
      var area = node('textarea', { name: 'rewrite', rows: '10', spellcheck: 'false', maxlength: '16384', value: state.rewrite,
        placeholder: 'rewrite ^/urun/([0-9]+)$ /urun.php?id=$1 last;', oninput: function (e) { state.rewrite = e.target.value; } });
      function put(text) {
        state.rewrite = (state.rewrite.trim() ? state.rewrite.replace(/\s*$/, '\n\n') : '') + text;
        area.value = state.rewrite;
      }
      var pick = node('select', { 'aria-label': t('Hazır kural'), onchange: function (e) {
        if (e.target.value !== '') put(TEMPLATES[Number(e.target.value)][1]);
        e.target.value = '';
      } }, [node('option', { value: '', text: t('Hazır kural ekle…') })].concat(TEMPLATES.map(function (x, i) {
        return state.data.site_kind !== 'php' && i < 5 ? null : node('option', { value: String(i), text: t(x[0]) });
      })));
      var convert = null;
      if (state.htaccess !== null) {
        convert = node('div', { class: 'wr-page' }, [
          field(t('.htaccess içeriği'), node('textarea', { rows: '7', spellcheck: 'false', value: state.htaccess,
            placeholder: 'RewriteEngine On\nRewriteRule ^urun/([0-9]+)$ urun.php?id=$1 [L]',
            oninput: function (e) { state.htaccess = e.target.value; } })),
          node('div', { class: 'wr-actions' }, [
            node('button', { type: 'button', class: 'quiet', text: t('Çevir ve kurallara ekle'), onclick: function () {
              request('POST', base + '/convert', { text: state.htaccess }).then(function (d) {
                if (d.rewrite) put(d.rewrite);
                state.notes = d.notes;
                if (d.rewrite) state.htaccess = null;
                state.error = ''; keep(); paint();
              }).catch(function (e) { state.notes = [e.message]; keep(); paint(); });
            } }),
            node('button', { type: 'button', class: 'quiet', text: t('Vazgeç'), onclick: function () { state.htaccess = null; keep(); keep(); paint(); } })])]);
      }
      return section(t('URL yeniden yazma'), t('nginx kuralları. index.php\'ye yönlendirme zaten hazır gelir; yalnız özel adresler için kural yazın. Hatalı kural kaydedilmez, siteniz eski haliyle çalışır.'), [
        node('div', { class: 'wr-actions' }, [pick, convert ? null : node('button', { type: 'button', class: 'quiet', text: t('Apache .htaccess çevir'),
          onclick: function () { state.htaccess = ''; state.notes = []; keep(); keep(); paint(); } })]),
        convert,
        state.notes.length ? node('ul', { class: 'wr-notes' }, state.notes.map(function (x) { return node('li', { text: x }); })) : null,
        field(t('Kurallar'), area, t('Kullanılabilir: rewrite, return, if, set, location, try_files, deny all, add_header, expires'))]);
    }

    function rateSection() {
      var inputs = {};
      var preset = node('div', { class: 'wr-actions' }, PRESETS.map(function (p) {
        return node('button', { type: 'button', class: 'quiet', text: t(p[0]), onclick: function () {
          state.rate = Object.assign({}, p[1]);
          RATE.forEach(function (r) { inputs[r[0]].value = state.rate[r[0]] || ''; });
        } });
      }));
      return section(t('Hız sınırı'), t('Sınırı aşan ziyaretçi kısa süre 429 (çok fazla istek) alır. Resim, CSS ve JS dosyaları da istek sayılır. Boş bıraktığınız alan sınırsızdır.'), [
        preset,
        node('div', { class: 'wr-rate' }, RATE.map(function (r) {
          inputs[r[0]] = node('input', { type: 'number', min: '0', max: String(r[2]), step: '1', value: state.rate[r[0]] || '',
            placeholder: t('sınırsız'), oninput: function (e) { state.rate[r[0]] = Number(e.target.value) || 0; } });
          if (r[0] === 'burst') inputs.burst.placeholder = '0';
          return field(t(r[1]), inputs[r[0]]);
        }))]);
    }

    /* paint() rebuilds the form: first keep what was typed in the plain fields. */
    function keep() {
      var form = root && root.querySelector('form');
      if (!form || !state.data) return;
      state.data.ip_deny = lines(form.querySelector('[name="ip_deny"]').value);
      state.data.hotlink = { enabled: form.querySelector('[name="hotlink_enabled"]').checked,
        allowed: lines(form.querySelector('[name="hotlink_allowed"]').value) };
    }

    function collect() {
      var form = root.querySelector('form');
      var deny = lines(form.querySelector('[name="ip_deny"]').value);
      var allowed = lines(form.querySelector('[name="hotlink_allowed"]').value);
      var pages = {};
      state.pages.forEach(function (p) { if (p.html.trim()) pages[p.code] = p.html; });
      (state.data.error_codes || []).forEach(function (code) { if (!(code in pages)) pages[code] = null; });
      return {
        workdir: state.workdir,
        rewrite: state.rewrite,
        rate_limit: RATE.reduce(function (all, r) { all[r[0]] = Math.round(state.rate[r[0]] || 0); return all; }, {}),
        ip_deny: deny,
        protected: state.dirs.map(function (d) {
          return { path: d.path.trim(), realm: d.realm.trim() || 'Korumalı alan',
            users: d.users.map(function (u) { return u.password ? { name: u.name.trim(), password: u.password } : { name: u.name.trim() }; }) };
        }),
        error_pages: pages,
        hotlink: { enabled: form.querySelector('[name="hotlink_enabled"]').checked, allowed: allowed }
      };
    }

    function save(event) {
      event.preventDefault();
      if (state.busy) return;
      var body;
      try { body = collect(); } catch (e) { state.message = ''; state.error = e.message; paint(); return; }
      keep();
      state.busy = true; state.message = ''; state.error = ''; paint();
      request('PUT', base, body).then(function () {
        state.busy = false; state.message = t('Kurallar kaydedildi ve uygulandı.');
        return load();
      }).catch(function (e) {
        state.busy = false; state.error = e && e.message ? e.message : t('Kaydedilemedi'); paint();
      });
    }

    function dirEditor(dir, index) {
      var users = dir.users.map(function (user, ui) {
        return node('div', { class: 'wr-user' }, [
          node('input', { value: user.name, placeholder: t('kullanıcı'), maxlength: '32', 'aria-label': t('Kullanıcı adı'),
            oninput: function (e) { user.name = e.target.value; } }),
          node('input', { type: 'password', value: user.password, autocomplete: 'new-password', maxlength: '128',
            placeholder: user.existing ? t('değiştirmek için yazın') : t('şifre (en az 8)'), 'aria-label': t('Şifre'),
            oninput: function (e) { user.password = e.target.value; } }),
          node('button', { type: 'button', class: 'quiet', text: t('Kaldır'), disabled: dir.users.length < 2,
            onclick: function () { dir.users.splice(ui, 1); keep(); paint(); } })
        ]);
      });
      return node('div', { class: 'wr-dir' }, [
        node('div', { class: 'wr-row' }, [
          field(t('Dizin'), node('input', { value: dir.path, placeholder: '/yonetim', maxlength: '200',
            oninput: function (e) { dir.path = e.target.value; } }), t('/ yazarsanız tüm site korunur.')),
          field(t('Giriş penceresi başlığı'), node('input', { value: dir.realm, maxlength: '60',
            oninput: function (e) { dir.realm = e.target.value; } }))
        ]),
        node('div', { class: 'wr-users' }, users),
        node('div', { class: 'wr-actions' }, [
          node('button', { type: 'button', class: 'quiet', text: t('Kullanıcı ekle'), disabled: dir.users.length >= 20,
            onclick: function () { dir.users.push({ name: '', password: '', existing: false }); keep(); paint(); } }),
          node('button', { type: 'button', class: 'quiet danger', text: t('Dizini kaldır'),
            onclick: function () { state.dirs.splice(index, 1); keep(); paint(); } })
        ])
      ]);
    }

    function pageEditor(page, index) {
      var label = (CODES.filter(function (c) { return c[0] === page.code; })[0] || [page.code, ''])[1];
      return node('div', { class: 'wr-page' }, [
        node('div', { class: 'wr-row' }, [node('strong', { text: page.code + ' · ' + t(label) }),
          node('button', { type: 'button', class: 'quiet danger', text: t('Kaldır'),
            onclick: function () { state.pages.splice(index, 1); keep(); paint(); } })]),
        node('textarea', { rows: '8', spellcheck: 'false', 'aria-label': t('{kod} sayfası HTML', { kod: page.code }),
          value: page.html, oninput: function (e) { page.html = e.target.value; } })
      ]);
    }

    function paint() {
      if (!root) return;
      root.replaceChildren();
      if (!state.data) {
        root.appendChild(node('p', { class: state.error ? 'notice' : 'empty', text: state.error || t('Kurallar yükleniyor…') }));
        return;
      }
      var d = state.data;
      var used = state.pages.map(function (p) { return p.code; });
      var free = CODES.filter(function (c) { return used.indexOf(c[0]) < 0; });
      var picker = node('select', { 'aria-label': t('Hata kodu') }, free.map(function (c) {
        return node('option', { value: c[0], text: c[0] + ' · ' + t(c[1]) });
      }));
      var cfNote = d.cloudflare_proxy ? node('div', { class: 'notice' }, [node('strong', { text: t('Cloudflare proxy (turuncu bulut) algılandı') }),
        node('p', { text: t('Sunucu ziyaretçinin gerçek IP adresini Cloudflare\'in CF-Connecting-IP başlığından alır; engelleme turuncu bulut açıkken de çalışır.') })]) : null;
      var form = node('form', { class: 'wr-form', onsubmit: save }, [
        workdirSection(), rewriteSection(), rateSection(),
        section(t('IP adresi engelleme'), t('Her satıra bir IP adresi veya aralık (CIDR) yazın; bu adresler siteye erişemez (403).'), [
          cfNote,
          field(t('Engellenen adresler'), node('textarea', { name: 'ip_deny', rows: '4', spellcheck: 'false',
            placeholder: '203.0.113.7\n198.51.100.0/24', value: (d.ip_deny || []).join('\n') }))
        ]),
        section(t('Parola korumalı dizinler'), t('Dizine girerken tarayıcı kullanıcı adı ve şifre sorar. Şifreler yalnız şifrelenmiş olarak saklanır; panel onları gösteremez.'),
          state.dirs.map(dirEditor).concat([node('button', { type: 'button', class: 'quiet', text: t('Dizin ekle'), disabled: state.dirs.length >= 20,
            onclick: function () { state.dirs.push({ path: '', realm: 'Korumalı alan', users: [{ name: '', password: '', existing: false }] }); keep(); paint(); } })])),
        section(t('Özel hata sayfaları'), t('Seçtiğiniz durum kodlarında ziyaretçiye bu HTML gösterilir. Not: uygulamanın kendi ürettiği aynı koddaki sayfaların (ör. WordPress 404) yerini de alır.'),
          state.pages.map(pageEditor).concat([free.length ? node('div', { class: 'wr-actions' }, [picker,
            node('button', { type: 'button', class: 'quiet', text: t('Sayfa ekle'),
              onclick: function () { state.pages.push({ code: picker.value, html: picker.value === '404' ? SAMPLE : '' }); state.pages.sort(function (a, b) { return a.code < b.code ? -1 : 1; }); keep(); paint(); } })]) : null])),
        section(t('Hotlink koruması'), t('Başka sitelerin resim, video ve dosyalarınızı doğrudan kendi sayfalarına gömmesini engeller (403). Doğrudan ziyaretler ve aşağıdaki alan adları serbesttir.'), [
          node('label', { class: 'wr-check' }, [node('input', { type: 'checkbox', name: 'hotlink_enabled', checked: d.hotlink && d.hotlink.enabled }), ' ' + t('Hotlink korumasını aç')]),
          field(t('İzinli alan adları'), node('textarea', { name: 'hotlink_allowed', rows: '3', spellcheck: 'false',
            placeholder: 'partner.com\n*.cdn-ornegi.com', value: ((d.hotlink && d.hotlink.allowed) || []).join('\n') }),
          t('Kendi alan adınız ve takma adlarınız her zaman izinlidir.'))
        ]),
        state.error ? node('div', { class: 'notice danger' }, [node('p', { text: state.error })]) : null,
        state.message ? node('p', { class: 'wr-ok', role: 'status', text: state.message }) : null,
        d.last_error ? node('p', { class: 'form-error', text: t('Son uygulama hatası: {hata}', { hata: d.last_error }) }) : null,
        node('div', { class: 'wr-actions' }, [node('button', { type: 'submit', class: 'primary', disabled: state.busy,
          text: state.busy ? t('Uygulanıyor…') : t('Kaydet ve uygula') }),
          d.applied_at ? node('small', { class: 'muted', text: t('Son uygulama: {tarih}', { tarih: new Date(d.applied_at).toLocaleString('tr-TR') }) }) : null])
      ]);
      root.appendChild(form);
      if (state.folders || state.workdir) fillFolders();
      else if (state.data.site_kind === 'php') root.querySelector('[name="workdir"]').appendChild(node('option', { value: '', text: t('Yükleniyor…') }));
    }

    return {
      render: function (element) { root = element; paint(); load(); },
      destroy: function () { root = null; }
    };
  }

  function render(element, ctx) {
    var instance = createView(ctx || {});
    instance.render(element);
    return instance;
  }

  if (typeof window !== 'undefined' && window.KatmanDomainTabs &&
      typeof window.KatmanDomainTabs.register === 'function') {
    window.KatmanDomainTabs.register('webrules', { label: N_('Web Kuralları'), render: render });
  }
}());
