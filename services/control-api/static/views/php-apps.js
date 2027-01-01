/* Katman · PHP sitesinin içine WordPress ya da Laravel (docs/php-apps.md).
 *
 * - Sihirbaz: PHP seçilince “İçine ne kurulsun?” alanı (views/site-type.js çağırır).
 * - Kutu: PHP sitesinin panosunda ve WordPress sekmesinde; boş siteye kurulum,
 *   süren kurulumun durumu ve sonucu (GET/POST/DELETE /domains/{id}/php-app).
 */
(function () {
  'use strict';

  var APPS = { wordpress: 'WordPress', laravel: 'Laravel' };
  /* php_apps_api.LARAVEL_PHP ile aynı. */
  var LARAVEL_PHP = '8.2';
  var LOCALES = [['tr_TR', 'Türkçe'], ['en_US', 'English'], ['de_DE', 'Deutsch'], ['fr_FR', 'Français'], ['es_ES', 'Español']];
  var FIELDS = ['app', 'wp_title', 'wp_user', 'wp_email', 'wp_locale'];

  function e(value) {
    return String(value == null ? '' : value).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }
  function older(version, than) {
    var a = String(version || '').split('.').map(Number), b = than.split('.').map(Number);
    return Boolean(version) && (a[0] < b[0] || a[0] === b[0] && (a[1] || 0) < b[1]);
  }

  /* -- form ---------------------------------------------------------------- */
  function wordpressFields(v) {
    var input = function (name, text, more, hint) {
      return '<label class="field"><span>' + e(text) + '</span><input name="' + name + '" autocomplete="off" spellcheck="false" value="' + e(v[name] || '') + '" '
        + more + '>' + (hint ? '<small>' + e(hint) + '</small>' : '') + '</label>';
    };
    return '<div class="wizard-grid pa-fields">'
      + input('wp_title', t('Site başlığı'), 'maxlength="200"', t('Boş kalırsa alan adı yazılır; sonra değiştirilebilir.'))
      + input('wp_user', t('Yönetici kullanıcı adı'), 'maxlength="60"', t('WordPress’e bu adla girilir. Parolayı panel üretir.'))
      + input('wp_email', t('Yönetici e-postası'), 'type="email" maxlength="254"')
      + '<label class="field"><span>' + e(t('Dil')) + '</span><select name="wp_locale">' + LOCALES.map(function (x) {
        return '<option value="' + x[0] + '"' + (x[0] === (v.wp_locale || 'tr_TR') ? ' selected' : '') + '>' + e(x[1]) + '</option>';
      }).join('') + '</select></label></div>';
  }
  function details(v, version) {
    if (v.app === 'wordpress') return wordpressFields(v);
    if (v.app !== 'laravel') return '';
    return older(version, LARAVEL_PHP)
      ? '<p class="form-error st-why">' + e(t('Laravel için PHP {surum} ya da üstünü seçin.', { surum: LARAVEL_PHP })) + '</p>'
      : '<p class="muted st-why">' + e(t('Proje, veritabanı ve .env dosyası hazır gelir; site /public klasöründen açılır.')) + '</p>';
  }
  /* The choice inside the wizards; `v` holds the values typed so far. */
  function chooser(v) {
    return '<label class="field"><span>' + e(t('İçine ne kurulsun?')) + '</span><select name="app"><option value="">' + e(t('Boş site')) + '</option>'
      + Object.keys(APPS).map(function (key) { return '<option value="' + key + '"' + (v.app === key ? ' selected' : '') + '>' + APPS[key] + '</option>'; }).join('')
      + '</select></label>';
  }
  function read(root, v) {
    FIELDS.forEach(function (name) { var f = root.querySelector('[name="' + name + '"]'); if (f) v[name] = f.value; });
    return v;
  }
  /* What is wrong with the choice, or ''. */
  function problem(v, version) {
    if (v.app === 'laravel' && older(version, LARAVEL_PHP)) return t('Laravel için PHP {surum} ya da üstünü seçin.', { surum: LARAVEL_PHP });
    if (v.app !== 'wordpress') return '';
    if (!/^[A-Za-z0-9._@-]{1,60}$/.test((v.wp_user || '').trim())) return t('WordPress yönetici adını yazın; harf, rakam ve . _ @ - kullanılır.');
    if (!/^[^@\s<>]+@[^@\s<>]+[.][A-Za-z]{2,24}$/.test((v.wp_email || '').trim())) return t('WordPress yöneticisi için geçerli bir e-posta yazın.');
    return '';
  }
  function order(v) {
    if (!APPS[v.app]) return null;
    return v.app === 'laravel' ? { app: v.app } : { app: v.app, title: (v.wp_title || '').trim(), admin_user: (v.wp_user || '').trim(),
      admin_email: (v.wp_email || '').trim(), locale: v.wp_locale || 'tr_TR' };
  }

  /* -- box on the site's page ----------------------------------------------- */
  function button(key, text, kind) { return '<button type="button" class="' + (kind || 'quiet') + '" data-pa="' + key + '">' + e(text) + '</button>'; }
  function panel(title, pill, text, body, buttons, tone) {
    return '<section class="pa-box' + (tone ? ' ' + tone : '') + '"><div class="pa-line"><div class="st-main"><div class="st-head"><strong>' + e(title) + '</strong>'
      + (pill ? '<span class="pill ' + pill[1] + '">' + e(pill[0]) + '</span>' : '') + '</div>' + (text ? '<small>' + e(text) + '</small>' : '') + '</div>'
      + (buttons ? '<div class="st-actions">' + buttons + '</div>' : '') + '</div>' + (body || '') + '</section>';
  }

  /* options.only: a single application (WordPress tab); options.done(): called when an installation has ended. */
  function mount(host, id, options) {
    var opts = options || {}, base = '/domains/' + encodeURIComponent(id) + '/php-app', data = null, form = null, login = null, timer = null,
      failure = '', busy = false, was = '', misses = 0;
    var staff = me && me.role !== 'customer';

    function html() {
      var run = data && data.install, name = run && APPS[run.app];
      if (login) {
        return panel(t('WordPress giriş bilgileri'), null, t('Parola yalnız şimdi görünür; panelde saklanmaz. Kaydetmeden kapatmayın.'),
          '<dl class="node-facts pa-login"><div><dt>' + e(t('Giriş adresi')) + '</dt><dd><a href="' + e(login.url) + '" target="_blank" rel="noopener noreferrer">' + e(login.url) + '</a></dd></div>'
          + '<div><dt>' + e(t('Kullanıcı')) + '</dt><dd><code>' + e(login.user) + '</code></dd></div><div><dt>' + e(t('Parola')) + '</dt><dd><code>' + e(login.password) + '</code></dd></div></dl>'
          + '<div class="row">' + button('copy', t('Parolayı kopyala'), 'primary') + button('close', t('Kaydettim, kapat')) + '</div>', '');
      }
      if (run && (run.status === 'waiting' || run.status === 'running')) {
        return panel(t('{ad} kuruluyor', { ad: name }), [run.status === 'waiting' ? t('Site hazırlanıyor') : t('Çalışıyor'), 'warn'],
          t('Bu sayfayı kapatabilirsiniz; kurulum sunucuda sürer.'), run.output ? '<pre class="cmd-out pa-log" tabindex="0">' + e(run.output) + '</pre>' : '');
      }
      if (form) {
        return panel(t('{ad} kur', { ad: APPS[form.app] }), null, form.app === 'laravel'
          ? t('Proje, veritabanı ve .env dosyası hazır gelir; site /public klasöründen açılır.') : t('Veritabanı kendiliğinden açılır.'),
          (form.app === 'wordpress' ? wordpressFields(form) : '') + '<p class="form-error" role="alert"' + (failure ? '' : ' hidden') + '>' + e(failure) + '</p>'
          + '<div class="row">' + button('install', t('Kur'), 'primary') + button('cancel', t('Vazgeç')) + '</div>', '');
      }
      if (run && run.status === 'failed') {
        return panel(t('{ad} kurulamadı', { ad: name }), [t('Hata'), 'bad'], run.message, (run.output ? '<details class="pa-more"><summary>' + e(t('Kurulum çıktısı'))
          + '</summary><pre class="cmd-out pa-log" tabindex="0">' + e(run.output) + '</pre></details>' : ''),
          staff ? (data.empty ? button('again', t('Yeniden dene'), 'primary') : '') + button('close', t('Kapat')) : '', 'bad');
      }
      if (run && run.status === 'done' && staff) {
        return panel(t('{ad} kuruldu', { ad: name + (run.version ? ' ' + run.version : '') }), [t('Hazır'), ''], run.message
          || (run.app === 'laravel' ? t('Proje dosyaları Dosyalar’da; site /public klasöründen açılıyor.') : t('Düğme yeni bir yönetici parolası üretir ve bir kez gösterir.')), '',
          (run.login ? button('login', t('Giriş bilgilerini göster'), 'primary') : '') + button('close', t('Kapat')), run.message ? 'bad' : '');
      }
      if (data && data.empty) {
        return panel(t('Site klasörü boş'), null, opts.only ? t('WordPress kurulunca veritabanı kendiliğinden açılır.') : t('Dosyalarınızı yükleyin ya da hazır bir kurulumla başlayın.'), '',
          Object.keys(APPS).filter(function (key) { return !opts.only || opts.only === key; }).map(function (key) {
            return button(key, t('{ad} kur', { ad: APPS[key] }), opts.only ? 'primary' : 'quiet');
          }).join(''));
      }
      return opts.other && data && !run ? panel(t('WordPress kurulu değil'), null, opts.other, '', '') : '';
    }

    function paint() {
      if (!host.isConnected) return;
      var log = host.querySelector('.pa-log'), end = !log || log.scrollTop + log.clientHeight >= log.scrollHeight - 30, open = host.querySelector('.pa-more');
      open = Boolean(open && open.open);
      host.innerHTML = html();
      log = host.querySelector('.pa-log');
      if (log && end) log.scrollTop = log.scrollHeight;
      if (open && host.querySelector('.pa-more')) host.querySelector('.pa-more').open = true;
      host.querySelectorAll('[data-pa]').forEach(function (b) { b.disabled = busy; b.onclick = function () { act(b.dataset.pa); }; });
    }
    function load() {
      clearTimeout(timer);
      return api(base).then(function (next) {
        data = next; misses = 0;
        var state = next.install ? next.install.status : '';
        if ((state === 'done' || state === 'failed') && (was === 'running' || was === 'waiting') && opts.done) opts.done(state);
        was = state;
      }).catch(function () { misses += 1; /* the web server reloads while a site is made: ask again */ }).then(function () {
        if (!host.isConnected) return;
        if (!form && !login) paint();
        if (was === 'waiting' || was === 'running' || data && data.wait || misses && misses < 20) timer = setTimeout(load, 3000);
      });
    }
    function send(work) {
      if (busy) return;
      busy = true; failure = '';
      host.querySelectorAll('[data-pa]').forEach(function (b) { b.disabled = true; });
      work.catch(function (error) { if (form) failure = error.message; else tell(error.message, true); }).then(function () { busy = false; paint(); });
    }
    function act(key) {
      var run = data && data.install;
      if (APPS[key]) { form = { app: key, wp_email: me && me.email || '' }; failure = ''; return paint(); }
      if (key === 'again') {
        var o = run.options || {};
        form = { app: run.app, wp_title: o.title, wp_user: o.admin_user, wp_email: o.admin_email, wp_locale: o.locale };
        failure = ''; return paint();
      }
      if (key === 'cancel') { form = null; return paint(); }
      if (key === 'install') {
        read(host, form);
        failure = problem(form);
        if (failure) return paint();
        return send(api(base, 'POST', order(form)).then(function () { form = null; was = 'waiting'; return load(); }));
      }
      if (key === 'login') return send(api(base + '/login', 'POST').then(function (out) { login = out; }));
      if (key === 'copy') {
        return navigator.clipboard.writeText(login.password).then(function () { tell(t('Parola panoya kopyalandı.')); },
          function () { tell(t('Kopyalanamadı; metni seçip elle kopyalayın.'), true); });
      }
      if (key === 'close') { login = null; return send(api(base, 'DELETE').then(load)); }
    }
    return load();
  }

  window.KatmanPhpApps = { APPS: APPS, chooser: chooser, details: details, read: read, problem: problem, order: order, mount: mount };
})();
