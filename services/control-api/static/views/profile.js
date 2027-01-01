/* Katman · Profilim sayfası.
 *
 * `GET /auth/profile` (kendi satırı), `GET /auth/sessions` (kendi oturumları)
 * ve `POST /auth/password` (mevcut parola onayı + isteğe bağlı oturum iptali)
 * kullanılır. Yanıtlarda token, hash veya parola yoktur.
 */
(function () {
  'use strict';

  var MIN_LENGTH = 12;

  function strength(value, username) {
    var text = String(value || '');
    var score = 0;
    if (text.length >= MIN_LENGTH) score += 1;
    if (text.length >= 16) score += 1;
    if (/[a-z]/.test(text) && /[A-Z]/.test(text)) score += 1;
    if (/[0-9]/.test(text)) score += 1;
    if (/[^A-Za-z0-9]/.test(text)) score += 1;
    if (username && text.toLowerCase().indexOf(String(username).toLowerCase()) >= 0) score = Math.min(score, 1);
    if (!text) score = 0;
    var label = score >= 5 ? t('Güçlü') : score >= 3 ? t('Orta') : t('Zayıf');
    var tone = score >= 5 ? 'ok' : score >= 3 ? 'warn' : 'bad';
    return { score: score, label: label, tone: tone };
  }

  function createView(ctx) {
    var state = {
      profile: null, sessions: null, mfa: null, error: '', busy: false,
      destroyed: false, showPassword: false
    };
    var root = null;

    function load(silent) {
      if (!silent) paint();
      return Promise.all([
        api('/auth/profile'),
        api('/auth/sessions').catch(function () { return null; }),
        api('/auth/2fa/status').catch(function () { return null; })
      ]).then(function (results) {
        if (state.destroyed) return;
        state.profile = results[0];
        state.sessions = results[1];
        state.mfa = results[2];
        state.error = '';
      }).catch(function (error) {
        if (error && error.name === 'AbortError') return;
        state.error = (error && error.message) || t('Profil alınamadı.');
      }).then(function () {
        if (!state.destroyed && root) paint();
      });
    }

    function accountCard() {
      var profile = state.profile || {};
      var user = profile.user || {};
      var mfa = profile.mfa || {};
      var last = profile.last_login;
      return '<section class="panel"><h3>' + esc(t('Hesap')) + '</h3><div class="detail-grid">' +
        '<div class="detail-item"><small>' + esc(t('Kullanıcı adı')) + '</small><strong>' + esc(user.username || (ctx.me && ctx.me.username) || '—') + '</strong></div>' +
        '<div class="detail-item"><small>' + esc(t('Rol')) + '</small><strong>' + esc(uiRoleLabel(user.role || (ctx.me && ctx.me.role))) + '</strong></div>' +
        '<div class="detail-item"><small>' + esc(t('E-posta')) + '</small><strong>' + esc(user.email || t('Tanımlı değil')) + '</strong></div>' +
        '<div class="detail-item"><small>' + esc(t('Hesap oluşturma')) + '</small><strong>' + esc(user.created_at ? date(user.created_at) : '—') + '</strong></div>' +
        '<div class="detail-item"><small>' + esc(t('Son giriş')) + '</small><strong>' + esc(last ? date(last.at) : t('Kayıt yok')) + '</strong></div>' +
        '<div class="detail-item"><small>' + esc(t('Son giriş IP')) + '</small><strong>' + esc(last && last.ip ? last.ip : '—') + '</strong></div>' +
        '<div class="detail-item"><small>' + esc(t('İki adımlı doğrulama')) + '</small><span class="pill ' + (mfa.enabled ? '' : 'warn') + '">' +
        esc(mfa.enabled ? t('Etkin') : t('Kurulmadı')) + '</span></div>' +
        '<div class="detail-item"><small>' + esc(t('Aktif oturum')) + '</small><strong>' + esc(String(profile.sessions || 0)) + '</strong></div>' +
        '</div><div class="row"><button type="button" class="quiet" data-go="security">' + esc(t('2FA yönetimi')) + '</button></div></section>';
    }

    /* Tercihler: GET/PUT /me/preferences through app.js (KatmanPrefsUi). The
       form applies immediately; the server row is the source of truth. */
    function prefsCard() {
      var prefs = window.KatmanPrefs ? window.KatmanPrefs.get() : { theme: 'system', language: 'tr', page_size: 25, landing_page: null };
      var ui = window.KatmanPrefsUi || {};
      var themeOpts = ['system', 'light', 'dark'].map(function (mode) {
        var label = ui.themeLabel ? ui.themeLabel(mode) : mode;
        if (mode === 'system') label = t('Sistem (cihaz ayarını izler)');
        return '<option value="' + esc(mode) + '"' + (prefs.theme === mode ? ' selected' : '') + '>' + esc(label) + '</option>';
      }).join('');
      var languages = ui.languages ? ui.languages() : [{ code: 'tr', label: 'Türkçe' }];
      var langOpts = languages.map(function (lang) {
        return '<option value="' + esc(lang.code) + '"' + (prefs.language === lang.code ? ' selected' : '') + '>' + esc(lang.label || lang.code) + '</option>';
      }).join('');
      var sizes = window.KatmanPrefs ? window.KatmanPrefs.pageSizes() : [10, 25, 50, 100];
      var sizeOpts = sizes.map(function (n) {
        return '<option value="' + esc(String(n)) + '"' + (prefs.page_size === n ? ' selected' : '') + '>' + esc(String(n)) + '</option>';
      }).join('');
      var pages = ui.landingOptions ? ui.landingOptions() : [];
      var known = pages.some(function (p) { return p.key === prefs.landing_page; });
      var landOpts = '<option value=""' + (!prefs.landing_page || !known ? ' selected' : '') + '>' + esc(t('Varsayılan (Anasayfa)')) + '</option>' +
        pages.map(function (p) {
          return '<option value="' + esc(p.key) + '"' + (prefs.landing_page === p.key ? ' selected' : '') + '>' + esc(p.label) + '</option>';
        }).join('');
      return '<section class="panel"><h3>' + esc(t('Tercihler')) + '</h3>' +
        '<form id="prof-prefs" class="formgrid" autocomplete="off">' +
        '<label>' + esc(t('Tema')) + '<select name="theme">' + themeOpts + '</select></label>' +
        '<label>' + esc(t('Dil')) + '<select name="language">' + langOpts + '</select></label>' +
        '<label>' + esc(t('Tablo satır sayısı')) + '<select name="page_size">' + sizeOpts + '</select></label>' +
        '<label>' + esc(t('Açılış sayfası')) + '<select name="landing_page">' + landOpts + '</select></label>' +
        '<p class="footnote">' + esc(t('Tercihler hesabınıza kaydedilir ve her cihazda uygulanır. Açılış sayfası, adres çubuğunda bir sayfa yoksa girişten sonra açılır.')) + '</p>' +
        '<p class="form-error" role="alert" data-prefs-error hidden></p>' +
        '<button type="submit" class="primary">' + esc(t('Tercihleri kaydet')) + '</button></form></section>';
    }

    function bindPrefs() {
      var form = root.querySelector('#prof-prefs');
      if (!form) return;
      var theme = form.querySelector('select[name="theme"]');
      // Theme previews immediately; the submit button stores everything.
      if (theme && window.KatmanTheme) theme.onchange = function () { window.KatmanTheme.set(theme.value); };
      form.onsubmit = function (event) {
        event.preventDefault();
        var errorBox = form.querySelector('[data-prefs-error]');
        errorBox.hidden = true;
        var data = new FormData(form);
        var patch = {
          theme: String(data.get('theme') || 'system'),
          language: String(data.get('language') || 'tr'),
          page_size: Number(data.get('page_size') || 25),
          landing_page: String(data.get('landing_page') || '') || null
        };
        if (!window.KatmanPrefsUi || state.busy) return;
        state.busy = true;
        var button = form.querySelector('button[type="submit"]');
        if (button) button.disabled = true;
        window.KatmanPrefsUi.save(patch).then(function () {
          tell(t('Tercihler kaydedildi.'));
        }).catch(function (error) {
          if (error && error.name === 'AbortError') return;
          errorBox.textContent = (error && error.message) || t('Tercihler kaydedilemedi.');
          errorBox.hidden = false;
        }).then(function () {
          state.busy = false;
          if (button) button.disabled = false;
        });
      };
    }

    function passwordCard() {
      return '<section class="panel"><div class="panel-head"><h3>' + esc(t('Parola değiştir')) + '</h3>' +
        '<span class="pill">' + esc(t('en az {n} karakter', { n: MIN_LENGTH })) + '</span></div>' +
        '<form id="prof-password" class="formgrid" autocomplete="off">' +
        '<label>' + esc(t('Mevcut parola')) + '<input type="password" name="current_password" required maxlength="256" autocomplete="current-password"></label>' +
        '<label>' + esc(t('Yeni parola')) + '<input type="password" name="new_password" required minlength="' + MIN_LENGTH + '" maxlength="256" autocomplete="new-password" data-prof-new></label>' +
        '<label>' + esc(t('Yeni parola (tekrar)')) + '<input type="password" name="confirm_password" required minlength="' + MIN_LENGTH + '" maxlength="256" autocomplete="new-password"></label>' +
        '<div class="strength" data-prof-strength><div class="strength-track"><span class="strength-fill" data-pct="0"></span></div><small>' + esc(t('Güç: {seviye}', { seviye: '—' })) + '</small></div>' +
        '<label class="check-field"><input type="checkbox" name="sign_out_others" checked> ' + esc(t('Diğer oturumları kapat')) + '</label>' +
        '<p class="footnote">' + esc(t('Değişiklik denetim kaydına yazılır. Diğer cihazlardaki oturumlar mevcut parolayla açılmış oturumlardır; bu sekmedeki oturum açık kalır.')) + '</p>' +
        '<p class="form-error" role="alert" data-prof-error hidden></p>' +
        '<button type="submit" class="primary">' + esc(t('Parolayı güncelle')) + '</button></form></section>';
    }

    function sessionsCard() {
      if (!state.sessions) return '<section class="panel"><h3>' + esc(t('Oturumlar')) + '</h3><p class="muted">' + esc(t('Oturum listesi alınamadı.')) + '</p></section>';
      var rows = (state.sessions.sessions || []).map(function (session) {
        return '<tr><td>' + (session.current ? '<span class="pill">' + esc(t('Bu cihaz')) + '</span>' : esc('#' + session.id)) + '</td>' +
          '<td>' + esc(date(session.created_at)) + '</td><td>' + esc(date(session.expires_at)) + '</td></tr>';
      }).join('');
      return '<section class="panel"><h3>' + esc(t('Oturumlar')) + ' <span class="pill">' + esc(uiFmtCount(state.sessions.total || 0)) + '</span></h3>' +
        (rows ? '<div class="tablewrap"><table><thead><tr><th>' + esc(t('Oturum')) + '</th><th>' + esc(t('Başlangıç')) + '</th><th>' + esc(t('Bitiş')) + '</th></tr></thead><tbody>' + rows + '</tbody></table></div>'
          : '<p class="muted">' + esc(t('Aktif oturum bulunamadı.')) + '</p>') +
        '<p class="footnote">' + esc(t('Oturum belirteçleri ve hash\'leri gösterilmez; yalnızca yaşam aralığı listelenir.')) + '</p></section>';
    }

    function paint() {
      if (!root) return;
      var user = (state.profile && state.profile.user) || {};
      root.innerHTML = uiPageHead(t('PROFİLİM'), t('Profilim'),
        t('Hesap bilgileri, tercihler, parola ve oturum güvenliği.'),
        '<button type="button" class="quiet" data-prof-logout>' + esc(t('Çıkış yap')) + '</button>') +
        (state.error ? '<div class="notice"><strong>' + esc(t('Profil alınamadı.')) + '</strong><p>' + esc(state.error) + '</p>' +
          '<button type="button" class="quiet" data-prof-reload>' + esc(t('Tekrar dene')) + '</button></div>' : '') +
        '<div class="dash-grid">' + accountCard() + prefsCard() + '</div>' +
        '<div class="dash-grid">' + passwordCard() + sessionsCard() + '</div>' +
        (user.username ? '' : uiSkeleton(2, 3));
      bind();
      uiPaintBars();
    }

    function bind() {
      if (!root) return;
      bindPrefs();
      var reload = root.querySelector('[data-prof-reload]');
      if (reload) reload.onclick = function () { load(); };
      var logout = root.querySelector('[data-prof-logout]');
      if (logout) logout.onclick = async function () {
        try { await api('/browser/logout', 'POST'); uiClearHash(); clearSession(); location.reload(); }
        catch (error) { tell((error && error.message) || t('Çıkış yapılamadı.'), true); }
      };
      var form = root.querySelector('#prof-password');
      if (!form) return;
      var nuevo = form.querySelector('[data-prof-new]');
      var meter = form.querySelector('[data-prof-strength]');
      function paintMeter() {
        var result = strength(nuevo.value, (state.profile && state.profile.user || {}).username || (ctx.me && ctx.me.username));
        var fill = meter.querySelector('.strength-fill');
        fill.dataset.pct = String(result.score * 20);
        fill.className = 'strength-fill ' + result.tone;
        fill.style.width = String(result.score * 20) + '%';
        meter.querySelector('small').textContent = t('Güç: {seviye}', { seviye: nuevo.value ? result.label : '—' });
      }
      nuevo.addEventListener('input', paintMeter);
      paintMeter();
      form.onsubmit = function (event) {
        event.preventDefault();
        var errorBox = form.querySelector('[data-prof-error]');
        var data = new FormData(form);
        var current = String(data.get('current_password') || '');
        var next = String(data.get('new_password') || '');
        var confirm = String(data.get('confirm_password') || '');
        errorBox.hidden = true;
        if (next !== confirm) { errorBox.textContent = t('Yeni parola ve tekrarı eşleşmiyor.'); errorBox.hidden = false; return; }
        if (next.length < MIN_LENGTH) { errorBox.textContent = t('Parola en az {n} karakter olmalı.', { n: MIN_LENGTH }); errorBox.hidden = false; return; }
        var username = (state.profile && state.profile.user || {}).username || '';
        if (username && next.toLowerCase().indexOf(username.toLowerCase()) >= 0) {
          errorBox.textContent = t('Parola kullanıcı adınızı içermemeli.'); errorBox.hidden = false; return;
        }
        if (state.busy) return;
        state.busy = true;
        var button = form.querySelector('button[type="submit"]');
        if (button) button.disabled = true;
        api('/auth/password', 'POST', {
          current_password: current,
          new_password: next,
          sign_out_others: Boolean(data.get('sign_out_others'))
        }).then(function () {
          tell(t('Parola güncellendi.'));
          form.reset();
          paintMeter();
          return load(true);
        }).catch(function (error) {
          errorBox.textContent = (error && error.message) || t('Parola güncellenemedi.');
          errorBox.hidden = false;
        }).then(function () {
          state.busy = false;
          if (button) button.disabled = false;
        });
      };
    }

    return {
      render: function (element) {
        root = element;
        paint();
        load(true);
        return { destroy: function () {
          state.destroyed = true;
          // An unsaved theme preview ends with the page.
          if (window.KatmanTheme && window.KatmanPrefs && window.KatmanTheme.pref() !== window.KatmanPrefs.get().theme) window.KatmanTheme.set(window.KatmanPrefs.get().theme);
        }, reload: function () { return load(true); } };
      }
    };
  }

  var page = {
    key: 'profile',
    label: N_('Profilim'),
    render: function (element, ctx) { return createView(ctx || {}).render(element); }
  };

  if (typeof window !== 'undefined') {
    if (window.KatmanPages && typeof window.KatmanPages.register === 'function') {
      window.KatmanPages.register('profile', page);
    } else {
      window.KatmanViews = window.KatmanViews || {};
      window.KatmanViews.profile = page;
    }
  }
}());
