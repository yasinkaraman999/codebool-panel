/* Katman · White-label branding editor.
 *
 * Two mounts, one component:
 *  - the settings page (superadmin) edits the global brand and can switch to
 *    any reseller's brand;
 *  - the profile page edits the caller's own brand when the caller is a
 *    reseller (read-only summary for everybody else).
 *
 * The section is appended *below* the host page and re-attached when that page
 * repaints (settings.js rewrites its root on every tab change), so this module
 * owns no other file's markup. Values are escaped before interpolation; colors
 * are validated again here (client-side warning only, the API is the gate) and
 * preview swatches are painted through the CSSOM because CSP forbids inline
 * style attributes.
 */
(function () {
  'use strict';

  /* Onay diyaloğu: window.KatmanUI (app.js). Yoksa güvenli taraf: işlem yapılmaz. */
  function ask(opts) {
    return window.KatmanUI ? window.KatmanUI.confirm(opts) : Promise.resolve(false);
  }

  var MAX = { brand_name: 60, login_title: 120, login_subtitle: 240, footer_text: 160, support_email: 254 };
  var LABEL = { global: N_('Marka ve görünüm'), self: N_('Markam') };
  var TEXT_FIELDS = ['brand_name', 'login_title', 'login_subtitle', 'footer_text', 'support_email'];

  function hex(value) {
    return typeof value === 'string' && /^#[0-9a-fA-F]{6}$/.test(value)
      ? value.toLowerCase() : null;
  }

  function channel(value) {
    var v = value / 255;
    return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4);
  }

  function luminance(color) {
    var text = color.replace('#', '');
    return 0.2126 * channel(parseInt(text.slice(0, 2), 16)) +
      0.7152 * channel(parseInt(text.slice(2, 4), 16)) +
      0.0722 * channel(parseInt(text.slice(4, 6), 16));
  }

  function ratio(first, second) {
    var a = hex(first), b = hex(second || '#ffffff');
    if (!a || !b) return 0;
    var high = Math.max(luminance(a), luminance(b));
    var low = Math.min(luminance(a), luminance(b));
    return (high + 0.05) / (low + 0.05);
  }

  function safeLogo(url) {
    return typeof url === 'string' && /^\/ui\/brand\/[0-9a-fA-F-]{36}$/.test(url)
      ? url : null;
  }

  function fmtRatio(value) {
    return (Math.round(value * 10) / 10).toFixed(1) + ':1';
  }

  function csrfToken() {
    try {
      var match = document.cookie.split('; ').find(function (part) {
        return part.indexOf('control_csrf=') === 0;
      });
      return match ? decodeURIComponent(match.split('=')[1] || '') : '';
    } catch (e) { return ''; }
  }

  function uploadAsset(file, resellerId) {
    var body = new FormData();
    body.append('file', file);
    if (resellerId) body.append('reseller_id', resellerId);
    return fetch('/admin/branding/assets', {
      method: 'POST', credentials: 'same-origin', body: body,
      headers: { 'X-CSRF-Token': csrfToken() }
    }).then(function (response) {
      return response.json().catch(function () { return {}; }).then(function (data) {
        if (!response.ok) {
          throw new Error(typeof data.detail === 'string' ? data.detail : t('Görsel yüklenemedi.'));
        }
        return data;
      });
    });
  }

  function BrandEditor(host, mode, ctx) {
    var state = {
      loading: false, busy: false, error: '', destroyed: false,
      brand: null, defaults: null, assets: [], resellers: [],
      target: mode.kind === 'self' ? (ctx.me && ctx.me.id) || '' : ''
    };
    var root = host;

    function me() { return (ctx && ctx.me) || null; }
    function resellerId() { return mode.kind === 'self' ? state.target : (state.target || ''); }

    function endpoints() {
      var id = resellerId();
      if (id) {
        return {
          get: '/resellers/' + encodeURIComponent(id) + '/branding',
          put: '/resellers/' + encodeURIComponent(id) + '/branding',
          reset: '/resellers/' + encodeURIComponent(id) + '/branding/reset',
          reseller: id
        };
      }
      return {
        get: '/admin/branding', put: '/admin/branding',
        reset: '/admin/branding/reset', reseller: null
      };
    }

    function readOnly() {
      return mode.kind === 'self' && (!me() || me().role !== 'reseller');
    }

    function fallback() {
      return (state.defaults && state.defaults.name) ? state.defaults : {
        name: 'Katman Kontrol Paneli', primary_color: '#2472df',
        accent_color: '#2f8f74', logo_url: null, favicon_url: null,
        login_title: 'Her şey yerli yerinde.',
        login_subtitle: 'Sitelerinize ve ekibinize açılan kişisel çalışma alanınıza giriş yapın.',
        footer_text: 'Katman Kontrol Paneli', support_email: null
      };
    }

    /* The published row (or defaults) plus any unsaved upload state. */
    function current() {
      return Object.assign({}, fallback(), state.brand || {});
    }

    function load(silent) {
      if (state.loading || readOnly()) return;
      state.loading = true;
      if (!silent) paint();
      var jobs = [api(endpoints().get).catch(function (error) { return { __error: error }; })];
      if (mode.kind === 'global') jobs.push(api('/admin/branding').catch(function () { return null; }));
      Promise.all(jobs).then(function (results) {
        if (state.destroyed) return;
        var body = results[0] || {};
        var admin = results[1];
        state.error = body.__error ? (body.__error.message || t('Marka alınamadı.')) : '';
        if (!body.__error) {
          state.brand = body.brand || null;
          state.defaults = body.defaults || (admin && admin.defaults) || state.defaults;
          state.assets = body.assets || [];
        }
        if (admin) {
          state.resellers = (admin.resellers || []).map(function (row) {
            return { id: row.reseller_id, username: row.username };
          });
          if (!resellerId()) {
            state.brand = admin.global || state.brand;
            state.defaults = admin.defaults || state.defaults;
            /* The admin list is server-wide; the global editor must not show
             * (or offer to delete) another tenant's assets. */
            state.assets = (admin.assets || []).filter(function (asset) {
              return !asset.reseller_id;
            });
          }
        }
        state.loading = false;
        if (!state.destroyed) paint();
      });
    }

    function preview() {
      var b = current();
      var logo = safeLogo(b.logo_url);
      var primary = hex(b.primary_color) || '#2472df';
      var accent = hex(b.accent_color) || '#2f8f74';
      return '<div class="panel brand-preview" aria-label="' + esc(t('Marka önizlemesi')) + '">' +
        '<p class="eyebrow">' + esc(t('CANLI ÖNİZLEME')) + '</p>' +
        '<div class="row"><span class="logo" data-brand-preview="logo">' +
        (logo ? '<img class="brand-logo" src="' + esc(logo) + '" alt="">' : icon('layers')) +
        '</span><strong data-brand-preview="name">' + esc(b.name || '') + '</strong>' +
        '<span class="brand-dot" data-brand-preview="dot"></span></div>' +
        '<div class="login-card panel brand-preview-login">' +
        '<div class="login-symbol" data-brand-preview="symbol">' +
        (logo ? '<img class="brand-logo" src="' + esc(logo) + '" alt="">' : icon('lock')) + '</div>' +
        '<h3 data-brand-preview="title">' + esc(b.login_title || '') + '</h3>' +
        '<p class="muted" data-brand-preview="subtitle">' + esc(b.login_subtitle || '') + '</p>' +
        '<button type="button" class="primary" data-brand-preview="button" disabled>' + esc(t('Giriş yap')) + '</button>' +
        '<p class="footnote" data-brand-preview="footer">' + esc(b.footer_text || b.name || '') +
        (b.support_email ? ' · ' + esc(b.support_email) : '') + '</p></div>' +
        '<div class="row brand-chips">' +
        '<span class="pill" data-brand-preview="primary">' + esc(t('Ana renk {renk}', { renk: primary })) + '</span>' +
        '<span class="pill" data-brand-preview="accent">' + esc(t('Vurgu {renk}', { renk: accent })) + '</span></div>' +
        '<p class="footnote" data-brand-contrast="primary">' +
        esc(t('Ana renk / beyaz: {oran} (en az 3.0:1 gerekir)', { oran: fmtRatio(ratio(primary, '#ffffff')) })) + '</p>' +
        '<p class="footnote" data-brand-contrast="accent">' +
        esc(t('Vurgu / beyaz: {oran}', { oran: fmtRatio(ratio(accent, '#ffffff')) })) + '</p></div>';
    }

    function field(label, name, value, hint, kind) {
      var control = kind === 'color'
        ? '<div class="row"><input type="color" name="' + esc(name) + '" value="' + esc(value) +
          '" aria-label="' + esc(label) + '"><input type="text" name="' + esc(name) +
          '_hex" value="' + esc(value) + '" maxlength="7" pattern="#[0-9a-fA-F]{6}" autocomplete="off"></div>'
        : '<input type="text" name="' + esc(name) + '" value="' + esc(value || '') +
          '" maxlength="' + esc(String(MAX[name] || 120)) + '" autocomplete="off">';
      return '<label>' + esc(label) + control +
        (hint ? '<small>' + esc(hint) + '</small>' : '') + '</label>';
    }

    function formValues() {
      var b = current();
      return {
        brand_name: b.name || '',
        login_title: b.login_title || '',
        login_subtitle: b.login_subtitle || '',
        footer_text: b.footer_text || '',
        support_email: b.support_email || '',
        primary_color: hex(b.primary_color) || '#2472df',
        accent_color: hex(b.accent_color) || '#2f8f74'
      };
    }

    function editorForm() {
      var values = formValues();
      var b = current();
      var target = '';
      if (mode.kind === 'global') {
        var options = ['<option value="">' + esc(t('Global marka')) + '</option>'].concat(state.resellers.map(function (row) {
          return '<option value="' + esc(row.id) + '" ' + (state.target === row.id ? 'selected' : '') + '>' +
            esc(row.username) + '</option>';
        }));
        target = '<label>' + esc(t('Kapsam')) + '<select data-brand-target>' + options.join('') + '</select>' +
          '<small>' + esc(t('Global marka tüm kiracılar için varsayılandır; bayi markası yalnızca o bayiyi ve müşterilerini etkiler.')) + '</small></label>';
      }
      var logo = safeLogo(b.logo_url);
      return '<form id="brand-form" class="formgrid" novalidate>' + target +
        field(t('Marka adı'), 'brand_name', values.brand_name, t('Panel başlığı, e-posta alt bilgisi ve sekme başlığı.')) +
        field(t('Giriş başlığı'), 'login_title', values.login_title) +
        field(t('Giriş açıklaması'), 'login_subtitle', values.login_subtitle) +
        field(t('Alt bilgi'), 'footer_text', values.footer_text, t('Giriş ekranı alt satırı ve e-posta alt bilgisi.')) +
        field(t('Destek e-postası'), 'support_email', values.support_email, t('Boş bırakılabilir; e-posta şablonlarında görünür.')) +
        field(t('Ana renk'), 'primary_color', values.primary_color, t('Düğmeler ve bağlantılar.'), 'color') +
        field(t('Vurgu rengi'), 'accent_color', values.accent_color, t('Logo noktası ve ikincil vurgular.'), 'color') +
        '<div class="row brand-wide"><label>' + esc(t('Logo (PNG/JPEG/WebP, en fazla 512 KB)')) + '<input type="file" accept="image/png,image/jpeg,image/webp" data-brand-logo></label>' +
        '<button type="button" class="quiet" data-brand-logo-clear>' + esc(t('Logoyu kaldır')) + '</button>' +
        (logo ? '<button type="button" class="quiet" data-brand-favicon>' + esc(t('Favicon olarak kullan')) + '</button>' : '') +
        '</div>' +
        '<p class="form-error brand-wide" role="alert" data-brand-error hidden></p>' +
        '<p class="notice brand-wide" data-brand-notice hidden></p>' +
        '<div class="row brand-wide">' +
        '<button type="submit" class="primary" data-brand-save>' + esc(t('Kaydet')) + '</button>' +
        '<button type="button" class="quiet" data-brand-reset>' + esc(t('Varsayılana dön')) + '</button>' +
        '<button type="button" class="quiet" data-brand-reload>' + esc(t('Yenile')) + '</button></div></form>';
    }

    function assetsTable() {
      var rows = (state.assets || []).map(function (asset) {
        var used = state.brand && (state.brand.logo_asset_id === asset.id ||
          state.brand.favicon_asset_id === asset.id);
        return '<tr><td><img src="' + esc(safeLogo(asset.url) || '') + '" alt="" width="32" height="32"></td>' +
          '<td>' + esc(asset.filename) + '<br><small>' + esc(asset.mime) + ' · ' +
          esc(String(asset.width)) + '×' + esc(String(asset.height)) + ' · ' +
          esc(String(Math.round(asset.size / 1024))) + ' KB</small></td>' +
          '<td>' + (used ? '<span class="pill">' + esc(t('Kullanımda')) + '</span>'
            : '<span class="pill warn">' + esc(t('Boşta')) + '</span>') + '</td>' +
          '<td><button type="button" class="quiet" data-brand-asset-delete="' + esc(asset.id) + '" ' +
          (used ? 'disabled title="' + esc(t('Önce markadan referansı kaldırın')) + '"' : '') + '>' + esc(t('Sil')) + '</button></td></tr>';
      }).join('');
      return '<div class="tablewrap"><table><thead><tr><th>' + esc(t('Görsel')) + '</th><th>' + esc(t('Dosya')) + '</th><th>' + esc(t('Durum')) + '</th><th>' + esc(t('İşlem')) + '</th></tr></thead><tbody>' +
        (rows || '<tr><td colspan="4">' + esc(t('Yüklenmiş görsel yok.')) + '</td></tr>') + '</tbody></table></div>';
    }

    function paint() {
      if (!root || state.destroyed) return;
      var body;
      if (readOnly()) {
        var b = current();
        body = '<div class="notice"><p>' + esc(t('Marka ayarları yalnızca sistem yöneticisi ve bayiler tarafından düzenlenebilir.')) + ' ' +
          esc(t('Bu panelde geçerli marka: {marka}.')).replace('{marka}', function () { return '<strong>' + esc(b.name) + '</strong>'; }) + '</p></div>' + preview();
      } else {
        body = (state.error ? '<div class="notice"><strong>' + esc(t('Marka alınamadı.')) + '</strong><p>' +
            esc(state.error) + '</p></div>' : '') +
          '<div class="grid2"><div>' + editorForm() + '</div><div>' + preview() + '</div></div>' +
          '<h3>' + esc(t('Görseller')) + '</h3>' + assetsTable() +
          '<p class="footnote">' + esc(t('Yüklenen ama markaya bağlanmayan görseller bir saat sonra temizlenir. SVG kabul edilmez.')) + '</p>';
      }
      root.innerHTML = '<section class="panel brand-settings-panel"><div class="panelhead"><h2>' +
        esc(t(LABEL[mode.kind])) + '</h2>' + (state.busy ? '<span class="pill warn">' + esc(t('Kaydediliyor')) + '</span>' : '') +
        '</div>' + body + '</section>';
      paintPreviewColors();
      bind();
    }

    /* CSSOM color paint: CSP forbids inline style attributes in markup. */
    function paintPreviewColors() {
      if (!root) return;
      var b = current();
      var primary = hex(b.primary_color) || '#2472df';
      var accent = hex(b.accent_color) || '#2f8f74';
      var logo = root.querySelector('[data-brand-preview="logo"]');
      if (logo) logo.style.color = primary;
      var symbol = root.querySelector('[data-brand-preview="symbol"]');
      if (symbol) symbol.style.color = primary;
      var dot = root.querySelector('[data-brand-preview="dot"]');
      if (dot) dot.style.background = accent;
      var button = root.querySelector('[data-brand-preview="button"]');
      if (button) {
        button.style.background = primary;
        button.style.borderColor = primary;
      }
      var primaryChip = root.querySelector('[data-brand-preview="primary"]');
      if (primaryChip) { primaryChip.style.background = primary; primaryChip.style.color = '#ffffff'; }
      var accentChip = root.querySelector('[data-brand-preview="accent"]');
      if (accentChip) { accentChip.style.background = accent; accentChip.style.color = '#ffffff'; }
      var primaryNote = root.querySelector('[data-brand-contrast="primary"]');
      if (primaryNote) primaryNote.hidden = ratio(primary, '#ffffff') >= 3;
      var accentNote = root.querySelector('[data-brand-contrast="accent"]');
      if (accentNote) accentNote.hidden = ratio(accent, '#ffffff') >= 3;
    }

    function collect() {
      var form = root.querySelector('#brand-form');
      if (!form) return null;
      var values = {};
      TEXT_FIELDS.forEach(function (key) {
        var input = form.querySelector('[name="' + key + '"]');
        values[key] = input ? input.value : '';
      });
      ['primary_color', 'accent_color'].forEach(function (key) {
        var text = form.querySelector('[name="' + key + '_hex"]');
        values[key] = text ? text.value.trim().toLowerCase() : '';
      });
      var published = current();
      values.logo_asset_id = published.logo_asset_id || null;
      values.favicon_asset_id = published.favicon_asset_id || null;
      return values;
    }

    function setNotice(text, error) {
      var node = root.querySelector(error ? '[data-brand-error]' : '[data-brand-notice]');
      if (node) { node.textContent = text || ''; node.hidden = !text; }
      if (error && text) tell(text, true);
    }

    function bind() {
      if (!root) return;
      var form = root.querySelector('#brand-form');
      var target = root.querySelector('[data-brand-target]');
      if (target) target.onchange = function () {
        state.target = target.value || '';
        state.brand = null;
        state.assets = [];
        load(true);
      };
      ['primary_color', 'accent_color'].forEach(function (key) {
        var picker = root.querySelector('input[type="color"][name="' + key + '"]');
        var text = root.querySelector('[name="' + key + '_hex"]');
        if (!picker || !text) return;
        var sync = function (value) {
          if (!hex(value)) return;
          var clean = value.toLowerCase();
          picker.value = clean;
          text.value = clean;
          var live = current();
          if (key === 'primary_color') live.primary_color = clean; else live.accent_color = clean;
          state.brand = live;
          paintPreviewColors();
        };
        picker.oninput = function () { sync(picker.value); };
        text.oninput = function () { if (hex(text.value)) sync(text.value); };
      });
      var logoInput = root.querySelector('[data-brand-logo]');
      if (logoInput) logoInput.onchange = function () {
        var file = logoInput.files && logoInput.files[0];
        if (!file) return;
        uploadAsset(file, endpoints().reseller).then(function (asset) {
          var live = current();
          live.logo_asset_id = asset.id;
          live.logo_url = asset.url;
          state.brand = live;
          state.assets = [asset].concat(state.assets.filter(function (row) { return row.id !== asset.id; }));
          paint();
          tell(t('Logo yüklendi. Kaydet ile markaya bağlayın.'));
        }).catch(function (error) {
          tell((error && error.message) || t('Görsel yüklenemedi.'), true);
        });
      };
      var clearLogo = root.querySelector('[data-brand-logo-clear]');
      if (clearLogo) clearLogo.onclick = function () {
        var live = current();
        live.logo_asset_id = null; live.logo_url = null;
        state.brand = live; paint();
      };
      var favicon = root.querySelector('[data-brand-favicon]');
      if (favicon) favicon.onclick = function () {
        var live = current();
        live.favicon_asset_id = live.logo_asset_id || null;
        state.brand = live; paint();
        setNotice(t('Favicon seçildi. Kaydet ile uygulayın.'));
      };
      var reload = root.querySelector('[data-brand-reload]');
      if (reload) reload.onclick = function () { load(false); };
      var reset = root.querySelector('[data-brand-reset]');
      if (reset) reset.onclick = async function () {
        if (!await ask({ body: t('Marka varsayılan değerlere döndürülsün mü? Metin ve renkler silinir.'), confirmLabel: t('Varsayılana döndür'), danger: true })) return;
        reset.disabled = true;
        api(endpoints().reset, 'POST', {}).then(function () {
          state.brand = null;
          if (typeof brandLoad === 'function') brandLoad(true);
          tell(t('Marka varsayılana döndürüldü.'));
          load(true);
        }).catch(function (error) {
          reset.disabled = false;
          tell((error && error.message) || t('Sıfırlanamadı.'), true);
        });
      };
      if (form) form.onsubmit = function (event) {
        event.preventDefault();
        var values = collect();
        if (!values) return;
        if (hex(values.primary_color) === null || hex(values.accent_color) === null) {
          setNotice(t('Renkler #rrggbb biçiminde olmalı.'), true);
          return;
        }
        if (ratio(values.primary_color, '#ffffff') < 3) {
          setNotice(t('Ana renk beyaz metinle en az 3:1 kontrast sağlamalı.'), true);
          return;
        }
        var save = root.querySelector('[data-brand-save]');
        if (save) save.disabled = true;
        api(endpoints().put, 'PUT', values).then(function () {
          if (typeof brandLoad === 'function') brandLoad(true);
          tell(t('Marka kaydedildi.'));
          load(true);
        }).catch(function (error) {
          if (save) save.disabled = false;
          setNotice((error && error.message) || t('Marka kaydedilemedi.'), true);
        });
      };
      root.querySelectorAll('[data-brand-asset-delete]').forEach(function (button) {
        button.onclick = async function () {
          if (!await ask({ body: t('Bu görsel silinsin mi?'), danger: true })) return;
          button.disabled = true;
          api('/admin/branding/assets/' + encodeURIComponent(button.dataset.brandAssetDelete), 'DELETE')
            .then(function () { tell(t('Görsel silindi.')); load(true); })
            .catch(function (error) {
              button.disabled = false;
              tell((error && error.message) || t('Görsel silinemedi.'), true);
            });
        };
      });
    }

    return {
      mount: function () { if (readOnly()) paint(); else load(false); },
      load: load,
      destroy: function () { state.destroyed = true; }
    };
  }

  /* Append the editor below an existing page module and keep it attached when
   * that page rewrites its root (settings.js does this on every tab switch). */
  function wrapPage(key, mode) {
    var registry = window.KatmanPages;
    if (!registry || typeof registry.get !== 'function' || typeof registry.register !== 'function') return;
    var original = registry.get(key);
    if (!original || original.__brandWrapped) return;
    registry.register(key, {
      key: key,
      label: original.label,
      __brandWrapped: true,
      render: function (element, ctx) {
        var instance = null;
        try { instance = original.render(element, ctx) || null; } catch (e) { instance = null; }
        var box = document.createElement('div');
        box.className = 'brand-settings';
        element.appendChild(box);
        var editor = BrandEditor(box, mode, ctx || {});
        editor.mount();
        function sync() {
          var panel = element.querySelector('.settings-panel');
          box.hidden = Boolean(panel) && panel.dataset.section !== 'brand';
        }
        sync();
        var observer = new MutationObserver(function () {
          if (!box.isConnected && element.isConnected) {
            element.appendChild(box);
            editor.load(true);
          }
          sync();
        });
        observer.observe(element, { childList: true });
        return {
          destroy: function () {
            observer.disconnect();
            editor.destroy();
            if (instance && typeof instance.destroy === 'function') instance.destroy();
          },
          reload: function () {
            editor.load(true);
            return instance && typeof instance.reload === 'function' ? instance.reload() : undefined;
          }
        };
      }
    });
  }

  if (typeof window !== 'undefined') {
    wrapPage('settings', { kind: 'global' });
    wrapPage('profile', { kind: 'self' });
    window.KatmanBrand = {
      contrast: ratio,
      reload: function () {
        return typeof brandLoad === 'function' ? brandLoad(true) : Promise.resolve(null);
      },
      mounts: ['settings', 'profile']
    };
  }
}());
