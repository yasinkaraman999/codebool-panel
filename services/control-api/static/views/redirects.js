/* Katman · Yönlendirme ve Bakım sekmesi (alan adı detayı).
 *
 * Eski adresi yenisine gönderme (301/302) ve bakım modu. GET/PUT
 * /domains/{id}/redirects, PUT /domains/{id}/maintenance (web_rules_api.py).
 * Dinamik içerik metin olarak yazılır.
 */
(function () {
  'use strict';

  var KINDS = [['page', N_('Tek sayfa')], ['prefix', N_('Klasör ve içindekiler')], ['site', N_('Bütün site')],
    ['404', N_('Bulunamayan sayfalar (404)')]];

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
      if (child) el.appendChild(typeof child === 'string' ? document.createTextNode(child) : child);
    });
    return el;
  }

  function field(label, input, hint) {
    return node('label', { class: 'wr-field' }, [node('span', { text: label }), input,
      hint ? node('small', { class: 'muted', text: hint }) : null]);
  }

  function select(options, value, change) {
    return node('select', { onchange: function (e) { change(e.target.value); } }, options.map(function (o) {
      return node('option', { value: o[0], text: t(o[1]), selected: o[0] === value });
    }));
  }

  function createView(ctx) {
    var root = null;
    var request = (ctx.api && ctx.api.request) || ctx.request;
    var base = '/domains/' + encodeURIComponent(ctx.domainId);
    var state = { data: null, items: [], care: {}, busy: false, error: '', done: '', dirty: false };

    function load() {
      return request('GET', base + '/redirects').then(function (data) {
        var m = data.maintenance || {};
        state.data = data;
        state.items = data.redirects.map(function (x) { return Object.assign({}, x); });
        state.dirty = false;
        state.care = { title: m.title || '', message: m.message || '',
          ips: (m.enabled || (m.allow_ips || []).length ? m.allow_ips || [] : [data.your_ip].filter(Boolean)).join('\n') };
        paint();
      }).catch(function (e) { state.error = e.message || t('Yüklenemedi'); paint(); });
    }

    function send(path, body, done) {
      if (state.busy) return;
      state.busy = true; state.error = ''; state.done = ''; paint();
      request('PUT', base + path, body).then(function () {
        state.busy = false; state.done = done;
        /* Saving one card must not throw away what was typed in the other. */
        var items = state.items, dirty = state.dirty, care = state.care;
        return load().then(function () {
          if (path === '/maintenance' && dirty) { state.items = items; state.dirty = true; }
          if (path === '/redirects') state.care = care;
          paint();
        });
      }).catch(function (e) { state.busy = false; state.error = e.message; paint(); });
    }

    function care() {
      var on = Boolean(state.data.maintenance.enabled), c = state.care;
      function save(enabled) {
        send('/maintenance', { enabled: enabled, title: c.title, message: c.message,
          allow_ips: c.ips.split(/[\s,]+/).filter(Boolean) }, enabled ? t('Bakım modu açık.') : t('Bakım modu kapandı, site herkese açık.'));
      }
      return node('section', { class: 'panel wr-section' }, [
        node('div', { class: 'sftp-head' }, [node('h3', { text: t('Bakım modu') }),
          node('span', { class: 'pill ' + (on ? 'warn' : ''), text: on ? t('Site bakımda') : t('Site açık') })]),
        node('p', { class: 'muted', text: t('Açıkken ziyaretçi “bakımdayız” sayfası görür. Aşağıdaki IP adresleri siteyi normal görür. Arama motorlarına geçici olduğu bildirilir.') }),
        node('div', { class: 'wr-row' }, [
          field(t('Başlık'), node('input', { value: c.title, maxlength: '100', placeholder: t('Kısa bir bakım yapıyoruz'), oninput: function (e) { c.title = e.target.value; } }))]),
        field(t('Mesaj'), node('textarea', { rows: '3', maxlength: '2000', value: c.message,
          placeholder: t('Site kısa süre sonra yeniden açılacak.'), oninput: function (e) { c.message = e.target.value; } })),
        field(t('Siteyi görmeye devam edecek IP adresleri'), node('textarea', { rows: '2', spellcheck: 'false', value: c.ips,
          placeholder: '203.0.113.7', oninput: function (e) { c.ips = e.target.value; } }),
        state.data.your_ip ? t('Sizin adresiniz: {ip}. Her satıra bir adres.', { ip: state.data.your_ip }) : t('Her satıra bir adres.')),
        node('div', { class: 'wr-actions' }, on ? [
          node('button', { type: 'button', class: 'primary', text: t('Bakımı bitir'), onclick: function () { save(false); } }),
          node('button', { type: 'button', class: 'quiet', text: t('Metni ve adresleri güncelle'), onclick: function () { save(true); } })
        ] : [node('button', { type: 'button', class: 'primary', text: t('Siteyi bakıma al'), onclick: function () { save(true); } })])]);
    }

    function row(item, index) {
      var redraw = function () { state.dirty = true; paint(); };
      var set = function (key) { return function (e) { item[key] = e.target.value; state.dirty = true; }; };
      var aliases = state.data.aliases || [];
      var kinds = KINDS.filter(function (k) { return k[0] !== '404' || state.data.site_kind === 'php' || item.kind === '404'; });
      var from = null;
      if (item.kind === 'page' || item.kind === 'prefix') {
        from = field(item.kind === 'page' ? t('Eski adres') : t('Eski klasör'), node('input', { value: item.from, maxlength: '1000', spellcheck: 'false', autocomplete: 'off',
          placeholder: item.kind === 'page' ? '/eski-sayfa' : '/blog', oninput: set('from') }));
      } else if (item.kind === 'site' && aliases.length) {
        from = field(t('Hangi alan adı'), select([['', N_('Hepsi')]].concat(aliases.map(function (a) { return [a, a]; })), item.from,
          function (v) { item.from = v; state.dirty = true; }));
      }
      return node('div', { class: 'wr-dir' }, [
        node('div', { class: 'wr-row' }, [
          field(t('Ne yönlensin?'), select(kinds, item.kind, function (v) { item.kind = v; item.from = ''; item.keep = v === 'prefix' || v === 'site'; redraw(); })),
          from,
          field(t('Yeni adres'), node('input', { value: item.to, maxlength: '1000', spellcheck: 'false', autocomplete: 'off',
            placeholder: item.kind === 'site' ? 'https://yeni-site.com' : item.kind === '404' ? '/' : '/yeni-sayfa', oninput: set('to') })),
          field(t('Süresi'), select([['301', N_('Kalıcı (301)')], ['302', N_('Geçici (302)')]], String(item.code),
            function (v) { item.code = Number(v); state.dirty = true; }))]),
        node('div', { class: 'wr-actions' }, [
          item.kind === 'prefix' || item.kind === 'site' ? node('label', { class: 'wr-check' }, [
            node('input', { type: 'checkbox', checked: item.keep, onchange: function (e) { item.keep = e.target.checked; state.dirty = true; } }),
            ' ' + (item.kind === 'site' ? t('Aynı sayfaya gitsin (/iletisim → yeni sitede /iletisim)') : t('İçindeki sayfanın adı korunsun (/blog/yazi → yeni klasörde /yazi)'))]) : null,
          node('button', { type: 'button', class: 'quiet danger', text: t('Kaldır'), onclick: function () { state.items.splice(index, 1); redraw(); } })])]);
    }

    function redirects() {
      return node('form', { class: 'panel wr-section', onsubmit: function (e) {
        e.preventDefault();
        send('/redirects', { redirects: state.items }, t('Yönlendirmeler kaydedildi ve yayında.'));
      } }, [
        node('h3', { text: t('Yönlendirmeler') }),
        node('p', { class: 'muted', text: t('Eski adrese gelen ziyaretçiyi yeni adrese gönderir. Kalıcı olanı arama motorları ve tarayıcılar hatırlar; emin değilseniz önce geçici seçin.') }),
        state.items.length ? null : node('p', { class: 'empty', text: t('Yönlendirme yok.') })]
        .concat(state.items.map(row), [node('div', { class: 'wr-actions' }, [
          node('button', { type: 'button', class: 'quiet', text: t('Yönlendirme ekle'), disabled: state.items.length >= 200, onclick: function () {
            state.items.push({ kind: 'page', from: '', to: '', code: 301, keep: false }); state.dirty = true; paint();
          } }),
          state.items.length || state.data.redirects.length ? node('button', { type: 'submit', class: 'primary', text: t('Kaydet ve uygula') }) : null,
          state.dirty ? node('small', { class: 'muted', text: t('Kaydedilmemiş değişiklik var.') }) : null])]));
    }

    function paint() {
      if (!root) return;
      if (!state.data) {
        root.replaceChildren(node('p', { class: state.error ? 'notice' : 'empty', text: state.error || t('Yükleniyor…') }));
        return;
      }
      root.replaceChildren(node('div', { class: 'wr-form' }, [
        state.error ? node('div', { class: 'notice danger', role: 'alert' }, [node('p', { text: state.error })]) : null,
        state.busy ? node('p', { class: 'muted', role: 'status', text: t('Uygulanıyor…') }) : null,
        state.done ? node('p', { class: 'wr-ok', role: 'status', text: state.done }) : null,
        care(), redirects()]));
      if (state.busy) root.querySelectorAll('button').forEach(function (b) { b.disabled = true; });
    }

    return { render: function (element) { root = element; paint(); load(); }, destroy: function () { root = null; } };
  }

  window.KatmanDomainTabs.register('redirects', { label: N_('Yönlendirme ve Bakım'), render: function (element, ctx) {
    var view = createView(ctx || {});
    view.render(element);
    return view;
  } });
}());
