/* Katman · SFTP sekmesi (alan adı detayı).
 *
 * FileZilla, WinSCP, VS Code gibi programlarla site dosyalarına bağlanmak için
 * hesaplar. GET/POST/PATCH/DELETE /domains/{id}/sftp (sftp_api.py). Parola
 * yalnız üretildiği anda gösterilir. Dinamik içerik metin olarak yazılır.
 */
(function () {
  'use strict';

  var TERMS = [['', N_('Süresiz')], ['1', N_('1 gün')], ['7', N_('7 gün')], ['30', N_('30 gün')], ['365', N_('1 yıl')]];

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
    return node('label', { class: 'wr-field' }, [node('span', { text: label }), input,
      hint ? node('small', { class: 'muted', text: hint }) : null]);
  }

  function when(value) {
    return new Date(typeof value === 'number' ? value * 1000 : value).toLocaleString('tr-TR', { dateStyle: 'short', timeStyle: 'short' });
  }

  function button(label, kind, handler, disabled) {
    return node('button', { type: 'button', class: kind || 'quiet', text: label, onclick: handler, disabled: disabled });
  }

  function createView(ctx) {
    var root = null;
    var request = (ctx.api && ctx.api.request) || ctx.request;
    var base = '/domains/' + encodeURIComponent(ctx.domainId) + '/sftp';
    var state = { data: null, error: '', busy: false, secret: null, open: null };

    function load() {
      return request('GET', base).then(function (data) { state.data = data; paint(); })
        .catch(function (e) { state.error = e.message || t('Yüklenemedi'); paint(); });
    }

    /* One change at a time; the server answers when the account really works. */
    function act(promise, done) {
      state.busy = true; state.error = ''; paint();
      return promise.then(function (result) { state.busy = false; if (done) done(result); return load(); })
        .catch(function (e) { state.busy = false; state.error = e.message; return load(); });
    }

    function copyRow(label, value) {
      return node('div', { class: 'sftp-copy' }, [node('span', { class: 'muted', text: label }), node('code', { text: value }),
        button(t('Kopyala'), 'quiet', function (e) {
          var target = e.currentTarget;
          navigator.clipboard.writeText(value).then(function () { target.textContent = t('Kopyalandı'); });
        })]);
    }

    function connection() {
      var d = state.data, s = state.secret;
      return node('section', { class: 'panel wr-section' }, [
        node('h3', { text: s ? t('Hesap hazır') : t('Bağlantı bilgileri') }),
        s && s.password ? node('div', { class: 'notice' }, [node('p', { text: t('Parola yalnız şimdi gösteriliyor. Kopyalayıp güvenli bir yere kaydedin; unutulursa yenisi üretilir.') })]) : null,
        node('div', { class: 'sftp-conn' }, [
          copyRow(t('Protokol'), 'SFTP'),
          d.server ? copyRow(t('Sunucu'), d.server) : null,
          copyRow(t('Port'), String(d.port)),
          s ? copyRow(t('Kullanıcı adı'), s.name) : null,
          s && s.password ? copyRow(t('Parola'), s.password) : null]),
        node('p', { class: 'muted', text: t('FileZilla: Dosya › Site Yöneticisi › Yeni site; protokol olarak “SFTP - SSH File Transfer Protocol” seçin. Bağlanınca “{klasor}” sitenin dosyalarıdır, “storage” ise depolama alanı.', { klasor: d.folder }) }),
        d.fingerprint ? node('p', { class: 'muted sftp-print', text: t('İlk bağlantıda program sunucu anahtarını sorar, şu olmalı: {iz}', { iz: d.fingerprint }) }) : null,
        s ? node('div', { class: 'wr-actions' }, [button(t('Kaydettim, kapat'), 'primary', function () { state.secret = null; paint(); })]) : null]);
    }

    function form(item) {
      var name = node('input', { maxlength: '12', required: true, pattern: '[a-z0-9]{2,12}', placeholder: 'ajans', autocomplete: 'off', spellcheck: 'false' });
      var terms = item ? [[' ', item.expires_at ? t('Değiştirme') + ' (' + when(item.expires_at) + ')' : t('Süresiz')]].concat(TERMS.slice(item.expires_at ? 0 : 1)) : TERMS;
      var days = node('select', {}, terms.map(function (x) { return node('option', { value: x[0], text: t(x[1]) }); }));
      var allow = node('textarea', { rows: '2', spellcheck: 'false', placeholder: '203.0.113.7', value: item ? item.allow_from.join('\n') : '' });
      var key = node('textarea', { rows: '2', spellcheck: 'false', maxlength: '3000', placeholder: 'ssh-ed25519 AAAA…' });
      var drop = node('input', { type: 'checkbox' });
      return node('form', { class: 'wr-dir', onsubmit: function (event) {
        event.preventDefault();
        var body = { allow_from: allow.value.split(/[\s,]+/).filter(Boolean) };
        if (item) {
          if (days.value !== ' ') body.days = Number(days.value) || 0;
          if (key.value.trim()) body.public_key = key.value; else if (drop.checked) body.public_key = '';
          act(request('PATCH', base + '/' + item.id, body), function () { state.open = null; });
          return;
        }
        body.name = name.value.trim();
        body.public_key = key.value;
        if (days.value) body.days = Number(days.value);
        act(request('POST', base, body), function (made) { state.open = null; state.secret = made; });
      } }, [
        node('div', { class: 'wr-row' }, [
          item ? null : field(t('Hesap adı'), name, t('Kullanıcı adı {ornek} gibi olur. Küçük harf ve rakam.', { ornek: state.data.name_prefix + 'ajans' })),
          field(t('Ne kadar açık kalsın?'), days, t('Süre dolunca hesap kendiliğinden kapanır.'))]),
        field(t('Yalnız bu IP adreslerinden (isteğe bağlı)'), allow, t('Boş bırakırsanız her yerden bağlanılır. Her satıra bir adres.')),
        node('details', {}, [node('summary', { text: t('Parola yerine SSH anahtarı (isteğe bağlı)') }),
          field(t('Açık anahtar (.pub)'), key, item && item.has_key ? t('Kayıtlı bir anahtar var; yenisini yazarsanız onun yerine geçer.') : t('Anahtar yazarsanız parola üretilmez.')),
          item && item.has_key ? node('label', { class: 'wr-check' }, [drop, ' ' + t('Kayıtlı anahtarı kaldır')]) : null]),
        node('div', { class: 'wr-actions' }, [
          node('button', { type: 'submit', class: 'primary', text: item ? t('Kaydet') : t('Hesabı aç') }),
          button(t('Vazgeç'), 'quiet', function () { state.open = null; paint(); })])]);
    }

    function row(item) {
      var live = item.enabled && !item.expired;
      var facts = [item.has_key ? (item.has_password ? t('anahtar ve parola') : t('anahtar')) : t('parola'),
        item.allow_from.length ? t('yalnız {ip}', { ip: item.allow_from.join(', ') }) : t('her yerden'),
        item.expires_at ? (item.expired ? t('süresi doldu: {tarih}', { tarih: when(item.expires_at) }) : t('{tarih} tarihinde kapanır', { tarih: when(item.expires_at) })) : t('süresiz'),
        item.last_login_at ? t('son giriş {tarih}, {ip}', { tarih: when(item.last_login_at), ip: item.last_login_ip }) : t('henüz giriş yok')];
      var url = base + '/' + item.id;
      return node('div', { class: 'sftp-row' }, [
        node('div', { class: 'sftp-head' }, [node('strong', { text: item.name }),
          node('span', { class: 'pill ' + (live ? '' : 'bad'), text: live ? t('Açık') : item.expired ? t('Süresi doldu') : t('Kapalı') })]),
        node('p', { class: 'muted', text: facts.join(' · ') }),
        node('div', { class: 'wr-actions' }, [
          button(t('Yeni parola'), 'quiet', function () {
            uiConfirm({ title: N_('Yeni parola üretilsin mi?'), body: t('{ad} hesabının eski parolası çalışmaz olur, açık bağlantıları kapanır.', { ad: item.name }), confirmLabel: N_('Üret') }).then(function (ok) {
              if (ok) act(request('POST', url + '/password'), function (made) { state.secret = made; });
            });
          }),
          button(t('Düzenle'), 'quiet', function () { state.open = state.open === item.id ? null : item.id; paint(); }),
          item.expired ? null : button(item.enabled ? t('Kapat') : t('Aç'), 'quiet', function () { act(request('PATCH', url, { enabled: !item.enabled })); }),
          button(t('Sil'), 'quiet danger', function () {
            uiConfirm({ title: N_('SFTP hesabı silinsin mi?'), body: t('{ad} artık bağlanamaz. Yüklediği dosyalar sitede kalır.', { ad: item.name }), confirmLabel: N_('Sil'), danger: true }).then(function (ok) {
              if (ok) act(request('DELETE', url), function () { state.secret = null; });
            });
          })]),
        state.open === item.id ? form(item) : null]);
    }

    function paint() {
      if (!root) return;
      var d = state.data;
      if (!d) {
        root.replaceChildren(node('p', { class: state.error ? 'notice' : 'empty', text: state.error || t('Yükleniyor…') }));
        return;
      }
      if (!d.supported) {
        root.replaceChildren(node('p', { class: 'empty', text: t('SFTP yalnız PHP sitelerinde var. Bu sitenin kodu “Dağıtım” ya da “Git” sekmesinden yayınlanır.') }));
        return;
      }
      var add = state.open === 'new' ? form(null) : d.can_add
        ? node('div', { class: 'wr-actions' }, [button(t('SFTP hesabı aç'), 'primary', function () { state.open = 'new'; paint(); })])
        : node('p', { class: 'muted', text: d.limit === 0 ? t('Planınızda SFTP kapalı. Açılması için yöneticinizle görüşün.') : t('SFTP hesabı sınırına ulaşıldı ({n}).', { n: d.limit }) });
      root.replaceChildren(node('div', { class: 'wr-form' + (state.busy ? ' is-busy' : '') }, [
        state.error ? node('div', { class: 'notice danger', role: 'alert' }, [node('p', { text: state.error })]) : null,
        state.busy ? node('p', { class: 'muted', role: 'status', text: t('Uygulanıyor…') }) : null,
        state.secret || d.accounts.length ? connection() : null,
        node('section', { class: 'panel wr-section' }, [node('h3', { text: t('SFTP hesapları') }),
          node('p', { class: 'muted', text: t('Site dosyalarına FileZilla, WinSCP ya da VS Code ile bağlanmak için. Hesap yalnız bu sitenin klasörünü görür; komut çalıştıramaz, panele giremez.') }),
          d.accounts.length ? null : node('p', { class: 'empty', text: t('Hesap yok, SFTP bu site için kapalı.') })]
          .concat(d.accounts.map(row), [add])),
        d.log.length ? node('section', { class: 'panel wr-section' }, [node('h3', { text: t('Son girişler') }),
          node('ul', { class: 'sftp-log' }, d.log.map(function (x) {
            return node('li', {}, [node('span', { class: 'pill ' + (x.ok ? '' : 'bad'), text: x.ok ? t('Girdi') : t('Reddedildi') }),
              ' ' + when(x.time) + ' · ' + x.name + ' · ' + x.ip]);
          }))]) : null]));
      if (state.busy) root.querySelectorAll('button').forEach(function (b) { b.disabled = true; });
    }

    return { render: function (element) { root = element; paint(); load(); }, destroy: function () { root = null; } };
  }

  window.KatmanDomainTabs.register('sftp', { label: 'SFTP', render: function (element, ctx) {
    var view = createView(ctx || {});
    view.render(element);
    return view;
  } });
}());
