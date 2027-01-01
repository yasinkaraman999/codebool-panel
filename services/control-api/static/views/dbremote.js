/* Katman · Veritabanına uzaktan erişim (abonelik › Veritabanları).
 *
 * DBeaver, HeidiSQL ya da yereldeki bir proje ile bağlanmak için. Varsayılan
 * kapalı; yalnız listedeki adresler bağlanır. GET/PUT
 * /sites/{id}/databases/{db}/remote (db_api.py, docs/database-remote.md).
 */
(function () {
  'use strict';

  var EVERYWHERE = '0.0.0.0/0';

  function node(tag, attrs, children) {
    var el = document.createElement(tag);
    Object.keys(attrs || {}).forEach(function (key) {
      var value = attrs[key];
      if (value === null || value === undefined || value === false) return;
      if (key === 'class') el.className = value;
      else if (key === 'text') el.textContent = String(value);
      else if (key.slice(0, 2) === 'on') el.addEventListener(key.slice(2), value);
      else el.setAttribute(key, value === true ? '' : String(value));
    });
    (children || []).forEach(function (child) { if (child) el.appendChild(child); });
    return el;
  }

  function button(label, kind, handler) {
    return node('button', { type: 'button', class: kind || 'quiet', text: label, onclick: handler });
  }

  function copyRow(label, value) {
    return node('div', { class: 'sftp-copy' }, [node('span', { class: 'muted', text: label }), node('code', { text: value }),
      button(t('Kopyala'), 'quiet', function (e) {
        var target = e.currentTarget;
        navigator.clipboard.writeText(value).then(function () { target.textContent = t('Kopyalandı'); });
      })]);
  }

  function open(database, changed) {
    var url = '/sites/' + encodeURIComponent(database.site_id) + '/databases/' + encodeURIComponent(database.id) + '/remote';
    var state = { data: null, error: '', busy: false }, draft = { network: '', note: '' };
    uiOpenModal({ eyebrow: t('UZAKTAN ERİŞİM'), title: database.name, size: 'wide', body: '<div class="dbr" data-dbr></div>' });
    var root = document.querySelector('#modal-root [data-dbr]');

    function save(enabled, hosts) {
      state.busy = true; state.error = ''; paint();
      return api(url, 'PUT', { enabled: enabled, hosts: hosts.map(function (h) { return { network: h.network, note: h.note }; }) })
        .then(function (data) { state.data = data; state.busy = false; draft = { network: '', note: '' }; paint(); if (changed) changed(data); })
        .catch(function (e) { state.busy = false; state.error = e.message; paint(); });
    }

    function add(network, note) { return save(true, state.data.hosts.concat([{ network: network, note: note }])); }

    function row(host) {
      return node('div', { class: 'dbr-row' }, [
        node('div', {}, [node('strong', { text: host.network === EVERYWHERE ? t('Her yerden') : host.network }),
          node('small', { class: 'muted', text: [host.note, host.network === state.data.current_ip ? t('şu anki adresiniz') : ''].filter(Boolean).join(' · ') })]),
        button(t('Kaldır'), 'quiet danger', function () {
          save(true, state.data.hosts.filter(function (h) { return h.network !== host.network; }));
        })]);
    }

    function form() {
      var d = state.data, mine = d.current_ip && !d.hosts.some(function (h) { return h.network === d.current_ip; });
      var ip = node('input', { name: 'network', required: true, maxlength: '18', placeholder: '203.0.113.7', autocomplete: 'off', spellcheck: 'false', oninput: function () { draft.network = ip.value; } });
      var note = node('input', { name: 'note', maxlength: '60', placeholder: t('ofis'), autocomplete: 'off', oninput: function () { draft.note = note.value; } });
      ip.value = draft.network; note.value = draft.note;
      return node('form', { class: 'dbr-form', onsubmit: function (e) { e.preventDefault(); add(ip.value.trim(), note.value.trim()); } }, [
        node('label', { class: 'field' }, [node('span', { text: t('IP adresi ya da aralık') }), ip, node('small', { text: t('Örnek: 203.0.113.7 ya da 203.0.113.0/24') })]),
        node('label', { class: 'field' }, [node('span', { text: t('Not (isteğe bağlı)') }), note]),
        node('div', { class: 'wr-actions' }, [
          node('button', { type: 'submit', class: 'primary', text: t('Ekle') }),
          mine ? button(t('Şu anki IP’mi ekle ({ip})', { ip: d.current_ip }), 'quiet', function () { add(d.current_ip, note.value.trim()); }) : null,
          d.can_everywhere && !d.hosts.some(function (h) { return h.network === EVERYWHERE; }) ? button(t('Her yerden izin ver'), 'quiet', function () {
            uiConfirm({ title: N_('Her yerden bağlanılsın mı?'), danger: true, confirmLabel: N_('İzin ver'),
              body: N_('IP denetimi kalkar, tek koruma veritabanı şifresi olur. Şifre deneyen botlar bu kapıyı bulur. Yalnız IP adresi sürekli değişen biri için, gerektiği kadar açık tutun.') })
              .then(function (ok) { if (ok) add(EVERYWHERE, note.value.trim()); });
          }) : null])]);
    }

    function paint() {
      if (!root.isConnected) return;
      var d = state.data;
      var error = state.error ? node('div', { class: 'notice danger', role: 'alert' }, [node('p', { text: state.error })]) : null;
      if (!d) { root.replaceChildren(error || node('p', { class: 'empty', text: t('Yükleniyor…') })); return; }
      var parts = [error, node('div', { class: 'dbr-head' }, [
        node('p', { class: 'muted', text: t('DBeaver, HeidiSQL gibi programlar ya da bilgisayarınızdaki proje bu veritabanına bağlanabilir. Yalnız izin verdiğiniz IP adresleri girebilir.') }),
        d.enabled ? button(t('Uzaktan erişimi kapat'), 'quiet danger', function () { save(false, d.hosts); })
          : button(t('Uzaktan erişimi aç'), 'primary', function () { save(true, d.hosts); })])];
      if (d.enabled) {
        parts.push(node('h3', { text: t('İzinli IP adresleri') }),
          d.hosts.length ? node('div', { class: 'dbr-list' }, d.hosts.map(row)) : node('p', { class: 'notice', text: t('Liste boş, şu an kimse bağlanamaz. Bağlanacak kişinin IP adresini ekleyin.') }),
          form());
        if (d.hosts.length) parts.push(node('h3', { text: t('Programa yazılacak bilgiler') }),
          node('div', { class: 'sftp-conn' }, [copyRow(t('Sunucu'), d.host), copyRow(t('Port'), String(d.port)), copyRow(t('Veritabanı'), d.name),
            copyRow(t('Kullanıcı'), d.username)]),
          node('ul', { class: 'imp-list' }, [
            node('li', { text: t('Şifre, sitenin kullandığı veritabanı şifresidir (.env ya da wp-config.php dosyasında yazar).') }),
            node('li', { text: t('Bağlantı şifreli olmak zorunda: programda SSL kutusunu işaretleyin.') }),
            node('li', { text: t('Sunucu alanına sitenin adını değil yukarıdaki adresi yazın.') }),
            node('li', { text: t('Bağlanamıyorsanız IP adresiniz değişmiş olabilir; yenisini ekleyip eskisini kaldırın.') })]));
      }
      root.replaceChildren.apply(root, parts.filter(Boolean));
      root.classList.toggle('is-busy', state.busy);
      if (state.busy) root.querySelectorAll('button,input').forEach(function (el) { el.disabled = true; });
    }

    paint();
    api(url).then(function (data) { state.data = data; paint(); }).catch(function (e) { state.error = e.message; paint(); });
  }

  window.KatmanDbRemote = { open: open };
}());
