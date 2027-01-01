/* Katman · DNS sekmesi (tek başına çalışan görünüm modülü).
 *
 * app.js bu dosyayı yüklerse `window.KatmanDomainTabs.register('dns', ...)`
 * ile kaydolur; kayıt defteri yoksa `window.KatmanViews.dns` olarak açılır.
 * Görünüm yalnızca DOM API'si kullanır; kayıt içeriği her zaman bir metin
 * düğümü olarak yazılır, HTML olarak yorumlanmaz.
 */
(function () {
  'use strict';

  var TYPES = ['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'SRV', 'CAA'];
  var TYPE_LABELS = {
    A: 'A', AAAA: 'AAAA', CNAME: 'CNAME', MX: 'MX', TXT: 'TXT',
    SRV: 'SRV', CAA: 'CAA', NS: 'NS', SOA: 'SOA'
  };
  var WARNINGS = {
    zone_missing: N_('Bu alan adı için panel DNS bölgesi henüz yok. "Sağlayıcıyı değiştir" ile Panel DNS seçerek bölgeyi oluşturun; alan adı Cloudflare\'daysa Cloudflare seçin.'),
    apex_cname: N_('Bölge kökünde CNAME kaydı geçersizdir; çözümleyiciler yok sayar.'),
    cname_conflict: N_('Aynı ad üzerinde CNAME ile başka kayıtlar birlikte bulunuyor.'),
    duplicate_record: N_('Aynı kayıt birden fazla kez tanımlı.'),
    managed_ns: N_('NS ve SOA kayıtları panel tarafından yönetilir.')
  };
  var ACTIONS = {
    create: N_('Eklenecek'), update: N_('Güncellenecek'), skip: N_('Atlanacak'), conflict: N_('Çakışma')
  };
  var STATUS_TEXT = {
    403: N_('Bu hesap DNS kayıtlarını düzenleyemez.'),
    404: N_('Kayıt bulunamadı. Listeyi yenileyin.'),
    409: N_('İşlem çakışma nedeniyle tamamlanamadı. Listeyi yenileyip tekrar deneyin.'),
    422: N_('Girilen değer geçersiz.'),
    503: N_('DNS servisine ulaşılamadı. Yönetici sunucuyu kontrol etmeli.')
  };

  function append(parent, children) {
    for (var index = 0; index < children.length; index += 1) {
      var child = children[index];
      if (child === null || child === undefined || child === false) continue;
      if (Array.isArray(child)) append(parent, child);
      else if (child instanceof Node) parent.appendChild(child);
      else parent.appendChild(document.createTextNode(String(child)));
    }
  }

  function node(tag, attrs) {
    var element = document.createElement(tag);
    if (attrs) {
      Object.keys(attrs).forEach(function (key) {
        var value = attrs[key];
        if (value === null || value === undefined || value === false) return;
        if (key === 'class') element.className = value;
        else if (key === 'text') element.textContent = String(value);
        else if (key === 'value') element.value = value;
        else if (key === 'checked' || key === 'disabled' || key === 'selected') {
          element[key] = Boolean(value);
        } else if (key.indexOf('on') === 0 && typeof value === 'function') {
          element.addEventListener(key.slice(2).toLowerCase(), value);
        } else if (key === 'dataset') {
          Object.keys(value).forEach(function (name) { element.dataset[name] = value[name]; });
        } else {
          element.setAttribute(key, String(value));
        }
      });
    }
    append(element, Array.prototype.slice.call(arguments, 2));
    return element;
  }

  function field(label, input) {
    var id = input.id || 'dns-' + Math.random().toString(36).slice(2, 9);
    input.id = id;
    return node('label', { class: 'dns-field', for: id },
      node('span', { class: 'dns-field-label', text: label }), input);
  }

  function button(label, attrs, handler) {
    var props = { type: 'button', class: 'dns-btn', text: label };
    if (attrs) Object.keys(attrs).forEach(function (key) { props[key] = attrs[key]; });
    if (handler) props.onclick = handler;
    return node('button', props);
  }

  function statusLine(message, kind) {
    if (!message) return null;
    return node('p', {
      class: 'dns-status dns-status-' + (kind || 'info'),
      role: kind === 'error' ? 'alert' : 'status',
      text: message
    });
  }

  function createView(ctx) {
    var domainId = String((ctx && (ctx.domainId || ctx.domain_id || ctx.id)) || '');
    var hostname = (ctx && (ctx.hostname || ctx.domain)) || '';
    var root = null;
    var state = { data: null, loading: true, error: '', notice: '', busy: false,
      editing: null, confirming: null, modal: null, template: null };

    function apiPath(suffix) {
      return '/domains/' + encodeURIComponent(domainId) + '/dns' + (suffix || '');
    }

    function call(method, suffix, body) {
      if (ctx && ctx.api && typeof ctx.api.request === 'function') {
        return ctx.api.request(method, apiPath(suffix), body);
      }
      if (ctx && typeof ctx.request === 'function') {
        return ctx.request(method, apiPath(suffix), body);
      }
      var token = (ctx && ctx.token) || null;
      if (!token && window.localStorage) {
        token = window.localStorage.getItem('katman_token');
      }
      var headers = { Accept: 'application/json' };
      if (body !== undefined && body !== null) headers['Content-Type'] = 'application/json';
      if (token) headers.Authorization = 'Bearer ' + token;
      return fetch(apiPath(suffix), {
        method: method,
        headers: headers,
        credentials: 'same-origin',
        body: body === undefined || body === null ? undefined : JSON.stringify(body)
      }).then(function (response) {
        return response.json().catch(function () { return {}; }).then(function (payload) {
          if (!response.ok) {
            var error = new Error((payload && payload.detail) || t(STATUS_TEXT[response.status] || N_('İstek başarısız.')));
            error.status = response.status;
            error.payload = payload;
            throw error;
          }
          return payload;
        });
      });
    }

    function describeError(error) {
      if (!error) return t('Bilinmeyen hata.');
      if (error.status && STATUS_TEXT[error.status]) return t(STATUS_TEXT[error.status]);
      return error.message || t('İşlem tamamlanamadı.');
    }

    function load() {
      state.loading = true;
      state.error = '';
      state.notice = '';
      if (root) render();
      return call('GET', '').then(function (data) {
        state.data = data;
        if (!hostname) hostname = (data && data.domain && data.domain.hostname) || '';
        state.loading = false;
        render();
      }).catch(function (error) {
        state.loading = false;
        state.error = describeError(error);
        render();
      });
    }

    function mutate(promise, successMessage) {
      state.busy = true;
      state.error = '';
      state.notice = '';
      render();
      return promise.then(function (result) {
        state.busy = false;
        state.editing = null;
        state.confirming = null;
        state.modal = null;
        state.template = null;
        return load().then(function () {
          state.notice = successMessage || '';
          render();
          return result;
        });
      }).catch(function (error) {
        state.busy = false;
        state.error = describeError(error);
        render();
        return null;
      });
    }

    function warningList() {
      var warnings = (state.data && state.data.warnings) || [];
      if (!warnings.length) return null;
      return node('div', { class: 'dns-warnings', role: 'status' },
        warnings.map(function (warning) {
          return node('p', { class: 'dns-warning', dataset: { code: warning.code || '' } },
            node('strong', { text: t('Uyarı:') + ' ' }),
            t(WARNINGS[warning.code] || '') || warning.message || warning.code);
        }));
    }

    function addRecordModal() {
      var type = 'A';
      var error = '';
      var nameInput = node('input', { type: 'text', required: 'required', maxlength: '253',
        placeholder: t('www veya @'), autocomplete: 'off' });
      var ttlInput = node('input', { type: 'number', min: '60', max: '86400',
        step: '1', value: '300' });
      var contentInput = node('input', { type: 'text', required: 'required', maxlength: '4096',
        autocomplete: 'off' });
      var priorityInput = node('input', { type: 'number', min: '0', max: '65535', step: '1' });
      var select = node('select', {});
      TYPES.forEach(function (item) {
        select.appendChild(node('option', { value: item, text: TYPE_LABELS[item] }));
      });
      var extra = node('div', { class: 'dns-extra' });
      var errorBox = node('div', { class: 'dns-modal-error', role: 'alert' });

      function syncFields() {
        extra.replaceChildren();
        contentInput.placeholder = '10.0.0.1';
        priorityInput.parentNode && priorityInput.parentNode.remove();
        if (type === 'MX') {
          extra.appendChild(field(t('Öncelik'), priorityInput));
          contentInput.placeholder = 'mail.ornek.com';
        } else if (type === 'SRV') {
          extra.appendChild(field(t('Öncelik'), priorityInput));
          contentInput.placeholder = t('ağırlık port hedef (örn. 5 443 hedef.ornek.com)');
        } else if (type === 'TXT') {
          contentInput.placeholder = 'v=spf1 a -all';
        } else if (type === 'CAA') {
          contentInput.placeholder = '0 issue "letsencrypt.org"';
        } else if (type === 'CNAME') {
          contentInput.placeholder = 'hedef.ornek.com';
        } else if (type === 'AAAA') {
          contentInput.placeholder = '2001:db8::1';
        }
      }
      select.addEventListener('change', function () {
        type = select.value;
        syncFields();
      });

      var form = node('form', { class: 'dns-form', novalidate: 'novalidate' },
        field(t('Ad'), nameInput),
        field(t('Tür'), select),
        field(t('TTL (saniye)'), ttlInput),
        field(t('İçerik'), contentInput),
        extra,
        errorBox,
        node('div', { class: 'dns-modal-actions' },
          button(t('Vazgeç'), { class: 'dns-btn dns-btn-ghost' }, closeModal),
          node('button', { type: 'submit', class: 'dns-btn dns-btn-primary', text: t('Ekle') })));

      form.addEventListener('submit', function (event) {
        event.preventDefault();
        errorBox.replaceChildren();
        var payload = {
          name: nameInput.value.trim(),
          type: type,
          ttl: Number(ttlInput.value),
          content: contentInput.value
        };
        if (!payload.name || !payload.content) {
          errorBox.appendChild(node('p', { text: t('Ad ve içerik zorunludur.') }));
          return;
        }
        if (type === 'MX' || type === 'SRV') {
          if (priorityInput.value === '') {
            errorBox.appendChild(node('p', { text: t('Bu kayıt türü için öncelik zorunludur.') }));
            return;
          }
          payload.priority = Number(priorityInput.value);
        }
        mutate(call('POST', '/records', payload), t('Kayıt eklendi.'));
      });

      syncFields();
      return modal(t('DNS kaydı ekle'), form, nameInput);
    }

    var MODE_LABELS = {
      builtin: N_('Panel DNS (kendi nameserver\'larımız)'),
      cloudflare: N_('Cloudflare (API ile yönetilir)'),
      external: N_('Harici DNS (yalnız kontrol)')
    };

    function dnsInfo() {
      return (state.data && state.data.dns) || { mode: 'builtin', nameservers: [] };
    }

    function modeCard() {
      var info = dnsInfo();
      var body = [node('p', {},
        node('span', { text: t('DNS sağlayıcısı:') + ' ' }),
        node('strong', { text: t(MODE_LABELS[info.mode] || info.mode) }))];
      if (info.mode === 'builtin') {
        body.push(node('p', { class: 'dns-hint', text: (info.nameservers || []).length
          ? t('Alan adının kayıt firmasında NS kayıtlarını şunlara ayarlayın: {liste}', { liste: info.nameservers.join(', ') })
          : t('Bu sunucuda nameserver tanımlı değil (yönetici: bootstrap dns aşaması).') }));
      } else if (info.mode === 'cloudflare') {
        body.push(node('p', { class: 'dns-hint', text: t('Kimlik bilgisi: {ad}. Web kayıtları (@, www) turuncu bulut; mail kayıtları her zaman gri.',
          { ad: info.credential || 'default' }) }));
        if ((info.proxied || []).length) {
          body.push(node('p', { class: 'dns-hint', text: t('Turuncu bulut: {liste}',
            { liste: info.proxied.map(function (key) { return key.replace('|', ' '); }).join(', ') }) }));
        }
      } else if (info.mode === 'external') {
        var rows = (state.data && state.data.expected) || [];
        body.push(node('p', { class: 'dns-hint', text: t('Kayıtlar panel dışında yönetiliyor. Gerekenler:') }));
        body.push(node('ul', { class: 'dns-expected' }, rows.map(function (item) {
          return node('li', { text: (item.ok ? '✓ ' : '✗ ') + item.name + ' ' + item.type + ' ' +
            item.content + (item.ok ? '' : ' ' + t('(şu an: {deger})', { deger: (item.live || []).join(', ') || t('yok') })) });
        })));
      }
      var writable = state.data && state.data.capabilities && !state.data.capabilities.read_only;
      if (writable || info.mode === 'external') {
        body.push(button(t('Sağlayıcıyı değiştir'), { class: 'dns-btn dns-btn-ghost' },
          function () { renderModal(modeModal); }));
      }
      return node('section', { class: 'dns-mode', 'aria-label': t('DNS sağlayıcısı') }, body);
    }

    function modeModal() {
      var info = dnsInfo();
      var mode = info.mode || 'builtin';
      var errorBox = node('div', { class: 'dns-modal-error', role: 'alert' });
      var select = node('select', {});
      Object.keys(MODE_LABELS).forEach(function (key) {
        var option = node('option', { value: key, text: t(MODE_LABELS[key]) });
        if (key === mode) option.selected = true;
        select.appendChild(option);
      });
      var credential = node('input', { type: 'text', maxlength: '32', value: info.credential || 'default',
        autocomplete: 'off' });
      var credentialField = field(t('Cloudflare kimlik bilgisi'), credential);
      var confirm = node('input', { type: 'text', maxlength: '253', autocomplete: 'off',
        placeholder: hostname });
      function sync() { credentialField.hidden = select.value !== 'cloudflare'; }
      select.addEventListener('change', sync);
      var form = node('form', { class: 'dns-form' },
        field(t('Sağlayıcı'), select),
        credentialField,
        node('p', { class: 'dns-hint', text: t('Kayıtlar taşınmaz: yeni sağlayıcıdaki bölge olduğu gibi kullanılır (Panel DNS seçilirse bölge yoksa oluşturulur).') }),
        field(t('Onay için alan adını yazın'), confirm),
        errorBox,
        node('div', { class: 'dns-modal-actions' },
          button(t('Vazgeç'), { class: 'dns-btn dns-btn-ghost' }, closeModal),
          node('button', { type: 'submit', class: 'dns-btn dns-btn-primary', text: t('Değiştir') })));
      form.addEventListener('submit', function (event) {
        event.preventDefault();
        errorBox.replaceChildren();
        if (confirm.value.trim().toLowerCase() !== String(hostname).toLowerCase()) {
          errorBox.appendChild(node('p', { text: t('Onay alan adıyla aynı olmalı.') }));
          return;
        }
        var payload = { mode: select.value, confirm: confirm.value.trim() };
        if (select.value === 'cloudflare') payload.credential = credential.value.trim() || 'default';
        mutate(call('PUT', '/mode', payload), t('DNS sağlayıcısı güncellendi.'));
      });
      sync();
      return modal(t('DNS sağlayıcısı'), form, select);
    }

    function templateModal() {
      // The records come from the server template (Araçlar ve Ayarlar → DNS
      // şablonu). Mail rows (MX, SPF, DKIM, DMARC, webmail) are included when
      // mail is on for the domain; nothing is written before the preview.
      var options = { mail: true, overwrite: false };
      var previewBox = node('div', { class: 'dns-template-preview' });
      var confirmInput = node('input', { type: 'text', maxlength: '253',
        placeholder: t('onay için alan adını yazın'), autocomplete: 'off' });
      var applyButton = node('button', { type: 'button', class: 'dns-btn dns-btn-primary',
        text: t('Uygula'), disabled: 'disabled' });
      var previewButton = node('button', { type: 'button', class: 'dns-btn',
        text: t('Önizle') });
      var errorBox = node('div', { class: 'dns-modal-error', role: 'alert' });
      var siteIp = node('input', { type: 'text', maxlength: '64', autocomplete: 'off',
        placeholder: (state.data && state.data.dns && state.data.dns.public_ip) ||
          t('sunucu IP adresi') });

      function toggle(key) {
        return function (event) {
          options[key] = event.target.checked;
          state.template = null;
          renderPreview();
          syncApply();
        };
      }

      function renderPreview() {
        previewBox.replaceChildren();
        if (!state.template) return;
        var summary = state.template.summary || {};
        previewBox.appendChild(node('p', { class: 'dns-template-summary',
          text: t('Eklenecek: {ekle} · Güncellenecek: {guncelle} · Atlanacak: {atla} · Çakışma: {cakisma}', {
            ekle: summary.create || 0, guncelle: summary.update || 0,
            atla: summary.skip || 0, cakisma: summary.conflict || 0 }) }));
        var list = node('ul', { class: 'dns-template-list' });
        (state.template.changes || []).forEach(function (change) {
          list.appendChild(node('li', { dataset: { action: change.action } },
            node('strong', { text: t(ACTIONS[change.action] || change.action) + ' ' }),
            node('code', { text: change.name + ' ' + change.type }),
            node('span', { class: 'dns-template-content', text: ' ' + change.content }),
            change.existing ? node('small', { class: 'dns-template-existing',
              text: ' ' + t('(mevcut: {deger})', { deger: change.existing }) }) : null));
        });
        previewBox.appendChild(list);
        if (summary.conflict) {
          previewBox.appendChild(node('p', { class: 'dns-modal-error',
            text: t('Çakışan kayıtlar var. Mevcut değerleri korumak için çakışmaları elle düzenleyin ya da "Mevcut kayıtların üzerine yaz" seçeneğini açın.') }));
        }
      }

      function syncApply() {
        var summary = (state.template && state.template.summary) || {};
        applyButton.disabled = !state.template || Boolean(summary.conflict) ||
          confirmInput.value.trim() === '';
      }

      function base() {
        return { site_ip: siteIp.value.trim() || null, mail: options.mail,
          overwrite: options.overwrite };
      }

      previewButton.addEventListener('click', function () {
        errorBox.replaceChildren();
        previewButton.disabled = true;
        call('POST', '/template', Object.assign({ dry_run: true }, base())).then(function (result) {
          state.template = result;
          previewButton.disabled = false;
          renderPreview();
          syncApply();
        }).catch(function (error) {
          previewButton.disabled = false;
          errorBox.appendChild(node('p', { text: describeError(error) }));
        });
      });

      applyButton.addEventListener('click', function () {
        if (!state.template) return;
        errorBox.replaceChildren();
        mutate(call('POST', '/template', Object.assign(base(), {
          dry_run: false, confirm: confirmInput.value.trim() })), t('Şablon uygulandı.'));
      });

      confirmInput.addEventListener('input', syncApply);

      var form = node('form', { class: 'dns-form', novalidate: 'novalidate' },
        node('p', { class: 'dns-muted', text: t('Kayıtlar sunucu DNS şablonundan gelir (Araçlar ve Ayarlar → DNS şablonu). Yalnızca eksik kayıtlar eklenir; mevcut kayıtlar siz izin vermedikçe değişmez.') }),
        field(t('Site IP (boş: sunucu IP)'), siteIp),
        node('fieldset', { class: 'dns-options' },
          node('legend', { text: t('Seçenekler') }),
          node('label', {}, node('input', { type: 'checkbox', checked: 'checked',
            onchange: toggle('mail') }), ' ' + t('Mail kayıtları (MX, SPF, DKIM, DMARC, webmail)')),
          node('label', {}, node('input', { type: 'checkbox', onchange: toggle('overwrite') }),
            ' ' + t('Mevcut kayıtların üzerine yaz'))),
        previewBox, errorBox,
        node('div', { class: 'dns-modal-actions' },
          button(t('Kapat'), { class: 'dns-btn dns-btn-ghost' }, closeModal),
          previewButton),
        node('div', { class: 'dns-modal-actions' },
          field(t('Onay'), confirmInput),
          applyButton));

      return modal(t('DNS şablonunu uygula'), form, previewButton);
    }

    function modal(title, body, focusTarget) {
      var previouslyFocused = document.activeElement;
      var overlay = node('div', { class: 'dns-overlay', role: 'presentation' });
      var dialog = node('div', { class: 'dns-dialog', role: 'dialog', 'aria-modal': 'true',
        'aria-label': title }, node('h3', { class: 'dns-dialog-title', text: title }), body);
      overlay.appendChild(dialog);
      overlay.addEventListener('click', function (event) {
        if (event.target === overlay) closeModal();
      });
      function onKey(event) {
        if (event.key === 'Escape') { event.preventDefault(); closeModal(); }
      }
      document.addEventListener('keydown', onKey);
      function closeModal() {
        document.removeEventListener('keydown', onKey);
        state.modal = null;
        if (previouslyFocused && previouslyFocused.focus) previouslyFocused.focus();
        render();
      }
      state.modal = { overlay: overlay, close: closeModal };
      if (focusTarget && focusTarget.focus) {
        window.setTimeout(function () { focusTarget.focus(); }, 0);
      }
      return overlay;
    }

    function closeModal() {
      if (state.modal && state.modal.close) state.modal.close();
    }

    function editRow(record) {
      var nameInput = node('input', { type: 'text', value: record.name, maxlength: '253' });
      var ttlInput = node('input', { type: 'number', value: String(record.ttl),
        min: '60', max: '86400', step: '1' });
      var contentInput = node('input', { type: 'text', value: record.content, maxlength: '4096' });
      var priorityInput = null;
      if (record.type === 'MX' || record.type === 'SRV') {
        priorityInput = node('input', { type: 'number', min: '0', max: '65535', step: '1',
          value: record.priority === null || record.priority === undefined
            ? '' : String(record.priority) });
      }
      var row = node('tr', { class: 'dns-row dns-row-editing', dataset: { record: record.id } },
        node('td', {}, nameInput),
        node('td', { text: record.type }),
        node('td', {}, ttlInput),
        node('td', {}, contentInput),
        node('td', {}, priorityInput || node('span', { text: '—' })),
        node('td', { class: 'dns-row-actions' },
          button(t('Kaydet'), { class: 'dns-btn dns-btn-primary' }, function () {
            var payload = {
              name: nameInput.value.trim(),
              ttl: Number(ttlInput.value),
              content: contentInput.value
            };
            if (priorityInput) payload.priority = Number(priorityInput.value);
            mutate(call('PATCH', '/records/' + encodeURIComponent(record.id), payload),
              t('Kayıt güncellendi.'));
          }),
          button(t('Vazgeç'), { class: 'dns-btn dns-btn-ghost' }, function () {
            state.editing = null;
            render();
          })));
      return row;
    }

    function confirmRow(record) {
      var input = node('input', { type: 'text', maxlength: '253',
        placeholder: t('kayıt adını yazın'), autocomplete: 'off' });
      var row = node('tr', { class: 'dns-row dns-row-confirming', dataset: { record: record.id } },
        node('td', { colspan: '6' },
          node('div', { class: 'dns-confirm' },
            node('p', { text: t('Silmek için kayıt adını tekrar yazın: {ad}', { ad: record.name }) }),
            input,
            button(t('Sil'), { class: 'dns-btn dns-btn-danger' }, function () {
              if (input.value.trim().toLowerCase().replace(/\.$/, '') !==
                  String(record.name).toLowerCase().replace(/\.$/, '')) {
                state.error = t('Onay adı kayıt adıyla eşleşmiyor.');
                render();
                return;
              }
              mutate(call('DELETE', '/records/' + encodeURIComponent(record.id) +
                '?confirm=' + encodeURIComponent(input.value.trim())), t('Kayıt silindi.'));
            }),
            button(t('Vazgeç'), { class: 'dns-btn dns-btn-ghost' }, function () {
              state.confirming = null;
              render();
            }))));
      return row;
    }

    function recordRow(record) {
      var canEdit = state.data && state.data.capabilities && state.data.capabilities.can_edit;
      return node('tr', { class: 'dns-row', dataset: { record: record.id, type: record.type } },
        node('td', { class: 'dns-name' }, node('code', { text: record.name })),
        node('td', {}, node('span', { class: 'dns-badge', text: TYPE_LABELS[record.type] || record.type })),
        node('td', { class: 'dns-ttl', text: String(record.ttl) }),
        node('td', { class: 'dns-content' }, node('code', { text: record.content })),
        node('td', { class: 'dns-priority', text: record.priority === null ||
          record.priority === undefined ? '—' : String(record.priority) }),
        node('td', { class: 'dns-row-actions' },
          node('span', { class: 'dns-managed', text: record.managed ? t('Yönetilen') : '' }),
          canEdit && record.editable
            ? button(t('Düzenle'), { class: 'dns-btn dns-btn-ghost' }, function () {
              state.editing = record.id;
              state.confirming = null;
              render();
            })
            : null,
          canEdit && record.editable
            ? button(t('Sil'), { class: 'dns-btn dns-btn-ghost' }, function () {
              state.confirming = record.id;
              state.editing = null;
              render();
            })
            : null));
    }

    function table() {
      var records = (state.data && state.data.records) || [];
      if (!records.length) {
        return node('div', { class: 'dns-empty' },
          node('p', { text: t('Henüz DNS kaydı yok.') }),
          node('p', { class: 'dns-hint',
            text: t('Kayıt ekleyin veya şablonla güvenli varsayılanları uygulayın.') }));
      }
      var body = node('tbody', {});
      records.forEach(function (record) {
        if (state.editing === record.id) body.appendChild(editRow(record));
        else if (state.confirming === record.id) body.appendChild(confirmRow(record));
        else body.appendChild(recordRow(record));
      });
      return node('div', { class: 'tablewrap dns-tablewrap' },
        node('table', { class: 'dns-table' },
          node('thead', {}, node('tr', {},
            node('th', { scope: 'col', text: t('Ad') }),
            node('th', { scope: 'col', text: t('Tür') }),
            node('th', { scope: 'col', text: 'TTL' }),
            node('th', { scope: 'col', text: t('İçerik') }),
            node('th', { scope: 'col', text: t('Öncelik') }),
            node('th', { scope: 'col', text: t('İşlemler') }))),
          body));
    }

    function render() {
      if (!root) return;
      var children = [];
      children.push(node('header', { class: 'dns-head' },
        node('div', {},
          node('h2', { class: 'dns-title', text: t('DNS yönetimi') }),
          node('p', { class: 'dns-subtitle', text: hostname || t('Alan adı') })),
        node('div', { class: 'dns-head-actions' },
          button(t('Yenile'), { class: 'dns-btn dns-btn-ghost' }, function () { load(); }),
          dnsInfo().mode === 'external' ? null
            : button(t('Şablon'), { class: 'dns-btn' }, function () { renderModal(templateModal); }),
          dnsInfo().mode === 'external' ? null
            : button(t('Kayıt ekle'), { class: 'dns-btn dns-btn-primary' }, function () {
              renderModal(addRecordModal);
            }))));
      if (state.data) children.push(modeCard());
      if (state.data && state.data.zone && dnsInfo().mode !== 'external') {
        children.push(node('p', { class: 'dns-zone' },
          node('span', { text: t('Bölge:') + ' ' }),
          node('code', { text: state.data.zone.name || '—' }),
          node('span', { text: ' · ' + t('Seri:') + ' ' }),
          node('code', { text: state.data.zone.serial === null ||
            state.data.zone.serial === undefined ? '—' : String(state.data.zone.serial) }),
          state.data.capabilities && state.data.capabilities.read_only
            ? node('span', { class: 'dns-readonly', text: ' · ' + t('Salt okunur') })
            : null));
      }
      children.push(warningList());
      children.push(statusLine(state.notice, 'success'));
      children.push(statusLine(state.error, 'error'));
      if (state.loading) {
        children.push(node('div', { class: 'dns-loading', role: 'status' },
          node('span', { class: 'dns-spinner', 'aria-hidden': 'true' }),
          node('span', { text: t('Yükleniyor…') })));
      } else if (state.data && dnsInfo().mode !== 'external') {
        children.push(table());
        if (state.busy) {
          children.push(node('p', { class: 'dns-busy', role: 'status', text: t('İşleniyor…') }));
        }
      }
      if (state.modal) children.push(state.modal.overlay);
      root.replaceChildren();
      append(root, children);
    }

    function renderModal(factory) {
      state.error = '';
      var overlay = factory();
      state.modal = state.modal || { overlay: overlay, close: null };
      render();
    }

    return {
      mount: function (element) {
        root = element;
        render();
        return load();
      },
      refresh: load
    };
  }

  var view = {
    key: 'dns',
    label: 'DNS',
    render: function (element, ctx) {
      var instance = createView(ctx || {});
      instance.mount(element);
      return instance;
    }
  };

  if (typeof window !== 'undefined') {
    if (window.KatmanDomainTabs &&
        typeof window.KatmanDomainTabs.register === 'function') {
      window.KatmanDomainTabs.register('dns', { label: 'DNS', render: view.render });
    } else {
      window.KatmanViews = window.KatmanViews || {};
      window.KatmanViews.dns = view;
    }
  }
}());
