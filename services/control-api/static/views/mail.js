/* Katman · Alan adı Mail sekmesi (tek başına çalışan görünüm modülü).
 *
 * app.js bu dosyayı yüklerse `window.KatmanDomainTabs.register('mail', ...)`
 * ile kaydolur; kayıt defteri yoksa `window.KatmanViews.mail` olarak açılır.
 *
 * Görünüm yalnızca DOM API'si kullanır: alan adı, adres ve DNS değerleri
 * HTML metni olarak yorumlanmaz. Tek seferlik parola yalnızca bellekte
 * tutulur, kapatılınca silinir; localStorage'a yazılmaz.
 */
(function () {
  'use strict';

  /* Onay diyaloğu: window.KatmanUI (app.js). Yoksa güvenli taraf: işlem yapılmaz. */
  function ask(opts) {
    return window.KatmanUI ? window.KatmanUI.confirm(opts) : Promise.resolve(false);
  }

  var DEFAULT_SELECTOR = 'mail';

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

  function field(labelText, input) {
    var id = input.id || 'mail-field-' + Math.random().toString(36).slice(2, 9);
    input.id = id;
    return node('label', { class: 'mail-field', for: id },
      node('span', { class: 'mail-field-label', text: labelText }), input);
  }

  function button(labelText, attrs, handler) {
    var props = { type: 'button', class: 'mail-btn', text: labelText };
    if (attrs) Object.keys(attrs).forEach(function (key) { props[key] = attrs[key]; });
    if (handler) props.onclick = handler;
    return node('button', props);
  }

  function badge(text, kind) {
    return node('span', { class: 'mail-badge mail-badge-' + (kind || 'info'), text: text });
  }

  function statusLine(message, kind) {
    if (!message) return null;
    return node('p', {
      class: 'mail-status mail-status-' + (kind || 'info'),
      role: kind === 'error' ? 'alert' : 'status',
      text: message
    });
  }

  function mb(value) {
    if (value === null || value === undefined) return '—';
    return String(value) + ' MB';
  }

  function percentOf(used, quota) {
    if (used === null || used === undefined || !quota) return null;
    return Math.max(0, Math.min(100, Math.round((used * 100) / quota)));
  }

  function createView(ctx) {
    var domainId = String((ctx && (ctx.domainId || ctx.domain_id || ctx.id)) || '');
    var hostname = (ctx && (ctx.hostname || ctx.domain)) || '';
    var root = null;
    var state = {
      data: null, extrasReady: false, loading: true, error: '', notice: '', busy: false,
      secret: null,
      extras: { forwarders: null, autoresponders: null, webmail: null,
        spam: null, quota: null, dkim: null }
    };

    function apiPath(suffix) {
      return '/domains/' + encodeURIComponent(domainId) + '/mail' + (suffix || '');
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
          if (response.ok) return payload;
          var detail = payload && payload.detail;
          if (typeof detail !== 'string') detail = t('İşlem tamamlanamadı.');
          var failure = new Error(detail);
          failure.status = response.status;
          throw failure;
        });
      });
    }

    function refresh() {
      state.loading = true;
      state.error = '';
      render();
      return call('GET', '').then(function (payload) {
        state.data = payload;
        state.loading = false;
        if (payload && payload.domain && payload.domain.hostname) {
          hostname = payload.domain.hostname;
        }
        var extraCalls = [
          ['forwarders', '/forwarders'],
          ['autoresponders', '/autoresponders'],
          ['webmail', '/webmail'],
          ['spam', '/spam'],
          ['quota', '/quota'],
          ['dkim', '/dkim/selectors']
        ];
        // Paint the main data now; the extra sections follow (they can be slow).
        if (!state.extrasReady) render();
        return Promise.all(extraCalls.map(function (item) {
          return call('GET', item[1]).then(function (value) {
            state.extras[item[0]] = value;
            return value;
          }).catch(function () {
            state.extras[item[0]] = null;
            return null;
          });
        })).then(function () {
          state.extrasReady = true;
          render();
          return payload;
        });
      }).catch(function (error) {
        state.loading = false;
        state.error = error.message || t('Posta bilgisi yüklenemedi.');
        render();
      });
    }

    function mutate(method, suffix, body, success) {
      state.busy = true;
      state.error = '';
      render();
      return call(method, suffix, body).then(function (payload) {
        state.busy = false;
        state.notice = success || t('İşlem tamamlandı.');
        if (payload && payload.password) {
          state.secret = {
            email: payload.email,
            password: payload.password,
            kind: suffix && suffix.indexOf('/password') !== -1 ? 'reset' : 'create'
          };
        }
        return refresh().then(function () { return payload; });
      }).catch(function (error) {
        state.busy = false;
        state.error = error.message || t('İşlem tamamlanamadı.');
        render();
        throw error;
      });
    }

    function copy(text) {
      if (!text) return Promise.resolve();
      return navigator.clipboard.writeText(text).then(function () {
        state.notice = t('Panoya kopyalandı.');
        render();
      }).catch(function () {
        if (window.KatmanUI) window.KatmanUI.prompt({ title: N_('Kopyala'), label: N_('Kopyalamak için metni seçin:'), value: text, readonly: true, confirmLabel: N_('Kapat') });
      });
    }

    function statusCard(data) {
      var enabled = data.enabled === true;
      var stack = data.stack || {};
      var dkim = data.dkim || {};
      var counts = data.counts || {};
      var quota = data.quota || {};
      var limits = data.limits || {};
      var percent = percentOf(quota.used_mb, quota.allocated_mb);
      var stackText = t('Mail teslimi çalışmıyor. Yönetici {sayfa} bölümünden etkinleştirmeli.').split('{sayfa}');
      return node('section', { class: 'mail-card mail-status-card' },
        node('header', { class: 'mail-card-head' },
          node('div', {},
            node('p', { class: 'mail-eyebrow', text: t('ALAN ADI POSTASI') }),
            node('h2', { class: 'mail-title', text: hostname || t('Alan adı') })),
          node('div', { class: 'mail-badges' },
            badge(enabled ? t('Posta etkin') : t('Posta kapalı'), enabled ? 'ok' : 'off'),
            badge(dkim.present ? t('DKIM hazır') : t('DKIM anahtarı yok'),
              dkim.present ? 'ok' : 'warn'),
            badge(stack.desired ? t('Yığın açık') : t('Yığın kapalı'),
              stack.desired ? 'ok' : 'warn'))),
        node('dl', { class: 'mail-facts' },
          node('div', {}, node('dt', { text: t('Posta sunucusu') }),
            node('dd', {}, node('code', { text: data.mail_hostname || '—' }))),
          node('div', {}, node('dt', { text: t('Posta kutusu') }),
            node('dd', { text: String(counts.mailboxes || 0) })),
          node('div', {}, node('dt', { text: t('Takma ad') }),
            node('dd', { text: String(counts.aliases || 0) })),
          node('div', {}, node('dt', { text: t('DKIM seçici') }),
            node('dd', {}, node('code', { text: dkim.selector || DEFAULT_SELECTOR })))),
        node('div', { class: 'mail-quota' },
          node('div', { class: 'mail-quota-head' },
            node('span', { text: t('Kota kullanımı') }),
            node('span', { text: mb(quota.used_mb) + ' / ' + mb(quota.allocated_mb) })),
          percent === null
            ? node('p', { class: 'mail-muted', text: t('Kullanım verisi yardımcı programdan alınamadı.') })
            : node('progress', {
              class: 'mail-quota-bar', max: '100', value: String(percent),
              'aria-label': t('Kota kullanımı')
            }, String(percent) + '%')),
        node('p', { class: 'mail-muted', text:
          t('Posta kutusu kotası: {n} / {sinir}',
            { n: limits.used || 0, sinir: limits.max_mailboxes || 0 }) }),
        node('div', { class: 'mail-actions' },
          data.permissions && data.permissions.manage
            ? (enabled
              ? button(t('Postayı kapat'), { class: 'mail-btn mail-btn-danger' }, function () {
                ask({ title: N_('Posta kapatılsın mı?'), body: N_('Yeni posta kabul edilmez; posta kutuları silinmez.'), requireText: hostname,
                  requireLabel: N_('Kapatmak için alan adını yazın:'), confirmLabel: N_('Postayı kapat'), danger: true }).then(function (ok) {
                  if (ok) mutate('POST', '/disable', { confirm: hostname }, t('Posta kapatıldı.'));
                });
              })
              : button(t('Postayı etkinleştir'), { class: 'mail-btn mail-btn-primary' }, function () {
                mutate('POST', '/enable', {}, t('Posta etkinleştirildi.'));
              }))
            : null,
          button(t('Yenile'), { class: 'mail-btn mail-btn-ghost' }, function () { refresh(); })),
        stack.desired ? null : node('div', { class: 'mail-stack-banner', role: 'alert' },
          node('strong', { text: t('Posta yığını kapalı.') + ' ' }),
          node('span', { text: stackText[0] }),
          node('a', { href: '#server/mail', text: t('Sunucu → Mail Servisleri') }),
          node('span', { text: stackText[1] || '' })));
    }

    function secretCard() {
      if (!state.secret) return null;
      var secretText = t('{ad} için parola aşağıda. Bu parola bir daha gösterilmeyecek; şimdi güvenli bir yere kaydedin.').split('{ad}');
      return node('section', { class: 'mail-card mail-secret', role: 'status' },
        node('p', { class: 'mail-eyebrow', text: t('TEK SEFERLİK PAROLA') }),
        node('p', {},
          secretText[0] ? node('span', { text: secretText[0] }) : null,
          node('strong', { text: state.secret.email }),
          node('span', { text: secretText[1] || '' })),
        node('div', { class: 'mail-secret-row' },
          node('code', { id: 'mail-secret-value', text: state.secret.password }),
          button(t('Kopyala'), { class: 'mail-btn' }, function () {
            copy(state.secret ? state.secret.password : '');
          }),
          button(t('Kapattım'), { class: 'mail-btn mail-btn-ghost' }, function () {
            state.secret = null;
            state.notice = t('Parola kartı kapatıldı; değer bellekten silindi.');
            render();
          })));
    }

    function mailboxActions(item) {
      var canManage = state.data && state.data.permissions && state.data.permissions.manage;
      var canReset = state.data && state.data.permissions &&
        state.data.permissions.reset_password;
      return node('div', { class: 'mail-row-actions' },
          canReset
            ? button(t('Parola sıfırla'), { class: 'mail-btn mail-btn-small' }, function () {
              mutate('POST', '/mailboxes/' + encodeURIComponent(item.id) + '/password', {},
                t('Yeni parola üretildi; yalnızca bu ekranda gösterilir.'));
            })
            : null,
          canManage
            ? button(t('Kota'), { class: 'mail-btn mail-btn-small' }, function () {
              if (!window.KatmanUI) return;
              window.KatmanUI.prompt({ title: N_('Posta kutusu kotası'), label: N_('Yeni kota (MB):'), value: String(item.quota_mb), inputType: 'number', confirmLabel: N_('Kaydet') }).then(function (answer) {
                if (answer === null) return;
                var quota = parseInt(answer, 10);
                if (!isFinite(quota) || quota < 0) {
                  state.error = t('Kota 0 ile 102400 MB arasında olmalı.');
                  render();
                  return;
                }
                mutate('PATCH', '/mailboxes/' + encodeURIComponent(item.id),
                  { quota_mb: quota }, t('Kota güncellendi.'));
              });
            })
            : null,
          canManage
            ? button(item.active ? t('Devre dışı') : t('Etkinleştir'),
              { class: 'mail-btn mail-btn-small' }, function () {
                mutate('PATCH', '/mailboxes/' + encodeURIComponent(item.id),
                  { active: !item.active }, item.active ? t('Posta kutusu kapatıldı.') : t('Posta kutusu açıldı.'));
              })
            : null,
          window.KatmanMailOps
            ? button(t('Yedekten geri yükle'), { class: 'mail-btn mail-btn-small' }, function () {
              window.KatmanMailOps.restoreMailbox({ domainId: domainId, mailbox: item,
                onDone: function () { refresh(); } });
            })
            : null,
          canManage
            ? button(t('Sil'), { class: 'mail-btn mail-btn-small mail-btn-danger' }, function () {
              ask({ title: N_('Posta kutusu silinsin mi?'), body: N_('Posta kutusu ve içindeki iletiler kalıcı olarak silinir.'), requireText: item.local_part,
                requireLabel: N_('Onaylamak için yerel bölümü yazın:'), danger: true }).then(function (ok) {
                if (ok) mutate('DELETE', '/mailboxes/' + encodeURIComponent(item.id),
                  { confirm: item.local_part }, t('Posta kutusu silindi.'));
              });
            })
            : null);
    }

    function mailboxQuota(item) {
      var percent = item.percent === null || item.percent === undefined
        ? percentOf(item.used_mb, item.quota_mb) : item.percent;
      return node('div', { class: 'mail-quota-cell' },
        node('span', { text: mb(item.used_mb) + ' / ' + mb(item.quota_mb) }),
        percent === null
          ? null
          : node('progress', {
            class: 'mail-quota-bar', max: '100', value: String(percent),
            'aria-label': t('{ad} kotası', { ad: item.email })
          }, String(percent) + '%'));
    }

    /* Ortak tablo (views/table.js); hücreler node() ile DOM düğümü olarak verilir. */
    function mailboxTable(items) {
      var host = node('div', { class: 'mail-mailboxes' });
      window.KatmanTable.mount(host, {
        id: 'mailboxes-' + domainId, rows: items, caption: N_('Posta kutuları'), tableClass: 'mail-table',
        search: { placeholder: N_('Posta kutusu ara') },
        rowAttrs: function () { return 'class="mail-mailbox-row"'; },
        columns: [
          { key: 'email', label: N_('Adres'), node: function (item) { return node('code', { text: item.email }); } },
          { key: 'used_mb', label: N_('Kota'), type: 'number', searchable: false, node: mailboxQuota },
          { key: 'active', label: N_('Durum'), type: 'number', searchable: false, value: function (item) { return item.active ? 1 : 0; },
            node: function (item) { return badge(item.active ? t('Etkin') : t('Kapalı'), item.active ? 'ok' : 'off'); } },
          { key: 'last_login_at', label: N_('Son giriş'), type: 'date', searchable: false },
          { key: '', label: N_('İşlemler'), node: mailboxActions }
        ]
      });
      return host;
    }

    function mailboxSection(data) {
      var canManage = data.permissions && data.permissions.manage;
      var form = null;
      if (canManage) {
        var local = node('input', { name: 'local_part', required: true,
          maxlength: '64', autocomplete: 'off', placeholder: 'info' });
        var quota = node('input', { name: 'quota_mb', type: 'number', min: '0',
          max: '102400', step: '1', value: '1024' });
        var password = node('input', { name: 'password', type: 'password',
          minlength: '12', maxlength: '256', autocomplete: 'new-password',
          placeholder: t('Boş bırakılırsa üretilir') });
        form = node('form', {
          class: 'mail-form', 'data-mail-form': 'mailbox',
          onsubmit: function (event) {
            event.preventDefault();
            var body = {
              local_part: local.value.trim(),
              quota_mb: parseInt(quota.value, 10)
            };
            if (!isFinite(body.quota_mb) || body.quota_mb < 0) {
              state.error = t('Kota 0 ile 102400 MB arasında olmalı.');
              render();
              return;
            }
            if (password.value) body.password = password.value;
            mutate('POST', '/mailboxes', body, t('Posta kutusu eklendi.'))
              .catch(function () {});
          }
        },
          node('h3', { class: 'mail-section-title', text: t('Posta kutusu ekle') }),
          node('div', { class: 'mail-form-grid' },
            field(t('Yerel bölüm'), local),
            field(t('Kota (MB)'), quota),
            field(t('Parola (isteğe bağlı)'), password)),
          button(t('Posta kutusu ekle'), { type: 'submit', class: 'mail-btn mail-btn-primary' }));
      }
      return node('section', { class: 'mail-card' },
        node('header', { class: 'mail-card-head' },
          node('h3', { class: 'mail-section-title', text: t('Posta kutuları') }),
          canManage ? null : badge(t('Salt okunur'), 'off')),
        data.mailboxes && data.mailboxes.length
          ? mailboxTable(data.mailboxes)
          : node('p', { class: 'mail-muted', text: t('Henüz posta kutusu yok.') }),
        form);
    }

    function aliasRow(item, canManage) {
      return node('tr', { class: 'mail-alias-row' },
        node('td', {}, node('code', { text: item.address })),
        node('td', {}, node('code', { text: item.destination })),
        node('td', {}, badge(item.active ? t('Etkin') : t('Kapalı'), item.active ? 'ok' : 'off')),
        node('td', { class: 'mail-row-actions' },
          canManage
            ? button(t('Sil'), { class: 'mail-btn mail-btn-small mail-btn-danger' }, function () {
              ask({ title: N_('Takma ad silinsin mi?'), requireText: item.source_local,
                requireLabel: N_('Onaylamak için kaynak adı yazın:'), danger: true }).then(function (ok) {
                if (ok) mutate('DELETE', '/aliases/' + encodeURIComponent(item.id),
                  { confirm: item.source_local }, t('Takma ad silindi.'));
              });
            })
            : null));
    }

    function aliasSection(data) {
      var canManage = data.permissions && data.permissions.manage;
      var source = node('input', { name: 'source_local', required: true,
        maxlength: '64', autocomplete: 'off', placeholder: 'satis' });
      var destination = node('input', { name: 'destination', required: true,
        maxlength: '254', autocomplete: 'off', placeholder: 'hedef@example.com' });
      var form = canManage
        ? node('form', {
          class: 'mail-form', 'data-mail-form': 'alias',
          onsubmit: function (event) {
            event.preventDefault();
            mutate('POST', '/aliases', {
              source_local: source.value.trim(),
              destination: destination.value.trim()
            }, t('Takma ad eklendi.')).catch(function () {});
          }
        },
          node('h3', { class: 'mail-section-title', text: t('Takma ad ekle') }),
          node('div', { class: 'mail-form-grid' },
            field(t('Kaynak'), source),
            field(t('Hedef adres'), destination)),
          button(t('Takma ad ekle'), { type: 'submit', class: 'mail-btn mail-btn-primary' }))
        : null;
      return node('section', { class: 'mail-card' },
        node('header', { class: 'mail-card-head' },
          node('h3', { class: 'mail-section-title', text: t('Takma adlar') })),
        data.aliases && data.aliases.length
          ? node('table', { class: 'mail-table' },
            node('thead', {},
              node('tr', {},
                node('th', { scope: 'col', text: t('Kaynak') }),
                node('th', { scope: 'col', text: t('Hedef') }),
                node('th', { scope: 'col', text: t('Durum') }),
                node('th', { scope: 'col', text: t('İşlemler') }))),
            node('tbody', {}, data.aliases.map(function (item) {
              return aliasRow(item, canManage);
            })))
          : node('p', { class: 'mail-muted', text: t('Henüz takma ad yok.') }),
        form);
    }

    // Catch-all: unknown addresses of the domain -> one mailbox of the domain.
    function catchallSection(data) {
      var info = data.catchall || {};
      var canManage = data.permissions && data.permissions.manage;
      var boxes = (data.mailboxes || []).filter(function (item) { return item.active; });
      var select = node('select', { name: 'catchall_mailbox_id' },
        [node('option', { value: '' }, t('Kapalı (bilinmeyen adresler reddedilir)'))]
          .concat(boxes.map(function (item) {
            var option = node('option', { value: String(item.id) }, item.email);
            if (info.mailbox_id === item.id) option.selected = true;
            return option;
          })));
      var form = canManage && data.enabled
        ? node('form', {
          class: 'mail-form', 'data-mail-form': 'catchall',
          onsubmit: function (event) {
            event.preventDefault();
            var value = select.value ? Number(select.value) : null;
            mutate('PUT', '/catchall', { mailbox_id: value },
              value ? t('Tümünü yakala açıldı.') : t('Tümünü yakala kapatıldı.'))
              .catch(function () {});
          }
        },
          node('div', { class: 'mail-form-grid' },
            field(t('Hedef posta kutusu'), select)),
          button(t('Kaydet'), { type: 'submit', class: 'mail-btn mail-btn-primary' }))
        : null;
      return node('section', { class: 'mail-card', 'data-mail-card': 'catchall' },
        node('header', { class: 'mail-card-head' },
          node('h3', { class: 'mail-section-title', text: t('Tümünü yakala (catch-all)') }),
          badge(info.enabled ? t('Etkin') : t('Kapalı'), info.enabled ? 'ok' : 'off')),
        node('p', { class: 'mail-muted', text: info.enabled
          ? t('Var olmayan adreslere gelen posta {adres} kutusuna teslim edilir.',
            { adres: info.address || '—' })
          : t('Kapalı: var olmayan adreslere gelen posta reddedilir.') }),
        info.enabled && !info.target_active
          ? node('p', { class: 'mail-muted', text:
            t('Hedef posta kutusu devre dışı; tümünü yakala şu an çalışmıyor.') })
          : null,
        form,
        node('p', { class: 'mail-footnote', text:
          t('Gerçek posta kutuları, takma adlar ve yönlendirmeler önceliklidir. Tümünü yakala çok spam toplayabilir; spam Junk klasörüne düşer.') }));
    }

    function forwarderSection() {
      var payload = state.extras.forwarders || { forwarders: [] };
      var items = payload.forwarders || [];
      var canManage = state.data && state.data.permissions &&
        state.data.permissions.manage;
      var source = node('input', { name: 'source_local', required: true,
        maxlength: '64', autocomplete: 'off', placeholder: 'satis' });
      var destinations = node('input', { name: 'destinations', required: true,
        maxlength: '2000', autocomplete: 'off',
        placeholder: 'bir@example.com, iki@example.net' });
      var keepCopy = node('input', { type: 'checkbox', name: 'keep_copy' });
      var form = canManage
        ? node('form', {
          class: 'mail-form', 'data-mail-form': 'forwarder',
          onsubmit: function (event) {
            event.preventDefault();
            var list = destinations.value.split(/[,\n;]+/).map(function (value) {
              return value.trim();
            }).filter(function (value) { return value.length > 0; });
            if (!list.length) {
              state.error = t('En az bir hedef adres girin.');
              render();
              return;
            }
            mutate('POST', '/forwarders', {
              source_local: source.value.trim(),
              destinations: list,
              keep_copy: keepCopy.checked
            }, t('Yönlendirme eklendi.')).catch(function () {});
          }
        },
          node('h3', { class: 'mail-section-title', text: t('Yönlendirme ekle') }),
          node('div', { class: 'mail-form-grid' },
            field(t('Kaynak yerel bölüm'), source),
            field(t('Hedefler (virgülle)'), destinations),
            node('label', { class: 'mail-check' }, keepCopy,
              node('span', { text: ' ' + t('Kaynak posta kutusunda kopya bırak') }))),
          button(t('Yönlendirme ekle'), { type: 'submit', class: 'mail-btn mail-btn-primary' }))
        : null;
      var rows = items.map(function (item) {
        return node('tr', { class: 'mail-forwarder-row' },
          node('td', {}, node('code', { text: item.address })),
          node('td', {}, item.destinations.map(function (value) {
            return node('div', {}, node('code', { text: value }));
          })),
          node('td', {}, badge(item.active ? t('Etkin') : t('Kapalı'),
            item.active ? 'ok' : 'off'),
            item.keep_copy ? badge(t('Kopya'), 'info') : null),
          node('td', { class: 'mail-row-actions' },
            canManage && item.ids && item.ids.length
              ? button(t('Sil'), { class: 'mail-btn mail-btn-small mail-btn-danger' },
                function () {
                  ask({ title: N_('Yönlendirme silinsin mi?'), requireText: item.source_local,
                    requireLabel: N_('Onaylamak için kaynak adı yazın:'), danger: true }).then(function (ok) {
                    if (ok) mutate('DELETE', '/forwarders/' + encodeURIComponent(item.ids[0]),
                      { confirm: item.source_local }, t('Yönlendirme silindi.')).catch(function () {});
                  });
                })
              : null));
      });
      return node('section', { class: 'mail-card' },
        node('header', { class: 'mail-card-head' },
          node('h3', { class: 'mail-section-title', text: t('Yönlendirmeler') }),
          canManage ? null : badge(t('Salt okunur'), 'off')),
        items.length
          ? node('table', { class: 'mail-table' },
            node('thead', {}, node('tr', {},
              node('th', { scope: 'col', text: t('Kaynak') }),
              node('th', { scope: 'col', text: t('Hedefler') }),
              node('th', { scope: 'col', text: t('Durum') }),
              node('th', { scope: 'col', text: t('İşlemler') }))),
            node('tbody', {}, rows))
          : node('p', { class: 'mail-muted', text: t('Henüz yönlendirme yok.') }),
        form);
    }

    function autoresponderSection() {
      var payload = state.extras.autoresponders || { autoresponders: [] };
      var items = payload.autoresponders || [];
      var boxes = (state.data && state.data.mailboxes) || [];
      var canManage = state.data && state.data.permissions &&
        state.data.permissions.manage;
      var select = node('select', { name: 'mailbox_id', required: true },
        boxes.map(function (item) {
          return node('option', { value: String(item.id) }, item.email);
        }));
      var subject = node('input', { name: 'subject', required: true,
        maxlength: '200', value: t('Otomatik yanıt') });
      var body = node('textarea', { name: 'body', required: true,
        maxlength: '8192', rows: '4' },
        t('Şu anda ulaşamıyorum; en kısa sürede döneceğim.'));
      var interval = node('input', { name: 'interval_days', type: 'number',
        min: '1', max: '365', value: '1' });
      var starts = node('input', { name: 'starts_at', type: 'datetime-local' });
      var ends = node('input', { name: 'ends_at', type: 'datetime-local' });
      var enabled = node('input', { type: 'checkbox', name: 'enabled', checked: true });
      var form = canManage && boxes.length
        ? node('form', {
          class: 'mail-form', 'data-mail-form': 'autoresponder',
          onsubmit: function (event) {
            event.preventDefault();
            var days = parseInt(interval.value, 10);
            if (!isFinite(days) || days < 1 || days > 365) {
              state.error = t('Aralık 1-365 gün olmalı.');
              render();
              return;
            }
            var payloadBody = {
              enabled: enabled.checked,
              subject: subject.value,
              body: body.value,
              interval_days: days
            };
            if (starts.value) payloadBody.starts_at = starts.value;
            if (ends.value) payloadBody.ends_at = ends.value;
            mutate('PUT', '/mailboxes/' + encodeURIComponent(select.value) +
              '/autoresponder', payloadBody, t('Otomatik yanıt kaydedildi.'))
              .catch(function () {});
          }
        },
          node('h3', { class: 'mail-section-title', text: t('Otomatik yanıt (tatil)') }),
          node('div', { class: 'mail-form-grid' },
            field(t('Posta kutusu'), select),
            field(t('Konu'), subject),
            field(t('Aralık (gün)'), interval),
            field(t('Başlangıç'), starts),
            field(t('Bitiş'), ends)),
          field(t('Gövde'), body),
          node('label', { class: 'mail-check' }, enabled,
            node('span', { text: ' ' + t('Etkin') })),
          button(t('Kaydet'), { type: 'submit', class: 'mail-btn mail-btn-primary' }))
        : null;
      var rows = items.map(function (item) {
        return node('tr', { class: 'mail-autoresponder-row' },
          node('td', {}, node('code', { text: item.email })),
          node('td', {}, badge(item.enabled ? t('Etkin') : t('Kapalı'),
            item.enabled ? 'ok' : 'off')),
          node('td', { text: item.subject }),
          node('td', { text: t('{n} gün', { n: String(item.interval_days) }) }),
          node('td', { text: item.ends_at ? t('Bitiş: {tarih}', { tarih: item.ends_at }) : '—' }),
          node('td', { class: 'mail-row-actions' },
            canManage
              ? button(item.enabled ? t('Kapat') : t('Aç'),
                { class: 'mail-btn mail-btn-small' }, function () {
                  mutate('PUT', '/mailboxes/' + encodeURIComponent(item.mailbox_id) +
                    '/autoresponder', {
                    enabled: !item.enabled, subject: item.subject, body: item.body,
                    interval_days: item.interval_days,
                    starts_at: item.starts_at, ends_at: item.ends_at
                  }, item.enabled ? t('Otomatik yanıt kapatıldı.') :
                    t('Otomatik yanıt açıldı.')).catch(function () {});
                })
              : null,
            canManage
              ? button(t('Sil'), { class: 'mail-btn mail-btn-small mail-btn-danger' },
                function () {
                  ask({ title: N_('Otomatik yanıt silinsin mi?'), requireText: item.local_part,
                    requireLabel: N_('Onaylamak için yerel bölümü yazın:'), danger: true }).then(function (ok) {
                    if (ok) mutate('DELETE', '/mailboxes/' + encodeURIComponent(item.mailbox_id) +
                      '/autoresponder', { confirm: item.local_part },
                      t('Otomatik yanıt silindi.')).catch(function () {});
                  });
                })
              : null));
      });
      return node('section', { class: 'mail-card' },
        node('header', { class: 'mail-card-head' },
          node('h3', { class: 'mail-section-title', text: t('Otomatik yanıtlar') }),
          canManage ? null : badge(t('Salt okunur'), 'off')),
        items.length
          ? node('table', { class: 'mail-table' },
            node('thead', {}, node('tr', {},
              node('th', { scope: 'col', text: t('Posta kutusu') }),
              node('th', { scope: 'col', text: t('Durum') }),
              node('th', { scope: 'col', text: t('Konu') }),
              node('th', { scope: 'col', text: t('Aralık') }),
              node('th', { scope: 'col', text: t('Bitiş') }),
              node('th', { scope: 'col', text: t('İşlemler') }))),
            node('tbody', {}, rows))
          : node('p', { class: 'mail-muted', text: t('Henüz otomatik yanıt yok.') }),
        form,
        node('p', { class: 'mail-footnote',
          text: t('Yanıt aynı gönderene günde bir kez gider; Pigeonhole tatil betiği olarak uygulanır.') }));
    }

    function webmailCard() {
      var data = state.extras.webmail || {};
      var canManage = data.permissions && data.permissions.manage;
      var isAdmin = data.permissions && data.permissions.admin;
      return node('section', { class: 'mail-card' },
        node('header', { class: 'mail-card-head' },
          node('h3', { class: 'mail-section-title', text: t('Webmail (Roundcube)') }),
          badge(data.enabled ? t('Etkin') : t('Kapalı'), data.enabled ? 'ok' : 'off')),
        node('dl', { class: 'mail-facts' },
          node('div', {}, node('dt', { text: t('Adres') }),
            node('dd', {}, node('a', { href: data.url || '#', target: '_blank',
              rel: 'noopener noreferrer', text: data.url || '—' }))),
          node('div', {}, node('dt', { text: t('IMAP / SMTP sunucusu') }),
            node('dd', {}, node('code', { text: data.mail_host || '—' }))),
          data.client ? node('div', {}, node('dt', { text: 'IMAP' }),
            node('dd', { text: t('{port} · SSL/TLS', { port: String(data.client.imap.port) }) })) : null,
          data.client ? node('div', {}, node('dt', { text: 'POP3' }),
            node('dd', { text: t('{port} · SSL/TLS (veya {starttls} · STARTTLS)', {
              port: String(data.client.pop3.port),
              starttls: String(data.client.pop3.starttls_port) }) })) : null,
          data.client ? node('div', {}, node('dt', { text: 'SMTP' }),
            node('dd', { text: t('{port} · STARTTLS (veya {ssl} · SSL/TLS)', {
              port: String(data.client.smtp.port),
              ssl: String(data.client.smtp.ssl_port) }) })) : null,
          node('div', {}, node('dt', { text: t('Görsel') }),
            node('dd', {}, node('code', { text: data.image || '—' })))),
        node('p', { class: 'mail-muted',
          text: t('Tüm alan adları tek Roundcube kurulumunu kullanır. Kullanıcı tam e-posta adresi ve kendi parolasıyla girer; parola saklanmaz.') }),
        node('div', { class: 'mail-actions' },
          canManage && data.global_enabled
            ? button(data.domain_enabled ? t('Alan adı webmail kapat') :
              t('Alan adı webmail aç'), { class: 'mail-btn' }, function () {
                mutate('POST', '/webmail', { enabled: !data.domain_enabled },
                  t('Webmail ayarı güncellendi.')).catch(function () {});
              })
            : null,
          isAdmin
            ? button(data.global_enabled ? t('Genel webmail kapat') :
              t('Genel webmail aç'), { class: 'mail-btn mail-btn-ghost' }, function () {
                mutate('POST', '/webmail', {
                  enabled: !data.global_enabled, global_scope: true
                }, t('Genel webmail ayarı güncellendi.')).catch(function () {});
              })
            : null));
    }

    function spamCard() {
      var data = state.extras.spam || {};
      var settings = data.settings || {};
      var canManage = data.permissions && data.permissions.manage;
      var isAdmin = data.permissions && data.permissions.admin;
      var clamav = node('input', { type: 'checkbox', checked: settings.clamav });
      return node('section', { class: 'mail-card' },
        node('header', { class: 'mail-card-head' },
          node('h3', { class: 'mail-section-title', text: t('Spam ve virüs (Rspamd)') }),
          badge(data.enabled ? t('Etkin') : t('Kapalı'), data.enabled ? 'ok' : 'off')),
        node('dl', { class: 'mail-facts' },
          node('div', {}, node('dt', { text: t('Spam eşiği') }),
            node('dd', { text: String(settings.spam_threshold || '—') })),
          node('div', {}, node('dt', { text: t('Red eşiği') }),
            node('dd', { text: String(settings.reject_threshold || '—') })),
          node('div', {}, node('dt', { text: 'GreyList' }),
            node('dd', { text: settings.greylist ? t('Açık') : t('Kapalı') })),
          node('div', {}, node('dt', { text: t('Karantina') }),
            node('dd', { text: settings.quarantine ? t('Başlık + Junk') : t('Reddet') }))),
        node('p', { class: 'mail-muted',
          text: t('Spam eşiğini aşan posta sunucuda Junk klasörüne teslim edilir ve 30 gün sonra silinir; yalnız red eşiği aşılırsa reddedilir. Bir iletiyi Junk klasörüne taşımak ya da oradan çıkarmak spam filtresini eğitir.') }),
        node('div', { class: 'mail-actions' },
          canManage && data.global_enabled
            ? button(data.domain_enabled ? t('Alan adı spam kapat') :
              t('Alan adı spam aç'), { class: 'mail-btn' }, function () {
                mutate('POST', '/spam', { enabled: !data.domain_enabled },
                  t('Spam ayarı güncellendi.')).catch(function () {});
              })
            : null,
          isAdmin
            ? node('label', { class: 'mail-check' }, clamav,
              node('span', { text: ' ' + t('ClamAV (yüksek RAM)') }))
            : null,
          isAdmin
            ? button(data.global_enabled ? t('Genel spam kapat') : t('Genel spam aç'),
              { class: 'mail-btn mail-btn-ghost' }, function () {
                mutate('POST', '/spam', {
                  enabled: !data.global_enabled, global_scope: true,
                  clamav: clamav.checked
                }, t('Genel spam ayarı güncellendi.')).catch(function () {});
              })
            : null));
    }

    function dkimSection() {
      var data = state.extras.dkim || { selectors: [] };
      var items = data.selectors || [];
      var canManage = state.data && state.data.permissions &&
        state.data.permissions.manage;
      var selector = node('input', { name: 'selector', maxlength: '32',
        autocomplete: 'off', placeholder: 'mail2' });
      function rotate(action, value, dryRun) {
        var body = { action: action, dry_run: Boolean(dryRun) };
        if (value) body.selector = value;
        if (action === 'activate') body.confirm = hostname;
        mutate('POST', '/dkim/rotate', body, dryRun ? t('Deneme tamamlandı.') :
          t('DKIM işlemi tamamlandı.')).catch(function () {});
      }
      var rows = items.map(function (item) {
        return node('tr', { class: 'mail-dkim-row' },
          node('td', {}, node('code', { text: item.selector }),
            item.current ? badge(t('İmzalıyor'), 'ok') : null),
          node('td', {}, badge(item.state, item.state === 'active' ? 'ok' :
            (item.state === 'retired' || item.state === 'expired' ? 'warn' : 'info'))),
          node('td', {}, node('code', { text: item.dns_name })),
          node('td', { text: item.expires_in_days === null ||
            item.expires_in_days === undefined ? '—' :
            t('{n} gün', { n: item.expires_in_days }) }),
          node('td', { class: 'mail-row-actions' },
            canManage && !item.current
              ? button(t('DNS doğrula'), { class: 'mail-btn mail-btn-small' },
                function () { rotate('verify', item.selector, false); })
              : null,
            canManage && !item.current && item.state !== 'active'
              ? button(t('İmzayı geçir'), { class: 'mail-btn mail-btn-small' },
                function () { rotate('activate', item.selector, false); })
              : null,
            item.record
              ? button(t('TXT kopyala'), { class: 'mail-btn mail-btn-small' },
                function () { copy(item.record); })
              : null));
      });
      return node('section', { class: 'mail-card' },
        node('header', { class: 'mail-card-head' },
          node('h3', { class: 'mail-section-title', text: t('DKIM rotasyonu') }),
          badge(data.current || DEFAULT_SELECTOR, 'info')),
        node('p', { class: 'mail-muted',
          text: t('Yeni seçici için anahtar üretin, TXT kaydını yayınlayın, DNS doğrulamasından sonra imzayı geçirin. Eski seçici 30 gün geçerli kalır.') }),
        items.length
          ? node('table', { class: 'mail-table' },
            node('thead', {}, node('tr', {},
              node('th', { scope: 'col', text: t('Seçici') }),
              node('th', { scope: 'col', text: t('Durum') }),
              node('th', { scope: 'col', text: t('DNS adı') }),
              node('th', { scope: 'col', text: t('Kalan') }),
              node('th', { scope: 'col', text: t('İşlemler') }))),
            node('tbody', {}, rows))
          : node('p', { class: 'mail-muted', text: t('Henüz rotasyon kaydı yok.') }),
        canManage
          ? node('div', { class: 'mail-form' },
            field(t('Yeni seçici (isteğe bağlı)'), selector),
            node('div', { class: 'mail-actions' },
              button(t('Yeni anahtar (deneme)'), { class: 'mail-btn' }, function () {
                rotate('stage', selector.value.trim(), true);
              }),
              button(t('Yeni anahtar üret'), { class: 'mail-btn mail-btn-primary' },
                function () { rotate('stage', selector.value.trim(), false); }),
              button(t('Süresi dolanları temizle'), { class: 'mail-btn mail-btn-ghost' },
                function () { rotate('cleanup', null, false); })))
          : null);
    }

    function quotaSection() {
      var data = state.extras.quota || {};
      var summary = data.totals || {};
      var rows = (data.mailboxes || []).map(function (item) {
        return node('tr', { class: 'mail-quota-row' },
          node('td', {}, node('code', { text: item.email })),
          node('td', { text: mb(item.used_mb) }),
          node('td', { text: mb(item.quota_mb) }),
          node('td', {}, node('progress', { class: 'mail-quota-bar', max: '100',
            value: String(Math.min(100, item.percent || 0)),
            'aria-label': t('{ad} kotası', { ad: item.email }) }, String(item.percent || 0) + '%')),
          node('td', {}, item.over_quota ? badge(t('Aşıldı'), 'warn') :
            badge(t('Normal'), 'ok')));
      });
      return node('section', { class: 'mail-card' },
        node('header', { class: 'mail-card-head' },
          node('h3', { class: 'mail-section-title', text: t('Kota raporu') }),
          badge(data.source || 'db', 'info')),
        node('p', { class: 'mail-muted', text:
          t('Toplam: {kullanilan} / {kota} · {n} posta kutusu',
            { kullanilan: mb(summary.used_mb), kota: mb(summary.quota_mb), n: summary.mailboxes || 0 }) }),
        (data.over_quota && data.over_quota.length)
          ? node('p', { class: 'mail-status mail-status-error', role: 'alert',
            text: t('Kotası aşılan: {liste}', { liste: data.over_quota.map(function (item) {
              return item.email;
            }).join(', ') }) })
          : null,
        rows.length
          ? node('table', { class: 'mail-table' },
            node('thead', {}, node('tr', {},
              node('th', { scope: 'col', text: t('Posta kutusu') }),
              node('th', { scope: 'col', text: t('Kullanım') }),
              node('th', { scope: 'col', text: t('Kota') }),
              node('th', { scope: 'col', text: t('Doluluk') }),
              node('th', { scope: 'col', text: t('Durum') }))),
            node('tbody', {}, rows))
          : node('p', { class: 'mail-muted', text: t('Kota verisi yok.') }));
    }

    function dnsSection(data) {
      var dns = data.dns || {};
      var records = dns.records || [];
      var rows = records.map(function (record, index) {
        return node('div', { class: 'mail-dns-block' },
          node('header', { class: 'mail-dns-head' },
            node('code', { class: 'mail-dns-type', text: record.type }),
            node('code', { text: record.name }),
            record.priority === null || record.priority === undefined
              ? null
              : node('small', { text: t('Öncelik {n}', { n: record.priority }) })),
          node('div', { class: 'mail-dns-value-row' },
            node('code', { class: 'mail-dns-value',
              text: record.value || t('Anahtar üretilmedi') }),
            record.value
              ? button(t('Kopyala'), { class: 'mail-btn mail-btn-small', 'data-copy': String(index) },
                function () { copy(record.copy || record.value); })
              : null),
          record.note ? node('small', { class: 'mail-muted', text: record.note }) : null);
      });
      return node('section', { class: 'mail-card' },
        node('header', { class: 'mail-card-head' },
          node('h3', { class: 'mail-section-title', text: t('DNS kayıtları') }),
          badge(data.dkim && data.dkim.present ? t('DKIM hazır') : t('DKIM anahtarı yok'),
            data.dkim && data.dkim.present ? 'ok' : 'warn')),
        node('p', { class: 'mail-muted',
          text: t('Bu değerleri kopyalayıp DNS sağlayıcınıza ekleyin.') }),
        rows.length
          ? node('div', { class: 'mail-dns-grid' }, rows)
          : node('p', { class: 'mail-muted', text: t('DNS kaydı üretilemedi.') }),
        dns.guidance ? node('p', { class: 'mail-footnote', text: dns.guidance }) : null);
    }

    function render() {
      if (!root) return;
      var children = [];
      children.push(node('header', { class: 'mail-head' },
        node('div', {},
          node('h2', { class: 'mail-title', text: t('Mail') }),
          node('p', { class: 'mail-subtitle', text: hostname || t('Alan adı') })),
        node('div', { class: 'mail-head-actions' },
          state.busy ? node('span', { class: 'mail-busy', role: 'status',
            text: t('İşleniyor…') }) : null,
          button(t('Yenile'), { class: 'mail-btn mail-btn-ghost' }, function () {
            refresh();
          }))));
      children.push(statusLine(state.notice, 'success'));
      children.push(statusLine(state.error, 'error'));
      if (state.loading) {
        children.push(node('div', { class: 'mail-loading', role: 'status' },
          node('span', { class: 'mail-spinner', 'aria-hidden': 'true' }),
          node('span', { text: t('Yükleniyor…') })));
      } else if (state.data) {
        children.push(statusCard(state.data));
        children.push(secretCard());
        children.push(mailboxSection(state.data));
        children.push(aliasSection(state.data));
        children.push(catchallSection(state.data));
        if (state.extrasReady) {
          children.push(forwarderSection());
          children.push(autoresponderSection());
          children.push(webmailCard());
          children.push(spamCard());
          children.push(dkimSection());
          children.push(quotaSection());
          // Teslim günlüğü: kendi filtre durumunu tutar, yeniden çizimde korunur.
          if (!state.logNode && window.KatmanMailOps) {
            state.logNode = window.KatmanMailOps.deliveryLog({ domainId: domainId });
          }
          children.push(state.logNode || null);
        } else {
          children.push(node('div', { class: 'mail-loading', role: 'status' },
            node('span', { class: 'mail-spinner', 'aria-hidden': 'true' }),
            node('span', { text: t('Yükleniyor…') })));
        }
        children.push(dnsSection(state.data));
      } else {
        children.push(node('p', { class: 'mail-muted',
          text: t('Posta bilgisi görüntülenemiyor.') }));
      }
      root.replaceChildren();
      append(root, children);
    }

    return {
      mount: function (element) {
        root = element;
        render();
        if (!domainId) {
          state.loading = false;
          state.error = t('Alan adı seçilmedi.');
          render();
          return Promise.resolve();
        }
        return refresh();
      },
      refresh: refresh
    };
  }

  var view = {
    key: 'mail',
    label: N_('Mail'),
    render: function (element, ctx) {
      var instance = createView(ctx || {});
      instance.mount(element);
      return instance;
    }
  };

  if (typeof window !== 'undefined') {
    if (window.KatmanDomainTabs &&
        typeof window.KatmanDomainTabs.register === 'function') {
      window.KatmanDomainTabs.register('mail', { label: N_('Mail'), render: view.render });
    } else {
      window.KatmanViews = window.KatmanViews || {};
      window.KatmanViews.mail = view;
    }
  }
}());
