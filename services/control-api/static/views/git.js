/* Katman · Git dağıtımı sekmesi (bağımsız görünüm modülü).
 *
 * app.js bu dosyayı yüklerse `window.KatmanDomainTabs.register('git', …)` ile
 * kaydolur; kayıt defteri yoksa `window.KatmanViews.git` olarak açılır.
 * Tüm sunucu verisi DOM metin düğümü olarak yazılır: HTML dizgisi,
 * dinamik kod çalıştırma ve satır içi olay özniteliği kullanılmaz. Webhook sırrı, erişim jetonu
 * ve deploy anahtarı yalnızca üretildikleri yanıttan sonra bir kez gösterilir.
 */
(function () {
  'use strict';

  /* Onay diyaloğu: window.KatmanUI (app.js). Yoksa güvenli taraf: işlem yapılmaz. */
  function ask(opts) {
    return window.KatmanUI ? window.KatmanUI.confirm(opts) : Promise.resolve(false);
  }

  var STATUS = {
    queued: [N_('Sırada'), 'warn'],
    running: [N_('Çalışıyor'), 'warn'],
    ready: [N_('Başarılı'), ''],
    failed: [N_('Başarısız'), 'bad'],
    ignored: [N_('Yok sayıldı'), 'warn']
  };
  var TRIGGER = { manual: N_('Elle'), webhook: N_('Webhook') };
  var AUTH = { none: N_('Herkese açık'), token: N_('Erişim jetonu'), deploy_key: N_('Deploy anahtarı') };
  var ERRORS = {
    401: N_('Oturum doğrulanamadı. Yeniden giriş yapın.'),
    403: N_('Bu hesap Git dağıtımını yönetemez. Yönetici veya bayi yetkisi gerekir.'),
    404: N_('Site veya Git bağlantısı bulunamadı.'),
    409: N_('İşlem mevcut durumla çakışıyor. Bekleyen işi bitirin veya bağlantıyı kontrol edin.'),
    422: N_('Girilen değer geçersiz. Depo adresi, dal veya derleme komutunu kontrol edin.'),
    429: N_('İstek sınırı aşıldı. Kısa bir süre sonra tekrar deneyin.'),
    500: N_('Git bağlantısı kaydedilemedi. Yönetici sunucu kayıtlarını kontrol etmeli.'),
    503: N_('Git yardımcısı kullanılamıyor. Yönetici kurulumu kontrol etmeli.')
  };

  function node(tag, attrs) {
    var element = document.createElement(tag);
    if (attrs) {
      Object.keys(attrs).forEach(function (key) {
        var value = attrs[key];
        if (value === null || value === undefined || value === false) return;
        if (key === 'class') element.className = value;
        else if (key === 'text') element.textContent = String(value);
        else if (key === 'dataset') {
          Object.keys(value).forEach(function (name) { element.dataset[name] = value[name]; });
        } else if (key === 'checked' || key === 'disabled' || key === 'selected') {
          element[key] = Boolean(value);
        } else if (key.indexOf('on') === 0 && typeof value === 'function') {
          element.addEventListener(key.slice(2).toLowerCase(), value);
        } else element.setAttribute(key, String(value));
      });
    }
    append(element, Array.prototype.slice.call(arguments, 2));
    return element;
  }

  function append(parent, children) {
    if (children === null || children === undefined || children === false) return;
    if (Array.isArray(children)) {
      children.forEach(function (child) { append(parent, child); });
      return;
    }
    if (children instanceof Node) parent.appendChild(children);
    else parent.appendChild(document.createTextNode(String(children)));
  }

  function field(label, control, hint) {
    return node('label', { class: 'field' },
      node('span', { text: label }), control,
      hint ? node('small', { text: hint }) : null);
  }

  function button(label, attrs, handler) {
    var props = { type: 'button', class: 'quiet', text: label };
    if (attrs) Object.keys(attrs).forEach(function (key) { props[key] = attrs[key]; });
    if (handler) props.onclick = handler;
    return node('button', props);
  }

  function pill(text, tone) {
    return node('span', { class: 'pill ' + (tone || ''), text: text });
  }

  function statusPill(status) {
    var entry = STATUS[status] || [status || N_('Bilinmiyor'), 'warn'];
    return pill(t(entry[0]), entry[1]);
  }

  function section(title, children, action) {
    return node('section', { class: 'panel' },
      node('div', { class: 'panel-head' },
        node('h2', { text: title }), action || null),
      children);
  }

  function notice(message, kind) {
    if (!message) return null;
    return node('div', { class: 'notice ' + (kind || '') }, node('p', { text: message }));
  }

  function duration(value) {
    var ms = Number(value);
    if (!Number.isFinite(ms) || ms <= 0) return '—';
    if (ms < 1000) return ms + ' ms';
    if (ms < 60000) return t('{n} sn', { n: (ms / 1000).toFixed(1) });
    return t('{dakika} dk {saniye} sn', { dakika: Math.floor(ms / 60000), saniye: Math.round((ms % 60000) / 1000) });
  }

  function stamp(value) {
    if (!value) return '—';
    var date = new Date(value);
    if (isNaN(date.getTime())) return String(value);
    try { return date.toLocaleString('tr-TR'); } catch (e) { return date.toISOString(); }
  }

  function shortSha(value) {
    return value ? String(value).slice(0, 10) : '—';
  }

  function createView(ctx) {
    var state = {
      siteId: ctx && (ctx.siteId || ctx.site_id) ? String(ctx.siteId || ctx.site_id) : '',
      data: null,
      deployments: [],
      loading: true,
      busy: '',
      error: '',
      notice: '',
      revealed: null,
      form: { provider: 'github', repoUrl: '', branch: 'main', auth: 'none', token: '' },
      branch: '',
      build: '',
      ref: '',
      token: '',
      logs: null,
      logsError: '',
      destroyed: false,
      timers: []
    };
    var root = null;

    function apiPath(suffix) {
      return '/sites/' + encodeURIComponent(state.siteId) + '/git' + (suffix || '');
    }

    function call(method, path, body) {
      if (ctx && ctx.api && typeof ctx.api.request === 'function') {
        return ctx.api.request(method, path, body);
      }
      if (ctx && typeof ctx.request === 'function') {
        return ctx.request(method, path, body);
      }
      var token = (ctx && ctx.token) || null;
      if (!token && window.localStorage) token = window.localStorage.getItem('katman_token');
      var headers = { Accept: 'application/json' };
      if (body !== undefined && body !== null) headers['Content-Type'] = 'application/json';
      if (token) headers.Authorization = 'Bearer ' + token;
      return fetch(path, {
        method: method, headers: headers, credentials: 'same-origin',
        body: body === undefined || body === null ? undefined : JSON.stringify(body)
      }).then(function (response) {
        return response.text().then(function (text) {
          var data = null;
          try { data = text ? JSON.parse(text) : null; } catch (e) { data = null; }
          if (!response.ok) {
            var detail = data && (data.detail || data.message);
            var error = new Error(typeof detail === 'string' && detail.length < 240
              ? detail : t(ERRORS[response.status] || N_('İstek tamamlanamadı.')));
            error.status = response.status;
            throw error;
          }
          return data;
        });
      });
    }

    function errorText(error) {
      if (!error) return t('Bilinmeyen hata.');
      return t(ERRORS[error.status] || '') || error.message || t('İşlem tamamlanamadı.');
    }

    function resolveSite() {
      if (state.siteId) return Promise.resolve(state.siteId);
      var id = String((ctx && (ctx.domainId || ctx.domain_id || ctx.id)) || '');
      if (!id) return Promise.reject(new Error(t('Site kimliği bulunamadı.')));
      return call('GET', '/domains/' + encodeURIComponent(id)).then(function (data) {
        var domain = (data && (data.domain || data)) || {};
        if (!domain.site_id) throw new Error(t('Bu alan adına bağlı bir site yok.'));
        state.siteId = String(domain.site_id);
        state.native = domain.runtime === 'node';
        return state.siteId;
      });
    }

    function load() {
      state.loading = true;
      state.error = '';
      return resolveSite().then(function () {
        return Promise.all([
          call('GET', apiPath('')),
          call('GET', apiPath('/deployments')).catch(function () { return { deployments: [] }; })
        ]);
      }).then(function (results) {
        if (state.destroyed) return;
        state.data = results[0] || {};
        state.deployments = (results[1] && results[1].deployments) || [];
        var connection = state.data.connection;
        if (connection) {
          state.branch = connection.branch || 'main';
          state.build = (connection.build_cmd || []).join('\n');
        }
      }).catch(function (error) {
        if (!state.destroyed) state.error = errorText(error);
      }).then(function () {
        state.loading = false;
        if (!state.destroyed && root) paint();
      });
    }

    function loadHistoryOnly() {
      return call('GET', apiPath('/deployments')).then(function (data) {
        if (state.destroyed) return;
        state.deployments = (data && data.deployments) || [];
        paint();
      }).catch(function () {});
    }

    function schedulePoll() {
      state.timers.forEach(function (id) { clearTimeout(id); });
      state.timers = [];
      var pending = state.deployments.some(function (item) {
        return item.status === 'queued' || item.status === 'running';
      });
      if (!pending) return;
      state.timers.push(setTimeout(function () {
        if (!state.destroyed) loadHistoryOnly();
      }, 2500));
    }

    function busy(name) {
      return state.busy === name;
    }

    function setBusy(name) {
      state.busy = name;
      paint();
    }

    function clearBusy() {
      state.busy = '';
      paint();
    }

    function refresh() {
      state.logs = null;
      state.logsError = '';
      state.notice = '';
      state.revealed = null;
      return load();
    }

    function connect(event) {
      if (event) event.preventDefault();
      if (busy('connect')) return;
      var form = state.form;
      var body = {
        provider: form.provider,
        repo_url: form.repoUrl.trim(),
        branch: form.branch.trim() || 'main',
        auth: form.auth
      };
      if (form.auth === 'token') body.token = form.token;
      state.busy = 'connect';
      state.error = '';
      paint();
      call('POST', apiPath('/connect'), body).then(function (data) {
        state.busy = '';
        state.notice = t('Depo bağlandı. Webhook sırrı ve anahtar bir kez gösteriliyor.');
        state.revealed = data;
        state.form.token = '';
        return load();
      }).catch(function (error) {
        state.busy = '';
        state.error = errorText(error);
        paint();
      });
    }

    function saveSettings(event) {
      if (event) event.preventDefault();
      if (busy('save')) return;
      var lines = state.build.split(/\r?\n/).map(function (line) { return line.trim(); })
        .filter(function (line) { return line.length > 0; });
      state.busy = 'save';
      state.error = '';
      paint();
      call('PATCH', apiPath(''), { branch: state.branch.trim(), build_cmd: lines })
        .then(function () {
          state.busy = '';
          state.notice = t('Ayarlar kaydedildi.');
          return load();
        }).catch(function (error) {
          state.busy = '';
          state.error = errorText(error);
          paint();
        });
    }

    function deployNow() {
      if (busy('deploy')) return;
      state.busy = 'deploy';
      state.error = '';
      state.notice = '';
      paint();
      var body = state.ref.trim() ? { ref: state.ref.trim() } : {};
      call('POST', apiPath('/deploy'), body).then(function () {
        state.busy = '';
        state.notice = t('Dağıtım sıraya alındı.');
        state.ref = '';
        return loadHistoryOnly();
      }).catch(function (error) {
        state.busy = '';
        state.error = errorText(error);
        paint();
      });
    }

    function rotateWebhook() {
      if (busy('webhook')) return;
      state.busy = 'webhook';
      state.error = '';
      paint();
      call('POST', apiPath('/webhook/rotate'), {}).then(function (data) {
        state.busy = '';
        state.revealed = data;
        state.notice = t('Webhook adresi ve sırrı yenilendi; eskiler geçersiz.');
        return load();
      }).catch(function (error) {
        state.busy = '';
        state.error = errorText(error);
        paint();
      });
    }

    function rotateToken(event) {
      if (event) event.preventDefault();
      if (busy('token') || !state.token.trim()) return;
      state.busy = 'token';
      state.error = '';
      paint();
      call('POST', apiPath('/token'), { token: state.token.trim() }).then(function () {
        state.busy = '';
        state.token = '';
        state.notice = t('Erişim jetonu yenilendi.');
        paint();
      }).catch(function (error) {
        state.busy = '';
        state.error = errorText(error);
        paint();
      });
    }

    async function disconnect() {
      if (busy('disconnect')) return;
      if (!await ask({ body: N_('Git bağlantısı kaldırılsın mı? Geçmiş dağıtım kayıtları korunur.'), confirmLabel: N_('Bağlantıyı kaldır'), danger: true })) return;
      state.busy = 'disconnect';
      state.error = '';
      paint();
      call('POST', apiPath('/disconnect')).then(function () {
        state.busy = '';
        state.revealed = null;
        state.notice = t('Git bağlantısı kaldırıldı.');
        return load();
      }).catch(function (error) {
        state.busy = '';
        state.error = errorText(error);
        paint();
      });
    }

    function showLogs(id) {
      state.logsError = '';
      state.logs = { id: id, loading: true, data: null };
      paint();
      call('GET', apiPath('/deployments/' + encodeURIComponent(id))).then(function (data) {
        state.logs = { id: id, loading: false, data: data };
        paint();
      }).catch(function (error) {
        state.logs = { id: id, loading: false, data: null };
        state.logsError = errorText(error);
        paint();
      });
    }

    function copyButton(value, label) {
      return button(label || t('Kopyala'), { class: 'quiet' }, function (event) {
        var target = event.currentTarget;
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(String(value)).then(function () {
            target.textContent = t('Kopyalandı');
            setTimeout(function () { target.textContent = label || t('Kopyala'); }, 1500);
          }).catch(function () { target.textContent = t('Kopyalanamadı'); });
        } else {
          target.textContent = t('Panoya kopyalama desteklenmiyor');
        }
      });
    }

    function secretPanel() {
      if (!state.revealed) return null;
      var children = [];
      var webhook = state.revealed.webhook || {};
      if (webhook.url) {
        children.push(field(t('Webhook adresi'), node('code', { text: webhook.url }),
          t('Depo ayarlarında bu adresi kullanın.')));
        if (webhook.secret) {
          children.push(field(t('Webhook sırrı'), node('code', { text: webhook.secret }),
            t('GitHub imza doğrulaması veya GitLab X-Gitlab-Token değeri.')));
          children.push(node('div', { class: 'row' }, copyButton(webhook.secret, t('Sırrı kopyala'))));
        }
      }
      var key = state.revealed.deploy_key;
      if (key && key.public_key) {
        children.push(field(t('Deploy anahtarı (genel)'),
          node('code', { text: key.public_key }),
          t('Depoya yazma değil, salt okunur deploy anahtarı olarak ekleyin.')));
        children.push(node('div', { class: 'row' },
          copyButton(key.public_key, t('Genel anahtarı kopyala'))));
      }
      children.push(node('p', { class: 'muted',
        text: t('Bu değerler bir daha gösterilmez. Kaybettiyseniz sırrı veya anahtarı yenileyin.') }));
      return section(t('Bir kez gösterilen değerler'), children);
    }

    function connectForm() {
      var provider = node('select', {
        onchange: function (event) { state.form.provider = event.target.value; }
      }, node('option', { value: 'github', text: 'GitHub' }),
         node('option', { value: 'gitlab', text: 'GitLab' }));
      provider.value = state.form.provider;
      var auth = node('select', {
        onchange: function (event) {
          state.form.auth = event.target.value;
          paint();
        }
      }, node('option', { value: 'none', text: t('Herkese açık (kimlik doğrulama yok)') }),
         node('option', { value: 'token', text: t('Erişim jetonu') }),
         node('option', { value: 'deploy_key', text: t('Deploy anahtarı üret') }));
      auth.value = state.form.auth;
      var repo = node('input', {
        type: 'url', name: 'repo_url', maxlength: '300', autocomplete: 'off',
        value: state.form.repoUrl, placeholder: 'https://github.com/kullanici/depo',
        oninput: function (event) { state.form.repoUrl = event.target.value; }
      });
      var branch = node('input', {
        type: 'text', name: 'branch', maxlength: '100', autocomplete: 'off',
        value: state.form.branch,
        oninput: function (event) { state.form.branch = event.target.value; }
      });
      var children = [
        node('div', { class: 'formgrid' },
          field(t('Sağlayıcı'), provider),
          field(t('Dal'), branch),
          field(t('Depo adresi'), repo, t('Yalnızca https://github.com veya https://gitlab.com adresleri.')),
          field(t('Kimlik doğrulama'), auth)),
      ];
      if (state.form.auth === 'token') {
        children.push(field(t('Erişim jetonu'), node('input', {
          type: 'password', name: 'token', maxlength: '512', autocomplete: 'new-password',
          value: state.form.token,
          oninput: function (event) { state.form.token = event.target.value; }
        }), t('Jeton yalnızca 0600 izinli sunucu dosyasında saklanır; veritabanına yazılmaz.')));
      }
      if (state.form.auth === 'deploy_key') {
        children.push(notice(t('Bağlantıdan sonra ed25519 genel anahtar bir kez gösterilir. Depoya salt okunur deploy anahtarı olarak ekleyin.'), ''));
      }
      children.push(node('div', { class: 'row' },
        button(t('Depoyu bağla'), {
          class: 'primary', disabled: busy('connect'), type: 'submit'
        })));
      return section(t('Depo bağla'), node('form', {
        onsubmit: connect
      }, children));
    }

    function statusCard(connection, caps, last) {
      var rows = [
        [t('Sağlayıcı'), connection.provider === 'gitlab' ? 'GitLab' : 'GitHub'],
        [t('Depo'), connection.repo_url],
        [t('Dal'), connection.branch],
        [t('Kimlik doğrulama'), t(AUTH[connection.auth] || connection.auth)],
        [t('Son dağıtım'), last ? t((STATUS[last.status] || [last.status])[0]) : t('Henüz yok')],
        [t('Son işleme'), last ? shortSha(last.commit_sha) : '—'],
        [t('Süre'), last ? duration(last.duration_ms) : '—']
      ];
      var list = node('dl', { class: 'node-facts git-facts' });
      rows.forEach(function (row) {
        list.appendChild(node('div', {},
          node('dt', { text: row[0] }), node('dd', { text: row[1] || '—' })));
      });
      var actions = node('div', { class: 'row' },
        node('input', {
          type: 'text', name: 'ref', maxlength: '100', autocomplete: 'off',
          placeholder: t('Dal, etiket veya commit (isteğe bağlı)'),
          value: state.ref,
          oninput: function (event) { state.ref = event.target.value; }
        }),
        button(busy('deploy') ? t('Sıraya alınıyor…') : t('Şimdi dağıt'), {
          class: 'primary', disabled: busy('deploy') || !caps.can_deploy
        }, deployNow),
        button(t('Yenile'), { class: 'quiet', disabled: state.loading }, refresh));
      if (!caps.can_deploy) {
        actions.appendChild(node('p', { class: 'muted',
          text: t('Bu hesap veya plan dağıtım başlatamaz.') }));
      }
      return section(t('Bağlantı durumu'), [list, actions]);
    }

    function settingsCard(connection) {
      var branch = node('input', {
        type: 'text', name: 'branch', maxlength: '100', autocomplete: 'off',
        value: state.branch || connection.branch,
        oninput: function (event) { state.branch = event.target.value; }
      });
      var build = node('textarea', {
        name: 'build_cmd', rows: '5', spellcheck: 'false',
        placeholder: 'npm\nrun\nbuild',
        oninput: function (event) { state.build = event.target.value; }
      });
      build.value = state.build;
      var form = node('form', { onsubmit: saveSettings },
        node('div', { class: 'formgrid' },
          field(t('İzlenen dal'), branch),
          state.native ? null : field(t('Derleme komutu'), build,
            t('Her satır bir argümandır. Yalnızca npm, pnpm, yarn, composer veya pip.'))),
        state.native ? node('p', { class: 'muted git-note', text: t('Kod sitenin klasörüne konur, paketler kurulur, build komutu varsa derlenir ve uygulama yeniden başlar. Yüklediğiniz dosyalar ve .env yerinde kalır.') }) : null,
        node('div', { class: 'row' },
          button(busy('save') ? t('Kaydediliyor…') : t('Kaydet'), {
            class: 'primary', type: 'submit', disabled: busy('save')
          })));
      return section(state.native ? t('Dal') : t('Dal ve derleme'), form);
    }

    function webhookCard(connection) {
      var children = [
        field(t('Webhook adresi (gizli)'),
          node('code', { text: (connection.webhook && connection.webhook.url) || '—' }),
          t('Tam adres ve sır yalnızca bağlantı veya yenileme yanıtında gösterilir.')),
        node('p', { class: 'muted',
          text: t('GitHub: Payload URL, content type application/json ve sır ile push olayı. GitLab: Push events ve Secret token alanına webhook sırrını girin.') }),
        node('div', { class: 'row' },
          button(busy('webhook') ? t('Yenileniyor…') : t('Webhook sırrını yenile'), {
            class: 'quiet', disabled: busy('webhook')
          }, rotateWebhook))
      ];
      return section(t('Webhook'), children);
    }

    function tokenCard() {
      var form = node('form', { onsubmit: rotateToken },
        node('div', { class: 'formgrid' },
          field(t('Yeni erişim jetonu'), node('input', {
            type: 'password', name: 'token', maxlength: '512', autocomplete: 'new-password',
            value: state.token,
            oninput: function (event) { state.token = event.target.value; }
          }), t('Yeni jeton hemen geçerli olur; eskisi iptal edilmelidir.'))),
        node('div', { class: 'row' },
          button(busy('token') ? t('Yenileniyor…') : t('Jetonu yenile'), {
            class: 'quiet', type: 'submit', disabled: busy('token')
          })));
      return section(t('Erişim jetonu'), form);
    }

    function historyTable() {
      if (!state.deployments.length) {
        return section(t('Dağıtım geçmişi'), node('p', { class: 'empty',
          text: t('Henüz dağıtım yok. Şimdi dağıt ile ilk sürümü oluşturun.') }));
      }
      var body = node('tbody');
      state.deployments.forEach(function (item) {
        var actions = node('div', { class: 'row' },
          button(t('Loglar'), { class: 'quiet' }, function () { showLogs(item.id); }));
        var row = node('tr', {},
          node('td', {}, node('code', { text: shortSha(item.commit_sha) }),
            node('br'), node('small', { text: item.branch || '—' })),
          node('td', { text: item.commit_message || '—' }),
          node('td', {}, statusPill(item.status), node('br'),
            node('small', { text: t(TRIGGER[item.trigger] || item.trigger || '—') })),
          node('td', { text: duration(item.duration_ms) }),
          node('td', { text: item.actor || t('sistem') }),
          node('td', { text: stamp(item.created_at) }),
          node('td', {}, actions));
        body.appendChild(row);
      });
      var table = node('div', { class: 'tablewrap' },
        node('table', {},
          node('thead', {}, node('tr', {},
            node('th', { text: t('İşleme') }), node('th', { text: t('Mesaj') }),
            node('th', { text: t('Durum') }), node('th', { text: t('Süre') }),
            node('th', { text: t('Aktör') }), node('th', { text: t('Tarih') }),
            node('th', { text: '' }))),
          body));
      var children = [table];
      if (state.logs) children.push(logsPanel());
      return section(t('Dağıtım geçmişi'), children);
    }

    function logsPanel() {
      var logs = state.logs;
      if (!logs) return null;
      var children = [];
      if (logs.loading) children.push(node('p', { class: 'muted', text: t('Loglar yükleniyor…') }));
      else if (state.logsError) children.push(notice(state.logsError, 'danger'));
      else if (logs.data) {
        children.push(node('p', { class: 'muted',
          text: t('İşleme {kod}', { kod: shortSha(logs.data.commit_sha) }) + ' · ' +
                t((STATUS[logs.data.status] || [logs.data.status])[0]) + ' · ' +
                duration(logs.data.duration_ms) }));
        children.push(node('pre', { class: 'git-logs', text: logs.data.logs || t('Log çıktısı yok.') }));
      }
      children.push(node('div', { class: 'row' },
        button(t('Kapat'), { class: 'quiet' }, function () {
          state.logs = null;
          state.logsError = '';
          paint();
        })));
      return node('div', { class: 'panel-sub' }, node('h3', { text: t('Dağıtım logu') }), children);
    }

    function dangerCard() {
      return section(t('Bağlantıyı kaldır'),
        node('p', { class: 'muted',
          text: t('Jeton, webhook sırrı ve deploy anahtarı silinir. Dağıtım geçmişi ve etkin sürüm korunur.') }),
        button(busy('disconnect') ? t('Kaldırılıyor…') : t('Bağlantıyı kaldır'), {
          class: 'danger', disabled: busy('disconnect')
        }, disconnect));
    }

    function paint() {
      if (!root) return;
      root.replaceChildren();
      var children = [];
      children.push(node('div', { class: 'panel-head' },
        node('h2', { text: t('Git dağıtımı') }),
        button(state.loading ? t('Yükleniyor…') : t('Yenile'), {
          class: 'quiet', disabled: state.loading
        }, refresh)));
      if (state.error) children.push(notice(state.error, 'danger'));
      if (state.notice) children.push(notice(state.notice, ''));
      var data = state.data || {};
      var connection = data.connection;
      var caps = data.capabilities || {};
      if (state.loading && !data.connection) {
        children.push(node('p', { class: 'muted', text: t('Git durumu yükleniyor…') }));
      } else if (!connection) {
        children.push(connectForm());
      } else {
        if (state.revealed) children.push(secretPanel());
        children.push(statusCard(connection, caps, data.last_deploy));
        if (caps.can_manage) children.push(settingsCard(connection));
        children.push(webhookCard(connection));
        if (caps.can_manage && connection.auth === 'token') children.push(tokenCard());
        children.push(historyTable());
        if (caps.can_manage) children.push(dangerCard());
      }
      append(root, children);
      schedulePoll();
    }

    return {
      mount: function (element) {
        root = element;
        paint();
        return load();
      },
      refresh: load,
      destroy: function () {
        state.destroyed = true;
        state.timers.forEach(function (id) { clearTimeout(id); });
        state.timers = [];
      }
    };
  }

  var view = {
    key: 'git',
    label: 'Git',
    render: function (element, ctx) {
      var instance = createView(ctx || {});
      instance.mount(element);
      return instance;
    }
  };

  if (typeof window !== 'undefined') {
    if (window.KatmanDomainTabs && typeof window.KatmanDomainTabs.register === 'function') {
      window.KatmanDomainTabs.register('git', { label: 'Git', render: view.render });
    } else {
      window.KatmanViews = window.KatmanViews || {};
      window.KatmanViews.git = view;
    }
  }
}());
