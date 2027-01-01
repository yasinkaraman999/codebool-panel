/* Katman · WordPress sekmesi (bağımsız görünüm modülü).
 *
 * app.js bu dosyayı yüklerse `window.KatmanDomainTabs.register('wordpress', …)`
 * ile kaydolur; kayıt defteri yoksa `window.KatmanViews.wordpress` olarak
 * açılır. Tüm sunucu verisi DOM metin düğümü olarak yazılır: HTML dizgisi,
 * dinamik kod çalıştırma ve satır içi olay özniteliği kullanılmaz. Parola
 * alanları yalnızca yanıtı üreten istekten sonra, bir kez gösterilir.
 */
(function () {
  'use strict';

  var BASE = '/domains/';
  var SEVERITY = {
    critical: [N_('Kritik'), 'bad'],
    high: [N_('Yüksek'), 'bad'],
    medium: [N_('Orta'), 'warn'],
    low: [N_('Düşük'), ''],
    info: [N_('Bilgi'), '']
  };
  var ERRORS = {
    403: N_('Bu işlem için yetkiniz yok. Çekirdek güncellemesi ve kurulum yönetici veya bayi gerektirir.'),
    404: N_('Alan adı bulunamadı.'),
    409: N_('İşlem mevcut durumla çakışıyor. Listeyi yenileyip tekrar deneyin.'),
    422: N_('Girilen değerler veya plan kapasitesi bu işlem için uygun değil.'),
    502: N_('WordPress işlemi başarısız oldu; güncelleme geri alınmış olabilir.'),
    504: N_('WordPress işlemi zaman aşımına uğradı.')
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
    if (typeof Node !== 'undefined' && children instanceof Node) parent.appendChild(children);
    else parent.appendChild(document.createTextNode(String(children)));
  }

  function clear(element) {
    while (element.firstChild) element.removeChild(element.firstChild);
  }

  function pill(text, tone) {
    return node('span', { class: 'pill' + (tone ? ' ' + tone : ''), text: text });
  }

  function fmtBytes(value) {
    var n = Number(value) || 0;
    if (n >= 1073741824) return (n / 1073741824).toFixed(1).replace('.', ',') + ' GB';
    if (n >= 1048576) return (n / 1048576).toFixed(1).replace('.', ',') + ' MB';
    if (n >= 1024) return (n / 1024).toFixed(1).replace('.', ',') + ' KB';
    return n + ' B';
  }

  function fmtDate(value) {
    if (!value) return '—';
    var date = new Date(value);
    if (isNaN(date.getTime())) return String(value);
    return date.toLocaleString('tr-TR', { hour12: false });
  }

  function statusMessage(status, text) {
    return t(ERRORS[status] || '') || text || t('İstek tamamlanamadı.');
  }

  function field(labelText, control, hint) {
    var id = control.id || 'wp-' + Math.random().toString(36).slice(2, 9);
    control.id = id;
    return node('label', { class: 'field', for: id },
      node('span', { text: labelText }), control,
      hint ? node('small', { text: hint }) : null);
  }

  function button(label, className, handler) {
    return node('button', { type: 'button', class: className || 'quiet', text: label,
      onclick: handler });
  }

  function notice(title, text, kind) {
    return node('div', { class: 'notice' + (kind ? ' ' + kind : ''), role: kind === 'danger' ? 'alert' : null },
      node('strong', { text: title }),
      text ? node('p', { text: text }) : null);
  }

  function empty(title, text) {
    return node('div', { class: 'empty-state' },
      node('strong', { text: title }), node('p', { text: text }));
  }

  function table(headers, rows) {
    var thead = node('thead', null, node('tr', null,
      headers.map(function (label) { return node('th', { text: label }); })));
    var tbody = node('tbody', null, rows.length ? rows : [node('tr', null,
      node('td', { colspan: String(headers.length), class: 'muted', text: t('Kayıt yok.') }))]);
    return node('div', { class: 'tablewrap' }, node('table', null, thead, tbody));
  }

  function createView(ctx) {
    var root = null, installer = null;
    var state = {
      domainId: String(ctx && (ctx.domainId || ctx.id) || ''),
      data: null,
      loading: false,
      busy: false,
      error: '',
      message: '',
      messageTone: '',
      stagingResult: null,
      staging: '',
      dryRun: false,
      selectedPlugins: {},
      selectedThemes: {},
      lastUpdate: null,
      destroyed: false
    };

    function api(method, path, body) {
      var call = ctx && ctx.api && typeof ctx.api.request === 'function'
        ? ctx.api.request
        : ctx && typeof ctx.request === 'function'
          ? ctx.request
          : null;
      if (call) return call(method, path, body);
      var options = { method: method, credentials: 'same-origin', headers: {} };
      if (body !== undefined) {
        options.headers['content-type'] = 'application/json';
        options.body = JSON.stringify(body);
      }
      return fetch(path, options).then(function (response) {
        return response.json().catch(function () { return {}; }).then(function (data) {
          if (!response.ok) {
            var error = new Error(statusMessage(response.status,
              data && (data.detail || data.message)));
            error.status = response.status;
            throw error;
          }
          return data;
        });
      });
    }

    function base(path) {
      return BASE + encodeURIComponent(state.domainId) + '/wordpress' + (path || '');
    }

    function fail(error) {
      if (state.destroyed) return;
      state.busy = state.loading = false;
      state.error = statusMessage(error && error.status, error && error.message);
      render();
    }

    function load() {
      state.loading = true;
      state.error = '';
      api('GET', base()).then(function (data) {
        if (state.destroyed) return;
        state.loading = false;
        state.data = data || {};
        render();
      }).catch(fail);
    }

    function refresh(message) {
      state.message = message || '';
      state.messageTone = '';
      load();
    }

    function caps() {
      return (state.data && state.data.capabilities) || {};
    }

    function addMessage(kind, text) {
      state.message = text;
      state.messageTone = kind || '';
    }

    function header(data) {
      var installed = Boolean(data.detected);
      return node('div', { class: 'panel-head' },
        node('div', null,
          node('p', { class: 'eyebrow', text: 'WORDPRESS' }),
          node('h2', { text: data.hostname || 'WordPress' }),
          node('p', { class: 'muted', text: state.loading ? t('Yükleniyor…') : installed
            ? 'WordPress ' + (data.version || '') + ' · PHP ' + (data.php_version || '—')
            : t('Bu alan adında WordPress bulunamadı.') })),
        node('div', { class: 'row' }, state.loading ? null :
          pill(installed ? t('Kurulu') : t('Kurulu değil'), installed ? '' : 'warn')));
    }

    function overview(data) {
      var rows = [
        [t('Sürüm'), data.version || '—'],
        [t('Dil'), data.locale || '—'],
        ['WordPress CLI', data.wpcli_version || '—'],
        ['PHP', data.php_version || '—'],
        [t('Veritabanı boyutu'), fmtBytes(data.db_size_bytes)],
        [t('Yönetim adresi'), data.admin_url || '—'],
        [t('Çekirdek güncellemesi'), data.core && data.core.update_available
          ? t('Var: {surum}', { surum: data.core.update_version || '' }) : t('Yok')],
        [t('Son tarama'), data.last_scan ? fmtDate(data.last_scan.checked_at) : '—']
      ];
      return node('section', { class: 'panel' },
        node('h2', { text: t('Durum') }),
        node('div', { class: 'detail-grid' }, rows.map(function (row) {
          return node('div', { class: 'detail-item' },
            node('small', { text: row[0] }),
            node('strong', { text: row[1] }));
        })));
    }

    /* The installation itself is on the site's page too: views/php-apps.js. */
    function installBox(data) {
      if (!installer) {
        installer = node('div');
        var target = installer;
        setTimeout(function () {
          KatmanPhpApps.mount(target, state.domainId, { only: 'wordpress', done: function () { load(); render(); },
            other: data.capabilities && data.capabilities.install ? t('Site klasöründe dosya var; WordPress yalnız boş klasöre kurulur.')
              : t('WordPress’i yönetici veya bayi kurar.') });
        }, 0);
      }
      return installer;
    }

    function updateSelectionKey(kind) {
      return kind === 'theme' ? state.selectedThemes : state.selectedPlugins;
    }

    function selectionFor(kind) {
      return Object.keys(updateSelectionKey(kind)).filter(function (slug) {
        return updateSelectionKey(kind)[slug];
      });
    }

    function itemTable(kind, items) {
      var selected = updateSelectionKey(kind);
      var rows = (items || []).map(function (item) {
        var box = node('input', { type: 'checkbox', checked: Boolean(selected[item.slug]),
          disabled: !item.update });
        box.addEventListener('change', function () { selected[item.slug] = box.checked; });
        return node('tr', null,
          node('td', null, box),
          node('td', null, node('strong', { text: item.name || item.slug }),
            node('br'), node('small', { text: item.slug })),
          node('td', { text: item.version || '—' }),
          node('td', { text: item.update ? (item.update_version || t('güncelleme')) : '—' }),
          node('td', null, pill(item.status || 'unknown',
            item.status === 'active' ? '' : 'warn')));
      });
      return table([t('Seç'), t('Ad'), t('Sürüm'), t('Yeni sürüm'), t('Durum')], rows);
    }

    function updatePanel(data) {
      var c = caps();
      if (!c.update) {
        return node('section', { class: 'panel' },
          node('h2', { text: t('Güncellemeler') }),
          notice(t('Güncelleme yetkisi yok.'), t('Bu hesap bu alan adında güncelleme çalıştıramaz.')));
      }
      var plugins = data.plugins || [];
      var themes = data.themes || [];
      var core = data.core || {};
      var dry = node('input', { type: 'checkbox', checked: state.dryRun });
      dry.addEventListener('change', function () { state.dryRun = dry.checked; render(); });
      var backup = node('input', { type: 'checkbox', checked: true, disabled: true });
      var actions = node('div', { class: 'row' },
        button(t('Çekirdeği güncelle'), c.update_core ? 'primary' : 'quiet', function () {
          if (!c.update_core) return;
          runUpdate('core', []);
        }),
        button(t('Eklentileri güncelle'), 'quiet', function () {
          runUpdate('plugins', selectionFor('plugin'));
        }),
        button(t('Temaları güncelle'), 'quiet', function () {
          runUpdate('themes', selectionFor('theme'));
        }),
        button(t('Yedek al'), 'quiet', function () { runBackup(); }));
      if (!c.update_core) actions.children[0].disabled = true;
      var panel = node('section', { class: 'panel' },
        node('div', { class: 'panel-head' },
          node('h2', { text: t('Güncellemeler') }),
          pill(core.update_available ? t('Çekirdek güncellemesi var') : t('Çekirdek güncel'),
            core.update_available ? 'warn' : '')),
        node('p', { class: 'muted', text: t('Gerçek güncellemeden önce dosya ve veritabanı yedeği zorunludur; sağlık kontrolü başarısız olursa işlem geri alınır.') }),
        node('div', { class: 'row' },
          node('label', { class: 'field' }, node('span', { text: t('Deneme (dry-run)') }), dry),
          node('label', { class: 'field' }, node('span', { text: t('Güncelleme öncesi yedek') }), backup)),
        actions,
        node('h3', { text: t('Eklentiler') }), itemTable('plugin', plugins),
        node('h3', { text: t('Temalar') }), itemTable('theme', themes));
      if (state.lastUpdate) {
        var result = state.lastUpdate;
        var after = result.after || {};
        panel.appendChild(node('div', { class: 'notice' },
          node('strong', { text: result.dry_run ? t('Deneme tamamlandı.') : t('Güncelleme tamamlandı.') }),
          node('p', { text: t('Sürüm: {eski} → {yeni} · Sağlık: {kod}', {
            eski: (result.before && result.before.version) || '—', yeni: after.version || '—',
            kod: (result.health && result.health.http_code) || '—' }) }),
          node('p', { text: t('Yedek: {kimlik}', { kimlik: (result.backup && result.backup.backup_id) || t('yok') }) })));
      }
      return panel;
    }

    function runUpdate(targets, slugs) {
      if (state.busy) return;
      state.busy = true;
      state.error = '';
      state.message = state.dryRun ? t('Deneme çalışıyor…') : t('Güncelleme çalışıyor…');
      render();
      api('POST', base('/update'), {
        targets: targets,
        slugs: slugs || [],
        dry_run: state.dryRun,
        create_backup: !state.dryRun
      }).then(function (data) {
        if (state.destroyed) return;
        state.busy = false;
        state.lastUpdate = data || {};
        addMessage('', state.dryRun ? t('Deneme tamamlandı.') : t('Güncelleme tamamlandı.'));
        load();
      }).catch(fail);
    }

    function runBackup() {
      if (state.busy) return;
      state.busy = true;
      state.error = '';
      state.message = t('Yedek alınıyor…');
      render();
      api('POST', base('/backup'), {}).then(function (data) {
        if (state.destroyed) return;
        state.busy = false;
        addMessage('', t('Yedek alındı: {kimlik}', { kimlik: (data && data.backup_id) || '' }));
        load();
      }).catch(fail);
    }

    function securityPanel(data) {
      var c = caps();
      var scan = data.security || data.last_scan;
      var findings = (scan && scan.findings) || [];
      var panel = node('section', { class: 'panel' },
        node('div', { class: 'panel-head' },
          node('h2', { text: t('Güvenlik taraması') }),
          node('div', { class: 'row' },
            scan ? pill(t('Puan {n}', { n: scan.score === undefined ? '—' : String(scan.score) }),
              Number(scan.score) >= 80 ? '' : 'warn') : null,
            button(t('Tara'), c.scan ? 'primary' : 'quiet', function () { runScan(); })))); 
      if (!c.scan) panel.appendChild(notice(t('Tarama yetkisi yok.'),
        t('Bu hesap güvenlik taraması çalıştıramaz.')));
      panel.appendChild(node('p', { class: 'muted', text: t('Sürümler, terk edilmiş eklentiler, dosya izinleri, hata ayıklama bayrakları, yönetici sayısı ve destek süresi kontrol edilir.') }));
      if (scan) {
        panel.appendChild(node('p', { class: 'muted', text: t('Son tarama: {tarih}', { tarih: fmtDate(scan.checked_at) }) }));
        panel.appendChild(table([t('Önem'), t('Bulgu'), t('Ayrıntı'), t('Öneri')],
          findings.map(function (item) {
            var meta = SEVERITY[item.severity] || [item.severity || '—', ''];
            return node('tr', null,
              node('td', null, pill(t(meta[0]), meta[1])),
              node('td', null, node('strong', { text: item.title || '' })),
              node('td', { text: item.detail || '' }),
              node('td', { class: 'muted', text: item.remediation || '' }));
          })));
        if (!findings.length) panel.appendChild(empty(t('Bulgu yok.'), t('Tarama temiz görünüyor.')));
      } else {
        panel.appendChild(empty(t('Tarama yok.'), t('İlk güvenlik taramasını başlatın.')));
      }
      return panel;
    }

    function runScan() {
      if (state.busy) return;
      state.busy = true;
      state.error = '';
      state.message = t('Güvenlik taraması çalışıyor…');
      render();
      api('POST', base('/scan'), {}).then(function () {
        if (state.destroyed) return;
        state.busy = false;
        addMessage('', t('Güvenlik taraması tamamlandı.'));
        load();
      }).catch(fail);
    }

    function stagingPanel(data) {
      var c = caps();
      if (!c.clone_staging) {
        return node('section', { class: 'panel' },
          node('h2', { text: t('Staging') }),
          notice(t('Staging için yetki yok.'), t('Staging kopyası yalnızca yönetici veya bayi tarafından oluşturulur.')));
      }
      if (state.stagingResult) {
        var result = state.stagingResult;
        var auth = result.basic_auth || {};
        return node('section', { class: 'panel' },
          node('h2', { text: t('Staging hazır') }),
          node('div', { class: 'notice' },
            node('strong', { text: t('Staging temel kimlik doğrulama bilgileri yalnızca bir kez gösterilir.') }),
            node('p', { text: t('Bu bilgiler panelde saklanmaz.') })),
          node('div', { class: 'detail-grid' },
            node('div', { class: 'detail-item' }, node('small', { text: t('Adres') }),
              node('strong', { text: result.url || '' })),
            node('div', { class: 'detail-item' }, node('small', { text: t('Kullanıcı') }),
              node('strong', { text: auth.username || '' })),
            node('div', { class: 'detail-item' }, node('small', { text: t('Parola') }),
              node('code', { text: auth.password || '' })),
            node('div', { class: 'detail-item' }, node('small', { text: t('Veritabanı') }),
              node('strong', { text: (result.database && result.database.name) || '' }))),
          node('div', { class: 'row' }, button(t('Kapat'), 'primary', function () {
            state.stagingResult = null;
            render();
          })));
      }
      var input = node('input', { name: 'subdomain', maxlength: '63', autocomplete: 'off',
        placeholder: 'staging', value: state.staging });
      input.addEventListener('input', function () { state.staging = input.value; });
      return node('section', { class: 'panel' },
        node('h2', { text: t('Staging') }),
        node('p', { class: 'muted', text: t('Kaynak site ve veritabanı kopyalanır, alan adları yeni alt alan adına çevrilir ve temel kimlik doğrulama eklenir.') }),
        node('form', { class: 'formgrid', onsubmit: function (event) {
          event.preventDefault();
          runClone();
        } },
        field(t('Alt alan adı'), input, t('Birincil alan adının önüne eklenir.')),
        button(t('Staging oluştur'), 'primary', function (event) { event.preventDefault(); runClone(); })));
    }

    function runClone() {
      if (state.busy) return;
      state.busy = true;
      state.error = '';
      state.message = t('Staging oluşturuluyor…');
      render();
      api('POST', base('/clone-staging'), { subdomain: state.staging.trim().toLowerCase() })
        .then(function (data) {
          if (state.destroyed) return;
          state.busy = false;
          state.stagingResult = data || {};
          addMessage('', t('Staging oluşturuldu.'));
          render();
        }).catch(fail);
    }

    function render() {
      if (!root || state.destroyed) return;
      clear(root);
      var data = state.data;
      root.appendChild(node('div', { class: 'panel-head' },
        node('div', null,
          node('p', { class: 'eyebrow', text: 'WORDPRESS' }),
          node('h2', { text: t('WordPress araçları') })),
        button(t('Yenile'), 'quiet', function () { refresh(t('Durum yenilendi.')); })));
      if (state.loading && !data) {
        root.appendChild(node('p', { class: 'muted', text: t('Yükleniyor…'), role: 'status' }));
        return;
      }
      if (state.error) {
        root.appendChild(notice(t('İşlem tamamlanamadı.'), state.error, 'danger'));
      }
      if (state.message) {
        root.appendChild(node('p', { class: state.messageTone === 'error' ? 'form-error' : 'muted',
          role: state.messageTone === 'error' ? 'alert' : 'status', text: state.message }));
      }
      if (!data) {
        root.appendChild(empty(t('Veri yok.'), t('Durumu yenilemek için düğmeyi kullanın.')));
        return;
      }
      root.appendChild(header(data));
      if (!data.supported) {
        root.appendChild(notice(t('Desteklenmiyor'),
          data.reason || t('WordPress yalnızca yönetilen PHP sitelerinde kullanılabilir.')));
        return;
      }
      root.appendChild(installBox(data));
      if (!data.detected) return;
      root.appendChild(overview(data));
      root.appendChild(updatePanel(data));
      root.appendChild(securityPanel(data));
      root.appendChild(stagingPanel(data));
      var foot = node('p', { class: 'footnote',
        text: t('WordPress işlemleri site kullanıcısıyla ve kilitli tek işlem olarak çalışır. Güncelleme öncesi yedek zorunludur.') });
      root.appendChild(foot);
    }

    return {
      render: function (element) { root = element; load(); render(); },
      destroy: function () { state.destroyed = true; root = null; }
    };
  }

  var view = {
    key: 'wordpress',
    label: 'WordPress',
    render: function (element, ctx) {
      var instance = createView(ctx || {});
      instance.render(element);
      return instance;
    }
  };

  if (typeof window !== 'undefined') {
    if (window.KatmanDomainTabs &&
        typeof window.KatmanDomainTabs.register === 'function') {
      window.KatmanDomainTabs.register('wordpress', { label: 'WordPress', render: view.render });
    } else {
      window.KatmanViews = window.KatmanViews || {};
      window.KatmanViews.wordpress = view;
    }
  }
}());
