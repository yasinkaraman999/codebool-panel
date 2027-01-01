/* Katman · PHP sürümü sekmesi (bağımsız görünüm modülü).
 *
 * Alan adı kimliğini `GET /domains/{id}` ile site kimliğine çözer, sonra
 * yalnızca `/sites/{site}/php` ve `/sites/{site}/php/version` uçlarını kullanır.
 * Tüm dinamik veri DOM metin düğümü olarak yazılır; HTML dizgisi, satır içi
 * olay özniteliği veya kullanıcı kaynaklı `innerHTML` yoktur. Sürüm seçimi
 * onay ister; API sağlık kontrolü başarısız olursa önceki sürüme döner.
 */
(function () {
  'use strict';

  /* Onay diyaloğu: window.KatmanUI (app.js). Yoksa güvenli taraf: işlem yapılmaz. */
  function ask(opts) {
    return window.KatmanUI ? window.KatmanUI.confirm(opts) : Promise.resolve(false);
  }

  var FALLBACK = {
    403: N_('PHP sürümü değişikliği yönetici veya bayi gerektirir.'),
    404: N_('Site bulunamadı veya bu alan adı PHP çalışma zamanı kullanmıyor.'),
    409: N_('Site işlemi sürerken veya site hazır değilken sürüm değiştirilemez.'),
    422: N_('Sürüm kurulu değil, plan tarafından desteklenmiyor veya alanlar geçersiz.'),
    502: N_('Sürüm değiştirilemedi; sağlık kontrolü başarısız oldu ve önceki sürüm korundu.'),
    504: N_('Sürüm değişikliği zaman aşımına uğradı; önceki sürüm korundu.')
  };

  function node(tag, attrs) {
    var element = document.createElement(tag);
    if (attrs) {
      Object.keys(attrs).forEach(function (key) {
        var value = attrs[key];
        if (value === null || value === undefined || value === false) return;
        if (key === 'class') element.className = value;
        else if (key === 'text') element.textContent = String(value);
        else if (key === 'checked' || key === 'disabled' || key === 'selected') {
          element[key] = Boolean(value);
        } else if (key.indexOf('on') === 0 && typeof value === 'function') {
          element.addEventListener(key.slice(2).toLowerCase(), value);
        } else if (key === 'style') element.style.cssText = String(value);
        else element.setAttribute(key, String(value));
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

  function notice(title, message, tone) {
    return node('div', { class: 'notice' + (tone ? ' ' + tone : '') },
      node('strong', { text: title }),
      node('p', { text: message }));
  }

  function fmtDate(value) {
    if (!value) return '—';
    var date = new Date(value);
    if (isNaN(date.getTime())) return String(value);
    return date.toLocaleString('tr-TR', { hour12: false });
  }

  function friendly(status, message) {
    return (message && String(message)) || t(FALLBACK[status] || N_('PHP işlemi tamamlanamadı.'));
  }

  function createView(ctx) {
    var options = ctx || {};
    var domainId = String(options.domainId || options.id || '');
    var state = {
      siteId: String(options.siteId || options.site_id || ''),
      data: null, error: '', note: '', rollback: '',
      selected: '', busy: false, destroyed: false
    };
    var root = null;

    function base(path) {
      return '/sites/' + encodeURIComponent(state.siteId) + '/php' + (path || '');
    }

    function resolveSite() {
      if (state.siteId) return Promise.resolve(state.siteId);
      if (!domainId) return Promise.reject(new Error(t('Alan adı kimliği yok.')));
      return api('/domains/' + encodeURIComponent(domainId)).then(function (data) {
        var site = data && data.site;
        if (!site || !site.id) throw new Error(t('Bu alan adı PHP çalışma zamanı kullanmıyor.'));
        state.siteId = String(site.id);
        return state.siteId;
      });
    }

    function versionOf(value) {
      var list = (state.data && state.data.available_versions) || [];
      for (var i = 0; i < list.length; i += 1) {
        if (list[i].version === value) return list[i];
      }
      return null;
    }

    function modulesFor(version) {
      var data = state.data || {};
      var map = data.extensions_by_version || {};
      if (version === data.php_version) return data.extensions || map[version] || [];
      return map[version] || [];
    }

    function drift(selected) {
      var data = state.data || {};
      var current = data.php_version;
      if (!selected || selected === current) return [];
      var before = {};
      (data.extensions || []).forEach(function (item) {
        if (item && item.enabled) before[String(item.name).toLowerCase()] = item.name;
      });
      var after = {};
      modulesFor(selected).forEach(function (item) {
        if (item && item.enabled) after[String(item.name).toLowerCase()] = true;
      });
      return Object.keys(before).filter(function (key) { return !after[key]; })
        .map(function (key) { return before[key]; }).sort();
    }

    function extensionTable(version) {
      var modules = modulesFor(version);
      if (!modules.length) {
        return node('p', { class: 'empty', text: t('Bu sürüm için eklenti envanteri alınamadı.') });
      }
      var body = node('tbody');
      modules.forEach(function (item) {
        body.appendChild(node('tr', null,
          node('td', { text: item.name }),
          node('td', { text: item.version || '—' }),
          node('td', null, pill(item.enabled ? t('Etkin') : t('Kapalı'), item.enabled ? '' : 'warn'))));
      });
      return node('div', { class: 'table-wrap', style: 'max-height:22rem;overflow:auto' },
        node('table', { class: 'table' },
          node('thead', null, node('tr', null,
            node('th', { text: t('Eklenti') }),
            node('th', { text: t('Sürüm') }),
            node('th', { text: t('Durum') }))),
          body));
    }

    function load() {
      return resolveSite().then(function () {
        return api(base(''));
      }).then(function (data) {
        if (state.destroyed) return;
        state.data = data || {};
        state.selected = String(state.data.php_version || '');
        state.error = '';
        render();
      }).catch(function (error) {
        if (state.destroyed) return;
        state.error = friendly(error.status, error.message);
        render();
      });
    }

    async function switchVersion() {
      var data = state.data || {};
      var target = state.selected;
      if (!target || state.busy) return;
      if (target === data.php_version) return;
      if (!data.switch_allowed) {
        state.error = FALLBACK[403];
        render();
        return;
      }
      var removed = drift(target);
      var lines = [t('PHP sürümü {eski} → {yeni} olarak değiştirilsin mi?', { eski: data.php_version, yeni: target }),
        t('Yalnızca bu sitenin FPM süreci yeniden başlatılır; sağlık kontrolü başarısız olursa önceki sürüme dönülür.')];
      if (removed.length) lines.push(t('Hedef sürümde etkin olmayan eklentiler: {liste}', { liste: removed.join(', ') }));
      if (!await ask({ title: N_('PHP sürümü değiştirilsin mi?'), body: lines.join('\n'), confirmLabel: N_('Sürümü değiştir') })) return;
      state.busy = true;
      state.note = t('Sürüm değiştiriliyor; havuz ve vhost yeniden yazılıyor…');
      state.error = '';
      state.rollback = '';
      render();
      api(base('/version'), 'POST', { version: target, confirm: target })
        .then(function (result) {
          state.busy = false;
          state.note = t('Sürüm {surum} etkin; sağlık kontrolü geçti.', { surum: target });
          if (result && result.rollback_notice) state.rollback = String(result.rollback_notice);
          return load();
        }).catch(function (error) {
          state.busy = false;
          state.note = '';
          state.error = friendly(error.status, error.message);
          state.rollback = t('İstek başarısız oldu; API önceki sürümü geri yükledi.');
          render();
          return load();
        });
    }

    function render() {
      if (!root || state.destroyed) return;
      clear(root);
      var data = state.data;
      root.appendChild(node('div', { class: 'section-head' },
        node('h3', { text: t('PHP sürümü ve eklentiler') }),
        node('button', { type: 'button', class: 'quiet', text: t('Yenile'),
          onclick: function () { state.error = ''; load(); } })));
      if (state.error) root.appendChild(notice(t('İşlem hatası'), state.error, 'danger'));
      if (state.note) root.appendChild(notice(t('Bilgi'), state.note));
      if (state.rollback) root.appendChild(notice(t('Geri alma'), state.rollback, 'warn'));
      if (!state.siteId && !domainId) {
        root.appendChild(notice(t('Alan adı yok'), t('Bu sekme için alan adı kimliği bulunamadı.'), 'danger'));
        return;
      }
      if (!data) {
        root.appendChild(node('p', { class: 'empty', text: t('PHP sürümü yükleniyor…') }));
        return;
      }
      var current = data.php_version || '—';
      var currentInfo = versionOf(current) || {};
      var previous = data.php_version_previous;
      root.appendChild(node('div', { class: 'panel' },
        node('h4', { text: t('Etkin sürüm') }),
        node('dl', { class: 'detail-grid' },
          node('div', { class: 'detail-item' }, node('small', { text: 'PHP' }),
            node('strong', { text: 'PHP ' + current }), ' ',
            pill(currentInfo.eol ? 'EOL' : t('Destekli'), currentInfo.eol ? 'bad' : '')),
          node('div', { class: 'detail-item' }, node('small', { text: t('İşleyici') }),
            node('strong', { text: data.handler === 'fpm' ? t('FPM (özel master)') : String(data.handler || '—') })),
          node('div', { class: 'detail-item' }, node('small', { text: t('EOL tarihi') }),
            node('strong', { text: currentInfo.eol_date || '—' })),
          node('div', { class: 'detail-item' }, node('small', { text: t('Son değişiklik') }),
            node('strong', { text: fmtDate(data.php_version_updated_at) })),
          node('div', { class: 'detail-item' }, node('small', { text: t('Önceki sürüm') }),
            node('strong', { text: previous ? 'PHP ' + previous : '—' })))));

      var select = node('select', { 'aria-label': t('PHP sürümü') });
      (data.available_versions || []).forEach(function (item) {
        var label = 'PHP ' + item.version;
        if (!item.installed) label += ' · ' + t('kurulu değil');
        if (item.eol) label += ' · EOL';
        if (!item.plan_allowed) label += ' · ' + t('plan dışı');
        var option = node('option', { value: item.version, text: label,
          selected: item.version === state.selected,
          disabled: !item.installed || !item.plan_allowed });
        if (item.version === state.selected) option.selected = true;
        select.appendChild(option);
      });
      select.addEventListener('change', function () {
        state.selected = select.value;
        state.note = '';
        render();
      });
      var removed = drift(state.selected);
      var action = node('button', { type: 'button', text: state.busy ? t('Değiştiriliyor…') : t('Sürümü değiştir'),
        disabled: state.busy || !data.switch_allowed || state.selected === current,
        onclick: switchVersion });
      root.appendChild(node('div', { class: 'panel' },
        node('h4', { text: t('Sürüm seçimi') }),
        node('p', { class: 'muted', text: t('Yalnızca kurulu ve plana uygun sürümler seçilebilir. Değişiklik onay ve sağlık kontrolü ister.') }),
        node('div', { class: 'form-row' }, select, action),
        removed.length ? notice(t('Eklenti uyarısı'),
          t('Hedef sürümde etkin olmayan eklentiler: {liste}. Uygulama bu eklentilere ihtiyaç duyuyorsa geçiş öncesi kontrol edin.',
            { liste: removed.join(', ') }), 'warn') : null,
        !data.switch_allowed ? notice(t('Salt okunur'),
          t('Sürüm değişikliği için yönetici veya bayi yetkisi ve hazır bir PHP sitesi gerekir.'), 'warn') : null));

      root.appendChild(node('div', { class: 'panel' },
        node('h4', { text: t('Eklenti envanteri · PHP {surum}', { surum: state.selected || current }) }),
        extensionTable(state.selected || current)));
    }

    return {
      render: function (element) {
        root = element;
        render();
        load();
      },
      destroy: function () {
        state.destroyed = true;
      }
    };
  }

  var view = {
    key: 'php',
    label: 'PHP',
    render: function (element, ctx) {
      var instance = createView(ctx || {});
      instance.render(element);
      return instance;
    }
  };

  if (typeof window !== 'undefined') {
    if (window.KatmanDomainTabs && typeof window.KatmanDomainTabs.register === 'function') {
      window.KatmanDomainTabs.register('php', { label: 'PHP', render: view.render });
    } else {
      window.KatmanViews = window.KatmanViews || {};
      window.KatmanViews.php = view;
    }
  }
}());
