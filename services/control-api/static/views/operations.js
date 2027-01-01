/* Katman · İşlem Listesi (birleşik zaman çizelgesi).
 *
 * `window.KatmanPages.register('jobs', …)` ile kaydolur. Veri
 * `GET /ui/operations` uç noktasından gelir; bu uç nokta jobs, releases,
 * backup_runs ve waf_soak_audit tablolarını rol sınırıyla birleştirir.
 * Satırlar sunucudan sayfalanır; canlı yenileme yalnızca görünür sekmeyi
 * 10 saniyede bir sessizce tazeler.
 */
(function () {
  'use strict';

  var KIND_OPTIONS = [['', N_('Tüm türler')], ['job', N_('İşlem')], ['deploy', N_('Dağıtım')],
    ['backup', N_('Yedek')], ['waf', N_('WAF')]];
  var STATUS_OPTIONS = [['', N_('Tüm durumlar')], ['queued', N_('Sırada')],
    ['running', N_('Çalışıyor')], ['pending', N_('Bekliyor')],
    ['provisioning', N_('Kuruluyor')], ['succeeded', N_('Tamamlandı')],
    ['ready', N_('Hazır')], ['failed', N_('Başarısız')], ['verified', N_('Doğrulandı')],
    ['pruned', N_('Saklama dışı')], ['warning', N_('Uyarı')]];
  function duration(ms) {
    if (ms === null || ms === undefined) return '—';
    if (ms < 1000) return t('{n} ms', { n: Math.round(ms) });
    if (ms < 60000) return t('{n} sn', { n: (ms / 1000).toFixed(1).replace('.', ',') });
    return t('{dk} dk {sn} sn', { dk: Math.floor(ms / 60000), sn: Math.round(ms % 60000 / 1000) });
  }
  var KIND_LABEL = { job: N_('İşlem'), deploy: N_('Dağıtım'), backup: N_('Yedek'), waf: N_('WAF') };
  function statusText(status) {
    var row = STATUS_OPTIONS.filter(function (o) { return o[0] === status; })[0];
    return row ? t(row[1]) : String(status || '—');
  }
  var LIVE_MS = 10000;
  // A visible row still running (e.g. right after a deploy) refreshes itself
  // until it settles, even with live refresh off; bounded to ~5 minutes.
  var ACTIVE_STATUSES = ['queued', 'running', 'pending', 'provisioning'];
  var FOLLOW_MS = 3000;
  var FOLLOW_MAX = 100;
  var DETAIL_LIMIT = 8000;

  function store(key, value) {
    try {
      if (value === undefined) return localStorage.getItem(key);
      localStorage.setItem(key, value);
    } catch (e) { /* private mode */ }
    return null;
  }

  function labelled(list) { return list.map(function (o) { return [o[0], t(o[1])]; }); }

  function createView(ctx) {
    var state = {
      items: [], page: 1, per: 25, total: 0, pages: 1, truncated: false,
      loading: false, error: '', live: store('clp_ops_live') === '1',
      filters: { kind: '', status: '', actor: '', q: '', from: '', to: '' },
      timer: null, destroyed: false, busy: false, follow: null, followCount: 0
    };
    var root = null;

    function query() {
      var params = new URLSearchParams();
      Object.keys(state.filters).forEach(function (key) {
        var value = state.filters[key];
        if (!value) return;
        if (key === 'from') params.set('date_from', value);
        else if (key === 'to') params.set('date_to', value + 'T23:59:59');
        else params.set(key, value);
      });
      params.set('page', String(state.page));
      params.set('page_size', String(state.per));
      return params.toString();
    }

    /* Liste sunucu sayfalı KatmanTable (views/table.js): arama (q = site),
     * sayfa ve sayfa boyutu tablodan gelir; diğer filtreler state.filters. */
    function fetchOps(p) {
      state.page = p.page; state.per = p.pageSize; state.filters.q = (p.q || '').trim();
      return api('/ui/operations?' + query()).then(function (data) {
        state.items = (data.items || []);
        state.page = Number(data.page || 1);
        state.total = Number(data.total || 0);
        state.pages = Number(data.pages || 1);
        state.truncated = Boolean(data.truncated);
        state.error = '';
        var note = root && root.querySelector('[data-op-truncated]');
        if (note) note.hidden = !state.truncated;
        followActive();
        return { rows: state.items, total: state.total };
      }, function (error) {
        state.error = (error && error.message) || t('İşlem listesi alınamadı.');
        followActive();
        throw error;
      });
    }

    function load(silent, firstPage) {
      if (state.destroyed || !window.KatmanTable) return Promise.resolve();
      window.KatmanTable.reload('operations', Boolean(firstPage));
      return Promise.resolve();
    }

    function hasActive() {
      return state.items.some(function (item) {
        return ACTIVE_STATUSES.indexOf(item.status) >= 0;
      });
    }

    function followActive() {
      if (state.follow) { clearTimeout(state.follow); state.follow = null; }
      if (state.destroyed || state.live || state.error || !hasActive()) {
        state.followCount = 0;
        return;
      }
      if (state.followCount >= FOLLOW_MAX) return;
      state.followCount += 1;
      state.follow = setTimeout(function () {
        state.follow = null;
        if (document.hidden) { followActive(); return; }
        load(true);
      }, FOLLOW_MS);
    }

    function schedule() {
      if (state.timer) { clearInterval(state.timer); state.timer = null; }
      if (!state.live || state.destroyed) return;
      state.timer = setInterval(function () {
        if (document.hidden) return;
        load(true);
      }, LIVE_MS);
    }

    function rowHtml(item) {
      var kind = item.kind || 'job';
      var tone = item.status === 'failed' ? 'bad'
        : (['queued', 'running', 'pending', 'provisioning', 'warning'].indexOf(item.status) >= 0 ? 'warn' : '');
      var retry = item.retry ? '<button type="button" class="quiet" data-op-retry="' + esc(item.id) + '">' +
        esc(item.retry.label || t('Yeniden dene')) + '</button>' : '';
      return '<tr class="row-link" data-op-open="' + esc(item.id) + '">' +
        '<td>' + esc(date(item.created_at)) + '</td>' +
        '<td><span class="pill kind-' + esc(kind) + '">' + esc(t(KIND_LABEL[kind] || kind)) + '</span></td>' +
        '<td><strong>' + esc(item.title || item.type) + '</strong>' +
        (item.site ? '<br><small>' + esc(item.site) + '</small>' : '') + '</td>' +
        '<td>' + esc(item.actor || '—') + '</td>' +
        '<td><span class="pill ' + esc(tone) + '">' + esc(statusText(item.status)) + '</span></td>' +
        '<td>' + esc(duration(item.duration_ms)) + '</td>' +
        '<td>' + retry + '</td></tr>';
    }

    function filtersHtml() {
      var f = state.filters;
      return '<div class="filterbar timeline-filters">' +
        '<label class="inline-field">' + esc(t('Tür')) + uiSelect('op-kind', labelled(KIND_OPTIONS), f.kind, 'data-op-kind aria-label="' + esc(t('Türe göre filtrele')) + '"') + '</label>' +
        '<label class="inline-field">' + esc(t('Durum')) + uiSelect('op-status', labelled(STATUS_OPTIONS), f.status, 'data-op-status aria-label="' + esc(t('Duruma göre filtrele')) + '"') + '</label>' +
        '<label class="inline-field">' + esc(t('Aktör')) + '<input type="search" data-op-actor value="' + esc(f.actor) +
        '" maxlength="64" placeholder="' + esc(t('kullanıcı adı')) + '" autocomplete="off" aria-label="' + esc(t('Aktöre göre filtrele')) + '"></label>' +
        '<label class="inline-field">' + esc(t('Başlangıç')) + '<input type="date" data-op-from value="' + esc(f.from) + '" aria-label="' + esc(t('Başlangıç tarihi')) + '"></label>' +
        '<label class="inline-field">' + esc(t('Bitiş')) + '<input type="date" data-op-to value="' + esc(f.to) + '" aria-label="' + esc(t('Bitiş tarihi')) + '"></label>' +
        '<button type="button" class="quiet" data-op-clear>' + esc(t('Filtreleri temizle')) + '</button></div>';
    }

    function tableHtml() {
      return window.KatmanTable.html({
        id: 'operations', server: fetchOps, caption: N_('İşlem listesi'),
        search: { placeholder: N_('Site alan adı') },
        rowAttrs: function (item) { return 'class="row-link" data-op-open="' + esc(item.id) + '"'; },
        onPaint: function () { bind(); },
        empty: uiEmpty(t('Kayıt yok'), t('Filtrelere uyan işlem, dağıtım, yedek veya WAF kaydı bulunamadı.'), ''),
        columns: [
          { key: 'created_at', label: N_('Zaman'), render: function (item) { return esc(date(item.created_at)); } },
          { key: 'kind', label: N_('Tür'), render: function (item) { var kind = item.kind || 'job'; return '<span class="pill kind-' + esc(kind) + '">' + esc(t(KIND_LABEL[kind] || kind)) + '</span>'; } },
          { key: 'title', label: N_('Başlık'), render: function (item) { return '<strong>' + esc(item.title || item.type) + '</strong>' + (item.site ? '<br><small>' + esc(item.site) + '</small>' : ''); } },
          { key: 'actor', label: N_('Aktör') },
          { key: 'status', label: N_('Durum'), render: function (item) {
            var tone = item.status === 'failed' ? 'bad'
              : (['queued', 'running', 'pending', 'provisioning', 'warning'].indexOf(item.status) >= 0 ? 'warn' : '');
            return '<span class="pill ' + esc(tone) + '">' + esc(statusText(item.status)) + '</span>';
          } },
          { key: 'duration_ms', label: N_('Süre'), render: function (item) { return esc(duration(item.duration_ms)); } },
          { key: '', label: N_('İşlem'), render: function (item) {
            return item.retry ? '<button type="button" class="quiet" data-op-retry="' + esc(item.id) + '">' + esc(item.retry.label || t('Yeniden dene')) + '</button>' : '';
          } }
        ]
      }) + '<p class="footnote" data-op-truncated' + (state.truncated ? '' : ' hidden') + '>' + esc(t('Son 400 kaynak satırı içinde listelenir; daha eskisi için tarih filtresi kullanın.')) + '</p>';
    }

    function paint() {
      if (!root) return;
      var actions = '<button type="button" class="' + (state.live ? 'primary' : 'quiet') +
        '" data-op-live aria-pressed="' + (state.live ? 'true' : 'false') + '">' +
        esc(state.live ? t('● Canlı') : t('Canlı yenileme kapalı')) + '</button>' +
        '<button type="button" class="quiet" data-op-reload>' + icon('refresh') + ' ' + esc(t('Yenile')) + '</button>';
      root.innerHTML = uiPageHead(t('İŞLEM LİSTESİ'), t('Tüm işlemler'),
        t('İşler, dağıtımlar, yedekler ve WAF soak kayıtları tek zaman çizelgesinde.'), actions) +
        (ctx.me && ctx.me.role !== 'superadmin' ? '<p class="muted">' + esc(t('Yalnızca erişebildiğiniz sitelere ait işlemler gösterilir.')) + '</p>' : '') +
        '<section class="panel">' + filtersHtml() + tableHtml() + '</section>';
      bind();
    }

    function findItem(id) {
      for (var i = 0; i < state.items.length; i += 1) {
        if (String(state.items[i].id) === String(id)) return state.items[i];
      }
      return null;
    }

    function detailBody(item) {
      var rows = [
        [t('Tür'), t(KIND_LABEL[item.kind] || item.kind) + ' · ' + item.type],
        [t('Durum'), statusText(item.status)],
        [t('Aktör'), item.actor || '—'],
        [t('Hedef'), item.site || '—'],
        [t('Başlangıç'), item.created_at ? date(item.created_at) : '—'],
        [t('Bitiş'), item.finished_at ? date(item.finished_at) : '—'],
        [t('Süre'), duration(item.duration_ms)]
      ];
      Object.keys(item.meta || {}).forEach(function (key) {
        var value = item.meta[key];
        if (value === null || value === undefined || value === '') return;
        rows.push([key, String(value)]);
      });
      var table = '<dl class="detail-grid">' + rows.map(function (row) {
        return '<div class="detail-item"><small>' + esc(row[0]) + '</small><strong>' + esc(row[1]) + '</strong></div>';
      }).join('') + '</dl>';
      var error = item.error ? '<div class="notice danger"><strong>' + esc(t('Sonuç / hata')) + '</strong><p class="mono">' +
        esc(item.error) + '</p></div>' : '';
      var actions = (item.retry ? '<button type="button" class="primary" data-op-retry="' + esc(item.id) + '">' +
        esc(item.retry.label || t('Yeniden dene')) + '</button>' : '') +
        (item.detail_path ? '<button type="button" class="quiet" data-op-detail="' + esc(item.detail_path) + '">' + esc(t('Ham kaydı getir')) + '</button>' : '');
      return table + error + '<div id="op-detail" class="op-detail"></div>' + (actions ? '<div class="row op-detail-actions">' + actions + '</div>' : '');
    }

    function open(item) {
      uiOpenModal({
        eyebrow: t(KIND_LABEL[item.kind] || N_('İşlem')).toUpperCase(),
        title: item.title || item.type,
        size: 'wide',
        body: detailBody(item),
        footer: '<button type="button" class="quiet" data-modal-action="close">' + esc(t('Kapat')) + '</button>',
        onAction: function (action) { if (action === 'close') uiCloseModal(); }
      });
      var host = document.querySelector('#modal-root');
      if (!host) return;
      var retry = host.querySelector('[data-op-retry]');
      if (retry) retry.onclick = function () { runRetry(item, retry); };
      var raw = host.querySelector('[data-op-detail]');
      if (raw) raw.onclick = function () { loadDetail(raw, raw.dataset.opDetail); };
    }

    function loadDetail(button, path) {
      var box = document.querySelector('#op-detail');
      if (!box) return;
      button.disabled = true;
      box.textContent = t('Yükleniyor…');
      api(path).then(function (data) {
        var text = JSON.stringify(data, null, 2);
        box.textContent = text.length > DETAIL_LIMIT ? text.slice(0, DETAIL_LIMIT) + '\n…' : text;
      }).catch(function (error) {
        box.textContent = (error && error.message) || t('Kayıt getirilemedi.');
      }).then(function () { button.disabled = false; });
    }

    function runRetry(item, button) {
      var retry = item.retry;
      if (!retry) return;
      if (state.busy) return;
      state.busy = true;
      if (button) button.disabled = true;
      var request = retry.method === 'POST' ? api(retry.path, 'POST', retry.body || {}) : api(retry.path);
      request.then(function () {
        tell(t('İşlem yeniden başlatıldı.'));
        uiCloseModal();
        return load(true, true);
      }).catch(function (error) {
        tell((error && error.message) || t('İşlem yeniden başlatılamadı.'), true);
      }).then(function () {
        state.busy = false;
        if (button) button.disabled = false;
      });
    }

    function bind() {
      if (!root) return;
      var kind = root.querySelector('[data-op-kind]');
      if (kind) kind.onchange = function () { state.filters.kind = kind.value; load(false, true); };
      var status = root.querySelector('[data-op-status]');
      if (status) status.onchange = function () { state.filters.status = status.value; load(false, true); };
      ['actor', 'from', 'to'].forEach(function (name) {
        var input = root.querySelector('[data-op-' + name + ']');
        if (!input) return;
        input.onchange = function () {
          state.filters[name] = input.value.trim();
          load(false, true);
        };
      });
      var clear = root.querySelector('[data-op-clear]');
      if (clear) clear.onclick = function () {
        state.filters = { kind: '', status: '', actor: '', q: '', from: '', to: '' };
        if (window.KatmanTable) window.KatmanTable.reset('operations');
        paint();
      };
      var reload = root.querySelector('[data-op-reload]');
      if (reload) reload.onclick = function () { load(); };
      var live = root.querySelector('[data-op-live]');
      if (live) live.onclick = function () {
        state.live = !state.live;
        store('clp_ops_live', state.live ? '1' : '0');
        schedule();
        paint();
      };
      root.querySelectorAll('[data-op-open]').forEach(function (row) {
        row.onclick = function (event) {
          if (event.target.closest('button')) return;
          var item = findItem(row.dataset.opOpen);
          if (item) open(item);
        };
      });
      root.querySelectorAll('[data-op-retry]').forEach(function (button) {
        button.onclick = function (event) {
          event.stopPropagation();
          var item = findItem(button.dataset.opRetry);
          if (item) runRetry(item, button);
        };
      });
    }

    var view = {
      render: function (element) {
        root = element;
        paint();
        schedule();
        return {
          destroy: function () {
            state.destroyed = true;
            if (state.timer) clearInterval(state.timer);
            if (state.follow) clearTimeout(state.follow);
            state.timer = null;
            state.follow = null;
          },
          reload: function () { return load(true); }
        };
      }
    };
    return view;
  }

  var page = {
    key: 'jobs',
    label: N_('İşlem Listesi'),
    render: function (element, ctx) { return createView(ctx || {}).render(element); }
  };

  if (typeof window !== 'undefined') {
    if (window.KatmanPages && typeof window.KatmanPages.register === 'function') {
      window.KatmanPages.register('jobs', page);
    } else {
      window.KatmanViews = window.KatmanViews || {};
      window.KatmanViews['operations'] = page;
    }
  }
}());
