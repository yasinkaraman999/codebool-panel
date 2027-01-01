/* Katman · Uyarılar (müşteri ve bayi).
 *
 * Kendi sitelerinin uyarıları: değişen PHP dosyaları, şüpheli dosyalar,
 * engellenen bağlantılar, çalışmayan konteyner, disk kotası. GET /alerts,
 * POST /alerts/{id}/ack (site_alerts_api.py). Sayfa iskeleti DOM API ile,
 * liste KatmanTable ile çizilir; tablodaki her dinamik değer esc() ile kaçırılır.
 */
(function () {
  'use strict';

  var RULES = {
    php_file_changed: [N_('PHP dosyası değişti'), N_('Sitenizde son kontrolden sonra PHP dosyası eklenmiş veya değiştirilmiş. Siz ya da yazılımınızın güncellemesi yaptıysa sorun yok; yapmadıysanız dosyaları inceleyin.')],
    php_file_new: [N_('Yeni PHP dosyası'), N_('Sitenize yeni PHP dosyası eklenmiş. Siz eklemediyseniz inceleyin.')],
    webshell_suspect: [N_('Şüpheli dosya'), N_('Bilinen saldırı araçlarına benzeyen içerik bulundu. Dosyaları inceleyin; emin değilseniz destek alın. Bazı resim ve PDF dosyaları yanlış alarm verebilir.')],
    egress_blocked: [N_('Engellenen bağlantı'), N_('Siteniz sunucunun iç servislerine veya kapalı bir porta bağlanmaya çalıştı; bağlantı engellendi. Uygulamanız bunu bilerek yapmıyorsa site ele geçirilmiş olabilir.')],
    container_unhealthy: [N_('Uygulama çalışmıyor'), N_('Node.js / Python / .NET uygulamanız çalışmıyor. Uygulamanın kendi sekmesinde günlüğe bakıp yeniden başlatın.')],
    site_down: [N_('Site yanıt vermiyor'), N_('Siteniz art arda iki kontrolde yanıt vermedi (bağlantı hatası, zaman aşımı veya 5xx sunucu hatası). Sunucu ekibimiz bilgilendirildi; site yeniden yanıt verdiğinde uyarı kendiliğinden kapanır.')],
    disk_quota: [N_('Disk kotası'), N_('Aboneliğinizin disk alanı dolmak üzere. Dolarsa siteleriniz dosya yazamaz.')],
    db_quota: [N_('Veritabanı kotası'), N_('Aboneliğinizin veritabanı alanı dolmak üzere. Sınırın %5 üstüne çıkılırsa veritabanlarına yazma kapanır (okuma ve silme açık kalır); tablo silerek veya boşaltarak yer açın.')],
    mail_quota: [N_('Posta kotası'), N_('Aboneliğinizin posta kutuları toplam posta alanını dolduruyor. Kotası dolan kutu yeni posta kabul etmez; eski postaları silin.')]
  };
  var STATUS = { open: [N_('Açık'), 'warn'], acknowledged: [N_('Görüldü'), ''], resolved: [N_('Çözüldü'), ''] };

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
    (children || []).forEach(function (child) {
      if (child === null || child === undefined || child === false) return;
      el.appendChild(typeof child === 'string' ? document.createTextNode(child) : child);
    });
    return el;
  }

  function when(value) {
    if (!value) return '—';
    var d = new Date(value);
    return isNaN(d) ? String(value) : d.toLocaleString('tr-TR');
  }

  function createView(ctx) {
    var state = { data: null, error: '', show: 'open', busy: {} };
    var root = null;
    // app.js global: api(path, method, body)
    function request(method, path, body) { return api(path, method === 'GET' ? undefined : method, body); }

    function load() {
      state.error = '';
      return request('GET', '/alerts?status=' + state.show).then(function (data) {
        state.data = data; paint();
      }).catch(function (e) { state.error = e && e.message ? e.message : t('Yüklenemedi'); paint(); });
    }

    function ack(alert) {
      state.busy[alert.id] = true; paint();
      request('POST', '/alerts/' + encodeURIComponent(alert.id) + '/ack', {}).then(function () {
        delete state.busy[alert.id];
        if (typeof uiRefreshChrome === 'function') uiRefreshChrome();
        return load();
      }).catch(function (e) { delete state.busy[alert.id]; state.error = e && e.message ? e.message : t('Kapatılamadı'); paint(); });
    }

    function esc(v) {
      return String(v === null || v === undefined ? '' : v).replace(/[&<>"']/g, function (c) {
        return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
      });
    }

    /* Liste: KatmanTable (views/table.js). "Gördüm, kapat" düğmesi tablo
     * kabında delegasyonla bağlanır; sayfa/sıralama değişse de çalışır. */
    function tableOpts(list) {
      return {
        id: 'site-alerts', rows: list, caption: N_('Uyarılar'),
        search: { placeholder: N_('Uyarı, alan adı veya özet ara') },
        rowAttrs: function (a) { return 'class="' + (a.severity === 'critical' ? 'sa-critical' : '') + '"'; },
        sort: { key: 'last_seen', dir: 'desc' },
        columns: [
          { key: 'severity', label: N_('Önem'), value: function (a) { return a.severity === 'critical' ? t('Kritik') : t('Uyarı'); },
            render: function (a) { return '<span class="pill ' + (a.severity === 'critical' ? 'bad' : 'warn') + '">' + esc(a.severity === 'critical' ? t('Kritik') : t('Uyarı')) + '</span>'; } },
          { key: 'rule', label: N_('Uyarı'), value: function (a) { return t((RULES[a.rule] || [a.rule])[0]); },
            render: function (a) { return '<strong>' + esc(t((RULES[a.rule] || [a.rule])[0])) + '</strong>'; } },
          { key: 'domain', label: N_('Alan adı') },
          { key: 'summary', label: N_('Özet'), render: function (a) {
            var rule = RULES[a.rule] || [a.rule, ''];
            var items = (a.items || []).length ? '<details class="sa-items"><summary>' +
              esc(a.rule === 'egress_blocked' ? t('Engellenen hedefler ({n})', { n: a.items.length }) : t('Dosyalar ({n})', { n: a.items.length })) +
              '</summary><ul>' + a.items.map(function (item) { return '<li><code>' + esc(item) + '</code></li>'; }).join('') + '</ul></details>' : '';
            return '<p class="sa-summary">' + esc(a.summary) + '</p>' + (rule[1] ? '<p class="muted sa-help">' + esc(t(rule[1])) + '</p>' : '') + items;
          } },
          { key: 'status', label: N_('Durum'), value: function (a) { return t((STATUS[a.status] || [a.status])[0]); },
            render: function (a) { var st = STATUS[a.status] || [a.status, '']; return '<span class="pill ' + esc(st[1]) + '">' + esc(t(st[0])) + '</span>'; } },
          { key: 'last_seen', label: N_('Son görülme'), type: 'date', searchable: false,
            render: function (a) { return esc(when(a.last_seen)) + '<br><small class="muted">' + esc(t('İlk: {tarih}', { tarih: when(a.opened_at) })) + '</small>'; } },
          { key: '', label: '', mobileLabel: N_('İşlem'), render: function (a) {
            if (a.status !== 'open') return '';
            return '<button type="button" class="quiet" data-sa-ack="' + esc(a.id) + '"' + (state.busy[a.id] ? ' disabled' : '') + '>' +
              esc(state.busy[a.id] ? t('Kapatılıyor…') : t('Gördüm, kapat')) + '</button>';
          } }
        ]
      };
    }

    function paint() {
      if (!root) return;
      root.replaceChildren();
      var head = node('div', { class: 'cu-tab-head' }, [
        node('p', { class: 'muted', text: t('Sitelerinizle ilgili otomatik kontrollerin bulguları. Durum düzelince uyarı kendiliğinden çözülür; "Gördüm, kapat" yalnız bildirimi susturur.') }),
        node('div', { class: 'sa-filter' }, [['open', t('Açık olanlar')], ['all', t('Tümü')]].map(function (opt) {
          return node('button', { type: 'button', class: state.show === opt[0] ? 'primary' : 'quiet', text: opt[1],
            onclick: function () { state.show = opt[0]; state.data = null; paint(); load(); } });
        }))
      ]);
      root.appendChild(node('section', { class: 'sa-page' }, [
        node('h1', { text: t('Uyarılar') }), head,
        state.error ? node('div', { class: 'notice danger' }, [node('p', { text: state.error })]) : null
      ]));
      var page = root.firstChild;
      if (!state.data) { page.appendChild(node('p', { class: 'empty', text: t('Uyarılar yükleniyor…') })); return; }
      var list = state.data.alerts || [];
      if (!list.length) {
        page.appendChild(node('div', { class: 'panel sa-empty' }, [node('strong', { text: t('Açık uyarı yok.') }),
          node('p', { class: 'muted', text: t('Sitelerinizde dikkat gerektiren bir durum bulunmadı.') })]));
        return;
      }
      var host = node('section', { class: 'panel sa-list' });
      page.appendChild(host);
      window.KatmanTable.mount(host, tableOpts(list));
      host.addEventListener('click', function (e) {
        var b = e.target.closest('[data-sa-ack]');
        if (!b) return;
        var alert = list.filter(function (a) { return String(a.id) === b.getAttribute('data-sa-ack'); })[0];
        if (alert) ack(alert);
      });
    }

    return {
      render: function (element) { root = element; paint(); load(); },
      destroy: function () { root = null; }
    };
  }

  var page = {
    key: 'alerts',
    label: N_('Uyarılar'),
    render: function (element, ctx) {
      var view = createView(ctx || {});
      view.render(element);
      return view;
    }
  };
  if (window.KatmanPages && typeof window.KatmanPages.register === 'function') {
    window.KatmanPages.register('alerts', page);
  }
}());
