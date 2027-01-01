/* Katman · İstatistikler sekmesi (bağımsız görünüm modülü).
 *
 * `window.KatmanDomainTabs.register('stats', …)` ile kaydolur. Grafikler
 * harici kütüphane olmadan satır içi SVG ile çizilir; tüm metinler
 * textContent ile yazılır (XSS güvenli), renkler sınıflarla verilir.
 */
(function () {
  'use strict';

  var RANGES = [['24h', N_('24 saat')], ['7d', N_('7 gün')], ['30d', N_('30 gün')]];
  var TOP_DIMENSIONS = [
    ['urls', N_('En çok istenen yollar')],
    ['countries', N_('Ülkeler (tekil ziyaretçi)')],
    ['bots', N_('Botlar')],
    ['ips', N_('İstemci IP adresleri')],
    ['uas', N_('Tarayıcı / istemci')],
    ['statuses', N_('Durum kodları')]
  ];
  var SVG_NS = 'http://www.w3.org/2000/svg';
  var ERRORS = {
    403: N_('Bu alan adının istatistiklerini görme yetkiniz yok.'),
    404: N_('Alan adı bulunamadı.'),
    429: N_('Çok sık istek gönderildi; birkaç saniye bekleyin.'),
    503: N_('İstatistik servisi şu anda yanıt vermiyor.')
  };

  function node(tag, attrs, children) {
    var element = document.createElement(tag);
    if (attrs) {
      Object.keys(attrs).forEach(function (key) {
        var value = attrs[key];
        if (value === null || value === undefined || value === false) return;
        if (key === 'class') element.className = value;
        else if (key === 'text') element.textContent = String(value);
        else if (key === 'dataset') {
          Object.keys(value).forEach(function (name) { element.dataset[name] = value[name]; });
        } else if (key.indexOf('on') === 0 && typeof value === 'function') {
          element.addEventListener(key.slice(2).toLowerCase(), value);
        } else element.setAttribute(key, String(value));
      });
    }
    append(element, children);
    return element;
  }

  function svgNode(tag, attrs, children) {
    var element = document.createElementNS(SVG_NS, tag);
    if (attrs) {
      Object.keys(attrs).forEach(function (key) {
        var value = attrs[key];
        if (value === null || value === undefined || value === false) return;
        if (key === 'text') element.textContent = String(value);
        else element.setAttribute(key, String(value));
      });
    }
    append(element, children);
    return element;
  }

  function append(parent, children) {
    if (children === null || children === undefined) return;
    if (Array.isArray(children)) {
      children.forEach(function (child) { append(parent, child); });
      return;
    }
    if (children instanceof Node) parent.appendChild(children);
    else parent.appendChild(document.createTextNode(String(children)));
  }

  function clear(element) {
    while (element.firstChild) element.removeChild(element.firstChild);
  }

  function num(value) {
    var n = Number(value);
    return Number.isFinite(n) ? n : 0;
  }

  function fmtCount(value) {
    return num(value).toLocaleString('tr-TR');
  }

  function fmtBytes(value) {
    var n = num(value);
    if (n >= 1073741824) return (n / 1073741824).toFixed(1).replace('.', ',') + ' GB';
    if (n >= 1048576) return (n / 1048576).toFixed(1).replace('.', ',') + ' MB';
    if (n >= 1024) return (n / 1024).toFixed(1).replace('.', ',') + ' KB';
    return n + ' B';
  }

  function fmtPercent(value) {
    return '%' + (num(value) * 100).toFixed(1).replace('.', ',');
  }

  function fmtLatency(value) {
    if (value === null || value === undefined) return '—';
    return num(value).toFixed(0) + ' ms';
  }

  function fmtTick(ts, range) {
    var date = new Date(ts);
    if (isNaN(date.getTime())) return String(ts || '');
    if (range === '24h') {
      return date.toLocaleTimeString('tr-TR', { hour: '2-digit', minute: '2-digit', hour12: false });
    }
    return date.toLocaleDateString('tr-TR', { day: '2-digit', month: '2-digit' });
  }

  function message(status, text) {
    return (ERRORS[status] ? t(ERRORS[status]) : '') || text || t('İstek tamamlanamadı.');
  }

  function barChart(series, range, metric, label) {
    var width = 600, height = 150, pad = 12;
    var values = series.map(function (point) { return num(point[metric]); });
    var peak = Math.max.apply(null, values.concat([1]));
    var step = values.length ? (width - pad * 2) / values.length : width;
    var barWidth = Math.max(1, step * 0.7);
    var children = [
      svgNode('line', { x1: pad, y1: height - 24, x2: width - pad, y2: height - 24,
        stroke: 'currentColor', 'stroke-opacity': '0.25' })
    ];
    values.forEach(function (value, index) {
      var barHeight = Math.round((height - 48) * (value / peak));
      var rect = svgNode('rect', {
        x: Math.round(pad + index * step + (step - barWidth) / 2),
        y: height - 24 - barHeight,
        width: Math.max(1, Math.round(barWidth)),
        height: Math.max(1, barHeight),
        rx: 2,
        fill: 'currentColor',
        opacity: index === values.length - 1 ? '1' : '0.55'
      }, [svgNode('title', { text: fmtTick(series[index].ts, range) + ' · ' + fmtCount(value) })]);
      children.push(rect);
    });
    var first = series.length ? fmtTick(series[0].ts, range) : '';
    var last = series.length ? fmtTick(series[series.length - 1].ts, range) : '';
    children.push(svgNode('text', { x: pad, y: height - 6, 'font-size': '8', class: 'stats-tick' }, first));
    children.push(svgNode('text', { x: width - pad, y: height - 6, 'font-size': '8',
      'text-anchor': 'end', class: 'stats-tick' }, last));
    var chart = svgNode('svg', {
      viewBox: '0 0 ' + width + ' ' + height, width: '100%', height: String(height),
      role: 'img', 'aria-label': label
    }, children);
    chart.classList.add('stats-chart');
    return chart;
  }

  function lineChart(series, range, metric, label) {
    var width = 600, height = 90, pad = 8;
    var values = series.map(function (point) { return num(point[metric]); });
    var peak = Math.max.apply(null, values.concat([1]));
    var step = values.length > 1 ? (width - pad * 2) / (values.length - 1) : 1;
    var points = values.map(function (value, index) {
      var x = pad + index * step;
      var y = height - 10 - (height - 20) * (value / peak);
      return Math.round(x) + ',' + Math.round(y);
    }).join(' ');
    var chart = svgNode('svg', {
      viewBox: '0 0 ' + width + ' ' + height, width: '100%', height: String(height),
      role: 'img', 'aria-label': label
    }, [
      svgNode('polyline', { points: points, fill: 'none', stroke: 'currentColor',
        'stroke-width': '2', 'stroke-linejoin': 'round', 'stroke-linecap': 'round' }),
      svgNode('circle', { cx: values.length ? width - pad : pad, r: '3',
        cy: values.length ? height - 10 - (height - 20) * (values[values.length - 1] / peak) : height - 10,
        fill: 'currentColor' })
    ]);
    chart.classList.add('stats-spark');
    return chart;
  }

  function createView(ctx) {
    var api = ctx && ctx.api && typeof ctx.api.request === 'function'
      ? function (method, path, body) { return ctx.api.request(method, path, body); }
      : function (method, path, body) {
        var options = { method: method, credentials: 'same-origin', headers: {} };
        if (body !== undefined) {
          options.headers['content-type'] = 'application/json';
          options.body = JSON.stringify(body);
        }
        return fetch(path, options).then(function (response) {
          return response.json().then(function (data) {
            if (!response.ok) {
              var error = new Error(data && data.detail ? data.detail : t('İstek başarısız'));
              error.status = response.status;
              throw error;
            }
            return data;
          });
        });
      };

    var domainId = String((ctx && (ctx.domainId || ctx.id)) || '');
    var root = null;
    var state = {
      range: '24h', dimension: 'urls', data: null, loading: false,
      error: '', destroyed: false
    };

    function base(path) {
      return '/domains/' + encodeURIComponent(domainId) + path;
    }

    function card(label, value, note, tone) {
      return node('article', { class: 'stat-card ' + (tone || '') }, [
        node('div', null, [
          node('span', { class: 'stat-label', text: label }),
          node('strong', { class: 'stat-value', text: value }),
          node('small', { text: note || '' })
        ])
      ]);
    }

    function countryName(code) {
      if (!code) return t('Bilinmiyor');
      try {
        return new Intl.DisplayNames([document.documentElement.lang || 'tr'], { type: 'region' }).of(code);
      } catch (error) { return code; }
    }

    function topLabel(value) {
      if (state.dimension === 'countries') return node('span', { text: countryName(value) });
      if (state.dimension === 'bots' && value === '-') return node('span', { text: t('Kendini tanıtmayan') });
      return node('code', { text: value === '' ? '—' : value });
    }

    function topTable(data) {
      var list = (data.top && data.top[state.dimension]) || [];
      var table = node('table', null, [
        node('thead', null, node('tr', null, [
          node('th', { text: state.dimension === 'statuses' ? t('Durum') : t('Değer') }),
          node('th', { text: state.dimension === 'countries' ? t('Ziyaretçi') : t('İstek') })
        ])),
        node('tbody', null, list.length ? list.map(function (item) {
          return node('tr', null, [
            node('td', null, topLabel(item.value)),
            node('td', { text: fmtCount(item.count) })
          ]);
        }) : [node('tr', null, node('td', { colspan: '2', text: t('Kayıt yok.') }))])
      ]);
      return node('div', { class: 'tablewrap' }, table);
    }

    function render() {
      if (!root || state.destroyed) return;
      clear(root);
      if (!domainId) {
        root.appendChild(node('p', { class: 'notice', text: t('Alan adı kimliği yok.') }));
        return;
      }
      var rangeRow = node('div', { class: 'row', role: 'tablist', 'aria-label': t('Zaman aralığı') },
        RANGES.map(function (item) {
          return node('button', {
            type: 'button', class: state.range === item[0] ? 'primary' : 'quiet',
            role: 'tab', 'aria-selected': state.range === item[0] ? 'true' : 'false',
            text: t(item[1]),
            onclick: function () {
              if (state.range === item[0]) return;
              state.range = item[0];
              load();
            }
          });
        }));
      var refresh = node('button', { type: 'button', class: 'quiet', text: t('Yenile'), onclick: load });
      var head = node('section', { class: 'panel stats-panel' }, [
        node('div', { class: 'row' }, [
          node('div', null, [
            node('p', { class: 'eyebrow', text: t('TRAFİK İSTATİSTİKLERİ') }),
            rangeRow
          ]),
          refresh
        ])
      ]);
      root.appendChild(head);

      if (state.error) {
        root.appendChild(node('div', { class: 'notice' }, [
          node('strong', { text: t('İstatistikler yüklenemedi.') }),
          node('p', { text: state.error }),
          node('button', { type: 'button', class: 'quiet', text: t('Tekrar dene'), onclick: load })
        ]));
        return;
      }
      if (state.loading && !state.data) {
        root.appendChild(node('p', { class: 'empty', text: t('İstatistikler yükleniyor…') }));
        return;
      }
      if (!state.data) return;

      var data = state.data;
      var summary = data.summary || {};
      var series = Array.isArray(data.series) ? data.series : [];
      var measured = num(summary.measured_requests);
      var bots = num(summary.bot_requests);
      if (measured) {
        root.appendChild(node('section', { class: 'stat-grid' }, [
          card(t('Tekil ziyaretçi'), fmtCount(summary.visitors), t('aynı IP ve tarayıcı bir kişi sayılır'), ''),
          card(t('Sayfa görüntüleme'), fmtCount(summary.pageviews), t('resim, script ve hatalar hariç'), ''),
          card(t('Bot isteği'), fmtCount(bots), t('isteklerin {oran} kadarı', { oran: fmtPercent(bots / measured) }), ''),
          card(t('En çok gelen ülke'), (data.top && data.top.countries && data.top.countries.length)
            ? countryName(data.top.countries[0].value) : '—',
            (data.top && data.top.countries && data.top.countries.length)
              ? t('{n} ziyaretçi', { n: fmtCount(data.top.countries[0].count) }) : t('henüz ziyaretçi yok'), '')
        ]));
      } else if (num(summary.requests)) {
        root.appendChild(node('p', { class: 'notice', text: t('Ziyaretçi, ülke ve bot ayrımı bu güncellemeden sonraki isteklerden başlar.') }));
      }
      var cards = node('section', { class: 'stat-grid' }, [
        card(t('Toplam istek'), fmtCount(summary.requests), state.range === '24h' ? t('son 24 saat') : t('seçili aralık'), ''),
        card(t('Trafik'), fmtBytes(summary.bytes), t('yanıt gövdesi'), ''),
        card(t('Hata oranı'), fmtPercent(summary.error_rate),
          t('{n} hatalı istek', { n: fmtCount(num((summary.statuses || {})['4xx']) + num((summary.statuses || {})['5xx'])) }),
          num(summary.error_rate) >= 0.05 ? 'bad' : ''),
        card('p95 gecikme', fmtLatency(summary.p95_ms),
          summary.latency_samples ? t('{n} örnek', { n: fmtCount(summary.latency_samples) }) : t('log biçiminde süre yok'), '')
      ]);
      root.appendChild(cards);

      if (!num(summary.requests)) {
        root.appendChild(node('div', { class: 'notice' }, [
          node('strong', { text: t('Henüz istatistik yok.') }),
          node('p', { text: t('Toplayıcı beş dakikada bir çalışır; ilk veriler birkaç dakika içinde görünür.') })
        ]));
        return;
      }

      var daily = state.range !== '24h';
      var charts = node('section', { class: 'panel stats-charts' }, [
        measured ? node('h2', { text: daily ? t('Günlük tekil ziyaretçi') : t('Sayfa görüntüleme') }) : null,
        measured ? barChart(series, state.range, daily ? 'visitors' : 'pageviews',
          daily ? t('Güne göre tekil ziyaretçi sayısı') : t('Saate göre sayfa görüntüleme')) : null,
        node('h2', { text: t('İstek hacmi') }),
        barChart(series, state.range, 'requests', t('Zaman aralığına göre istek sayısı')),
        node('h2', { text: t('Trafik') }),
        lineChart(series, state.range, 'bytes', t('Zaman aralığına göre bayt')),
        node('p', { class: 'footnote',
          text: t('Saatlik kovalar UTC olarak toplanır; 90 gün sonra silinir. Gecikme yüzdelikleri sınırlı bir histogramdan hesaplanır.') })
      ]);
      root.appendChild(charts);

      var select = node('select', { name: 'dimension', 'aria-label': t('Üst liste boyutu') },
        TOP_DIMENSIONS.map(function (item) {
          return node('option', { value: item[0], text: t(item[1]), selected: state.dimension === item[0] });
        }));
      select.addEventListener('change', function () {
        state.dimension = select.value;
        render();
      });
      root.appendChild(node('section', { class: 'panel stats-top' }, [
        node('div', { class: 'row' }, [
          node('h2', { text: t('Üst listeler') }),
          select
        ]),
        topTable(data)
      ]));
    }

    function load() {
      if (state.destroyed || !domainId) return;
      state.loading = true;
      state.error = '';
      render();
      api('GET', base('/stats') + '?range=' + encodeURIComponent(state.range))
        .then(function (data) {
          if (state.destroyed) return;
          state.data = data;
          state.loading = false;
          render();
        })
        .catch(function (error) {
          if (state.destroyed) return;
          state.loading = false;
          state.error = message(error.status, error.message);
          render();
        });
    }

    return {
      render: function (element) {
        root = element;
        render();
        load();
      },
      destroy: function () { state.destroyed = true; }
    };
  }

  var view = {
    key: 'stats',
    label: N_('İstatistikler'),
    render: function (element, ctx) {
      var instance = createView(ctx || {});
      instance.render(element);
      return instance;
    }
  };

  if (typeof window !== 'undefined') {
    if (window.KatmanDomainTabs &&
        typeof window.KatmanDomainTabs.register === 'function') {
      window.KatmanDomainTabs.register('stats', { label: N_('İstatistikler'), render: view.render });
    } else {
      window.KatmanViews = window.KatmanViews || {};
      window.KatmanViews.stats = view;
    }
  }
}());
