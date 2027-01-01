/* Katman · SSL/TLS sekmesi (tek başına çalışan görünüm modülü).
 *
 * app.js bu dosyayı yüklerse `window.KatmanDomainTabs.register('ssl', ...)`
 * ile kaydolur; kayıt defteri yoksa `window.KatmanViews.ssl` olarak açılır.
 * Görünüm yalnızca DOM API'si kullanır: sertifika, SAN ve hata metinleri
 * hiçbir zaman HTML dizgisi olarak yazılmaz.
 */
(function () {
  'use strict';

  var SOURCE_LABELS = {
    'local-ca': N_('Yerel CA'),
    letsencrypt: "Let's Encrypt",
    imported: N_('İçe aktarılmış')
  };
  var SOURCE_NOTES = {
    'local-ca': N_('Sertifika bu sunucunun yerel test CA’sı tarafından imzalandı; tarayıcı güveni için CA’yı içe aktarın.'),
    letsencrypt: N_('Genel alan adı için Let’s Encrypt sertifikası kullanılıyor.'),
    imported: N_('Sertifika panel dışında yüklenmiş; yeniden verme yerel CA ile yapılır.')
  };
  var REASON_TEXT = {
    private_name: N_('Özel/test alan adları genel bir sertifika alamaz.'),
    dns_missing: N_('Alan adı genel DNS’te çözümlenmiyor.'),
    dns_elsewhere: N_('DNS başka bir sunucuyu gösteriyor; bu sunucuya veya tünelle CNAME gerekir.'),
    cloudflare_proxy: N_('Cloudflare proxy’si (turuncu bulut) algılandı; Let’s Encrypt doğrulaması Cloudflare üzerinden bu sunucuya iletilerek yapılır. Cloudflare’de A kaydı bu sunucunun IP’sini, SSL/TLS modu ilk sertifika için “Full” olmalı.'),
    cloudflare_origin: N_('Doğrulama Cloudflare üzerinden bu sunucuya ulaşamadı; A kaydını ve SSL/TLS modunu kontrol edin.'),
    single_label: N_('Tek etiketli ad genel sertifika taşıyamaz.'),
    use_letsencrypt: N_('Sertifika genel; Let’s Encrypt akışını kullanın.'),
    imported_certificate: N_('Sertifika içe aktarılmış; yerel CA ile yeniden verilmez.'),
    cert_missing: N_('Bu alan adı için sertifika dosyası yok.')
  };
  var STATUS_TEXT = {
    403: N_('Bu hesap SSL ayarlarını değiştiremez; yalnızca görüntüleyebilir.'),
    404: N_('Alan adı bulunamadı.'),
    409: N_('İşlem mevcut TLS durumuyla çakışıyor. Listeyi yenileyip tekrar deneyin.'),
    422: N_('Girilen değer veya alan adı uygun değil.'),
    502: N_('TLS yardımcısı değişikliği uygulayamadı; önceki durum geri yüklendi.'),
    503: N_('TLS servisine ulaşılamadı. Yönetici sunucuyu kontrol etmeli.')
  };

  function append(parent, children) {
    for (var index = 0; index < children.length; index += 1) {
      var child = children[index];
      if (child === null || child === undefined || child === false) continue;
      if (Array.isArray(child)) append(parent, child);
      else if (typeof Node !== 'undefined' && child instanceof Node) parent.appendChild(child);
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
        } else if (key === 'style') {
          /* CSP refuses style attributes; the CSSOM property is allowed. */
          element.style.cssText = String(value);
        } else {
          element.setAttribute(key, String(value));
        }
      });
    }
    append(element, Array.prototype.slice.call(arguments, 2));
    return element;
  }

  function field(label, input, hint) {
    var id = input.id || 'ssl-' + Math.random().toString(36).slice(2, 9);
    input.id = id;
    return node('label', { class: 'ssl-field', for: id },
      node('span', { class: 'ssl-field-label', text: label }), input,
      hint ? node('small', { class: 'ssl-hint', text: hint }) : null);
  }

  function button(label, attrs, handler) {
    var props = { type: 'button', class: 'ssl-btn', text: label };
    if (attrs) Object.keys(attrs).forEach(function (key) { props[key] = attrs[key]; });
    if (handler) props.onclick = handler;
    return node('button', props);
  }

  function statusLine(message, kind) {
    if (!message) return null;
    return node('p', {
      class: 'ssl-status ssl-status-' + (kind || 'info'),
      role: kind === 'error' ? 'alert' : 'status',
      text: message
    });
  }

  function badge(text, kind) {
    return node('span', { class: 'ssl-badge' + (kind ? ' ssl-badge-' + kind : ''), text: text });
  }

  function percent(days) {
    if (days === null || days === undefined) return 0;
    var value = (Number(days) / 365) * 100;
    if (isNaN(value)) return 0;
    return Math.max(0, Math.min(100, Math.round(value)));
  }

  function tone(days) {
    if (days === null || days === undefined) return 'unknown';
    if (days <= 0) return 'bad';
    if (days <= 14) return 'bad';
    if (days <= 30) return 'warn';
    return 'ok';
  }

  function fmtDate(value) {
    if (!value) return '—';
    var date = new Date(value);
    if (isNaN(date.getTime())) return String(value);
    try {
      return date.toLocaleString('tr-TR', {
        year: 'numeric', month: '2-digit', day: '2-digit',
        hour: '2-digit', minute: '2-digit'
      });
    } catch (error) {
      return date.toISOString();
    }
  }

  function createView(ctx) {
    var domainId = String((ctx && (ctx.domainId || ctx.domain_id || ctx.id)) || '');
    var hostname = (ctx && (ctx.hostname || ctx.domain)) || '';
    var root = null;
    var timers = [];
    var state = {
      data: null, loading: true, error: '', notice: '', busy: false,
      job: null, jobMessage: ''
    };

    function apiPath(suffix) {
      return '/domains/' + encodeURIComponent(domainId) + '/ssl' + (suffix || '');
    }

    function call(method, suffix, body) {
      if (ctx && ctx.api && typeof ctx.api.request === 'function') {
        return ctx.api.request(method, apiPath(suffix), body);
      }
      if (ctx && typeof ctx.request === 'function') {
        return ctx.request(method, apiPath(suffix), body);
      }
      var token = (ctx && ctx.token) || null;
      if (!token && window.localStorage) token = window.localStorage.getItem('katman_token');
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
            var error = new Error((payload && payload.detail) ||
              t(STATUS_TEXT[response.status] || N_('İstek başarısız.')));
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

    function clearTimers() {
      timers.forEach(function (timer) { window.clearTimeout(timer); });
      timers = [];
    }

    function load() {
      state.loading = true;
      state.error = '';
      if (root) render();
      return call('GET', '').then(function (data) {
        state.data = data;
        if (!hostname) hostname = (data && data.hostname) || '';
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
        state.notice = successMessage || '';
        return load().then(function () { return result; });
      }).catch(function (error) {
        state.busy = false;
        state.error = describeError(error);
        render();
        return null;
      });
    }

    function pollJob(jobId) {
      var attempts = 0;
      state.job = jobId;
      state.jobMessage = t('Sertifika işlemi sürüyor…');
      render();
      function tick() {
        attempts += 1;
        call('GET', '/jobs/' + encodeURIComponent(jobId)).then(function (job) {
          if (job && job.done) {
            state.job = null;
            state.busy = false;
            if (job.status === 'succeeded') {
              state.notice = t('Sertifika işlemi tamamlandı.');
              state.error = '';
            } else {
              state.error = (job.detail ||
                t('Sertifika işlemi başarısız; önceki sertifika korunuyor.'));
            }
            render();
            load();
            return;
          }
          if (attempts >= 40) {
            state.job = null;
            state.busy = false;
            state.error = t('İşlem zaman aşımına uğradı; durumu yenileyin.');
            render();
            return;
          }
          timers.push(window.setTimeout(tick, 1500));
        }).catch(function (error) {
          state.job = null;
          state.busy = false;
          state.error = describeError(error);
          render();
        });
      }
      timers.push(window.setTimeout(tick, 1000));
    }

    function readOnly() {
      return !(state.data && state.data.editable);
    }

    function subtitle() {
      if (!state.data) return hostname || t('Alan adı');
      if (state.data.alias_of) {
        return t('{ad} · {asil} sertifikasını paylaşır', { ad: hostname, asil: state.data.alias_of });
      }
      return hostname || state.data.hostname || t('Alan adı');
    }

    function sourceBadge(source) {
      if (!source) return badge(t('Bilinmiyor'));
      return badge(t(SOURCE_LABELS[source] || source),
        source === 'local-ca' ? 'local' : source === 'letsencrypt' ? 'public' : 'imported');
    }

    function progressBar(days) {
      var value = percent(days);
      var kind = tone(days);
      var bar = node('div', { class: 'ssl-progress ssl-progress-' + kind,
        role: 'progressbar', 'aria-valuemin': '0', 'aria-valuemax': '100',
        'aria-valuenow': String(value),
        'aria-label': t('Sertifika geçerlilik süresi') },
        node('span', { class: 'ssl-progress-fill', style: 'width:' + value + '%' }));
      return bar;
    }

    function statusCard() {
      var data = state.data || {};
      var rows = [];
      if (data.available) {
        rows.push(node('div', { class: 'ssl-meta-row' },
          node('span', { class: 'ssl-meta-key', text: t('Kaynak') }), sourceBadge(data.source)));
        rows.push(node('div', { class: 'ssl-meta-row' },
          node('span', { class: 'ssl-meta-key', text: t('Veren (issuer)') }),
          node('code', { class: 'ssl-meta-value', text: data.issuer || '—' })));
        rows.push(node('div', { class: 'ssl-meta-row' },
          node('span', { class: 'ssl-meta-key', text: t('Konu (subject)') }),
          node('code', { class: 'ssl-meta-value', text: data.subject || '—' })));
        rows.push(node('div', { class: 'ssl-meta-row' },
          node('span', { class: 'ssl-meta-key', text: t('Geçerlilik') }),
          node('span', { class: 'ssl-meta-value',
            text: fmtDate(data.not_before) + ' → ' + fmtDate(data.not_after) })));
        rows.push(node('div', { class: 'ssl-meta-row' },
          node('span', { class: 'ssl-meta-key', text: t('Anahtar') }),
          node('span', { class: 'ssl-meta-value',
            text: (data.key_mode || '—') + (data.key_matches ? ' · ' + t('sertifikayla eşleşiyor') : ' · ' + t('eşleşmiyor')) })));
        rows.push(node('div', { class: 'ssl-meta-row' },
          node('span', { class: 'ssl-meta-key', text: t('Zincir') }),
          node('span', { class: 'ssl-meta-value',
            text: data.chain_valid ? t('Doğrulandı') : (t('Doğrulanamadı') + (data.chain_error ? ' · ' + data.chain_error : '')) })));
        var days = data.days_left;
        var daysText = days === null || days === undefined ? t('Bilinmiyor') :
          (days <= 0 ? t('Süresi doldu') : t('{n} gün kaldı', { n: days }));
        return node('section', { class: 'ssl-card ssl-card-status', dataset: { tone: tone(days) } },
          node('div', { class: 'ssl-card-head' },
            node('h3', { class: 'ssl-card-title', text: t('Sertifika durumu') }),
            node('span', { class: 'ssl-expiry ssl-expiry-' + tone(days), text: daysText })),
          progressBar(days),
          SOURCE_NOTES[data.source] ? node('p', { class: 'ssl-hint', text: t(SOURCE_NOTES[data.source]) }) : null,
          node('div', { class: 'ssl-meta' }, rows));
      }
      return node('section', { class: 'ssl-card ssl-card-status', dataset: { tone: 'unknown' } },
        node('div', { class: 'ssl-card-head' },
          node('h3', { class: 'ssl-card-title', text: t('Sertifika durumu') })),
        node('p', { class: 'ssl-empty',
          text: (t(REASON_TEXT[data.reason] || '') || t('Bu alan adı için okunabilir bir sertifika bulunamadı.')) }),
        data.error ? node('p', { class: 'ssl-hint', text: t('Durum kodu: {kod}', { kod: data.error }) }) : null);
    }

    function sanCard() {
      var data = state.data || {};
      var sans = data.sans || [];
      var aliasList = node('ul', { class: 'ssl-san-list' });
      if (!sans.length) {
        aliasList.appendChild(node('li', { class: 'ssl-empty', text: t('Sertifikada SAN yok.') }));
      } else {
        sans.forEach(function (san) {
          aliasList.appendChild(node('li', { class: 'ssl-san-item' },
            node('code', { text: san }),
            String(san).toLowerCase() === String(hostname).toLowerCase()
              ? badge(t('asıl ad'), 'ok') : null));
        });
      }
      var aliasRows = (data.aliases || []).map(function (alias) {
        return node('li', { class: 'ssl-alias-item' },
          node('code', { text: alias.hostname }),
          alias.covered ? badge(t('SAN’da'), 'ok') : badge(t('SAN’da değil'), 'warn'));
      });
      return node('section', { class: 'ssl-card' },
        node('h3', { class: 'ssl-card-title', text: t('Kapsanan adlar (SAN)') }),
        aliasList,
        node('div', { class: 'ssl-subhead' },
          node('h4', { class: 'ssl-card-subtitle', text: t('Takma adlar') }),
          (data.alias_sans_missing || []).length
            ? badge(t('{n} eksik', { n: (data.alias_sans_missing || []).length }), 'warn') : null),
        aliasRows.length ? node('ul', { class: 'ssl-alias-list' }, aliasRows)
          : node('p', { class: 'ssl-hint', text: t('Tanımlı takma ad yok.') }));
    }

    function reissueCard() {
      var data = state.data || {};
      var includeAliases = node('input', { type: 'checkbox', checked: 'checked' });
      var confirmInput = node('input', { type: 'text', maxlength: '253',
        placeholder: hostname || t('onay için alan adını yazın'), autocomplete: 'off' });
      var errorBox = node('div', { class: 'ssl-inline-error', role: 'alert' });
      var submit = node('button', { type: 'submit', class: 'ssl-btn ssl-btn-primary',
        text: t('Sertifikayı yeniden ver'), disabled: readOnly() || state.busy ? 'disabled' : null });
      var form = node('form', { class: 'ssl-form' },
        field(t('Onay için alan adını yazın'), confirmInput),
        node('label', { class: 'ssl-check' },
          includeAliases, ' ' + t('Takma adları da SAN listesine ekle')),
        node('p', { class: 'ssl-hint',
          text: t('Yerel CA sertifikası yeniden üretilir; takma adların SAN listesine eklenmesi için kutuyu açık bırakın. Hata olursa mevcut sertifika geri yüklenir.') }),
        errorBox, submit);
      form.addEventListener('submit', function (event) {
        event.preventDefault();
        errorBox.replaceChildren();
        var expected = String(hostname || (data.hostname || '')).toLowerCase().replace(/\.$/, '');
        if (confirmInput.value.trim().toLowerCase().replace(/\.$/, '') !== expected) {
          errorBox.appendChild(node('p', { text: t('Onay metni alan adıyla birebir eşleşmeli.') }));
          return;
        }
        if (data.source === 'letsencrypt' || data.source === 'imported') {
          errorBox.appendChild(node('p', {
            text: data.source === 'letsencrypt'
              ? t('Bu sertifika genel; yenilemeyi Let’s Encrypt sihirbazından yapın.')
              : t('Bu sertifika içe aktarılmış; yerel CA ile yeniden verilmez.')
          }));
          return;
        }
        state.busy = true;
        render();
        call('POST', '/reissue', {
          include_aliases: includeAliases.checked,
          confirm: confirmInput.value.trim()
        }).then(function (result) {
          pollJob(result && result.job_id);
        }).catch(function (error) {
          state.busy = false;
          state.error = describeError(error);
          render();
        });
      });
      return node('section', { class: 'ssl-card' },
        node('h3', { class: 'ssl-card-title', text: t('Sertifikayı yeniden ver') }),
        node('p', { class: 'ssl-hint',
          text: t('Sertifika ve anahtar tek işlemde yenilenir; nginx yapılandırması doğrulanır ve hata halinde geri alınır.') }),
        form);
    }

    function uploadCard() {
      var key = node('textarea', { rows: '7', spellcheck: 'false', autocomplete: 'off', maxlength: '20000',
        placeholder: '-----BEGIN PRIVATE KEY-----' });
      var cert = node('textarea', { rows: '7', spellcheck: 'false', autocomplete: 'off', maxlength: '60000',
        placeholder: '-----BEGIN CERTIFICATE-----' });
      var errorBox = node('div', { class: 'ssl-inline-error', role: 'alert' });
      var submit = node('button', { type: 'submit', class: 'ssl-btn ssl-btn-primary',
        text: t('Kaydet ve kullan'), disabled: readOnly() || state.busy ? 'disabled' : null });
      var form = node('form', { class: 'ssl-form ssl-upload' },
        node('div', { class: 'ssl-pair' },
          field(t('Özel anahtar (KEY)'), key),
          field(t('Sertifika (CRT / PEM)'), cert, t('Ara sertifikaları da altına yapıştırın.'))),
        errorBox, submit);
      form.addEventListener('submit', function (event) {
        event.preventDefault();
        errorBox.replaceChildren();
        submit.disabled = true;
        submit.textContent = t('Yükleniyor…');
        call('POST', '/upload', { private_key: key.value, certificate: cert.value }).then(function (data) {
          key.value = '';
          state.data = data;
          state.error = '';
          state.notice = t('Sertifikanız yüklendi ve kullanılıyor.') + (data.uploaded && !data.uploaded.trusted
            ? ' ' + t('Tarayıcılar bu sertifikaya güvenmeyebilir: ara sertifika eksik ya da sertifika genel bir kurumdan değil.') : '');
          render();
        }).catch(function (error) {
          submit.disabled = false;
          submit.textContent = t('Kaydet ve kullan');
          errorBox.appendChild(node('p', { text: describeError(error) }));
        });
      });
      return node('section', { class: 'ssl-card' },
        node('h3', { class: 'ssl-card-title', text: t('Kendi sertifikanı yükle') }),
        node('p', { class: 'ssl-hint',
          text: t('Başka yerden aldığınız sertifikayı yapıştırın. Anahtar ile sertifikanın eşleştiği, süresi ve alan adı kaydedilmeden önce denetlenir. Panel bu sertifikayı yenilemez; süresi dolmadan yenisini yükleyin.') }),
        form);
    }

    function hstsCard() {
      var data = (state.data && state.data.hsts) || {};
      var enabled = node('input', { type: 'checkbox', checked: data.enabled ? 'checked' : null });
      var maxAge = node('input', { type: 'number', min: '0', max: '63072000', step: '1',
        value: data.max_age === null || data.max_age === undefined ? '31536000' : String(data.max_age) });
      var subdomains = node('input', { type: 'checkbox',
        checked: data.include_subdomains ? 'checked' : null });
      var preload = node('input', { type: 'checkbox', checked: data.preload ? 'checked' : null });
      var errorBox = node('div', { class: 'ssl-inline-error', role: 'alert' });
      var submit = node('button', { type: 'submit', class: 'ssl-btn ssl-btn-primary',
        text: t('HSTS ayarını kaydet'), disabled: readOnly() || state.busy ? 'disabled' : null });
      var form = node('form', { class: 'ssl-form' },
        node('label', { class: 'ssl-check' }, enabled, ' ' + t('HSTS etkin')),
        field(t('max-age (saniye)'), maxAge, t('Önerilen: 31536000 (bir yıl). En fazla 63072000.')),
        node('label', { class: 'ssl-check' }, subdomains, ' ' + t('Alt alan adlarını da kapsa (includeSubDomains)')),
        node('label', { class: 'ssl-check' }, preload, ' ' + t('Preload listesine uygun işaretle')),
        node('p', { class: 'ssl-hint',
          text: t('Preload yalnızca includeSubDomains ve en az bir yıllık max-age ile kullanılabilir. Değişiklik nginx -t ve reload ile uygulanır; hata halinde geri alınır.') }),
        errorBox, submit);
      form.addEventListener('submit', function (event) {
        event.preventDefault();
        errorBox.replaceChildren();
        var age = Number(maxAge.value);
        if (!enabled.checked) {
          mutate(call('POST', '/hsts', { enabled: false }), t('HSTS kapatıldı.'));
          return;
        }
        if (isNaN(age) || age < 0 || age > 63072000) {
          errorBox.appendChild(node('p', { text: t('max-age 0 ile 63072000 arasında olmalı.') }));
          return;
        }
        if (preload.checked && (!subdomains.checked || age < 31536000)) {
          errorBox.appendChild(node('p', {
            text: t('Preload için includeSubDomains ve en az 31536000 saniye gerekir.')
          }));
          return;
        }
        mutate(call('POST', '/hsts', {
          enabled: true, max_age: age,
          include_subdomains: subdomains.checked,
          preload: preload.checked
        }), t('HSTS ayarı güncellendi.'));
      });
      var current = data.enabled
        ? (t('Etkin') + ' · max-age=' + (data.max_age === null || data.max_age === undefined
          ? '—' : data.max_age) + (data.include_subdomains ? ' · includeSubDomains' : '') +
          (data.preload ? ' · preload' : ''))
        : t('Kapalı');
      return node('section', { class: 'ssl-card' },
        node('div', { class: 'ssl-card-head' },
          node('h3', { class: 'ssl-card-title', text: 'HSTS' }),
          badge(current, data.enabled ? 'ok' : null)),
        data.unmanaged ? node('p', { class: 'ssl-warning',
          text: t('Vhost’ta panel dışında tanımlı bir HSTS başlığı var; çakışmayı önlemek için değiştirilmedi.') }) : null,
        form);
    }

    function forceCard() {
      var data = (state.data && state.data.force_https) || {};
      var enabled = node('input', { type: 'checkbox', checked: data.enabled ? 'checked' : null });
      var errorBox = node('div', { class: 'ssl-inline-error', role: 'alert' });
      var submit = node('button', { type: 'submit', class: 'ssl-btn ssl-btn-primary',
        text: t('Yönlendirmeyi kaydet'), disabled: readOnly() || state.busy ? 'disabled' : null });
      var form = node('form', { class: 'ssl-form' },
        node('label', { class: 'ssl-check' }, enabled, ' ' + t('HTTP isteklerini HTTPS’e yönlendir (301)')),
        node('p', { class: 'ssl-hint',
          text: t('Panel işareti (marker) tek yönlendirme bloğu ekler; tekrar açmak kopya üretmez. Etkinleştirme sonrası HTTP 301 ve yönlendirme döngüsü olmadığı doğrulanır; başarısızsa geri alınır.') }),
        errorBox, submit);
      form.addEventListener('submit', function (event) {
        event.preventDefault();
        errorBox.replaceChildren();
        mutate(call('POST', '/force-https', { enabled: enabled.checked }),
          enabled.checked ? t('HTTPS yönlendirmesi açıldı.') : t('HTTPS yönlendirmesi kapatıldı.'));
      });
      var verify = data.verification && data.verification.checked
        ? t('Doğrulandı: HTTP {http} · HTTPS yanıtı {https} (döngü yok).',
          { http: data.verification.http_status, https: data.verification.https_status })
        : null;
      return node('section', { class: 'ssl-card' },
        node('div', { class: 'ssl-card-head' },
          node('h3', { class: 'ssl-card-title', text: t('HTTPS’e zorla') }),
          badge(data.enabled ? t('Etkin') : t('Kapalı'), data.enabled ? 'ok' : null)),
        data.unmanaged ? node('p', { class: 'ssl-warning',
          text: t('Vhost’ta panel dışında bir yönlendirme var; ikinci kural eklenmedi.') }) : null,
        verify ? node('p', { class: 'ssl-verify', text: verify }) : null,
        form);
    }

    function letsencryptCard() {
      var data = (state.data && state.data.letsencrypt) || {};
      var eligible = Boolean(data.eligible);
      var explanatory = eligible
        ? t('Alan adı bu sunucuya veya Cloudflare tüneline çözümleniyor; DNS-01 ile genel sertifika alınabilir.')
        : (data.detail || t(REASON_TEXT[data.reason] || '') ||
          t('Genel sertifika için uygunluk henüz doğrulanmadı.'));
      var email = node('input', { type: 'email', maxlength: '254',
        placeholder: 'operasyon@ornek.com', autocomplete: 'off' });
      var includeAliases = node('input', { type: 'checkbox' });
      var confirmInput = node('input', { type: 'text', maxlength: '253',
        placeholder: hostname || t('onay için alan adını yazın'), autocomplete: 'off' });
      var errorBox = node('div', { class: 'ssl-inline-error', role: 'alert' });
      var submit = node('button', { type: 'submit', class: 'ssl-btn ssl-btn-primary',
        text: t("Let's Encrypt ile düzenle"),
        disabled: !eligible || readOnly() || state.busy ? 'disabled' : null });
      var form = node('form', { class: 'ssl-form' },
        field(t('İletişim e-postası'), email),
        node('label', { class: 'ssl-check' }, includeAliases, ' ' + t('Takma adları da sertifikaya ekle')),
        field(t('Onay için alan adını yazın'), confirmInput),
        node('p', { class: 'ssl-hint',
          text: t('Mevcut sertifika önce yedeklenir. ACME veya kurulum başarısız olursa çalışan sertifika korunur.') }),
        errorBox, submit);
      form.addEventListener('submit', function (event) {
        event.preventDefault();
        errorBox.replaceChildren();
        var expected = String(hostname || '').toLowerCase().replace(/\.$/, '');
        if (confirmInput.value.trim().toLowerCase().replace(/\.$/, '') !== expected) {
          errorBox.appendChild(node('p', { text: t('Onay metni alan adıyla birebir eşleşmeli.') }));
          return;
        }
        if (!/^[^@\s]+@[^@\s]+\.[A-Za-z]{2,}$/.test(email.value.trim())) {
          errorBox.appendChild(node('p', { text: t('Geçerli bir e-posta adresi girin.') }));
          return;
        }
        state.busy = true;
        render();
        call('POST', '/letsencrypt', {
          email: email.value.trim(),
          include_aliases: includeAliases.checked,
          confirm: confirmInput.value.trim()
        }).then(function (result) {
          pollJob(result && result.job_id);
        }).catch(function (error) {
          state.busy = false;
          state.error = describeError(error);
          render();
        });
      });
      return node('section', { class: 'ssl-card ssl-card-le' },
        node('div', { class: 'ssl-card-head' },
          node('h3', { class: 'ssl-card-title', text: "Let's Encrypt" }),
          badge(eligible ? t('Uygun') : t('Uygun değil'), eligible ? 'ok' : 'warn')),
        node('p', { class: eligible ? 'ssl-hint' : 'ssl-warning', text: explanatory }),
        form);
    }

    function header() {
      var readonly = readOnly();
      return node('header', { class: 'ssl-head' },
        node('div', {},
          node('h2', { class: 'ssl-title', text: 'SSL / TLS' }),
          node('p', { class: 'ssl-subtitle', text: subtitle() }),
          readonly && state.data ? node('p', { class: 'ssl-readonly',
            text: t('Salt okunur: sertifika ve yönlendirme ayarlarını yalnızca yönetici veya bayiniz değiştirebilir.') }) : null),
        node('div', { class: 'ssl-head-actions' },
          button(t('Yenile'), { class: 'ssl-btn ssl-btn-ghost' }, function () {
            clearTimers();
            load();
          })));
    }

    function render() {
      if (!root) return;
      var children = [header()];
      children.push(statusLine(state.notice, 'success'));
      children.push(statusLine(state.error, 'error'));
      if (state.job || (state.busy && !state.loading)) {
        children.push(node('p', { class: 'ssl-busy', role: 'status',
          text: state.jobMessage || t('İşleniyor…') }));
      }
      if (state.loading) {
        children.push(node('div', { class: 'ssl-loading', role: 'status' },
          node('span', { class: 'ssl-spinner', 'aria-hidden': 'true' }),
          node('span', { text: t('Sertifika durumu yükleniyor…') })));
      } else if (state.data) {
        children.push(statusCard());
        children.push(sanCard());
        children.push(reissueCard());
        children.push(hstsCard());
        children.push(forceCard());
        children.push(letsencryptCard());
        children.push(uploadCard());
      }
      root.replaceChildren();
      append(root, children);
    }

    return {
      mount: function (element) {
        root = element;
        render();
        return load();
      },
      refresh: load,
      destroy: clearTimers
    };
  }

  var view = {
    key: 'ssl',
    label: 'SSL',
    render: function (element, ctx) {
      var instance = createView(ctx || {});
      instance.mount(element);
      return instance;
    }
  };

  if (typeof window !== 'undefined') {
    if (window.KatmanDomainTabs &&
        typeof window.KatmanDomainTabs.register === 'function') {
      window.KatmanDomainTabs.register('ssl', { label: 'SSL', render: view.render });
    } else {
      window.KatmanViews = window.KatmanViews || {};
      window.KatmanViews.ssl = view;
    }
  }
}());
