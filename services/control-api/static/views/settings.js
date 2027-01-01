/* Katman · Araçlar ve Ayarlar merkezi.
 *
 * Tek sayfa, sekiz bölüm. Her bölüm gerçek bir uç noktaya dayanır; olmayan bir
 * anahtar için anahtar/buton üretilmez (API token bölümü salt-okunur nottur).
 * Yazma yalnızca mevcut, doğrulanmış uç noktalarda yapılır: 2FA politikası,
 * kullanıcı 2FA sıfırlama ve bildirim tercihleri.
 */
(function () {
  'use strict';

  /* Onay diyaloğu: window.KatmanUI (app.js). Yoksa güvenli taraf: işlem yapılmaz. */
  function ask(opts) {
    return window.KatmanUI ? window.KatmanUI.confirm(opts) : Promise.resolve(false);
  }

  var SECTIONS = [
    ['general', N_('Genel')], ['brand', N_('Marka ve görünüm')], ['dns', N_('DNS şablonu')], ['identity', N_('Kimlik & 2FA')], ['audit', N_('Denetim kaydı')],
    ['token', N_('API token')], ['notifications', N_('Bildirimler')],
    ['cloudflare', N_('Cloudflare')], ['backup', N_('Yedek')], ['security', N_('Güvenlik')]
  ];
  var KEY_SECTION = {
    'settings': 'general', 'api-token': 'token', 'notifications': 'notifications',
    'cloudflare': 'cloudflare', 'dns-template': 'dns'
  };
  var DNS_TYPES = ['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'CAA', 'SRV'];
  var DNS_SERVICE = { web: N_('Web'), mail: N_('Mail') };
  var MODES = [['off', N_('Kapalı')], ['optional', N_('İsteğe bağlı')], ['required', N_('Zorunlu')]];
  var MODE_LABEL = { off: N_('Kapalı'), optional: N_('İsteğe bağlı'), required: N_('Zorunlu') };
  var SERVICE_LABELS = {
    'nginx': N_('Nginx'), 'clp-nginx': N_('Panel Nginx'), 'postgresql@16-main': N_('PostgreSQL'),
    'mariadb': N_('MariaDB'), 'docker': N_('Docker'), 'cloudflared': N_('Cloudflare Tünel'),
    'cloudpanel-control': N_('Kontrol API'), 'cloudpanel-metrics': N_('Metrik Toplayıcı')
  };

  var OPTIONAL_SERVICES = ['clp-nginx', 'cloudflared'];
  var STATE_LABEL = { active: N_('Çalışıyor'), inactive: N_('Durdu'), failed: N_('Hata'), unknown: N_('Bilinmiyor'), up: N_('Çalışıyor'), down: N_('Yanıt vermiyor') };
  var WAF_MODE = { active: N_('Engelleme'), detection: N_('İzleme'), off: N_('Kapalı') };
  function stateLabel(value) { return value ? t(STATE_LABEL[value] || value) : '—'; }

  function kv(rows) {
    return '<dl class="detail-grid">' + rows.map(function (row) {
      return '<div class="detail-item"><small>' + esc(row[0]) + '</small><strong>' + esc(row[1]) + '</strong></div>';
    }).join('') + '</dl>';
  }

  function note(text) {
    return '<div class="notice"><p>' + esc(text) + '</p></div>';
  }

  function createView(ctx) {
    var state = {
      section: window.KatmanSettingsSection || KEY_SECTION[ctx.key] || 'general',
      server: null, twofa: null, access: null, prefs: null, mailHealth: null, backups: null,
      waf: null, metrics: null, counts: null, loading: false, error: '',
      busy: false, destroyed: false,
      dnsTpl: null, dnsRows: null, dnsError: '', dnsDirty: false, dnsApply: null
    };
    var root = null;
    window.KatmanSettingsSection = '';

    function load(silent) {
      if (state.loading) return;
      state.loading = true;
      if (!silent) paint();
      var jobs = [
        ['server', '/admin/server/stats?range=1h'],
        ['twofa', '/admin/2fa/users'],
        ['access', '/admin/panel-access'],
        ['prefs', '/admin/mail/preferences'],
        ['mailHealth', '/admin/mail/health'],
        ['backups', '/admin/backups'],
        ['waf', '/admin/waf'],
        ['metrics', '/admin/metrics/summary?range=1h'],
        ['counts', '/ui/counts']
      ];
      Promise.all(jobs.map(function (entry) {
        return api(entry[1]).then(function (data) { return [entry[0], data]; })
          .catch(function () { return [entry[0], null]; });
      })).then(function (results) {
        if (state.destroyed) return;
        var failed = 0;
        results.forEach(function (pair) {
          state[pair[0]] = pair[1];
          if (pair[1] === null) failed += 1;
        });
        state.error = failed === jobs.length ? t('Ayarlar alınamadı. Yönetici servisini kontrol edin.') : '';
      }).then(function () {
        state.loading = false;
        if (!state.destroyed && root) paint();
      });
    }

    function tabs() {
      return '<div class="tabbar settings-tabs" role="tablist">' + SECTIONS.map(function (item) {
        return '<button type="button" class="tab ' + (state.section === item[0] ? 'active' : '') +
          '" role="tab" aria-selected="' + (state.section === item[0] ? 'true' : 'false') +
          '" data-set-tab="' + item[0] + '">' + esc(t(item[1])) + '</button>';
      }).join('') + '</div>';
    }

    function general() {
      var server = state.server || {};
      var host = server.host || {};
      var tz = '';
      try { tz = Intl.DateTimeFormat().resolvedOptions().timeZone || ''; } catch (e) { tz = ''; }
      var mail = (state.counts && state.counts.counts) || state.counts || {};
      return '<section class="panel"><h3>' + esc(t('Panel ve sunucu kimliği')) + '</h3>' + kv([
        [t('Marka'), (typeof shellBrand !== 'undefined' && shellBrand && shellBrand.name) || 'Codebool'],
        [t('Sunucu adı'), host.hostname || '—'],
        [t('Çekirdek'), host.kernel || '—'],
        [t('Çalışma süresi'), host.uptime_seconds !== null && host.uptime_seconds !== undefined ? t('{n} saat', { n: Math.round(host.uptime_seconds / 3600) }) : '—'],
        [t('Tarayıcı saat dilimi'), tz || '—'],
        [t('Site / alan adı'), String(mail.sites || 0) + ' / ' + String(mail.domains || 0)],
        [t('Metrik dışa aktarıcı'), stateLabel(server.exporter)]
      ]) + '<div class="row"><button type="button" class="quiet" data-go="health">' + esc(t('Sağlık & İzleme')) + '</button>' +
        '<button type="button" class="quiet" data-go="sites">' + esc(t('Siteler')) + '</button></div>' +
        '<p class="footnote">' + esc(t('Panel görünüm tercihleri (tema) Profilim ekranında saklanır; bu bölüm salt okunurdur.')) + '</p></section>';
    }

    function accessHtml() {
      var rule = state.access;
      if (!rule) return '';
      var scopes = [['off', N_('Kapalı: panel her adresten açılır')], ['admin', N_('Yalnız yönetici hesabı izinli adreslerden girer')],
        ['all', N_('Herkes yalnız izinli adreslerden girer (müşteriler dahil)')]];
      return '<section class="panel"><h3>' + esc(t('Panele giriş adresleri')) + '</h3><p class="muted">' +
        esc(t('Parola çalınsa bile başka adresten giriş yapılamaz. Şu anki adresiniz: {ip}', { ip: rule.your_ip })) + '</p>' +
        '<form id="set-access" class="formgrid"><label>' + esc(t('Kural')) + '<select name="scope">' + scopes.map(function (item) {
          return '<option value="' + item[0] + '" ' + (rule.scope === item[0] ? 'selected' : '') + '>' + esc(t(item[1])) + '</option>';
        }).join('') + '</select></label><label>' + esc(t('İzinli adresler (her satıra bir tane, yanına not yazabilirsiniz)')) +
        '<textarea name="addresses" rows="4" spellcheck="false" placeholder="203.0.113.10 ofis&#10;198.51.100.0/24 VPN">' + esc((rule.addresses || []).map(function (item) {
          return item.address + (item.note ? ' ' + item.note : '');
        }).join('\n')) + '</textarea></label><p class="muted">' +
        esc(t('Ev ve mobil internetin adresi zamanla değişir. Kilitlenirseniz sunucuda şu komut kuralı kapatır:')) + ' <code>cloudpanel-panel-access off</code></p>' +
        '<p class="form-error" role="alert" hidden></p><div class="row"><button type="submit" class="primary">' + esc(t('Kaydet')) + '</button>' +
        '<button type="button" class="quiet" data-access-mine>' + esc(t('Şu anki adresimi ekle')) + '</button></div></form></section>';
    }

    function bindAccess() {
      var form = root.querySelector('#set-access');
      if (!form) return;
      var box = form.elements.addresses, error = form.querySelector('.form-error');
      root.querySelector('[data-access-mine]').onclick = function () {
        var ip = state.access.your_ip;
        if (box.value.split('\n').some(function (line) { return line.trim().split(/\s+/)[0] === ip; })) return;
        box.value = (box.value.trim() ? box.value.trim() + '\n' : '') + ip;
      };
      form.onsubmit = function (event) {
        event.preventDefault();
        var button = form.querySelector('[type="submit"]');
        var rows = box.value.split('\n').map(function (line) { return line.trim(); }).filter(Boolean).map(function (line) {
          var parts = line.split(/\s+/);
          return { address: parts[0], note: parts.slice(1).join(' ') };
        });
        button.disabled = true;
        error.hidden = true;
        api('/admin/panel-access', 'PUT', { scope: form.elements.scope.value, addresses: rows }).then(function (data) {
          state.access = data;
          tell(t('Giriş kuralı kaydedildi.'));
          paint();
        }).catch(function (e) { error.textContent = e.message; error.hidden = false; button.disabled = false; });
      };
    }

    function identity() {
      var twofa = state.twofa;
      if (!twofa) return '<section class="panel"><h3>' + esc(t('Kimlik & 2FA')) + '</h3>' + note(t('2FA verisi alınamadı.')) + '</section>';
      var policies = twofa.policies || {};
      var policyRows = ['superadmin', 'reseller', 'customer'].map(function (role) {
        var options = MODES.map(function (mode) {
          return '<option value="' + mode[0] + '" ' + (policies[role] === mode[0] ? 'selected' : '') + '>' + esc(t(mode[1])) + '</option>';
        }).join('');
        return '<label class="inline-field">' + esc(uiRoleLabel(role)) +
          '<select data-pol-role="' + esc(role) + '">' + options + '</select></label>';
      }).join('');
      var users = (twofa.users || []).map(function (user) {
        var confirmed = Boolean(user.confirmed_at);
        var locked = user.locked_until && new Date(user.locked_until) > new Date();
        var tone = locked ? 'bad' : (confirmed ? '' : 'warn');
        var label = locked ? t('Kilitli') : (confirmed ? t('Etkin') : t('Kurulmadı'));
        var reset = (confirmed || user.locked_until) && ctx.me && user.id !== ctx.me.id
          ? '<button type="button" class="quiet" data-set-twofa-reset="' + esc(user.id) + '">' + esc(t('2FA sıfırla')) + '</button>' : '';
        return '<tr><td>' + esc(user.username) + '</td><td>' + esc(uiRoleLabel(user.role)) + '</td>' +
          '<td><span class="pill ' + esc(tone) + '">' + esc(label) + '</span></td>' +
          '<td>' + esc(confirmed ? t('{n} kod', { n: user.remaining_codes || 0 }) : '—') + '</td><td>' + reset + '</td></tr>';
      }).join('');
      return accessHtml() + '<section class="panel"><h3>' + esc(t('Rol politikası')) + '</h3><p class="muted">' + esc(t('Politika değişikliği denetim kaydına yazılır ve bir sonraki girişte uygulanır.')) + '</p>' +
        '<div class="row policy-row">' + policyRows + '</div><p class="form-error" role="alert" data-pol-error hidden></p></section>' +
        '<section class="panel"><h3>' + esc(t('Kullanıcı durumu')) + '</h3><div class="tablewrap"><table><thead><tr><th>' + esc(t('Kullanıcı')) + '</th><th>' + esc(t('Rol')) + '</th><th>' + esc(t('Durum')) + '</th><th>' + esc(t('Kurtarma')) + '</th><th>' + esc(t('İşlem')) + '</th></tr></thead><tbody>' +
        (users || '<tr><td colspan="5">' + esc(t('Kullanıcı yok.')) + '</td></tr>') + '</tbody></table></div>' +
        '<div class="row"><button type="button" class="quiet" data-go="users">' + esc(t('Kullanıcı yönetimi')) + '</button>' +
        '<button type="button" class="quiet" data-go="profile">' + esc(t('Kendi 2FA\'nız')) + '</button></div></section>';
    }

    function audit() {
      return '<section class="panel"><h3>' + esc(t('Denetim kaydı')) + '</h3><p class="muted">' + esc(t('Kimlik olayları, WAF toplamları ve e-posta olayları birleşik denetim ekranında filtrelenir.')) + '</p>' +
        kv([[t('Kaynaklar'), t('Kimlik · WAF · E-posta')], [t('Erişim'), t('Sistem yöneticisi')]]) +
        '<button type="button" class="primary" data-go="audit">' + esc(t('Denetim kaydını aç')) + '</button></section>';
    }

    function token() {
      return '<section class="panel"><h3>' + esc(t('API token')) + '</h3>' +
        note(t('Bu sürümde panel üzerinden token oluşturma veya iptal etme uç noktası yoktur. Makine erişimi için eski statik bearer token kapalıdır (CONTROL_LEGACY_TOKEN=0); otomasyon aynı oturum çerezini kullanan API uç noktalarıyla yapılır.')) +
        '<p class="footnote">' + esc(t('Token yönetimi eklendiğinde bu bölüm liste/oluştur/iptal işlemlerini gösterecek. Sahte anahtar bu ekranda üretilmez.')) + '</p></section>';
    }

    function notifications() {
      var prefs = state.prefs && state.prefs.preferences;
      var health = state.mailHealth;
      var channels = (state.metrics && state.metrics.channels) || null;
      if (!prefs) return '<section class="panel"><h3>' + esc(t('Bildirimler')) + '</h3>' + note(t('Bildirim tercihleri alınamadı.')) + '</section>';
      var checks = [
        ['critical', t('Kritik uyarılar')], ['warning_digest', t('Uyarı özeti')],
        ['backup', t('Yedek olayları')], ['waf', t('WAF olayları')]
      ];
      var boxes = checks.map(function (item) {
        return '<label class="check-field"><input type="checkbox" name="' + item[0] + '" ' +
          (prefs[item[0]] ? 'checked' : '') + '> ' + esc(item[1]) + '</label>';
      }).join('');
      var queue = health && health.queue ? health.queue : {};
      return '<div class="notice"><strong>' + esc(t('E-posta Bildirimleri ayrı bir ekranda.')) + '</strong><p>' + esc(t('SMTP, parola, müşteri ve operatör e-posta türleri ile gönderim kaydı Sunucu Yönetimi › E-posta Bildirimleri altında. Aşağıdaki eski bayraklar operatör türleriyle birlikte uygulanır.')) + '</p><button type="button" class="quiet" data-go="email-notifications">' + esc(t('E-posta Bildirimleri’ni aç')) + '</button></div>' +
        '<section class="panel"><h3>' + esc(t('Bildirim tercihleri')) + '</h3><form id="set-prefs">' +
        '<label class="field"><span>' + esc(t('Bildirim alıcıları')) + '</span><input type="text" name="notify_to" maxlength="2600" autocomplete="off" spellcheck="false" placeholder="' + esc(t('ornek@gmail.com, ikinci@ornek.com')) + '" value="' +
        esc(prefs.notify_to || '') + '"><small class="muted">' + esc(t('Uyarı ve yedek e-postaları bu adreslere gider (en çok 10, virgülle ayırın). Boşsa gönderen adresine gider.')) + '</small></label>' + boxes +
        '<label class="inline-field">' + esc(t('Özet aralığı (dk)')) + '<input type="number" name="digest_interval_minutes" min="15" max="1440" value="' +
        esc(prefs.digest_interval_minutes || 60) + '"></label><p class="form-error" role="alert" hidden></p>' +
        '<button type="button" class="primary" data-set-save-prefs>' + esc(t('Tercihleri kaydet')) + '</button></form></section>' +
        '<section class="panel"><h3>' + esc(t('Kanallar')) + '</h3>' + kv([
          [t('Platform e-postası'), health ? (health.enabled ? t('Etkin') : t('Kapalı')) : '—'],
          [t('SMTP kimliği'), health ? (health.secret_configured ? t('Yapılandırıldı') : t('Eksik')) : '—'],
          [t('Webhook'), channels ? (channels.webhook || '—') : t('Bilinmiyor')],
          [t('E-posta kanalı'), channels ? (channels.email || '—') : t('Bilinmiyor')],
          [t('Kuyruk (bekleyen)'), String(queue.pending || 0)]
        ]) + '<p class="footnote">' + esc(t('Webhook adresi ve sırları hiçbir yanıtta gösterilmez; yalnızca durum adı döner.')) + '</p>' +
        '<div class="row"><button type="button" class="quiet" data-go="mail">' + esc(t('Posta ayarları')) + '</button>' +
        '<button type="button" class="quiet" data-go="health">' + esc(t('Uyarılar')) + '</button></div></section>';
    }

    function cloudflare() {
      var cf = (state.server && state.server.cloudflare) || {};
      var services = (state.server && state.server.services) || [];
      var tunnel = null;
      services.forEach(function (item) { if (item.name === 'cloudflared') tunnel = item.state; });
      return '<section class="panel"><h3>' + esc(t('Cloudflare durumu')) + '</h3>' + kv([
        [t('API token dosyası'), cf.api_token_configured ? t('Yapılandırıldı (0600 root)') : t('Yok')],
        [t('Tünel token dosyası'), cf.tunnel_token_configured ? t('Yapılandırıldı (0600 root)') : t('Yok')],
        [t('cloudflared servisi'), tunnel === 'inactive' ? t('Kullanılmıyor') : stateLabel(tunnel || 'unknown')],
        [t('Tünel modu'), t('Dışa bağlantı (gelen port yok)')]
      ]) + note(t('Alan adı bazlı Cloudflare proxy ve DNS kayıtları Alan Adları sekmesindeki DNS bölümünden yönetilir. Token değerleri panelde hiçbir zaman gösterilmez.')) +
        '<div class="row"><button type="button" class="quiet" data-go="domains">' + esc(t('Alan adları')) + '</button></div></section>';
    }

    function backup() {
      var data = state.backups;
      if (!data) return '<section class="panel"><h3>' + esc(t('Yedek')) + '</h3>' + note(t('Yedek verisi alınamadı.')) + '</section>';
      var schedule = data.schedule || {};
      var fresh = data.backup_freshness || data.status || {};
      var classes = (data.retention && data.retention.classes) || {};
      var classText = Object.keys(classes).map(function (key) { return key + ': ' + classes[key]; }).join(' · ') || '—';
      return '<section class="panel"><h3>' + esc(t('Yedek politikası')) + '</h3>' + kv([
        [t('Zamanlama'), (schedule.daily_at || '—') + ' (' + (schedule.timezone || '—') + ')'],
        [t('Sonraki çalışma'), data.next_run ? date(data.next_run) : '—'],
        [t('Son başarılı'), fresh.last_success_at ? date(fresh.last_success_at) : t('Kayıt yok')],
        [t('Tazelik'), fresh.stale ? t('Eski ({n} saat eşiği)', { n: fresh.stale_hours || 26 }) : t('Güncel')],
        [t('Saklama sınıfları'), classText],
        [t('Boş disk'), data.disk_free_bytes ? Math.round(data.disk_free_bytes / 1073741824) + ' GB' : '—']
      ]) + '<div class="row"><button type="button" class="quiet" data-go="backups">' + esc(t('Yedekleri aç')) + '</button></div></section>';
    }

    function security() {
      var server = state.server || {};
      var services = server.services || [];
      var down = services.filter(function (item) { return item.state !== 'active' &&
        !(item.state === 'inactive' && OPTIONAL_SERVICES.indexOf(item.name) >= 0); });
      var waf = state.waf || {};
      var policies = (state.twofa && state.twofa.policies) || {};
      return '<section class="panel"><h3>' + esc(t('Güvenlik duruşu')) + '</h3>' + kv([
        [t('Panel erişimi'), t('127.0.0.1:18080 (loopback) + aynı kaynak Nginx proxy')],
        [t('SSH'), t('Yalnızca yönetici ağı; panelden değiştirilemez')],
        [t('WAF modu'), waf.mode ? t(WAF_MODE[waf.mode] || waf.mode) : '—'],
        [t('WAF CRS'), waf.crs_version || '—'],
        [t('2FA politikası (yönetici)'), t(MODE_LABEL[policies.superadmin] || '—')],
        [t('Etkin olmayan servis'), String(down.length)]
      ]) + (down.length ? '<div class="notice warn"><strong>' + esc(t('Dikkat:')) + '</strong><p>' + esc(down.map(function (item) {
        return t(SERVICE_LABELS[item.name] || item.name) + ' (' + stateLabel(item.state) + ')';
      }).join(', ')) + '</p></div>' : '') +
        '<div class="row"><button type="button" class="quiet" data-go="waf">WAF</button>' +
        '<button type="button" class="quiet" data-go="health">' + esc(t('Sağlık')) + '</button>' +
        '<button type="button" class="quiet" data-go="security">' + esc(t('Kendi 2FA\'nız')) + '</button>' +
        '<button type="button" class="quiet" data-go="reconcile">' + esc(t('Tutarlılık raporu')) + '</button></div></section>';
    }

    function loadDnsTemplate() {
      state.dnsError = '';
      return api('/admin/dns/template').then(function (data) {
        state.dnsTpl = data;
        state.dnsRows = (data.rows || []).map(function (row) {
          return { label: row.label, type: row.type, content: row.content,
            priority: row.priority, ttl: row.ttl, service: row.service, enabled: row.enabled };
        });
        state.dnsDirty = false;
      }).catch(function (error) {
        state.dnsError = (error && error.message) || t('DNS şablonu alınamadı.');
      }).then(function () { if (!state.destroyed) paint(); });
    }

    function dnsRowHtml(row, index) {
      var types = DNS_TYPES.map(function (type) {
        return '<option ' + (row.type === type ? 'selected' : '') + '>' + type + '</option>';
      }).join('');
      var services = Object.keys(DNS_SERVICE).map(function (key) {
        return '<option value="' + key + '" ' + (row.service === key ? 'selected' : '') + '>' +
          esc(t(DNS_SERVICE[key])) + '</option>';
      }).join('');
      var prio = row.type === 'MX' || row.type === 'SRV';
      return '<tr data-dns-row="' + index + '"' + (row.enabled ? '' : ' class="is-muted"') + '>' +
        '<td><input type="checkbox" data-dns-f="enabled" aria-label="' + esc(t('Etkin')) + '" ' + (row.enabled ? 'checked' : '') + '></td>' +
        '<td><input data-dns-f="label" value="' + esc(row.label) + '" maxlength="200" spellcheck="false" aria-label="' + esc(t('Ad')) + '"></td>' +
        '<td><select data-dns-f="type" aria-label="' + esc(t('Tür')) + '">' + types + '</select></td>' +
        '<td><input data-dns-f="content" value="' + esc(row.content) + '" maxlength="2048" spellcheck="false" aria-label="' + esc(t('Değer')) + '"></td>' +
        '<td><input data-dns-f="priority" type="number" min="0" max="65535" value="' + esc(prio ? (row.priority === null || row.priority === undefined ? 10 : row.priority) : '') + '" ' + (prio ? '' : 'disabled') + ' aria-label="' + esc(t('Öncelik')) + '"></td>' +
        '<td><input data-dns-f="ttl" type="number" min="60" max="604800" value="' + esc(row.ttl || 3600) + '" aria-label="' + esc(t('TTL')) + '"></td>' +
        '<td><select data-dns-f="service" aria-label="' + esc(t('Servis')) + '">' + services + '</select></td>' +
        '<td><button type="button" class="quiet" data-dns-del="' + index + '" aria-label="' + esc(t('Satırı sil')) + '">' + esc(t('Sil')) + '</button></td></tr>';
    }

    function dnsApplyHtml() {
      var report = state.dnsApply;
      if (!report) return '';
      var rows = (report.domains || []).map(function (item) {
        var sum = item.summary || {};
        var status = item.status === 'zone_missing' ? t('Bölge oluşturulacak')
          : item.status === 'failed' ? t('Hata: {ayrinti}', { ayrinti: item.detail || '' }) : t('Hazır');
        var detail = (item.changes || []).map(function (change) {
          return change.name + ' ' + change.type + ' (' + ({ create: t('eklenecek'),
            update: t('güncellenecek'), conflict: t('çakışma') }[change.action] || change.action) + ')';
        }).join(', ');
        return '<tr><td><strong>' + esc(item.hostname) + '</strong></td><td>' + esc(item.mail ? t('Açık') : t('Kapalı')) +
          '</td><td>' + esc(String(sum.create || 0)) + '</td><td>' + esc(String(sum.update || 0)) + '</td><td>' +
          esc(String(sum.conflict || 0)) + '</td><td>' + esc(status) + '</td><td><small>' + esc(detail || '—') +
          '</small></td></tr>';
      }).join('');
      return '<h4>' + esc(report.dry_run ? t('Önizleme') : t('Sonuç')) + '</h4>' +
        '<div class="tablewrap"><table><thead><tr><th>' + esc(t('Alan adı')) + '</th><th>' + esc(t('Mail')) + '</th><th>' + esc(t('Ekle')) + '</th><th>' + esc(t('Güncelle')) + '</th>' +
        '<th>' + esc(t('Çakışma')) + '</th><th>' + esc(t('Durum')) + '</th><th>' + esc(t('Ayrıntı')) + '</th></tr></thead><tbody>' +
        (rows || '<tr><td colspan="7">' + esc(t('Panel DNS kullanan alan adı yok.')) + '</td></tr>') + '</tbody></table></div>' +
        (report.dry_run ? '<div class="row"><label class="inline-field">' + esc(t('Onay')) + ' · <code>UYGULA</code>' +
          '<input data-dns-confirm maxlength="16" autocomplete="off" spellcheck="false" placeholder="UYGULA"></label>' +
          '<button type="button" class="primary" data-dns-apply-run>' + esc(t('Eksik kayıtları ekle')) + '</button></div>' +
          '<p class="footnote">' + esc(t('Çakışmalar atlanır; mevcut kayıtlar değişmez.')) + '</p>' : '');
    }

    function dnsTemplate() {
      if (state.dnsError) return '<section class="panel"><h3>' + esc(t('DNS şablonu')) + '</h3>' + note(state.dnsError) + '</section>';
      if (!state.dnsRows) return '<section class="panel"><h3>' + esc(t('DNS şablonu')) + '</h3>' + uiSkeleton(4, 4) + '</section>';
      var ip = (state.dnsTpl && state.dnsTpl.public_ip) || '—';
      return '<section class="panel"><h3>' + esc(t('Sunucu DNS şablonu')) + '</h3>' +
        '<p class="muted">' + esc(t('Yeni bir alan adı eklendiğinde panel DNS\'inde bölge bu şablondan oluşturulur.')) + ' ' +
        esc(t('{mail} satırları yalnızca alan adında mail açıksa yazılır.')).replace('{mail}', '<strong>' + esc(t('Mail')) + '</strong>') + ' ' + esc(t('Yer tutucular:')) + ' ' +
        '<code>&lt;domain&gt;</code> <code>&lt;ip&gt;</code> (' + esc(ip) + ') <code>&lt;mailhost&gt;</code> ' +
        '<code>&lt;selector&gt;</code> <code>&lt;dkim&gt;</code> <code>&lt;ipv6&gt;</code>. ' +
        esc(t('Ad {kod} alan adının kendisidir. NS ve SOA bölgeye aittir, şablonda yer almaz.')).replace('{kod}', '<code>@</code>') + '</p>' +
        '<div class="tablewrap"><table class="dns-tpl-table"><thead><tr><th>' + esc(t('Etkin')) + '</th><th>' + esc(t('Ad')) + '</th><th>' + esc(t('Tür')) + '</th><th>' + esc(t('Değer')) + '</th>' +
        '<th>' + esc(t('Öncelik')) + '</th><th>TTL</th><th>' + esc(t('Servis')) + '</th><th></th></tr></thead><tbody>' +
        state.dnsRows.map(dnsRowHtml).join('') + '</tbody></table></div>' +
        '<p class="form-error" role="alert" data-dns-error hidden></p>' +
        '<div class="row"><button type="button" class="quiet" data-dns-add>' + esc(t('Satır ekle')) + '</button>' +
        '<button type="button" class="primary" data-dns-save ' + (state.dnsDirty ? '' : 'disabled') + '>' + esc(t('Şablonu kaydet')) + '</button>' +
        '<button type="button" class="quiet" data-dns-reset>' + esc(t('Varsayılana dön')) + '</button></div></section>' +
        '<section class="panel"><h3>' + esc(t('Tüm alan adlarına uygula')) + '</h3>' +
        '<p class="muted">' + esc(t('Panel DNS\'ini kullanan bütün alan adlarında şablondaki eksik kayıtları ekler. Önce önizleme gösterilir; çakışan (farklı değerli) kayıtlara dokunulmaz.')) + '</p>' +
        '<div class="row"><button type="button" class="quiet" data-dns-apply-preview ' +
        (state.dnsDirty ? 'disabled title="' + esc(t('Önce şablonu kaydedin')) + '"' : '') + '>' + esc(t('Önizle')) + '</button></div>' +
        dnsApplyHtml() + '</section>';
    }

    function bindDns() {
      root.querySelectorAll('[data-dns-row]').forEach(function (tr) {
        var index = Number(tr.dataset.dnsRow);
        tr.querySelectorAll('[data-dns-f]').forEach(function (input) {
          var handler = function () {
            var row = state.dnsRows[index];
            var key = input.dataset.dnsF;
            if (key === 'enabled') row.enabled = input.checked;
            else if (key === 'priority' || key === 'ttl') row[key] = input.value === '' ? null : Number(input.value);
            else row[key] = input.value;
            state.dnsDirty = true;
            state.dnsApply = null;
            var save = root.querySelector('[data-dns-save]');
            if (save) save.disabled = false;
            if (key === 'type' || key === 'enabled') paint();
          };
          input.addEventListener(input.tagName === 'SELECT' || input.type === 'checkbox' ? 'change' : 'input', handler);
        });
      });
      root.querySelectorAll('[data-dns-del]').forEach(function (button) {
        button.onclick = function () {
          state.dnsRows.splice(Number(button.dataset.dnsDel), 1);
          state.dnsDirty = true; state.dnsApply = null; paint();
        };
      });
      var add = root.querySelector('[data-dns-add]');
      if (add) add.onclick = function () {
        state.dnsRows.push({ label: '', type: 'A', content: '<ip>', priority: null, ttl: 3600,
          service: 'web', enabled: true });
        state.dnsDirty = true; state.dnsApply = null; paint();
        var inputs = root.querySelectorAll('[data-dns-f="label"]');
        if (inputs.length) inputs[inputs.length - 1].focus();
      };
      var showError = function (message) {
        var box = root.querySelector('[data-dns-error]');
        if (box) { box.textContent = message; box.hidden = !message; }
      };
      var save = root.querySelector('[data-dns-save]');
      if (save) save.onclick = function () {
        save.disabled = true;
        showError('');
        api('/admin/dns/template', 'PUT', { rows: state.dnsRows }).then(function (data) {
          tell(t('DNS şablonu kaydedildi.'));
          state.dnsTpl = data; state.dnsRows = null;
          return loadDnsTemplate();
        }).catch(function (error) {
          showError((error && error.message) || t('Şablon kaydedilemedi.'));
          save.disabled = false;
        });
      };
      var reset = root.querySelector('[data-dns-reset]');
      if (reset) reset.onclick = async function () {
        if (!await ask({ body: t('Şablon varsayılan kayıtlara dönsün mü? Alan adlarındaki kayıtlar değişmez.'), confirmLabel: t('Varsayılana döndür'), danger: true })) return;
        api('/admin/dns/template/reset', 'POST', {}).then(function () {
          tell(t('Şablon varsayılana döndü.'));
          state.dnsRows = null; state.dnsApply = null;
          return loadDnsTemplate();
        }).catch(function (error) { tell((error && error.message) || t('Sıfırlanamadı.'), true); });
      };
      var preview = root.querySelector('[data-dns-apply-preview]');
      if (preview) preview.onclick = function () {
        api('/admin/dns/template/apply', 'POST', { dry_run: true }).then(function (data) {
          state.dnsApply = data; paint();
        }).catch(function (error) { tell((error && error.message) || t('Önizleme alınamadı.'), true); });
      };
      var run = root.querySelector('[data-dns-apply-run]');
      if (run) run.onclick = function () {
        var confirmInput = root.querySelector('[data-dns-confirm]');
        api('/admin/dns/template/apply', 'POST', { dry_run: false,
          confirm: confirmInput ? confirmInput.value.trim() : '' }).then(function (data) {
          state.dnsApply = data; tell(t('Şablon alan adlarına uygulandı.')); paint();
        }).catch(function (error) { tell((error && error.message) || t('Uygulanamadı.'), true); });
      };
    }

    function body() {
      if (state.loading && !state.server) return '<section class="panel">' + uiSkeleton(5, 3) + '</section>';
      switch (state.section) {
        case 'dns': return dnsTemplate();
        case 'identity': return identity();
        case 'audit': return audit();
        case 'token': return token();
        case 'notifications': return notifications();
        case 'cloudflare': return cloudflare();
        case 'backup': return backup();
        case 'security': return security();
        default: return general();
      }
    }

    function paint() {
      if (!root) return;
      root.innerHTML = uiPageHead(t('ARAÇLAR VE AYARLAR'), t('Araçlar ve Ayarlar'),
        t('Panel geneli salt okunur durum, kimlik politikası, bildirimler ve yedek özeti.'),
        '<button type="button" class="quiet" data-set-reload>' + icon('refresh') + ' ' + esc(t('Yenile')) + '</button>') +
        (state.error ? '<div class="notice"><strong>' + esc(t('Ayarlar alınamadı.')) + '</strong><p>' + esc(state.error) + '</p></div>' : '') +
        '<section class="panel settings-panel" data-section="' + state.section + '">' + tabs() +
        (state.section === 'brand' ? '' : '<div class="tab-panel" role="tabpanel">' + body() + '</div>') + '</section>';
      bind();
      if (state.section === 'dns') bindDns();
      uiPaintBars();
    }

    function bind() {
      if (!root) return;
      var reload = root.querySelector('[data-set-reload]');
      if (reload) reload.onclick = function () { load(); };
      root.querySelectorAll('[data-set-tab]').forEach(function (button) {
        button.onclick = function () {
          state.section = button.dataset.setTab;
          paint();
          if (state.section === 'dns' && !state.dnsRows && !state.dnsError) loadDnsTemplate();
        };
      });
      bindAccess();
      root.querySelectorAll('[data-pol-role]').forEach(function (select) {
        select.onchange = function () {
          if (state.busy) return;
          state.busy = true;
          select.disabled = true;
          api('/admin/2fa/policy', 'PUT', { role: select.dataset.polRole, mode: select.value })
            .then(function (data) {
              if (state.twofa) state.twofa.policies = data.policies || state.twofa.policies;
              tell(t('2FA politikası güncellendi.'));
            })
            .catch(function (error) { tell((error && error.message) || t('Politika güncellenemedi.'), true); })
            .then(function () { state.busy = false; select.disabled = false; });
        };
      });
      root.querySelectorAll('[data-set-twofa-reset]').forEach(function (button) {
        button.onclick = async function () {
          if (!await ask({ body: t('Bu kullanıcının 2FA kaydı ve oturumları sıfırlansın mı?'), confirmLabel: t('Sıfırla'), danger: true })) return;
          button.disabled = true;
          api('/admin/users/' + encodeURIComponent(button.dataset.setTwofaReset) + '/2fa/reset', 'POST', {})
            .then(function () { tell(t('2FA sıfırlandı.')); return load(true); })
            .catch(function (error) { tell((error && error.message) || t('Sıfırlama başarısız.'), true); button.disabled = false; });
        };
      });
      var save = root.querySelector('[data-set-save-prefs]');
      if (save) save.onclick = function () {
        var form = root.querySelector('#set-prefs');
        if (!form) return;
        var body = {
          critical: form.querySelector('[name="critical"]').checked,
          warning_digest: form.querySelector('[name="warning_digest"]').checked,
          backup: form.querySelector('[name="backup"]').checked,
          waf: form.querySelector('[name="waf"]').checked,
          digest_interval_minutes: Number(form.querySelector('[name="digest_interval_minutes"]').value || 60),
          notify_to: form.querySelector('[name="notify_to"]').value.trim()
        };
        save.disabled = true;
        api('/admin/mail/preferences', 'PUT', body)
          .then(function () { tell(t('Bildirim tercihleri kaydedildi.')); return load(true); })
          .catch(function (error) { tell((error && error.message) || t('Tercihler kaydedilemedi.'), true); save.disabled = false; });
      };
    }

    return {
      render: function (element) {
        root = element;
        paint();
        load(true);
        if (state.section === 'dns') loadDnsTemplate();
        return { destroy: function () { state.destroyed = true; }, reload: function () { return load(true); } };
      }
    };
  }

  var page = {
    key: 'settings',
    label: N_('Araçlar ve Ayarlar'),
    render: function (element, ctx) { return createView(ctx || {}).render(element); }
  };

  if (typeof window !== 'undefined') {
    if (window.KatmanPages && typeof window.KatmanPages.register === 'function') {
      ['settings', 'api-token', 'notifications', 'cloudflare'].forEach(function (key) {
        window.KatmanPages.register(key, {
          key: key, label: N_('Araçlar ve Ayarlar'),
          render: function (element, ctx) {
            return createView({ key: ctx && ctx.key ? ctx.key : key, me: ctx && ctx.me }).render(element);
          }
        });
      });
    } else {
      window.KatmanViews = window.KatmanViews || {};
      window.KatmanViews.settings = page;
    }
  }
}());
