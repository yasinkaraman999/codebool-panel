/* Codebool · E-posta Bildirimleri (Sunucu Yönetimi, yalnız superadmin).
 *
 * Sekmeler: SMTP (sunucu, gönderen, parola, ana anahtar, test), Müşteri
 * e-postaları, Operatör e-postaları, Telegram (bot anahtarı, sohbet kimliği,
 * olay seçimi, test mesajı, gönderim kaydı), Gönderim kaydı (kuyruk + yeniden dene).
 * Telegram bot anahtarı da yalnız yazılır: API yalnız token_set + son 4 karakter döndürür.
 * Veri: /admin/notifications* (notifications_api.py) ve /admin/mail/outbox.
 * Parola alanı yalnız yazılır; API yalnız password_set döndürür, parola hiçbir
 * zaman forma geri doldurulmaz. Dinamik her değer esc() ile yazılır; satır içi
 * stil ve olay özniteliği yok (CSP).
 */
(function () {
  'use strict';

  var TABS = [['smtp', N_('SMTP')], ['customer', N_('Müşteri e-postaları')], ['operator', N_('Operatör e-postaları')], ['telegram', N_('Telegram')], ['log', N_('Gönderim kaydı')]];
  var TG_STATUS = {
    pending: [N_('Bekliyor'), 'warn'], sending: [N_('Gönderiliyor'), 'warn'], sent: [N_('Gönderildi'), 'ok'],
    failed: [N_('Başarısız'), 'bad'], cancelled: [N_('İptal edildi'), ''], collapsed: [N_('Özette birleşti'), '']
  };
  var MODES = [['starttls', N_('STARTTLS (587)')], ['ssl', N_('SSL/TLS (465)')], ['plain', N_('Şifresiz (yalnız yerel röle)')]];
  var STATUS = {
    pending: [N_('Bekliyor'), 'warn'], sending: [N_('Gönderiliyor'), 'warn'], sent: [N_('Gönderildi'), 'ok'],
    failed: [N_('Başarısız'), 'bad'], suppressed: [N_('Engellendi'), 'warn'], cancelled: [N_('İptal edildi'), '']
  };
  var FILTERS = [['all', N_('Tümü')], ['pending', N_('Bekleyen')], ['sent', N_('Gönderilen')], ['failed', N_('Başarısız')], ['cancelled', N_('İptal')]];

  function options(list, selected) {
    return list.map(function (o) {
      return '<option value="' + esc(o[0]) + '"' + (String(o[0]) === String(selected) ? ' selected' : '') + '>' + esc(o[1]) + '</option>';
    }).join('');
  }
  function labelled(list) { return list.map(function (o) { return [o[0], t(o[1])]; }); }
  function input(name, value, extra) {
    return '<input name="' + esc(name) + '" value="' + esc(value === null || value === undefined ? '' : value) + '"' + (extra || '') + '>';
  }
  function checkbox(name, checked, label) {
    return '<label class="check-field"><input type="checkbox" name="' + esc(name) + '"' + (checked ? ' checked' : '') + '> ' + esc(label) + '</label>';
  }
  function showError(form, message) {
    var node = form && form.querySelector('.form-error');
    if (node) { node.textContent = message; node.hidden = !message; } else if (message) { tell(message, true); }
  }

  function createView() {
    var state = { tab: 'smtp', data: null, error: '', outbox: null, outboxError: '', filter: 'all', preview: null, tg: null, tgError: '', destroyed: false };
    var root = null;

    function load() {
      return api('/admin/notifications').then(function (d) { state.data = d; state.error = ''; })
        .catch(function (e) { state.error = e.message; }).then(paint);
    }
    function loadOutbox() {
      return api('/admin/mail/outbox?limit=100&status=' + encodeURIComponent(state.filter))
        .then(function (d) { state.outbox = d.outbox || []; state.outboxError = ''; })
        .catch(function (e) { state.outboxError = e.message; }).then(paint);
    }

    function loadTelegram() {
      return api('/admin/notifications/telegram').then(function (d) { state.tg = d; state.tgError = ''; })
        .catch(function (e) { state.tgError = e.message; }).then(paint);
    }

    function typeLabel(key) {
      var list = (state.data && state.data.types) || [];
      for (var i = 0; i < list.length; i += 1) if (list[i].key === key) return list[i].label;
      return key || '—';
    }

    /* ------------------------------------------------------------ SMTP */
    function smtpHtml() {
      var s = state.data.smtp;
      var master;
      if (s.enabled) master = '<div class="notice ok"><strong>' + esc(t('Gönderim açık.')) + '</strong><p>' + esc(t('Seçili bildirimler kuyruğa alınıp 30 saniyede bir gönderilir.')) + '</p></div>';
      else if (s.username && !s.password_set) master = '<div class="notice warn"><strong>' + esc(t('Gönderim kapalı · parola girilmedi.')) + '</strong><p>' + esc(t('Google Workspace için hesabın uygulama şifresini (App Password) aşağıdaki "SMTP parolası" alanına girip kaydedin, "Test e-postası gönder" ile doğrulayın, ardından gönderimi açın. Parola kaydedilmeden gönderim açılamaz.')) + '</p></div>';
      else master = '<div class="notice"><strong>' + esc(t('Gönderim kapalı.')) + '</strong><p>' + esc(t('Kapalıyken hiçbir bildirim kuyruğa alınmaz. Test e-postası kapalıyken de gönderilebilir.')) + '</p></div>';
      var last = s.last_test_at ? '<p class="muted">' + esc(t('Son test: {tarih}', { tarih: date(s.last_test_at) })) + ' · ' + esc(s.last_error ? t('hata: {hata}', { hata: s.last_error }) : t('başarılı')) + '</p>' : '';
      return master +
        '<section class="panel"><h3>' + esc(t('SMTP sunucusu')) + '</h3><form id="nt-smtp"><div class="wizard-grid">' +
        uiField(t('SMTP sunucusu'), input('host', s.host, ' maxlength="253" placeholder="smtp.gmail.com" autocomplete="off"')) +
        uiField(t('Bağlantı noktası'), input('port', s.port, ' type="number" min="1" max="65535"')) +
        uiField(t('Güvenlik'), '<select name="mode">' + options(labelled(MODES), s.mode) + '</select>') +
        uiField(t('Kullanıcı adı'), input('username', s.username, ' maxlength="254" autocomplete="off"'), t('Google Workspace: tam e-posta adresi.')) +
        uiField(t('Gönderen adı'), input('from_name', s.from_name, ' maxlength="120"')) +
        uiField(t('Gönderen adresi'), input('from_addr', s.from_addr, ' type="email" maxlength="254"'), t('Google, kimliği doğrulanan hesap veya onaylı takma ad dışındaki gönderen adresini değiştirir.')) +
        uiField(t('Yanıt adresi (Reply-To)'), input('reply_to', s.reply_to, ' type="email" maxlength="254" placeholder="' + esc(t('isteğe bağlı')) + '"')) +
        '</div>' + checkbox('tls_verify', s.tls_verify, t('TLS sertifikasını doğrula')) +
        checkbox('enabled', s.enabled, t('Gönderim açık (ana anahtar)')) +
        '<p class="form-error" role="alert" hidden></p><div class="row-actions"><button type="submit" class="primary">' + esc(t('Kaydet')) + '</button></div></form></section>' +
        '<section class="panel"><h3>' + esc(t('SMTP parolası')) + '</h3><p class="muted">' + esc(t('Parola veritabanına yazılmaz; sunucuda yalnız yönetici servisinin okuyabildiği dosyada (0600) saklanır ve hiçbir ekranda geri gösterilmez.')) + '</p>' +
        '<p>' + esc(t('Durum:')) + ' ' + (s.password_set ? uiPill(t('Parola kayıtlı'), 'ok') : uiPill(t('Parola yok'), 'warn')) + '</p>' +
        '<form id="nt-password" autocomplete="off"><div class="wizard-grid">' +
        uiField(s.password_set ? t('Yeni parola (değiştirmek için)') : t('Parola'), '<input type="password" name="password" maxlength="512" autocomplete="new-password" required>', t('Gmail/Google Workspace: 16 karakterlik uygulama şifresi (boşluksuz).')) +
        '</div><p class="form-error" role="alert" hidden></p><div class="row-actions"><button type="submit" class="primary">' + esc(t('Parolayı kaydet')) + '</button>' +
        (s.password_set ? '<button type="button" class="quiet" data-nt-clear>' + esc(t('Parolayı sil')) + '</button>' : '') + '</div></form></section>' +
        '<section class="panel"><h3>' + esc(t('Test e-postası')) + '</h3><p class="muted">' + esc(t('Kuyruğa girmeden hemen gönderilir; boş bırakılırsa operatör alıcılarına gider.')) + '</p>' +
        '<form id="nt-test"><div class="wizard-grid">' + uiField(t('Alıcı'), '<input type="email" name="to" maxlength="254" placeholder="' + esc(state.data.settings.operator_recipients || '') + '">') +
        '</div><p class="form-error" role="alert" hidden></p><div class="row-actions"><button type="submit" class="primary">' + esc(t('Test e-postası gönder')) + '</button></div></form>' + last + '</section>';
    }

    function bindSmtp() {
      var form = root.querySelector('#nt-smtp');
      if (form) form.onsubmit = function (e) {
        e.preventDefault();
        var f = form.elements;
        var port = Number(f.port.value);
        if (!Number.isInteger(port) || port < 1 || port > 65535) { showError(form, t('Bağlantı noktası 1-65535 arasında olmalı.')); return; }
        var body = {
          host: f.host.value.trim(), port: port, mode: f.mode.value, username: f.username.value.trim(),
          from_name: f.from_name.value.trim(), from_addr: f.from_addr.value.trim(), reply_to: f.reply_to.value.trim(),
          tls_verify: f.tls_verify.checked, enabled: f.enabled.checked
        };
        showError(form, '');
        api('/admin/notifications/smtp', 'PUT', body).then(function (d) {
          state.data = d; tell(body.enabled ? t('Kaydedildi; gönderim açık.') : t('SMTP ayarları kaydedildi.')); paint();
        }).catch(function (x) { showError(form, x.message); });
      };
      var pw = root.querySelector('#nt-password');
      if (pw) pw.onsubmit = function (e) {
        e.preventDefault();
        var field = pw.elements.password;
        var value = field.value;
        if (!value) { showError(pw, t('Parola girin.')); return; }
        showError(pw, '');
        api('/admin/notifications/password', 'PUT', { password: value }).then(function () {
          field.value = ''; tell(t('SMTP parolası kaydedildi.')); load();
        }).catch(function (x) { field.value = ''; showError(pw, x.message); });
        value = '';
      };
      var clear = root.querySelector('[data-nt-clear]');
      if (clear) clear.onclick = function () {
        clear.disabled = true;
        api('/admin/notifications/password', 'DELETE').then(function () { tell(t('Parola silindi; gönderim kapatıldı.')); load(); })
          .catch(function (x) { tell(x.message, true); clear.disabled = false; });
      };
      var test = root.querySelector('#nt-test');
      if (test) test.onsubmit = function (e) {
        e.preventDefault();
        var button = test.querySelector('button[type="submit"]');
        var to = test.elements.to.value.trim();
        button.disabled = true; showError(test, '');
        api('/admin/notifications/test', 'POST', to ? { to: to } : {}).then(function (r) {
          tell(t('Test e-postası gönderildi: {liste}', { liste: (r.to || []).join(', ') })); load();
        }).catch(function (x) { showError(test, x.message); button.disabled = false; load(); });
      };
    }

    /* ----------------------------------------------------- type lists */
    function typesHtml(audience) {
      var d = state.data, st = d.settings;
      var rows = d.types.filter(function (item) { return item.audience === audience; }).map(function (item) {
        return '<tr><td><label class="check-field"><input type="checkbox" name="type:' + esc(item.key) + '"' + (item.enabled ? ' checked' : '') + '> <strong>' + esc(item.label) + '</strong></label>' +
          '<small class="muted">' + esc(item.description) + (item['default'] ? '' : ' · ' + esc(t('varsayılan kapalı'))) + '</small></td>' +
          '<td class="row-actions"><button type="button" class="quiet" data-nt-preview="' + esc(item.key) + '">' + esc(t('Önizle')) + '</button></td></tr>';
      }).join('');
      var extra;
      if (audience === 'customer') {
        extra = '<div class="wizard-grid">' +
          uiField(t('Vade hatırlatması (gün önce)'), input('due_reminder_days', st.due_reminder_days, ' type="number" min="1" max="30"')) +
          uiField(t('Kota uyarı eşiği (%)'), input('quota_threshold_pct', st.quota_threshold_pct, ' type="number" min="50" max="100"')) +
          uiField(t('Panel adresi (bağlantılarda)'), input('panel_url', st.panel_url, ' maxlength="300" placeholder="' + esc(st.panel_url_effective || 'https://panel.alanadi.com') + '"'), t('Boşsa panelin kendi adresi kullanılır: {adres}', { adres: st.panel_url_effective || t('tanımsız') })) +
          '</div><p class="muted">' + esc(t('Müşteri e-postaları hesabın e-posta adresine gider; e-postası olmayan müşteriye gönderilmez. Gecikme uyarısı ve askıya alma günleri Ödemeler › Ayarlar’dan gelir.')) + '</p>';
      } else {
        extra = '<div class="wizard-grid">' +
          uiField(t('Operatör alıcıları'), input('operator_recipients', st.operator_recipients, ' maxlength="2600" placeholder="' + esc(t('ornek@alanadi.com, ikinci@alanadi.com')) + '"'), t('En çok 10 adres, virgülle ayırın.')) +
          uiField(t('Günlük özet saati'), input('digest_time', st.digest_time, ' type="time"'), t('Türkiye saati.')) + '</div>';
      }
      var off = d.smtp.enabled ? '' : '<div class="notice warn"><p>' + esc(t('Ana anahtar kapalı: açık türler de gönderilmez (SMTP sekmesi).')) + '</p></div>';
      return off + '<section class="panel"><form id="nt-types" data-audience="' + esc(audience) + '">' +
        '<div class="tablewrap"><table><thead><tr><th>' + esc(t('E-posta türü')) + '</th><th></th></tr></thead><tbody>' + rows + '</tbody></table></div>' +
        extra + '<p class="form-error" role="alert" hidden></p><div class="row-actions"><button type="submit" class="primary">' + esc(t('Kaydet')) + '</button></div></form></section>' +
        previewHtml();
    }

    function previewHtml() {
      var p = state.preview;
      if (!p) return '';
      return '<section class="panel"><div class="row"><h3>' + esc(t('Önizleme · {ad}', { ad: typeLabel(p.type) })) + '</h3><button type="button" class="quiet" data-nt-preview-close>' + esc(t('Kapat')) + '</button></div>' +
        '<p><strong>' + esc(t('Konu:')) + '</strong> ' + esc(p.subject) + '</p><pre class="nt-preview">' + esc(p.text) + '</pre>' +
        '<p><a class="quiet" href="/admin/notifications/preview/' + encodeURIComponent(p.type) + '.html" target="_blank" rel="noopener">' + esc(t('HTML sürümünü yeni sekmede aç')) + '</a> <small class="muted">' + esc(t('(panel güvenlik politikası nedeniyle e-postadaki renkler orada gösterilmez)')) + '</small></p></section>';
    }

    function bindTypes() {
      var form = root.querySelector('#nt-types');
      if (form) form.onsubmit = function (e) {
        e.preventDefault();
        var f = form.elements, body = { types: {} };
        Array.prototype.forEach.call(form.querySelectorAll('input[type="checkbox"]'), function (box) {
          if (box.name.indexOf('type:') === 0) body.types[box.name.slice(5)] = box.checked;
        });
        if (form.dataset.audience === 'customer') {
          body.due_reminder_days = Number(f.due_reminder_days.value);
          body.quota_threshold_pct = Number(f.quota_threshold_pct.value);
          body.panel_url = f.panel_url.value.trim();
        } else {
          body.operator_recipients = f.operator_recipients.value.trim();
          body.digest_time = f.digest_time.value;
        }
        showError(form, '');
        api('/admin/notifications/types', 'PUT', body).then(function (d) { state.data = d; tell(t('Bildirim tercihleri kaydedildi.')); paint(); })
          .catch(function (x) { showError(form, x.message); });
      };
      root.querySelectorAll('[data-nt-preview]').forEach(function (b) {
        b.onclick = function () {
          api('/admin/notifications/preview/' + encodeURIComponent(b.dataset.ntPreview)).then(function (p) { state.preview = p; paint(); })
            .catch(function (x) { tell(x.message, true); });
        };
      });
      var close = root.querySelector('[data-nt-preview-close]');
      if (close) close.onclick = function () { state.preview = null; paint(); };
    }

    /* -------------------------------------------------------- telegram */
    function telegramHtml() {
      if (state.tgError) return '<div class="notice danger"><strong>' + esc(t('Telegram ayarları alınamadı.')) + '</strong><p>' + esc(state.tgError) + '</p></div>';
      var tg = state.tg;
      if (!tg) return '<p class="empty">' + esc(t('Yükleniyor…')) + '</p>';
      var master;
      if (tg.enabled) master = '<div class="notice ok"><strong>' + esc(t('Telegram açık.')) + '</strong><p>' + esc(t('Seçili operatör olayları e-postaya ek olarak Telegram’a da gönderilir (dakikada en çok {n} mesaj; fazlası tek özet mesajında birleşir).', { n: tg.rate_per_minute })) + '</p></div>';
      else if (!tg.token_set) master = '<div class="notice warn"><strong>' + esc(t('Telegram kapalı · bot anahtarı yok.')) + '</strong><p>' + esc(t('BotFather ile bir bot oluşturun, anahtarı aşağıya kaydedin, botu gruba/kanala ekleyip sohbet kimliğini girin, "Test mesajı gönder" ile doğrulayın, sonra açın.')) + '</p></div>';
      else master = '<div class="notice"><strong>' + esc(t('Telegram kapalı.')) + '</strong><p>' + esc(t('Kapalıyken hiçbir mesaj gönderilmez. Test mesajı kapalıyken de gönderilebilir.')) + '</p></div>';
      var events = tg.events.map(function (ev) {
        return '<tr><td><label class="check-field"><input type="checkbox" name="event:' + esc(ev.key) + '"' + (ev.enabled ? ' checked' : '') + '> <strong>' + esc(ev.label) + '</strong></label>' +
          '<small class="muted">' + esc(ev.description) + (ev['default'] ? '' : ' · ' + esc(t('varsayılan kapalı'))) + '</small></td></tr>';
      }).join('');
      var last = tg.last_test_at ? '<p class="muted">' + esc(t('Son test: {tarih}', { tarih: date(tg.last_test_at) })) + ' · ' + esc(tg.last_error ? t('hata: {hata}', { hata: tg.last_error }) : t('başarılı')) + '</p>' : '';
      var rows = (tg.log || []).map(function (r) {
        var st = TG_STATUS[r.status] || [r.status, ''];
        return '<tr><td>' + esc(date(r.created_at)) + '</td><td>' + esc(r.title || '—') + '</td><td>' + uiPill(t(st[0]), st[1]) + '</td><td>' + esc(r.attempts) + '</td><td><small>' + esc(r.last_error || '—') + '</small></td></tr>';
      }).join('');
      var log = rows ? '<div class="tablewrap"><table><thead><tr><th>' + esc(t('Zaman')) + '</th><th>' + esc(t('Mesaj')) + '</th><th>' + esc(t('Durum')) + '</th><th>' + esc(t('Deneme')) + '</th><th>' + esc(t('Hata')) + '</th></tr></thead><tbody>' + rows + '</tbody></table></div>'
        : uiEmpty(t('Kayıt yok'), t('Henüz Telegram mesajı gönderilmedi.'), '');
      return master +
        '<section class="panel"><h3>' + esc(t('Bot anahtarı (token)')) + '</h3><p class="muted">' + esc(t('Anahtar veritabanına yazılmaz; sunucuda yalnız yönetici servisinin okuyabildiği dosyada (0600) saklanır ve hiçbir ekranda geri gösterilmez.')) + '</p>' +
        '<p>' + esc(t('Durum:')) + ' ' + (tg.token_set ? uiPill(t('Kayıtlı {ipucu}', { ipucu: tg.token_hint || '' }), 'ok') : uiPill(t('Anahtar yok'), 'warn')) + (tg.token_code ? ' ' + uiPill(t('Dosya hatası: {kod}', { kod: tg.token_code }), 'bad') : '') + '</p>' +
        '<form id="tg-token" autocomplete="off"><div class="wizard-grid">' +
        uiField(tg.token_set ? t('Yeni anahtar (değiştirmek için)') : t('Bot anahtarı'), '<input type="password" name="token" maxlength="128" autocomplete="new-password" required>', t('BotFather’ın verdiği biçim: 123456789:AA… ')) +
        '</div><p class="form-error" role="alert" hidden></p><div class="row-actions"><button type="submit" class="primary">' + esc(t('Anahtarı kaydet')) + '</button>' +
        (tg.token_set ? '<button type="button" class="quiet" data-tg-clear>' + esc(t('Anahtarı sil')) + '</button>' : '') + '</div></form></section>' +
        '<section class="panel"><h3>' + esc(t('Sohbet ve olaylar')) + '</h3><form id="tg-settings"><div class="wizard-grid">' +
        uiField(t('Sohbet kimliği (chat id)'), input('chat_id', tg.chat_id, ' maxlength="40" placeholder="-1001234567890 veya @kanaladi" autocomplete="off"'), t('Grup/kanal kimliği (sayı) ya da @kanaladi. Bot o sohbete eklenmiş olmalı.')) +
        '</div><div class="tablewrap"><table><thead><tr><th>' + esc(t('Telegram’a gidecek olaylar')) + '</th></tr></thead><tbody>' + events + '</tbody></table></div>' +
        checkbox('enabled', tg.enabled, t('Telegram gönderimi açık')) +
        '<p class="form-error" role="alert" hidden></p><div class="row-actions"><button type="submit" class="primary">' + esc(t('Kaydet')) + '</button>' +
        '<button type="button" class="quiet" data-tg-test>' + esc(t('Test mesajı gönder')) + '</button></div></form>' + last + '</section>' +
        '<section class="panel"><div class="row"><h3>' + esc(t('Telegram gönderim kaydı')) + '</h3><button type="button" class="quiet" data-tg-reload>' + esc(t('Yenile')) + '</button></div>' + log + '</section>';
    }

    function bindTelegram() {
      var tokenForm = root.querySelector('#tg-token');
      if (tokenForm) tokenForm.onsubmit = function (e) {
        e.preventDefault();
        var field = tokenForm.elements.token;
        var value = field.value.trim();
        if (!/^[0-9]{5,12}:[A-Za-z0-9_-]{30,64}$/.test(value)) { field.value = ''; showError(tokenForm, t('Bot anahtarı biçimi geçersiz (123456789:AA… biçiminde olmalı).')); return; }
        showError(tokenForm, '');
        api('/admin/notifications/telegram/token', 'PUT', { token: value }).then(function () {
          field.value = ''; tell(t('Bot anahtarı kaydedildi.')); loadTelegram();
        }).catch(function (x) { field.value = ''; showError(tokenForm, x.message); });
        value = '';
      };
      var clear = root.querySelector('[data-tg-clear]');
      if (clear) clear.onclick = function () {
        clear.disabled = true;
        api('/admin/notifications/telegram/token', 'DELETE').then(function () { tell(t('Bot anahtarı silindi; Telegram kapatıldı.')); loadTelegram(); })
          .catch(function (x) { tell(x.message, true); clear.disabled = false; });
      };
      var form = root.querySelector('#tg-settings');
      if (form) form.onsubmit = function (e) {
        e.preventDefault();
        var body = { enabled: form.elements.enabled.checked, chat_id: form.elements.chat_id.value.trim(), events: {} };
        Array.prototype.forEach.call(form.querySelectorAll('input[type="checkbox"]'), function (box) {
          if (box.name.indexOf('event:') === 0) body.events[box.name.slice(6)] = box.checked;
        });
        if (body.chat_id && !/^(-?[0-9]{1,20}|@[A-Za-z][A-Za-z0-9_]{4,31})$/.test(body.chat_id)) { showError(form, t('Sohbet kimliği sayı (ör. -1001234567890) veya @kanaladi olmalı.')); return; }
        showError(form, '');
        api('/admin/notifications/telegram', 'PUT', body).then(function (d) {
          state.tg = d; tell(body.enabled ? t('Kaydedildi; Telegram açık.') : t('Telegram ayarları kaydedildi.')); paint();
        }).catch(function (x) { showError(form, x.message); });
      };
      var test = root.querySelector('[data-tg-test]');
      if (test) test.onclick = function () {
        test.disabled = true;
        api('/admin/notifications/telegram/test', 'POST').then(function () { tell(t('Telegram test mesajı gönderildi.')); loadTelegram(); })
          .catch(function (x) { tell(x.message, true); test.disabled = false; loadTelegram(); });
      };
      var reload = root.querySelector('[data-tg-reload]');
      if (reload) reload.onclick = function () { loadTelegram(); };
    }

    /* ------------------------------------------------------------- log */
    function logHtml() {
      var filters = '<div class="row-actions">' + FILTERS.map(function (f) {
        return '<button type="button" class="' + (state.filter === f[0] ? 'primary' : 'quiet') + '" data-nt-filter="' + esc(f[0]) + '">' + esc(t(f[1])) + '</button>';
      }).join('') + '<button type="button" class="quiet" data-nt-reload>' + esc(t('Yenile')) + '</button></div>';
      if (state.outboxError) return filters + '<div class="notice danger"><strong>' + esc(t('Kayıt alınamadı.')) + '</strong><p>' + esc(state.outboxError) + '</p></div>';
      if (!state.outbox) return filters + '<p class="empty">' + esc(t('Yükleniyor…')) + '</p>';
      if (!state.outbox.length) return filters + uiEmpty(t('Kayıt yok'), t('Bu filtrede gönderim kaydı bulunmuyor.'), '');
      var rows = state.outbox.map(function (r) {
        var s = STATUS[r.status] || [r.status, ''];
        var retry = (r.status === 'failed' || r.status === 'suppressed') ? '<button type="button" class="quiet" data-nt-retry="' + esc(r.id) + '">' + esc(t('Yeniden dene')) + '</button>' : '';
        return '<tr><td>' + esc(date(r.created_at)) + '</td><td>' + esc(typeLabel(r.type) === r.type || !r.type ? (r.template || '—') : typeLabel(r.type)) + '</td><td>' + esc(r.to) + '</td><td>' + esc(r.subject) + '</td><td>' +
          uiPill(t(s[0]), s[1]) + '</td><td>' + esc(r.attempts) + '</td><td><small>' + esc(r.last_error || '—') + '</small></td><td class="row-actions">' + retry + '</td></tr>';
      }).join('');
      return filters + '<div class="tablewrap"><table><thead><tr><th>' + esc(t('Zaman')) + '</th><th>' + esc(t('Tür')) + '</th><th>' + esc(t('Alıcı')) + '</th><th>' + esc(t('Konu')) + '</th><th>' + esc(t('Durum')) + '</th><th>' + esc(t('Deneme')) + '</th><th>' + esc(t('Hata')) + '</th><th></th></tr></thead><tbody>' + rows + '</tbody></table></div>';
    }

    function bindLog() {
      root.querySelectorAll('[data-nt-filter]').forEach(function (b) {
        b.onclick = function () { state.filter = b.dataset.ntFilter; state.outbox = null; paint(); loadOutbox(); };
      });
      var reload = root.querySelector('[data-nt-reload]');
      if (reload) reload.onclick = function () { loadOutbox(); };
      root.querySelectorAll('[data-nt-retry]').forEach(function (b) {
        b.onclick = function () {
          b.disabled = true;
          api('/admin/mail/outbox/' + encodeURIComponent(b.dataset.ntRetry) + '/retry', 'POST').then(function () { tell(t('İleti yeniden kuyruğa alındı.')); loadOutbox(); })
            .catch(function (x) { tell(x.message, true); b.disabled = false; });
        };
      });
    }

    /* ----------------------------------------------------------- paint */
    function paint() {
      if (!root || state.destroyed) return;
      var head = uiPageHead(t('SUNUCU YÖNETİMİ'), t('E-posta Bildirimleri'), t('SMTP gönderimi, müşteri ve operatör e-postaları, Telegram kanalı, gönderim kaydı.'), '');
      if (state.error) { root.innerHTML = head + '<div class="notice danger"><strong>' + esc(t('Ayarlar alınamadı.')) + '</strong><p>' + esc(state.error) + '</p><button type="button" class="quiet" data-nt-retry-load>' + esc(t('Tekrar dene')) + '</button></div>'; bindRetry(); return; }
      if (!state.data) { root.innerHTML = head + '<p class="empty">' + esc(t('Yükleniyor…')) + '</p>'; return; }
      var body = state.tab === 'smtp' ? smtpHtml() : state.tab === 'log' ? logHtml() : state.tab === 'telegram' ? telegramHtml() : typesHtml(state.tab);
      root.innerHTML = head + uiTabBar(labelled(TABS), state.tab, 'data-nt-tab') + '<div class="nt-body">' + body + '</div>';
      root.querySelectorAll('[data-nt-tab]').forEach(function (b) {
        b.onclick = function () { state.tab = b.dataset.tabKey; state.preview = null; paint(); if (state.tab === 'log') loadOutbox(); if (state.tab === 'telegram') loadTelegram(); };
      });
      if (state.tab === 'smtp') bindSmtp(); else if (state.tab === 'log') bindLog(); else if (state.tab === 'telegram') bindTelegram(); else bindTypes();
    }
    function bindRetry() {
      var b = root.querySelector('[data-nt-retry-load]');
      if (b) b.onclick = function () { state.error = ''; paint(); load(); };
    }

    return {
      render: function (element) {
        root = element; paint(); load();
        return { destroy: function () { state.destroyed = true; } };
      }
    };
  }

  var page = { key: 'email-notifications', label: N_('E-posta Bildirimleri'), render: function (element) { return createView().render(element); } };
  if (window.KatmanPages && typeof window.KatmanPages.register === 'function') {
    window.KatmanPages.register('email-notifications', page);
  }
}());
