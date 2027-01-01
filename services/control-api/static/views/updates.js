/* Codebool · Güvenlik ve Güncellemeler (yalnız superadmin).
 *
 * İşletim sistemi, CloudPanel ve kurulu bileşenlerin güncel olup olmadığını ve
 * sunucunun güvenlik durumunu gösterir. İşlemler kartından dört eylem başlatılır:
 * işletim sistemi güncellemesi, yalnız güvenlik güncellemeleri, CloudPanel
 * güncellemesi ve sunucuyu yeniden başlatma. Her eylem sunucu adı yazılarak
 * onaylanır. Güncelleme sunucuda ayrı bir systemd birimi olarak çalışır (panel
 * servisi PostgreSQL güncellemesinde durabilir); sayfa ilerlemeyi 2 sn'de bir
 * sorgular ve panel yanıt vermese de beklemeye devam eder.
 * Veri: GET /system/updates[?fresh=1], POST /system/updates/refresh,
 * POST /system/updates/apply, GET /system/updates/jobs/{latest|id},
 * POST /system/updates/reboot.
 */
(function () {
  'use strict';

  var GROUPS = ['os', 'cloudpanel', 'web', 'php', 'database', 'mail', 'dns', 'container', 'security', 'other'];
  var GROUP_LABELS = {
    os: N_('İşletim sistemi'), cloudpanel: 'CloudPanel', web: N_('Web sunucusu'), php: 'PHP',
    database: N_('Veritabanları'), mail: N_('E-posta'), dns: 'DNS', container: N_('Konteyner'),
    security: N_('Güvenlik'), other: N_('Diğer')
  };
  var DAY = 86400;
  var ROW_LIMIT = 500;
  var POLL_MS = 2000;
  var POLL_MAX_MS = 15000;
  var REBOOT_BACK_MS = 180000;
  var ACTIONS = {
    os: {
      title: N_('İşletim sistemini güncelle'), button: N_('İşletim sistemini güncelle'),
      desc: N_('Tüm paketleri günceller (apt dist-upgrade). Önce yedek alınır.'),
      impact: N_('Siteler birkaç saniye kesintiye uğrayabilir.'),
      detail: N_('Yedek alındıktan sonra tüm paketler güncellenir, servisler yeniden başlatılır ve siteler denetlenir. Çekirdek güncellenirse sunucuyu yeniden başlatmanız gerekir.')
    },
    security: {
      title: N_('Güvenlik güncellemelerini uygula'), button: N_('Güvenlik güncellemelerini uygula'),
      desc: N_('Yalnız güvenlik kaynağından gelen paketleri günceller. Önce yedek alınır.'),
      impact: N_('Siteler birkaç saniye kesintiye uğrayabilir.'),
      detail: N_('Yedek alındıktan sonra yalnız güvenlik deposundaki paket güncellemeleri kurulur; diğer paketlere dokunulmaz.')
    },
    cloudpanel: {
      title: N_('CloudPanel\'i güncelle'), button: N_('CloudPanel\'i güncelle'),
      desc: N_('Yedek alır, CloudPanel güncellemesini çalıştırır; sertleştirme ve WAF yeniden uygulanır.'),
      impact: N_('Siteler ve panel birkaç saniye kesintiye uğrayabilir.'),
      detail: N_('Yedek alındıktan sonra CloudPanel güncellemesi çalıştırılır; arayüz kapatma, WAF modülü ve PHP sertleştirmesi yeniden uygulanır, siteler denetlenir.')
    },
    panel: { title: N_('Panel güncellemesi') },
    reboot: {
      title: N_('Sunucuyu yeniden başlat'), button: N_('Sunucuyu yeniden başlat'),
      desc: N_('Sunucu bir dakika sonra yeniden başlatılır; bu süre içinde iptal edebilirsiniz.'),
      impact: N_('Sunucu ~1-2 dk erişilemez.'),
      detail: N_('Tüm siteler, e-posta ve panel yeniden başlatma süresince erişilemez olur.')
    }
  };
  var STEP_ICONS = { pending: N_('Bekliyor'), running: N_('Sürüyor'), ok: N_('Tamam'), failed: N_('Başarısız'), skipped: N_('Atlandı') };
  var CHECK_ICONS = {
    ok: '<path d="m5 12.5 4.5 4.5L19 7.5"/>',
    warn: '<path d="M12 8v5M12 16.5h.01"/><path d="M10.3 4.2 2.7 17.5A2 2 0 0 0 4.4 20.5h15.2a2 2 0 0 0 1.7-3L13.7 4.2a2 2 0 0 0-3.4 0Z"/>',
    bad: '<circle cx="12" cy="12" r="9"/><path d="m9 9 6 6M15 9l-6 6"/>',
    unknown: '<circle cx="12" cy="12" r="9"/><path d="M9.5 9.5a2.5 2.5 0 1 1 3.5 2.3c-.7.4-1 .9-1 1.7M12 17h.01"/>'
  };

  function num(v) { var n = Number(v); return isFinite(n) ? n : 0; }
  function count(v) { return num(v).toLocaleString('tr-TR'); }

  function duration(seconds) {
    seconds = Math.max(0, Math.floor(num(seconds)));
    if (seconds < 60) return t('az önce');
    if (seconds < 3600) return t('{n} dakika', { n: Math.floor(seconds / 60) });
    if (seconds < DAY) return t('{n} saat', { n: Math.floor(seconds / 3600) });
    if (seconds < 14 * DAY) return t('{n} gün', { n: Math.floor(seconds / DAY) });
    if (seconds < 60 * DAY) return t('{n} hafta', { n: Math.floor(seconds / (7 * DAY)) });
    return t('{n} ay', { n: Math.floor(seconds / (30 * DAY)) });
  }
  function ago(seconds) { return seconds < 60 ? t('az önce') : t('{sure} önce', { sure: duration(seconds) }); }
  function uptimeText(seconds) {
    seconds = Math.floor(num(seconds));
    var d = Math.floor(seconds / DAY), h = Math.floor((seconds % DAY) / 3600), m = Math.floor((seconds % 3600) / 60);
    return d ? t('{gun} gün {saat} saat', { gun: d, saat: h }) : h ? t('{saat} saat {dakika} dakika', { saat: h, dakika: m }) : t('{n} dakika', { n: m });
  }
  function stamp(iso) {
    var ms = iso ? Date.parse(iso) : NaN;
    return isFinite(ms) ? new Date(ms).toLocaleString('tr-TR') : '—';
  }
  function checkIcon(status) {
    var key = CHECK_ICONS[status] ? status : 'unknown';
    return '<span class="su-ico ' + esc(key) + '"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' + CHECK_ICONS[key] + '</svg></span>';
  }

  function createView(ctx) {
    var state = {
      data: null, error: '', loading: false, busy: false, refreshNote: null,
      filter: 'all', q: '', destroyed: false,
      job: null, log: '', starting: false, pollTimer: null, pollFails: 0, jobDown: false,
      seenFinished: false, reboot: null, rebootTimer: null, opsSig: ''
    };
    var root = null;
    var tickTimer = null;

    /* age of the package lists in seconds, measured against the browser clock */
    function listAge() {
      var apt = (state.data && state.data.apt) || {};
      var ms = apt.lists_updated_at ? Date.parse(apt.lists_updated_at) : NaN;
      if (isFinite(ms)) return Math.max(0, Math.round((Date.now() - ms) / 1000));
      return apt.lists_age_seconds == null ? null : num(apt.lists_age_seconds);
    }
    function ageTone(age) {
      if (age == null) return 'bad';
      return age > 7 * DAY ? 'bad' : age > DAY ? 'warn' : '';
    }

    /* ------------------------------------------------------------ data */
    function load(fresh) {
      state.loading = true; state.error = '';
      paint();
      return api('/system/updates' + (fresh ? '?fresh=1' : '')).then(function (d) {
        state.data = d;
      }).catch(function (e) { state.error = e.message; }).then(function () {
        state.loading = false;
        if (!state.destroyed) paint();
      });
    }

    function refreshLists() {
      if (state.busy) return;
      state.busy = true; state.refreshNote = null;
      paint();
      api('/system/updates/refresh', 'POST', {}).then(function (d) {
        state.data = d; state.error = '';
        state.refreshNote = d.refresh || null;
        if (d.refresh && d.refresh.ok) tell(t('Paket listesi yenilendi.'));
        else tell((d.refresh && d.refresh.busy) ? t('Başka bir yenileme sürüyor.') : t('Paket listesi yenilenemedi.'), true);
      }).catch(function (e) {
        state.refreshNote = { ok: false, stderr_tail: e.message };
        tell(e.message, true);
      }).then(function () {
        state.busy = false;
        if (!state.destroyed) paint();
      });
    }

    /* ------------------------------------------------------- update jobs */
    function jobRunning() { return state.starting || !!(state.job && state.job.state === 'running'); }
    function hostName() { return (state.data && state.data.hostname) || ''; }
    function rebootNeeded() {
      var os = (state.data && state.data.os) || {};
      var sum = (state.job && state.job.summary) || {};
      return !!(os.reboot_required || os.kernel_pending || (state.seenFinished && sum.reboot_required));
    }
    function opsLocked() { return jobRunning() || !!state.reboot || state.busy; }

    function stopPoll() { if (state.pollTimer) { clearTimeout(state.pollTimer); state.pollTimer = null; } }
    function stopRebootTimer() { if (state.rebootTimer) { clearTimeout(state.rebootTimer); state.rebootTimer = null; } }

    function pollJob(id, immediate) {
      stopPoll();
      var delay = immediate ? 0 : (state.pollFails ? Math.min(POLL_MAX_MS, Math.round(POLL_MS * Math.pow(1.6, state.pollFails))) : POLL_MS);
      state.pollTimer = setTimeout(function () {
        if (state.destroyed) return;
        api('/system/updates/jobs/' + encodeURIComponent(id)).then(function (d) {
          if (state.destroyed) return;
          state.pollFails = 0; state.jobDown = false; state.starting = false;
          state.job = d.job; state.log = d.log || '';
          if (d.job && d.job.state === 'running') { paintJob(); pollJob(id); } else { jobFinished(); }
        }).catch(function () {
          if (state.destroyed) return;
          /* the API may be stopped by a PostgreSQL upgrade: keep asking, slower each time */
          state.pollFails++; state.jobDown = true;
          paintJob(); pollJob(id);
        });
      }, delay);
    }

    function jobFinished() {
      stopPoll();
      state.seenFinished = true; state.starting = false;
      paint();
      load(true);
    }

    function resumeLatest() {
      return api('/system/updates/jobs/latest').then(function (d) {
        if (state.destroyed) return;
        if (d.job) { state.job = d.job; state.log = d.log || ''; }
        if (d.job && d.job.state === 'running') { state.starting = false; pollJob(d.job.id); }
        if (d.reboot_scheduled && !state.reboot) {
          var at = Date.parse(d.reboot_scheduled);
          if (isFinite(at) && at > Date.now()) { startCountdown(Math.ceil((at - Date.now()) / 1000)); return; }
        }
        paint();
      }).catch(function () {});
    }

    function openApply(kind) {
      var meta = ACTIONS[kind], host = hostName();
      if (!meta || !host || opsLocked()) return;
      uiOpenModal({
        eyebrow: t('SUNUCU GÜNCELLEMESİ'), title: t(meta.title),
        body: '<div class="notice warn"><strong>' + esc(t(meta.impact)) + '</strong><p>' + esc(t(meta.detail)) + '</p></div>' +
          '<label class="field"><span>' + esc(t('Onaylamak için sunucu adını yazın:')) + ' <code>' + esc(host) + '</code></span><input name="confirm" autocomplete="off" spellcheck="false"></label><p class="form-error" role="alert" hidden></p>',
        footer: '<button type="button" class="quiet" data-modal-action="cancel">' + esc(t('Vazgeç')) + '</button><button type="button" class="primary" data-modal-action="apply">' + esc(t('Güncellemeyi başlat')) + '</button>',
        onAction: function (action, mhost) {
          if (action === 'cancel') { uiCloseModal(); return; }
          var input = mhost.querySelector('input[name="confirm"]');
          if (!input || input.value.trim() !== host) { uiFormError(mhost, t('Onay metni sunucu adıyla birebir eşleşmeli.')); return; }
          var go = mhost.querySelector('[data-modal-action="apply"]'); if (go) { go.disabled = true; go.textContent = t('Başlatılıyor…'); }
          api('/system/updates/apply', 'POST', { action: kind, confirm: input.value.trim() }).then(function (r) {
            uiCloseModal(); tell(t('Güncelleme başlatıldı.'));
            state.job = { id: r.job_id, action: kind, state: 'running', steps: [], summary: {} };
            state.log = ''; state.starting = true; state.seenFinished = false; state.pollFails = 0; state.jobDown = false;
            paint(); pollJob(r.job_id, true);
          }).catch(function (e) {
            uiFormError(mhost, e.message);
            if (go) { go.disabled = false; go.textContent = t('Güncellemeyi başlat'); }
            if (/zaten çalışıyor/.test(e.message || '')) { uiCloseModal(); resumeLatest(); }
          });
        }
      });
    }

    /* ------------------------------------------------------------ reboot */
    function openReboot() {
      var meta = ACTIONS.reboot, host = hostName();
      if (!host || opsLocked()) return;
      uiOpenModal({
        eyebrow: t('SUNUCU'), title: t(meta.title),
        body: '<div class="notice danger"><strong>' + esc(t(meta.impact)) + '</strong><p>' + esc(t(meta.detail)) + '</p></div>' +
          '<label class="field"><span>' + esc(t('Onaylamak için sunucu adını yazın:')) + ' <code>' + esc(host) + '</code></span><input name="confirm" autocomplete="off" spellcheck="false"></label><p class="form-error" role="alert" hidden></p>',
        footer: '<button type="button" class="quiet" data-modal-action="cancel">' + esc(t('Vazgeç')) + '</button><button type="button" class="danger" data-modal-action="apply">' + esc(t('Yeniden başlat')) + '</button>',
        onAction: function (action, mhost) {
          if (action === 'cancel') { uiCloseModal(); return; }
          var input = mhost.querySelector('input[name="confirm"]');
          if (!input || input.value.trim() !== host) { uiFormError(mhost, t('Onay metni sunucu adıyla birebir eşleşmeli.')); return; }
          var go = mhost.querySelector('[data-modal-action="apply"]'); if (go) { go.disabled = true; go.textContent = t('Planlanıyor…'); }
          api('/system/updates/reboot', 'POST', { confirm: input.value.trim() }).then(function (r) {
            uiCloseModal(); tell(t('Yeniden başlatma bir dakika sonraya planlandı.'));
            startCountdown(num(r.seconds) || 60);
          }).catch(function (e) {
            uiFormError(mhost, e.message);
            if (go) { go.disabled = false; go.textContent = t('Yeniden başlat'); }
          });
        }
      });
    }

    function startCountdown(seconds) {
      stopRebootTimer();
      state.reboot = { at: Date.now() + seconds * 1000, phase: 'countdown', sawDown: false, since: 0 };
      paintOps(true);
      tickReboot();
    }
    function tickReboot() {
      var r = state.reboot;
      if (!r || state.destroyed || r.phase !== 'countdown') return;
      if (r.at - Date.now() > 0) {
        paintOps(true);
        state.rebootTimer = setTimeout(tickReboot, 1000);
        return;
      }
      r.phase = 'rebooting'; r.since = Date.now();
      paintOps(true);
      waitBack();
    }
    function waitBack() {
      stopRebootTimer();
      state.rebootTimer = setTimeout(function () {
        var r = state.reboot;
        if (!r || state.destroyed) return;
        /* the answer must follow at least one failed attempt (the server really went down),
           or a long wait for a reboot that was faster than the polling */
        api('/system/updates/jobs/latest').then(function () {
          if (!state.reboot || state.destroyed) return;
          if (state.reboot.sawDown || Date.now() - state.reboot.since > REBOOT_BACK_MS) rebootDone(); else waitBack();
        }).catch(function () {
          if (state.reboot) state.reboot.sawDown = true;
          if (!state.destroyed) waitBack();
        });
      }, 3000);
    }
    function rebootDone() {
      stopRebootTimer();
      state.reboot = null; state.seenFinished = false;
      tell(t('Sunucu yeniden başladı.'));
      load(true).then(resumeLatest);
    }
    function cancelReboot() {
      api('/system/updates/reboot', 'POST', { cancel: true }).then(function () {
        stopRebootTimer(); state.reboot = null;
        tell(t('Yeniden başlatma iptal edildi.'));
        paint();
      }).catch(function (e) { tell(e.message, true); });
    }

    /* --------------------------------------------------------- job views */
    function stepIcon(st) {
      if (st === 'ok') return checkIcon('ok');
      if (st === 'failed') return checkIcon('bad');
      var cls = STEP_ICONS[st] ? st : 'pending';
      return '<span class="su-step-ico ' + esc(cls) + '" role="img" aria-label="' + esc(t(STEP_ICONS[cls])) + '"></span>';
    }
    function stepSeconds(step) {
      var a = step.started ? Date.parse(step.started) : NaN;
      var b = step.finished ? Date.parse(step.finished) : (step.state === 'running' ? Date.now() : NaN);
      return isFinite(a) && isFinite(b) ? Math.max(0, Math.round((b - a) / 1000)) : null;
    }
    function stepsHtml(job) {
      var steps = (job && job.steps) || [];
      if (!steps.length) return '<p class="muted">' + esc(t('Güncelleme başlatılıyor…')) + '</p>';
      return '<ul class="su-steps">' + steps.map(function (st) {
        var secs = stepSeconds(st);
        return '<li class="su-step ' + esc(st.state) + '">' + stepIcon(st.state) +
          '<div><strong>' + esc(st.name) + '</strong>' + (st.detail ? '<small>' + esc(st.detail) + '</small>' : '') + '</div>' +
          '<span class="su-step-time muted">' + (secs == null ? '' : esc(t('{n} sn', { n: secs }))) + '</span></li>';
      }).join('') + '</ul>';
    }
    function codePill(code) {
      var c = num(code);
      return uiPill(c ? String(c) : t('yanıt yok'), c && c < 400 ? 'ok' : (c && c < 500 ? 'warn' : 'bad'));
    }
    function resultHtml(job) {
      var sum = job.summary || {}, ok = job.state === 'ok';
      if (job.action === 'panel') return '<p class="muted">' + esc((sum.from || '—') + ' → ' + (sum.to || '—')) + (sum.rolled_back ? ' · ' + esc(t('eski sürüme dönüldü')) : '') + '</p>';
      var attention = (sum.attention || []).map(function (a) { return '<li>' + esc(a) + '</li>'; }).join('');
      var head = ok
        ? '<div class="notice"><strong>' + esc(t('Güncelleme tamamlandı')) + '</strong><p>' + esc(t('{n} paket güncellendi.', { n: count(sum.upgraded_count) })) + '</p></div>'
        : '<div class="notice danger"><strong>' + esc(t('Güncelleme tamamlanamadı')) + '</strong><p>' + (job.interrupted ? esc(t('İşlem beklenmedik biçimde sonlandı.')) + ' ' : '') + esc(t('Ayrıntı için günlüğe bakın; gerekirse sunucuya SSH ile bağlanın.')) + '</p>' + (attention ? '<ul class="su-notes">' + attention + '</ul>' : '') + '</div>';
      if (ok && attention) head += '<div class="notice warn"><strong>' + esc(t('Dikkat')) + '</strong><ul class="su-notes">' + attention + '</ul></div>';
      function row(label, value) { return '<div class="detail-item"><small>' + esc(label) + '</small><strong>' + value + '</strong></div>'; }
      var restarted = (sum.services_restarted || []).length ? esc(sum.services_restarted.join(', ')) : '<span class="muted">' + esc(t('Yok')) + '</span>';
      var detail = '<div class="detail-grid">' +
        row(t('Güncellenen paket'), esc(count(sum.upgraded_count))) +
        row(t('Nginx sürümü'), esc((sum.nginx_before || '—') + (sum.nginx_after && sum.nginx_after !== sum.nginx_before ? ' → ' + sum.nginx_after : ''))) +
        row(t('WAF modülü'), sum.waf_rebuilt ? uiPill(t('Yeniden derlendi'), 'warn') : (sum.waf_failed ? uiPill(t('Derlenemedi'), 'bad') : uiPill(t('Gerekmedi'), 'ok'))) +
        row(t('Yeniden başlatılan servisler'), restarted) +
        row(t('Yeniden başlatma'), sum.reboot_required ? uiPill(t('Gerekli'), 'warn') : uiPill(t('Gerekmiyor'), 'ok')) +
        '</div>';
      var hosts = Object.keys(sum.sites || {}).sort();
      var sites = hosts.length ? '<div class="tablewrap"><table class="su-table"><thead><tr><th>' + esc(t('Site')) + '</th><th>' + esc(t('Yerel HTTPS yanıtı')) + '</th></tr></thead><tbody>' +
        hosts.map(function (h) { return '<tr><td><code>' + esc(h) + '</code></td><td>' + codePill(sum.sites[h]) + '</td></tr>'; }).join('') + '</tbody></table></div>' : '';
      return head + detail + sites;
    }
    function jobHtml() {
      var job = state.job;
      if (!job) return '';
      var meta = ACTIONS[job.action] || {};
      var running = job.state === 'running';
      var pill = running ? uiPill(t('Çalışıyor'), 'warn') : (job.state === 'ok' ? uiPill(t('Tamamlandı'), 'ok') : uiPill(t('Başarısız'), 'bad'));
      var down = state.jobDown ? '<div class="notice warn"><strong>' + esc(t('Panel geçici olarak yanıt vermiyor, işlem sunucuda sürüyor…')) + '</strong><p>' + esc(t('Servisler güncelleme sırasında yeniden başlayabilir. Bu sayfa yanıt gelene kadar denemeye devam eder.')) + '</p></div>' : '';
      var log = '<pre class="su-log" data-su-log tabindex="0" aria-label="' + esc(t('Güncelleme günlüğü')) + '">' + esc(state.log || (running ? t('Günlük bekleniyor…') : t('Günlük yok.'))) + '</pre>';
      return '<section class="panel su-job"><div class="panel-head"><h2>' + esc(running ? t('Güncelleme sürüyor') : t('Son işlem')) + ': ' + esc(t(meta.title || job.action || '')) + ' ' + pill + '</h2>' +
        '<span class="muted">' + esc(stamp(job.started)) + '</span></div>' + down +
        (running ? stepsHtml(job) + log : '<details class="su-job-details"' + (job.state === 'ok' ? '' : ' open') + '><summary>' + esc(t('Adımlar, günlük ve sonuç')) + '</summary>' + stepsHtml(job) + log + resultHtml(job) + '</details>') +
        (running ? '<p class="footnote">' + esc(t('Bu sayfayı kapatsanız bile işlem sunucuda devam eder.')) + '</p>' : '') + '</section>';
    }
    function paintJob() {
      var host = root && root.querySelector('[data-su-job]');
      if (!host || state.destroyed) return;
      var pre = host.querySelector('[data-su-log]');
      var stick = !pre || (pre.scrollHeight - pre.scrollTop - pre.clientHeight < 40);
      host.innerHTML = jobHtml();
      pre = host.querySelector('[data-su-log]');
      if (pre && stick) pre.scrollTop = pre.scrollHeight;
      paintOps(false);
    }

    function opsHtml() {
      var d = state.data || {}, locked = opsLocked() || !d.hostname;
      var sec = num(d.upgradable && d.upgradable.security);
      function card(kind, tone, extra) {
        var a = ACTIONS[kind];
        return '<div class="su-op' + (kind === 'reboot' && rebootNeeded() ? ' su-attn' : '') + '"><div><strong>' + esc(t(a.title)) + '</strong><p>' + esc(t(a.desc)) + '</p><small class="muted">' + esc(t(a.impact)) + '</small>' + (extra || '') + '</div>' +
          (kind === 'reboot' ? rebootButtons(locked) : '<button type="button" class="' + tone + '" data-su-apply="' + kind + '"' + (locked ? ' disabled' : '') + '>' + esc(t(a.button)) + '</button>') + '</div>';
      }
      return card('os', 'quiet') + card('security', sec ? 'primary' : 'quiet') + card('cloudpanel', 'quiet') +
        card('reboot', '', rebootNeeded() ? '<small class="su-attn-note">' + esc(t('Yeni çekirdek veya kütüphane yüklenmiş; yeniden başlatma önerilir.')) + '</small>' : '');
    }
    function rebootButtons(locked) {
      var r = state.reboot;
      if (r && r.phase === 'countdown') {
        var left = Math.max(0, Math.ceil((r.at - Date.now()) / 1000));
        return '<div class="su-reboot"><strong>' + esc(t('{n} sn içinde yeniden başlatılacak', { n: left })) + '</strong><button type="button" class="quiet" data-su-reboot-cancel>' + esc(t('İptal et')) + '</button></div>';
      }
      if (r) return '<div class="su-reboot"><strong>' + esc(t('Sunucu yeniden başlatılıyor…')) + '</strong><small class="muted">' + esc(t('Erişim geri gelince sayfa kendiliğinden yenilenir.')) + '</small></div>';
      return '<button type="button" class="' + (rebootNeeded() ? 'primary' : 'quiet') + '" data-su-reboot' + (locked ? ' disabled' : '') + '>' + esc(t(ACTIONS.reboot.button)) + '</button>';
    }
    function opsPanelHtml() {
      return '<section class="panel su-ops"><div class="panel-head"><h2>' + esc(t('İşlemler')) + '</h2><span class="muted">' + esc(t('Sunucu: {ad}', { ad: hostName() || '—' })) + '</span></div>' +
        '<div class="su-ops-grid" data-su-ops>' + opsHtml() + '</div></section><div data-su-job>' + jobHtml() + '</div>';
    }
    function bindOps() {
      root.querySelectorAll('[data-su-apply]').forEach(function (b) { b.onclick = function () { openApply(b.dataset.suApply); }; });
      var rb = root.querySelector('[data-su-reboot]'); if (rb) rb.onclick = openReboot;
      var rc = root.querySelector('[data-su-reboot-cancel]'); if (rc) rc.onclick = cancelReboot;
    }
    /* the card is only redrawn when its inputs change (or every second while counting down) */
    function paintOps(force) {
      var host = root && root.querySelector('[data-su-ops]');
      if (!host || state.destroyed) return;
      var sig = [jobRunning(), state.busy, !!hostName(), rebootNeeded(), state.reboot ? state.reboot.phase : '', num(state.data && state.data.upgradable && state.data.upgradable.security)].join('|');
      if (!force && sig === state.opsSig) return;
      state.opsSig = sig;
      host.innerHTML = opsHtml();
      bindOps();
    }

    
    /* ------------------------------------------------------------ parts */
    function pendingItems() {
      return (state.data && state.data.upgradable && state.data.upgradable.items) || [];
    }

    function bannersHtml() {
      var d = state.data, out = '';
      if (!d) return '';
      var age = listAge();
      if (age == null || age > DAY) {
        out += '<div class="notice warn su-banner"><strong>' + esc(t('Paket listesi eski olabilir')) + '</strong><p>' +
          esc(age == null
            ? t('Paket listesinin ne zaman yenilendiği bilinmiyor; görünen sonuç eski olabilir. \'Paket listesini yenile\' ile güncel durumu alın.')
            : t('Paket listesi {sure} yenilendi; görünen sonuç eski olabilir. \'Paket listesini yenile\' ile güncel durumu alın.', { sure: ago(age) })) +
          '</p></div>';
      }
      var auto = (d.apt && d.apt.unattended) || {};
      if (!auto.enabled) {
        out += '<div class="notice warn su-banner"><strong>' + esc(t('Otomatik güncellemeler kapalı')) + '</strong><p>' + esc(t('Güvenlik yamaları kendiliğinden kurulmuyor; güncellemeleri sunucudan düzenli olarak uygulamanız gerekir.')) + '</p></div>';
      }
      var note = state.refreshNote;
      if (note && note.ok === false) {
        out += '<div class="notice danger su-banner"><strong>' + esc(t('Paket listesi yenilenemedi')) + '</strong><p>' + esc(note.stderr_tail || t('Ayrıntı yok.')) + '</p></div>';
      }
      return out;
    }

    function statsHtml() {
      var d = state.data;
      if (!d) return '';
      var up = d.upgradable || {};
      var sec = num(up.security);
      var reboot = !!(d.os && (d.os.reboot_required || d.os.kernel_pending));
      var age = listAge(), tone = ageTone(age);
      return '<div class="stat-grid">' +
        uiStat(t('Bekleyen güncelleme'), count(up.total), up.ok === false ? t('Simülasyon çalışmadı') : (num(up.total) ? t('Paket güncellenebilir') : t('Tüm paketler güncel')), 'layers', num(up.total) ? 'warn' : 'ok') +
        uiStat(t('Güvenlik güncellemesi'), count(sec), sec ? t('Hızlıca uygulanmalı') : t('Bekleyen yok'), 'waf', sec ? 'su-bad' : 'ok') +
        uiStat(t('Yeniden başlatma'), reboot ? t('Gerekli') : t('Gerekmiyor'), reboot ? t('Yeni çekirdek veya kütüphane yüklenmiş') : t('Çalışan çekirdek güncel'), 'refresh', reboot ? 'warn' : 'ok') +
        uiStat(t('Paket listesi yaşı'), age == null ? t('Bilinmiyor') : ago(age), d.apt && d.apt.lists_updated_at ? stamp(d.apt.lists_updated_at) : t('Kayıt yok'), 'clock', tone === 'bad' ? 'su-bad' : tone) +
        '</div>';
    }

    function componentStatus(c) {
      if (c.security) return uiPill(t('Güvenlik güncellemesi'), 'bad');
      if (c.candidate) return uiPill(t('Güncelleme var'), 'warn');
      var age = listAge();
      return uiPill(t('Güncel'), 'ok') + (age == null || age > DAY ? ' <small class="muted">' + esc(t('liste eski')) + '</small>' : '');
    }

    function componentsHtml() {
      var list = (state.data && state.data.components) || [];
      if (!list.length) return uiEmpty(t('Bileşen bilgisi yok'), t('Sunucudan sürüm bilgisi alınamadı.'), '');
      var labels = Object.assign({}, GROUP_LABELS, (state.data && state.data.group_labels) || {});
      var rows = '';
      GROUPS.forEach(function (g) {
        var items = list.filter(function (c) { return (c.group || 'other') === g; });
        if (!items.length) return;
        rows += '<tr class="su-group"><th colspan="4" scope="colgroup">' + esc(t(labels[g] || g)) + '</th></tr>';
        items.forEach(function (c) {
          rows += '<tr><td><strong>' + esc(c.label) + '</strong></td><td><code>' + esc(c.installed || '—') + '</code></td>' +
            '<td>' + (c.candidate ? '<code>' + esc(c.candidate) + '</code>' : '<span class="muted">—</span>') + '</td>' +
            '<td>' + componentStatus(c) + '</td></tr>';
        });
      });
      return '<div class="tablewrap"><table class="su-table"><thead><tr><th>' + esc(t('Bileşen')) + '</th><th>' + esc(t('Kurulu sürüm')) + '</th><th>' + esc(t('Yeni sürüm')) + '</th><th>' + esc(t('Durum')) + '</th></tr></thead><tbody>' + rows + '</tbody></table></div>';
    }

    function filteredPending() {
      var q = state.q.trim().toLowerCase();
      return pendingItems().filter(function (p) {
        if (state.filter === '_security' && !p.security) return false;
        if (state.filter !== 'all' && state.filter !== '_security' && (p.group || 'other') !== state.filter) return false;
        return !q || (p.name + ' ' + (p.origin || '')).toLowerCase().indexOf(q) !== -1;
      });
    }

    function chipsHtml() {
      var items = pendingItems();
      var counts = {}, sec = 0;
      items.forEach(function (p) { counts[p.group || 'other'] = (counts[p.group || 'other'] || 0) + 1; if (p.security) sec++; });
      var labels = Object.assign({}, GROUP_LABELS, (state.data && state.data.group_labels) || {});
      function chip(key, label, n) {
        return '<button type="button" class="su-chip' + (state.filter === key ? ' active' : '') + '" data-su-chip="' + esc(key) + '" aria-pressed="' + (state.filter === key ? 'true' : 'false') + '">' +
          esc(label) + ' <span class="su-chip-n">' + esc(count(n)) + '</span></button>';
      }
      var html = chip('all', t('Tümü'), items.length) + chip('_security', t('Güvenlik'), sec);
      GROUPS.forEach(function (g) { if (counts[g]) html += chip(g, g === 'security' ? t('Güvenlik yazılımı') : t(labels[g] || g), counts[g]); });
      return html;
    }

    function pendingListHtml() {
      var items = pendingItems();
      if (!items.length) return uiEmpty(t('Tüm paketler güncel'), (state.data && state.data.upgradable && state.data.upgradable.ok === false)
        ? t('Güncelleme simülasyonu çalıştırılamadı.') : t('Bekleyen paket yok.'), '');
      var rows = filteredPending();
      if (!rows.length) return uiEmpty(t('Eşleşen paket yok'), t('Filtreyi veya aramayı değiştirin.'), '');
      var shown = rows.slice(0, ROW_LIMIT);
      var body = shown.map(function (p) {
        return '<tr><td><strong>' + esc(p.name) + '</strong>' + (p.new_install ? ' <small class="muted">' + esc(t('yeni kurulum')) + '</small>' : '') + '</td>' +
          '<td><code>' + esc(p.installed || '—') + '</code></td><td><code>' + esc(p.candidate) + '</code></td>' +
          '<td><small class="muted">' + esc(p.origin || '') + '</small></td>' +
          '<td>' + (p.security ? uiPill(t('Güvenlik'), 'bad') : '') + '</td></tr>';
      }).join('');
      return '<div class="tablewrap"><table class="su-table"><thead><tr><th>' + esc(t('Paket')) + '</th><th>' + esc(t('Kurulu')) + '</th><th>' + esc(t('Yeni')) + '</th><th>' + esc(t('Kaynak')) + '</th><th><span class="sr-only">' + esc(t('Rozet')) + '</span></th></tr></thead><tbody>' + body + '</tbody></table></div>' +
        '<p class="footnote">' + esc(t('{n} paket', { n: count(rows.length) })) +
        (rows.length > shown.length ? ' · ' + esc(t('ilk {n} gösteriliyor', { n: count(shown.length) })) : '') +
        (state.data.upgradable.truncated ? ' · ' + esc(t('liste sunucuda kısaltıldı')) : '') + '</p>';
    }

    function pendingHtml() {
      var items = pendingItems();
      var head = '<div class="panel-head"><h2>' + esc(t('Bekleyen paketler')) + ' <span class="pill">' + esc(count(items.length)) + '</span></h2></div>';
      if (!items.length) return '<section class="panel">' + head + '<div data-su-list>' + pendingListHtml() + '</div></section>';
      return '<section class="panel">' + head +
        '<div class="su-chips" data-su-chips>' + chipsHtml() + '</div>' +
        '<div class="filterbar"><div class="filter-search"><span>' + icon('search') + '</span><input type="search" data-su-q value="' + esc(state.q) + '" placeholder="' + esc(t('Paket adı veya kaynak ara')) + '" aria-label="' + esc(t('Paket ara')) + '" maxlength="120"></div></div>' +
        '<div data-su-list>' + pendingListHtml() + '</div></section>';
    }

    function postureHtml() {
      var checks = (state.data && state.data.checks) || [];
      if (!checks.length) return '<section class="panel"><div class="panel-head"><h2>' + esc(t('Güvenlik durumu')) + '</h2></div>' + uiEmpty(t('Veri yok'), t('Güvenlik denetimi çalıştırılamadı.'), '') + '</section>';
      return '<section class="panel"><div class="panel-head"><h2>' + esc(t('Güvenlik durumu')) + '</h2></div><ul class="su-checks">' +
        checks.map(function (c) {
          return '<li class="su-check ' + esc(c.status) + '">' + checkIcon(c.status) +
            '<div><strong>' + esc(c.label) + '</strong><small>' + esc(c.detail || '') + '</small></div></li>';
        }).join('') + '</ul></section>';
    }

    function systemHtml() {
      var d = state.data || {}, os = d.os || {}, apt = d.apt || {}, auto = apt.unattended || {}, hist = apt.history;
      function row(label, value) { return '<div class="detail-item"><small>' + esc(label) + '</small><strong>' + value + '</strong></div>'; }
      var kernel = os.kernel_running ? '<code>' + esc(os.kernel_running) + '</code>' : '—';
      if (os.kernel_newest) {
        kernel += os.kernel_pending ? ' <span class="muted">· ' + esc(t('kurulu en yeni:')) + '</span> <code>' + esc(os.kernel_newest) + '</code> ' + uiPill(t('Yeniden başlatma gerekli'), 'warn')
          : ' <span class="muted">· ' + esc(t('en yeni kurulu çekirdek bu')) + '</span>';
      }
      var last = '—';
      if (hist) {
        last = esc(hist.start_iso ? stamp(hist.start_iso) : (hist.start || '—')) +
          '<br><small class="muted">' + esc(t('{n} paket güncellendi, {yeni} yeni kuruldu', { n: count(hist.upgraded), yeni: count(hist.installed) })) + '</small>';
      }
      var autoText = auto.installed
        ? (auto.enabled ? uiPill(t('Açık'), 'ok') : uiPill(t('Kapalı'), 'warn')) + ' <small class="muted">' + esc(auto.service_active ? t('servis etkin') : t('servis etkin değil')) + '</small>'
        : uiPill(t('Kurulu değil'), 'warn');
      var held = (apt.held || []).length ? esc(apt.held.join(', ')) : '<span class="muted">' + esc(t('Yok')) + '</span>';
      var reboot = os.reboot_required
        ? uiPill(t('Gerekli'), 'warn') + (os.reboot_packages && os.reboot_packages.length ? '<br><small class="muted">' + esc(os.reboot_packages.join(', ')) + '</small>' : '')
        : uiPill(t('Gerekmiyor'), 'ok');
      return '<section class="panel"><div class="panel-head"><h2>' + esc(t('Sistem')) + '</h2></div><div class="detail-grid">' +
        row(t('İşletim sistemi'), esc(os.pretty_name || '—')) +
        row(t('Çekirdek'), kernel) +
        row(t('Çalışma süresi'), esc(os.uptime_seconds == null ? '—' : uptimeText(os.uptime_seconds))) +
        row(t('Yeniden başlatma'), reboot) +
        row(t('Son güncelleme (apt geçmişi)'), last) +
        row(t('Otomatik güvenlik güncellemeleri'), autoText) +
        row(t('Beklemeye alınmış paketler'), held) +
        row(t('Paket listesi'), esc(apt.lists_updated_at ? stamp(apt.lists_updated_at) : '—')) +
        '</div></section>';
    }

    function dockerHtml() {
      var images = state.data && state.data.docker_images;
      if (images == null) return '';
      var body = images.length ? '<div class="tablewrap"><table class="su-table"><thead><tr><th>' + esc(t('İmaj')) + '</th><th>' + esc(t('Yaş')) + '</th><th>' + esc(t('Boyut')) + '</th></tr></thead><tbody>' +
        images.map(function (im) {
          return '<tr><td><code>' + esc(im.repository + ':' + im.tag) + '</code></td><td>' + esc(im.created_since || im.created_at || '—') + '</td><td>' + esc(im.size || '—') + '</td></tr>';
        }).join('') + '</tbody></table></div>' : uiEmpty(t('İmaj yok'), t('Bu sunucuda Docker imajı bulunmuyor.'), '');
      return '<section class="panel"><div class="panel-head"><h2>' + esc(t('Docker imajları')) + '</h2></div>' + body +
        '<p class="footnote">' + esc(t('Site konteynerleri bu imajlardan yeniden oluşturulur; eski bir imaj, yeniden oluşturulan sitelere de eski yazılımı taşır.')) + '</p></section>';
    }

    function topHtml() { return bannersHtml() + statsHtml(); }

    function actionsHtml() {
      return '<button type="button" class="primary' + (state.busy ? ' is-busy' : '') + '" data-su-refresh' + (state.busy ? ' disabled aria-busy="true"' : '') + '>' + esc(t('Paket listesini yenile')) + '</button>' +
        '<button type="button" class="quiet' + (state.loading ? ' is-busy' : '') + '" data-su-reload' + (state.loading || state.busy ? ' disabled' : '') + '>' + icon('refresh') + ' ' + esc(t('Yenile')) + '</button>';
    }

    function cacheNote() {
      var d = state.data;
      if (!d) return '';
      return d.cached ? t('Sunucu bilgisi {sure} alındı (önbellek).', { sure: ago(num(d.cache_age_seconds)) }) : t('Bilgi az önce sunucudan alındı.');
    }

    /* ----------------------------------------------------------- paint */
    function html() {
      var head = uiPageHead(t('SUNUCU YÖNETİMİ'), t('Güvenlik ve Güncellemeler'),
        t('İşletim sistemi, CloudPanel ve kurulu bileşenlerin güncellik durumu ile sunucunun güvenlik özeti.'), actionsHtml());
      if (state.error && !state.data) {
        return head + '<div class="notice danger"><strong>' + esc(t('Güncelleme durumu alınamadı.')) + '</strong><p>' + esc(state.error) + '</p></div>';
      }
      if (!state.data) return head + '<section class="panel">' + uiSkeleton(6, 4) + '</section>';
      return head +
        (state.error ? '<div class="notice danger"><strong>' + esc(t('Yenilenemedi.')) + '</strong><p>' + esc(state.error) + '</p></div>' : '') +
        '<div data-su-top>' + topHtml() + '</div>' + opsPanelHtml() +
        pendingHtml() + postureHtml() +
        '<section class="panel"><div class="panel-head"><h2>' + esc(t('Bileşenler')) + '</h2><span class="muted">' + esc(cacheNote()) + '</span></div>' + componentsHtml() + '</section>' +
        systemHtml() + dockerHtml() + manualHtml() +
        '<p class="footnote">' + esc(t('Güncellemeler sunucuda ayrı bir işlem olarak çalışır; panel kısa süre yanıt vermese de işlem sürer. Elle uygulamak için SSH komutları yukarıdadır.')) + '</p>';
    }

    function bind() {
      var refresh = root.querySelector('[data-su-refresh]');
      if (refresh) refresh.onclick = refreshLists;
      var reload = root.querySelector('[data-su-reload]');
      if (reload) reload.onclick = function () { load(true); };
      bindChips();
      state.opsSig = '';
      bindOps();
      var jobBox = root.querySelector('[data-su-log]'); if (jobBox) jobBox.scrollTop = jobBox.scrollHeight;
      root.querySelectorAll('[data-su-copy]').forEach(function (b) {
        b.onclick = function () {
          var text = MANUAL[Number(b.dataset.suCopy)][1].join('\n');
          var done = function () { b.textContent = t('Kopyalandı'); setTimeout(function () { b.textContent = t('Kopyala'); }, 1500); };
          if (navigator.clipboard) navigator.clipboard.writeText(text).then(done, function () {}); 
        };
      });
      var q = root.querySelector('[data-su-q]');
      if (q) q.oninput = function () {
        state.q = q.value;
        var list = root.querySelector('[data-su-list]');
        if (list) list.innerHTML = pendingListHtml();
      };
    }
    function bindChips() {
      root.querySelectorAll('[data-su-chip]').forEach(function (b) {
        b.onclick = function () {
          state.filter = b.dataset.suChip;
          var chips = root.querySelector('[data-su-chips]'), list = root.querySelector('[data-su-list]');
          if (chips) chips.innerHTML = chipsHtml();
          if (list) list.innerHTML = pendingListHtml();
          bindChips();
        };
      });
    }


    /* Static cheat-sheet: how to apply updates by hand over SSH. No dynamic
       data here, so plain strings (still escaped through esc for safety). */
    var MANUAL = [
      [N_('Paket listesini yenile ve bekleyenleri gör'), [
        'sudo apt-get update',
        'apt list --upgradable',
        '# yalnızca güvenlik güncellemeleri:',
        'apt list --upgradable 2>/dev/null | grep -- -security']],
      [N_('İşletim sistemi güncellemesi (tüm paketler)'), [
        '# önce yedek al',
        'sudo cloudpanel-backup run </dev/null',
        'sudo DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a apt-get -y \\',
        '  -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold dist-upgrade',
        'sudo apt-get -y autoremove --purge']],
      [N_('Yalnızca güvenlik güncellemeleri'), [
        'sudo apt-get install -y unattended-upgrades',
        'sudo unattended-upgrade -v']],
      [N_('CloudPanel güncellemesi'), [
        'clpctl --version',
        'dpkg-query -W cloudpanel',
        'sudo clp-update']],
      [N_('Tek bir bileşeni güncelle (örnek)'), [
        'sudo apt-get install --only-upgrade -y nginx',
        "sudo apt-get install --only-upgrade -y 'php8.3-*'",
        'sudo apt-get install --only-upgrade -y mariadb-server',
        'sudo apt-get install --only-upgrade -y postgresql-16 redis-server']],
      [N_('Yeniden başlatma gerekiyor mu?'), [
        'cat /var/run/reboot-required 2>/dev/null || echo "gerekmiyor"',
        'cat /var/run/reboot-required.pkgs 2>/dev/null',
        'uname -r            # çalışan çekirdek',
        "dpkg -l 'linux-image-*' | grep ^ii   # kurulu çekirdekler",
        'sudo systemctl reboot']],
      [N_('Güncelleme sonrası kontrol'), [
        'systemctl --failed',
        'sudo nginx -t && systemctl is-active nginx',
        "systemctl is-active cloudpanel-control mariadb postgresql@16-main redis-server 'php8.*-fpm'",
        'sudo python3 /root/cloudpanel-src/ops/smoke-test.py   # panel duman testi']],
      [N_('Otomatik güvenlik güncellemelerini aç / kapat'), [
        'sudo dpkg-reconfigure -plow unattended-upgrades',
        'cat /etc/apt/apt.conf.d/20auto-upgrades',
        '# kapatmak için iki satırı da "0" yap:',
        '# APT::Periodic::Update-Package-Lists "0";',
        '# APT::Periodic::Unattended-Upgrade "0";']],
      [N_('Geçmiş ve günlükler'), [
        'less /var/log/apt/history.log',
        'zcat /var/log/apt/history.log.*.gz | less',
        'less /var/log/unattended-upgrades/unattended-upgrades.log']]
    ];
    function manualHtml() {
      var items = MANUAL.map(function (m, i) {
        var code = m[1].join('\n');
        return '<details class="su-man"' + (i === 0 ? ' open' : '') + '><summary>' + esc(t(m[0])) + '</summary>' +
          '<div class="su-man-code"><button type="button" class="quiet su-copy" data-su-copy="' + i + '">' + esc(t('Kopyala')) + '</button><pre><code>' + esc(code) + '</code></pre></div></details>';
      }).join('');
      return '<section class="panel"><div class="panel-head"><h2>' + esc(t('Elle güncelleme (SSH komutları)')) + '</h2><span class="muted">' + esc(t('Sunucuda root ya da sudo ile çalıştırın')) + '</span></div>' + items + '</section>';
    }

    function paint() {
      if (!root || state.destroyed) return;
      root.innerHTML = html();
      bind();
    }

    return {
      render: function (element) {
        root = element;
        paint();
        load(false).then(resumeLatest);
        /* keep the "list age" fresh while the page stays open */
        tickTimer = setInterval(function () {
          var top = root && root.querySelector('[data-su-top]');
          if (!state.destroyed && state.data && top) top.innerHTML = topHtml();
        }, 60000);
        return {
          destroy: function () { state.destroyed = true; if (tickTimer) clearInterval(tickTimer); stopPoll(); stopRebootTimer(); }
        };
      }
    };
  }

  var page = {
    key: 'updates',
    label: N_('Güvenlik ve Güncellemeler'),
    render: function (element, ctx) { return createView(ctx || {}).render(element); }
  };
  if (window.KatmanPages && typeof window.KatmanPages.register === 'function') {
    window.KatmanPages.register('updates', page);
  }
}());
