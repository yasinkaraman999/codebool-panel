/* Katman · Yedekler ve granüler geri yükleme.
 *
 * İki kayıt noktası vardır:
 *   - KatmanPages 'backups'  → yönetici/operatör yedek merkezi
 *   - KatmanDomainTabs 'backups' → alan adı detayında site yedekleri
 *
 * Hiçbir yedek dosyası tarayıcıda çözülmez: indirme yalnızca şifreli
 * artefaktı olduğu gibi akıtır; geri yükleme root yardımcıda çalışır ve
 * arayüz yalnızca faz/durum bilgisini gösterir. Tüm dinamik değerler esc()
 * ile kaçırılır; innerHTML'e ham sunucu verisi yazılmaz.
 */
(function () {
  'use strict';

  /* Onay diyaloğu: window.KatmanUI (app.js). Yoksa güvenli taraf: işlem yapılmaz. */
  function ask(opts) {
    return window.KatmanUI ? window.KatmanUI.confirm(opts) : Promise.resolve(false);
  }

  var POLL_MS = 2000;
  var BYTES = ['B', 'KB', 'MB', 'GB', 'TB'];
  var STATUS = {
    queued: N_('Sırada'), running: N_('Çalışıyor'), succeeded: N_('Tamamlandı'),
    verified: N_('Doğrulandı'), failed: N_('Başarısız'), pruned: N_('Saklama dışı'),
    restored: N_('Geri yüklendi'), pulled: N_('İndirildi')
  };
  var OPERATION = {
    'restore-site': N_('Site geri yükleme'), 'restore-file': N_('Tek dosya geri yükleme'),
    'restore-db': N_('Veritabanı geri yükleme'), 'backup-pull': N_('Uzak yedek indirme'),
    'restore-run': N_('Yedek yöneticisi geri yükleme'),
    'restore-mailbox': N_('Posta kutusu geri yükleme')
  };
  var PHASE = {
    verify: N_('Artefakt doğrulama'), 'verify:ok': N_('Doğrulama tamam'),
    safety: N_('Geri dönüş kopyası'), 'safety:ok': N_('Geri dönüş kopyası hazır'),
    files: N_('Dosyalar çıkarılıyor'), 'files:ok': N_('Dosyalar yerleştirildi'),
    'file:swap': N_('Dosya değiştiriliyor'), 'file:ok': N_('Dosya yerleştirildi'),
    db: N_('Veritabanı geri yükleniyor'), 'db:ok': N_('Veritabanı hazır'),
    health: N_('Sağlık kontrolü'), 'health:ok': N_('Sağlık kontrolü geçti'),
    rollback: N_('Geri alma'), cleanup: N_('Temizlik')
  };

  function esc(value) {
    return String(value === undefined || value === null ? '' : value)
      .replace(/[&<>"']/g, function (char) {
        return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[char];
      });
  }

  /* t() yer tutucusu için: boş değer '{ad}' olarak kalmasın. */
  function plain(value) { return value === undefined || value === null ? '' : String(value); }

  function bytes(value) {
    var n = Number(value);
    if (!isFinite(n) || n <= 0) return '0 B';
    var i = 0;
    while (n >= 1024 && i < BYTES.length - 1) { n = n / 1024; i += 1; }
    return (i === 0 ? String(Math.round(n)) : n.toFixed(1).replace('.', ',')) + ' ' + BYTES[i];
  }

  function date(value) {
    if (!value) return '—';
    var parsed = new Date(value);
    if (isNaN(parsed.getTime())) return '—';
    return parsed.toLocaleString('tr-TR', { dateStyle: 'short', timeStyle: 'short' });
  }

  function label(value) { return t(STATUS[value] || '') || value || '—'; }
  function phaseLabel(value) {
    if (PHASE[value]) return t(PHASE[value]);
    if (String(value).indexOf('db:') === 0) return t('Veritabanı · {ad}', { ad: String(value).slice(3).replace(':import', ' ' + t('içe aktarılıyor')).replace(':pre-dump', ' ' + t('ön döküm')).replace(':ok', ' ' + t('hazır')) });
    return value;
  }

  var ERROR_TEXT = {
    rollback_failed: N_('Geri yükleme başarısız oldu ve geri alma da tamamlanamadı. Sunucuyu inceleyin.'),
    health_failed: N_('Sağlık kontrolü geçmedi; önceki durum geri yüklendi.'),
    restore_failed: N_('Geri yükleme tamamlanamadı; önceki durum korundu.'),
    verify_failed: N_('Seçilen artefakt doğrulanamadı.'),
    busy: N_('Başka bir yedek veya geri yükleme işlemi sürüyor.'),
    no_site_files: N_('Bu yedekte site dosyası yok.'),
    release_active: N_('Site yayınlanmış bir sürümden çalışıyor; yedekteki dosyalar çalışan uygulamaya ulaşmaz. Dağıtım bölümünden önceki sürüme dönün veya yedekteki dosyaları indirip yeniden dağıtın.'),
    database_missing: N_('Site veritabanı bu yedekte bulunmuyor.'),
    not_found: N_('İstenen yedek öğesi bulunamadı.'),
    invalid_input: N_('İstek geri yükleme motoru tarafından reddedildi.'),
    config_invalid: N_('Yedek yapılandırması veya kimlik bilgileri kullanılamıyor.'),
    remote_unavailable: N_('Uzak yedek hedefi kullanılamıyor.'),
    internal: N_('Geri yükleme motoru isteği reddetti.'),
    insufficient_space: N_('Geri yükleme için yeterli boş disk alanı yok (sunucu diski veya abonelik disk kotası).')
  };
  function errorText(code) { return t(ERROR_TEXT[code] || ''); }

  function pill(value, tone) {
    var bad = ['failed', 'pruned', 'rollback_failed'].indexOf(value) >= 0;
    var warn = ['queued', 'running'].indexOf(value) >= 0;
    return '<span class="pill ' + esc(tone || (bad ? 'bad' : warn ? 'warn' : '')) + '">' + esc(label(value)) + '</span>';
  }

  function empty(title, text) {
    return '<div class="empty"><strong>' + esc(title) + '</strong><p>' + esc(text || '') + '</p></div>';
  }

  function notice(title, text, danger) {
    return '<div class="notice ' + (danger ? 'danger' : '') + '"><strong>' + esc(title) +
      '</strong><p>' + esc(text || '') + '</p></div>';
  }

  function bytesCell(value) { return '<td>' + esc(bytes(value)) + '</td>'; }

  function runRows(runs, opts) {
    opts = opts || {};
    if (!runs || !runs.length) return '<tr><td colspan="5" class="muted">' + esc(t('Kayıt yok.')) + '</td></tr>';
    return runs.map(function (run) {
      var actions = [];
      var dbNames = ((run.artifacts || []).map(function (item) { return String(item.name || ''); })
        .filter(function (name) { return name.indexOf('mariadb-') === 0; }));
      if (opts.wizard) {
        actions.push('<button type="button" class="quiet" data-restore-run="' + esc(run.id) +
          '" data-domain="' + esc(opts.domain || '') + '"' +
          (run.restoreable ? '' : ' disabled') + '>' + esc(t('Geri yükle')) + '</button>');
        if (run.restoreable && hasSiteFiles((run.artifacts || []).map(function (item) { return item.name; }))) {
          actions.push('<button type="button" class="quiet" data-restore-file="' + esc(run.id) + '">' + esc(t('Tek dosya')) + '</button>');
        }
        if (run.restoreable && dbNames.length) {
          actions.push('<button type="button" class="quiet" data-restore-db="' + esc(run.id) + '">' + esc(t('Veritabanı')) + '</button>');
        }
      }
      if (opts.siteId && run.download) {
        var base = '/sites/' + encodeURIComponent(opts.siteId) + '/backups/' + encodeURIComponent(run.id) + '/download?part=';
        if (run.download.files) {
          actions.push('<a class="quiet" href="' + base + 'files" download rel="noopener" data-site-download>' + esc(t('Dosyaları indir')) + '</a>');
        }
        (run.download.databases || []).forEach(function (name) {
          actions.push('<a class="quiet" href="' + base + encodeURIComponent('db:' + name) +
            '" download rel="noopener" data-site-download>' + esc(t('İndir: {ad}', { ad: name })) + '</a>');
        });
        if (run.restoreable && run.incremental && !run.download.files) {
          actions.push('<small class="muted" title="' + esc(t('Artımlı yedeğin dosya bölümü yalnızca değişiklikleri içerir; dosyaları indirmek için tam yedek seçin.')) + '">' + esc(t('Dosya indirme: yalnızca tam yedek')) + '</small>');
        }
        if (run.restoreable && run.remote_only) {
          actions.push('<small class="muted">' + esc(t('Yalnızca uzak depoda')) + '</small>');
        }
      }
      if (opts.artifacts) {
        actions.push('<button type="button" class="quiet" data-run-detail="' + esc(run.id) + '">' + esc(t('Artefaktlar')) + '</button>');
      }
      var tags = (run.customer ? ' <span class="pill">' + esc(t('Müşteri yedeği')) + '</span>' : '') +
        (run.incremental ? ' <span class="pill warn">' + esc(t('Artımlı')) + '</span>' : '');
      return '<tr><td>' + esc(date(run.started_at)) + tags + '<br><small class="muted">' +
        esc(run.snapshot || '—') + '</small></td><td>' + pill(run.status) + '</td>' +
        bytesCell(run.site_bytes || run.bytes || run.run_bytes) +
        '<td>' + esc(run.files ? t('{n} dosya', { n: run.files }) : '—') +
        (run.truncated ? '<br><small class="muted">' + esc(t('Liste sınırlı')) + '</small>' : '') + '</td>' +
        '<td class="row-actions">' + actions.join(' ') + '</td></tr>';
    }).join('');
  }

  function artifactRows(items) {
    if (!items || !items.length) return '<tr><td colspan="7" class="muted">' + esc(t('Artefakt yok.')) + '</td></tr>';
    return items.map(function (item) {
      var download = item.downloadable
        ? '<a class="quiet" href="/admin/backups/' + encodeURIComponent(item.run_id || '') +
          '/download/' + encodeURIComponent(item.name) + '" download rel="noopener"' +
          ' data-download="' + esc(item.name) + '">' + esc(t('Şifreli indir')) + '</a>'
        : '<span class="muted" title="' + esc(t('Yalnızca şifreli artefaktlar indirilebilir')) + '">' + esc(t('İndirilemez')) + '</span>';
      return '<tr><td><code>' + esc(item.name) + '</code><br><small class="muted" title="' +
        esc(item.sha256) + '">' + esc(String(item.sha256 || '').slice(0, 12)) + '…</small></td><td>' +
        esc(item.kind || '—') +
        '</td>' + bytesCell(item.bytes) + '<td>' + esc(item.site_count || 0) + '</td>' +
        '<td>' + (item.verified ? '<span class="pill">' + esc(t('Doğrulandı')) + '</span>' : '<span class="pill warn">' + esc(t('Bekliyor')) + '</span>') +
        '</td><td>' + (item.encrypted ? '<span class="pill">' + esc(t('Şifreli')) + '</span>' : '<span class="pill warn">' + esc(t('Şifresiz')) + '</span>') +
        '</td><td>' + download + '</td></tr>';
    }).join('');
  }

  function phaseList(result) {
    var phases = (result && result.phases) || [];
    if (!phases.length) return '<p class="muted">' + esc(t('Aşama bilgisi bekleniyor…')) + '</p>';
    return '<ol class="phase-list">' + phases.map(function (phase) {
      var tone = phase.status === 'failed' ? 'bad' : phase.status === 'ok' ? '' : 'warn';
      return '<li><span class="pill ' + tone + '">' + esc(phaseLabel(phase.name)) + '</span>' +
        (phase.detail ? ' <small class="muted">' + esc(phase.detail) + '</small>' : '') + '</li>';
    }).join('') + '</ol>';
  }

  function wizardHtml(site, state) {
    if (!site) return empty(t('Site seçin'), t('Geri yükleme için önce bir site seçin.'));
    var run = state.selectedRun || null;
    if (!run) return empty(t('Yedek seçin'), t('Listeden geri yükleme yapılacak yedeği seçin.'));
    var pre = state.preflight;
    var dbList = (pre && pre.databases) || [];
    var warnings = (pre && pre.warnings) || [];
    var filesAvailable = !pre || pre.files.available;
    var dbAvailable = !pre || dbList.some(function (row) { return row.available; });
    var canStart = run.restoreable && state.confirm === site.domain &&
      (state.scopeFiles || state.scopeDb) &&
      (!state.scopeFiles || filesAvailable) && (!state.scopeDb || dbAvailable) && !state.busy;
    return '<div class="restore-wizard">' +
      notice(t('Geri yükleme geri alınabilir'), t('Önce mevcut site dosyaları ve seçili veritabanları için geri dönüş kopyası alınır. İşlem başarısız olursa önceki durum geri yüklenir.')) +
      '<div class="detail-grid"><div class="detail-item"><small>' + esc(t('Site')) + '</small><strong>' + esc(site.domain) + '</strong></div>' +
      '<div class="detail-item"><small>' + esc(t('Yedek')) + '</small><strong>' + esc(run.snapshot || run.id) + '</strong></div>' +
      '<div class="detail-item"><small>' + esc(t('Tarih')) + '</small><strong>' + esc(date(run.started_at)) + '</strong></div>' +
      '<div class="detail-item"><small>' + esc(t('Boyut')) + '</small><strong>' + esc(bytes(run.site_bytes || run.bytes)) + '</strong></div>' +
      (pre ? '<div class="detail-item"><small>' + esc(t('Yedekteki dosya')) + '</small><strong>' + esc(pre.files.files) +
        ' · ' + esc(bytes(pre.files.bytes)) + '</strong></div>' +
        '<div class="detail-item"><small>' + esc(t('Mevcut disk')) + '</small><strong>' + esc(t('{n} dosya · {boyut}',
          { n: plain(pre.current.storage_files), boyut: bytes(pre.current.storage_bytes) })) + '</strong></div>' : '') + '</div>' +
      '<div class="row"><label class="row"><input type="checkbox" data-scope="files"' + (state.scopeFiles ? ' checked' : '') + '> ' + esc(t('Dosyalar')) +
      (filesAvailable ? '' : ' <small class="muted">' + esc(t('(bu yedekte yok)')) + '</small>') + '</label>' +
      '<label class="row"><input type="checkbox" data-scope="db"' + (state.scopeDb ? ' checked' : '') + '> ' + esc(t('Veritabanları')) +
      (dbAvailable ? '' : ' <small class="muted">' + esc(t('(bu yedekte yok)')) + '</small>') + '</label></div>' +
      (dbList.length ? '<div class="tablewrap"><table><thead><tr><th>' + esc(t('Veritabanı')) + '</th><th>' + esc(t('Durum')) + '</th><th>' + esc(t('Döküm')) + '</th><th>' + esc(t('Boyut')) + '</th></tr></thead><tbody>' +
        dbList.map(function (row) {
          return '<tr><td><code>' + esc(row.name) + '</code></td><td>' + esc(row.status || '—') + '</td><td>' +
            (row.available ? '<span class="pill">' + esc(t('Hazır')) + '</span>' : '<span class="pill bad">' + esc(t('Yok')) + '</span>') + '</td>' + bytesCell(row.bytes) + '</tr>';
        }).join('') + '</tbody></table></div>' : '') +
      (warnings.length ? '<div class="notice"><strong>' + esc(t('Uyarılar')) + '</strong><ul>' + warnings.map(function (warning) {
        return '<li>' + esc(String(warning).replace('database_dump_missing:', t('Veritabanı dökümü yok:') + ' ')) + '</li>';
      }).join('') + '</ul></div>' : '') +
      '<div class="row"><button type="button" class="quiet" data-preflight="1"' + (state.busy ? ' disabled' : '') + '>' + esc(t('Ön kontrol')) + '</button>' +
      '<span class="muted">' + esc(t('Ön kontrol dosya sayısını, veritabanı kapsamını ve mevcut disk kullanımını gösterir.')) + '</span></div>' +
      '<label class="field"><span>' + esc(t('Onaylamak için alan adını yazın:')) + ' <code>' + esc(site.domain) + '</code></span>' +
      '<input type="text" data-confirm autocomplete="off" spellcheck="false" maxlength="253" value="' + esc(state.confirm) + '"></label>' +
      '<p class="form-error" role="alert"' + (state.error ? '' : ' hidden') + '>' + esc(state.error || '') + '</p>' +
      '<div class="row"><button type="button" class="primary" data-restore-start="1"' + (canStart ? '' : ' disabled') + '>' + esc(t('Geri yüklemeyi başlat')) + '</button>' +
      '<button type="button" class="quiet" data-restore-cancel="1">' + esc(t('Vazgeç')) + '</button></div>' +
      '<div data-job="' + esc(state.job || '') + '">' + (state.jobResult ? jobHtml(state.jobResult) : '') + '</div></div>';
  }

  function jobHtml(result) {
    if (!result) return '';
    var tone = result.status === 'failed' ? 'bad' : result.status === 'succeeded' || result.status === 'restored' ? '' : 'warn';
    var body = phaseList(result);
    var detail = '';
    if (result.error) detail = notice(t('İşlem başarısız'), errorText(result.error) || result.error, true);
    if (result.path) detail += '<p class="muted">' + esc(t('Yol:')) + ' <code>' + esc(result.path) + '</code></p>';
    if (result.database) detail += '<p class="muted">' + esc(t('Veritabanı:')) + ' <code>' + esc(result.database) + '</code></p>';
    if (result.files) detail += '<p class="muted">' + esc(t('Dosya: {n} · {boyut}', { n: result.files.files || 0, boyut: bytes(result.files.bytes) })) + '</p>';
    if (result.databases && result.databases.length) {
      detail += '<p class="muted">' + esc(t('Veritabanı:')) + ' ' + result.databases.map(function (row) {
        return esc(row.name) + (row.pre_dump ? ' ' + esc(t('(ön döküm alındı)')) : '');
      }).join(', ') + '</p>';
    }
    if (result.health && result.health.warnings && result.health.warnings.length) {
      detail += '<p class="muted">' + esc(t('Sağlık notları:')) + ' ' + result.health.warnings.map(esc).join(', ') + '</p>';
    }
    return '<div class="restore-job"><div class="row"><strong>' + esc(t('İşlem durumu')) + '</strong>' + pill(result.status || 'running') + '</div>' + body + detail + '</div>';
  }

  function siteSelect(sites, selected) {
    return '<label class="field"><span>' + esc(t('Site')) + '</span><select data-site-select>' +
      '<option value="">' + esc(t('Site seçin…')) + '</option>' + (sites || []).map(function (site) {
        return '<option value="' + esc(site.id) + '"' + (site.id === selected ? ' selected' : '') + '>' +
          esc(site.domain || site.id) + '</option>';
      }).join('') + '</select></label>';
  }

  function sitePanel(site, data, state, opts) {
    opts = opts || {};
    if (!site) return empty(t('Site seçin'), t('Bu yedeğin hangi siteye ait olduğunu görmek için bir site seçin.'));
    var runs = data && data.runs || [];
    var history = data && data.history || [];
    var restore = data && data.can_restore;
    var siteId = (data && data.site && data.site.id) || site.id || '';
    var readOnly = data && data.suspended
      ? notice(t('Askıda'), t('Abonelik veya site askıda olduğu için geri yükleme, indirme ve yedek alma kapalı.'))
      : notice(t('Salt okunur'), t('Bu site için yalnızca yedekleri görüntüleyebilirsiniz. Geri yükleme için bayi veya sistem yöneticinize başvurun.'));
    return '<section class="panel"><div class="row"><div><p class="eyebrow">' + esc(t('SİTE YEDEKLERİ')) + '</p><h2>' +
      esc(site.domain) + '</h2></div><span class="pill">' + esc(site.kind || '—') + '</span></div>' +
      selfServiceHtml(data && data.self_service) +
      '<p class="muted">' + esc(t('Bu site son yedeklerde {n} kez yer alıyor. Liste sunucudaki manifest dizininden gelir; site verisi web sürecinde okunmaz.', { n: runs.length })) + '</p>' +
      '<div class="tablewrap"><table><thead><tr><th>' + esc(t('Tarih')) + '</th><th>' + esc(t('Durum')) + '</th><th>' + esc(t('Boyut')) + '</th><th>' + esc(t('Site kapsamı')) + '</th><th>' + esc(t('İşlem')) + '</th></tr></thead><tbody>' +
      runRows(runs, { wizard: !!restore, domain: site.domain, siteId: data && data.can_download ? siteId : '' }) + '</tbody></table></div>' +
      (restore ? wizardHtml(site, state) : readOnly) +
      '<h3>' + esc(t('Geri yükleme geçmişi')) + '</h3><div class="tablewrap"><table><thead><tr><th>' + esc(t('Tarih')) + '</th><th>' + esc(t('İşlem')) + '</th><th>' + esc(t('Durum')) + '</th><th>' + esc(t('Sonuç')) + '</th></tr></thead><tbody>' +
      (history.length ? history.map(function (job) {
        var result = job.result || {};
        return '<tr><td>' + esc(date(job.created_at)) + '</td><td>' + esc(t(OPERATION[job.operation] || job.operation)) + '</td><td>' +
          pill(job.status) + '</td><td>' + esc(result.scope || result.database || result.path || '—') + '</td></tr>';
      }).join('') : '<tr><td colspan="4" class="muted">' + esc(t('Kayıt yok.')) + '</td></tr>') +
      '</tbody></table></div></section>';
  }

  /* Müşteri self-servisi: "Şimdi yedek al" (site başına 24 saatte en fazla
   * limit kadar, aynı anda bir tane), tek dosya / tek veritabanı geri yükleme
   * ve kendi artefaktlarını indirme. Sunucu aynı kuralları uygular. */
  /* Why the last "Şimdi yedek al" gave no backup; the server writes a code. */
  var RUN_ERRORS = {
    insufficient_space: N_('Sunucuda yeterli boş disk alanı yok.'),
    dump_failed: N_('Veritabanının kopyası alınamadı.'),
    interrupted: N_('İşlem yarıda kesildi.')
  };

  function selfServiceHtml(info) {
    if (!info) return '';
    var remaining = Number(info.remaining) || 0;
    var text = info.active ? t('Yedek alınıyor…')
      : t('Bugün kalan: {n} / {sinir}', { n: remaining, sinir: Number(info.limit) || 0 });
    return '<div class="row self-service"><button type="button" class="primary" data-backup-now="1"' +
      (info.active || remaining <= 0 ? ' disabled' : '') + '>' + esc(t('Şimdi yedek al')) + '</button>' +
      '<span class="muted">' + esc(text) + ' · ' +
      esc(t('Site dosyaları ve veritabanları tam yedeklenir; en yeni {n} müşteri yedeği saklanır.', { n: info.keep || 3 })) + '</span></div>' +
      (info.failed && !info.active ? notice(t('Son yedek alınamadı'),
        t(RUN_ERRORS[info.failed] || N_('Yeniden deneyin; sürerse sunucu yöneticisine haber verin.')), true) : '');
  }

  function findSiteRun(data, id) {
    return ((data && data.runs) || []).find(function (run) { return String(run.id) === String(id); }) || null;
  }

  function bindSiteActions(root, ctx) {
    var data = ctx.data();
    var siteId = (data && data.site && data.site.id) || '';
    var domain = (data && data.site && data.site.domain) || '';
    var base = '/sites/' + encodeURIComponent(siteId);
    var now = root.querySelector('[data-backup-now]');
    if (now) now.onclick = function () {
      ask({ body: t('{ad} için şimdi yedek alınsın mı? Site dosyaları ve veritabanları yedeklenir.', { ad: domain }), confirmLabel: N_('Yedek al') }).then(function (ok) {
        if (!ok) return;
        now.disabled = true;
        api(base + '/backups', 'POST').then(function () {
          tell(t('Yedek sıraya alındı. Tamamlanınca listede “Müşteri yedeği” olarak görünür.'));
          ctx.reload();
        }).catch(function (error) { now.disabled = false; tell(error.message, true); });
      });
    };
    root.querySelectorAll('[data-restore-file]').forEach(function (button) {
      button.onclick = function () {
        var run = findSiteRun(data, button.getAttribute('data-restore-file'));
        if (!run) return;
        uiOpenModal({
          eyebrow: t('TEK DOSYA'), title: t('Dosya veya klasör geri yükle'),
          body: '<form data-modal-form id="bk-restore-file">' +
            notice(t('Geri alınabilir'), t('Seçilen yolun mevcut hali önce geri dönüş kopyasına alınır.')) +
            '<p class="muted">' + esc(t('Yedek: {ad} · {tarih}', { ad: run.snapshot || run.id, tarih: date(run.started_at) })) + '</p>' +
            fieldHtml(t('Site kök dizinine göre yol'), '<input name="path" required maxlength="512" autocomplete="off" spellcheck="false" placeholder="wp-content/uploads">',
              t('Göreli yol; / ile başlamaz, .. içermez.')) +
            fieldHtml(t('Onaylamak için alan adını yazın: {ad}', { ad: domain }), '<input name="confirm" required maxlength="253" autocomplete="off" spellcheck="false">') +
            '<p class="form-error" role="alert" hidden></p></form>',
          footer: '<button type="button" class="quiet" data-modal-action="cancel">' + esc(t('Vazgeç')) + '</button>' +
            '<button type="submit" form="bk-restore-file" class="primary">' + esc(t('Geri yükle')) + '</button>',
          onAction: function (action) { if (action === 'cancel') uiCloseModal(); },
          onSubmit: function (form, host) {
            var path = String(form.elements.path.value || '').trim();
            if (!path || path.charAt(0) === '/' || path.split('/').indexOf('..') >= 0) { uiFormError(host, t('Geçerli bir göreli yol yazın.')); return; }
            if (form.elements.confirm.value !== domain) { uiFormError(host, t('Onay, sitenin alan adıyla aynı olmalı.')); return; }
            api(base + '/restore/file', 'POST', { run_id: run.id, path: path, confirm: form.elements.confirm.value })
              .then(function (job) { uiCloseModal(); tell(t('Dosya geri yükleme sıraya alındı.')); ctx.onJob(job.id); })
              .catch(function (error) { uiFormError(host, error.message); });
          }
        });
      };
    });
    root.querySelectorAll('[data-restore-db]').forEach(function (button) {
      button.onclick = function () {
        var run = findSiteRun(data, button.getAttribute('data-restore-db'));
        if (!run) return;
        var owned = ((data && data.databases) || []).map(function (row) { return row.name; });
        var available = (run.artifacts || []).map(function (item) { return String(item.name || ''); })
          .filter(function (name) { return /^mariadb-.+\.sql\.zst$/.test(name); })
          .map(function (name) { return name.slice(8, -8); })
          .filter(function (name) { return owned.indexOf(name) >= 0; });
        if (!available.length) { tell(t('Bu yedekte sitenin veritabanı dökümü yok.'), true); return; }
        uiOpenModal({
          eyebrow: t('VERİTABANI'), title: t('Veritabanını geri yükle'),
          body: '<form data-modal-form id="bk-restore-db">' +
            notice(t('Geri alınabilir'), t('Mevcut veritabanı önce dökülür; içe aktarma başarısız olursa geri yüklenir.')) +
            '<p class="muted">' + esc(t('Yedek: {ad} · {tarih}', { ad: run.snapshot || run.id, tarih: date(run.started_at) })) + '</p>' +
            fieldHtml(t('Veritabanı'), selectHtml('database', available.map(function (name) { return [name, name]; }), available[0])) +
            fieldHtml(t('Onaylamak için veritabanı adını yazın'), '<input name="confirm" required maxlength="253" autocomplete="off" spellcheck="false">') +
            '<p class="form-error" role="alert" hidden></p></form>',
          footer: '<button type="button" class="quiet" data-modal-action="cancel">' + esc(t('Vazgeç')) + '</button>' +
            '<button type="submit" form="bk-restore-db" class="primary">' + esc(t('Geri yükle')) + '</button>',
          onAction: function (action) { if (action === 'cancel') uiCloseModal(); },
          onSubmit: function (form, host) {
            var database = form.elements.database.value;
            if (form.elements.confirm.value !== database) { uiFormError(host, t('Onay, veritabanı adıyla aynı olmalı.')); return; }
            api(base + '/restore/db', 'POST', { run_id: run.id, database: database, confirm: form.elements.confirm.value })
              .then(function (job) { uiCloseModal(); tell(t('Veritabanı geri yükleme sıraya alındı.')); ctx.onJob(job.id); })
              .catch(function (error) { uiFormError(host, error.message); });
          }
        });
      };
    });
  }

  /* ---------------------------------------------------------------------
   * Yedekleme Yöneticisi (Plesk tarzı): tam/artımlı yedekler, çizelge,
   * ayarlar, zincir duyarlı silme ve kapsamlı geri yükleme. Sunucu geneli
   * olduğu için yalnızca süper yönetici görür; API aynı kuralı uygular.
   * ------------------------------------------------------------------- */
  var CONTENT = [
    ['config', N_('Yapılandırma'), N_('Panel veritabanı, sunucu ayarları, gizli dosyalar')],
    ['mail', N_('Posta mesajları'), N_('/var/vmail altındaki posta kutuları')],
    ['sites', N_('Kullanıcı dosyaları'), N_('Site dosyaları ve uygulama dizinleri')],
    ['databases', N_('Veritabanları'), N_('MariaDB veritabanları (her zaman tam)')]
  ];
  var STORAGE_LABEL = { local: N_('Sunucu'), remote: 'R2', both: N_('Sunucu + R2') };
  var TYPE_LABEL = { full: N_('Tam'), incremental: N_('Artımlı') };
  var COMPRESSION = [['none', N_('Sıkıştırma yok')], ['fastest', N_('En hızlı')], ['fast', N_('Hızlı')],
    ['normal', N_('Normal')], ['max', N_('En fazla')]];
  var WEEKDAYS = [['1', N_('Pazartesi')], ['2', N_('Salı')], ['3', N_('Çarşamba')], ['4', N_('Perşembe')],
    ['5', N_('Cuma')], ['6', N_('Cumartesi')], ['7', N_('Pazar')]];
  var INCREMENTAL_HELP = N_('Son yedeklemeden sonra değişen site ve posta dosyalarını yedekler; veritabanları her zaman tam yedeklenir.');
  var SCOPE_LABEL = { all: N_('Her şey'), subscription: N_('Abonelik'), site: N_('Site'), database: N_('Veritabanı'), mail: N_('Posta alan adı') };
  var WARNING_TEXT = {
    incremental_promoted_to_full: N_('Geçerli bir tam yedek zinciri bulunamadığı için tam yedek alındı ({neden}).'),
    no_chain: N_('zincir yok'), base_missing: N_('tam yedek bulunamadı'), parent_missing: N_('önceki yedek bulunamadı'),
    excludes_changed: N_('hariç tutma kuralları değişti'),
    offsite_incomplete: N_('önceki yedeklerden biri uzak depoda yok'), offsite_unknown: N_('uzak depodaki zincir denetlenemedi'),
    chain_corrupt: N_('zincirdeki bir yedek doğrulanamadı')
  };

  function warningText(value) {
    var text = String(value || '');
    if (text.indexOf('incremental_promoted_to_full:') === 0) {
      var reason = text.split(':')[1];
      return t(WARNING_TEXT.incremental_promoted_to_full, { neden: t(WARNING_TEXT[reason] || reason) });
    }
    return text;
  }

  /* [değer, N_(etiket)] sabitleri → çevrilmiş seçenekler. */
  function choices(list) { return list.map(function (item) { return [item[0], t(item[1])]; }); }

  function selectHtml(name, options, selected, attrs) {
    return '<select name="' + esc(name) + '"' + (attrs ? ' ' + attrs : '') + '>' + options.map(function (option) {
      return '<option value="' + esc(option[0]) + '"' + (String(option[0]) === String(selected) ? ' selected' : '') +
        (option[2] ? ' disabled' : '') + '>' + esc(option[1]) + '</option>';
    }).join('') + '</select>';
  }

  function fieldHtml(text, control, hint) {
    return '<label class="field"><span>' + esc(text) + '</span>' + control +
      (hint ? '<small>' + esc(hint) + '</small>' : '') + '</label>';
  }

  function checkHtml(name, text, checked, hint) {
    return '<label class="row"><input type="checkbox" name="' + esc(name) + '"' + (checked ? ' checked' : '') + '> ' +
      esc(text) + (hint ? ' <small class="muted">' + esc(hint) + '</small>' : '') + '</label>';
  }

  function contentFields(content) {
    content = content || {};
    return '<fieldset class="field"><legend>' + esc(t('İçerik')) + '</legend>' + CONTENT.map(function (item) {
      return checkHtml('content_' + item[0], t(item[1]), content[item[0]] !== false, t(item[2]));
    }).join('') + '</fieldset>';
  }

  function readContent(form) {
    var out = {};
    CONTENT.forEach(function (item) { out[item[0]] = Boolean(form.elements['content_' + item[0]].checked); });
    return out;
  }

  function patternsText(list) { return (list || []).join('\n'); }

  function readPatterns(form) {
    return String(form.elements.exclude_patterns.value || '').split('\n').map(function (line) {
      return line.trim();
    }).filter(function (line) { return line.length > 0; });
  }

  function excludeFields(excludeLogs, patterns) {
    return checkHtml('exclude_logs', t('Günlük dosyalarını hariç tut'), excludeLogs, t('(*.log, logs/ dizinleri)')) +
      fieldHtml(t('Hariç tutulacak dosyalar'), '<textarea name="exclude_patterns" rows="3" maxlength="10200" spellcheck="false">' +
        esc(patternsText(patterns)) + '</textarea>', t('Her satıra bir kalıp, en fazla 50 (ör. */cache/*, *.tmp). / veya - ile başlayamaz.'));
  }

  function storageField(selected, remote) {
    var options = [['local', t('Sunucu (yerel)')], ['remote', t('Uzak depolama (R2)'), !remote], ['both', t('Sunucu ve uzak depolama'), !remote]];
    return fieldHtml(t('Depolama'), selectHtml('storage', options, selected || (remote ? 'both' : 'local')),
      remote ? t('Uzak depolamaya yalnızca doğrulanmış yedek yüklenir.') : t('Uzak depolama tanımlı değil; yedekler sunucuda tutulur.'));
  }

  function runSize(run) {
    var value = bytes(run.bytes);
    return run.backup_type === 'incremental' ? '+' + value : value;
  }

  function statusCell(run) {
    var warn = (run.warnings || []).length > 0;
    if (run.status === 'failed') return '<span class="pill bad" title="' + esc(t('Başarısız')) + '">✕ ' + esc(t('Başarısız')) + '</span>';
    if (run.status === 'queued' || run.status === 'running') return '<span class="pill warn">… ' + esc(label(run.status)) + '</span>';
    if (warn) return '<span class="pill warn" title="' + esc(t('Uyarılarla tamamlandı')) + '">! ' + esc(t('Uyarı')) + '</span>';
    return '<span class="pill ok" title="' + esc(label(run.status)) + '">✓ ' + esc(label(run.status)) + '</span>';
  }

  function chainDependents(runs, ids) {
    var wanted = {};
    ids.forEach(function (id) { wanted[id] = true; });
    var out = [];
    (runs || []).forEach(function (run) {
      if (wanted[run.id] || !run.chain_id || run.pruned_at) return;
      var parentSelected = (runs || []).some(function (other) {
        return wanted[other.id] && other.chain_id === run.chain_id && other.snapshot && run.snapshot &&
          other.snapshot < run.snapshot;
      });
      if (parentSelected) out.push(run);
    });
    return out;
  }

  function managerHtml(state) {
    var runs = (state.runs || []).filter(function (run) { return run.status !== 'pruned' && !run.pruned_at; });
    var totals = state.totals || { count: 0, bytes: 0 };
    var schedule = state.schedule || {};
    var warned = runs.filter(function (run) { return (run.warnings || []).length > 0; });
    var selectedCount = Object.keys(state.selected || {}).filter(function (key) { return state.selected[key]; }).length;
    var when = schedule.enabled === false ? t('Çizelge kapalı') :
      t('Çizelge: {siklik} {saat} ({dilim}) · {tur}', {
        siklik: { daily: t('her gün'), weekly: t('her hafta'), monthly: t('her ay') }[schedule.frequency] || t('her gün'),
        saat: schedule.time || schedule.daily_at || '—', dilim: schedule.timezone || 'UTC',
        tur: schedule.incremental ? t('artımlı') : t('tam')
      });
    /* Liste: KatmanTable (views/table.js); sayfa/sıralama değişince
     * state.tablePaint (adminView.bind) satır düğmelerini yeniden bağlar. */
    var table = KatmanTable.html({
      id: 'backup-runs', rows: runs, caption: N_('Yedekler'), onPaint: state.tablePaint,
      search: { placeholder: N_('Snapshot, açıklama veya konum ara') },
      searchText: function (run) { return run.snapshot || ''; },
      sort: { key: 'started_at', dir: 'desc' },
      empty: '<p class="muted">' + esc(state.loaded ? t('Yedek yok. “Yedekle” ile ilk yedeği alın.') : t('Yedekler yükleniyor…')) + '</p>',
      columns: [
        { key: '', mobileLabel: N_('Seç'), headHtml: '<input type="checkbox" data-mgr-select-all aria-label="' + esc(t('Tümünü seç')) + '">', render: function (run) {
          return '<input type="checkbox" data-mgr-select="' + esc(run.id) + '" aria-label="' + esc(t('Seç')) + '"' +
            (state.selected[run.id] ? ' checked' : '') + (run.status === 'queued' || run.status === 'running' ? ' disabled' : '') + '>';
        } },
        { key: 'status', label: N_('Durum'), value: function (run) { return label(run.status); }, render: statusCell },
        { key: 'started_at', label: N_('Oluşturulma'), type: 'date', searchable: false,
          render: function (run) { return esc(date(run.started_at)) + '<br><small class="muted">' + esc(run.snapshot || '—') + '</small>'; } },
        { key: 'comment', label: N_('Açıklama'), value: function (run) {
          return run.trigger === 'customer' ? t('Müşteri yedeği') + (run.comment && run.comment !== 'Müşteri yedeği' ? ' · ' + run.comment : '') : (run.comment || (run.trigger === 'schedule' ? t('Zamanlanmış') : '—'));
        } },
        { key: 'backup_type', label: N_('Tür'), value: function (run) { return t(TYPE_LABEL[run.backup_type] || N_('Tam')); } },
        { key: 'storage', label: N_('Konum'), value: function (run) { return t(STORAGE_LABEL[run.storage] || N_('Sunucu')); } },
        { key: 'bytes', label: N_('Boyut'), type: 'number', searchable: false, value: function (run) { return run.bytes; }, render: function (run) { return esc(runSize(run)); } },
        { key: '', label: N_('İşlem'), className: 'row-actions', searchable: false, render: function (run) {
          return '<button type="button" class="quiet" data-mgr-restore="' + esc(run.id) + '"' +
            (['succeeded', 'verified'].indexOf(run.status) >= 0 ? '' : ' disabled') + '>' + esc(t('Geri yükle')) + '</button> ' +
            '<button type="button" class="quiet" data-run-detail="' + esc(run.id) + '">' + esc(t('Artefaktlar')) + '</button>' +
            ((run.warnings || []).length || run.error_detail ? ' <button type="button" class="quiet" data-mgr-log="' + esc(run.id) + '">' + esc(t('Günlük')) + '</button>' : '');
        } }
      ]
    });
    return '<section class="panel" data-backup-manager><div class="row"><div><h2>' + esc(t('Yedekleme Yöneticisi')) + '</h2>' +
      '<p class="muted">' + esc(when) + '</p></div></div>' +
      (warned.length ? '<div class="notice"><strong>' + esc(t('Bazı yedekler uyarılarla tamamlandı')) + '</strong><p>' +
        esc(t('{n} yedekte uyarı var. Ayrıntılar için günlüğü açın.', { n: warned.length })) + '</p>' +
        '<button type="button" class="quiet" data-mgr-log="' + esc(warned[0].id) + '">' + esc(t('Günlüğü görüntüle')) + '</button></div>' : '') +
      '<div class="row mgr-toolbar">' +
      '<button type="button" class="primary" data-mgr="backup">' + esc(t('Yedekle')) + '</button>' +
      '<button type="button" class="quiet" data-mgr="schedule">' + esc(t('Çizelge')) + '</button>' +
      '<button type="button" class="quiet" data-mgr="retention">' + esc(t('Saklama')) + '</button>' +
      '<button type="button" class="quiet" data-mgr="settings">' + esc(t('Ayarlar')) + '</button>' +
      '<button type="button" class="quiet" data-mgr="delete"' + (selectedCount ? '' : ' disabled') + '>' +
      esc(selectedCount ? t('Sil ({n})', { n: selectedCount }) : t('Sil')) + '</button></div>' +
      '<p class="muted">' + esc(t('Toplam {n} yedek · {boyut}', { n: plain(totals.count), boyut: bytes(totals.bytes) })) + '</p>' +
      table + '</section>';
  }

  function managerController(state, reload) {
    function remote() { return Boolean(state.config && state.config.remote_configured); }
    function findRun(id) { return (state.runs || []).find(function (run) { return String(run.id) === String(id); }); }

    function openBackup() {
      var schedule = (state.config && state.config.schedule) || {};
      uiOpenModal({
        eyebrow: t('YEDEKLE'), title: t('Şimdi yedekle'), size: 'wide',
        body: '<form data-modal-form id="bk-run">' + contentFields(schedule.content) +
          '<fieldset class="field"><legend>' + esc(t('Yedek türü')) + '</legend>' +
          '<label class="row"><input type="radio" name="type" value="full" checked> ' + esc(t('Tam')) + '</label>' +
          '<label class="row"><input type="radio" name="type" value="incremental"> ' + esc(t('Artımlı')) + '</label>' +
          '<small class="muted">' + esc(t(INCREMENTAL_HELP)) + '</small></fieldset>' +
          fieldHtml(t('Açıklama'), '<input name="comment" maxlength="200" autocomplete="off">', t('En fazla 200 karakter; listede görünür.')) +
          excludeFields(false, []) + storageField(schedule.storage, remote()) +
          '<p class="form-error" role="alert" hidden></p></form>',
        footer: '<button type="button" class="quiet" data-modal-action="cancel">' + esc(t('Vazgeç')) + '</button>' +
          '<button type="submit" form="bk-run" class="primary">' + esc(t('Yedeklemeyi başlat')) + '</button>',
        onAction: function (action) { if (action === 'cancel') uiCloseModal(); },
        onSubmit: function (form, host) {
          var content = readContent(form);
          if (!CONTENT.some(function (item) { return content[item[0]]; })) { uiFormError(host, t('En az bir içerik türü seçin.')); return; }
          var patterns = readPatterns(form);
          if (patterns.length > 50) { uiFormError(host, t('En fazla 50 hariç tutma kalıbı girilebilir.')); return; }
          var type = form.querySelector('input[name="type"]:checked');
          api('/admin/backups/run', 'POST', {
            content: content, type: type ? type.value : 'full', comment: form.elements.comment.value.trim(),
            exclude_logs: form.elements.exclude_logs.checked, exclude_patterns: patterns,
            storage: form.elements.storage.value
          }).then(function () {
            uiCloseModal(); tell(t('Yedekleme sıraya alındı.')); reload();
          }).catch(function (error) { uiFormError(host, error.message); });
        }
      });
    }

    function openSchedule() {
      var s = (state.config && state.config.schedule) || {};
      var days = [];
      for (var day = 1; day <= 28; day += 1) days.push([String(day), String(day)]);
      uiOpenModal({
        eyebrow: t('ÇİZELGE'), title: t('Zamanlanmış yedekleme'), size: 'wide',
        body: '<form data-modal-form id="bk-schedule">' +
          checkHtml('enabled', t('Zamanlanmış yedeklemeyi etkinleştir'), s.enabled !== false) +
          '<div class="wizard-grid">' +
          fieldHtml(t('Sıklık'), selectHtml('frequency', [['daily', t('Günlük')], ['weekly', t('Haftalık')], ['monthly', t('Aylık')]], s.frequency || 'daily')) +
          fieldHtml(t('Saat'), '<input type="time" name="time" required value="' + esc(s.time || '03:40') + '">', t('Europe/Istanbul saati.')) +
          fieldHtml(t('Haftanın günü'), selectHtml('weekday', choices(WEEKDAYS), String(s.weekday || 7)), t('Haftalık için.')) +
          fieldHtml(t('Ayın günü'), selectHtml('monthday', days, String(s.monthday || 1)), t('Aylık için (1–28).')) +
          '</div>' +
          checkHtml('incremental', t('Artımlı yedekleme kullan'), Boolean(s.incremental)) +
          '<small class="muted">' + esc(t(INCREMENTAL_HELP)) + '</small>' +
          fieldHtml(t('Tam yedek sıklığı'), selectHtml('full_every', [['weekly', t('Her hafta bir tam yedek')], ['monthly', t('Her ay bir tam yedek')]], s.full_every || 'weekly')) +
          contentFields(s.content) + excludeFields(Boolean(s.exclude_logs), s.exclude_patterns) +
          storageField(s.storage, remote()) +
          '<p class="muted">' + esc(t('Kaç yedeğin saklanacağı “Saklama” bölümünden ayarlanır.')) + '</p>' +
          '<p class="form-error" role="alert" hidden></p></form>',
        footer: '<button type="button" class="quiet" data-modal-action="cancel">' + esc(t('Vazgeç')) + '</button>' +
          '<button type="submit" form="bk-schedule" class="primary">' + esc(t('Çizelgeyi kaydet')) + '</button>',
        onAction: function (action) { if (action === 'cancel') uiCloseModal(); },
        onSubmit: function (form, host) {
          var content = readContent(form);
          if (!CONTENT.some(function (item) { return content[item[0]]; })) { uiFormError(host, t('En az bir içerik türü seçin.')); return; }
          var patterns = readPatterns(form);
          if (patterns.length > 50) { uiFormError(host, t('En fazla 50 hariç tutma kalıbı girilebilir.')); return; }
          api('/admin/backups/schedule', 'PUT', {
            enabled: form.elements.enabled.checked, frequency: form.elements.frequency.value,
            time: form.elements.time.value, weekday: Number(form.elements.weekday.value),
            monthday: Number(form.elements.monthday.value), incremental: form.elements.incremental.checked,
            full_every: form.elements.full_every.value, content: content,
            exclude_logs: form.elements.exclude_logs.checked, exclude_patterns: patterns,
            storage: form.elements.storage.value, max_full_backups: s.max_full_backups || null
          }).then(function (data) {
            state.config = data; uiCloseModal(); tell(t('Çizelge kaydedildi.')); reload();
          }).catch(function (error) { uiFormError(host, error.message); });
        }
      });
    }

    function policyFields(prefix, title, policy, help) {
      policy = policy || {};
      var mode = policy.mode || 'gfs';
      return '<fieldset class="retention-policy"><legend>' + esc(title) + '</legend>' +
        '<p class="muted">' + esc(help) + '</p>' +
        fieldHtml(t('Saklama kuralı'), selectHtml(prefix + '_mode', [['count', t('En fazla N tam yedek (Plesk gibi)')],
          ['gfs', t('Günlük / haftalık / aylık')]], mode)) +
        '<div class="wizard-grid">' +
        fieldHtml(t('En fazla tam yedek'), '<input type="number" name="' + prefix + '_max_full" min="1" max="100" value="' +
          esc(policy.max_full || 4) + '">', t('Bir tam yedek, ona bağlı artımlılarla birlikte silinir.')) +
        fieldHtml(t('Günlük'), '<input type="number" name="' + prefix + '_daily" min="0" max="3650" value="' + esc(policy.daily === undefined ? 7 : policy.daily) + '">', t('Son kaç günün yedeği.')) +
        fieldHtml(t('Haftalık'), '<input type="number" name="' + prefix + '_weekly" min="0" max="520" value="' + esc(policy.weekly === undefined ? 4 : policy.weekly) + '">', t('Kaç haftanın yedeği.')) +
        fieldHtml(t('Aylık'), '<input type="number" name="' + prefix + '_monthly" min="0" max="120" value="' + esc(policy.monthly === undefined ? 3 : policy.monthly) + '">', t('Kaç ayın yedeği.')) +
        '</div></fieldset>';
    }

    function readPolicy(form, prefix) {
      var mode = form.elements[prefix + '_mode'].value;
      var out = {
        mode: mode,
        daily: Number(form.elements[prefix + '_daily'].value || 0),
        weekly: Number(form.elements[prefix + '_weekly'].value || 0),
        monthly: Number(form.elements[prefix + '_monthly'].value || 0)
      };
      if (mode === 'count') out.max_full = Number(form.elements[prefix + '_max_full'].value || 0);
      return out;
    }

    function openRetention() {
      var r = (state.config && state.config.retention) || {};
      var disk = r.disk || {};
      var usage = t('Sunucudaki yedekler: {boyut}', { boyut: bytes(r.local_bytes || 0) }) +
        (disk.free_bytes !== null && disk.free_bytes !== undefined ? ' · ' + t('Diskte boş: {boyut}', {
          boyut: bytes(disk.free_bytes) + (disk.total_bytes ? ' / ' + bytes(disk.total_bytes) : '') }) : '');
      uiOpenModal({
        eyebrow: t('SAKLAMA'), title: t('Yedek saklama kuralları'), size: 'wide',
        body: '<form data-modal-form id="bk-retention">' +
          '<p class="muted">' + esc(usage) + '</p>' +
          policyFields('local', t('Sunucuda'), r.local,
            t('Sunucudaki yedekler hızlı geri yükleme içindir; kısa tutmak diski korur.')) +
          (remote() ? policyFields('remote', t('Uzak depolamada (R2)'), r.remote,
            t('Uzak depolama uzun saklama içindir; sunucu bozulsa da yedekler burada kalır.')) :
            '<p class="muted">' + esc(t('Uzak depolama tanımlı değil.')) + '</p>') +
          fieldHtml(t('Sunucuda yedekler en fazla (GB)'), '<input type="number" name="max_local_gb" min="0" max="100000" value="' +
            esc(r.max_local_gb || '') + '">',
            t('Boş bırakılırsa sınır yok. Aşılırsa en eski yedekler (uzak kopyası varsa) sunucudan silinir; en yeni yedek her zaman kalır.')) +
          '<p class="form-error" role="alert" hidden></p></form>',
        footer: '<button type="button" class="quiet" data-modal-action="cancel">' + esc(t('Vazgeç')) + '</button>' +
          '<button type="submit" form="bk-retention" class="primary">' + esc(t('Kaydet')) + '</button>',
        onAction: function (action) { if (action === 'cancel') uiCloseModal(); },
        onSubmit: function (form, host) {
          var local = readPolicy(form, 'local');
          var far = remote() ? readPolicy(form, 'remote') : (r.remote || { mode: 'gfs', daily: 7, weekly: 4, monthly: 3 });
          var bad = [local, far].some(function (p) {
            return p.mode === 'count' ? !(p.max_full >= 1 && p.max_full <= 100) : (p.daily + p.weekly + p.monthly) < 1;
          });
          if (bad) { uiFormError(host, t('Her depolama için en az bir yedek saklanmalı (tam yedek sayısı 1–100).')); return; }
          if (far.mode !== 'count') delete far.max_full;
          var gb = form.elements.max_local_gb.value;
          api('/admin/backups/retention', 'PUT', {
            local: local, remote: { mode: far.mode, daily: far.daily, weekly: far.weekly, monthly: far.monthly, max_full: far.max_full },
            max_local_gb: gb ? Number(gb) : null
          }).then(function (data) {
            state.config = data; uiCloseModal(); tell(t('Saklama kuralları kaydedildi.'));
          }).catch(function (error) { uiFormError(host, error.message); });
        }
      });
    }

    function openSettings() {
      var s = (state.config && state.config.settings) || {};
      uiOpenModal({
        eyebrow: t('AYARLAR'), title: t('Yedekleme ayarları'),
        body: '<form data-modal-form id="bk-settings">' +
          fieldHtml(t('Sıkıştırma'), selectHtml('compression', choices(COMPRESSION), s.compression || 'fast'), t('Daha yüksek sıkıştırma daha küçük yedek ama daha uzun süre demektir.')) +
          checkHtml('low_priority', t('Yedeklemeyi düşük öncelikle çalıştır'), Boolean(s.low_priority), t('(sitelerin yavaşlamaması için)')) +
          fieldHtml(t('En az boş disk alanı (MB)'), '<input type="number" name="min_free_mb" min="0" max="10485760" value="' +
            esc(s.min_free_mb === undefined ? 2048 : s.min_free_mb) + '">', t('Bu değerin altında yedekleme başlamaz.')) +
          checkHtml('keep_local_on_remote_failure', t('Uzak depolamaya yükleme başarısız olursa yerelde sakla'), s.keep_local_on_remote_failure !== false) +
          '<p class="muted">' + esc(t('Şifreleme ayarları bu sayfadaki “Yedek şifreleme” bölümündedir.')) + '</p>' +
          '<p class="form-error" role="alert" hidden></p></form>',
        footer: '<button type="button" class="quiet" data-modal-action="cancel">' + esc(t('Vazgeç')) + '</button>' +
          '<button type="submit" form="bk-settings" class="primary">' + esc(t('Ayarları kaydet')) + '</button>',
        onAction: function (action) { if (action === 'cancel') uiCloseModal(); },
        onSubmit: function (form, host) {
          api('/admin/backups/settings', 'PUT', {
            compression: form.elements.compression.value, low_priority: form.elements.low_priority.checked,
            min_free_mb: Number(form.elements.min_free_mb.value || 0),
            keep_local_on_remote_failure: form.elements.keep_local_on_remote_failure.checked
          }).then(function (data) {
            state.config = data; uiCloseModal(); tell(t('Ayarlar kaydedildi.'));
          }).catch(function (error) { uiFormError(host, error.message); });
        }
      });
    }

    function openDelete() {
      var ids = Object.keys(state.selected).filter(function (key) { return state.selected[key]; });
      if (!ids.length) return;
      var chosen = ids.map(findRun).filter(Boolean);
      var dependents = chainDependents(state.runs, ids);
      var list = chosen.map(function (run) {
        return '<li>' + esc(date(run.started_at)) + ' · ' + esc(t(TYPE_LABEL[run.backup_type] || N_('Tam'))) +
          (run.comment ? ' · ' + esc(run.comment) : '') + '</li>';
      }).join('');
      var dependentList = dependents.map(function (run) {
        return '<li>' + esc(date(run.started_at)) + ' · ' + esc(run.snapshot || run.id) +
          (run.comment ? ' · ' + esc(run.comment) : '') + '</li>';
      }).join('');
      uiOpenModal({
        eyebrow: t('SİL'), title: t('Yedekleri sil'),
        body: '<p>' + esc(t('Aşağıdaki yedekler sunucudan ve uzak depolamadan kalıcı olarak silinecek:')) + '</p><ul>' + list + '</ul>' +
          (dependents.length ? notice(t('Bağlı artımlı yedekler var'),
            t('Bu artımlı yedekler seçilen yedeklere bağlı; onlar olmadan geri yüklenemezler. Silmek için bunlar da silinmelidir:'), true) +
            '<ul>' + dependentList + '</ul>' : '') +
          '<p class="form-error" role="alert" hidden></p>',
        footer: '<button type="button" class="quiet" data-modal-action="cancel">' + esc(t('Vazgeç')) + '</button>' +
          '<button type="button" class="danger" data-modal-action="delete">' +
          esc(dependents.length ? t('Bağlı yedeklerle birlikte sil') : t('Sil')) + '</button>',
        onAction: function (action, host, button) {
          if (action === 'cancel') { uiCloseModal(); return; }
          if (action !== 'delete') return;
          button.disabled = true;
          api('/admin/backups/delete', 'POST', { run_ids: ids, include_dependents: dependents.length > 0 }).then(function () {
            state.selected = {}; uiCloseModal(); tell(t('Yedekler silindi.')); reload();
          }).catch(function (error) { button.disabled = false; uiFormError(host, error.message); });
        }
      });
    }

    function openLog(id) {
      var run = findRun(id);
      if (!run) return;
      var items = (run.warnings || []).map(function (item) { return '<li>' + esc(warningText(item)) + '</li>'; }).join('');
      uiOpenModal({
        eyebrow: t('GÜNLÜK'), title: t('{tarih} yedeği', { tarih: date(run.started_at) }),
        body: '<p class="muted">' + esc(run.snapshot || run.id) + ' · ' + esc(label(run.status)) + '</p>' +
          (items ? '<h3>' + esc(t('Uyarılar')) + '</h3><ul>' + items + '</ul>' : '') +
          (run.error_detail ? notice(t('Hata'), run.error_detail, true) : '') +
          (!items && !run.error_detail ? '<p class="muted">' + esc(t('Kayıtlı uyarı yok.')) + '</p>' : ''),
        footer: '<button type="button" class="quiet" data-modal-action="cancel">' + esc(t('Kapat')) + '</button>',
        onAction: function () { uiCloseModal(); }
      });
    }

    function restoreTargets(contents, scope) {
      if (scope === 'site') return contents.sites.map(function (item) { return [item.id, item.domain || item.id]; });
      if (scope === 'subscription') return contents.subscriptions.map(function (item) { return [item.id, item.label]; });
      if (scope === 'database') return contents.databases.map(function (name) { return [name, name]; });
      if (scope === 'mail') return contents.mail.map(function (name) { return [name, name]; });
      return [];
    }

    function openRestore(id) {
      var run = findRun(id);
      if (!run) return;
      api('/admin/backups/' + encodeURIComponent(run.id) + '/contents').then(function (contents) {
        var scope = 'site';
        function body() {
          var targets = restoreTargets(contents, scope);
          var confirmText = scope === 'all' || scope === 'subscription' ? (run.snapshot || '') : '';
          return '<form data-modal-form id="bk-restore">' +
            '<p class="muted">' + esc(date(run.started_at)) + ' · ' + esc(t(TYPE_LABEL[run.backup_type] || N_('Tam'))) +
            ' · ' + esc(run.snapshot || '') + '</p>' +
            fieldHtml(t('Ne geri yüklensin?'), selectHtml('scope', [['all', t('Her şey (tüm siteler ve posta)')],
              ['subscription', t('Abonelik'), !contents.subscriptions.length], ['site', t('Site'), !contents.sites.length],
              ['database', t('Veritabanı'), !contents.databases.length], ['mail', t('Posta alan adı'), !contents.mail.length]], scope, 'data-restore-scope')) +
            (scope !== 'all' ? fieldHtml(t(SCOPE_LABEL[scope]), selectHtml('target', targets, targets.length ? targets[0][0] : '', 'data-restore-target')) : '') +
            (scope === 'all' || scope === 'subscription' || scope === 'site'
              ? checkHtml('files', t('Dosyalar'), true) + checkHtml('db', t('Veritabanları'), true) : '') +
            notice(t('Geri yükleme mevcut veriyi değiştirir'), t('Her site ve posta alan adı için önce geri dönüş kopyası alınır; başarısız olursa önceki durum geri yüklenir. Sunucu yapılandırması bu işlemle geri yüklenmez.')) +
            fieldHtml(confirmText ? t('Onaylamak için yedek kimliğini yazın: {kimlik}', { kimlik: confirmText }) :
              scope === 'site' ? t('Onaylamak için sitenin alan adını yazın') : t('Onaylamak için seçilen öğenin adını yazın'),
              '<input name="confirm" autocomplete="off" spellcheck="false" maxlength="253" required>') +
            '<p class="form-error" role="alert" hidden></p></form>';
        }
        function bindScope(host) {
          var select = host.querySelector('[data-restore-scope]');
          if (select) select.onchange = function () {
            scope = select.value;
            host.querySelector('.modal-body').innerHTML = body();
            bindScope(host);
            var form = host.querySelector('[data-modal-form]');
            form.onsubmit = function (event) { event.preventDefault(); submit(form, host); };
          };
        }
        function submit(form, host) {
          var payload = { scope: scope, confirm: form.elements.confirm.value.trim() };
          if (scope !== 'all') payload.target = form.elements.target ? form.elements.target.value : '';
          if (form.elements.files) payload.files = form.elements.files.checked;
          if (form.elements.db) payload.db = form.elements.db.checked;
          api('/admin/backups/' + encodeURIComponent(run.id) + '/restore', 'POST', payload).then(function (data) {
            uiCloseModal(); tell(t('Geri yükleme başlatıldı.'));
            state.job = data.id; state.jobResult = { status: 'queued', phases: [] };
            reload();
          }).catch(function (error) { uiFormError(host, error.message); });
        }
        uiOpenModal({
          eyebrow: t('GERİ YÜKLE'), title: t('Yedekten geri yükle'), size: 'wide',
          body: body(),
          footer: '<button type="button" class="quiet" data-modal-action="cancel">' + esc(t('Vazgeç')) + '</button>' +
            '<button type="submit" form="bk-restore" class="primary">' + esc(t('Geri yüklemeyi başlat')) + '</button>',
          onAction: function (action) { if (action === 'cancel') uiCloseModal(); },
          onSubmit: submit
        });
        var host = document.querySelector('#modal-root');
        if (host) bindScope(host);
      }).catch(function (error) { tell(error.message, true); });
    }

    function bind(root) {
      root.querySelectorAll('[data-mgr]').forEach(function (button) {
        button.onclick = function () {
          var action = button.getAttribute('data-mgr');
          if (action === 'backup') openBackup();
          else if (action === 'schedule') openSchedule();
          else if (action === 'settings') openSettings();
          else if (action === 'retention') openRetention();
          else if (action === 'delete') openDelete();
        };
      });
      root.querySelectorAll('[data-mgr-select]').forEach(function (input) {
        input.onchange = function () {
          state.selected[input.getAttribute('data-mgr-select')] = input.checked;
          var button = root.querySelector('[data-mgr="delete"]');
          var count = Object.keys(state.selected).filter(function (key) { return state.selected[key]; }).length;
          if (button) { button.disabled = !count; button.textContent = count ? t('Sil ({n})', { n: count }) : t('Sil'); }
        };
      });
      var all = root.querySelector('[data-mgr-select-all]');
      if (all) all.onchange = function () {
        root.querySelectorAll('[data-mgr-select]').forEach(function (input) {
          if (input.disabled) return;
          input.checked = all.checked;
          state.selected[input.getAttribute('data-mgr-select')] = all.checked;
        });
        var button = root.querySelector('[data-mgr="delete"]');
        var count = Object.keys(state.selected).filter(function (key) { return state.selected[key]; }).length;
        if (button) { button.disabled = !count; button.textContent = count ? t('Sil ({n})', { n: count }) : t('Sil'); }
      };
      root.querySelectorAll('[data-mgr-restore]').forEach(function (button) {
        button.onclick = function () { openRestore(button.getAttribute('data-mgr-restore')); };
      });
      root.querySelectorAll('[data-mgr-log]').forEach(function (button) {
        button.onclick = function () { openLog(button.getAttribute('data-mgr-log')); };
      });
    }
    return { bind: bind };
  }

  function hasSiteFiles(names) {
    return names.some(function (name) {
      return name === 'sites.tar.zst' || (/\.tar\.zst$/.test(name) && (name.indexOf('site-') === 0 || name.indexOf('sites-') === 0));
    });
  }

  function adminView(ctx) {
    var state = {
      destroyed: false, busy: false, error: '', runs: [], runId: '', artifacts: [],
      sites: [], siteId: '', siteData: null, selectedRun: null, scopeFiles: true,
      scopeDb: true, confirm: '', preflight: null, job: '', jobResult: null,
      remote: null, remotePrefix: 'runs', history: [], timer: null,
      enc: null, encForm: false, encBusy: false, encError: '', encNote: '',
      selected: {}, totals: null, schedule: null, config: null,
      loaded: false, listTimer: null
    };
    var root = null;
    var manager = managerController(state, function () { loadAll(); if (state.job) pollJob(); });
    state.tablePaint = function () { bind(); };

    /* Optional at-rest encryption: off by default; the superadmin sets a
     * passphrase (never stored; the key is derived from it on the server). */
    function encryptionHtml() {
      var enc = state.enc;
      if (!enc) return '';
      var on = Boolean(enc.enabled);
      var head = '<section class="panel" data-enc-panel><div class="row"><div><h2>' + esc(t('Yedek şifreleme')) + ' ' +
        '<span class="pill ' + (on ? 'ok' : '') + '">' + esc(on ? t('Açık') : t('Kapalı')) + '</span></h2><p class="muted">' +
        esc(on ? (enc.passphrase
          ? t('Yeni yedekler şifreleniyor (anahtar parolanızdan türetildi). Anahtar: {kimlik}.', { kimlik: enc.key_id || '—' })
          : t('Yeni yedekler şifreleniyor (anahtar dosyası). Anahtar: {kimlik}.', { kimlik: enc.key_id || '—' }))
          : t('Yedekler şifresiz tutuluyor. Açarsanız yeni yedekler belirlediğiniz parolayla şifrelenir.')) +
        '</p></div></div>';
      var body = '';
      if (state.encError) body += notice(t('Ayar uygulanamadı'), state.encError, true);
      if (state.encNote) body += '<div class="notice"><p>' + esc(state.encNote) + '</p></div>';
      if (state.encForm) {
        body += '<div class="wizard-grid">' +
          '<label class="field"><span>' + esc(t('Parola')) + '</span><input type="password" data-enc-pass minlength="12" maxlength="256" autocomplete="new-password"></label>' +
          '<label class="field"><span>' + esc(t('Parola (tekrar)')) + '</span><input type="password" data-enc-pass2 minlength="12" maxlength="256" autocomplete="new-password"></label></div>' +
          '<ul class="imp-list"><li>' + esc(t('En az 12 karakter. Parola sunucuda saklanmaz.')) + '</li>' +
          '<li>' + esc(t('Parolayı unutursanız şifreli yedekler açılamaz; güvenli bir yerde (ör. parola yöneticisi) saklayın.')) + '</li>' +
          '<li>' + esc(t('Sunucu değişirse yedekler bu parolayla yeni sunucuda açılır.')) + '</li>' +
          '<li>' + esc(t('Parola değişince eski yedekler eski anahtarlarıyla açılabilir kalır.')) + '</li></ul>' +
          '<div class="row"><button type="button" class="quiet" data-enc-cancel' + (state.encBusy ? ' disabled' : '') + '>' + esc(t('Vazgeç')) + '</button>' +
          '<button type="button" class="primary" data-enc-save' + (state.encBusy ? ' disabled' : '') + '>' + esc(on ? t('Parolayı değiştir') : t('Şifrelemeyi aç')) + '</button></div>';
      } else {
        var actions = [];
        if (on) {
          actions.push('<button type="button" class="quiet" data-enc-form>' + esc(t('Parolayı değiştir')) + '</button>');
          actions.push('<button type="button" class="quiet" data-enc-off' + (enc.remote_target || state.encBusy ? ' disabled' : '') + '>' + esc(t('Şifrelemeyi kapat')) + '</button>');
        } else {
          if (enc.key_present && enc.passphrase) actions.push('<button type="button" class="quiet" data-enc-reuse' + (state.encBusy ? ' disabled' : '') + '>' + esc(t('Önceki parolayla aç')) + '</button>');
          actions.push('<button type="button" class="primary" data-enc-form>' + esc(enc.key_present && enc.passphrase ? t('Yeni parolayla aç') : t('Şifrelemeyi aç')) + '</button>');
        }
        body += '<div class="row">' + actions.join('') + '</div>' +
          (on && enc.remote_target ? '<p class="footnote">' + esc(t('Sunucu dışı yedek hedefi tanımlı olduğu için şifreleme kapatılamaz.')) + '</p>' : '');
      }
      return head + body + '</section>';
    }

    function saveEncryption(payload, note) {
      state.encBusy = true;
      state.encError = '';
      paint();
      return api('/admin/backups/encryption', 'PUT', payload).then(function (data) {
        if (state.destroyed) return;
        state.enc = data;
        state.encForm = false;
        state.encNote = note;
      }).catch(function (error) {
        if (state.destroyed) return;
        state.encError = (error && error.message) || t('Ayar uygulanamadı.');
      }).then(function () {
        state.encBusy = false;
        if (!state.destroyed) paint();
      });
    }

    function bindEncryption() {
      root.querySelectorAll('[data-enc-form]').forEach(function (button) {
        button.onclick = function () { state.encForm = true; state.encError = ''; state.encNote = ''; paint(); };
      });
      var cancel = root.querySelector('[data-enc-cancel]');
      if (cancel) cancel.onclick = function () { state.encForm = false; state.encError = ''; paint(); };
      var save = root.querySelector('[data-enc-save]');
      if (save) save.onclick = function () {
        var pass = root.querySelector('[data-enc-pass]').value;
        var pass2 = root.querySelector('[data-enc-pass2]').value;
        if (pass.length < 12) { state.encError = t('Parola en az 12 karakter olmalı.'); paint(); return; }
        if (pass !== pass2) { state.encError = t('Parolalar eşleşmiyor.'); paint(); return; }
        saveEncryption({ enabled: true, passphrase: pass, passphrase_confirm: pass2 },
          t('Şifreleme açık. Bundan sonraki yedekler bu parolayla şifrelenecek; parolayı güvenli bir yerde saklayın.'));
      };
      var reuse = root.querySelector('[data-enc-reuse]');
      if (reuse) reuse.onclick = function () {
        saveEncryption({ enabled: true }, t('Şifreleme önceki parolanın anahtarıyla yeniden açıldı.'));
      };
      var off = root.querySelector('[data-enc-off]');
      if (off) off.onclick = function () {
        saveEncryption({ enabled: false },
          t('Şifreleme kapalı. Yeni yedekler şifresiz alınır; önceki şifreli yedekler anahtarları sunucuda kaldığı için açılabilir.'));
      };
    }

    function paint() {
      if (!root || state.destroyed) return;
      var run = state.runs.find(function (item) { return String(item.id) === String(state.runId); });
      var site = state.sites.find(function (item) { return String(item.id) === String(state.siteId); });
      root.innerHTML = '<div class="pagehead"><div><p class="eyebrow">' + esc(t('YEDEKLER')) + '</p><h1>' + esc(t('Yedekleme Yöneticisi')) + '</h1>' +
        '<p class="muted">' + esc(t('Tam ve artımlı sunucu yedekleri, çizelge, uzak depolama ve geri yükleme.')) + '</p></div>' +
        '<div class="page-actions"><button type="button" class="quiet" data-refresh="1">' + esc(t('Yenile')) + '</button></div></div>' +
        (state.error ? notice(t('İşlem tamamlanamadı'), state.error, true) : '') +
        managerHtml(state) +
        (state.runId ? '<section class="panel"><div class="row"><div><h2>' + esc(t('Artefaktlar')) + '</h2><p class="muted">' + esc(t('Seçili yedeğin dosyaları.')) + '</p></div></div>' +
          '<div class="detail-head"><div><span class="muted">' + esc(t('Seçili çalışma')) + '</span><strong>' +
          esc((run && run.snapshot) || state.runId) + '</strong></div><div><span class="muted">' + esc(t('Durum')) + '</span>' +
          (run ? pill(run.status) : '—') + '</div></div><div class="tablewrap"><table><thead><tr><th>' + esc(t('Artefakt')) + '</th><th>' + esc(t('Tür')) + '</th><th>' + esc(t('Boyut')) + '</th><th>' + esc(t('Site')) + '</th><th>' + esc(t('Şifreleme')) + '</th><th>' + esc(t('İndirme')) + '</th></tr></thead><tbody>' +
          artifactRows(state.artifacts) + '</tbody></table></div></section>' : '') +
        encryptionHtml() +
        '<section class="panel"><div class="row"><div><h2>' + esc(t('Site bazlı geri yükleme')) + '</h2><p class="muted">' + esc(t('Dosya, veritabanı veya ikisini birlikte geri yükleyin. Her işlem öncesi geri dönüş kopyası alınır.')) + '</p></div></div>' +
        siteSelect(state.sites, state.siteId) +
        (site ? (state.siteData ? sitePanel(site, state.siteData, state) : '<p class="empty">' + esc(t('Site yedekleri yükleniyor…')) + '</p>') : '') +
        '</section>' +
        '<section class="panel"><div class="row"><div><h2>' + esc(t('Uzak yedek tarayıcısı')) + '</h2><p class="muted">' + esc(t('S3/rclone hedefindeki çalışmalar. İndirme işlemi doğrulanmış kopyayı yerel dizine alır.')) + '</p></div>' +
        '<button type="button" class="quiet" data-remote-refresh="1">' + esc(t('Uzak hedefi tara')) + '</button></div>' +
        '<div class="row"><label class="field"><span>' + esc(t('Önek')) + '</span><input type="text" data-remote-prefix maxlength="64" value="' + esc(state.remotePrefix) + '" placeholder="runs"></label></div>' +
        (state.remote ? (state.remote.configured === false ? notice(t('Uzak hedef yapılandırılmamış'), t('Yerel hedef etkin. Uzak tarama için backup.json içinde S3/rclone hedefi tanımlayın.')) :
          '<div class="tablewrap"><table><thead><tr><th>' + esc(t('Çalışma')) + '</th><th>' + esc(t('Boyut')) + '</th><th>' + esc(t('Durum')) + '</th><th>' + esc(t('Artefakt')) + '</th><th>' + esc(t('İşlem')) + '</th></tr></thead><tbody>' +
          ((state.remote.runs || []).length ? state.remote.runs.map(function (item) {
            return '<tr><td>' + esc(item.snapshot) + '</td>' + bytesCell(item.bytes) + '<td>' +
              (item.complete ? '<span class="pill">' + esc(t('Tam')) + '</span>' : '<span class="pill bad">' + esc(t('Eksik')) + '</span>') + '</td><td>' +
              esc(item.artifact_count) + '<br><small class="muted">' +
              esc((item.artifacts || []).slice(0, 6).map(function (art) { return art.name; }).join(', ')) +
              '</small></td><td><button type="button" class="quiet" data-remote-pull="' +
              esc(item.snapshot) + '">' + esc(t('Yerele indir')) + '</button></td></tr>';
          }).join('') : '<tr><td colspan="5" class="muted">' + esc(t('Uzak çalışma bulunamadı.')) + '</td></tr>') +
          '</tbody></table></div>') : '<p class="muted">' + esc(t('Taramak için “Uzak hedefi tara” düğmesini kullanın.')) + '</p>') +
        (state.job ? '<div data-job="' + esc(state.job) + '">' + (state.jobResult ? jobHtml(state.jobResult) : '') + '</div>' : '') +
        '</section>' +
        '<section class="panel"><div class="row"><div><h2>' + esc(t('Geri yükleme geçmişi')) + '</h2><p class="muted">' + esc(t('Son 30 geri yükleme ve uzak indirme işi.')) + '</p></div></div>' +
        '<div class="tablewrap"><table><thead><tr><th>' + esc(t('Tarih')) + '</th><th>' + esc(t('İşlem')) + '</th><th>' + esc(t('Site')) + '</th><th>' + esc(t('Durum')) + '</th><th>' + esc(t('Sonuç')) + '</th></tr></thead><tbody>' +
        (state.history.length ? state.history.map(function (job) {
          var result = job.result || {};
          return '<tr><td>' + esc(date(job.created_at)) + '</td><td>' + esc(t(OPERATION[job.operation] || job.operation)) + '</td><td>' +
            esc(job.site_id || '—') + '</td><td>' + pill(job.status) + '</td><td>' +
            esc(result.scope || result.database || result.snapshot || result.error || '—') + '</td></tr>';
        }).join('') : '<tr><td colspan="5" class="muted">' + esc(t('Kayıt yok.')) + '</td></tr>') +
        '</tbody></table></div></section>';
      bind();
    }

    function bind() {
      bindEncryption();
      manager.bind(root);
      if (state.siteData) {
        bindSiteActions(root, {
          data: function () { return state.siteData; },
          reload: function () { loadSite(); },
          onJob: function (id) { state.job = id; state.jobResult = { status: 'queued', phases: [] }; paint(); pollJob(); }
        });
      }
      root.querySelectorAll('[data-refresh]').forEach(function (button) {
        button.onclick = function () { loadAll(); };
      });
      root.querySelectorAll('[data-run-detail]').forEach(function (button) {
        button.onclick = function () { state.runId = button.getAttribute('data-run-detail'); loadArtifacts(); };
      });
      var select = root.querySelector('[data-site-select]');
      if (select) select.onchange = function () {
        state.siteId = select.value; state.siteData = null; state.selectedRun = null;
        state.preflight = null; state.confirm = ''; state.job = ''; state.jobResult = null;
        state.error = '';
        if (state.siteId) loadSite(); else paint();
      };
      root.querySelectorAll('[data-restore-run]').forEach(function (button) {
        button.onclick = function () {
          var id = button.getAttribute('data-restore-run');
          state.selectedRun = (state.siteData.runs || []).find(function (run) { return String(run.id) === String(id); });
          var names = ((state.selectedRun && state.selectedRun.artifacts) || []).map(function (item) { return item.name; });
          state.scopeFiles = names.length ? hasSiteFiles(names) : true;
          state.scopeDb = names.some(function (name) { return name.indexOf('mariadb-') === 0; }) ||
            ((state.siteData.databases || []).length > 0);
          state.confirm = '';
          state.preflight = null; state.job = ''; state.jobResult = null; state.error = '';
          paint();
        };
      });
      root.querySelectorAll('[data-scope]').forEach(function (input) {
        input.onchange = function () {
          if (input.getAttribute('data-scope') === 'files') state.scopeFiles = input.checked;
          else state.scopeDb = input.checked;
          state.preflight = null;
          paint();
        };
      });
      var confirm = root.querySelector('[data-confirm]');
      if (confirm) confirm.oninput = function () {
        state.confirm = confirm.value;
        var start = root.querySelector('[data-restore-start]');
        var pre = state.preflight;
        var filesOk = !pre || pre.files.available;
        var dbOk = !pre || (pre.databases || []).some(function (row) { return row.available; });
        if (start) start.disabled = !state.selectedRun || !state.selectedRun.restoreable ||
          state.confirm !== state.siteData.site.domain || !(state.scopeFiles || state.scopeDb) ||
          (state.scopeFiles && !filesOk) || (state.scopeDb && !dbOk) || state.busy;
      };
      var preflight = root.querySelector('[data-preflight]');
      if (preflight) preflight.onclick = function () { preflightRestore(); };
      var start = root.querySelector('[data-restore-start]');
      if (start) start.onclick = function () { startRestore(); };
      var cancel = root.querySelector('[data-restore-cancel]');
      if (cancel) cancel.onclick = function () {
        state.selectedRun = null; state.preflight = null; state.job = ''; state.jobResult = null;
        state.confirm = ''; state.error = ''; paint();
      };
      root.querySelectorAll('[data-download]').forEach(function (link) {
        link.onclick = function (event) {
          if (link.getAttribute('data-download-ok') === '1') { link.removeAttribute('data-download-ok'); return true; }
          event.preventDefault();
          ask({ body: N_('Şifreli artefakt indirilsin mi? Dosya tarayıcıda çözülmez.'), confirmLabel: N_('İndir') }).then(function (ok) {
            if (ok) { link.setAttribute('data-download-ok', '1'); link.click(); }
          });
          return false;
        };
      });
      root.querySelectorAll('[data-remote-refresh]').forEach(function (button) {
        button.onclick = function () {
          var input = root.querySelector('[data-remote-prefix]');
          state.remotePrefix = (input && input.value.trim()) || 'runs';
          loadRemote();
        };
      });
      root.querySelectorAll('[data-remote-pull]').forEach(function (button) {
        button.onclick = function () { pullRemote(button.getAttribute('data-remote-pull')); };
      });
    }

    function loadAll() {
      state.error = '';
      return Promise.all([
        api('/admin/backups?limit=50'),
        api('/sites'),
        api('/admin/backups/encryption').catch(function () { return null; }),
        api('/admin/backups/config').catch(function () { return null; })
      ]).then(function (data) {
        if (state.destroyed) return;
        state.enc = data[2] || null;
        state.config = data[3] || state.config;
        state.runs = (data[0] && data[0].runs) || [];
        state.loaded = true;
        if (state.listTimer) { clearTimeout(state.listTimer); state.listTimer = null; }
        if (state.runs.some(function (run) { return run.status === 'queued' || run.status === 'running'; })) {
          state.listTimer = setTimeout(function () { state.listTimer = null; if (!state.destroyed) loadAll(); }, 4000);
        }
        state.totals = (data[0] && data[0].totals) || null;
        state.schedule = (state.config && state.config.schedule) || (data[0] && data[0].schedule) || null;
        state.sites = (data[1] && data[1].sites) || [];
        var work = state.runId ? loadArtifacts(true) : Promise.resolve();
        return work.then(loadHistory).then(function () {
          if (state.siteId) return loadSite();
          paint();
        });
      }).catch(function (error) {
        if (state.destroyed || error.name === 'AbortError') return;
        state.error = error.message;
        paint();
      });
    }

    function loadArtifacts(silent) {
      if (!state.runId) return Promise.resolve();
      return api('/admin/backups/' + encodeURIComponent(state.runId) + '/artifacts').then(function (data) {
        if (state.destroyed) return;
        state.artifacts = (data.artifacts || []).map(function (item) {
          item.run_id = state.runId;
          return item;
        });
        if (!silent) {
          state.error = '';
          return loadHistory().then(paint);
        }
      }).catch(function (error) {
        if (state.destroyed || error.name === 'AbortError') return;
        state.error = error.message; paint();
      });
    }

    function loadHistory() {
      return api('/admin/backups/restores?limit=30').then(function (data) {
        if (!state.destroyed) state.history = (data && data.jobs) || [];
      }).catch(function () {});
    }

    function loadSite() {
      if (!state.siteId) return Promise.resolve();
      return api('/sites/' + encodeURIComponent(state.siteId) + '/backups').then(function (data) {
        if (state.destroyed) return;
        state.siteData = data;
        if (!state.selectedRun && data.runs && data.runs.length) {
          state.selectedRun = data.runs.find(function (run) { return run.restoreable; }) || null;
        }
        if (state.siteTimer) { clearTimeout(state.siteTimer); state.siteTimer = null; }
        if (data.self_service && data.self_service.active) {
          state.siteTimer = setTimeout(function () { state.siteTimer = null; if (!state.destroyed) loadSite(); }, 5000);
        }
        paint();
      }).catch(function (error) {
        if (state.destroyed || error.name === 'AbortError') return;
        state.error = error.message; paint();
      });
    }

    function preflightRestore() {
      if (!state.selectedRun || !state.siteData) return;
      state.busy = true; state.error = ''; paint();
      api('/sites/' + encodeURIComponent(state.siteId) + '/restore/preflight', 'POST', {
        run_id: state.selectedRun.id, files: state.scopeFiles, db: state.scopeDb
      }).then(function (data) {
        state.preflight = data; state.busy = false; paint();
      }).catch(function (error) {
        state.busy = false; state.error = error.message; paint();
      });
    }

    function startRestore() {
      if (!state.selectedRun || !state.siteData) return;
      if (state.confirm !== state.siteData.site.domain) return;
      state.busy = true; state.error = ''; paint();
      api('/sites/' + encodeURIComponent(state.siteId) + '/restore', 'POST', {
        run_id: state.selectedRun.id, files: state.scopeFiles, db: state.scopeDb,
        confirm: state.confirm
      }).then(function (data) {
        state.busy = false; state.job = data.id; state.jobResult = { status: 'queued', phases: [] };
        paint(); pollJob();
      }).catch(function (error) {
        state.busy = false; state.error = error.message; paint();
      });
    }

    function pollJob() {
      if (state.timer) { clearTimeout(state.timer); state.timer = null; }
      if (!state.job || state.destroyed) return;
      api('/jobs/' + encodeURIComponent(state.job)).then(function (job) {
        if (state.destroyed) return;
        state.jobResult = job.result || { status: job.status };
        paint();
        if (['succeeded', 'failed', 'verified', 'pruned'].indexOf(job.status) < 0) {
          state.timer = setTimeout(pollJob, POLL_MS);
        } else {
          var result = job.result || {};
          if (job.operation !== 'backup-pull') {
            if (job.status === 'failed') {
              tell(t('Geri yükleme başarısız: {hata}', { hata: errorText(result.error) || result.detail || result.error || t('bilinmeyen hata') }), true);
            } else {
              tell(t('Geri yükleme tamamlandı.'));
            }
          }
          loadHistory().then(paint);
          if (state.siteId) loadSite();
        }
      }).catch(function () {
        if (!state.destroyed) state.timer = setTimeout(pollJob, POLL_MS * 2);
      });
    }

    function loadRemote() {
      state.error = '';
      api('/admin/backups/remote?prefix=' + encodeURIComponent(state.remotePrefix)).then(function (data) {
        if (state.destroyed) return;
        state.remote = data; paint();
      }).catch(function (error) {
        if (state.destroyed || error.name === 'AbortError') return;
        state.error = error.message; paint();
      });
    }

    function pullRemote(snapshot) {
      ask({ body: t('{ad} uzak yedeği yerel dizine indirilsin mi? İndirme sonrası bütünlük doğrulanır.', { ad: snapshot }), confirmLabel: N_('İndir') }).then(function (ok) {
        if (!ok) return;
        api('/admin/backups/remote/pull', 'POST', { run_id: snapshot }).then(function (data) {
          state.job = data.id; state.jobResult = { status: 'queued', phases: [] };
          paint(); pollJob();
        }).catch(function (error) { state.error = error.message; paint(); });
      });
    }

    function render(element) {
      root = element;
      paint();
      loadAll();
      return {
        destroy: function () {
          state.destroyed = true;
          if (state.timer) clearTimeout(state.timer);
          if (state.listTimer) clearTimeout(state.listTimer);
          if (state.siteTimer) clearTimeout(state.siteTimer);
          state.timer = null;
          state.listTimer = null;
          state.siteTimer = null;
        }
      };
    }
    return { render: render };
  }

  function domainView(ctx) {
    var state = {
      destroyed: false, site: null, siteId: null, data: null, error: '',
      selectedRun: null, scopeFiles: true, scopeDb: true, confirm: '',
      preflight: null, job: '', jobResult: null, timer: null, siteTimer: null, busy: false
    };
    var root = null;

    function paint() {
      if (!root || state.destroyed) return;
      if (state.error && !state.siteId) {
        root.innerHTML = notice(t('Yedekler yüklenemedi'), state.error, true);
        return;
      }
      if (!state.siteId) {
        root.innerHTML = empty(t('Site bağlı değil'), t('Bu alan adı bir siteye bağlı değil; site yedeği bulunmuyor.'));
        return;
      }
      if (!state.data) {
        root.innerHTML = state.error ? notice(t('Site yedekleri yüklenemedi'), state.error, true)
          : '<p class="empty">' + esc(t('Site yedekleri yükleniyor…')) + '</p>';
        return;
      }
      root.innerHTML = sitePanel(state.site, state.data, state) +
        (state.error ? notice(t('İşlem tamamlanamadı'), state.error, true) : '');
      bind();
    }

    function bind() {
      bindSiteActions(root, {
        data: function () { return state.data; },
        reload: function () { load(); },
        onJob: function (id) { state.job = id; state.jobResult = { status: 'queued', phases: [] }; paint(); pollJob(); }
      });
      root.querySelectorAll('[data-restore-run]').forEach(function (button) {
        button.onclick = function () {
          var id = button.getAttribute('data-restore-run');
          state.selectedRun = (state.data.runs || []).find(function (run) { return String(run.id) === String(id); });
          var names = ((state.selectedRun && state.selectedRun.artifacts) || []).map(function (item) { return item.name; });
          state.scopeFiles = names.length ? hasSiteFiles(names) : true;
          state.scopeDb = names.some(function (name) { return name.indexOf('mariadb-') === 0; }) ||
            ((state.data.databases || []).length > 0);
          state.confirm = '';
          state.preflight = null; state.job = ''; state.jobResult = null; state.error = '';
          paint();
        };
      });
      root.querySelectorAll('[data-scope]').forEach(function (input) {
        input.onchange = function () {
          if (input.getAttribute('data-scope') === 'files') state.scopeFiles = input.checked;
          else state.scopeDb = input.checked;
          state.preflight = null;
          paint();
        };
      });
      var confirm = root.querySelector('[data-confirm]');
      if (confirm) confirm.oninput = function () {
        state.confirm = confirm.value;
        var start = root.querySelector('[data-restore-start]');
        var pre = state.preflight;
        var filesOk = !pre || pre.files.available;
        var dbOk = !pre || (pre.databases || []).some(function (row) { return row.available; });
        if (start) start.disabled = !state.selectedRun || !state.selectedRun.restoreable ||
          state.confirm !== state.site.domain || !(state.scopeFiles || state.scopeDb) ||
          (state.scopeFiles && !filesOk) || (state.scopeDb && !dbOk) || state.busy;
      };
      var preflight = root.querySelector('[data-preflight]');
      if (preflight) preflight.onclick = function () { preflightRestore(); };
      var start = root.querySelector('[data-restore-start]');
      if (start) start.onclick = function () { startRestore(); };
      var cancel = root.querySelector('[data-restore-cancel]');
      if (cancel) cancel.onclick = function () {
        state.selectedRun = null; state.preflight = null; state.job = ''; state.jobResult = null;
        state.confirm = ''; paint();
      };
    }

    function load() {
      return api('/domains/' + encodeURIComponent(ctx.domainId)).then(function (data) {
        var domain = data.domain || data || {};
        state.site = { domain: domain.hostname || domain.domain || ctx.hostname, kind: domain.kind || '—' };
        state.siteId = domain.site_id || null;
        if (!state.siteId) { paint(); return; }
        return api('/sites/' + encodeURIComponent(state.siteId) + '/backups').then(function (payload) {
          if (state.destroyed) return;
          state.data = payload;
          state.site = payload.site || state.site;
          if (!state.selectedRun && payload.runs) {
            state.selectedRun = payload.runs.find(function (run) { return run.restoreable; }) || null;
          }
          if (state.siteTimer) { clearTimeout(state.siteTimer); state.siteTimer = null; }
          if (payload.self_service && payload.self_service.active) {
            // "Şimdi yedek al" sürüyor: bitene kadar listeyi tazele.
            state.siteTimer = setTimeout(function () { state.siteTimer = null; if (!state.destroyed) load(); }, 5000);
          }
          paint();
        });
      }).catch(function (error) {
        if (state.destroyed || error.name === 'AbortError') return;
        state.error = error.message; paint();
      });
    }

    function preflightRestore() {
      if (!state.selectedRun) return;
      state.busy = true; paint();
      api('/sites/' + encodeURIComponent(state.siteId) + '/restore/preflight', 'POST', {
        run_id: state.selectedRun.id, files: state.scopeFiles, db: state.scopeDb
      }).then(function (data) {
        state.preflight = data; state.busy = false; paint();
      }).catch(function (error) { state.busy = false; state.error = error.message; paint(); });
    }

    function startRestore() {
      if (!state.selectedRun || state.confirm !== state.site.domain) return;
      state.busy = true; paint();
      api('/sites/' + encodeURIComponent(state.siteId) + '/restore', 'POST', {
        run_id: state.selectedRun.id, files: state.scopeFiles, db: state.scopeDb,
        confirm: state.confirm
      }).then(function (data) {
        state.busy = false; state.job = data.id;
        state.jobResult = { status: 'queued', phases: [] };
        paint(); pollJob();
      }).catch(function (error) { state.busy = false; state.error = error.message; paint(); });
    }

    function pollJob() {
      if (state.timer) { clearTimeout(state.timer); state.timer = null; }
      if (!state.job || state.destroyed) return;
      api('/jobs/' + encodeURIComponent(state.job)).then(function (job) {
        if (state.destroyed) return;
        state.jobResult = job.result || { status: job.status };
        paint();
        if (['succeeded', 'failed', 'verified', 'pruned'].indexOf(job.status) < 0) {
          state.timer = setTimeout(pollJob, POLL_MS);
        } else {
          load();
        }
      }).catch(function () {
        if (!state.destroyed) state.timer = setTimeout(pollJob, POLL_MS * 2);
      });
    }

    return {
      render: function (element) {
        root = element;
        paint();
        load();
        return {
          destroy: function () {
            state.destroyed = true;
            if (state.timer) clearTimeout(state.timer);
            if (state.siteTimer) clearTimeout(state.siteTimer);
            state.timer = null;
            state.siteTimer = null;
          }
        };
      }
    };
  }

  if (typeof window !== 'undefined') {
    if (window.KatmanPages && typeof window.KatmanPages.register === 'function') {
      window.KatmanPages.register('backups', { render: function (element, ctx) {
        return adminView(ctx || {}).render(element);
      } });
    }
    if (window.KatmanDomainTabs && typeof window.KatmanDomainTabs.register === 'function') {
      window.KatmanDomainTabs.register('backups', {
        label: N_('Yedekler'),
        render: function (element, ctx) { return domainView(ctx || {}).render(element); }
      });
    }
  }
}());
