/* Katman · Komutlar sekmesi (PHP siteleri).
 *
 * Composer ve Artisan komutları, sürekli çalışan işler (kuyruk, zamanlayıcı).
 * GET/POST/DELETE /domains/{id}/commands, /domains/{id}/workers
 * (site_commands_api.py). Çıktılar metin olarak yazılır.
 */
(function () {
  'use strict';

  var READY = {
    composer: [[N_('Paketleri kur'), 'install --no-dev --optimize-autoloader'], [N_('Paketleri güncelle'), 'update --no-dev'],
      [N_('Sınıf haritasını yenile'), 'dump-autoload --optimize'], [N_('Güvenlik açığı tara'), 'audit']],
    artisan: [[N_('Veritabanını güncelle'), 'migrate --force'], [N_('Önbelleği temizle'), 'optimize:clear'],
      [N_('Önbelleğe al (hızlandır)'), 'optimize'], [N_('storage klasörünü bağla'), 'storage:link'],
      [N_('Uygulama anahtarı üret'), 'key:generate --force'], [N_('Durumu göster'), 'about']],
    php: []
  };
  var JOBS = [[N_('Kuyruk işçisi (queue:work)'), 'queue:work --sleep=3 --tries=3 --max-time=3600'],
    [N_('Zamanlayıcı (schedule:work)'), 'schedule:work'], [N_('Horizon'), 'horizon'], [N_('Kendi komutum'), '']];

  function node(tag, attrs, children) {
    var el = document.createElement(tag);
    Object.keys(attrs || {}).forEach(function (key) {
      var value = attrs[key];
      if (value === null || value === undefined || value === false) return;
      if (key === 'class') el.className = value;
      else if (key === 'text') el.textContent = String(value);
      else if (key === 'value') el.value = value;
      else if (key.slice(0, 2) === 'on') el.addEventListener(key.slice(2), value);
      else el.setAttribute(key, value === true ? '' : String(value));
    });
    (children || []).forEach(function (child) {
      if (child) el.appendChild(typeof child === 'string' ? document.createTextNode(child) : child);
    });
    return el;
  }

  function field(label, input, hint) {
    return node('label', { class: 'wr-field' }, [node('span', { text: label }), input,
      hint ? node('small', { class: 'muted', text: hint }) : null]);
  }

  function select(options, value, change) {
    return node('select', { onchange: function (e) { change(e.target.value); } }, options.map(function (o) {
      return node('option', { value: o[0], text: o[1], selected: String(o[0]) === String(value) });
    }));
  }

  function button(label, kind, handler) {
    return node('button', { type: 'button', class: kind, text: label, onclick: handler });
  }

  function span(seconds) {
    if (seconds < 120) return t('{n} saniye', { n: seconds });
    if (seconds < 7200) return t('{n} dakika', { n: Math.round(seconds / 60) });
    if (seconds < 172800) return t('{n} saat', { n: Math.round(seconds / 3600) });
    return t('{n} gün', { n: Math.round(seconds / 86400) });
  }

  function createView(ctx) {
    var root = null, timer = null;
    var request = (ctx.api && ctx.api.request) || ctx.request;
    var base = '/domains/' + encodeURIComponent(ctx.domainId);
    var state = { data: null, error: '', busy: false, folder: null, tool: '', args: '', job: null, logs: {} };

    function schedule() {
      clearTimeout(timer);
      if (root && state.data && state.data.run && state.data.run.status === 'running') timer = setTimeout(function () { load(false); }, 2000);
    }

    /* full: also look for projects in the folders; polling leaves that out. */
    function load(full) {
      return request('GET', base + '/commands' + (full ? '' : '?full=false')).then(function (data) {
        if (!root) return;
        if (!root.isConnected) { root = null; return; }
        var first = !state.data;
        state.data = full ? data : Object.assign({}, state.data, data);
        if (first && data.supported) pickFolder(best(data.folders));
        if (full || data.run && data.run.status !== 'running') paint(); else output();
        schedule();
      }).catch(function (e) { state.error = e.message || t('Yüklenemedi'); paint(); });
    }

    function best(folders) {
      return folders.filter(function (f) { return f.artisan; })[0] || folders.filter(function (f) { return f.composer; })[0] || folders[0] || { path: '' };
    }

    function pickFolder(folder) {
      state.folder = folder;
      state.tool = folder.artisan ? 'artisan' : folder.composer ? 'composer' : 'php';
    }

    function act(promise, full) {
      state.busy = true; state.error = ''; paint();
      return promise.then(function () { state.busy = false; state.job = null; return load(Boolean(full)).then(paint); })
        .catch(function (e) { state.busy = false; state.error = e.message; return load(false).then(paint); });
    }

    function runNow(tool, args) {
      act(request('POST', base + '/commands', { tool: tool, args: args, folder: state.folder.path }));
    }

    function ask(tool, args) {
      if (!/^(migrate|key:generate|db:|update)/.test(args)) { runNow(tool, args); return; }
      uiConfirm({ title: N_('Komut çalışsın mı?'), body: args.indexOf('migrate') === 0 ? t('{komut} veritabanını değiştirir. Emin değilseniz önce yedek alın.', { komut: args })
        : args.indexOf('key:') === 0 ? t('Anahtar değişirse açık oturumlar kapanır ve eski anahtarla şifrelenmiş veriler okunamaz.')
          : t('{komut} canlı siteyi değiştirir.', { komut: args }), confirmLabel: N_('Çalıştır') }).then(function (ok) { if (ok) runNow(tool, args); });
    }

    function output() {
      var run = state.data.run, box = root && root.querySelector('.cmd-out');
      if (!box || !run) return;
      var end = box.scrollHeight - box.scrollTop - box.clientHeight < 40;
      box.textContent = run.output || (run.status === 'running' ? t('Çalışıyor…') : t('Çıktı yok.'));
      if (end) box.scrollTop = box.scrollHeight;
    }

    function result() {
      var run = state.data.run;
      if (!run) return null;
      var why = { timeout: t('30 dakikayı aştığı için durduruldu.'), 'oom-kill': t('Sitenin bellek sınırına takıldı. Plan belleğini artırın ya da vendor klasörünü bilgisayarınızda hazırlayıp yükleyin.'),
        interrupted: t('Sunucu yeniden başladığı için yarım kaldı.') }[run.reason];
      return node('section', { class: 'panel wr-section' }, [
        node('div', { class: 'sftp-head' }, [node('h3', { text: run.status === 'running' ? t('Çalışan komut') : t('Son komut') }),
          node('span', { class: 'pill ' + (run.status === 'ok' || run.reason === 'signal' ? '' : run.status === 'running' ? 'warn' : 'bad'),
            text: run.status === 'ok' ? t('Tamam') : run.status === 'running' ? t('Çalışıyor') : run.reason === 'signal' ? t('Durduruldu') : t('Hata') + (run.exit ? ' ' + run.exit : '') }),
          run.status === 'running' ? button(t('Durdur'), 'quiet danger', function () { act(request('DELETE', base + '/commands')); }) : null]),
        node('p', {}, [node('code', { text: run.tool + ' ' + run.args.join(' ') })]),
        why ? node('p', { class: 'form-error', text: why }) : null,
        node('pre', { class: 'cmd-out', tabindex: '0' }),
        run.finished_at ? node('small', { class: 'muted', text: new Date(run.finished_at * 1000).toLocaleString('tr-TR') + ' · ' + span(run.finished_at - run.started_at) }) : null]);
    }

    function commandForm() {
      var d = state.data, f = state.folder;
      var tools = [['artisan', 'artisan'], ['composer', 'composer'], ['php', 'php']].filter(function (x) {
        return x[0] === 'php' || (x[0] === 'composer' ? f.composer && !d.release : f.artisan);
      });
      var running = d.run && d.run.status === 'running';
      var input = node('input', { value: state.args, maxlength: '1000', spellcheck: 'false', autocomplete: 'off', required: true,
        placeholder: { artisan: 'migrate:status', composer: 'show', php: 'islem.php' }[state.tool], oninput: function (e) { state.args = e.target.value; } });
      return node('form', { class: 'panel wr-section', onsubmit: function (e) { e.preventDefault(); ask(state.tool, state.args.trim()); } }, [
        node('h3', { text: t('Komut çalıştır') }),
        node('p', { class: 'muted', text: t('Komut sitenin kendi kullanıcısıyla ve PHP {surum} ile çalışır; yalnız bu siteyi görür. En çok 30 dakika sürebilir.', { surum: d.version || '' }) }),
        !f.artisan && !f.composer ? node('p', { class: 'notice', text: t('Bu klasörde Laravel ya da composer.json bulunamadı. Projeyi yükledikten sonra Yenile’ye basın.') }) : null,
        node('div', { class: 'wr-row' }, [
          d.folders.length > 1 ? field(t('Proje klasörü'), select(d.folders.map(function (x) {
            return [x.path, (x.path || '/') + (x.artisan ? '  (Laravel)' : x.composer ? '  (Composer)' : '')];
          }), f.path, function (v) { pickFolder(d.folders.filter(function (x) { return x.path === v; })[0]); paint(); })) : null,
          field(t('Araç'), select(tools, state.tool, function (v) { state.tool = v; paint(); })),
          field(t('Komut'), input)]),
        READY[state.tool].length ? node('div', { class: 'wr-actions' }, READY[state.tool].map(function (x) {
          return node('button', { type: 'button', class: 'quiet', text: t(x[0]), title: state.tool + ' ' + x[1], disabled: running, onclick: function () { ask(state.tool, x[1]); } });
        })) : null,
        node('div', { class: 'wr-actions' }, [node('button', { type: 'submit', class: 'primary', text: t('Çalıştır'), disabled: running }),
          button(t('Yenile'), 'quiet', function () { load(true); })])]);
    }

    function workerRow(w) {
      var live = w.live.filter(function (p) { return p.state === 'running'; });
      var looping = w.live.some(function (p) { return p.restarts > 3 && p.seconds < 30; });
      var memory = live.reduce(function (sum, p) { return sum + (p.memory || 0); }, 0);
      var url = base + '/workers/' + w.id;
      return node('div', { class: 'sftp-row' }, [
        node('div', { class: 'sftp-head' }, [node('strong', {}, [node('code', { text: w.tool + ' ' + w.args })]),
          node('span', { class: 'pill ' + (!w.enabled ? 'bad' : looping || !live.length ? 'warn' : ''),
            text: !w.enabled ? t('Kapalı') : looping ? t('Sürekli yeniden başlıyor') : live.length ? t('Çalışıyor') : t('Başlıyor') })]),
        w.enabled && live.length ? node('p', { class: 'muted', text: t('{n} işlem · {sure} süredir açık · {mb} MB bellek', { n: live.length, sure: span(live[0].seconds), mb: Math.round(memory / 1048576) }) }) : null,
        looping ? node('p', { class: 'form-error', text: t('Komut hemen kapanıyor. Nedeni günlükte yazar.') }) : null,
        node('div', { class: 'wr-actions' }, [
          button(state.logs[w.id] ? t('Günlüğü gizle') : t('Günlük'), 'quiet', function () { state.logs[w.id] = !state.logs[w.id]; load(false).then(paint); }),
          w.enabled ? button(t('Yeniden başlat'), 'quiet', function () { act(request('POST', url + '/restart')); }) : null,
          button(w.enabled ? t('Kapat') : t('Aç'), 'quiet', function () { act(request('PATCH', url, { enabled: !w.enabled })); }),
          button(t('Sil'), 'quiet danger', function () {
            uiConfirm({ title: N_('Sürekli iş silinsin mi?'), body: t('{komut} durdurulur ve bir daha başlatılmaz.', { komut: w.args }), confirmLabel: N_('Sil'), danger: true }).then(function (ok) {
              if (ok) act(request('DELETE', url));
            });
          })]),
        state.logs[w.id] ? node('pre', { class: 'cmd-out', tabindex: '0', text: w.log || t('Günlük boş.') }) : null]);
    }

    function workers() {
      var d = state.data, job = state.job;
      var form = null;
      if (job) {
        form = node('form', { class: 'wr-dir', onsubmit: function (e) {
          e.preventDefault();
          act(request('POST', base + '/workers', { tool: job.tool, args: job.args, folder: state.folder.path, processes: Number(job.processes) }));
        } }, [node('div', { class: 'wr-row' }, [
          state.folder.artisan ? field(t('Ne çalışsın?'), select(JOBS.map(function (x, i) { return [i, t(x[0])]; }), job.pick, function (v) {
            job.pick = v; job.args = JOBS[v][1]; paint();
          })) : null,
          field(t('Komut'), node('input', { value: job.args, required: true, maxlength: '1000', spellcheck: 'false', autocomplete: 'off',
            placeholder: job.tool === 'php' ? 'isci.php' : 'queue:work', oninput: function (e) { job.args = e.target.value; } }), job.tool),
          field(t('Kaç tane?'), select([[1, '1'], [2, '2'], [3, '3'], [4, '4']], job.processes, function (v) { job.processes = v; }), t('Kuyruk çok doluyorsa artırın; zamanlayıcı için 1 kalsın.'))]),
        node('div', { class: 'wr-actions' }, [node('button', { type: 'submit', class: 'primary', text: t('Başlat') }),
          button(t('Vazgeç'), 'quiet', function () { state.job = null; paint(); })])]);
      }
      return node('section', { class: 'panel wr-section' }, [node('h3', { text: t('Sürekli çalışan işler') }),
        node('p', { class: 'muted', text: t('Laravel kuyruğu ve zamanlayıcısı gibi hep açık kalması gereken komutlar. Kapanırsa ya da sunucu yeniden başlarsa panel tekrar açar. Kodu güncelledikten sonra yeniden başlatın.') }),
        d.workers.length || job ? null : node('p', { class: 'empty', text: t('Sürekli çalışan iş yok.') })]
        .concat(d.workers.map(workerRow), [form || (d.workers.length < d.worker_limit ? node('div', { class: 'wr-actions' }, [button(t('Sürekli iş ekle'), 'quiet', function () {
          state.job = state.folder.artisan ? { tool: 'artisan', pick: 0, args: JOBS[0][1], processes: 1 } : { tool: 'php', pick: 0, args: '', processes: 1 }; paint();
        })]) : null)]));
    }

    function paint() {
      if (!root) return;
      if (!state.data) {
        root.replaceChildren(node('p', { class: state.error ? 'notice' : 'empty', text: state.error || t('Yükleniyor…') }));
        return;
      }
      if (!state.data.supported) {
        root.replaceChildren(node('p', { class: 'empty', text: t('Komutlar PHP siteleri için. Bu sitenin komutlarını Zamanlanmış Görevler ya da Dağıtım çalıştırır.') }));
        return;
      }
      root.replaceChildren(node('div', { class: 'wr-form' }, [
        state.error || state.data.message ? node('div', { class: 'notice danger', role: 'alert' }, [node('p', { text: state.error || state.data.message })]) : null,
        state.busy ? node('p', { class: 'muted', role: 'status', text: t('Uygulanıyor…') }) : null,
        commandForm(), result(), workers()]));
      output();
      if (state.busy) root.querySelectorAll('button').forEach(function (b) { b.disabled = true; });
    }

    return { render: function (element) { root = element; paint(); load(true); }, destroy: function () { root = null; clearTimeout(timer); } };
  }

  window.KatmanDomainTabs.register('commands', { label: N_('Komutlar'), render: function (element, ctx) {
    var view = createView(ctx || {});
    view.render(element);
    return view;
  } });
}());
