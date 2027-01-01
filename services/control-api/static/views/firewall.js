/* Katman · Güvenlik Duvarı (süper yönetici). Tabs: summary, ports, blocked
 * addresses, automatic protection, sites, outgoing connections, log. API: /admin/firewall* (firewall_api.py, docs/firewall.md).
 * A change that can cut somebody off comes back with `pending`; it is undone by
 * the server after 60 seconds unless it is confirmed here.
 */
(function () {
  'use strict';

  var TABS = [['home', N_('Durum')], ['ports', N_('Portlar')], ['blocks', N_('Engeller')],
    ['auto', N_('Otomatik koruma')], ['sites', N_('Siteler')], ['outbound', N_('Dışarı çıkış')], ['log', N_('Kayıt')]];
  var DURATIONS = [['', N_('Süresiz')], ['1', N_('1 saat')], ['24', N_('1 gün')], ['168', N_('1 hafta')], ['720', N_('30 gün')]];
  var PROTO = { tcp: 'TCP', udp: 'UDP', any: 'TCP + UDP' };
  var LOCKED = {
    protected: [N_('Korumalı'), N_('SSH ve panel portları buradan kapatılamaz; yanlış bir tıklama sizi dışarıda bırakmasın diye.')],
    db: [N_('Panel yönetir'), N_('Bir veritabanının uzaktan erişim listesinden gelir; oradan değişir.')],
    sftp: [N_('Panel yönetir'), N_('FTP hesabı olduğu sürece açık kalır; son FTP hesabı silinince kendiliğinden kapanır.')],
    system: [N_('Sistem'), N_('Panelin iç ağları için yazılmış kural; elle değiştirilmez.')]
  };
  /* What stops working when the rule for this port goes away. */
  var EFFECT = {
    25: N_('Sunucudaki posta kutularına dışarıdan mail gelmez.'), 53: N_('Bu sunucunun DNS’ini kullanan alan adları açılmaz.'),
    110: N_('POP3 kullanan mail programları bağlanamaz.'), 995: N_('POP3 kullanan mail programları bağlanamaz.'),
    143: N_('Telefon ve bilgisayardaki mail programları posta kutusuna bağlanamaz.'), 993: N_('Telefon ve bilgisayardaki mail programları posta kutusuna bağlanamaz.'),
    465: N_('Mail programlarından e-posta gönderilemez.'), 587: N_('Mail programlarından e-posta gönderilemez.'),
    443: N_('Tarayıcılar HTTP/3 yerine HTTP/2 kullanır; siteler çalışmaya devam eder.')
  };
  var KIND = {
    closed: N_('Kapalı port'), blocked: N_('Engelli adres'), listed: N_('Hazır liste ya da ülke'), out: N_('Dışarı çıkış'), inner: N_('İç ağ')
  };
  var EVENT = {
    firewall_rule_added: N_('Kural eklendi'), firewall_rule_changed: N_('Kural değişti'), firewall_rule_removed: N_('Kural silindi'),
    firewall_rule_undone: N_('Değişiklik geri alındı'), ip_blocked: N_('Adres engellendi'), ip_unblocked: N_('Adres engeli kaldırıldı'),
    firewall_guard_changed: N_('Otomatik koruma ayarı değişti'), firewall_sites_changed: N_('Site ayarı değişti'),
    firewall_countries_changed: N_('Ülke kuralı değişti'), firewall_lists_changed: N_('Hazır listeler değişti'),
    outbound_closed: N_('Dışarı çıkış kapatıldı'), outbound_opened: N_('Dışarı çıkış açıldı'), outbound_accepted: N_('Dış bağlantı beklenen sayıldı'), outbound_unaccepted: N_('Dış bağlantı yeniden izleniyor'),
    firewall_safe_added: N_('Güvenli adres eklendi'), firewall_safe_removed: N_('Güvenli adres silindi')
  };
  var MODES = {
    off: [N_('Kapalı'), N_('Günlüklere bakılmaz.')],
    observe: [N_('İzle'), N_('Saldırganı bulur ve yazar, kimseyi engellemez.')],
    block: [N_('Engelle'), N_('Saldırganın bütün sunucuya erişimi kesilir. Tekrarladıkça süre uzar.')]
  };
  /* Minutes an address can stay blocked. */
  var SPELLS = [15, 30, 60, 120, 360, 720, 1440, 4320, 10080, 43200];
  var COUNTRY_MODES = {
    off: [N_('Kapalı'), N_('Ülkeye bakılmaz.')],
    deny: [N_('Seçilenleri engelle'), N_('Yalnız seçtiğiniz ülkelerden gelen bağlantılar geri çevrilir.')],
    allow: [N_('Yalnız seçilenlere aç'), N_('Seçtiğiniz ülkeler dışındaki herkes geri çevrilir.')]
  };
  var LISTS = {
    spamhaus: ['Spamhaus DROP', N_('Suç örgütlerinin elindeki ağlar. Yanlış engelleme olasılığı çok düşük; ilk açılacak liste budur.')],
    cins: ['CINS Army', N_('Son günlerde dünyanın her yerinde saldırı yaparken görülen adresler.')],
    blocklist_de: ['blocklist.de', N_('Son 48 saatte parola denerken yakalanan adresler. En geniş liste; ortak kullanılan bir adres de girebilir.')],
    tor: ['Tor', N_('Kimliğini Tor ağıyla gizleyen ziyaretçiler. Hepsi saldırgan değildir.')]
  };
  /* Outgoing connections: title, what it can mean. */
  var OUT = {
    listed: [N_('Saldırgan listesindeki bir adrese bağlandı'), N_('Sitede ya da uygulamada zararlı kod olabilir. Tanımadığınız bir adresse kapatın ve dosyaları tarayın.')],
    scan: [N_('Çok sayıda adresi tarıyor'), N_('Ele geçirilen siteler başka sunuculara böyle saldırır. Bilerek çalıştırdığınız bir tarayıcı değilse uygulamayı durdurun.')],
    flood: [N_('Tek adrese olağandışı yoğun trafik gönderiyor'), N_('Yedek ya da büyük bir dosya gönderimi olabilir. Değilse başka bir sunucuya saldırı ya da veri sızıntısıdır.')],
    odd: [N_('Zararlı yazılımların sevdiği bir porta bağlandı'), N_('Bu portu en çok kripto madenciliği ve ele geçirilmiş sunucuları yöneten ağlar kullanır.')],
    mail: [N_('Doğrudan e-posta göndermeye çalıştı'), N_('Geri çevrildi. Siteler e-postayı sunucunun posta servisiyle göndermeli; bu yol çoğunlukla spam için denenir.')],
    inner: [N_('Sunucunun iç servislerine ulaşmaya çalıştı'), N_('Geri çevrildi. Çoğu zaman yanlış yazılmış bir ayardır (örneğin localhost); değilse başka sitelere geçme denemesidir.')]
  };
  var SERVICE = { 21: 'FTP', 22: 'SSH', 25: 'SMTP', 53: 'DNS', 80: 'HTTP', 110: 'POP3', 123: 'NTP', 143: 'IMAP', 443: 'HTTPS', 465: 'SMTP', 587: 'SMTP', 853: 'DNS', 993: 'IMAP', 995: 'POP3',
    1433: 'SQL Server', 3306: 'MySQL', 5432: 'PostgreSQL', 6379: 'Redis', 27017: 'MongoDB' };
  var SPANS = [[1, N_('Bugün')], [7, N_('7 gün')], [30, N_('30 gün')]];
  /* name, what it looks for, why it was caught, {threshold: label} */
  var RULES = {
    honeypot: [N_('Tuzak adres'), N_('Hiçbir ziyaretçinin açmayacağı gizli dosyaları (/.env, /.git/config gibi) isteyen adres. Tek istek yeter.'), N_('{yol} dosyasını istedi'), {}],
    scan404: [N_('Olmayan sayfa taraması'), N_('Kısa sürede çok sayıda farklı, olmayan sayfayı deneyen adres.'), N_('1 dakikada {n} farklı olmayan sayfa denedi'), { paths: N_('1 dakikada farklı sayfa') }],
    sweep: [N_('Siteden siteye tarama'), N_('Birkaç saniye içinde birden çok sitede geri çevrilen adres.'), N_('10 saniyede {n} siteyi yokladı'), { sites: N_('10 saniyede farklı site') }],
    flood: [N_('İstek yağmuru'), N_('Bir insanın açamayacağı hızda sayfa isteyen adres. Resim, stil ve betik dosyaları sayılmaz.'), N_('{sn} saniyede {n} istek yaptı'), { short: N_('10 saniyede istek'), 'long': N_('60 saniyede istek') }],
    login: [N_('Parola denemesi'), N_('Bir sitenin giriş sayfasına üst üste parola gönderen adres.'), N_('5 dakikada {n} kez giriş denedi'), { errors: N_('5 dakikada reddedilen giriş'), posts: N_('5 dakikada giriş denemesi') }],
    fakebot: [N_('Sahte arama motoru'), N_('Google, Bing, Yandex ya da Apple botu olduğunu söyleyen ama DNS kaydı bunu doğrulamayan adres.'), N_('Kendini {bot} botu olarak tanıttı'), {}]
  };
  /* Written by the server; listed here for the translation. */
  var SERVER_TEXT = [N_('E-posta alma'), N_('E-posta gönderme'), N_('Posta kutusu (IMAP)'), N_('Posta kutusu (POP3)'), N_('Posta süzgeçleri'), N_('Web (HTTP)'), N_('Web (HTTPS)')];
  var EMPTY = { id: '', action: 'allow', direction: 'in', proto: 'tcp', port: '', source: '', note: '' };

  function when(value) {
    var at = typeof value === 'number' ? new Date(value * 1000) : new Date(value);
    return at.toLocaleString('tr-TR', { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' });
  }
  function until(value) { return value ? new Date(value).toLocaleString('tr-TR', { dateStyle: 'short', timeStyle: 'short' }) : t('Süresiz'); }
  function plain(address) { return String(address).replace(/\/(32|128)$/, ''); }
  function shown(port) { return port ? String(port).replace(/:/g, '-').replace(/,/g, ', ') : t('Bütün portlar'); }
  function pill(text, tone) { return '<span class="pill ' + (tone || '') + '">' + esc(text) + '</span>'; }
  function head(cells) { return '<thead><tr>' + cells.map(function (c) { return '<th>' + esc(c) + '</th>'; }).join('') + '</tr></thead>'; }
  function country(code) {
    try { return code ? new Intl.DisplayNames([document.documentElement.lang || 'tr'], { type: 'region' }).of(code) : ''; } catch (_) { return code; }
  }
  function bytes(value) {
    var n = Number(value) || 0, i = 0;
    while (n >= 1024 && i < 4) { n /= 1024; i += 1; }
    return (i ? n.toFixed(1).replace('.', ',') : n) + ' ' + ['B', 'KB', 'MB', 'GB', 'TB'][i];
  }
  function count(value) { return Number(value).toLocaleString('tr-TR'); }
  function ruleName(rule) { return RULES[rule] ? t(RULES[rule][0]) : rule; }
  function why(f) {
    var d = f.detail || {};
    return RULES[f.rule] ? t(RULES[f.rule][2], { n: d.count || 1, sn: d.seconds || 10, bot: d.claims || '', yol: (d.paths || [''])[0] }) : f.rule;
  }
  function covers(port, wanted) {
    return String(port).split(',').some(function (part) {
      var ends = part.trim().split(/[-:]/).map(Number);
      return wanted >= ends[0] && wanted <= (ends.length > 1 ? ends[1] : ends[0]);
    });
  }

  function createView(request) {
    var root = null, clock = null, gone = null;
    var state = { tab: 'home', fw: null, log: null, error: '', done: '', busy: false, form: null, deadline: 0,
      draft: { addresses: '', note: '', hours: '' }, picked: {}, filter: '', ask: '', answer: null, skipped: [],
      guard: null, rules: null, safe: { address: '', note: '' }, places: null, everywhere: false, chosen: {}, site: null, all: false,
      out: null, days: 1, place: null, shut: { address: '', owner: '' } };

    /* ------------------------------------------------ loading and actions */
    function take(fw) {
      state.fw = fw;
      state.deadline = fw.pending ? Date.now() + fw.pending.seconds * 1000 : 0;
      tick();
    }
    function load() { return request('/admin/firewall').then(take).catch(function (e) { state.error = e.message; }).then(paint); }
    function loadLog() { return request('/admin/firewall/log').then(function (d) { state.log = d; }).catch(function (e) { state.error = e.message; }).then(paint); }

    function loadGuard() {
      return request('/admin/firewall/guard').then(function (d) { state.guard = d; if (!state.rules) state.rules = JSON.parse(JSON.stringify(d.rules)); })
        .catch(function (e) { state.error = e.message; }).then(paint);
    }

    function loadOut() {
      var owner = state.place && state.place.owner, days = state.days;
      return Promise.all([request('/admin/firewall/outbound?days=' + days), owner ? request('/admin/firewall/outbound/places?days=' + days + '&owner=' + encodeURIComponent(owner)) : null])
        .then(function (d) { if (days !== state.days) return; state.out = d[0]; if (owner && state.place && state.place.owner === owner) state.place = d[1]; })
        .catch(function (e) { state.error = e.message; }).then(paint);
    }

    function act(promise, done) {
      state.busy = true; state.error = ''; state.done = ''; paint();
      return promise.then(function (d) { state.busy = false; if (done) done(d); loadGuard(); if (state.tab === 'outbound') loadOut(); return load(); })
        .catch(function (e) { state.busy = false; state.error = e.message; return load(); });
    }

    function tick() {
      clearTimeout(clock);
      if (!root || !state.deadline) return;
      var left = Math.max(0, Math.ceil((state.deadline - Date.now()) / 1000));
      var text = root.querySelector('[data-left]'), bar = root.querySelector('[data-left-bar]');
      if (text) text.textContent = String(left);
      if (bar) bar.style.width = Math.min(100, left / 60 * 100) + '%';
      if (left > 0) { clock = setTimeout(tick, 500); return; }
      state.deadline = 0;
      clock = setTimeout(function () { state.done = t('Süre doldu; değişiklik geri alındı.'); load(); }, 4000);
    }

    function answer(keep) {
      var token = state.fw.pending.token;
      act(request('/admin/firewall/' + (keep ? 'confirm' : 'undo'), 'POST', { token: token }), function () {
        state.done = keep ? t('Değişiklik kalıcı oldu.') : t('Değişiklik geri alındı.');
      });
    }

    function saved(d, text) { state.form = null; if (!d.pending) state.done = text; }

    function send(form) {
      var body = { action: form.action, direction: form.direction, proto: form.proto, port: form.port.trim(), source: form.source.trim(), note: form.note.trim() };
      var path = '/admin/firewall/rules' + (form.id ? '/' + form.id : ''), method = form.id ? 'PUT' : 'POST';
      var go = function (risk) {
        if (risk) body.accept_risk = true;
        act(request(path, method, body), function (d) { saved(d, form.id ? t('Kural kaydedildi.') : t('Kural eklendi: {kural}', { kural: d.text })); });
      };
      if (!exposes(form)) { go(false); return; }
      uiConfirm({ title: t('Veritabanı herkese açılsın mı?'), danger: true, confirmLabel: N_('Riski biliyorum, aç'),
        body: t('Bu portu internetteki herkes deneyebilir; parolası zayıf ya da olmayan bir veritabanı dakikalar içinde bulunur. Kaynak adres yazarsanız yalnız o adres bağlanabilir.') })
        .then(function (ok) { if (ok) go(true); });
    }

    function remove(rule) {
      var known = String(rule.port).split(/[,:]/).map(function (p) { return EFFECT[p]; }).filter(Boolean)[0];
      var body = rule.action !== 'allow' ? t('Bu engel kalkar.') : known ? t(known) : rule.programs.length
        ? t('{program} artık dışarıdan ulaşılamaz olur.', { program: rule.programs.join(', ') }) : t('Bu portu dinleyen program yok; kapatmak hiçbir şeyi bozmaz.');
      uiConfirm({ title: t('{port} kuralı silinsin mi?', { port: shown(rule.port) }), body: body + (rule.action === 'allow' ? ' ' + t('60 saniye içinde onaylamazsanız kendiliğinden geri gelir.') : ''), confirmLabel: N_('Sil') })
        .then(function (ok) { if (ok) act(request('/admin/firewall/rules/' + rule.id, 'DELETE'), function (d) { saved(d, t('Kural silindi: {kural}', { kural: d.text })); }); });
    }

    function block(addresses, note, hours, done) {
      act(request('/admin/firewall/blocks', 'POST', { addresses: addresses, note: note, hours: hours }), function (d) {
        state.done = d.added.length === 1 ? t('{ip} engellendi.', { ip: plain(d.added[0]) }) : t('{n} adres engellendi.', { n: d.added.length });
        state.skipped = d.skipped;
        if (done) done();
      });
    }

    function quickBlock(ip, note, done) {
      uiConfirm({ title: t('{ip} engellensin mi?', { ip: ip }), body: t('Adres 30 gün boyunca sunucunun hiçbir servisine ulaşamaz. Engeller sekmesinden istediğiniz an kaldırabilirsiniz.'), confirmLabel: N_('Engelle') })
        .then(function (ok) { if (ok) block([ip], note, 720, done); });
    }

    function find(ip) {
      state.ask = ip; state.answer = null;
      act(request('/admin/firewall/lookup', 'POST', { ip: ip }), function (d) { state.answer = d; });
    }

    /* The shown lookup answer again, after a block in it was removed. */
    function released() {
      state.done = t('Engel kaldırıldı.');
      if (state.answer) request('/admin/firewall/lookup', 'POST', { ip: state.answer.ip }).then(function (d) { state.answer = d; paint(); }).catch(function () { state.answer = null; paint(); });
    }

    /* ------------------------------------------------------------ helpers */
    function exposes(rule) {
      return rule.action === 'allow' && rule.direction === 'in' && !String(rule.source).trim() && rule.port && rule.proto !== 'udp'
        && state.fw.risky.some(function (port) { return covers(rule.port, port); });
    }
    function unused(rule) { return rule.action === 'allow' && rule.direction === 'in' && rule.port && !rule.locked && rule.listening !== 'yes'; }
    function manual() { return state.fw.blocks.filter(function (b) { return !b.rule; }); }
    function stale() { var g = state.guard; return g && g.sites.length && (!g.last_run || Date.now() - new Date(g.last_run) > 600000); }
    function isBlocked(ip) { return state.fw.blocks.some(function (b) { return plain(b.address) === ip; }); }

    function pendingHtml() {
      if (!state.fw.pending || !state.deadline) return '';
      return '<section class="fw-pending" role="alert"><div class="so-text"><strong>' + esc(t('Değişiklik uygulandı: {kural}', { kural: state.fw.pending.text })) + '</strong><p>' +
        esc(t('Her şey çalışıyorsa koruyun. Onaylamazsanız kendiliğinden geri alınacak; kalan saniye:')) + ' <b data-left></b></p><div class="usage-track"><span class="usage-fill warn" data-left-bar></span></div></div>' +
        '<div class="wr-actions"><button type="button" class="primary" data-keep>' + esc(t('Değişikliği koru')) + '</button><button type="button" class="quiet" data-undo>' + esc(t('Şimdi geri al')) + '</button></div></section>';
    }

    /* --------------------------------------------------------------- home */
    function findings() {
      var fw = state.fw, out = [];
      if (!fw.active) out.push(['bad', t('Güvenlik duvarı kapalı'), t('Dinleyen her port internete açık. Sunucuda “ufw enable” ile açılır.')]);
      if (!fw.blocks_loaded) out.push(['bad', t('Engel listesi yüklenemedi'), t('Liste birkaç dakika içinde yeniden denenecek.')]);
      if (stale()) out.push(['bad', t('Otomatik koruma çalışmıyor'), t('Son 10 dakikadır günlükler okunmadı. Sunucuda “systemctl status cloudpanel-guard” nedenini yazar.')]);
      var by = {};
      watched().forEach(function (f) { (by[f.owner] = by[f.owner] || []).push(f); });
      Object.keys(by).forEach(function (owner) {
        var f = by[owner][0], n = by[owner].length;
        out.push(['warn', f.name + ': ' + (n > 1 ? t('{n} şüpheli dış bağlantı', { n: n }) : t(OUT[f.rule][0])), t('{zaman} · Ayrıntısı Dışarı çıkış sekmesinde.', { zaman: when(f.last_at) }), 'show', 'outbound', t('Bak')]);
      });
      fw.rules.filter(exposes).forEach(function (r) {
        out.push(['bad', t('{ad} internete açık (port {port})', { ad: r.label || r.programs.join(', ') || t('Veritabanı'), port: shown(r.port) }), t('Yalnız bağlanması gereken adrese açın.'), 'edit', r.id, t('Düzenle')]);
      });
      fw.rules.filter(unused).forEach(function (r) {
        out.push(['warn', t('{port} portu açık ama kullanan yok', { port: shown(r.port) }), r.listening === 'local' ? t('Programı yalnız sunucu içinden bağlantı kabul ediyor; dışarı açmanın yararı yok.') : t('Dinleyen program yok. Gerekmiyorsa kapatın.'), 'drop', r.id, t('Kapat')]);
      });
      fw.loose.filter(function (p) { return p.open && fw.active; }).forEach(function (p) {
        out.push(['warn', t('Docker {port} portunu doğrudan dışarı açıyor', { port: p.port }), t('Docker’ın dışarı açtığı portlar bu listedeki kurallara takılmaz. Kapatmak için uygulamanın port ayarını 127.0.0.1 yapın.')]);
      });
      return out;
    }

    function homeHtml() {
      var fw = state.fw, log = state.log, g = state.guard, list = findings();
      var open = fw.rules.filter(function (r) { return r.action === 'allow' && r.direction === 'in' && !r.source && !r.iface; }).length;
      return uiStatGrid([
        [t('Güvenlik duvarı'), fw.active ? t('Açık') : t('Kapalı'), fw.active ? t('Kuralı olmayan her port kapalı') : t('Koruma yok'), 'waf', fw.active ? '' : 'su-bad'],
        [t('Herkese açık kural'), open, t('Portlar sekmesinde listelenir'), 'network'],
        [t('Engelli adres'), fw.blocks.length + fw.banned.length, t('{elle} elle, {oto} kendiliğinden', { elle: manual().length, oto: fw.blocks.length - manual().length + fw.banned.length }), 'lock'],
        [t('Otomatik koruma'), g ? t(MODES[g.mode][0]) : '…', g ? t('7 günde {n} saldırgan bulundu', { n: g.total }) : t('Yükleniyor…'), 'waf', g && g.mode === 'off' ? 'warn' : ''],
        [t('Geri çevrilen deneme'), log ? log.total : '…', log ? t('24 saatte {n} ayrı adres (örnekleme)', { n: log.addresses }) : t('Yükleniyor…'), 'chart']]) +
        '<section class="panel"><h2>' + esc(t('Yapılacaklar')) + '</h2>' + (list.length ? '<ul class="su-checks">' + list.map(function (f) {
          return '<li class="su-check"><span class="su-ico ' + f[0] + '">' + icon('waf') + '</span><div class="so-text"><strong>' + esc(f[1]) + '</strong><small>' + esc(f[2]) + '</small></div>' +
            (f[3] ? '<button type="button" class="quiet" data-' + f[3] + '="' + esc(f[4]) + '">' + esc(f[5]) + '</button>' : '') + '</li>';
        }).join('') + '</ul>' : '<p class="empty">' + esc(t('Yapılacak bir şey yok; açık portların hepsini bir program kullanıyor.')) + '</p>') + '</section>' +
        placesHtml() + hoursHtml() +
        '<div class="fw-cols"><section class="panel"><h2>' + esc(t('En çok deneyen adresler')) + '</h2>' + topHtml() + '</section><section class="panel"><h2>' + esc(t('En çok denenen portlar')) + '</h2>' + triedHtml() + '</section></div>';
    }

    /* Where the last 24 hours came from: {code: [addresses, attempts, caught]} */
    function places() {
      var out = {};
      state.log.countries.forEach(function (c) { out[c.code] = [c.addresses, c.count, 0]; });
      state.log.caught.forEach(function (c) { (out[c.country] = out[c.country] || [0, 0, 0])[2] = c.n; });
      return Object.keys(out).map(function (code) { return [code].concat(out[code]); }).sort(function (a, b) { return b[2] + b[3] - a[2] - a[3]; });
    }
    function placeText(p) {
      return [p[2] ? t('{n} deneme, {a} adres', { n: p[2], a: p[1] }) : '', p[3] ? t('sitelerde {n} saldırgan', { n: p[3] }) : ''].filter(Boolean).join(' · ');
    }
    function turnedAway(code) {
      var c = state.fw.countries;
      return c.mode === 'deny' ? c.list.indexOf(code) >= 0 : c.mode === 'allow' && c.list.indexOf(code) < 0;
    }

    function placesHtml() {
      var title = '<section class="panel"><h2>' + esc(t('Denemeler nereden geliyor')) + '</h2><p class="muted">' + esc(t('Son 24 saat. Ülke, adresin kayıtlı olduğu yerdir; saldırgan başka yerde olabilir.')) + '</p>';
      if (!state.log) return title + '<p class="empty">' + esc(t('Yükleniyor…')) + '</p></section>';
      var list = places(), world = window.KatmanWorld, by = {}, most = list.length ? list[0][2] + list[0][3] : 1;
      if (!list.length) return title + '<p class="empty">' + esc(t('Son 24 saatte kayıt yok.')) + '</p></section>';
      list.forEach(function (p) { by[p[0]] = 1 + Math.min(3, Math.floor(4 * Math.log(1 + p[2] + p[3]) / Math.log(2 + most))); });
      var map = !world ? '' : '<div class="fw-map"><svg viewBox="0 0 ' + world.width + ' ' + world.height + '" role="img" aria-label="' + esc(t('Denemelerin geldiği ülkeler; sayılar yandaki listede')) + '">' +
        Object.keys(world.shapes).map(function (code) { return '<path data-place="' + code + '"' + (by[code] ? ' class="fw-l' + by[code] + '"' : '') + ' d="' + world.shapes[code] + '"/>'; }).join('') +
        Object.keys(world.points).filter(function (code) { return by[code]; }).map(function (code) { return '<circle data-place="' + code + '" class="fw-l' + by[code] + '" cx="' + world.points[code][0] + '" cy="' + world.points[code][1] + '" r="5"/>'; }).join('') +
        '</svg><div class="fw-tip" hidden></div><p class="fw-scale muted">' + esc(t('az')) + ' <i class="fw-l1"></i><i class="fw-l2"></i><i class="fw-l3"></i><i class="fw-l4"></i> ' + esc(t('çok')) + '</p></div>';
      var rows = state.everywhere ? list : list.slice(0, 7);
      return title + '<div class="fw-places">' + map + '<div><ul class="su-checks">' + rows.map(function (p) {
        return '<li class="su-check"><div class="so-text"><strong>' + esc(country(p[0]) || t('Bilinmiyor')) + '</strong><small>' + esc(placeText(p)) + '</small></div>' +
          (!p[0] ? '' : turnedAway(p[0]) ? pill(t('Engelli')) : '<button type="button" class="quiet" data-place-block="' + esc(p[0]) + '">' + esc(t('Ülkeyi engelle')) + '</button>') + '</li>';
      }).join('') + '</ul>' + (list.length > rows.length ? '<button type="button" class="linkish fw-more" data-everywhere>' + esc(t('Bütün ülkeler ({n})', { n: list.length })) + '</button>' : '') + '</div></div></section>';
    }

    /* Curve through every point that never rises above or dips below them. */
    function curve(points) {
      var n = points.length, slope = [], bend = [], i;
      for (i = 0; i < n - 1; i++) slope.push((points[i + 1][1] - points[i][1]) / (points[i + 1][0] - points[i][0]));
      for (i = 0; i < n; i++) {
        var a = slope[i - 1], b = slope[i];
        bend.push(i === 0 ? b : i === n - 1 ? a : a * b <= 0 ? 0 : 2 * a * b / (a + b));
      }
      return points.slice(1).reduce(function (d, p, k) {
        var q = points[k], third = (p[0] - q[0]) / 3;
        return d + 'C' + [q[0] + third, q[1] + bend[k] * third, p[0] - third, p[1] - bend[k + 1] * third, p[0], p[1]].map(function (v) { return v.toFixed(2); }).join(' ');
      }, 'M' + points[0][0].toFixed(2) + ' ' + points[0][1].toFixed(2));
    }
    function hourSpan(i) {
      var end = state.log.now * 1000 - (23 - i) * 3600000;
      return [end - 3600000, end].map(function (at) { return new Date(at).toLocaleTimeString('tr-TR', { hour: '2-digit', minute: '2-digit' }); });
    }
    function niceTop(most) {
      var unit = Math.pow(10, Math.floor(Math.log10(most)));
      return Math.max(4, [1, 2, 4, 6, 8, 10].filter(function (x) { return x * unit >= most; })[0] * unit);
    }
    function hoursHtml() {
      if (!state.log || !state.log.total) return '';
      var hours = state.log.hours, most = Math.max.apply(null, hours);
      if (!most) return '';
      var top = niceTop(most), peak = hours.indexOf(most), line = curve(hours.map(function (n, i) { return [i / 23 * 100, 100 - n / top * 100]; }));
      return '<section class="panel"><div class="fw-head"><div><h2>' + esc(t('Saat saat geri çevrilen denemeler')) + '</h2><p class="muted">' +
        esc(t('Son 24 saat. En yoğun saat {bas}–{son}: {n} deneme.', { bas: hourSpan(peak)[0], son: hourSpan(peak)[1], n: count(most) })) + '</p></div></div>' +
        '<div class="fw-trend"><div class="fw-trend-y muted" aria-hidden="true"><span>' + [top, top / 2, 0].map(count).join('</span><span>') + '</span></div>' +
        '<div class="fw-plot" data-hours role="img" aria-label="' + esc(t('Son 24 saatin denemeleri: {sayilar}', { sayilar: hours.join(', ') })) + '">' +
        '<svg viewBox="0 0 100 100" preserveAspectRatio="none" aria-hidden="true"><defs><linearGradient id="fw-fade" x1="0" y1="0" x2="0" y2="1"><stop offset="0"/><stop offset="1"/></linearGradient></defs>' +
        '<path class="fw-grid" d="M0 0H100M0 50H100M0 100H100"/><path class="fw-area" d="' + line + 'L100 100L0 100Z"/><path class="fw-line" d="' + line + '"/></svg>' +
        '<i class="fw-dot" data-at="' + peak + '"></i><i class="fw-cross" hidden></i><i class="fw-dot" data-hover hidden></i><div class="fw-tip" hidden></div></div>' +
        '<div class="fw-trend-x muted" aria-hidden="true">' + [0, 6, 12, 18, 23].map(function (i) { return '<span data-tick="' + i + '">' + esc(hourSpan(i)[1]) + '</span>'; }).join('') + '</div></div></section>';
    }
    function bindHours() {
      var plot = root.querySelector('[data-hours]');
      if (!plot) return;
      var hours = state.log.hours, top = niceTop(Math.max.apply(null, hours)), tip = plot.querySelector('.fw-tip'), cross = plot.querySelector('.fw-cross'), dot = plot.querySelector('[data-hover]');
      var place = function (el, i) { el.style.left = i / 23 * 100 + '%'; el.style.top = 100 - hours[i] / top * 100 + '%'; };
      place(plot.querySelector('[data-at]'), hours.indexOf(Math.max.apply(null, hours)));
      each('[data-tick]', function (x) { x.style.left = x.dataset.tick / 23 * 100 + '%'; });
      plot.onpointermove = function (e) {
        var area = plot.getBoundingClientRect(), i = Math.max(0, Math.min(23, Math.round((e.clientX - area.left) / area.width * 23)));
        tip.hidden = cross.hidden = dot.hidden = false;
        place(dot, i);
        cross.style.left = dot.style.left;
        tip.innerHTML = '<strong>' + esc(t('{n} deneme', { n: count(hours[i]) })) + '</strong><small>' + esc(hourSpan(i).join('–')) + '</small>';
        var x = i / 23 * area.width, y = (1 - hours[i] / top) * area.height;
        tip.style.left = (x + 14 + tip.offsetWidth > area.width ? x - tip.offsetWidth - 14 : x + 14) + 'px';
        tip.style.top = Math.max(0, Math.min(y - tip.offsetHeight / 2, area.height - tip.offsetHeight)) + 'px';
      };
      plot.onpointerleave = function () { tip.hidden = cross.hidden = dot.hidden = true; };
    }

    function topHtml() {
      if (!state.log) return '<p class="empty">' + esc(t('Yükleniyor…')) + '</p>';
      if (!state.log.top.length) return '<p class="empty">' + esc(t('Son 24 saatte kayıt yok.')) + '</p>';
      return '<ul class="su-checks">' + state.log.top.map(function (a) {
        return '<li class="su-check"><div class="so-text"><strong><button type="button" class="linkish" data-find="' + esc(a.ip) + '">' + esc(a.ip) + '</button></strong><small>' +
          esc([country(a.country), t('{n} deneme, {p} ayrı port', { n: a.count, p: a.ports })].filter(Boolean).join(' · ')) + '</small></div>' + (isBlocked(a.ip) ? pill(t('Engelli')) :
            '<button type="button" class="quiet" data-quick="' + esc(a.ip) + '">' + esc(t('Engelle')) + '</button>') + '</li>';
      }).join('') + '</ul>';
    }
    function triedHtml() {
      if (!state.log) return '<p class="empty">' + esc(t('Yükleniyor…')) + '</p>';
      if (!state.log.ports.length) return '<p class="empty">' + esc(t('Son 24 saatte kayıt yok.')) + '</p>';
      return '<ul class="su-checks">' + state.log.ports.map(function (p) {
        return '<li class="su-check"><div class="so-text"><strong>' + Number(p.port) + '/' + esc(p.proto) + '</strong><small>' + esc(p.label ? t(p.label) : t('Bu portta bir şey yok; rastgele tarama')) + '</small></div><span class="muted">' + esc(t('{n} kez', { n: p.count })) + '</span></li>';
      }).join('') + '</ul>';
    }

    /* -------------------------------------------------------------- ports */
    function formHtml() {
      var f = state.form, out = f.direction === 'out';
      var pick = function (name, label, items) {
        return '<label class="wr-field"><span>' + esc(label) + '</span><select name="' + name + '">' + items.map(function (x) {
          return '<option value="' + x[0] + '"' + (x[0] === f[name] ? ' selected' : '') + '>' + esc(x[1]) + '</option>';
        }).join('') + '</select></label>';
      };
      return '<section class="panel fw-form"><h2>' + esc(f.id ? t('Kuralı düzenle') : t('Kural ekle')) + '</h2><form data-rule><div class="wr-row">' +
        pick('direction', t('Yön'), [['in', t('Dışarıdan sunucuya')], ['out', t('Sunucudan dışarıya')]]) + pick('action', t('Ne yapılsın'), [['allow', t('İzin ver')], ['deny', t('Engelle')]]) +
        pick('proto', t('Protokol'), [['tcp', 'TCP'], ['udp', 'UDP'], ['any', 'TCP + UDP']]) +
        '<label class="wr-field"><span>' + esc(t('Port')) + '</span><input name="port" maxlength="120" spellcheck="false" autocomplete="off" placeholder="8080 · 3000-3010 · 8080,8443" value="' + esc(f.port) + '"></label></div>' +
        '<div class="wr-row"><label class="wr-field"><span>' + esc(out ? t('Hedef adres (boşsa her yer)') : t('Kaynak adres (boşsa herkes)')) + '</span><input name="source" maxlength="50" spellcheck="false" autocomplete="off" placeholder="203.0.113.10" value="' + esc(f.source) + '"></label>' +
        '<label class="wr-field"><span>' + esc(t('Not')) + '</span><input name="note" maxlength="80" value="' + esc(f.note) + '"></label></div>' +
        '<p class="notice warn" data-warn' + (exposes(f) ? '' : ' hidden') + '>' + esc(t('Bu port bir veritabanına ait ve herkese açılacak. Kaynak adres yazmanız önerilir.')) + '</p>' +
        '<p class="muted" data-hint>' + esc(hint(f)) + '</p>' +
        '<div class="wr-actions"><button type="submit" class="primary">' + esc(f.id ? t('Kaydet') : t('Ekle')) + '</button><button type="button" class="quiet" data-cancel>' + esc(t('Vazgeç')) + '</button>' +
        (!out && !f.source && state.fw.your_ip ? '<button type="button" class="linkish" data-mine>' + esc(t('Yalnız benim adresim ({ip})', { ip: state.fw.your_ip })) + '</button>' : '') + '</div></form></section>';
    }
    function hint(f) {
      if (f.direction === 'out') return t('Sunucunun kendisi ve PHP siteleri için geçerlidir; Docker uygulamalarının çıkışını etkilemez.');
      if (f.action === 'deny') return t('Kuralı olmayan port zaten kapalıdır. Engel, açık bir portu tek bir adrese kapatmak içindir.');
      return t('Port açmak yetmez: o portu dinleyen bir program da olmalı.');
    }

    function portState(r) {
      if (r.locked === 'system') return '<small class="muted">' + esc(t('İç ağ')) + '</small>';
      if (r.direction === 'out' || r.action !== 'allow') return pill(t('Uygulanıyor'));
      if (!r.port) return pill(t('Uygulanıyor'));
      if (r.listening === 'yes') return exposes(r) ? pill(t('Herkese açık veritabanı'), 'bad') : pill(t('Kullanılıyor'), 'ok');
      return pill(r.listening === 'local' ? t('Yalnız sunucu içi') : t('Dinleyen yok'), 'warn');
    }

    function ruleHtml(r) {
      var lock = LOCKED[r.locked];
      return '<tr><td><strong><code>' + esc(shown(r.port)) + '</code></strong><br><small class="muted">' + esc(PROTO[r.proto] || r.proto) + '</small></td><td>' + esc(r.label ? t(r.label) : r.note || '—') + (r.label && r.note ? '<br><small class="muted">' + esc(r.note) + '</small>' : '') + '</td><td>' +
        pill(r.action === 'allow' ? t('İzin') : t('Engel'), r.action === 'allow' ? '' : 'bad') + (r.direction === 'out' ? '<br><small class="muted">' + esc(t('dışarı çıkış')) + '</small>' : '') + '</td><td>' +
        (r.source ? '<code>' + esc(r.source) + '</code>' : esc(r.iface ? t('{ag} iç ağı', { ag: r.iface }) : r.direction === 'out' ? t('Her yer') : t('Herkes'))) + '</td><td>' + esc(r.programs.join(', ') || '—') + '</td><td>' + portState(r) + '</td><td>' +
        (lock ? '<span class="muted" title="' + esc(t(lock[1])) + '">' + icon('lock') + ' ' + esc(t(lock[0])) + '</span>' :
          '<div class="row"><button type="button" class="quiet" data-edit="' + esc(r.id) + '">' + esc(t('Düzenle')) + '</button><button type="button" class="quiet" data-drop="' + esc(r.id) + '">' + esc(t('Sil')) + '</button></div>') + '</td></tr>';
    }

    function portsHtml() {
      var fw = state.fw, columns = [t('Port'), t('Ne için'), t('Kural'), t('Kimden'), t('Program'), t('Durum'), t('İşlem')];
      var needle = state.filter.trim().toLowerCase();
      var match = function (r) { return !needle || [shown(r.port), r.label && t(r.label), r.note, r.source, r.programs.join(' ')].join(' ').toLowerCase().indexOf(needle) >= 0; };
      var mine = fw.rules.filter(function (r) { return r.locked !== 'system' && match(r); }), inner = fw.rules.filter(function (r) { return r.locked === 'system' && match(r); });
      mine.sort(function (a, b) { return (parseInt(a.port, 10) || 0) - (parseInt(b.port, 10) || 0) || (a.proto < b.proto ? -1 : 1); });
      return (state.form ? formHtml() : '') + '<section class="panel"><div class="fw-head"><div><h2>' + esc(t('Port kuralları')) + '</h2><p class="muted">' + esc(t('Listede olmayan her port dışarıya kapalıdır. Bir kural IPv4 ve IPv6 için birlikte geçerlidir.')) + '</p></div>' +
        '<div class="wr-actions"><input type="search" data-filter aria-label="' + esc(t('Kurallarda ara')) + '" placeholder="' + esc(t('Kurallarda ara')) + '" value="' + esc(state.filter) + '"><button type="button" class="primary" data-new>' + esc(t('Kural ekle')) + '</button></div></div>' +
        '<div class="tablewrap so-full fw-act"><table>' + head(columns) + '<tbody>' + (mine.map(ruleHtml).join('') || '<tr><td colspan="7">' + esc(t('Eşleşen kural yok.')) + '</td></tr>') + '</tbody></table></div></section>' +
        (fw.loose.length ? '<section class="panel"><h2>' + esc(t('Kuralı olmayan programlar')) + '</h2><p class="muted">' + esc(t('Bu programlar dışarıdan bağlantı bekliyor ama port kuralı yok.')) + '</p><div class="tablewrap so-full fw-act"><table>' + head([t('Port'), t('Ne için'), t('Program'), t('Durum'), '']) + '<tbody>' + fw.loose.map(function (p) {
          return '<tr><td><strong><code>' + Number(p.port) + '</code></strong><br><small class="muted">' + esc(PROTO[p.proto]) + '</small></td><td>' + esc(p.label ? t(p.label) : t('Bilinmiyor')) + '</td><td>' + esc(p.process || '—') + '</td><td>' + (p.open ? pill(p.process === 'docker-proxy' ? t('Docker dışarı açıyor') : t('İnternete açık'), 'warn') : pill(t('Duvar kapatıyor'), 'ok')) +
            '</td><td>' + (p.open ? '' : '<button type="button" class="quiet" data-open="' + Number(p.port) + '" data-proto="' + esc(p.proto) + '">' + esc(t('Dışarı aç')) + '</button>') + '</td></tr>';
        }).join('') + '</tbody></table></div></section>' : '') +
        (inner.length ? '<details class="panel fw-inner"' + (needle ? ' open' : '') + '><summary>' + esc(t('Panelin iç kuralları ({n})', { n: inner.length })) + '</summary><p class="muted">' + esc(t('Docker ve site ağlarının sunucuya erişimini sınırlar. Panel kurar; buradan değiştirilmez.')) + '</p><div class="tablewrap so-full fw-act"><table>' + head(columns) + '<tbody>' + inner.map(ruleHtml).join('') + '</tbody></table></div></details>' : '');
    }

    /* ------------------------------------------------------------- blocks */
    function blocksHtml() {
      var fw = state.fw, d = state.draft, needle = state.filter.trim().toLowerCase();
      var rows = manual().filter(function (b) { return !needle || (b.address + ' ' + b.note).toLowerCase().indexOf(needle) >= 0; });
      var picked = rows.filter(function (b) { return state.picked[b.id]; }).length;
      return '<section class="panel"><h2>' + esc(t('Adres engelle')) + '</h2><p class="muted">' + esc(t('Engellenen adres sunucunun hiçbir servisine ulaşamaz; siteye Cloudflare üzerinden gelse bile.')) + '</p>' +
        '<form data-block><label class="wr-field"><span>' + esc(t('Adresler (her satıra bir tane; aralık da olur: 203.0.113.0/24)')) + '</span><textarea name="addresses" rows="3" required spellcheck="false" placeholder="203.0.113.10">' + esc(d.addresses) + '</textarea></label>' +
        '<div class="wr-row"><label class="wr-field"><span>' + esc(t('Neden')) + '</span><input name="note" maxlength="120" value="' + esc(d.note) + '"></label><label class="wr-field"><span>' + esc(t('Süre')) + '</span><select name="hours">' + DURATIONS.map(function (x) {
          return '<option value="' + x[0] + '"' + (x[0] === d.hours ? ' selected' : '') + '>' + esc(t(x[1])) + '</option>';
        }).join('') + '</select></label><div class="wr-actions"><button type="submit" class="primary">' + esc(t('Engelle')) + '</button></div></div></form>' +
        (state.skipped.length ? '<div class="notice warn"><strong>' + esc(t('Engellenmeyenler')) + '</strong><ul>' + state.skipped.map(function (s) { return '<li><code>' + esc(s.address) + '</code> · ' + esc(t(s.reason)) + '</li>'; }).join('') + '</ul></div>' : '') + '</section>' +
        '<section class="panel"><div class="fw-head"><h2>' + esc(t('Elle engellenenler')) + '</h2><div class="wr-actions">' + (picked ? '<button type="button" class="quiet" data-remove>' + esc(t('Seçilenlerin engelini kaldır ({n})', { n: picked })) + '</button>' : '') +
        (manual().length > 5 ? '<input type="search" data-filter aria-label="' + esc(t('Engellerde ara')) + '" placeholder="' + esc(t('Engellerde ara')) + '" value="' + esc(state.filter) + '">' : '') + '</div></div>' +
        (rows.length ? '<div class="tablewrap so-full fw-act"><table><thead><tr><th><input type="checkbox" data-all aria-label="' + esc(t('Hepsini seç')) + '"' + (picked === rows.length ? ' checked' : '') + '></th><th>' + [t('Adres'), t('Neden'), t('Engelleyen'), t('Bitiş'), ''].map(esc).join('</th><th>') + '</th></tr></thead><tbody>' + rows.map(function (b) {
          return '<tr><td><input type="checkbox" data-pick="' + esc(b.id) + '" aria-label="' + esc(plain(b.address)) + '"' + (state.picked[b.id] ? ' checked' : '') + '></td><td><code>' + esc(plain(b.address)) + '</code></td><td>' + esc(b.note || '—') + '</td><td>' + esc(b.created_by || '—') + '<br><small class="muted">' + esc(when(b.created_at)) +
            '</small></td><td>' + esc(until(b.expires_at)) + '</td><td><button type="button" class="quiet" data-unblock="' + esc(b.id) + '">' + esc(t('Engeli kaldır')) + '</button></td></tr>';
        }).join('') + '</tbody></table></div>' : '<p class="empty">' + esc(needle ? t('Eşleşen adres yok.') : t('Elle engellenmiş adres yok.')) + '</p>') + '</section>' +
        countriesHtml() + listsHtml() +
        '<section class="panel"><h2>' + esc(t('Kendiliğinden engellenenler')) + '</h2><p class="muted">' + esc(t('Otomatik korumanın ve üst üste yanlış parolanın engelledikleri. Süresi dolunca kendiliğinden kalkar.')) + '</p>' + automatic() + '</section>';
    }

    function rulePlaces() { return state.places || state.fw.countries; }
    function listProblem(key) { var x = state.fw.lists[key]; return x && x.error ? x.at ? t('Son indirme başarısız; {zaman} tarihli kopya kullanılıyor.', { zaman: when(x.at) }) : t('İndirilemedi; bir saat içinde yeniden denenecek.') : ''; }

    function countriesHtml() {
      var c = rulePlaces(), fw = state.fw, dirty = state.places && JSON.stringify(state.places) !== JSON.stringify(fw.countries), on = c.mode !== 'off';
      var names = (fw.codes.match(/../g) || []).map(function (code) { return [code, country(code)]; }).sort(function (a, b) { return a[1].localeCompare(b[1], 'tr'); });
      var lost = !on || !c.web ? [] : fw.visitors.filter(function (v) { return (c.list.indexOf(v.country) >= 0) === (c.mode === 'deny'); });
      var people = lost.reduce(function (sum, v) { return sum + v.n; }, 0), bad = c.list.filter(function (code) { return listProblem('country-' + code.toLowerCase()); });
      return '<section class="panel fw-form" data-countries-box><h2>' + esc(t('Ülkeler')) + '</h2><form data-countries>' +
        choice('country-mode', c.mode, ['off', 'deny', 'allow'].map(function (m) { return [m, t(COUNTRY_MODES[m][0]), t(COUNTRY_MODES[m][1])]; })) +
        (!on ? '' : '<div class="fw-chips">' + c.list.map(function (code) { return '<span class="fw-chip">' + esc(country(code)) + '<button type="button" data-country-drop="' + code + '" aria-label="' + esc(t('{ulke} çıkar', { ulke: country(code) })) + '">' + icon('close') + '</button></span>'; }).join('') +
          '<select data-country-add aria-label="' + esc(t('Ülke ekle')) + '"><option value="">' + esc(t('Ülke ekle')) + '…</option>' + names.filter(function (x) { return c.list.indexOf(x[0]) < 0; }).map(function (x) { return '<option value="' + x[0] + '">' + esc(x[1]) + '</option>'; }).join('') + '</select></div>' +
          '<fieldset class="fw-offs"><legend>' + esc(t('Nerede geçerli')) + '</legend><label><input type="checkbox" name="web"' + (c.web ? ' checked' : '') + '> ' + esc(t('Siteler')) + '</label><label><input type="checkbox" name="ports"' + (c.ports ? ' checked' : '') + '> ' + esc(t('Diğer portlar (SSH, FTP, posta kutuları, Docker)')) + '</label></fieldset>' +
          (c.list.length && c.web ? '<p class="notice' + (people ? ' warn' : '') + '">' + esc(people ? t('Bu kural son 30 günde sitelere gelen {n} ziyaretçiyi geri çevirirdi: {ulkeler}.', { n: people, ulkeler: lost.slice(0, 5).map(function (v) { return country(v.country) + ' ' + v.n; }).join(', ') + (lost.length > 5 ? ' …' : '') }) : t('Son 30 günde bu kurala takılacak ziyaretçi gelmemiş.')) + '</p>' : '') +
          (bad.length ? '<p class="notice warn">' + esc(t('Adres listesi indirilemeyen ülkeler: {ulkeler}. Bir saat içinde yeniden denenecek.', { ulkeler: bad.map(country).join(', ') })) + '</p>' : '') +
          '<p class="muted">' + esc(t('Gelen e-posta, DNS, SSL yenileme, Google ve Bing botları, güvenli adresler ve panelin kendisi bu kurala takılmaz. Ödeme servisi gibi yurt dışından sitenize bağlanan hizmetleri güvenli adreslere ekleyin.')) + '</p>') +
        '<div class="wr-actions"><button type="submit" class="primary"' + (dirty ? '' : ' disabled') + '>' + esc(t('Kaydet')) + '</button>' + (dirty ? '<button type="button" class="quiet" data-countries-cancel>' + esc(t('Vazgeç')) + '</button>' : '') + '</div></form></section>';
    }

    function listsHtml() {
      var fw = state.fw;
      return '<section class="panel"><h2>' + esc(t('Hazır saldırgan listeleri')) + '</h2><p class="muted">' + esc(t('Başka sunuculara saldırırken görülen adresler sizi denemeden engellenir. Listeler her gün yenilenir; gelen e-postaya dokunmaz.')) + '</p><ul class="fw-rules">' + Object.keys(LISTS).map(function (key) {
        var on = fw.lists_on.indexOf(key) >= 0, x = fw.lists[key];
        return '<li class="fw-rule fw-list"><label class="fw-rule-name"><input type="checkbox" data-list="' + key + '"' + (on ? ' checked' : '') + '><span><strong>' + esc(LISTS[key][0]) + '</strong><small>' + esc(t(LISTS[key][1])) + '</small>' + (on && listProblem(key) ? '<small class="fw-problem">' + esc(listProblem(key)) + '</small>' : '') + '</span></label><span class="fw-count">' +
          (on && x && x.count ? esc(t('{n} kayıt', { n: x.count.toLocaleString('tr-TR') })) + '<br>' + esc(when(x.at)) : '') + '</span></li>';
      }).join('') + '</ul></section>';
    }

    function automatic() {
      var items = state.fw.blocks.filter(function (b) { return b.rule; }).map(function (b) {
        return [plain(b.address), ruleName(b.rule) + (b.note ? ' · ' + b.note : '') + ' · ' + t('Bitiş: {bitis}', { bitis: until(b.expires_at) }), 'data-unblock="' + esc(b.id) + '"'];
      }).concat(state.fw.banned.map(function (b) {
        return [b.ip, t('Çok sayıda yanlış parola: {servis}', { servis: b.jail }), 'data-unban="' + esc(b.ip) + '" data-jail="' + esc(b.jail) + '"'];
      }));
      if (!items.length) return '<p class="empty">' + esc(t('Şu an yok.')) + '</p>';
      return '<ul class="su-checks">' + items.map(function (x) {
        return '<li class="su-check"><div class="so-text"><strong><button type="button" class="linkish" data-find="' + esc(x[0].split('/')[0]) + '">' + esc(x[0]) + '</button></strong><small>' + esc(x[1]) + '</small></div><button type="button" class="quiet" ' + x[2] + '>' + esc(t('Engeli kaldır')) + '</button></li>';
      }).join('') + '</ul>';
    }

    /* ------------------------------------------------- automatic protection */
    function choice(name, value, items) {
      return '<div class="fw-modes" role="radiogroup">' + items.map(function (x) {
        return '<label class="fw-mode' + (x[0] === value ? ' on' : '') + '"><input type="radio" name="' + name + '" value="' + x[0] + '"' + (x[0] === value ? ' checked' : '') + '><span><strong>' + esc(x[1]) + '</strong><small>' + esc(x[2]) + '</small></span></label>';
      }).join('') + '</div>';
    }
    function modes() { return ['off', 'observe', 'block'].map(function (m) { return [m, t(MODES[m][0]), t(MODES[m][1])]; }); }
    function siteMode(site) { return site.mode || state.guard.mode; }

    function lasts(minutes) {
      return minutes % 1440 === 0 ? t('{n} gün', { n: minutes / 1440 }) : minutes % 60 === 0 ? t('{n} saat', { n: minutes / 60 }) : t('{n} dakika', { n: minutes });
    }
    function stepsHtml() {
      var now = state.steps || state.guard.rules.penalty.steps, names = [t('İlk yakalanma'), t('İkinci'), t('Üçüncü'), t('Dördüncü ve sonrası')];
      return '<section class="panel"><h2>' + esc(t('Ne kadar engellensin?')) + '</h2><p class="muted">' + esc(t('Aynı adres yeniden yakalandıkça bir sonraki süre uygulanır. Cezası bittikten sonra 7 gün temiz kalan baştan başlar. SSH, posta ve SFTP parolası deneyenlerde süreler sabittir: 1, 2, 12, 24 saat.')) +
        '</p><form data-steps class="fw-steps">' + names.map(function (name, i) {
          return '<label class="wr-field"><span>' + esc(name) + '</span><select data-step="' + i + '">' + SPELLS.concat(SPELLS.indexOf(now[i]) < 0 ? [now[i]] : []).sort(function (a, b) { return a - b; }).map(function (m) {
            return '<option value="' + m + '"' + (m === now[i] ? ' selected' : '') + '>' + esc(lasts(m)) + '</option>';
          }).join('') + '</select></label>';
        }).join('') + '<button type="submit" class="primary"' + (state.steps ? '' : ' disabled') + '>' + esc(t('Kaydet')) + '</button></form></section>';
    }

    function outcome(f) {
      if (f.released_at) return pill(t('Yanlış alarm'));
      var span = lasts(Math.round((new Date(f.until) - new Date(f.created_at)) / 60000)) + ' · ' + t('{n}. ceza', { n: f.level });
      if (f.action === 'observed') return pill(t('İzlendi'), 'warn') + '<br><small class="muted">' + esc(t('Engellenirdi: {sure}', { sure: span })) + '</small>';
      return pill(new Date(f.until) > new Date() ? t('Engelli') : t('Engellendi'), 'bad') + '<br><small class="muted">' + esc(span) + '</small>';
    }

    function foundHtml() {
      var g = state.guard, rows = state.all ? g.found : g.found.slice(0, 20);
      if (!rows.length) return '<p class="empty">' + esc(t('Son 7 günde saldırgan bulunmadı.')) + '</p>';
      return '<div class="tablewrap so-full fw-act"><table>' + head([t('Zaman'), t('Adres'), t('Neden'), t('Site'), t('Sonuç'), '']) + '<tbody>' + rows.map(function (f) {
        var ip = plain(f.address);
        return '<tr><td>' + esc(when(f.created_at)) + '</td><td><button type="button" class="linkish" data-find="' + esc(ip.split('/')[0]) + '">' + esc(ip) + '</button>' + (f.country ? '<br><small class="muted">' + esc(country(f.country)) + '</small>' : '') + '</td><td>' + esc(ruleName(f.rule)) + '<br><small class="muted">' + esc(why(f)) + (f.hits > 1 ? ' · ' + esc(t('{n} kez yakalandı', { n: f.hits })) : '') + '</small></td><td>' + esc(f.hostname || '—') + '</td><td>' + outcome(f) + '</td><td>' +
          (f.released_at ? '' : '<button type="button" class="quiet" data-trust="' + esc(ip) + '">' + esc(t('Güvenli say')) + '</button>') + '</td></tr>';
      }).join('') + '</tbody></table></div>' + (g.found.length > rows.length ? '<div class="wr-actions fw-more"><button type="button" class="quiet" data-more>' + esc(t('Hepsini göster ({n})', { n: g.found.length })) + '</button></div>' : '');
    }

    function detectorHtml(rule) {
      var g = state.guard, spec = RULES[rule], set = state.rules[rule], n = 0;
      g.counts.forEach(function (c) { if (c.rule === rule) n += c.n; });
      return '<li class="fw-rule"><label class="fw-rule-name"><input type="checkbox" data-rule-on="' + rule + '"' + (set.on ? ' checked' : '') + '><span><strong>' + esc(t(spec[0])) + '</strong><small>' + esc(t(spec[1])) + '</small></span></label>' +
        '<div class="fw-limits">' + Object.keys(spec[3]).map(function (name) {
          var range = g.fields[rule][name];
          return '<label class="wr-field"><span>' + esc(t(spec[3][name])) + '</span><input type="number" required data-limit="' + rule + '.' + name + '" min="' + range[1] + '" max="' + range[2] + '" value="' + esc(set[name]) + '"></label>';
        }).join('') + '</div><span class="fw-count">' + esc(t('7 günde {n} adres', { n: n })) + '</span>' +
        (rule === 'honeypot' ? '<details class="fw-decoys"' + (state.decoys ? ' open' : '') + '><summary>' + esc(t('Tuzak adresleri düzenle ({n})', { n: set.list.filter(Boolean).length })) + '</summary><textarea data-decoys rows="8" spellcheck="false" aria-label="' + esc(t('Tuzak adresler')) + '">' + esc(set.list.join('\n')) + '</textarea><small class="muted">' + esc(t('Her satıra bir adres. * her şeyin yerine geçer. Sitelerinizde gerçekten var olan bir adres yazmayın.')) + '</small></details>' : '') + '</li>';
    }

    function autoHtml() {
      var g = state.guard;
      if (!g) return '<section class="panel"><p class="empty">' + esc(t('Yükleniyor…')) + '</p></section>';
      var dirty = JSON.stringify(state.rules) !== JSON.stringify(g.rules);
      return '<section class="panel"><h2>' + esc(t('Saldırgan bulununca ne yapılsın?')) + '</h2><p class="muted">' + esc(t('Sitelerin ziyaret günlükleri dakikada bir okunur. Kendi ayarı olan siteler Siteler sekmesindedir.')) + '</p>' + choice('mode', g.mode, modes()) +
        (g.mode === 'observe' ? '<p class="notice">' + esc(t('Birkaç gün izleyin. Aşağıdaki listede tanıdığınız bir adres çıkmıyorsa “Engelle”ye geçebilirsiniz.')) + '</p>' : '') + '</section>' + (g.mode === 'off' ? '' : stepsHtml()) +
        '<section class="panel"><h2>' + esc(t('Yakalananlar')) + '</h2><p class="muted">' + esc(t('Son 7 gün. Tanıdığınız bir adres varsa “Güvenli say” deyin; bir daha yakalanmaz.')) + '</p>' + foundHtml() + '</section>' +
        '<section class="panel"><h2>' + esc(t('Neye bakılıyor')) + '</h2><p class="muted">' + esc(t('Eşik ne kadar küçükse o kadar çabuk yakalar, ama gerçek ziyaretçiyi yakalama olasılığı da artar.')) + '</p><form data-detectors><ul class="fw-rules">' + Object.keys(RULES).map(detectorHtml).join('') + '</ul>' +
        '<div class="wr-actions"><button type="submit" class="primary" data-save' + (dirty ? '' : ' disabled') + '>' + esc(t('Kaydet')) + '</button><button type="button" class="quiet" data-defaults>' + esc(t('Önerilen değerlere dön')) + '</button></div></form></section>' +
        '<section class="panel"><h2>' + esc(t('Güvenli adresler')) + '</h2><p class="muted">' + esc(t('Hiç engellenmezler: ofisiniz, izleme servisiniz, ödeme sağlayıcınız. Sunucunun kendisi, Cloudflare, doğrulanmış arama motorları ve son 14 günde panele giriş yapılmış adresler zaten güvenlidir.')) + '</p>' +
        '<form data-safe class="wr-row"><label class="wr-field"><span>' + esc(t('Adres ya da aralık')) + '</span><input name="address" required maxlength="50" spellcheck="false" autocomplete="off" placeholder="203.0.113.10" value="' + esc(state.safe.address) + '"></label><label class="wr-field"><span>' + esc(t('Not')) + '</span><input name="note" maxlength="120" value="' + esc(state.safe.note) + '"></label><div class="wr-actions"><button type="submit" class="primary">' + esc(t('Ekle')) + '</button></div></form>' +
        (g.safe.length ? '<ul class="su-checks">' + g.safe.map(function (x) {
          return '<li class="su-check"><div class="so-text"><strong>' + esc(plain(x.address)) + '</strong><small>' + esc([x.note, x.created_by, when(x.created_at)].filter(Boolean).join(' · ')) + '</small></div><button type="button" class="quiet" data-unsafe="' + esc(x.id) + '">' + esc(t('Sil')) + '</button></li>';
        }).join('') + '</ul>' : '') + '</section>';
    }

    /* -------------------------------------------------------------- sites */
    function siteForm() {
      var f = state.site;
      if (!f) return '';
      var names = state.guard.sites.filter(function (x) { return f.ids.indexOf(x.id) >= 0; }).map(function (x) { return x.hostname; });
      return '<section class="panel fw-form"><h2>' + esc(names.length === 1 ? names[0] : t('{n} site', { n: names.length })) + '</h2>' + (names.length > 1 ? '<p class="muted">' + esc(names.slice(0, 8).join(', ') + (names.length > 8 ? ' …' : '')) + '</p>' : '') + '<form data-site>' +
        choice('site-mode', f.mode, [['', t('Genel ayar'), t('Otomatik koruma sekmesindeki seçim geçerli: {mod}.', { mod: t(MODES[state.guard.mode][0]) })]].concat(modes())) +
        '<fieldset class="fw-offs"><legend>' + esc(t('Bu sitede bakılacaklar')) + '</legend>' + Object.keys(RULES).map(function (rule) {
          return '<label title="' + esc(t(RULES[rule][1])) + '"><input type="checkbox" data-site-rule="' + rule + '"' + (f.off.indexOf(rule) < 0 ? ' checked' : '') + '> ' + esc(t(RULES[rule][0])) + '</label>';
        }).join('') + '</fieldset><fieldset class="fw-offs"><legend>' + esc(t('Ülke kuralı')) + '</legend><label><input type="checkbox" name="country-on"' + (f.countryOff ? '' : ' checked') + '> ' + esc(t('Bu sitede de geçerli')) + '</label></fieldset><div class="wr-actions"><button type="submit" class="primary">' + esc(t('Kaydet')) + '</button><button type="button" class="quiet" data-site-cancel>' + esc(t('Vazgeç')) + '</button></div></form></section>';
    }

    function sitesHtml() {
      var g = state.guard, needle = state.filter.trim().toLowerCase();
      if (!g) return '<section class="panel"><p class="empty">' + esc(t('Yükleniyor…')) + '</p></section>';
      var rows = g.sites.filter(function (x) { return !needle || x.hostname.toLowerCase().indexOf(needle) >= 0; });
      var chosen = rows.filter(function (x) { return state.chosen[x.id]; }).length;
      return siteForm() + '<section class="panel"><div class="fw-head"><div><h2>' + esc(t('Siteler')) + '</h2><p class="muted">' + esc(t('Bir siteye saldıran adres engellenirse bütün sunucudan engellenir. “Kapalı” site izlenmez; ona saldıran bulunmaz.')) + '</p></div><div class="wr-actions">' +
        (chosen ? '<button type="button" class="primary" data-site-many>' + esc(t('Seçilenleri ayarla ({n})', { n: chosen })) + '</button>' : '') +
        (g.sites.length > 5 ? '<input type="search" data-filter aria-label="' + esc(t('Sitelerde ara')) + '" placeholder="' + esc(t('Sitelerde ara')) + '" value="' + esc(state.filter) + '">' : '') + '</div></div>' +
        (rows.length ? '<div class="tablewrap so-full fw-act"><table><thead><tr><th><input type="checkbox" data-all aria-label="' + esc(t('Hepsini seç')) + '"' + (chosen === rows.length ? ' checked' : '') + '></th><th>' + [t('Site'), t('Saldırgan bulununca'), t('Bakılmayanlar'), t('Son 7 gün'), ''].map(esc).join('</th><th>') + '</th></tr></thead><tbody>' + rows.map(function (x) {
          var mode = siteMode(x);
          return '<tr><td><input type="checkbox" data-pick="' + esc(x.id) + '" aria-label="' + esc(x.hostname) + '"' + (state.chosen[x.id] ? ' checked' : '') + '></td><td><strong>' + esc(x.hostname) + '</strong></td><td>' + pill(t(MODES[mode][0]), { off: '', observe: 'warn', block: 'ok' }[mode]) + (x.mode ? '' : ' <small class="muted">' + esc(t('genel ayar')) + '</small>') + '</td><td>' + esc(x.rules_off.map(ruleName).concat(x.country_off ? [t('Ülke kuralı')] : []).join(', ') || '—') + '</td><td>' +
            esc(x.caught ? t('{n} adres', { n: x.caught }) : '—') + '</td><td><button type="button" class="quiet" data-site-edit="' + esc(x.id) + '">' + esc(t('Ayarla')) + '</button></td></tr>';
        }).join('') + '</tbody></table></div>' : '<p class="empty">' + esc(t('Eşleşen site yok.')) + '</p>') + '</section>';
    }

    /* ---------------------------------------------------------- outgoing */
    function watched() { return state.out ? state.out.found.filter(function (f) { return !f.accepted_at && OUT[f.rule]; }) : []; }
    function kindName(kind) { return kind === 'site' ? t('Site') : kind === 'app' ? t('Docker uygulaması') : t('Konteyner'); }
    function service(port, proto) { return (SERVICE[port] ? SERVICE[port] + ' · ' : '') + port + '/' + proto; }
    function outText(f) {
      var d = f.detail || {};
      if (f.rule === 'scan') return t('5 dakikada {n} ayrı adres, port {port}', { n: count(d.count), port: d.port });
      if (f.rule === 'flood') return t('{adres} · 5 dakikada {boyut}, {n} bağlantı', { adres: d.address, boyut: bytes(d.bytes), n: count(d.count) });
      return [d.address, d.port ? t('port {port}', { port: d.port }) : '', d.list ? (LISTS[d.list] ? LISTS[d.list][0] : t('kendi engel listeniz')) : t('{n} deneme', { n: count(d.count) })].filter(Boolean).join(' · ');
    }
    function isShut(address, owner) { return state.out.closed.some(function (c) { return plain(c.address) === address && (!c.owner || c.owner === owner); }); }

    function outFoundHtml() {
      var open = watched(), fine = state.out.found.filter(function (f) { return f.accepted_at && OUT[f.rule]; });
      return '<section class="panel"><h2>' + esc(t('Dikkat gerektirenler')) + '</h2>' + (open.length ? '<ul class="su-checks">' + open.map(function (f) {
        var d = f.detail || {}, shuts = d.address && ['listed', 'odd', 'flood'].indexOf(f.rule) >= 0;
        return '<li class="su-check"><span class="su-ico warn">' + icon('waf') + '</span><div class="so-text"><strong>' + esc(f.name + ': ' + t(OUT[f.rule][0])) + '</strong><small>' + esc(outText(f) + ' · ' + when(f.last_at)) + '</small><small>' + esc(t(OUT[f.rule][1])) + '</small></div><div class="wr-actions">' +
          (shuts ? isShut(d.address, f.owner) ? pill(t('Kapalı')) : '<button type="button" class="quiet" data-shut="' + esc(d.address) + '" data-owner="' + esc(f.owner) + '" data-name="' + esc(f.name) + '">' + esc(t('Hedefi kapat')) + '</button>' : '') +
          '<button type="button" class="quiet" data-accept="' + Number(f.id) + '">' + esc(t('Beklenen bir şey')) + '</button></div></li>';
      }).join('') + '</ul>' : '<p class="empty">' + esc(t('Son 7 günde şüpheli bir dış bağlantı görülmedi.')) + '</p>') +
        (fine.length ? '<details class="fw-fine"><summary>' + esc(t('Beklenen sayılanlar ({n})', { n: fine.length })) + '</summary><ul class="su-checks">' + fine.map(function (f) {
          return '<li class="su-check"><div class="so-text"><strong>' + esc(f.name + ': ' + t(OUT[f.rule][0])) + '</strong><small>' + esc(outText(f)) + '</small></div><button type="button" class="quiet" data-unaccept="' + Number(f.id) + '">' + esc(t('Yeniden izle')) + '</button></li>';
        }).join('') + '</ul></details>' : '') + '</section>';
    }

    function ownersHtml() {
      var o = state.out, late = !o.last_run || Date.now() - new Date(o.last_run) > 600000;
      return '<section class="panel"><div class="fw-head"><div><h2>' + esc(t('Kim nereye bağlanıyor')) + '</h2><p class="muted">' + esc(t('Sitelerin ve Docker uygulamalarının kendi başlattığı bağlantılar. Ziyaretçilere verilen yanıtlar sayılmaz. Ayrıntı için ada tıklayın.')) + '</p></div>' +
        '<div class="fw-span" role="group" aria-label="' + esc(t('Dönem')) + '">' + SPANS.map(function (x) { return '<button type="button" class="quiet" data-days="' + x[0] + '" aria-pressed="' + (x[0] === state.days) + '">' + esc(t(x[1])) + '</button>'; }).join('') + '</div></div>' +
        (late ? '<p class="notice warn">' + esc(t('Son 10 dakikadır sayım yapılmadı. Sunucuda “systemctl status cloudpanel-outbound” nedenini yazar.')) + '</p>' : '') +
        (o.owners.length ? '<div class="tablewrap fw-wide"><table>' + head([t('Kim'), t('Tür'), t('Ayrı adres'), t('Bağlantı'), t('Gönderilen'), t('Geri çevrilen'), t('Son')]) + '<tbody>' + o.owners.map(function (x) {
          return '<tr' + (state.place && state.place.owner === x.owner ? ' class="on"' : '') + '><td><button type="button" class="linkish" data-place-of="' + esc(x.owner) + '">' + esc(x.name) + '</button></td><td>' + esc(kindName(x.kind)) + '</td><td>' + count(x.addresses) + (x.more ? '+' : '') + '</td><td>' + count(x.tries) + '</td><td>' + esc(bytes(x.bytes)) + '</td><td>' + (x.refused ? pill(count(x.refused), 'warn') : '—') + '</td><td>' + esc(when(x.last_at)) + '</td></tr>';
        }).join('') + '</tbody></table></div>' : '<p class="empty">' + esc(t('Bu dönemde dışarıya bağlanan site ya da uygulama yok.')) + '</p>') + '</section>';
    }

    function placeHtml() {
      var p = state.place;
      if (!p) return '';
      return '<section class="panel" data-place-box><div class="fw-head"><h2>' + esc(p.name || '…') + '</h2><button type="button" class="quiet" data-place-close>' + esc(t('Gizle')) + '</button></div>' + (!p.places ? '<p class="empty">' + esc(t('Yükleniyor…')) + '</p>' :
        '<div class="tablewrap fw-act fw-wider"><table>' + head([t('Adres'), t('Ülke'), t('Servis'), t('Bağlantı'), t('Gönderilen'), t('İlk'), t('Son'), '']) + '<tbody>' + p.places.map(function (x) {
          if (!x.port) return '<tr><td>' + esc(t('Diğer adresler (çok fazla olduğu için tek tek yazılmadı)')) + '</td><td>—</td><td>—</td><td>' + count(x.tries) + '</td><td>' + esc(bytes(x.bytes)) + '</td><td>' + esc(when(x.first_at)) + '</td><td>' + esc(when(x.last_at)) + '</td><td></td></tr>';
          var named = x.name && x.name !== '-';
          return '<tr><td><strong>' + esc(named ? x.name : x.address) + '</strong>' + (named ? '<br><small class="muted">' + esc(x.address) + '</small>' : '') + '</td><td>' + esc(country(x.country) || '—') + '</td><td>' + esc(service(x.port, x.proto)) + '</td><td>' + count(x.tries) + (x.refused ? ' ' + pill(x.refused === x.tries ? t('Geri çevrildi') : t('{n} geri çevrildi', { n: count(x.refused) }), 'warn') : '') + '</td><td>' + esc(bytes(x.bytes)) + '</td><td>' + esc(when(x.first_at)) + '</td><td>' + esc(when(x.last_at)) + '</td><td>' +
            (isShut(x.address, p.owner) ? pill(t('Kapalı')) : x.refused === x.tries && x.refused ? '' : '<button type="button" class="quiet" data-shut="' + esc(x.address) + '" data-owner="' + esc(p.owner) + '" data-name="' + esc(p.name) + '">' + esc(t('Hedefi kapat')) + '</button>') + '</td></tr>';
        }).join('') + '</tbody></table></div><p class="muted">' + esc(t('Adres adları ters DNS kaydından gelir; büyük bulut firmalarında gerçek siteyi göstermeyebilir.')) + '</p>') + '</section>';
    }

    function shutHtml() {
      var o = state.out, form = state.shut;
      return '<section class="panel fw-form"><h2>' + esc(t('Kapatılan hedefler')) + '</h2><p class="muted">' + esc(t('Buradaki adreslere siteler ve Docker uygulamaları bağlanamaz. Sunucunun kendi güncellemeleri ve gelen ziyaretçiler etkilenmez.')) + '</p>' +
        '<form data-shut-form><div class="wr-row"><label class="wr-field"><span>' + esc(t('Adres')) + '</span><input name="address" required maxlength="50" spellcheck="false" autocomplete="off" placeholder="203.0.113.10" value="' + esc(form.address) + '"></label><label class="wr-field"><span>' + esc(t('Kim bağlanamasın')) + '</span><select name="owner"><option value="">' + esc(t('Bütün siteler ve uygulamalar')) + '</option>' + o.choices.map(function (c) {
          return '<option value="' + esc(c.owner) + '"' + (c.owner === form.owner ? ' selected' : '') + '>' + esc(c.name + ' (' + kindName(c.kind) + ')') + '</option>';
        }).join('') + '</select></label><div class="wr-actions"><button type="submit" class="primary">' + esc(t('Hedefi kapat')) + '</button></div></div></form>' +
        (o.closed.length ? '<ul class="su-checks">' + o.closed.map(function (c) {
          return '<li class="su-check"><div class="so-text"><strong>' + esc(plain(c.address)) + '</strong><small>' + esc((c.name || t('Bütün siteler ve uygulamalar')) + ' · ' + when(c.created_at) + (c.created_by ? ' · ' + c.created_by : '')) + '</small></div><button type="button" class="quiet" data-reopen="' + esc(c.id) + '">' + esc(t('Yeniden aç')) + '</button></li>';
        }).join('') + '</ul>' : '<p class="empty">' + esc(t('Kapatılmış hedef yok.')) + '</p>') + '</section>';
    }

    function outboundHtml() {
      if (!state.out) return '<section class="panel"><p class="empty">' + esc(t('Yükleniyor…')) + '</p></section>';
      return outFoundHtml() + ownersHtml() + placeHtml() + shutHtml();
    }

    function shut(address, owner, name) {
      act(request('/admin/firewall/outbound/closed', 'POST', { address: address, owner: owner || null }), function () {
        state.shut = { address: '', owner: '' };
        state.done = name ? t('{ad} artık {adres} adresine bağlanamaz.', { ad: name, adres: address }) : t('Hiçbir site ya da uygulama artık {adres} adresine bağlanamaz.', { adres: address });
      });
    }

    function bindOutbound() {
      each('[data-show]', function (b) { b.onclick = function () { show(b.dataset.show); }; });
      each('[data-days]', function (b) { b.onclick = function () { state.days = Number(b.dataset.days); state.done = ''; paint(); loadOut(); }; });
      each('[data-place-of]', function (b) {
        b.onclick = function () {
          state.place = { owner: b.dataset.placeOf, name: b.textContent }; state.done = ''; paint();
          loadOut().then(function () { var box = root.querySelector('[data-place-box]'); if (box) box.scrollIntoView({ block: 'start', behavior: 'smooth' }); });
        };
      });
      each('[data-place-close]', function (b) { b.onclick = function () { state.place = null; paint(); }; });
      each('[data-shut]', function (b) {
        b.onclick = function () {
          uiConfirm({ title: t('{adres} kapatılsın mı?', { adres: b.dataset.shut }), body: t('{ad} bu adrese bağlanamaz; o adresteki servisi kullanan özellikler çalışmaz. İstediğiniz an yeniden açabilirsiniz.', { ad: b.dataset.name }), confirmLabel: N_('Kapat') })
            .then(function (ok) { if (ok) shut(b.dataset.shut, b.dataset.owner, b.dataset.name); });
        };
      });
      each('[data-shut-form]', function (f) {
        f.oninput = function () { state.shut = { address: f.elements.address.value, owner: f.elements.owner.value }; };
        f.onsubmit = function (e) {
          e.preventDefault();
          var name = state.shut.owner ? state.out.choices.filter(function (c) { return c.owner === state.shut.owner; })[0].name : '';
          shut(state.shut.address.trim(), state.shut.owner, name);
        };
      });
      each('[data-reopen]', function (b) { b.onclick = function () { act(request('/admin/firewall/outbound/closed/' + b.dataset.reopen, 'DELETE'), function () { state.done = t('Hedef yeniden açıldı.'); }); }; });
      var accept = function (id, yes) { act(request('/admin/firewall/outbound/findings/' + id, 'PUT', { accepted: yes }), function () { state.done = yes ? t('Bu hedef için bir daha uyarılmayacaksınız.') : t('Yeniden izleniyor.'); }); };
      each('[data-accept]', function (b) { b.onclick = function () { accept(b.dataset.accept, true); }; });
      each('[data-unaccept]', function (b) { b.onclick = function () { accept(b.dataset.unaccept, false); }; });
    }

    /* ---------------------------------------------------------------- log */
    function answerHtml() {
      var a = state.answer, items = [];
      if (!a) return '';
      var add = function (tone, title, text, button) { items.push('<li class="su-check"><span class="su-ico ' + tone + '">' + icon('waf') + '</span><div class="so-text"><strong>' + esc(title) + '</strong><small>' + esc(text) + '</small></div>' + (button || '') + '</li>'); };
      a.blocks.forEach(function (b) {
        add('bad', t(b.rule ? N_('Otomatik koruma engelledi: {adres}') : N_('Elle engellenmiş: {adres}'), { adres: plain(b.address) }), (b.rule ? ruleName(b.rule) + (b.note ? ' · ' + b.note : '') : b.note || t('Neden yazılmamış')) + ' · ' + t('Bitiş: {bitis}', { bitis: until(b.expires_at) }), '<button type="button" class="quiet" data-unblock="' + esc(b.id) + '">' + esc(t('Engeli kaldır')) + '</button>');
      });
      a.jails.forEach(function (jail) {
        add('bad', t('Çok sayıda yanlış parola yüzünden engelli'), t('Fail2ban listesi: {servis}', { servis: jail }), '<button type="button" class="quiet" data-unban="' + esc(a.ip) + '" data-jail="' + esc(jail) + '">' + esc(t('Engeli kaldır')) + '</button>');
      });
      a.caught.forEach(function (f) {
        add(f.released_at ? 'unknown' : 'warn', ruleName(f.rule) + (f.hostname ? ': ' + f.hostname : ''), when(f.created_at) + ' · ' + why(f) + ' · ' + (f.released_at ? t('Yanlış alarm') : f.action === 'blocked' ? t('Engellendi') : t('Yalnız izlendi')));
      });
      a.lists.forEach(function (key) {
        if (LISTS[key]) add('bad', t('Hazır listede: {liste}', { liste: LISTS[key][0] }), t(LISTS[key][1]));
        if (key === 'crawlers') add('ok', t('Google ya da Bing botu'), t('Ülke kuralı ve hazır listeler bu adrese uygulanmaz.'));
      });
      if (a.country && turnedAway(a.country) && !a.safe && a.lists.indexOf('crawlers') < 0) add('bad', t('Ülke kuralı {ulke} adreslerini geri çeviriyor', { ulke: country(a.country) }), t('Son 14 günde panele giriş yaptıysa etkilenmez.'));
      if (a.safe) add('ok', t('Güvenli adresler listesinde'), t('Otomatik koruma bu adrese dokunmaz.'));
      a.rules.forEach(function (r) {
        add(r.action === 'allow' ? 'ok' : 'bad', r.action === 'allow' ? t('Bu adrese özel izin var') : t('Port kuralı bu adresi engelliyor'), shown(r.port) + ' · ' + r.source);
      });
      a.sites.forEach(function (s) { add('bad', t('{site} bu adresi engelliyor', { site: s.hostname }), t('Alan adının Web Kuralları sekmesindeki engelli adresler listesinde.')); });
      if (a.panel) add('warn', t('Panele giremez'), a.panel === 'all' ? t('Panel yalnız izinli adreslere açık ve bu adres listede değil.') : t('Yönetici hesapları yalnız izinli adreslerden girebilir ve bu adres listede değil.'));
      a.waf.forEach(function (w) {
        add('warn', t('Web saldırı filtresi bir isteği reddetti: {site}', { site: w.host || '—' }), (w.at ? when(w.at) + ' · ' : '') + w.path + (w.rule ? ' · ' + t('kural {n}', { n: w.rule }) + (w.message ? ' (' + w.message + ')' : '') : ''));
      });
      [['closed', t('Dışarıya kapalı portları denedi')], ['blocked', t('Engelliyken denemeye devam etti')], ['listed', t('Hazır liste ya da ülke kuralı geri çevirdi')], ['inner', t('İç ağdan kapalı portları denedi')], ['out', t('Sunucudan bu adrese çıkış engellendi')]].forEach(function (group) {
        var rows = a.tried.filter(function (x) { return x.kind === group[0]; });
        if (!rows.length) return;
        var total = rows.reduce(function (sum, x) { return sum + x.count; }, 0);
        add('warn', group[1], t('24 saatte {n} kez', { n: total }) + ' · ' + rows.slice(0, 12).map(function (x) { return (x.port || '') + (x.port ? '/' : '') + x.proto + (x.label ? ' (' + t(x.label) + ')' : ''); }).join(', ') + (rows.length > 12 ? ' …' : ''));
      });
      if (a.cloudflare) add('unknown', t('Bu bir Cloudflare adresi'), t('Arkasında birçok ziyaretçi vardır; tek başına engellenmez.'));
      if (a.inner) add('unknown', t('Bu adres sunucunun kendisi ya da iç ağı'), t('Dışarıdan gelen bir ziyaretçi değildir.'));
      var blocked = a.blocks.length || a.cloudflare || a.inner || a.yours;
      return '<div class="fw-head"><h3>' + esc(a.ip) + (a.country ? ' <small class="muted">' + esc(country(a.country)) + '</small>' : '') + (a.yours ? ' <small class="muted">' + esc(t('(sizin adresiniz)')) + '</small>' : '') + '</h3><div class="wr-actions">' + (blocked ? '' : '<button type="button" class="quiet" data-answer-block>' + esc(t('Engelle')) + '</button>') + (a.safe || a.inner || a.cloudflare ? '' : '<button type="button" class="quiet" data-trust="' + esc(a.ip) + '">' + esc(t('Güvenli say')) + '</button>') + '</div></div>' + (items.length ? '<ul class="su-checks">' + items.join('') + '</ul>' :
        '<p class="notice ok">' + esc(t('Bu adresi engelleyen bir şey yok ve son 24 saatte geri çevrilmemiş. Sorun büyük olasılıkla karşı tarafın internetinde, DNS’te ya da sitenin kendisinde.')) + '</p>') + requestsHtml(a);
    }

    function requestsHtml(a) {
      if (!a.requests.length) return '';
      return '<h4>' + esc(t('Bugün sitelerde yaptıkları ({n} istek)', { n: a.request_count })) + '</h4><div class="tablewrap"><table>' + head([t('Zaman'), t('Site'), t('İstek'), t('Yanıt'), t('Tarayıcı')]) + '<tbody>' + a.requests.map(function (r) {
        return '<tr><td>' + esc(when(r.at)) + '</td><td>' + esc(r.site) + '</td><td><code>' + esc(r.method + ' ' + r.path) + '</code></td><td>' + Number(r.status) + '</td><td><small class="muted">' + esc(r.ua || '—') + '</small></td></tr>';
      }).join('') + '</tbody></table></div>';
    }

    function eventText(e) {
      var m = e.meta || {};
      if (e.type === 'firewall_rule_undone') return (m.rule || '') + ' · ' + (m.how === 'user' ? t('elle') : t('60 saniyede onaylanmadı'));
      if (e.type.indexOf('outbound_') === 0) return [m.name || t('Bütün siteler ve uygulamalar'), OUT[m.out_rule] ? t(OUT[m.out_rule][0]) : '', plain(m.address || m.target || '')].filter(Boolean).join(' · ');
      if (e.type === 'firewall_guard_changed') return m.mode ? t(MODES[m.mode][0]) : t('Eşikler');
      if (e.type === 'firewall_countries_changed') return t(COUNTRY_MODES[m.mode][0]) + (m.mode === 'off' ? '' : ': ' + m.list.slice(0, 8).map(country).join(', ') + (m.list.length > 8 ? ' …' : ''));
      if (e.type === 'firewall_lists_changed') return m.lists.map(function (key) { return LISTS[key][0]; }).join(', ') || t('Hepsi kapalı');
      if (e.type === 'firewall_sites_changed') return (m.sites || []).join(', ') + (m.count > 10 ? ' … (' + m.count + ')' : '') + ' · ' + (m.mode ? t(MODES[m.mode][0]) : t('Genel ayar'));
      return m.rule || (m.address || '') + (m.count > 10 ? ' … (' + m.count + ')' : '') + (m.note ? ' · ' + m.note : '');
    }

    function logHtml() {
      var log = state.log;
      var form = '<section class="panel"><h2>' + esc(t('Bu adres neden giremiyor?')) + '</h2><p class="muted">' + esc(t('Bir IP adresi yazın; bütün engel listelerine, site kurallarına ve saldırı filtresine birlikte bakılır.')) + '</p><form class="wr-row" data-ask><label class="wr-field"><span>' + esc(t('IP adresi')) + '</span><input name="ip" required maxlength="45" spellcheck="false" autocomplete="off" placeholder="203.0.113.10" value="' + esc(state.ask) + '"></label>' +
        '<div class="wr-actions"><button type="submit" class="primary">' + esc(t('Bak')) + '</button></div></form>' + answerHtml() + '</section>';
      if (!log) return form + '<section class="panel"><p class="empty">' + esc(t('Yükleniyor…')) + '</p></section>';
      return form + '<section class="panel"><h2>' + esc(t('Yapılan değişiklikler')) + '</h2>' + (log.events.length ? '<div class="tablewrap"><table>' + head([t('Zaman'), t('Ne oldu'), t('Ayrıntı'), t('Kim')]) + '<tbody>' + log.events.map(function (e) {
        return '<tr><td>' + esc(when(e.created_at)) + '</td><td>' + esc(t(EVENT[e.type] || e.type)) + '</td><td>' + esc(eventText(e)) + '</td><td>' + esc(e.username) + '</td></tr>';
      }).join('') + '</tbody></table></div>' : '<p class="empty">' + esc(t('Son 30 günde değişiklik yok.')) + '</p>') + '</section>' +
        '<section class="panel"><h2>' + esc(t('Geri çevrilen bağlantılar')) + '</h2><p class="muted">' + esc(t('Son 24 saat. Günlük dolmasın diye her deneme yazılmaz; sayılar bir örnektir.')) + '</p>' + (log.recent.length ? '<div class="tablewrap"><table>' + head([t('Zaman'), t('Adres'), t('Port'), t('Neden')]) + '<tbody>' + log.recent.map(function (r) {
          return '<tr><td>' + esc(when(r.at)) + '</td><td><button type="button" class="linkish" data-find="' + esc(r.ip) + '">' + esc(r.ip) + '</button></td><td>' + esc(r.port ? r.port + '/' + r.proto : r.proto) + '</td><td>' + esc(t(KIND[r.kind])) + '</td></tr>';
        }).join('') + '</tbody></table></div>' : '<p class="empty">' + esc(t('Son 24 saatte kayıt yok.')) + '</p>') + '</section>' +
        '<section class="panel"><h2>' + esc(t('Yanlış parola engelleri')) + '</h2>' + (log.bans.length ? '<div class="tablewrap"><table>' + head([t('Zaman'), t('Adres'), t('Servis')]) + '<tbody>' + log.bans.map(function (b) {
          return '<tr><td>' + esc(when(b.at)) + '</td><td><button type="button" class="linkish" data-find="' + esc(b.ip) + '">' + esc(b.ip) + '</button></td><td>' + esc(b.jail) + '</td></tr>';
        }).join('') + '</tbody></table></div>' : '<p class="empty">' + esc(t('Son 24 saatte kayıt yok.')) + '</p>') + '</section>';
    }

    /* -------------------------------------------------------------- paint */
    function paint() {
      if (!root) return;
      var note = (state.error ? '<p class="notice danger" role="alert">' + esc(state.error) + '</p>' : '') + (state.done ? '<p class="notice ok" role="status">' + esc(state.done) + '</p>' : '');
      if (!state.fw) { root.innerHTML = '<section class="panel">' + (note || '<p class="empty">' + esc(t('Yükleniyor…')) + '</p>') + '</section>'; return; }
      var focus = document.activeElement, back = focus && root.contains(focus) && focus.matches('[data-filter]') ? focus.selectionStart : -1;
      root.innerHTML = '<div class="fw-page"><div class="sub-row-tabs" role="tablist">' + TABS.map(function (x) {
        return '<button type="button" role="tab" data-tab="' + x[0] + '" aria-selected="' + (x[0] === state.tab) + '"' + (x[0] === state.tab ? ' class="active"' : '') + '>' + esc(t(x[1])) + '</button>';
      }).join('') + '</div>' + pendingHtml() + note + { home: homeHtml, ports: portsHtml, blocks: blocksHtml, auto: autoHtml, sites: sitesHtml, outbound: outboundHtml, log: logHtml }[state.tab]() + '</div>';
      bind();
      /* It stays in sight while scrolling, so it leaves by itself. */
      clearTimeout(gone);
      if (state.done) gone = setTimeout(function () { var ok = root && root.querySelector('.fw-page>.notice.ok'); state.done = ''; if (ok) ok.remove(); }, 8000);
      if (back >= 0) { var field = root.querySelector('[data-filter]'); if (field) { field.focus(); field.setSelectionRange(back, back); } }
      tick();
    }

    function each(selector, fn) { root.querySelectorAll(selector).forEach(fn); }
    function rule(id) { return state.fw.rules.filter(function (r) { return r.id === id; })[0]; }
    function show(tab) { state.tab = tab; state.error = ''; state.done = ''; state.filter = ''; state.skipped = []; state.site = null; paint(); if (tab === 'log') loadLog(); if (tab === 'outbound') loadOut(); if (tab === 'auto' || tab === 'sites') loadGuard(); }

    function openForm(values) {
      state.form = Object.assign({}, EMPTY, values); state.tab = 'ports'; state.error = ''; state.done = ''; paint();
      var field = root.querySelector('[data-rule] [name="port"]');
      if (field) { field.focus(); field.closest('section').scrollIntoView({ block: 'nearest' }); }
    }

    function bindForm() {
      var form = root.querySelector('[data-rule]');
      if (!form) return;
      form.oninput = function (e) {
        ['direction', 'action', 'proto', 'port', 'source', 'note'].forEach(function (name) { state.form[name] = form.elements[name].value; });
        if (e.target.matches('select')) { var name = e.target.name; paint(); root.querySelector('[data-rule] [name="' + name + '"]').focus(); return; }
        root.querySelector('[data-warn]').hidden = !exposes(state.form);
      };
      form.onsubmit = function (e) { e.preventDefault(); send(state.form); };
      root.querySelector('[data-cancel]').onclick = function () { state.form = null; paint(); };
      each('[data-mine]', function (b) { b.onclick = function () { state.form.source = state.fw.your_ip; paint(); }; });
    }

    function bind() {
      if (state.busy) each('button', function (b) { b.disabled = true; });
      each('[data-tab]', function (b) { b.onclick = function () { show(b.dataset.tab); }; });
      each('[data-keep]', function (b) { b.onclick = function () { answer(true); }; });
      each('[data-undo]', function (b) { b.onclick = function () { answer(false); }; });
      each('[data-new]', function (b) { b.onclick = function () { openForm({}); }; });
      each('[data-open]', function (b) { b.onclick = function () { openForm({ port: b.dataset.open, proto: b.dataset.proto }); }; });
      each('[data-edit]', function (b) { b.onclick = function () { var r = rule(b.dataset.edit); openForm({ id: r.id, action: r.action, direction: r.direction, proto: r.proto, port: r.port.replace(/:/g, '-'), source: r.source, note: r.note }); }; });
      each('[data-drop]', function (b) { b.onclick = function () { remove(rule(b.dataset.drop)); }; });
      each('[data-filter]', function (i) { i.oninput = function () { state.filter = i.value; paint(); }; });
      each('[data-quick]', function (b) { b.onclick = function () { quickBlock(b.dataset.quick, t('Port taraması')); }; });
      each('[data-find]', function (b) { b.onclick = function () { state.tab = 'log'; state.done = ''; find(b.dataset.find); window.scrollTo(0, 0); }; });
      var picks = state.tab === 'sites' ? state.chosen : state.picked;
      each('[data-pick]', function (b) { b.onchange = function () { picks[b.dataset.pick] = b.checked; paint(); }; });
      each('[data-all]', function (b) { b.onchange = function () { each('[data-pick]', function (x) { picks[x.dataset.pick] = b.checked; }); paint(); }; });
      var release = function (ids) {
        act(request('/admin/firewall/blocks/remove', 'POST', { ids: ids }), function () { state.picked = {}; released(); });
      };
      each('[data-unblock]', function (b) { b.onclick = function () { release([b.dataset.unblock]); }; });
      each('[data-remove]', function (b) { b.onclick = function () { release(manual().filter(function (x) { return state.picked[x.id]; }).map(function (x) { return x.id; })); }; });
      each('[data-unban]', function (b) {
        b.onclick = function () {
          act(request('/admin/firewall/unban', 'POST', { ip: b.dataset.unban, jail: b.dataset.jail }), released);
        };
      });
      each('[data-ask]', function (f) { f.oninput = function () { state.ask = f.elements.ip.value; }; f.onsubmit = function (e) { e.preventDefault(); find(state.ask.trim()); }; });
      each('[data-block]', function (f) {
        f.oninput = function () { state.draft = { addresses: f.elements.addresses.value, note: f.elements.note.value, hours: f.elements.hours.value }; };
        f.onsubmit = function (e) {
          e.preventDefault();
          block(state.draft.addresses.split(/[\s,;]+/).filter(Boolean), state.draft.note.trim(), state.draft.hours ? Number(state.draft.hours) : null, function () { state.draft = { addresses: '', note: '', hours: '' }; });
        };
      });
      bindForm();
      bindPlaces();
      bindOutbound();
      bindGuard();
    }

    function change(mode) {
      var go = function () { act(request('/admin/firewall/guard', 'PUT', { mode: mode }), function () { state.done = t('Kaydedildi: {mod}', { mod: t(MODES[mode][0]) }); }); };
      if (mode !== 'block') { go(); return; }
      uiConfirm({ title: t('Saldırganlar engellensin mi?'), confirmLabel: N_('Engellemeye başla'),
        body: t('Bundan sonra yakalanan adresler sunucunun hiçbir servisine ulaşamaz. Son 7 günde {n} adres yakalandı; listede tanıdığınız bir adres varsa önce “Güvenli say” deyin.', { n: state.guard.total }) })
        .then(function (ok) { if (ok) go(); else paint(); });
    }

    function editSites(ids) {
      var one = state.guard.sites.filter(function (x) { return ids.indexOf(x.id) >= 0; })[0];
      state.site = { ids: ids, mode: one.mode || '', off: one.rules_off.slice(), countryOff: one.country_off }; state.done = ''; state.error = ''; paint();
      root.querySelector('[data-site]').closest('section').scrollIntoView({ block: 'nearest' });
    }

    /* A floating line for the thing under the pointer. */
    function tips(box, find, text) {
      if (!box) return;
      var tip = box.querySelector('.fw-tip');
      box.onpointermove = function (e) {
        var hit = e.target.closest(find), line = hit && text(hit), area = box.getBoundingClientRect();
        tip.hidden = !line;
        if (!line) return;
        tip.textContent = line;
        tip.style.left = Math.max(0, Math.min(e.clientX - area.left + 12, area.width - tip.offsetWidth)) + 'px';
        tip.style.top = Math.max(0, e.clientY - area.top - tip.offsetHeight - 10) + 'px';
      };
      box.onpointerleave = function () { tip.hidden = true; };
    }

    function bindPlaces() {
      bindHours();
      tips(root.querySelector('.fw-map'), '[data-place]', function (x) {
        var place = places().filter(function (p) { return p[0] === x.dataset.place; })[0];
        return country(x.dataset.place) + ': ' + (place ? placeText(place) : t('deneme yok'));
      });
      each('[data-everywhere]', function (b) { b.onclick = function () { state.everywhere = true; paint(); }; });
      each('[data-place-block]', function (b) {
        b.onclick = function () {
          var now = JSON.parse(JSON.stringify(state.fw.countries)), code = b.dataset.placeBlock;
          if (now.mode === 'allow') now.list = now.list.filter(function (x) { return x !== code; });
          else { now.mode = 'deny'; now.list = now.list.concat(now.list.indexOf(code) < 0 ? [code] : []).sort(); }
          show('blocks'); state.places = now; paint();
          root.querySelector('[data-countries-box]').scrollIntoView({ block: 'center' });
        };
      });
      each('[data-countries]', function (f) {
        var edit = function (fn) { state.places = JSON.parse(JSON.stringify(rulePlaces())); fn(state.places); paint(); };
        each('[name="country-mode"]', function (i) { i.onchange = function () { edit(function (c) { c.mode = i.value; }); }; });
        each('[data-country-add]', function (i) { i.onchange = function () { edit(function (c) { c.list = c.list.concat(i.value).sort(); }); }; });
        each('[data-country-drop]', function (b) { b.onclick = function () { edit(function (c) { c.list = c.list.filter(function (x) { return x !== b.dataset.countryDrop; }); }); }; });
        ['web', 'ports'].forEach(function (name) { if (f.elements[name]) f.elements[name].onchange = function (e) { edit(function (c) { c[name] = e.target.checked; }); }; });
        each('[data-countries-cancel]', function (b) { b.onclick = function () { state.places = null; paint(); }; });
        f.onsubmit = function (e) {
          e.preventDefault();
          act(request('/admin/firewall/countries', 'PUT', rulePlaces()), function (d) { state.places = null; state.done = d.mode === 'off' ? t('Ülke kuralı kapatıldı.') : t('Ülke kuralı uygulandı.'); });
        };
      });
      each('[data-list]', function (i) {
        i.onchange = function () {
          var next = Object.keys(LISTS).filter(function (key) { return key === i.dataset.list ? i.checked : state.fw.lists_on.indexOf(key) >= 0; });
          act(request('/admin/firewall/lists', 'PUT', { lists: next }), function () { state.done = i.checked ? t('Liste açıldı: {liste}', { liste: LISTS[i.dataset.list][0] }) : t('Liste kapatıldı: {liste}', { liste: LISTS[i.dataset.list][0] }); });
        };
      });
      each('[data-answer-block]', function (b) { b.onclick = function () { quickBlock(state.answer.ip, t('Kayıt sekmesinden'), function () { find(state.answer.ip); }); }; });
    }

    function bindGuard() {
      each('[name="mode"]', function (i) { i.onchange = function () { change(i.value); }; });
      each('[data-more]', function (b) { b.onclick = function () { state.all = true; paint(); }; });
      each('[data-trust]', function (b) {
        b.onclick = function () {
          uiConfirm({ title: t('{ip} güvenli sayılsın mı?', { ip: b.dataset.trust }), body: t('Otomatik koruma bu adrese bir daha dokunmaz; engeli varsa kalkar.'), confirmLabel: N_('Güvenli say') }).then(function (ok) {
            if (ok) act(request('/admin/firewall/safe', 'POST', { address: b.dataset.trust }), function () { state.done = t('{ip} güvenli adreslere eklendi.', { ip: b.dataset.trust }); });
          });
        };
      });
      each('[data-safe]', function (f) {
        f.oninput = function () { state.safe = { address: f.elements.address.value, note: f.elements.note.value }; };
        f.onsubmit = function (e) {
          e.preventDefault();
          act(request('/admin/firewall/safe', 'POST', { address: state.safe.address.trim(), note: state.safe.note.trim() }), function (d) { state.safe = { address: '', note: '' }; state.done = t('{ip} güvenli adreslere eklendi.', { ip: plain(d.address) }); });
        };
      });
      each('[data-unsafe]', function (b) { b.onclick = function () { act(request('/admin/firewall/safe/' + b.dataset.unsafe, 'DELETE'), function () { state.done = t('Adres güvenli listeden silindi.'); }); }; });
      each('[data-steps]', function (f) {
        f.onchange = function (e) {
          state.steps = (state.steps || state.guard.rules.penalty.steps).slice();
          state.steps[e.target.dataset.step] = Number(e.target.value);
          f.querySelector('button').disabled = false;
        };
        f.onsubmit = function (e) {
          e.preventDefault();
          var next = { steps: state.steps };
          act(request('/admin/firewall/guard', 'PUT', { rules: Object.assign({}, state.guard.rules, { penalty: next }) }), function () {
            state.steps = null; state.rules.penalty = next; state.done = t('Süreler kaydedildi; yeni yakalananlara uygulanır.');
          });
        };
      });
      each('[data-detectors]', function (f) {
        f.oninput = function (e) {
          var x = e.target, at = (x.dataset.limit || '').split('.');
          if (x.dataset.ruleOn) state.rules[x.dataset.ruleOn].on = x.checked;
          else if (at.length === 2) state.rules[at[0]][at[1]] = Number(x.value);
          else state.rules.honeypot.list = x.value.split('\n');
          f.querySelector('[data-save]').disabled = JSON.stringify(state.rules) === JSON.stringify(state.guard.rules);
        };
        f.onsubmit = function (e) {
          e.preventDefault();
          act(request('/admin/firewall/guard', 'PUT', { rules: state.rules }), function () { state.rules = null; state.done = t('Eşikler kaydedildi; bir dakika içinde geçerli olur.'); });
        };
        f.querySelector('details').ontoggle = function (e) { state.decoys = e.target.open; };
        f.querySelector('[data-defaults]').onclick = function () { state.rules = Object.assign(JSON.parse(JSON.stringify(state.guard.defaults)), { penalty: state.guard.rules.penalty }); paint(); };
      });
      each('[data-site-edit]', function (b) { b.onclick = function () { editSites([b.dataset.siteEdit]); }; });
      each('[data-site-many]', function (b) { b.onclick = function () { editSites(state.guard.sites.filter(function (x) { return state.chosen[x.id]; }).map(function (x) { return x.id; })); }; });
      each('[data-site]', function (f) {
        f.onchange = function (e) {
          var x = e.target;
          if (x.name === 'country-on') { state.site.countryOff = !x.checked; return; }
          if (x.name === 'site-mode') { state.site.mode = x.value; paint(); return; }
          state.site.off = state.site.off.filter(function (rule) { return rule !== x.dataset.siteRule; }).concat(x.checked ? [] : [x.dataset.siteRule]);
        };
        f.onsubmit = function (e) {
          e.preventDefault();
          act(request('/admin/firewall/sites', 'PUT', { ids: state.site.ids, mode: state.site.mode || null, rules_off: state.site.off, country_off: state.site.countryOff }), function (d) { state.site = null; state.chosen = {}; state.done = t('{n} site ayarlandı.', { n: d.changed }); });
        };
        root.querySelector('[data-site-cancel]').onclick = function () { state.site = null; paint(); };
      });
    }

    return { render: function (element) { root = element;
      if (!window.KatmanWorld) {
        var map = document.createElement('script');
        map.src = '/ui/views/world.js';
        map.onload = function () { if (state.tab === 'home') paint(); };
        document.head.appendChild(map);
      }
      paint(); load(); loadLog(); loadGuard(); loadOut(); return { destroy: function () { root = null; clearTimeout(clock); clearTimeout(gone); } }; } };
  }

  void SERVER_TEXT;
  window.KatmanPages.register('firewall', { key: 'firewall', label: N_('Güvenlik Duvarı'),
    render: function (element, ctx) { return createView((ctx && ctx.request) || api).render(element); } });
}());
