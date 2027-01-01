/* Katman · Sunucu Yönetimi › Dosya Yöneticisi (yalnız süper yönetici).
 *
 * İki sekme: diskin dağılımı (disk-usage.js) ve bütün sitelerin dosyaları.
 * Dosya işlemleri alan adındaki dosya yöneticisiyle aynıdır (files.js); pano
 * ortaktır, bu yüzden bir sitede kesilen öğe başka siteye yapıştırılabilir
 * (POST /files/transfer).
 */
(function () {
  'use strict';

  function render(host) {
    var gone = false, domains = [], picked = '', query = '', shown = 'disk', usage = null, siteBytes = {}, subBytes = {};
    host.innerHTML = '<div class="fb-page"><div data-tabs></div><div data-disk></div><div class="fb" hidden><aside class="panel fb-side"><input type="search" placeholder="' + esc(t('Site ya da abonelik ara')) + '" aria-label="' + esc(t('Site ya da abonelik ara')) + '"><nav aria-label="' + esc(t('Siteler')) + '">' + uiSkeleton(6, 1) + '</nav></aside>' +
      '<section class="panel fb-main"><div data-files>' + uiEmpty(t('Bir site seçin'), t('Bir sitede kestiğiniz ya da kopyaladığınız öğeyi başka bir siteye yapıştırabilirsiniz.'), '') + '</div></section></div></div>';
    var nav = host.querySelector('.fb-side nav'), box = host.querySelector('[data-files]'), tabs = host.querySelector('[data-tabs]'), disk = host.querySelector('[data-disk]');

    function bytes(n) { return n ? '<em>' + esc(uiSubFmtBytes(n)) + '</em>' : ''; }
    function show(key) {
      shown = key;
      tabs.innerHTML = uiTabBar([['disk', t('Disk kullanımı')], ['files', t('Dosyalar')]], key, 'data-fb-tab');
      disk.hidden = key !== 'disk'; host.querySelector('.fb').hidden = key !== 'files';
    }
    function paint() {
      var groups = {};
      domains.forEach(function (d) {
        if (query && (d.hostname + ' ' + (d.subscription_name || '') + ' ' + (d.owner_username || '') + ' ' + (d.docker_app || '')).toLocaleLowerCase('tr').indexOf(query) < 0) return;
        var key = d.subscription_name || d.hostname;
        (groups[key] = groups[key] || []).push(d);
      });
      nav.innerHTML = Object.keys(groups).sort().map(function (name) {
        var list = groups[name];
        return '<h3><span title="' + esc(name) + '">' + esc(name) + '</span>' + bytes(subBytes[list[0].subscription_id]) + '</h3>' + list.map(function (d) {
          return '<button type="button" data-site="' + esc(d.id) + '" title="' + esc(d.hostname + ' · ' + uiDomainRuntime(d)) + '" class="' + (d.id === picked ? 'active' : '') + '"' + (d.id === picked ? ' aria-current="true"' : '') + '>' + icon('folder') + '<span>' + esc(d.hostname) + '</span>' + bytes(siteBytes[d.site_id]) + '</button>';
        }).join('');
      }).join('') || '<p class="muted">' + esc(t('Eşleşen site yok.')) + '</p>';
    }
    function openSite(id) {
      picked = id; paint(); show('files');
      var d = domains.filter(function (x) { return x.id === picked; })[0];
      window.KatmanFilesView.mount(box, { domainId: d.id, hostname: d.hostname, server: true });
    }
    function all(page) {
      return api('/domains?page_size=200&page=' + page).then(function (d) {
        domains = domains.concat(d.domains.filter(function (x) { return x.site && x.kind !== 'alias'; }));
        return page < d.pages && page < 50 ? all(page + 1) : null;
      });
    }
    host.querySelector('.fb-side input').oninput = function (e) { query = e.target.value.trim().toLocaleLowerCase('tr'); paint(); };
    nav.onclick = function (e) { var b = e.target.closest('[data-site]'); if (b) openSite(b.dataset.site); };
    tabs.onclick = function (e) { var b = e.target.closest('[data-fb-tab]'); if (b) show(b.dataset.fbTab); };
    show('disk');
    usage = window.KatmanDiskUsage.mount(disk, {
      onSite: function (siteId) {
        var d = domains.filter(function (x) { return String(x.site_id) === siteId; })[0];
        if (d) openSite(d.id);
      },
      onData: function (data) {
        siteBytes = {}; subBytes = {};
        data.subscriptions.forEach(function (s) { subBytes[s.id] = s.bytes; s.sites.forEach(function (x) { siteBytes[x.id] = x.bytes; }); });
        if (domains.length) paint();
      }
    });
    all(1).then(function () { if (!gone) paint(); }).catch(function (e) { if (!gone) nav.innerHTML = '<p class="dk-bad">' + esc(e.message) + '</p>'; });
    return { destroy: function () { gone = true; usage.destroy(); } };
  }

  window.KatmanPages.register('files', { key: 'files', label: N_('Dosya Yöneticisi'), render: render });
})();
