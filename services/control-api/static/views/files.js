/* Per-domain file manager view (aaPanel-style Files page). Standalone: registers
 * into the shell when the shell exposes KatmanDomainTabs/KatmanViews, otherwise
 * it stays inert.
 *
 * Security notes:
 * - every server string reaches the DOM through textContent/createTextNode,
 *   icons are built with createElementNS (no markup strings anywhere),
 * - mutations send the control_csrf cookie value as X-CSRF-Token,
 * - the API is the authority for read-only/secret/extension/ownership policy;
 *   the UI only mirrors it and never builds a path from anything but listing
 *   data or an explicitly typed path that the API re-validates,
 * - uploads use XHR only to expose progress; the endpoint streams multipart.
 */
(function () {
  'use strict';

  /* Onay diyaloğu: window.KatmanUI (app.js). Yoksa güvenli taraf: işlem yapılmaz. */
  function ask(opts) {
    return window.KatmanUI ? window.KatmanUI.confirm(opts) : Promise.resolve(false);
  }

  var TAB = 'files';
  var AREAS = [
    { id: 'docroot', label: N_('Yayın dizini') },
    { id: 'storage', label: N_('Depolama') }
  ];
  var PAGE_SIZES = [50, 100, 200];
  var MODES = ['600', '640', '644', '660', '664', '700', '750', '755', '770', '775'];
  var BINARY_EXT = /\.(png|jpe?g|gif|webp|ico|bmp|avif|pdf|zip|gz|tgz|bz2|xz|7z|rar|tar|mp3|mp4|m4a|mov|avi|mkv|webm|ogg|woff2?|ttf|otf|eot|exe|dll|so|bin|iso|sqlite3?|db|psd|docx?|xlsx?|pptx?)$/i;
  var CODE_EXT = /\.(php|phtml|js|mjs|cjs|ts|jsx|tsx|css|scss|less|html?|json|xml|ya?ml|py|rb|go|rs|java|c|h|cpp|sql|sh|vue|twig|blade\.php)$/i;
  var TEXT_EXT = /\.(txt|md|log|ini|conf|cfg|csv|env|htaccess|lock|toml)$/i;
  var IMAGE_EXT = /\.(png|jpe?g|gif|webp|ico|bmp|avif|svg)$/i;
  var ARCHIVE_EXT = /\.(zip|gz|tgz|bz2|xz|7z|rar|tar)$/i;
  /* Metinler okunurken çevrilir: TEXT.x her erişimde t() sonucunu verir. */
  function lazyText(map) {
    return new Proxy(map, { get: function (source, key) {
      return typeof source[key] === 'string' ? t(source[key]) : source[key];
    } });
  }
  var TEXT = lazyText({
    title: N_('Dosya yöneticisi'),
    root: N_('Kök'),
    up: N_('Üst dizine git'),
    refresh: N_('Yenile'),
    area: N_('Dizin alanı'),
    pathHint: N_('Yolu düzenlemek için çubuğa tıklayın; Enter ile git, Esc ile vazgeç.'),
    pathLabel: N_('Dizin yolu'),
    upload: N_('Yükle'),
    uploadFile: N_('Dosya yükle'),
    uploadFolder: N_('Klasör yükle'),
    create: N_('Yeni'),
    newFolder: N_('Yeni klasör'),
    newFile: N_('Yeni boş dosya'),
    archive: N_('Sıkıştır'),
    archiveHint: N_('ZIP bu klasöre kaydedilir'),
    archiveDownload: N_('ZIP olarak indir'),
    extract: N_('Arşivden çıkar'),
    trash: N_('Çöp kutusu'),
    backToFiles: N_('Dosyalara dön'),
    copy: N_('Kopyala'),
    cut: N_('Kes'),
    paste: N_('Yapıştır'),
    clearClipboard: N_('Panoyu temizle'),
    rename: N_('Yeniden adlandır'),
    remove: N_('Sil'),
    chmod: N_('İzinler'),
    open: N_('Aç'),
    edit: N_('Düzenle'),
    download: N_('İndir'),
    more: N_('Diğer işlemler'),
    name: N_('Dosya adı'),
    perm: N_('İzin'),
    permOwner: N_('İzin / Sahip'),
    size: N_('Boyut'),
    mtime: N_('Değiştirme zamanı'),
    actions: N_('İşlem'),
    compute: N_('Hesapla'),
    computing: N_('Hesaplanıyor…'),
    measured: N_('Son disk ölçümündeki boyut. Yeniden saymak için basın.'),
    selectAll: N_('Tümünü seç'),
    clearSelection: N_('Seçimi temizle'),
    listView: N_('Liste görünümü'),
    gridView: N_('Izgara görünümü'),
    searchPlaceholder: N_('Dosya ara'),
    searchRecursive: N_('Alt dizinleri dahil et'),
    searchButton: N_('Ara'),
    searchContent: N_('Dosyaların içinde ara'),
    fetch: N_('Adresten indir'),
    share: N_('Paylaşım bağlantısı'),
    shares: N_('Paylaşım bağlantıları'),
    searchNoResults: N_('Eşleşen dosya bulunamadı.'),
    searchLimit: N_('Arama sınırlandı; daha fazla sonuç için metni daraltın.'),
    filterNoResults: N_('Bu ada uyan öğe yok.'),
    folder: N_('Klasör'),
    file: N_('Dosya'),
    symlink: N_('Bağlantı'),
    other: N_('Diğer'),
    empty: N_('Bu klasör boş.'),
    loading: N_('Yükleniyor…'),
    disk: N_('Disk'),
    unlimited: N_('sınırsız'),
    partial: N_('Kullanım taraması sınırlandı; değer alt sınırdır.'),
    page: N_('Sayfa'),
    perPage: N_('Sayfa başına'),
    prev: N_('Önceki sayfa'),
    next: N_('Sonraki sayfa'),
    readOnly: N_('Salt okunur: bu alanda değişiklik yapamazsınız.'),
    readOnlyPlan: N_('Salt okunur: müşteri hesapları varsayılan olarak yalnızca okur; yazma için plan ayarı gerekir.'),
    readOnlyContainer: N_('Salt okunur: konteyner sürüm dizini yalnızca dağıtımla değişir.'),
    infoLabel: N_('Dosya yöneticisi hakkında bilgi'),
    infoHidden: N_('Parola ve anahtar dosyalarını (.env, wp-config.php, *.key gibi) yalnız dosyaları değiştirme yetkisi olanlar açabilir.'),
    infoZip: N_('ZIP, TAR ya da TAR.GZ dosyasına çift tıklayınca bulunduğu klasöre çıkarılır.'),
    deleteNotice: N_('Silinen öğeler 30 gün boyunca çöp kutusunda tutulur; süre sonunda otomatik temizlenir.'),
    deleteTitle: N_('Çöp kutusuna taşınacak'),
    deleteConfirm: N_('Çöp kutusuna taşı'),
    deleteBody: N_('Seçili öğeler çöp kutusuna taşınacak; 30 gün içinde geri yükleyebilirsiniz.'),
    deleteDirs: N_('Klasörler içindekilerle birlikte taşınır.'),
    newFolderTitle: N_('Yeni klasör'),
    folderName: N_('Klasör adı'),
    newFileTitle: N_('Yeni boş dosya'),
    fileName: N_('Dosya adı'),
    renameTitle: N_('Yeniden adlandır'),
    newName: N_('Yeni ad'),
    chmodTitle: N_('İzinleri değiştir'),
    editorTitle: N_('Metin düzenleyici'),
    binary: N_('Bu dosya metin olarak açılamıyor; indiriliyor.'),
    save: N_('Kaydet'),
    cancel: N_('Vazgeç'),
    createButton: N_('Oluştur'),
    apply: N_('Uygula'),
    skip: N_('Atla'),
    overwrite: N_('Üzerine yaz'),
    conflictTitle: N_('Aynı ad var'),
    uploadDone: N_('Yükleme tamamlandı.'),
    uploadFailed: N_('Yükleme başarısız.'),
    uploads: N_('Yüklemeler'),
    uploadQueued: N_('Sırada'),
    uploadHashing: N_('Dosya özeti hesaplanıyor…'),
    uploadRunning: N_('Yükleniyor'),
    uploadResume: N_('Yükleme kaldığı yerden sürüyor…'),
    uploadSkipped: N_('Atlandı'),
    dropHere: N_('Bırakın, yüklensin'),
    tooLarge: N_('Dosya boyutu izin verilen sınırı aşıyor.'),
    operationFailed: N_('İşlem tamamlanamadı.'),
    reload: N_('Yeniden yükle'),
    conflict: N_('Dosya siz düzenlerken değişti. Kopyanızı kaybetmemek için metni kopyalayıp sayfayı yenileyin.'),
    recursive: N_('Alt klasörlerle birlikte'),
    secret: N_('Gizli dosya'),
    pasteDone: N_('Yapıştırıldı.'),
    pasteOtherArea: N_('Pano başka bir dizin alanından; aynı alanda yapıştırın.'),
    trashTitle: N_('Çöp kutusu'),
    trashEmpty: N_('Çöp kutusu boş.'),
    trashNotice: N_('Silinen öğeler 30 gün boyunca çöp kutusunda tutulur; süre sonunda otomatik temizlenir.'),
    restore: N_('Geri yükle'),
    purge: N_('Kalıcı sil'),
    purgeTitle: N_('Kalıcı olarak sil'),
    purgeConfirm: N_('Kalıcı silmek için öğe kimliğini yazın'),
    purgeWarning: N_('Bu işlem geri alınamaz.'),
    restored: N_('Öğe geri yüklendi.'),
    purged: N_('Öğe kalıcı olarak silindi.'),
    deletedAt: N_('Silinme'),
    pathCol: N_('Yol'),
    extractTitle: N_('Arşivi çıkar'),
    extractDest: N_('Hedef klasör'),
    extractHint: N_('/ kök dizindir. Olmayan klasör açılır; arşivde olmayan dosyalara dokunulmaz.'),
    extracting: N_('Çıkarılıyor…'),
    extractOverwrite: N_('Var olan dosyaların üzerine yaz'),
    extractDelete: N_('Çıkarma sonrası arşivi sil'),
    chunkFailed: N_('Yükleme kesildi. Aynı dosyayı yeniden seçerek kaldığı yerden devam edebilirsiniz.')
  });

  function cookieValue(name) {
    var prefix = name + '=';
    var parts = String(document.cookie || '').split(';');
    for (var i = 0; i < parts.length; i += 1) {
      var row = parts[i].trim();
      if (row.indexOf(prefix) === 0) {
        try { return decodeURIComponent(row.slice(prefix.length)); } catch (_) { return ''; }
      }
    }
    return '';
  }

  function el(tag, attrs, children) {
    var node = document.createElement(tag);
    if (attrs) {
      Object.keys(attrs).forEach(function (key) {
        var value = attrs[key];
        if (value === null || value === undefined || value === false) return;
        if (key === 'class') { node.className = value; return; }
        if (key === 'text') { node.textContent = String(value); return; }
        if (key === 'dataset') {
          Object.keys(value).forEach(function (name) { node.dataset[name] = String(value[name]); });
          return;
        }
        if (key.indexOf('on') === 0 && typeof value === 'function') {
          node.addEventListener(key.slice(2).toLowerCase(), value);
          return;
        }
        if (key === 'value') { node.value = value; return; }
        if (key === 'style') { node.style.cssText = String(value); return; }
        if (value === true) { node.setAttribute(key, ''); return; }
        node.setAttribute(key, String(value));
      });
    }
    (children || []).forEach(function (child) {
      if (child === null || child === undefined) return;
      node.appendChild(typeof child === 'string' ? document.createTextNode(child) : child);
    });
    return node;
  }

  /* -- icons: DOM-built SVG, never markup strings ------------------------- */

  var SVG_NS = 'http://www.w3.org/2000/svg';
  var FILE_BODY = 'M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z';
  var ICONS = {
    folder: ['M3 7.5A2.5 2.5 0 0 1 5.5 5H9l2 2.5h7.5A2.5 2.5 0 0 1 21 10v7.5a2.5 2.5 0 0 1-2.5 2.5h-13A2.5 2.5 0 0 1 3 17.5z'],
    file: [FILE_BODY, 'M14 3v5h5'],
    text: [FILE_BODY, 'M14 3v5h5', 'M9 13h6', 'M9 16.5h6'],
    code: [FILE_BODY, 'M14 3v5h5', 'M10.5 12.5l-2 2 2 2', 'M13.5 12.5l2 2-2 2'],
    image: [FILE_BODY, 'M14 3v5h5', 'M8 18l2.5-3 2 2 1.5-2 2 3'],
    archive: [FILE_BODY, 'M14 3v5h5', 'M11 11h2', 'M11 14h2', 'M11 17h2'],
    link: ['M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1', 'M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1'],
    up: ['M12 19V6', 'M6 11l6-6 6 6'],
    refresh: ['M20 11a8 8 0 1 0-2.3 5.7', 'M20 5v6h-6'],
    info: ['M12 11v5', 'M12 8h.01', 'M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18z'],
    search: ['M11 18a7 7 0 1 0 0-14 7 7 0 0 0 0 14z', 'M20 20l-4-4'],
    list: ['M8 6h12', 'M8 12h12', 'M8 18h12', 'M4 6h.01', 'M4 12h.01', 'M4 18h.01'],
    grid: ['M4 4h6v6H4z', 'M14 4h6v6h-6z', 'M4 14h6v6H4z', 'M14 14h6v6h-6z'],
    caret: ['M6 9l6 6 6-6'],
    close: ['M6 6l12 12', 'M18 6L6 18'],
    trash: ['M4 7h16', 'M9 7V4h6v3', 'M6 7l1 13h10l1-13']
  };

  function icon(name, size) {
    var node = document.createElementNS(SVG_NS, 'svg');
    node.setAttribute('viewBox', '0 0 24 24');
    node.setAttribute('width', String(size || 16));
    node.setAttribute('height', String(size || 16));
    node.setAttribute('fill', 'none');
    node.setAttribute('stroke', 'currentColor');
    node.setAttribute('stroke-width', '1.7');
    node.setAttribute('stroke-linecap', 'round');
    node.setAttribute('stroke-linejoin', 'round');
    node.setAttribute('aria-hidden', 'true');
    node.setAttribute('focusable', 'false');
    node.setAttribute('class', 'fm-ico fm-ico-' + name);
    (ICONS[name] || ICONS.file).forEach(function (data) {
      var path = document.createElementNS(SVG_NS, 'path');
      path.setAttribute('d', data);
      node.appendChild(path);
    });
    return node;
  }

  function iconKind(row) {
    if (row.type === 'dir') return 'folder';
    if (row.type === 'symlink') return 'link';
    if (ARCHIVE_EXT.test(row.name)) return 'archive';
    if (IMAGE_EXT.test(row.name)) return 'image';
    if (CODE_EXT.test(row.name)) return 'code';
    if (TEXT_EXT.test(row.name)) return 'text';
    return 'file';
  }

  /* -- formatting ---------------------------------------------------------- */

  function formatSize(value) {
    var bytes = Number(value) || 0;
    if (bytes < 1024) return bytes + ' B';
    var units = ['KB', 'MB', 'GB', 'TB'];
    var index = -1;
    do { bytes /= 1024; index += 1; } while (bytes >= 1024 && index < units.length - 1);
    return (bytes >= 10 ? bytes.toFixed(0) : bytes.toFixed(1).replace('.', ',')) + ' ' + units[index];
  }

  function formatMode(value) {
    var mode = Number(value) || 0;
    return ('0000' + mode.toString(8)).slice(-4);
  }

  function pad(value) { return value < 10 ? '0' + value : String(value); }

  function formatDate(value) {
    var number = Number(value) || 0;
    if (!number) return '—';
    var d = new Date(number * 1000);
    if (isNaN(d.getTime())) return '—';
    return d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate()) + ' ' +
      pad(d.getHours()) + ':' + pad(d.getMinutes()) + ':' + pad(d.getSeconds());
  }

  function typeLabel(type) {
    if (type === 'dir') return TEXT.folder;
    if (type === 'file') return TEXT.file;
    if (type === 'symlink') return TEXT.symlink;
    return TEXT.other;
  }

  function joinPath(dir, name) { return dir && name ? dir + '/' + name : dir || name; }

  function dirOf(path) {
    var index = String(path || '').lastIndexOf('/');
    return index < 0 ? '' : path.slice(0, index);
  }

  function readPref(key, fallback) {
    try {
      var value = window.localStorage.getItem(key);
      return value === null ? fallback : value;
    } catch (_) { return fallback; }
  }

  function writePref(key, value) {
    try { window.localStorage.setItem(key, String(value)); } catch (_) { /* private mode */ }
  }

  function errorText(response, payload) {
    if (payload && typeof payload.detail === 'string' && payload.detail) return payload.detail;
    if (payload && payload.detail && typeof payload.detail.message === 'string') return payload.detail.message;
    var fallback = {
      401: t('Oturum bulunamadı veya süresi doldu. Yeniden giriş yapın.'),
      403: t('Bu işlem için yetkiniz yok veya istek doğrulanamadı.'),
      404: t('Dosya veya klasör bulunamadı.'),
      409: t('İşlem mevcut durumla çakışıyor.'),
      413: t('Dosya boyutu sınırı aşıldı.'),
      415: t('Dosya metin olarak açılamıyor.'),
      422: t('Alanları ve dosya adını kontrol edin.'),
      429: t('İstek sınırına ulaşıldı; bir süre sonra deneyin.'),
      502: t('Dosya yardımcısı yanıt vermedi.'),
      503: t('Panel şu an yenileniyor. Birkaç saniye sonra yeniden deneyin.'),
      507: t('Disk kotası doldu: abonelik disk alanı yetersiz. Yer açmak için dosya silin veya planı yükseltin.')
    };
    return fallback[response.status] || TEXT.operationFailed;
  }

  async function request(path, options) {
    var opts = options || {};
    var headers = { 'X-CSRF-Token': cookieValue('control_csrf') };
    var body = opts.body;
    if (body !== undefined && !(body instanceof FormData)) {
      headers['Content-Type'] = 'application/json';
      body = JSON.stringify(body);
    }
    var response;
    try {
      response = await fetch(path, {
        method: opts.method || 'GET', credentials: 'same-origin', cache: 'no-store',
        headers: headers, body: body
      });
    } catch (error) {
      throw new Error(t('Sunucuya ulaşılamadı. Bağlantıyı kontrol edip yeniden deneyin.'));
    }
    if (!response.ok) {
      var payload = null;
      try { payload = await response.json(); } catch (_) { payload = null; }
      var failure = new Error(errorText(response, payload));
      failure.status = response.status;
      failure.payload = payload;
      throw failure;
    }
    if (response.status === 204) return null;
    var type = response.headers.get('content-type') || '';
    return type.indexOf('application/json') === 0 ? response.json() : response;
  }

  function endpoint(domainId, suffix, query) {
    var url = '/domains/' + encodeURIComponent(domainId) + '/files' + suffix;
    if (query) {
      var params = new URLSearchParams();
      Object.keys(query).forEach(function (key) {
        if (query[key] !== undefined && query[key] !== null && query[key] !== '') {
          params.set(key, query[key]);
        }
      });
      var text = params.toString();
      if (text) url += '?' + text;
    }
    return url;
  }

  function uploadOne(domainId, area, path, file, overwrite, onProgress) {
    return new Promise(function (resolve, reject) {
      var xhr = new XMLHttpRequest();
      xhr.open('POST', endpoint(domainId, '/upload'));
      xhr.withCredentials = true;
      xhr.setRequestHeader('X-CSRF-Token', cookieValue('control_csrf'));
      xhr.upload.onprogress = function (event) {
        if (event.lengthComputable && typeof onProgress === 'function') {
          onProgress(event.loaded, event.total);
        }
      };
      xhr.onerror = function () { reject(new Error(TEXT.uploadFailed)); };
      xhr.onload = function () {
        var payload = null;
        try { payload = JSON.parse(xhr.responseText || '{}'); } catch (_) { payload = null; }
        if (xhr.status >= 200 && xhr.status < 300) { resolve(payload); return; }
        reject(new Error(errorText({ status: xhr.status }, payload)));
      };
      var form = new FormData();
      form.append('path', path || '');
      form.append('area', area);
      if (overwrite) form.append('overwrite', 'true');
      form.append('file', file, file.name);
      xhr.send(form);
    });
  }

  /* Incremental SHA-256 so a large file is hashed without buffering it whole.
   * Standard FIPS 180-4; only used for the upload integrity check. */
  function sha256() {
    var K = new Int32Array([
      0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
      0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
      0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
      0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
      0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
      0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
      0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
      0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
      0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
      0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
      0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
    ]);
    var H = new Int32Array([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                            0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
    var W = new Int32Array(64);
    var block = new Uint8Array(64);
    var used = 0;
    var total = 0;
    /* Whole blocks straight from the source; typed arrays and no calls in the
     * inner loop, or a large ZIP waits minutes before its upload starts. */
    function process(bytes, from, until) {
      var a = H[0]; var b = H[1]; var c = H[2]; var d = H[3];
      var e = H[4]; var f = H[5]; var g = H[6]; var h = H[7];
      for (var at = from; at < until; at += 64) {
        var a0 = a; var b0 = b; var c0 = c; var d0 = d;
        var e0 = e; var f0 = f; var g0 = g; var h0 = h;
        for (var i = 0; i < 64; i += 1) {
          var w;
          if (i < 16) {
            var o = at + (i << 2);
            w = (bytes[o] << 24) | (bytes[o + 1] << 16) | (bytes[o + 2] << 8) | bytes[o + 3];
          } else {
            var x = W[i - 15]; var y = W[i - 2];
            w = (W[i - 16] + W[i - 7]
              + (((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3))
              + (((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10))) | 0;
          }
          W[i] = w;
          var t1 = (h + (((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7)))
            + ((e & f) ^ (~e & g)) + K[i] + w) | 0;
          var t2 = ((((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10)))
            + ((a & b) ^ (a & c) ^ (b & c))) | 0;
          h = g; g = f; f = e; e = (d + t1) | 0;
          d = c; c = b; b = a; a = (t1 + t2) | 0;
        }
        a = (a + a0) | 0; b = (b + b0) | 0; c = (c + c0) | 0; d = (d + d0) | 0;
        e = (e + e0) | 0; f = (f + f0) | 0; g = (g + g0) | 0; h = (h + h0) | 0;
      }
      H[0] = a; H[1] = b; H[2] = c; H[3] = d; H[4] = e; H[5] = f; H[6] = g; H[7] = h;
    }
    return {
      update: function (data) {
        var index = 0;
        total += data.length;
        while (used && index < data.length) {
          block[used] = data[index];
          used += 1; index += 1;
          if (used === 64) { process(block, 0, 64); used = 0; }
        }
        if (used) return;
        var whole = index + ((data.length - index) & ~63);
        if (whole > index) process(data, index, whole);
        for (index = whole; index < data.length; index += 1) { block[used] = data[index]; used += 1; }
      },
      digest: function () {
        var bits = total * 8;
        block[used] = 0x80;
        used += 1;
        if (used > 56) {
          while (used < 64) { block[used] = 0; used += 1; }
          process(block, 0, 64);
          used = 0;
        }
        while (used < 56) { block[used] = 0; used += 1; }
        var high = Math.floor(bits / 0x100000000);
        block[56] = (high >>> 24) & 255; block[57] = (high >>> 16) & 255;
        block[58] = (high >>> 8) & 255; block[59] = high & 255;
        block[60] = (bits >>> 24) & 255; block[61] = (bits >>> 16) & 255;
        block[62] = (bits >>> 8) & 255; block[63] = bits & 255;
        process(block, 0, 64);
        var hex = '';
        for (var index = 0; index < 8; index += 1) {
          hex += ('00000000' + (H[index] >>> 0).toString(16)).slice(-8);
        }
        return hex;
      }
    };
  }

  async function sha256File(file, onProgress) {
    var hash = sha256();
    var step = 4 << 20;
    var offset = 0;
    while (offset < file.size) {
      var end = Math.min(offset + step, file.size);
      var buffer = await file.slice(offset, end).arrayBuffer();
      hash.update(new Uint8Array(buffer));
      offset = end;
      if (typeof onProgress === 'function') onProgress(offset, file.size);
    }
    return hash.digest();
  }

  function uploadSessionKey(domainId, area, path, file) {
    return ['files-chunk', domainId, area, path || '', file.name,
            file.size, file.lastModified].join('|');
  }

  function readSession(key) {
    try { return JSON.parse(window.sessionStorage.getItem(key) || 'null'); }
    catch (_) { return null; }
  }

  function writeSession(key, value) {
    try {
      if (value) window.sessionStorage.setItem(key, JSON.stringify(value));
      else window.sessionStorage.removeItem(key);
    } catch (_) { /* private mode: resume is best effort */ }
  }

  async function chunkRequest(path, options) {
    var response;
    try {
      response = await fetch(path, {
        method: (options && options.method) || 'GET',
        credentials: 'same-origin',
        headers: {
          'X-CSRF-Token': cookieValue('control_csrf'),
          ...((options && options.headers) || {})
        },
        body: options ? options.body : undefined
      });
    } catch (_) {
      throw new Error(TEXT.chunkFailed);
    }
    if (!response.ok) {
      var payload = null;
      try { payload = await response.json(); } catch (_) { payload = null; }
      var failure = new Error(errorText(response, payload));
      failure.status = response.status;
      failure.payload = payload;
      throw failure;
    }
    return response.json();
  }

  async function chunkedUpload(domainId, area, path, file, onProgress, onStatus, overwrite) {
    var key = uploadSessionKey(domainId, area, path, file);
    if (onStatus) onStatus(TEXT.uploadHashing);
    var digest = await sha256File(file, function (done, total) {
      if (onProgress) onProgress(Math.round(done * 10 / (total || 1)), 10);
    });
    var saved = readSession(key);
    var session = null;
    if (saved && saved.sha256 === digest && saved.upload_id) {
      try {
        var status = await chunkRequest(
          endpoint(domainId, '/upload/' + encodeURIComponent(saved.upload_id),
                   { area: area }));
        if (status.size === file.size && status.sha256 === digest) {
          session = status;
          if (onStatus) onStatus(TEXT.uploadResume);
        }
      } catch (_) { session = null; }
    }
    if (!session) {
      session = await chunkRequest(endpoint(domainId, '/upload/init', { area: area }), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ path: path || '', filename: file.name,
                               size: file.size, sha256: digest })
      });
      writeSession(key, { upload_id: session.upload_id, sha256: digest });
    }
    var chunkSize = Number(session.chunk_size) || (8 << 20);
    var received = new Set(session.received || []);
    var receivedBytes = 0;
    received.forEach(function (index) {
      receivedBytes += Math.min(chunkSize, Math.max(0, file.size - index * chunkSize));
    });
    var count = Number(session.chunks) || (file.size ? Math.ceil(file.size / chunkSize) : 0);
    try {
      for (var index = 0; index < count; index += 1) {
        if (received.has(index)) continue;
        var start = index * chunkSize;
        var end = Math.min(start + chunkSize, file.size);
        var piece = file.slice(start, end);
        await chunkRequest(
          endpoint(domainId, '/upload/' + encodeURIComponent(session.upload_id)
                   + '/chunk', { index: index, area: area }),
          { method: 'PUT', body: piece });
        receivedBytes += end - start;
        if (onProgress) {
          onProgress(Math.round(10 + receivedBytes * 85 / (file.size || 1)), 100);
        }
      }
      if (onStatus) onStatus(TEXT.uploadRunning);
      var result = await chunkRequest(
        endpoint(domainId, '/upload/' + encodeURIComponent(session.upload_id)
                 + '/complete', { area: area, overwrite: overwrite ? 'true' : '' }),
        { method: 'POST' });
      writeSession(key, null);
      if (onProgress) onProgress(100, 100);
      return result;
    } catch (error) {
      if (error.status === 422) writeSession(key, null);
      throw error;
    }
  }

  /* -- dialogs ------------------------------------------------------------- */

  function modal(title, onClose) {
    var heading = el('h2', { text: title, id: 'files-dialog-title' });
    var body = el('div', { class: 'files-dialog-body' });
    var footer = el('div', { class: 'row files-dialog-footer' });
    var panel = el('section', {
      class: 'panel files-dialog fm-dialog', role: 'dialog', 'aria-modal': 'true',
      'aria-labelledby': 'files-dialog-title'
    }, [heading, body, footer]);
    var overlay = el('div', { class: 'files-overlay' }, [panel]);
    var api = { overlay: overlay, body: body, footer: footer, panel: panel, closed: false };
    function close() {
      if (api.closed) return;
      api.closed = true;
      overlay.remove();
      document.removeEventListener('keydown', onKey);
      if (typeof onClose === 'function') onClose();
    }
    function onKey(event) {
      if (event.key === 'Escape') { event.preventDefault(); close(); }
    }
    document.addEventListener('keydown', onKey);
    api.close = close;
    return api;
  }

  function field(labelText, input, hint) {
    return el('label', { class: 'files-field' }, [
      el('span', { text: labelText }), input,
      hint ? el('small', { class: 'muted', text: hint }) : null
    ]);
  }

  function submitOnEnter(input, action) {
    input.addEventListener('keydown', function (event) {
      if (event.key === 'Enter') { event.preventDefault(); action(); }
    });
  }

  /* One modal with N choices; resolves with the chosen value or null. */
  function choose(title, lines, buttons) {
    return new Promise(function (resolve) {
      var done = false;
      function finish(value) { if (!done) { done = true; resolve(value); } }
      var dialog = modal(title, function () { finish(null); });
      lines.forEach(function (line) {
        dialog.body.append(typeof line === 'string' ? el('p', { text: line }) : line);
      });
      buttons.forEach(function (button) {
        dialog.footer.append(el('button', {
          type: 'button', class: button.primary ? 'primary' : 'quiet', text: button.label,
          onclick: function () { finish(button.value); dialog.close(); }
        }));
      });
      document.body.append(dialog.overlay);
      var first = dialog.footer.querySelector('button');
      if (first) first.focus();
    });
  }

  /* -- clipboard survives switching tabs inside the same page -------------- */

  var clipboards = {};

  /* -- the view ------------------------------------------------------------ */

  function toRow(entry, dir) {
    return {
      name: entry.name, type: entry.type, size: Number(entry.size) || 0,
      mtime: Number(entry.mtime) || 0, mode: entry.mode === undefined ? null : entry.mode,
      secret: Boolean(entry.secret), symlink: Boolean(entry.symlink) || entry.type === 'symlink',
      owner: typeof entry.owner_name === 'string' ? entry.owner_name : '',
      dir: dir, relPath: joinPath(dir, entry.name)
    };
  }

  function FilesView(container, ctx) {
    this.container = container;
    this.ctx = ctx || {};
    this.domainId = this.ctx.domainId || this.ctx.id || '';
    this.hostname = this.ctx.hostname || this.ctx.domain || '';
    this.path = '';
    this.area = 'docroot';
    this.folder = '';        // folder of a Docker application, shown as the root
    this.dockerFolders = [];
    this.rows = [];
    this.found = null;
    this.filterText = '';
    this.recursive = false;
    this.content = false;
    this.usage = null;
    this.readOnly = false;
    this.writable = false;
    this.kind = '';
    this.blockedNames = [];
    this.blockedSuffixes = [];
    this.limits = {};
    this.truncated = false;
    this.selected = new Set();
    this.anchorPath = null;
    this.dirSizes = {};
    this.rowEls = {};
    this.sort = { key: 'name', dir: 'asc' };
    this.viewMode = readPref('fm-view', 'list') === 'grid' ? 'grid' : 'list';
    var stored = Number(readPref('fm-page', '100'));
    this.pageSize = PAGE_SIZES.indexOf(stored) >= 0 ? stored : 100;
    this.page = 1;
    this.busy = false;
    this.loaded = false;
    this.loadToken = 0;
    this.editing = false;
    this.trashMode = false;
    this.trashItems = [];
    this.trashReadOnly = false;
    this.uploads = [];
    this.uploading = false;
    this.statusTimer = null;
    this.reloadTimer = null;
    this.root = el('div', { class: 'fm', tabindex: '-1' });
  }

  /* Genel dosya yöneticisi (ctx.server) tek pano kullanır: siteler arasında yapıştırılır. */
  FilesView.prototype.clipKey = function () { return this.ctx.server ? '*' : this.domainId; };
  FilesView.prototype.getClip = function () { return clipboards[this.clipKey()] || null; };
  FilesView.prototype.setClip = function (value) {
    if (value) clipboards[this.clipKey()] = value; else delete clipboards[this.clipKey()];
  };

  FilesView.prototype.mount = async function () {
    this.container.replaceChildren(this.root);
    this.buildShell();
    this.render();
    if (!this.domainId) {
      this.setError(t('Alan adı seçilmedi; dosya yöneticisi açılamıyor.'));
      return this;
    }
    var area = this.ctx.area || 'docroot';
    this.areaSelect.value = area;
    await this.load(this.ctx.path || '', area);
    /* An address answered by a Docker application opens at its folder. */
    if (!this.ctx.area && !this.ctx.path && !this.ctx.server && this.docker && this.docker.dir
        && this.area === 'docroot' && !this.path) {
      await this.load(this.docker.dir, 'storage', this.docker.dir);
      if (!this.folder) this.setError('');       // no folder on disk yet: stay here
    }
    return this;
  };

  FilesView.prototype.buildShell = function () {
    var self = this;

    this.areaSelect = el('select', { class: 'fm-input fm-area', 'aria-label': TEXT.area }, AREAS.map(function (area) {
      return el('option', { value: area.id, text: t(area.label) });
    }));
    this.areaSelect.addEventListener('change', function () {
      var value = self.areaSelect.value;
      if (value.indexOf('docker:') === 0) self.load(value.slice(7), 'storage', value.slice(7));
      else self.load('', value, '');
    });

    this.upButton = el('button', { type: 'button', class: 'fm-btn fm-icon-btn',
      'aria-label': TEXT.up, title: TEXT.up, onclick: function () { self.goUp(); } }, [icon('up')]);
    this.pathBar = el('div', { class: 'fm-pathbar', role: 'group', 'aria-label': TEXT.pathLabel,
      title: TEXT.pathHint });
    this.pathBar.addEventListener('click', function (event) {
      if (event.target.closest && event.target.closest('.fm-crumb')) return;
      if (event.target.closest && event.target.closest('input')) return;
      self.startPathEdit();
    });
    this.refreshButton = el('button', { type: 'button', class: 'fm-btn fm-icon-btn',
      'aria-label': TEXT.refresh, title: TEXT.refresh,
      onclick: function () { self.refresh(); } }, [icon('refresh')]);
    this.infoButton = el('button', { type: 'button', class: 'fm-btn fm-icon-btn fm-info-btn',
      'aria-label': TEXT.infoLabel, 'aria-expanded': 'false', 'aria-haspopup': 'true',
      title: TEXT.infoLabel, onclick: function (event) { event.stopPropagation(); self.toggleInfo(); } }, [icon('info')]);
    this.infoPop = el('div', { class: 'fm-pop', role: 'tooltip', hidden: true });

    this.searchInput = el('input', { type: 'search', class: 'fm-input fm-search',
      maxlength: '128', autocomplete: 'off', placeholder: TEXT.searchPlaceholder,
      'aria-label': TEXT.searchPlaceholder });
    this.searchInput.addEventListener('input', function () { self.onSearchInput(); });
    submitOnEnter(this.searchInput, function () { self.runSearch(); });
    this.recursiveInput = el('input', { type: 'checkbox', id: 'fm-recursive-' + Math.random().toString(36).slice(2, 8) });
    this.recursiveInput.addEventListener('change', function () {
      self.recursive = self.recursiveInput.checked;
      self.runSearch();
    });
    this.contentInput = el('input', { type: 'checkbox', id: this.recursiveInput.id + '-content' });
    this.contentInput.addEventListener('change', function () {
      self.content = self.contentInput.checked;
      // Reading files is a folder walk, so it always includes subfolders.
      self.recursiveInput.disabled = self.content;
      self.recursive = self.content || self.recursiveInput.checked;
      self.runSearch();
    });
    this.searchButton = el('button', { type: 'button', class: 'fm-btn fm-btn-primary',
      onclick: function () { self.runSearch(); } }, [icon('search', 14), el('span', { text: TEXT.searchButton })]);
    var searchBox = el('div', { class: 'fm-searchbox' }, [
      this.searchInput,
      el('label', { class: 'fm-check', for: this.recursiveInput.id }, [this.recursiveInput,
        el('span', { text: TEXT.searchRecursive })]),
      el('label', { class: 'fm-check', for: this.contentInput.id }, [this.contentInput,
        el('span', { text: TEXT.searchContent })]),
      this.searchButton
    ]);

    var pathRow = el('div', { class: 'fm-pathrow' }, [
      this.areaSelect,
      el('div', { class: 'fm-pathgroup' }, [this.upButton, this.pathBar, this.refreshButton,
        el('div', { class: 'fm-info' }, [this.infoButton, this.infoPop])]),
      searchBox
    ]);

    this.tbLeft = el('div', { class: 'fm-tb-left' });
    this.tbRight = el('div', { class: 'fm-tb-right' });
    this.toolbar = el('div', { class: 'fm-toolbar', role: 'toolbar', 'aria-label': t('Dosya işlemleri') },
      [this.tbLeft, this.tbRight]);

    this.banner = el('div', { class: 'fm-banner', hidden: true });
    this.errorBox = el('div', { class: 'fm-error', role: 'alert', hidden: true });
    this.status = el('p', { class: 'fm-status', role: 'status', 'aria-live': 'polite' });

    this.scroll = el('div', { class: 'fm-scroll' });
    this.dropOver = el('div', { class: 'fm-dropover', hidden: true, 'aria-hidden': 'true' }, [
      el('strong', { text: TEXT.dropHere })]);
    this.bodyBox = el('div', { class: 'fm-body' }, [this.scroll, this.dropOver]);
    this.bindDrop(this.bodyBox);

    this.footTotals = el('span', { class: 'fm-foot-totals' });
    this.footDisk = el('span', { class: 'fm-foot-disk' });
    this.footPager = el('div', { class: 'fm-pager' });
    this.footer = el('div', { class: 'fm-footer' }, [this.footTotals, this.footDisk, this.footPager]);

    this.uploadPanel = el('div', { class: 'fm-uploads', hidden: true, role: 'region',
      'aria-label': TEXT.uploads });

    this.fileInput = el('input', { type: 'file', multiple: true, hidden: true,
      'aria-label': TEXT.uploadFile });
    this.fileInput.addEventListener('change', function () {
      var list = Array.prototype.slice.call(self.fileInput.files || []);
      self.fileInput.value = '';
      self.enqueueUploads(list.map(function (file) { return { file: file, dir: '' }; }));
    });
    this.dirInput = el('input', { type: 'file', multiple: true, hidden: true, webkitdirectory: true,
      'aria-label': TEXT.uploadFolder });
    this.dirInput.addEventListener('change', function () {
      var list = Array.prototype.slice.call(self.dirInput.files || []);
      self.dirInput.value = '';
      self.enqueueUploads(list.map(function (file) {
        var rel = String(file.webkitRelativePath || file.name);
        return { file: file, dir: dirOf(rel) };
      }));
    });

    this.root.addEventListener('keydown', function (event) { self.onKey(event); });
    this.root.append(pathRow, this.toolbar, this.banner, this.errorBox, this.status,
      this.bodyBox, this.footer, this.uploadPanel, this.fileInput, this.dirInput);
  };

  /* -- status / errors ------------------------------------------------------ */

  FilesView.prototype.setError = function (message) {
    this.error = message || '';
    this.errorBox.replaceChildren();
    if (!this.error) { this.errorBox.hidden = true; return; }
    this.errorBox.hidden = false;
    var self = this;
    this.errorBox.append(el('span', { text: this.error }),
      el('button', { type: 'button', class: 'fm-btn', text: TEXT.reload,
        onclick: function () { self.refresh(); } }));
  };

  FilesView.prototype.setStatus = function (message, sticky) {
    window.clearTimeout(this.statusTimer);
    this.status.textContent = message || '';
    this.note = message && !sticky ? message : '';
    if (this.note) {
      var self = this;
      this.statusTimer = window.setTimeout(function () { self.setStatus(''); }, 7000);
    }
  };

  /* -- data ----------------------------------------------------------------- */

  /* "Dosya kaydedildi." outlives the reload that follows it. */
  FilesView.prototype.refresh = async function () {
    var note = this.note;
    await this.load(this.path, this.area);
    if (note && !this.status.textContent) this.setStatus(note);
  };

  FilesView.prototype.resetSearch = function () {
    this.found = null;
    this.filterText = '';
    this.searchInput.value = '';
  };

  function inside(path, folder) { return path === folder || path.indexOf(folder + '/') === 0; }

  /* Path as the user sees it: from the application's folder when one is open. */
  FilesView.prototype.shown = function (path) {
    return this.folder && inside(path, this.folder) ? path.slice(this.folder.length + 1) : path;
  };

  FilesView.prototype.load = async function (path, area, folder) {
    if (!this.domainId) return;
    var nextArea = area || this.area;
    var target = path || '';
    var nextFolder = folder !== undefined ? folder
      : nextArea === 'storage' && this.folder && inside(target, this.folder) ? this.folder : '';
    if (this.trashMode) { this.trashMode = false; }
    if (target !== this.path || nextArea !== this.area) this.resetSearch();
    var token = this.loadToken + 1;
    this.loadToken = token;
    this.busy = true;
    this.setError('');
    this.setStatus(TEXT.loading, true);
    try {
      var data = await request(endpoint(this.domainId, '', { path: target, area: nextArea }));
      if (token !== this.loadToken) return;
      this.path = data.path || '';
      this.area = nextArea;
      this.folder = nextFolder;
      var dir = this.path;
      this.rows = (Array.isArray(data.entries) ? data.entries : []).map(function (entry) {
        return toRow(entry, dir);
      });
      this.truncated = Boolean(data.truncated);
      this.usage = data.usage || null;
      this.readOnly = Boolean(data.read_only);
      this.writable = Boolean(data.writable);
      this.kind = data.kind || '';
      this.docker = data.docker || null;
      this.dockerFolders = data.docker_folders || [];
      this.blockedNames = data.blocked_names || [];
      this.blockedSuffixes = data.blocked_suffixes || [];
      this.limits = data.limits || {};
      this.hostname = data.hostname || this.hostname;
      this.selected.clear();
      this.anchorPath = null;
      this.dirSizes = {};
      this.measured = null;
      if (this.ctx.server) this.loadMeasured(token);
      this.page = 1;
      this.found = null;
      this.loaded = true;
      this.setStatus('');
      if (this.recursive && this.searchInput.value.trim()) {
        this.busy = false;
        await this.runSearch(true);
      }
    } catch (error) {
      if (token !== this.loadToken) return;
      this.setStatus('');
      this.setError(error.status === 401 ? t('Oturumunuz sona erdi. Yeniden giriş yapın.') : error.message);
    } finally {
      if (token === this.loadToken) {
        this.busy = false;
        this.render();
      }
    }
  };

  FilesView.prototype.loadMeasured = function (token) {
    var self = this, dir = this.path;
    request('/admin/disk-usage/site/' + encodeURIComponent(this.domainId) + '?area=' + encodeURIComponent(this.area) + '&path=' + encodeURIComponent(dir)).then(function (data) {
      if (token !== self.loadToken) return;
      self.measured = {};
      Object.keys(data.sizes || {}).forEach(function (name) { self.measured[(dir ? dir + '/' : '') + name] = data.sizes[name]; });
      if (!self.busy) self.render();
    }).catch(function () { /* not measured yet: "Hesapla" stays */ });
  };

  FilesView.prototype.goUp = function () {
    if (this.path === this.folder || this.trashMode) return;
    this.load(dirOf(this.path), this.area);
  };

  FilesView.prototype.navigate = function (text) {
    var value = String(text || '').trim().replace(/\\/g, '/').replace(/\/{2,}/g, '/')
      .replace(/^\/+/, '').replace(/\/+$/, '');
    var parts = value ? value.split('/') : [];
    for (var i = 0; i < parts.length; i += 1) {
      if (parts[i] === '.' || parts[i] === '..') {
        this.setError(t('Dosya yolu geçersiz bileşen içeriyor.'));
        return;
      }
    }
    this.load(joinPath(this.folder, value), this.area);
  };

  FilesView.prototype.displayRows = function () {
    var base = this.found || this.rows;
    var needle = this.found ? '' : this.filterText.toLowerCase();
    if (needle) {
      base = base.filter(function (row) { return row.name.toLowerCase().indexOf(needle) >= 0; });
    }
    var key = this.sort.key;
    var sign = this.sort.dir === 'desc' ? -1 : 1;
    function byName(a, b) {
      return a.name.localeCompare(b.name, 'tr', { numeric: true, sensitivity: 'base' });
    }
    return base.slice().sort(function (a, b) {
      var ad = a.type === 'dir' ? 0 : 1;
      var bd = b.type === 'dir' ? 0 : 1;
      if (ad !== bd) return ad - bd;
      var result = 0;
      if (key === 'size') result = (a.size || 0) - (b.size || 0);
      else if (key === 'mtime') result = (a.mtime || 0) - (b.mtime || 0);
      else result = byName(a, b);
      if (result !== 0) return result * sign;
      return byName(a, b);
    });
  };

  FilesView.prototype.pageRows = function (all) {
    var pages = Math.max(1, Math.ceil(all.length / this.pageSize));
    if (this.page > pages) this.page = pages;
    var start = (this.page - 1) * this.pageSize;
    return all.slice(start, start + this.pageSize);
  };

  FilesView.prototype.selectedRows = function () {
    var chosen = this.selected;
    var source = (this.found || this.rows);
    return source.filter(function (row) { return chosen.has(row.relPath); });
  };

  FilesView.prototype.toggleSort = function (key) {
    if (this.sort.key === key) this.sort.dir = this.sort.dir === 'asc' ? 'desc' : 'asc';
    else this.sort = { key: key, dir: 'asc' };
    this.page = 1;
    this.renderBody();
  };

  /* -- search --------------------------------------------------------------- */

  FilesView.prototype.onSearchInput = function () {
    var value = this.searchInput.value.trim();
    if (!this.recursive) {
      this.filterText = value;
      this.found = null;
      this.page = 1;
      this.renderBody();
      this.renderFooter();
      return;
    }
    if (!value && this.found) { this.found = null; this.page = 1; this.render(); }
  };

  FilesView.prototype.runSearch = async function (quiet) {
    var query = this.searchInput.value.trim();
    this.page = 1;
    if (!this.recursive || !query) {
      this.filterText = this.recursive ? '' : query;
      this.found = null;
      this.render();
      return;
    }
    this.filterText = '';
    if (!this.domainId) return;
    if (!quiet) this.setStatus(TEXT.loading, true);
    try {
      var data = await request(endpoint(this.domainId, '/search',
        { q: query, type: 'all', limit: 100, area: this.area, path: this.path,
          content: this.content ? 'true' : '' }));
      var results = Array.isArray(data.results) ? data.results : [];
      this.found = results.map(function (item) {
        var dir = dirOf(item.path);
        var row = toRow({ name: item.name, type: item.type, size: item.size, mtime: item.mtime,
          secret: item.secret }, dir);
        if (item.line) row.match = { line: item.line, text: item.text, count: item.matches };
        return row;
      });
      this.selected.clear();
      this.setStatus(data.truncated ? TEXT.searchLimit
        : t('{n} arama sonucu', { n: this.found.length }));
    } catch (error) {
      this.setStatus('');
      this.setError(error.message);
    }
    this.render();
  };

  /* -- info popover --------------------------------------------------------- */

  FilesView.prototype.toggleInfo = function () {
    var self = this;
    if (!this.infoPop.hidden) { this.closeInfo(); return; }
    var names = (this.blockedNames || []).join(', ');
    var suffixes = (this.blockedSuffixes || []).join(', ');
    var blocked = [names, suffixes].filter(Boolean).join(', ');
    this.infoPop.replaceChildren(
      el('p', { text: this.readOnly ? TEXT.infoHidden : TEXT.infoZip }),
      blocked ? el('p', { class: 'fm-muted', text: t('Yüklenemeyen türler: {liste}.', { liste: blocked }) }) : '',
      el('p', { class: 'fm-muted', text: TEXT.deleteNotice }));
    this.infoPop.hidden = false;
    this.infoButton.setAttribute('aria-expanded', 'true');
    function away(event) {
      if (self.infoPop.contains(event.target) || self.infoButton.contains(event.target)) return;
      self.closeInfo();
    }
    function esc(event) { if (event.key === 'Escape') self.closeInfo(); }
    this.infoCleanup = function () {
      document.removeEventListener('pointerdown', away, true);
      document.removeEventListener('keydown', esc, true);
    };
    document.addEventListener('pointerdown', away, true);
    document.addEventListener('keydown', esc, true);
  };

  FilesView.prototype.closeInfo = function () {
    this.infoPop.hidden = true;
    this.infoButton.setAttribute('aria-expanded', 'false');
    if (this.infoCleanup) { this.infoCleanup(); this.infoCleanup = null; }
  };

  /* -- path bar ------------------------------------------------------------- */

  FilesView.prototype.startPathEdit = function () {
    if (this.editing || this.trashMode || !this.loaded) return;
    this.editing = true;
    this.renderPath();
    var input = this.pathBar.querySelector('input');
    if (input) { input.focus(); input.select(); }
  };

  FilesView.prototype.stopPathEdit = function () {
    if (!this.editing) return;
    this.editing = false;
    this.renderPath();
  };

  FilesView.prototype.renderPath = function () {
    var self = this;
    this.pathBar.replaceChildren();
    this.pathBar.classList.toggle('fm-editing', this.editing);
    if (this.editing) {
      var input = el('input', { type: 'text', class: 'fm-input fm-pathinput', maxlength: '1024',
        autocomplete: 'off', spellcheck: 'false', 'aria-label': TEXT.pathLabel,
        value: '/' + this.shown(this.path) });
      input.addEventListener('keydown', function (event) {
        if (event.key === 'Enter') {
          event.preventDefault();
          var value = input.value;
          self.editing = false;
          self.renderPath();
          self.navigate(value);
        } else if (event.key === 'Escape') {
          event.preventDefault();
          event.stopPropagation();
          self.stopPathEdit();
          self.root.focus();
        }
      });
      input.addEventListener('blur', function () {
        window.setTimeout(function () { self.stopPathEdit(); }, 120);
      });
      this.pathBar.append(input);
      return;
    }
    var shown = this.shown(this.path);
    var parts = shown ? shown.split('/') : [];
    var trail = [{ name: TEXT.root, path: this.folder }];
    parts.forEach(function (part, index) {
      trail.push({ name: part, path: joinPath(self.folder, parts.slice(0, index + 1).join('/')) });
    });
    trail.forEach(function (crumb, index) {
      var last = index === trail.length - 1;
      var button = el('button', { type: 'button', class: 'fm-crumb', text: crumb.name,
        'aria-current': last ? 'page' : null });
      button.addEventListener('click', function () {
        if (crumb.path === self.path && !self.trashMode) { self.refresh(); return; }
        self.load(crumb.path, self.area);
      });
      self.pathBar.append(button, el('span', { class: 'fm-sep', 'aria-hidden': 'true', text: '›' }));
    });
  };


  /* -- render --------------------------------------------------------------- */

  FilesView.prototype.render = function () {
    this.renderPath();
    this.renderBanner();
    this.renderToolbar();
    this.renderBody();
    this.renderFooter();
    var inactive = this.readOnly || this.trashMode;
    this.upButton.disabled = this.path === this.folder || this.trashMode || this.busy;
    this.refreshButton.disabled = this.busy;
    this.searchInput.disabled = this.trashMode;
    this.recursiveInput.disabled = this.trashMode || this.content;
    this.contentInput.disabled = this.trashMode;
    this.searchButton.disabled = this.trashMode;
    this.dropOver.hidden = true;
    this.bodyBox.classList.toggle('fm-droppable', !inactive);
    this.areaSelect.disabled = this.busy;
    var current = this.folder ? 'docker:' + this.folder : this.area;
    var places = AREAS.map(function (area) { return { id: area.id, label: t(area.label) }; })
      .concat(this.dockerFolders.map(function (item) {
        return { id: 'docker:' + item.dir, label: 'Docker · ' + item.name };
      }));
    this.areaSelect.replaceChildren.apply(this.areaSelect, places.map(function (place) {
      return el('option', { value: place.id, text: place.label, selected: place.id === current });
    }));
    this.areaSelect.value = current;
  };

  FilesView.prototype.renderBanner = function () {
    this.banner.replaceChildren();
    // Uygulamanın kendi klasöründe uyarının söyleyeceği bir şey yok.
    var inApp = this.docker && this.docker.dir && this.area === 'storage' && inside(this.path, this.docker.dir);
    this.banner.hidden = !this.readOnly && (!this.docker || Boolean(inApp));
    if (this.docker && !this.readOnly) {
      var self = this, dir = this.docker.dir;
      this.banner.append(el('span', { text: t('Bu adresi “{ad}” Docker uygulaması yanıtlıyor; yayın dizinindeki dosyalar gösterilmez.', { ad: this.docker.name }) }));
      if (dir) this.banner.append(button(t('Uygulamanın dosyaları'), function () { self.load(dir, 'storage', dir); }));
      return;
    }
    if (!this.readOnly) return;
    var message = TEXT.readOnly;
    if (this.kind && this.kind !== 'php') message = TEXT.readOnlyContainer;
    else if (this.ctx.role === 'customer') message = TEXT.readOnlyPlan;
    this.banner.append(el('strong', { text: message }));
  };

  function button(label, handler, attrs) {
    var options = { type: 'button', class: 'fm-btn' };
    Object.keys(attrs || {}).forEach(function (key) { options[key] = attrs[key]; });
    var node = el('button', options, [label && typeof label === 'object' ? label : null]);
    if (typeof label === 'string') node.append(el('span', { text: label }));
    if (handler) node.addEventListener('click', handler);
    return node;
  }

  FilesView.prototype.openMenu = function (anchor, items) {
    if (!window.KatmanMenu || typeof window.KatmanMenu.open !== 'function') {
      this.setError(t('Menü bileşeni yüklenemedi; sayfayı yenileyin.'));
      return;
    }
    window.KatmanMenu.open(anchor, items);
  };

  FilesView.prototype.renderToolbar = function () {
    var self = this;
    this.tbLeft.replaceChildren();
    this.tbRight.replaceChildren();
    var ro = this.readOnly;
    if (this.trashMode) {
      this.tbLeft.append(button(TEXT.backToFiles, function () { self.toggleTrash(); }));
    } else if (this.selected.size) {
      this.tbLeft.append(this.selectionBar());
    } else {
      var uploadBtn = button(TEXT.upload, null, { disabled: ro || this.busy, 'aria-haspopup': 'menu' });
      uploadBtn.append(icon('caret', 12));
      uploadBtn.addEventListener('click', function () {
        self.openMenu(uploadBtn, [
          { label: TEXT.uploadFile, onSelect: function () { self.fileInput.click(); } },
          { label: TEXT.uploadFolder, onSelect: function () { self.dirInput.click(); } },
          { label: TEXT.fetch, onSelect: function () { self.openFetch(); } }
        ]);
      });
      var newBtn = button(TEXT.create, null, { disabled: ro || this.busy, 'aria-haspopup': 'menu' });
      newBtn.append(icon('caret', 12));
      newBtn.addEventListener('click', function () {
        self.openMenu(newBtn, [
          { label: TEXT.newFolder, onSelect: function () { self.openFolderDialog(); } },
          { label: TEXT.newFile, onSelect: function () { self.openNewFileDialog(); } }
        ]);
      });
      this.tbLeft.append(uploadBtn, newBtn);
    }
    var clip = this.getClip();
    if (clip && !this.trashMode && !ro) {
      var pasteBtn = button(TEXT.paste + ' (' + clip.items.length + ')',
        function () { self.paste(); }, { class: 'fm-btn fm-btn-accent',
          title: (clip.mode === 'cut' ? TEXT.cut : TEXT.copy) + ': ' + clip.items.length });
      var clear = el('button', { type: 'button', class: 'fm-btn fm-icon-btn fm-clip-clear',
        'aria-label': TEXT.clearClipboard, title: TEXT.clearClipboard,
        onclick: function () { self.setClip(null); self.renderToolbar(); } }, [icon('close', 12)]);
      this.tbLeft.append(el('span', { class: 'fm-clip' }, [pasteBtn, clear]));
    }
    var trashBtn = button(TEXT.trash, function () { self.toggleTrash(); },
      { 'aria-pressed': this.trashMode ? 'true' : 'false' });
    trashBtn.prepend(icon('trash', 14));
    var listBtn = el('button', { type: 'button', class: 'fm-btn fm-icon-btn',
      'aria-label': TEXT.listView, title: TEXT.listView,
      'aria-pressed': this.viewMode === 'list' ? 'true' : 'false',
      onclick: function () { self.setView('list'); } }, [icon('list')]);
    var gridBtn = el('button', { type: 'button', class: 'fm-btn fm-icon-btn',
      'aria-label': TEXT.gridView, title: TEXT.gridView,
      'aria-pressed': this.viewMode === 'grid' ? 'true' : 'false',
      onclick: function () { self.setView('grid'); } }, [icon('grid')]);
    var shareBtn = button(TEXT.shares, function () { self.openShare(null); });
    this.tbRight.append(shareBtn, trashBtn, el('span', { class: 'fm-seg' }, [listBtn, gridBtn]));
  };

  FilesView.prototype.setView = function (mode) {
    this.viewMode = mode === 'grid' ? 'grid' : 'list';
    writePref('fm-view', this.viewMode);
    this.renderToolbar();
    this.renderBody();
  };

  FilesView.prototype.selectionBar = function () {
    var self = this;
    var rows = this.selectedRows();
    var ro = this.readOnly;
    var single = rows.length === 1 ? rows[0] : null;
    var bar = el('div', { class: 'fm-selbar', role: 'group', 'aria-label': t('Seçili öğeler') });
    bar.append(el('strong', { class: 'fm-selcount', text: t('{n} öğe seçili', { n: rows.length }) }));
    function add(label, handler, attrs) { bar.append(button(label, handler, attrs)); }
    if (ro) {
      if (single && single.type === 'file' && !single.secret) {
        add(TEXT.download, function () { self.download(single); });
      }
    } else {
      add(TEXT.copy, function () { self.copyRows(rows, 'copy'); });
      add(TEXT.cut, function () { self.copyRows(rows, 'cut'); });
      add(TEXT.archive, function () { self.archive(rows); },
        { title: TEXT.archiveHint, disabled: Boolean(this.found) });
      add(TEXT.archiveDownload, function () { self.archive(rows, true); },
        { disabled: Boolean(this.found) });
      if (single && self.isArchive(single)) {
        add(TEXT.extract, function () { self.openExtract(single); });
      }
      if (this.ctx.role === 'superadmin') {
        add(TEXT.chmod, function () { self.openChmod(rows); });
      }
      add(TEXT.remove, function () { self.removeRows(rows); }, { class: 'fm-btn fm-btn-danger' });
    }
    bar.append(el('button', { type: 'button', class: 'fm-btn fm-icon-btn',
      'aria-label': TEXT.clearSelection, title: TEXT.clearSelection,
      onclick: function () { self.clearSelection(); } }, [icon('close', 12)]));
    return bar;
  };

  FilesView.prototype.renderBody = function () {
    this.scroll.replaceChildren();
    this.rowEls = {};
    this.scroll.classList.toggle('fm-scroll-grid', this.viewMode === 'grid' && !this.trashMode);
    if (this.trashMode) { this.renderTrash(); return; }
    if (!this.loaded) return;
    var all = this.displayRows();
    if (!all.length) {
      var message = TEXT.empty;
      if (this.found) message = TEXT.searchNoResults;
      else if (this.filterText) message = TEXT.filterNoResults;
      this.scroll.append(el('div', { class: 'fm-empty', text: message }));
      this.renderFooter();
      return;
    }
    var rows = this.pageRows(all);
    if (this.viewMode === 'grid') this.renderGrid(rows);
    else this.renderList(rows, all);
    this.syncSelection();
  };

  FilesView.prototype.sortHead = function (key, label) {
    var self = this;
    var active = this.sort.key === key;
    var th = el('th', { scope: 'col', 'aria-sort': active
      ? (this.sort.dir === 'asc' ? 'ascending' : 'descending') : 'none',
      class: 'fm-th fm-th-' + key });
    var btn = el('button', { type: 'button', class: 'fm-sort', onclick: function () { self.toggleSort(key); } }, [
      el('span', { text: label }),
      el('span', { class: 'fm-sort-mark', 'aria-hidden': 'true',
        text: active ? (this.sort.dir === 'asc' ? '▲' : '▼') : '' })
    ]);
    th.append(btn);
    return th;
  };

  FilesView.prototype.renderList = function (rows, all) {
    var self = this;
    this.headCheck = el('input', { type: 'checkbox', 'aria-label': TEXT.selectAll });
    this.headCheck.addEventListener('change', function () {
      if (self.headCheck.checked) self.selectAllRows(); else self.clearSelection();
    });
    var head = el('tr', {}, [
      el('th', { class: 'fm-th fm-th-check', scope: 'col' }, [this.headCheck]),
      this.sortHead('name', TEXT.name),
      el('th', { class: 'fm-th fm-th-perm', scope: 'col', text: TEXT.permOwner }),
      this.sortHead('size', TEXT.size),
      this.sortHead('mtime', TEXT.mtime),
      el('th', { class: 'fm-th fm-th-act', scope: 'col', text: TEXT.actions })
    ]);
    var body = el('tbody');
    rows.forEach(function (row) { body.append(self.listRow(row)); });
    this.scroll.append(el('table', { class: 'fm-table' }, [el('thead', {}, [head]), body]));
  };

  FilesView.prototype.nameCell = function (row, showPath) {
    var self = this;
    var label = el('button', { type: 'button', class: 'fm-name', title: row.name,
      'data-type': row.type }, [el('span', { class: 'fm-name-text', text: row.name })]);
    label.addEventListener('click', function (event) {
      event.stopPropagation();
      self.openRow(row);
    });
    var wrap = el('div', { class: 'fm-namecell' }, [
      el('span', { class: 'fm-icon fm-ic-' + iconKind(row) }, [icon(iconKind(row), 20)]),
      el('div', { class: 'fm-nametext' }, [label,
        showPath && row.dir ? el('small', { class: 'fm-subpath', text: row.dir }) : null,
        row.match ? el('code', { class: 'fm-match', title: row.match.text,
          text: t('satır {n}', { n: row.match.line }) + ': ' + row.match.text }) : null,
        row.match && row.match.count > 1 ? el('small', { class: 'fm-subpath',
          text: t('dosyada {n} kez geçiyor', { n: row.match.count }) }) : null])
    ]);
    if (row.secret) wrap.append(el('span', { class: 'fm-pill fm-pill-warn', text: TEXT.secret }));
    if (row.symlink) wrap.append(el('span', { class: 'fm-pill fm-pill-bad', text: TEXT.symlink }));
    return wrap;
  };

  FilesView.prototype.sizeCell = function (row) {
    var self = this;
    if (row.type === 'dir') {
      var cached = this.dirSizes[row.relPath];
      if (cached) return el('span', { class: 'fm-size', text: cached });
      if (row.secret) return el('span', { class: 'fm-size', text: '—' });
      /* Sunucu dosya yöneticisi: son disk ölçümündeki boyut; basınca yeniden sayılır. */
      var known = this.measured && this.measured[row.relPath];
      var link = el('button', { type: 'button', class: 'fm-link', text: known ? formatSize(known) : TEXT.compute,
        title: known ? TEXT.measured : null });
      link.addEventListener('click', function (event) {
        event.stopPropagation();
        self.computeSize(row, link);
      });
      return link;
    }
    return el('span', { class: 'fm-size', text: row.type === 'file' ? formatSize(row.size) : '—' });
  };

  FilesView.prototype.listRow = function (row) {
    var self = this;
    var check = el('input', { type: 'checkbox', 'aria-label': t('{ad} seç', { ad: row.name }) });
    check.disabled = row.secret;
    check.addEventListener('click', function (event) { event.stopPropagation(); });
    check.addEventListener('change', function () { self.toggleRow(row, check.checked, false); });
    var tr = el('tr', { class: 'fm-row' + (row.secret ? ' fm-secret' : ''),
      dataset: { path: row.relPath } }, [
      el('td', { class: 'fm-td fm-td-check' }, [check]),
      el('td', { class: 'fm-td fm-td-name' }, [this.nameCell(row, Boolean(this.found))]),
      el('td', { class: 'fm-td fm-td-perm' }, [el('code', { text: row.mode === null ? '—'
        : formatMode(row.mode).replace(/^0/, '') }),
        row.owner ? el('span', { class: 'fm-owner', title: row.owner, text: '/ ' + row.owner }) : null]),
      el('td', { class: 'fm-td fm-td-size' }, [this.sizeCell(row)]),
      el('td', { class: 'fm-td fm-td-date', text: formatDate(row.mtime) }),
      el('td', { class: 'fm-td fm-td-act' }, [this.actionCell(row)])
    ]);
    this.bindRow(tr, row);
    this.rowEls[row.relPath] = { node: tr, check: check };
    return tr;
  };

  FilesView.prototype.bindRow = function (node, row) {
    var self = this;
    node.addEventListener('click', function (event) {
      if (event.target.closest && event.target.closest('button, a, input, select')) return;
      if (row.secret) return;
      self.toggleRow(row, true, event.shiftKey ? 'range' : (event.ctrlKey || event.metaKey ? 'toggle' : 'only'));
    });
    node.addEventListener('dblclick', function (event) {
      if (event.target.closest && event.target.closest('button, a, input, select')) return;
      self.openRow(row);
    });
    node.addEventListener('contextmenu', function (event) {
      if (row.secret) return;
      event.preventDefault();
      if (!self.selected.has(row.relPath)) self.toggleRow(row, true, 'only');
      var rows = self.selectedRows();
      self.openContextMenu(event, rows.length > 1 ? self.bulkMenu(rows) : self.rowMenu(row));
    });
  };

  FilesView.prototype.actionCell = function (row) {
    var self = this;
    var wrap = el('div', { class: 'fm-acts' });
    if (row.secret) return wrap;
    var inline = el('span', { class: 'fm-inline' });
    function add(label, handler, danger) {
      inline.append(el('button', { type: 'button', class: 'fm-act' + (danger ? ' fm-act-danger' : ''),
        text: label, onclick: function (event) { event.stopPropagation(); handler(); } }));
    }
    if (row.type === 'dir' || row.type === 'file') {
      add(this.isArchive(row) ? TEXT.extract : TEXT.open, function () { self.openRow(row); });
    }
    if (!this.readOnly) {
      if (movable(row)) {
        add(TEXT.copy, function () { self.copyRows([row], 'copy'); });
        add(TEXT.cut, function () { self.copyRows([row], 'cut'); });
      }
      add(TEXT.rename, function () { self.openRename(row); });
      add(TEXT.remove, function () { self.removeRows([row]); }, true);
    } else if (row.type === 'file') {
      add(TEXT.download, function () { self.download(row); });
    }
    var more = el('button', { type: 'button', class: 'km-trigger fm-more', 'aria-haspopup': 'menu',
      'aria-expanded': 'false', 'aria-label': TEXT.more + ': ' + row.name, title: TEXT.more }, [
      el('span', { class: 'km-dots', 'aria-hidden': 'true' }, [el('i'), el('i'), el('i')])]);
    more.addEventListener('click', function (event) {
      event.preventDefault();
      event.stopPropagation();
      self.openMenu(more, self.rowMenu(row));
    });
    wrap.append(inline, more);
    return wrap;
  };

  /* A link is copied and moved as a link; it is not opened. */
  function movable(row) { return row.type === 'dir' || row.type === 'file' || row.type === 'symlink'; }

  FilesView.prototype.isArchive = function (row) {
    return !this.readOnly && row.type === 'file' && /\.(?:zip|tar|tar\.gz|tgz)$/i.test(row.name);
  };

  FilesView.prototype.rowMenu = function (row) {
    var self = this;
    var ro = this.readOnly;
    var items = [];
    var openable = row.type === 'dir' || row.type === 'file';
    if (openable && !this.isArchive(row)) items.push({ label: TEXT.open, onSelect: function () { self.openRow(row); } });
    if (this.isArchive(row)) items.push({ label: TEXT.extract, onSelect: function () { self.openExtract(row); } });
    if (row.type === 'file') items.push({ label: TEXT.download, onSelect: function () { self.download(row); } });
    if (row.type === 'file' && !row.secret) {
      items.push({ label: TEXT.share, onSelect: function () { self.openShare(row); } });
    }
    if (!ro) {
      if (movable(row)) {
        items.push({ separator: true });
        items.push({ label: TEXT.copy, onSelect: function () { self.copyRows([row], 'copy'); } });
        items.push({ label: TEXT.cut, onSelect: function () { self.copyRows([row], 'cut'); } });
        items.push({ label: TEXT.archive, hint: TEXT.archiveHint, disabled: Boolean(this.found),
          onSelect: function () { self.archive([row]); } });
        items.push({ label: TEXT.archiveDownload, disabled: Boolean(this.found),
          onSelect: function () { self.archive([row], true); } });
      }
      items.push({ separator: true });
      items.push({ label: TEXT.rename, onSelect: function () { self.openRename(row); } });
      if (this.ctx.role === 'superadmin' && openable) {
        items.push({ label: TEXT.chmod, onSelect: function () { self.openChmod([row]); } });
      }
      items.push({ label: TEXT.remove, danger: true, onSelect: function () { self.removeRows([row]); } });
    }
    return items;
  };

  FilesView.prototype.bulkMenu = function (rows) {
    var self = this;
    if (this.readOnly) return [];
    var items = [
      { label: TEXT.copy, onSelect: function () { self.copyRows(rows, 'copy'); } },
      { label: TEXT.cut, onSelect: function () { self.copyRows(rows, 'cut'); } },
      { label: TEXT.archive, hint: TEXT.archiveHint, disabled: Boolean(this.found),
        onSelect: function () { self.archive(rows); } },
      { label: TEXT.archiveDownload, disabled: Boolean(this.found),
        onSelect: function () { self.archive(rows, true); } }
    ];
    if (this.ctx.role === 'superadmin') {
      items.push({ label: TEXT.chmod, onSelect: function () { self.openChmod(rows); } });
    }
    items.push({ separator: true });
    items.push({ label: TEXT.remove, danger: true, onSelect: function () { self.removeRows(rows); } });
    return items;
  };

  FilesView.prototype.openContextMenu = function (event, items) {
    if (!items.length || !window.KatmanMenu) return;
    var anchor = el('button', { type: 'button', class: 'fm-ctx-anchor', 'aria-label': t('Dosya işlemleri'),
      tabindex: '-1', style: 'position:fixed;left:' + Math.round(event.clientX) + 'px;top:' +
        Math.round(event.clientY) + 'px;width:1px;height:1px;opacity:0;pointer-events:none' });
    document.body.append(anchor);
    this.openMenu(anchor, items);
    var menu = document.querySelector('.km-menu');
    if (menu) {
      var left = Math.max(8, Math.min(window.innerWidth - menu.offsetWidth - 8, event.clientX));
      menu.style.left = Math.round(left) + 'px';
    }
    anchor.remove();
  };

  FilesView.prototype.renderGrid = function (rows) {
    var self = this;
    var grid = el('div', { class: 'fm-grid', role: 'list' });
    rows.forEach(function (row) {
      var check = el('input', { type: 'checkbox', 'aria-label': t('{ad} seç', { ad: row.name }) });
      check.disabled = row.secret;
      check.addEventListener('click', function (event) { event.stopPropagation(); });
      check.addEventListener('change', function () { self.toggleRow(row, check.checked, false); });
      var open = el('button', { type: 'button', class: 'fm-name fm-tile-name', title: row.name,
        'data-type': row.type, onclick: function (event) { event.stopPropagation(); self.openRow(row); } },
      [el('span', { class: 'fm-name-text', text: row.name })]);
      var tile = el('div', { class: 'fm-tile' + (row.secret ? ' fm-secret' : ''), role: 'listitem',
        dataset: { path: row.relPath } }, [
        el('span', { class: 'fm-tile-check' }, [check]),
        el('span', { class: 'fm-icon fm-ic-' + iconKind(row) + ' fm-tile-icon' }, [icon(iconKind(row), 40)]),
        open,
        el('small', { class: 'fm-tile-meta', text: row.type === 'dir' ? TEXT.folder
          : (row.type === 'file' ? formatSize(row.size) : typeLabel(row.type)) })
      ]);
      if (!row.secret) {
        var more = el('button', { type: 'button', class: 'km-trigger fm-more fm-tile-more',
          'aria-haspopup': 'menu', 'aria-expanded': 'false',
          'aria-label': TEXT.more + ': ' + row.name, title: TEXT.more }, [
          el('span', { class: 'km-dots', 'aria-hidden': 'true' }, [el('i'), el('i'), el('i')])]);
        more.addEventListener('click', function (event) {
          event.preventDefault();
          event.stopPropagation();
          self.openMenu(more, self.rowMenu(row));
        });
        tile.append(more);
      } else {
        tile.append(el('span', { class: 'fm-pill fm-pill-warn', text: TEXT.secret }));
      }
      self.bindRow(tile, row);
      self.rowEls[row.relPath] = { node: tile, check: check };
      grid.append(tile);
    });
    this.scroll.append(grid);
  };

  /* -- footer --------------------------------------------------------------- */

  FilesView.prototype.renderFooter = function () {
    var self = this;
    this.footTotals.textContent = '';
    this.footDisk.replaceChildren();
    this.footPager.replaceChildren();
    if (this.trashMode) {
      this.footTotals.textContent = t('Çöp kutusu: {n} öğe', { n: this.trashItems.length });
      return;
    }
    if (!this.loaded) return;
    var all = this.displayRows();
    var dirs = 0;
    var files = 0;
    all.forEach(function (row) { if (row.type === 'dir') dirs += 1; else files += 1; });
    this.footTotals.textContent = t('Toplam {dizin} dizin, {dosya} dosya', { dizin: dirs, dosya: files }) +
      (this.truncated ? ' ' + t('(liste sınırlandı)') : '');
    var usage = this.usage;
    if (usage) {
      var percent = Math.max(0, Math.min(100, Number(usage.percent) || 0));
      var limit = usage.unlimited ? TEXT.unlimited
        : formatSize((Number(usage.quota_mb) || 0) * 1024 * 1024);
      var text = TEXT.disk + ': ' + (usage.partial ? '~' : '') + formatSize(usage.bytes) + ' / ' + limit;
      var bar = el('span', { class: 'fm-diskbar', role: 'progressbar', 'aria-valuemin': '0',
        'aria-valuemax': '100', 'aria-valuenow': String(Math.round(percent)),
        'aria-label': t('Disk kullanımı'),
        title: usage.partial ? TEXT.partial : text }, [
        el('span', { class: 'fm-diskfill' + (percent >= 90 ? ' fm-diskfill-hot' : ''),
          style: 'width:' + percent + '%' })]);
      this.footDisk.append(bar, el('span', { text: text, title: usage.partial ? TEXT.partial : null }));
    }
    var pages = Math.max(1, Math.ceil(all.length / this.pageSize));
    var sizeSelect = el('select', { class: 'fm-input fm-pagesize', 'aria-label': TEXT.perPage },
      PAGE_SIZES.map(function (size) {
        return el('option', { value: String(size), text: String(size), selected: size === self.pageSize });
      }));
    sizeSelect.value = String(this.pageSize);
    sizeSelect.addEventListener('change', function () {
      self.pageSize = Number(sizeSelect.value) || 100;
      writePref('fm-page', self.pageSize);
      self.page = 1;
      self.renderBody();
      self.renderFooter();
    });
    function go(delta) {
      self.page = Math.min(pages, Math.max(1, self.page + delta));
      self.renderBody();
      self.renderFooter();
      self.scroll.scrollTop = 0;
    }
    this.footPager.append(
      el('span', { class: 'fm-perpage', text: TEXT.perPage }), sizeSelect,
      el('button', { type: 'button', class: 'fm-btn fm-icon-btn', 'aria-label': TEXT.prev,
        title: TEXT.prev, disabled: this.page <= 1, onclick: function () { go(-1); } }, [icon('caret', 12)]),
      el('span', { class: 'fm-pageno', text: this.page + ' / ' + pages }),
      el('button', { type: 'button', class: 'fm-btn fm-icon-btn fm-next', 'aria-label': TEXT.next,
        title: TEXT.next, disabled: this.page >= pages, onclick: function () { go(1); } }, [icon('caret', 12)]));
  };

  /* -- selection ------------------------------------------------------------ */

  FilesView.prototype.syncSelection = function () {
    var self = this;
    var count = 0;
    Object.keys(this.rowEls).forEach(function (key) {
      var entry = self.rowEls[key];
      var on = self.selected.has(key);
      if (on) count += 1;
      entry.node.classList.toggle('fm-selected', on);
      entry.check.checked = on;
    });
    if (this.headCheck) {
      var selectable = this.displayRows().filter(function (row) { return !row.secret; }).length;
      this.headCheck.checked = selectable > 0 && this.selected.size >= selectable;
      this.headCheck.indeterminate = this.selected.size > 0 && !this.headCheck.checked;
    }
  };

  FilesView.prototype.toggleRow = function (row, on, mode) {
    if (row.secret) return;
    if (mode === 'only') {
      this.selected.clear();
      this.selected.add(row.relPath);
    } else if (mode === 'range' && this.anchorPath) {
      var all = this.displayRows();
      var paths = all.map(function (item) { return item.relPath; });
      var from = paths.indexOf(this.anchorPath);
      var to = paths.indexOf(row.relPath);
      if (from >= 0 && to >= 0) {
        var low = Math.min(from, to);
        var high = Math.max(from, to);
        for (var i = low; i <= high; i += 1) {
          if (!all[i].secret) this.selected.add(all[i].relPath);
        }
      }
    } else if (mode === 'toggle') {
      if (this.selected.has(row.relPath)) this.selected.delete(row.relPath);
      else this.selected.add(row.relPath);
    } else if (on) {
      this.selected.add(row.relPath);
    } else {
      this.selected.delete(row.relPath);
    }
    if (mode !== 'range') this.anchorPath = row.relPath;
    this.syncSelection();
    this.renderToolbar();
  };

  FilesView.prototype.selectAllRows = function () {
    var chosen = this.selected;
    this.displayRows().forEach(function (row) { if (!row.secret) chosen.add(row.relPath); });
    this.syncSelection();
    this.renderToolbar();
  };

  FilesView.prototype.clearSelection = function () {
    this.selected.clear();
    this.anchorPath = null;
    this.syncSelection();
    this.renderToolbar();
  };

  /* -- keyboard ------------------------------------------------------------- */

  FilesView.prototype.onKey = function (event) {
    var target = event.target;
    var tag = target && target.tagName;
    if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || (target && target.isContentEditable)) {
      if (!(tag === 'INPUT' && target.type === 'checkbox')) return;
    }
    if (this.trashMode || !this.loaded) return;
    var mod = event.ctrlKey || event.metaKey;
    var key = String(event.key || '');
    var lower = key.toLowerCase();
    var rows = this.selectedRows();
    var hasSelection = window.getSelection && String(window.getSelection()).length > 0;
    if (mod && lower === 'a') {
      event.preventDefault();
      this.selectAllRows();
    } else if (mod && (lower === 'c' || lower === 'x') && rows.length && !this.readOnly && !hasSelection) {
      event.preventDefault();
      this.copyRows(rows, lower === 'x' ? 'cut' : 'copy');
    } else if (mod && lower === 'v' && this.getClip() && !this.readOnly) {
      event.preventDefault();
      this.paste();
    } else if (key === 'Delete' && rows.length && !this.readOnly) {
      event.preventDefault();
      this.removeRows(rows);
    } else if (key === 'Enter' && rows.length === 1 && tag !== 'BUTTON' && tag !== 'A') {
      event.preventDefault();
      this.openRow(rows[0]);
    } else if (key === 'Backspace' && tag !== 'BUTTON') {
      event.preventDefault();
      this.goUp();
    } else if (key === 'Escape' && this.selected.size) {
      this.clearSelection();
    }
  };


  /* -- opening / downloading ------------------------------------------------ */

  FilesView.prototype.downloadUrl = function (row) {
    return endpoint(this.domainId, '/download', { path: row.relPath, area: this.area });
  };

  FilesView.prototype.download = function (row) {
    var link = el('a', { href: this.downloadUrl(row), download: row.name });
    document.body.append(link);
    link.click();
    link.remove();
  };

  FilesView.prototype.openRow = function (row) {
    if (row.secret || this.trashMode) return;
    if (row.type === 'dir') {
      this.load(row.relPath, this.area);
    } else if (row.type === 'file') {
      if (this.isArchive(row)) this.openExtract(row);
      else if (BINARY_EXT.test(row.name)) this.download(row);
      else this.openEditor(row);
    }
  };

  FilesView.prototype.openEditor = async function (row) {
    var self = this;
    var path = row.relPath;
    this.setStatus(TEXT.loading, true);
    var data;
    try {
      data = await request(endpoint(this.domainId, '/content', { path: path, area: this.area }));
    } catch (error) {
      this.setStatus('');
      if (error.status === 415 || error.status === 413) {
        this.setStatus(error.status === 415 ? TEXT.binary : error.message);
        this.download(row);
        return;
      }
      this.setError(error.message);
      return;
    }
    this.setStatus('');
    var dialog = modal(TEXT.editorTitle + ' — ' + row.name);
    dialog.panel.classList.add('fm-dialog-wide');
    var textarea = el('textarea', {
      class: 'files-editor', spellcheck: 'false', rows: '22',
      'aria-label': TEXT.editorTitle + ' ' + row.name
    });
    textarea.value = data.content || '';
    dialog.body.append(el('p', { class: 'muted', text: path + ' · ' + formatSize(data.size) + ' · UTF-8' }));
    dialog.body.append(textarea);
    var errorLine = el('p', { class: 'form-error', role: 'alert', hidden: true });
    dialog.body.append(errorLine);
    var save = el('button', { type: 'button', class: 'primary', text: TEXT.save, disabled: this.readOnly });
    var cancel = el('button', { type: 'button', class: 'quiet', text: TEXT.cancel });
    dialog.footer.append(save, cancel);
    cancel.addEventListener('click', dialog.close);
    save.addEventListener('click', async function () {
      save.disabled = true;
      errorLine.hidden = true;
      try {
        await request(endpoint(self.domainId, '/content', { path: path, area: self.area }), {
          method: 'PUT', body: { content: textarea.value, mtime: Number(data.mtime) || null }
        });
        dialog.close();
        self.setStatus(t('Dosya kaydedildi.'));
        await self.refresh();
      } catch (error) {
        errorLine.hidden = false;
        errorLine.textContent = error.status === 409 ? TEXT.conflict : error.message;
      } finally {
        save.disabled = self.readOnly;
      }
    });
    document.body.append(dialog.overlay);
    textarea.focus();
  };

  /* -- folder size ---------------------------------------------------------- */

  FilesView.prototype.computeSize = async function (row, link) {
    var self = this;
    link.disabled = true;
    link.textContent = TEXT.computing;
    try {
      var data = await request(endpoint(this.domainId, '/dirsize', { path: row.relPath, area: this.area }));
      this.dirSizes[row.relPath] = (data.partial ? '≥ ' : '') + formatSize(data.bytes);
      var cell = link.parentNode;
      if (cell) cell.replaceChildren(el('span', { class: 'fm-size', text: this.dirSizes[row.relPath],
        title: data.partial ? TEXT.partial : null }));
    } catch (error) {
      link.disabled = false;
      link.textContent = TEXT.compute;
      link.title = error.message;
      self.setError(error.message);
    }
  };

  /* -- create / rename ------------------------------------------------------ */

  FilesView.prototype.nameDialog = function (title, label, initial, submitLabel, run) {
    var self = this;
    var dialog = modal(title);
    var input = el('input', { type: 'text', maxlength: '255', autocomplete: 'off',
      value: initial || '', 'aria-label': label });
    var errorLine = el('p', { class: 'form-error', role: 'alert', hidden: true });
    dialog.body.append(field(label, input), errorLine);
    var submit = el('button', { type: 'button', class: 'primary', text: submitLabel });
    var cancel = el('button', { type: 'button', class: 'quiet', text: TEXT.cancel });
    dialog.footer.append(submit, cancel);
    cancel.addEventListener('click', dialog.close);
    async function go() {
      var name = input.value.trim();
      if (!name) { errorLine.hidden = false; errorLine.textContent = label + ' gerekli.'; return; }
      submit.disabled = true;
      try {
        await run(name);
        dialog.close();
        await self.refresh();
      } catch (error) {
        errorLine.hidden = false;
        errorLine.textContent = error.message;
      } finally { submit.disabled = false; }
    }
    submit.addEventListener('click', go);
    submitOnEnter(input, go);
    document.body.append(dialog.overlay);
    input.focus();
    return input;
  };

  FilesView.prototype.openFolderDialog = function () {
    if (this.readOnly) return;
    var self = this;
    this.nameDialog(TEXT.newFolderTitle, TEXT.folderName, '', TEXT.createButton, async function (name) {
      await request(endpoint(self.domainId, '/mkdir', { area: self.area }),
        { method: 'POST', body: { path: self.path, name: name } });
      self.setStatus(t('Klasör oluşturuldu.'));
    });
  };

  FilesView.prototype.openNewFileDialog = function () {
    if (this.readOnly) return;
    var self = this;
    this.nameDialog(TEXT.newFileTitle, TEXT.fileName, '', TEXT.createButton, async function (name) {
      await request(endpoint(self.domainId, '/touch', { area: self.area }),
        { method: 'POST', body: { path: self.path, name: name } });
      self.setStatus(t('Dosya oluşturuldu.'));
    });
  };

  /* -- fetch from an address ------------------------------------------------- */

  FilesView.prototype.openFetch = function () {
    if (this.readOnly) return;
    var self = this;
    var folder = this.path;
    var area = this.area;
    var job = null;
    var timer = null;
    var closed = false;
    var dialog = modal(TEXT.fetch, function () { closed = true; clearTimeout(timer); });
    var url = el('input', { type: 'url', maxlength: '2048', autocomplete: 'off', spellcheck: 'false',
      placeholder: 'https://ornek.com/dosya.zip' });
    var name = el('input', { type: 'text', maxlength: '255', autocomplete: 'off' });
    var over = el('input', { type: 'checkbox', id: 'fm-fetch-over' });
    var bar = el('progress', { class: 'fm-fetch-bar', max: '100', hidden: true });
    var line = el('p', { class: 'fm-muted', role: 'status', hidden: true });
    var errorLine = el('p', { class: 'form-error', role: 'alert', hidden: true });
    dialog.body.append(
      field(t('Dosyanın adresi'), url),
      field(t('Dosya adı'), name, t('Boş bırakırsanız karşı sunucunun verdiği ad kullanılır.')),
      el('label', { class: 'fm-check', for: over.id }, [over, el('span', { text: t('Aynı adda dosya varsa üzerine yaz (eskisi .bak olarak kalır)') })]),
      el('p', { class: 'fm-muted', text: t('Dosya doğrudan sunucuya iner: {yer}. En fazla 1 GB.',
        { yer: '/' + this.shown(folder) }) }),
      bar, line, errorLine);
    var submit = el('button', { type: 'button', class: 'primary', text: t('İndir') });
    var stop = el('button', { type: 'button', class: 'quiet', text: TEXT.cancel });
    dialog.footer.append(submit, stop);

    function idle(message) {
      job = null;
      submit.hidden = false;
      submit.disabled = false;
      stop.textContent = TEXT.cancel;
      stop.disabled = false;
      bar.hidden = true;
      line.hidden = true;
      errorLine.textContent = message || '';
      errorLine.hidden = !message;
    }
    async function poll(misses) {
      if (!job) return;
      var data;
      try {
        data = await request(endpoint(self.domainId, '/fetch/' + job.id));
      } catch (error) {
        if (error.status !== 404 && misses < 5) {
          timer = setTimeout(function () { poll(misses + 1); }, 2000);
          return;
        }
        idle(error.message);
        return;
      }
      if (closed) return;
      if (data.state === 'done') {
        dialog.close();
        self.setStatus(data.page
          ? t('{ad} indi, ama gelen şey bir web sayfası. Doğrudan indirme adresini kullandığınızdan emin olun.', { ad: data.name })
          : t('{ad} indirildi ({boyut}).', { ad: data.name, boyut: formatSize(data.received) }));
        if (self.path === folder && self.area === area) self.refresh(true);
        return;
      }
      if (data.state === 'failed' || data.state === 'cancelled') { idle(data.error); return; }
      bar.hidden = false;
      line.hidden = false;
      if (data.total) bar.value = Math.floor(data.received * 100 / data.total);
      else bar.removeAttribute('value');
      line.textContent = data.state === 'saving' ? t('Siteye yerleştiriliyor…')
        : (data.name ? data.name + ' — ' : '') + formatSize(data.received)
          + (data.total ? ' / ' + formatSize(data.total) : '');
      timer = setTimeout(function () { poll(0); }, 1000);
    }
    submit.addEventListener('click', async function () {
      if (!url.value.trim()) { url.focus(); return; }
      submit.disabled = true;
      errorLine.hidden = true;
      try {
        job = await request(endpoint(self.domainId, '/fetch', { area: area }), { method: 'POST',
          body: { url: url.value.trim(), path: folder, name: name.value.trim(), overwrite: over.checked } });
        submit.hidden = true;
        stop.textContent = t('İndirmeyi durdur');
        poll(0);
      } catch (error) { idle(error.message); }
    });
    stop.addEventListener('click', async function () {
      if (!job) { dialog.close(); return; }
      stop.disabled = true;
      try {
        await request(endpoint(self.domainId, '/fetch/' + job.id), { method: 'DELETE' });
      } catch (error) { stop.disabled = false; }
    });
    document.body.append(dialog.overlay);
    url.focus();
  };

  /* -- expiring share links -------------------------------------------------- */

  function shareState(item) {
    if (!item.open) {
      return new Date(item.expires_at) <= new Date() ? t('Süresi doldu') : t('İndirme hakkı bitti');
    }
    return t('{tarih} tarihine kadar açık', { tarih: formatDate(new Date(item.expires_at).getTime() / 1000) });
  }

  FilesView.prototype.openShare = function (row) {
    var self = this;
    var dialog = modal(row ? TEXT.share + ' — ' + row.name : TEXT.shares);
    var area = this.area;
    var errorLine = el('p', { class: 'form-error', role: 'alert', hidden: true });
    var list = el('div', { class: 'fm-shares' });
    function fail(error) { errorLine.textContent = error.message; errorLine.hidden = false; }

    if (row) {
      var hours = el('select', {}, [['1', t('1 saat')], ['24', t('1 gün')], ['168', t('7 gün')], ['720', t('30 gün')]]
        .map(function (item) { return el('option', { value: item[0], text: item[1] }); }));
      hours.value = '24';
      var limit = el('input', { type: 'number', min: '1', max: '10000', placeholder: t('Sınırsız') });
      var result = el('div', { class: 'fm-share-new', hidden: true });
      var make = el('button', { type: 'button', class: 'primary', text: t('Bağlantı oluştur') });
      make.addEventListener('click', async function () {
        make.disabled = true;
        errorLine.hidden = true;
        try {
          var made = await request(endpoint(self.domainId, '/shares', { area: area }), { method: 'POST',
            body: { path: row.relPath, hours: Number(hours.value),
              max_downloads: limit.value ? Number(limit.value) : null } });
          var address = el('input', { type: 'text', readonly: true, value: location.origin + made.link,
            'aria-label': TEXT.share });
          var copy = el('button', { type: 'button', class: 'quiet', text: t('Kopyala') });
          copy.addEventListener('click', async function () {
            try { await navigator.clipboard.writeText(address.value); copy.textContent = t('Kopyalandı'); }
            catch (error) { address.select(); }
          });
          result.replaceChildren(el('div', { class: 'fm-share-row' }, [address, copy]),
            el('small', { class: 'fm-muted', text: t('Bağlantı yalnızca şimdi gösterilir; kopyalayın.') }));
          result.hidden = false;
          address.select();
          load();
        } catch (error) { fail(error); }
        make.disabled = false;
      });
      dialog.body.append(
        el('p', { class: 'fm-muted', text: t('Bağlantıyı bilen herkes bu dosyayı panele girmeden indirebilir. Dosyayı silerseniz ya da süresi dolarsa bağlantı kapanır.') }),
        el('div', { class: 'fm-share-form' }, [field(t('Ne kadar açık kalsın'), hours),
          field(t('En fazla kaç kez indirilsin'), limit)]),
        el('div', {}, [make]), result);
    }
    dialog.body.append(errorLine, list);
    dialog.footer.append(el('button', { type: 'button', class: 'quiet', text: t('Kapat'), onclick: dialog.close }));
    document.body.append(dialog.overlay);

    async function load() {
      try {
        var data = await request(endpoint(self.domainId, '/shares'));
        var items = data.shares.filter(function (item) {
          return !row || (item.path === row.relPath && item.area === area);
        });
        list.replaceChildren();
        if (!items.length) {
          if (!row) list.append(el('p', { class: 'fm-muted', text: t('Açık bağlantı yok. Bir dosyanın menüsünden “Paylaşım bağlantısı” ile oluşturun.') }));
          return;
        }
        if (row) list.append(el('h3', { text: t('Bu dosyanın bağlantıları') }));
        items.forEach(function (item) {
          var close = el('button', { type: 'button', class: 'quiet', text: item.open ? t('Bağlantıyı kapat') : t('Listeden sil') });
          close.addEventListener('click', async function () {
            close.disabled = true;
            try { await request(endpoint(self.domainId, '/shares/' + item.id), { method: 'DELETE' }); load(); }
            catch (error) { close.disabled = false; fail(error); }
          });
          list.append(el('div', { class: 'fm-share-item' }, [
            el('div', {}, [row ? null : el('strong', { text: item.path }),
              el('span', { class: item.open ? '' : 'fm-muted', text: shareState(item) }),
              el('small', { class: 'fm-muted', text: (item.max_downloads
                ? t('{n} / {en} kez indirildi', { n: item.downloads, en: item.max_downloads })
                : t('{n} kez indirildi', { n: item.downloads }))
                + (item.created_by ? ' · ' + item.created_by : '') })]),
            close]));
        });
      } catch (error) { fail(error); }
    }
    load();
  };

  FilesView.prototype.openRename = function (row) {
    if (this.readOnly) return;
    var self = this;
    var input = this.nameDialog(TEXT.renameTitle + ' — ' + row.name, TEXT.newName, row.name,
      TEXT.rename, async function (name) {
        await request(endpoint(self.domainId, '/rename', { area: self.area }),
          { method: 'POST', body: { path: row.relPath, new_name: name } });
        self.setStatus(t('Yeniden adlandırıldı.'));
      });
    input.select();
  };

  /* -- delete (to trash) ---------------------------------------------------- */

  FilesView.prototype.removeRows = async function (rows) {
    if (this.readOnly || !rows.length) return;
    var self = this;
    var names = el('ul', { class: 'fm-namelist' });
    rows.slice(0, 6).forEach(function (row) {
      names.append(el('li', { text: row.relPath }));
    });
    if (rows.length > 6) names.append(el('li', { class: 'fm-muted', text: t('… ve {n} öğe daha', { n: rows.length - 6 }) }));
    var lines = [el('p', { text: TEXT.deleteBody }), names];
    if (rows.some(function (row) { return row.type === 'dir'; })) {
      lines.push(el('p', { class: 'muted', text: TEXT.deleteDirs }));
    }
    var choice = await choose(TEXT.deleteTitle + ' (' + rows.length + ')', lines, [
      { label: TEXT.deleteConfirm, value: 'ok', primary: true },
      { label: TEXT.cancel, value: null }
    ]);
    if (choice !== 'ok') return;
    var moved = 0;
    var failed = '';
    this.setStatus(TEXT.loading, true);
    for (var i = 0; i < rows.length; i += 1) {
      try {
        await request(endpoint(this.domainId, '/delete', { area: this.area }), {
          method: 'POST', body: { path: rows[i].relPath, confirm: rows[i].name,
            recursive: rows[i].type === 'dir', trash: true }
        });
        moved += 1;
      } catch (error) {
        failed = rows[i].name + ': ' + error.message;
        break;
      }
    }
    this.selected.clear();
    await this.refresh();
    if (moved) this.setStatus(t('{n} öğe çöp kutusuna taşındı.', { n: moved }));
    if (failed) this.setError(failed);
    self.renderToolbar();
  };

  /* -- clipboard ------------------------------------------------------------ */

  FilesView.prototype.copyRows = function (rows, mode) {
    var usable = rows.filter(function (row) {
      return !row.secret && movable(row);
    });
    if (!usable.length || this.readOnly) return;
    this.setClip({
      mode: mode === 'cut' ? 'cut' : 'copy', area: this.area, domainId: this.domainId,
      items: usable.map(function (row) { return { path: row.relPath, name: row.name, type: row.type }; })
    });
    this.setStatus(mode === 'cut' ? t('{n} öğe panoya kesildi.', { n: usable.length }) : t('{n} öğe panoya kopyalandı.', { n: usable.length }));
    this.renderToolbar();
  };

  FilesView.prototype.paste = async function () {
    var clip = this.getClip();
    if (!clip || this.readOnly) return;
    var far = clip.area !== this.area || clip.domainId !== this.domainId;
    if (far && !this.ctx.server) { this.setError(TEXT.pasteOtherArea); return; }
    var action = clip.mode === 'cut' ? 'move' : 'copy';
    var dest = this.path;
    var paths = clip.items.map(function (item) { return item.path; });
    var keepBoth = !far && action === 'copy' && paths.every(function (path) { return dirOf(path) === dest; });
    var overwrite = false;
    this.setError('');
    this.setStatus(TEXT.loading, true);
    for (;;) {
      var body = { paths: paths, dest: dest, overwrite: overwrite };
      if (action === 'copy') body.keep_both = keepBoth;
      try {
        if (far) {
          body.mode = action;
          body.source = { domain_id: clip.domainId, area: clip.area };
          body.target = { domain_id: this.domainId, area: this.area };
        }
        var result = await request(far ? '/files/transfer' : endpoint(this.domainId, '/' + action, { area: this.area }),
          { method: 'POST', body: body });
        if (action === 'move') this.setClip(null);
        await this.refresh();
        var note = result && result.skipped ? ' ' + t('{n} öğe güvenlik kuralları nedeniyle atlandı.', { n: result.skipped }) : '';
        if (result && result.kept) note += ' ' + t('{n} öğenin aslı yerinde bırakıldı.', { n: result.kept });
        this.setStatus(TEXT.pasteDone + note);
        this.renderToolbar();
        return;
      } catch (error) {
        var detail = error.payload && error.payload.detail;
        var name = error.status === 409 && detail && typeof detail === 'object' ? detail.name : '';
        if (!name) { this.setStatus(''); this.setError(error.message); return; }
        var buttons = [];
        if (!overwrite) buttons.push({ label: TEXT.overwrite, value: 'overwrite', primary: true });
        buttons.push({ label: TEXT.skip, value: 'skip' }, { label: TEXT.cancel, value: null });
        var pick = await choose(TEXT.conflictTitle, [
          el('p', { text: overwrite
            ? t('"{ad}" klasör; üzerine yazılamaz.', { ad: name }) : t('{ad} zaten var; üzerine yazılsın mı?', { ad: '"' + name + '"' }) })
        ], buttons);
        if (pick === 'overwrite') {
          overwrite = true;
        } else if (pick === 'skip') {
          paths = paths.filter(function (path) { return path.slice(path.lastIndexOf('/') + 1) !== name; });
          if (!paths.length) { this.setStatus(''); return; }
        } else {
          this.setStatus('');
          return;
        }
      }
    }
  };

  /* -- archive / extract / chmod ------------------------------------------- */

  FilesView.prototype.archive = async function (rows, download) {
    if (this.found || !rows.length) return;
    var stem = rows.length === 1
      ? (rows[0].type === 'dir' ? '' : rows[0].name.replace(/\.[^.]+$/, '')) || rows[0].name
      : (this.path.split('/').filter(Boolean).pop() || 'arsiv');
    if (!download) {
      this.setStatus(TEXT.loading, true);
      try {
        var saved = await request(endpoint(this.domainId, '/archive', { area: this.area }), { method: 'POST',
          body: { path: this.path, paths: rows.map(function (row) { return row.name; }),
            name: stem, save: true } });
        await this.refresh();
        this.setStatus(t('{ad} bu klasöre kaydedildi.', { ad: saved && saved.name ? saved.name : t('Arşiv') }));
      } catch (error) {
        this.setStatus('');
        this.setError(error.message);
      }
      return;
    }
    this.setStatus(TEXT.loading, true);
    try {
      var response = await fetch(endpoint(this.domainId, '/archive', { area: this.area }), {
        method: 'POST', credentials: 'same-origin',
        headers: {
          'Content-Type': 'application/json',
          'X-CSRF-Token': cookieValue('control_csrf')
        },
        body: JSON.stringify({ path: this.path, paths: rows.map(function (row) { return row.name; }),
          name: stem })
      });
      if (!response.ok) {
        var payload = null;
        try { payload = await response.json(); } catch (_) { payload = null; }
        throw new Error(errorText({ status: response.status }, payload));
      }
      var blob = await response.blob();
      var disposition = response.headers.get('content-disposition') || '';
      var match = /filename\*=UTF-8''([^;]+)/.exec(disposition);
      var name = match ? decodeURIComponent(match[1]) : 'arsiv.zip';
      var url = URL.createObjectURL(blob);
      var link = el('a', { href: url, download: name });
      document.body.append(link);
      link.click();
      link.remove();
      setTimeout(function () { URL.revokeObjectURL(url); }, 2000);
      this.setStatus(t('Arşiv indirildi.'));
    } catch (error) {
      this.setStatus('');
      this.setError(error.message);
    }
  };

  FilesView.prototype.openExtract = function (row) {
    var self = this;
    var dialog = modal(TEXT.extractTitle + ' — ' + row.name);
    /* Like unzip: into the folder the ZIP lies in, over what is there. */
    var dest = el('input', { type: 'text', maxlength: '4096', autocomplete: 'off', spellcheck: 'false',
      value: '/' + this.shown(row.dir), 'aria-label': TEXT.extractDest });
    var overwrite = el('input', { type: 'checkbox', id: 'fm-extract-overwrite' });
    overwrite.checked = true;
    var removeArchive = el('input', { type: 'checkbox', id: 'fm-extract-delete' });
    var labels = el('div', { class: 'files-checks' }, [
      el('label', { class: 'files-check' }, [overwrite, el('span', { text: TEXT.extractOverwrite })]),
      el('label', { class: 'files-check' }, [removeArchive, el('span', { text: TEXT.extractDelete })])
    ]);
    var errorLine = el('p', { class: 'form-error', role: 'alert', hidden: true });
    var submit = el('button', { type: 'button', class: 'primary', text: TEXT.extract });
    var cancel = el('button', { type: 'button', class: 'quiet', text: TEXT.cancel });
    dialog.body.append(field(TEXT.extractDest, dest, TEXT.extractHint), labels, errorLine);
    dialog.footer.append(submit, cancel);
    cancel.addEventListener('click', dialog.close);
    async function go() {
      if (submit.disabled) return;
      submit.disabled = true;
      submit.textContent = TEXT.extracting;
      errorLine.hidden = true;
      try {
        var done = await request(endpoint(self.domainId, '/extract', { area: self.area }), {
          method: 'POST', body: {
            path: row.relPath, dest: joinPath(self.folder, dest.value.trim().replace(/^\/+|\/+$/g, '')), confirm: row.name,
            overwrite: overwrite.checked, delete_archive: removeArchive.checked
          }
        });
        dialog.close();
        await self.refresh();
        self.setStatus(t('Arşiv çıkarıldı: {n} dosya.', { n: done.files }) + (done.skipped
          ? ' ' + t('{n} öğe atlandı: {adlar}', { n: done.skipped,
            adlar: done.skipped_names.join(', ') + (done.skipped > done.skipped_names.length ? '…' : '') })
          : ''));
      } catch (error) {
        errorLine.hidden = false;
        errorLine.textContent = error.message;
        submit.disabled = false;
        submit.textContent = TEXT.extract;
      }
    }
    submit.addEventListener('click', go);
    submitOnEnter(dest, go);
    document.body.append(dialog.overlay);
    submit.focus();
  };

  FilesView.prototype.openChmod = function (rows) {
    if (this.readOnly || this.ctx.role !== 'superadmin' || !rows.length) return;
    var self = this;
    var label = rows.length === 1 ? rows[0].name : t('{n} öğe seçili', { n: rows.length });
    var dialog = modal(TEXT.chmodTitle + ' — ' + label);
    var select = el('select', { 'aria-label': t('İzin değeri') }, MODES.map(function (mode) {
      return el('option', { value: mode, text: '0' + mode });
    }));
    if (rows.length === 1 && rows[0].mode !== null) {
      select.value = formatMode(rows[0].mode).replace(/^0+/, '');
    }
    var errorLine = el('p', { class: 'form-error', role: 'alert', hidden: true });
    var submit = el('button', { type: 'button', class: 'primary', text: TEXT.apply });
    var cancel = el('button', { type: 'button', class: 'quiet', text: TEXT.cancel });
    dialog.body.append(field(TEXT.perm, select), errorLine);
    dialog.footer.append(submit, cancel);
    cancel.addEventListener('click', dialog.close);
    submit.addEventListener('click', async function () {
      submit.disabled = true;
      try {
        for (var i = 0; i < rows.length; i += 1) {
          await request(endpoint(self.domainId, '/chmod', { area: self.area }), {
            method: 'POST', body: { path: rows[i].relPath, mode: parseInt(select.value, 8) }
          });
        }
        dialog.close();
        self.setStatus(t('İzinler güncellendi.'));
        await self.refresh();
      } catch (error) {
        errorLine.hidden = false;
        errorLine.textContent = error.message;
        submit.disabled = false;
      }
    });
    document.body.append(dialog.overlay);
    select.focus();
  };

  /* -- drag & drop and uploads ---------------------------------------------- */

  function hasFiles(event) {
    var types = event.dataTransfer && event.dataTransfer.types;
    if (!types) return false;
    for (var i = 0; i < types.length; i += 1) { if (types[i] === 'Files') return true; }
    return false;
  }

  /* Walk a dropped directory tree (Chromium/Firefox/Safari entry API). */
  function collectDropped(dataTransfer) {
    var limit = 2000;
    var out = [];
    var items = dataTransfer.items ? Array.prototype.slice.call(dataTransfer.items) : [];
    var entries = items.filter(function (item) { return item.kind === 'file'; }).map(function (item) {
      return typeof item.webkitGetAsEntry === 'function' ? item.webkitGetAsEntry() : null;
    });
    if (!entries.length || entries.some(function (entry) { return !entry; })) {
      return Promise.resolve(Array.prototype.slice.call(dataTransfer.files || []).map(function (file) {
        return { file: file, dir: '' };
      }));
    }
    function readFile(entry) {
      return new Promise(function (resolve) { entry.file(resolve, function () { resolve(null); }); });
    }
    function readAll(reader) {
      return new Promise(function (resolve) {
        var all = [];
        (function next() {
          reader.readEntries(function (batch) {
            if (!batch.length) { resolve(all); return; }
            all = all.concat(Array.prototype.slice.call(batch));
            next();
          }, function () { resolve(all); });
        }());
      });
    }
    async function walk(entry, dir, depth) {
      if (out.length >= limit || depth > 12) return;
      if (entry.isFile) {
        var file = await readFile(entry);
        if (file) out.push({ file: file, dir: dir });
      } else if (entry.isDirectory) {
        var children = await readAll(entry.createReader());
        for (var i = 0; i < children.length; i += 1) {
          await walk(children[i], joinPath(dir, entry.name), depth + 1);
        }
      }
    }
    return (async function () {
      for (var i = 0; i < entries.length; i += 1) {
        // Top-level directories start at their own name; files at the target.
        if (entries[i].isDirectory) {
          var children = await readAll(entries[i].createReader());
          for (var j = 0; j < children.length; j += 1) await walk(children[j], entries[i].name, 1);
        } else {
          await walk(entries[i], '', 0);
        }
      }
      return out.filter(function (item) { return item.file; });
    }());
  }

  FilesView.prototype.bindDrop = function (zone) {
    var self = this;
    var depth = 0;
    zone.addEventListener('dragenter', function (event) {
      if (!hasFiles(event) || self.readOnly || self.trashMode) return;
      event.preventDefault();
      depth += 1;
      self.dropOver.hidden = false;
    });
    zone.addEventListener('dragover', function (event) {
      if (!hasFiles(event) || self.readOnly || self.trashMode) return;
      event.preventDefault();
      event.dataTransfer.dropEffect = 'copy';
    });
    zone.addEventListener('dragleave', function () {
      depth -= 1;
      if (depth <= 0) { depth = 0; self.dropOver.hidden = true; }
    });
    zone.addEventListener('drop', function (event) {
      if (!hasFiles(event)) return;
      event.preventDefault();
      depth = 0;
      self.dropOver.hidden = true;
      if (self.readOnly || self.trashMode) return;
      collectDropped(event.dataTransfer).then(function (items) { self.enqueueUploads(items); });
    });
  };

  FilesView.prototype.enqueueUploads = async function (items) {
    if (this.readOnly || !items.length) return;
    var self = this;
    /* Larger files go up in pieces (chunkedUpload). */
    var limit = Number(this.limits.max_chunked_upload || this.limits.max_upload_file) || 0;
    var existing = {};
    this.rows.forEach(function (row) { existing[row.name] = true; });
    var conflicts = items.filter(function (item) { return !item.dir && existing[item.file.name]; });
    var overwrite = false;
    var skipNames = {};
    if (conflicts.length) {
      var label = conflicts.length === 1 ? '"' + conflicts[0].file.name + '"'
        : t('{n} dosya', { n: conflicts.length });
      var pick = await choose(TEXT.conflictTitle, [
        el('p', { text: t('{ad} zaten var; üzerine yazılsın mı?', { ad: label }) })
      ], [
        { label: TEXT.overwrite, value: 'overwrite', primary: true },
        { label: TEXT.skip, value: 'skip' },
        { label: TEXT.cancel, value: null }
      ]);
      if (!pick) return;
      if (pick === 'overwrite') overwrite = true;
      else conflicts.forEach(function (item) { skipNames[item.file.name] = true; });
    }
    var base = this.path;
    var area = this.area;
    items.forEach(function (item) {
      if (!item.dir && skipNames[item.file.name]) return;
      var entry = {
        id: self.uploads.length + 1, file: item.file, dir: item.dir || '',
        base: base, target: joinPath(base, item.dir || ''), area: area, overwrite: overwrite,
        state: 'queued', percent: 0, message: TEXT.uploadQueued
      };
      if (limit && item.file.size > limit) {
        entry.state = 'error';
        entry.message = TEXT.tooLarge;
      }
      self.uploads.push(entry);
    });
    this.renderUploads();
    this.runUploads();
  };

  FilesView.prototype.ensureDirs = async function (area, base, relative, made) {
    var parts = relative ? relative.split('/') : [];
    var current = base;
    for (var i = 0; i < parts.length; i += 1) {
      var next = joinPath(current, parts[i]);
      if (!made[area + '|' + next]) {
        try {
          await request(endpoint(this.domainId, '/mkdir', { area: area }),
            { method: 'POST', body: { path: current, name: parts[i] } });
        } catch (error) {
          if (error.status !== 409) throw error;
        }
        made[area + '|' + next] = true;
      }
      current = next;
    }
  };

  FilesView.prototype.runUploads = async function () {
    if (this.uploading) return;
    this.uploading = true;
    var self = this;
    var made = {};
    var done = 0;
    try {
      for (;;) {
        var entry = this.uploads.find(function (item) { return item.state === 'queued'; });
        if (!entry) break;
        entry.state = 'running';
        entry.message = TEXT.uploadRunning;
        this.updateUpload(entry);
        try {
          var destination = entry.target;
          if (entry.dir) await this.ensureDirs(entry.area, entry.base, entry.dir, made);
          var progress = function (loaded, total) {
            entry.percent = total ? Math.round(loaded * 100 / total) : 0;
            self.updateUpload(entry);
          };
          if (entry.file.size > (256 << 10)) {
            await chunkedUpload(this.domainId, entry.area, destination, entry.file, progress,
              function (message) { entry.message = message; self.updateUpload(entry); }, entry.overwrite);
          } else {
            await uploadOne(this.domainId, entry.area, destination, entry.file, entry.overwrite, progress);
          }
          entry.state = 'done';
          entry.percent = 100;
          entry.message = TEXT.uploadDone;
          done += 1;
        } catch (error) {
          entry.state = 'error';
          entry.message = error.message || TEXT.uploadFailed;
        }
        this.updateUpload(entry);
      }
    } finally {
      this.uploading = false;
    }
    if (done) {
      window.clearTimeout(this.reloadTimer);
      this.reloadTimer = window.setTimeout(function () { self.refresh(); }, 200);
    }
    this.renderUploads();
  };

  FilesView.prototype.updateUpload = function (entry) {
    var nodes = entry.nodes;
    if (!nodes) { this.renderUploads(); return; }
    nodes.bar.style.width = entry.percent + '%';
    nodes.msg.textContent = entry.state === 'running' && entry.percent
      ? entry.message + ' ' + entry.percent + '%' : entry.message;
    nodes.row.setAttribute('data-state', entry.state);
    nodes.fill.classList.toggle('fm-up-fill-bad', entry.state === 'error');
  };

  FilesView.prototype.renderUploads = function () {
    var self = this;
    this.uploadPanel.replaceChildren();
    if (!this.uploads.length) { this.uploadPanel.hidden = true; return; }
    this.uploadPanel.hidden = false;
    var finished = this.uploads.filter(function (item) { return item.state === 'done' || item.state === 'error'; }).length;
    var head = el('div', { class: 'fm-up-head' }, [
      el('strong', { text: TEXT.uploads + ' (' + finished + '/' + this.uploads.length + ')' }),
      el('button', { type: 'button', class: 'fm-btn fm-icon-btn', 'aria-label': t('Yükleme listesini kapat'),
        title: t('Kapat'), onclick: function () {
          if (self.uploading) return;
          self.uploads = [];
          self.renderUploads();
        } }, [icon('close', 12)])
    ]);
    var list = el('ul', { class: 'fm-up-list' });
    var pending = this.uploads.filter(function (item) { return item.state === 'queued' || item.state === 'running'; });
    var recent = this.uploads.filter(function (item) { return item.state === 'done' || item.state === 'error'; }).slice(-3);
    recent.concat(pending.slice(0, 27)).forEach(function (entry) {
      var fill = el('span', { class: 'fm-up-fill', style: 'width:' + entry.percent + '%' });
      var msg = el('small', { class: 'fm-up-msg', text: entry.message });
      var row = el('li', { class: 'fm-up-row', 'data-state': entry.state }, [
        el('span', { class: 'fm-up-name', title: joinPath(entry.dir, entry.file.name),
          text: joinPath(entry.dir, entry.file.name) }),
        el('span', { class: 'fm-up-track' }, [fill]), msg
      ]);
      entry.nodes = { row: row, bar: fill, fill: fill, msg: msg };
      fill.classList.toggle('fm-up-fill-bad', entry.state === 'error');
      list.append(row);
    });
    this.uploadPanel.append(head, list);
  };

  /* -- trash ---------------------------------------------------------------- */

  FilesView.prototype.toggleTrash = async function () {
    this.trashMode = !this.trashMode;
    this.selected.clear();
    this.closeInfo();
    if (this.trashMode) {
      this.resetSearch();
      this.render();
      await this.loadTrash();
    } else {
      await this.load(this.path, this.area);
    }
  };

  FilesView.prototype.loadTrash = async function () {
    if (!this.domainId) return;
    this.busy = true;
    this.setError('');
    this.setStatus(TEXT.loading, true);
    try {
      var data = await request(endpoint(this.domainId, '/trash', { area: this.area }));
      this.trashItems = Array.isArray(data.items) ? data.items : [];
      this.trashReadOnly = Boolean(data.read_only);
      this.setStatus('');
    } catch (error) {
      this.setStatus('');
      this.setError(error.message);
    } finally {
      this.busy = false;
      this.render();
    }
  };

  FilesView.prototype.renderTrash = function () {
    var self = this;
    this.scroll.append(el('p', { class: 'fm-trashnote', text: TEXT.trashNotice }));
    if (!this.trashItems.length) {
      this.scroll.append(el('div', { class: 'fm-empty', text: TEXT.trashEmpty }));
      return;
    }
    var head = el('tr', {}, [
      el('th', { class: 'fm-th', scope: 'col', text: TEXT.pathCol }),
      el('th', { class: 'fm-th', scope: 'col', text: TEXT.size }),
      el('th', { class: 'fm-th', scope: 'col', text: TEXT.deletedAt }),
      el('th', { class: 'fm-th fm-th-act', scope: 'col', text: TEXT.actions })
    ]);
    var body = el('tbody');
    this.trashItems.forEach(function (item) {
      var kind = iconKind({ name: item.name || item.path, type: item.type });
      var actions = el('div', { class: 'fm-acts fm-acts-show' }, [
        el('button', { type: 'button', class: 'fm-act', text: TEXT.restore, disabled: self.trashReadOnly,
          onclick: function () { self.restoreTrash(item); } }),
        el('button', { type: 'button', class: 'fm-act fm-act-danger', text: TEXT.purge,
          disabled: self.trashReadOnly, onclick: function () { self.openPurgeTrash(item); } })
      ]);
      body.append(el('tr', { class: 'fm-row' }, [
        el('td', { class: 'fm-td fm-td-name' }, [el('div', { class: 'fm-namecell' }, [
          el('span', { class: 'fm-icon fm-ic-' + kind }, [icon(kind, 20)]),
          el('code', { class: 'fm-trashpath', text: item.path })])]),
        el('td', { class: 'fm-td fm-td-size', text: item.type === 'dir' ? '—' : formatSize(item.size) }),
        el('td', { class: 'fm-td fm-td-date', text: formatDate(item.ts) }),
        el('td', { class: 'fm-td fm-td-act' }, [actions])
      ]));
    });
    this.scroll.append(el('table', { class: 'fm-table' }, [el('thead', {}, [head]), body]));
  };

  FilesView.prototype.restoreTrash = async function (item) {
    this.setStatus(TEXT.loading, true);
    try {
      await request(endpoint(this.domainId, '/trash/' + encodeURIComponent(item.id)
        + '/restore', { area: this.area }), { method: 'POST', body: {} });
      this.setStatus(TEXT.restored);
      await this.loadTrash();
    } catch (error) {
      this.setStatus('');
      this.setError(error.message);
    }
  };

  FilesView.prototype.openPurgeTrash = function (item) {
    var self = this;
    var dialog = modal(TEXT.purgeTitle + ' — ' + item.path);
    var typed = el('input', { type: 'text', maxlength: '64', autocomplete: 'off',
      'aria-label': TEXT.purgeConfirm, placeholder: item.id });
    var errorLine = el('p', { class: 'form-error', role: 'alert', hidden: true });
    var submit = el('button', { type: 'button', class: 'quiet', text: TEXT.purge,
      disabled: true });
    var cancel = el('button', { type: 'button', class: 'quiet', text: TEXT.cancel });
    dialog.body.append(field(TEXT.purgeConfirm, typed, TEXT.purgeWarning), errorLine);
    dialog.footer.append(submit, cancel);
    typed.addEventListener('input', function () { submit.disabled = typed.value !== item.id; });
    cancel.addEventListener('click', dialog.close);
    submit.addEventListener('click', async function () {
      submit.disabled = true;
      try {
        await request(endpoint(self.domainId, '/trash/' + encodeURIComponent(item.id),
          { area: self.area, confirm: typed.value }), { method: 'DELETE' });
        dialog.close();
        self.setStatus(TEXT.purged);
        await self.loadTrash();
      } catch (error) {
        errorLine.hidden = false;
        errorLine.textContent = error.message;
        submit.disabled = false;
      }
    });
    document.body.append(dialog.overlay);
    typed.focus();
  };

  function mount(container, context) {
    return new FilesView(container, context).mount();
  }

  if (window.KatmanDomainTabs && typeof window.KatmanDomainTabs.register === 'function') {
    window.KatmanDomainTabs.register(TAB, {
      id: TAB, label: N_('Dosyalar'), icon: 'layers', mount: mount
    });
  }
  window.KatmanViews = window.KatmanViews || {};
  window.KatmanViews.files = mount;
  window.KatmanFilesView = { mount: mount, FilesView: FilesView, TEXT: TEXT };
}());
