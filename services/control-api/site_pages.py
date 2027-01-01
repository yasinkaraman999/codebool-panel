"""The pages a visitor sees instead of a site: missing page, no answer,
maintenance, suspended, and the first page of a new site.

One design (made by the owner in Stitch) for every place that shows such a page.
A page is one self-contained document: no script, font or file from elsewhere,
so it also works while everything else is down.

nginx gets them as ``/etc/nginx/katman-pages/<name>.conf``, to be included in a
location: the body is answered with ``return``, which works for every request
method and never touches the site's files. ``python3 site_pages.py install``
writes those files (deploy); vhost helpers only include them.
"""
import hashlib
import html
import os
import re
import sys

FOLDER = '/etc/nginx/katman-pages'
RED, GREEN = '#E62923', '#12A150'
STYLE = """*{box-sizing:border-box}
body{margin:0;background:#fff;color:#1F1F1F;font:400 20px/1.6 Roboto,system-ui,-apple-system,"Segoe UI",Arial,sans-serif;-webkit-font-smoothing:antialiased}
main{min-height:100vh;max-width:1184px;margin:auto;padding:32px;display:grid;align-content:center;align-items:center;gap:32px}
section{min-width:0;overflow-wrap:anywhere}
.k{margin:0;font-size:18px;line-height:26px;color:TONE}
h1{margin:16px 0;font-size:32px;line-height:1.2;font-weight:400;text-wrap:balance}
.t{margin:0;color:#5F6368;white-space:pre-line;text-wrap:pretty}
a{display:inline-block;margin-top:28px;padding:12px 24px;border-radius:6px;background:TONE;color:#fff;font-size:16px;line-height:24px;text-decoration:none}
a:hover{opacity:.9}
a:focus-visible{outline:2px solid TONE;outline-offset:2px}
svg{display:block;width:100%;max-width:620px;height:auto;margin:auto;overflow:visible}
@media(min-width:1024px){main{grid-template-columns:minmax(0,440px) minmax(0,620px);justify-content:space-between}h1{font-size:44px}}"""

HOME, AGAIN = ('/', 'Ana sayfaya dön'), ('', 'Yeniden dene')
BUSY = ('Site şu anda yanıt vermiyor', 'Sorun sizden kaynaklanmıyor. Lütfen birkaç dakika sonra yeniden deneyin.', AGAIN)
# name: (status, drawing, label, heading, text, button, seconds until reload)
PAGES = {
    '404': (404, '404', 'Hata 404', 'Aradığınız sayfa bulunamadı',
            'Adres yanlış yazılmış ya da sayfa kaldırılmış olabilir.', HOME, 0),
    '500': (500, '500', 'Hata 500', *BUSY, 0),
    '502': (502, '500', 'Hata 502', *BUSY, 0),
    '503': (503, '500', 'Hata 503', *BUSY, 0),
    '504': (504, '500', 'Hata 504', *BUSY, 0),
    'suspended': (503, 'suspended', 'Site kapalı', 'Bu site geçici olarak askıya alındı',
                  'Site sahibiyseniz barındırma sağlayıcınızla iletişime geçin.', None, 0),
    'docker': (503, 'new', 'Yeni site', 'Site henüz hazır değil',
               'Uygulama kurulduğunda site burada açılacak.', None, 0),
    'panel': (503, 'maintenance', 'Bakım', 'Panel kısa bir bakımda',
              'Siteleriniz ve e-postanız bundan etkilenmez. Sayfa kendiliğinden yenilenir.', None, 15),
}


def page(art, label, title, text, button=None, refresh=0, meta=''):
    """The whole document on one line. Texts are escaped here."""
    esc, tone = html.escape, GREEN if art == 'new' else RED
    link = '<a href="%s">%s</a>' % (esc(button[0]), esc(button[1])) if button else ''
    return ('<!doctype html><html lang="tr"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex">'
            + ('<meta http-equiv="refresh" content="%d">' % refresh if refresh else '') + meta
            + '<title>%s</title><style>%s</style></head><body><main><section><p class="k">%s</p><h1>%s</h1><p class="t">%s</p>%s</section>%s'
            '</main></body></html>\n') % (
                esc(title), STYLE.replace('TONE', tone).replace('\n', ''), esc(label), esc(title), esc(text), link,
                ART[art].replace('\n', ''))


def maintenance(title='', text=''):
    return page('maintenance', 'Bakım', title.strip() or 'Kısa bir bakım yapıyoruz',
                text.strip() or 'Site kısa süre sonra yeniden açılacak.')


def new_site(host, site=''):
    body = page('new', 'Yeni site', host + ' yayına hazır',
                'Henüz içerik yüklenmedi. Dosyalarınızı yüklediğinizde siteniz burada görünecek.',
                meta='<meta name="katman-site" content="%s">' % html.escape(site) if site else '')
    name = html.escape(host)                                # a long name breaks at a dot, not inside a word
    return body.replace('<h1>' + name, '<h1>' + name.replace('.', '<wbr>.'), 1)


# -- index.php of a new PHP site --------------------------------------------

STARTER_RE = re.compile(rb'\A<\?php /\* katman-starter ([0-9a-f]{64}) \*/ \?>\n(.*)\Z', re.S)
OLD_STARTER_RE = re.compile(rb'\A<\?php header\("Content-Type: application/json"\); echo json_encode\(\["status"=>"ok",'
                            rb'"runtime"=>"php","site"=>"[0-9a-f-]{36}"\]\);\s*\Z')
STARTER_BYTES = 32768


def starter_php(host, site):
    body = new_site(host, site)
    return '<?php /* katman-starter %s */ ?>\n%s' % (hashlib.sha256(body.encode()).hexdigest(), body)


def is_starter(data):
    """Is this index.php still what the panel wrote, whatever version wrote it?"""
    found = STARTER_RE.match(data)
    if found:
        return hashlib.sha256(found[2]).hexdigest().encode() == found[1]
    return bool(OLD_STARTER_RE.match(data))


# -- nginx ------------------------------------------------------------------

def nginx_body(name):
    """Directives for a location. nginx reads at most 4096 bytes as one value."""
    status, art, label, title, text, button, refresh = PAGES[name]
    body = page(art, label, title, text, button, refresh).rstrip('\n')
    if re.search(r"['$\\\n]", body):
        raise ValueError('page cannot be written into nginx: ' + name)
    parts = [body[at:at + 3000] for at in range(0, len(body), 3000)]
    lines = ['# Managed by site_pages.py; do not edit.', 'default_type "text/html; charset=utf-8";']
    lines += ["set $katman_page_%d '%s';" % (index, part) for index, part in enumerate(parts)]
    lines.append('return %d "%s";' % (status, ''.join('$katman_page_%d' % index for index in range(len(parts)))))
    return '\n'.join(lines) + '\n'


def include(name):
    return 'include %s/%s.conf;' % (FOLDER, name)


def install(folder=FOLDER):
    os.makedirs(folder, 0o755, exist_ok=True)
    for name in PAGES:
        path = '%s/%s.conf' % (folder, name)
        with open(path + '.new', 'w') as handle:
            handle.write(nginx_body(name))
        os.chmod(path + '.new', 0o644)
        os.replace(path + '.new', path)


# -- drawings ---------------------------------------------------------------

ART = {
    '404': '''<svg aria-hidden="true" viewBox="0 0 600 440" fill="none">
<defs>
<linearGradient id="slabFront404" x1="55" y1="50" x2="495" y2="405" gradientUnits="userSpaceOnUse">
<stop offset="0%" stop-color="#FFFFFF"/>
<stop offset="60%" stop-color="#F8F9FA"/>
<stop offset="100%" stop-color="#F1F3F6"/>
</linearGradient>
<linearGradient id="slabTop404" x1="70" y1="42" x2="555" y2="122" gradientUnits="userSpaceOnUse">
<stop offset="0%" stop-color="#E8EAEE"/>
<stop offset="100%" stop-color="#D8DCE3"/>
</linearGradient>
<linearGradient id="slabRight404" x1="540" y1="112" x2="489" y2="404" gradientUnits="userSpaceOnUse">
<stop offset="0%" stop-color="#D2D6DE"/>
<stop offset="100%" stop-color="#BFC5D0"/>
</linearGradient>
<linearGradient id="cutWallLeft404" x1="178" y1="152" x2="215" y2="280" gradientUnits="userSpaceOnUse">
<stop offset="0%" stop-color="#D1221D"/>
<stop offset="100%" stop-color="#B51A15"/>
</linearGradient>
<linearGradient id="cutWallBottom404" x1="178" y1="270" x2="372" y2="307" gradientUnits="userSpaceOnUse">
<stop offset="0%" stop-color="#E62923"/>
<stop offset="100%" stop-color="#D4231E"/>
</linearGradient>
<filter id="contactShadow404" x="-15%" y="-15%" width="130%" height="140%">
<feGaussianBlur stdDeviation="4.5"/>
</filter>
<filter id="ambientShadow404" x="-20%" y="-20%" width="140%" height="160%">
<feGaussianBlur stdDeviation="16"/>
</filter>
<clipPath id="cutoutClip404">
<polygon points="199.7,161.7 378.3,188.3 356.7,307.1 178.1,280.5"/>
</clipPath>
</defs>
<path d="M 40 340 L 495 408 L 538 382 L 85 318Z" fill="#1F1F1F" fill-opacity="0.08" filter="url(#ambientShadow404)"/>
<path d="M 28 337 L 486 405 L 502 396 L 44 328Z" fill="#1F1F1F" fill-opacity="0.16" filter="url(#contactShadow404)"/>
<path d="M 80 51 Q 84 42 96 44 L 542 110 Q 552 112 555 120 L 540 130 Q 536 123 526 121 L 80 55 Q 72 54 68 60Z" fill="url(#slabTop404)"/>
<path d="M 540 130 L 555 120 Q 559 125 557 136 L 506 390 Q 504 398 497 402 L 482 411 Q 489 406 491 398 L 542 142 Q 544 134 540 130Z" fill="url(#slabRight404)"/>
<path fill-rule="evenodd" clip-rule="evenodd" d="M 82 54 L 528 120 Q 544 123 541 139 L 491 395 Q 488 409 472 406 L 30 340 Q 15 337 18 321 L 68 67 Q 71 52 82 54 Z M 199.7 161.7 L 378.3 188.3 L 356.7 307.1 L 178.1 280.5Z" fill="url(#slabFront404)" stroke="#E1E4EA" stroke-width="1"/>
<path d="M 19 321 L 68 67 Q 71 53 82 54 L 528 120 Q 540 122 541 133" stroke="#FFFFFF" stroke-width="1.5" stroke-opacity="0.95" fill="none"/>
<g clip-path="url(#cutoutClip404)">
<polygon points="199.7,161.7 215.0,151.5 193.4,270.3 178.1,280.5" fill="url(#cutWallLeft404)"/>
<polygon points="178.1,280.5 193.4,270.3 372.0,296.9 356.7,307.1" fill="url(#cutWallBottom404)"/>
</g>
<polygon points="199.7,161.7 378.3,188.3 356.7,307.1 178.1,280.5" stroke="#D5D9E1" stroke-width="0.9" fill="none"/>
<circle cx="97.8" cy="79.6" r="4.5" fill="#C4C9D2"/>
<circle cx="114.7" cy="82.2" r="4.5" fill="#C4C9D2"/>
<circle cx="131.6" cy="84.7" r="4.5" fill="#C4C9D2"/>
<path d="M 185 88 L 305 106 L 302.5 119 L 182.5 101Z" fill="#DFE3EA"/>
<path d="M 85 144 L 165 156 L 162 172 L 82 160Z" fill="#DFE3EA"/>
<path d="M 79 180 L 148 190.5 L 145.5 203.5 L 76.5 193Z" fill="#E5E8EE"/>
<path d="M 73 214 L 142 224.5 L 139.5 237.5 L 70.5 227Z" fill="#E5E8EE"/>
<path d="M 402 191 L 478 202.5 L 475 218.5 L 399 207Z" fill="#DFE3EA"/>
<path d="M 396 227 L 462 237 L 459.5 250 L 393.5 240Z" fill="#E5E8EE"/>
<path d="M 390 261 L 456 271 L 453.5 284 L 387.5 274Z" fill="#E5E8EE"/>
</svg>''',
    '500': '''<svg aria-hidden="true" viewBox="0 0 600 440" fill="none">
<defs>
<linearGradient id="slabFront500L" x1="55" y1="50" x2="290" y2="375" gradientUnits="userSpaceOnUse">
<stop offset="0%" stop-color="#FFFFFF"/>
<stop offset="100%" stop-color="#F2F4F7"/>
</linearGradient>
<linearGradient id="slabFront500R" x1="270" y1="84" x2="510" y2="405" gradientUnits="userSpaceOnUse">
<stop offset="0%" stop-color="#FDFDFE"/>
<stop offset="100%" stop-color="#EFF1F5"/>
</linearGradient>
<linearGradient id="slabTop500" x1="70" y1="42" x2="555" y2="122" gradientUnits="userSpaceOnUse">
<stop offset="0%" stop-color="#E8EAEE"/>
<stop offset="100%" stop-color="#D8DCE3"/>
</linearGradient>
<linearGradient id="slabRight500" x1="540" y1="112" x2="489" y2="404" gradientUnits="userSpaceOnUse">
<stop offset="0%" stop-color="#D2D6DE"/>
<stop offset="100%" stop-color="#BFC5D0"/>
</linearGradient>
<linearGradient id="brokenFace500" x1="286" y1="74" x2="270" y2="371" gradientUnits="userSpaceOnUse">
<stop offset="0%" stop-color="#E62923"/>
<stop offset="100%" stop-color="#C41D18"/>
</linearGradient>
<filter id="contactShadow500" x="-15%" y="-15%" width="130%" height="140%">
<feGaussianBlur stdDeviation="4.5"/>
</filter>
<filter id="ambientShadow500" x="-20%" y="-20%" width="140%" height="160%">
<feGaussianBlur stdDeviation="16"/>
</filter>
</defs>
<path d="M 38 338 L 274 373 L 296 355 L 60 321Z" fill="#1F1F1F" fill-opacity="0.08" filter="url(#ambientShadow500)"/>
<path d="M 28 337 L 271 373 L 285 363 L 44 328Z" fill="#1F1F1F" fill-opacity="0.16" filter="url(#contactShadow500)"/>
<g transform="translate(34, 14) rotate(3, 390, 260)">
<path d="M 268 372 L 495 406 L 534 382 L 295 347Z" fill="#1F1F1F" fill-opacity="0.08" filter="url(#ambientShadow500)"/>
<path d="M 268 371 L 486 405 L 502 396 L 284 362Z" fill="#1F1F1F" fill-opacity="0.16" filter="url(#contactShadow500)"/>
</g>
<g>
<path d="M 80 51 Q 84 42 96 44 L 301.5 74.0 L 286.2 84.2 L 80 55 Q 72 54 68 60Z" fill="url(#slabTop500)"/>
<polygon points="286.2,84.2 301.5,74.0 286.0,360.9 270.7,371.1" fill="url(#brokenFace500)"/>
<path d="M 82 54 L 286.2 84.2 L 270.7 371.1 L 30 340 Q 15 337 18 321 L 68 67 Q 71 52 82 54Z" fill="url(#slabFront500L)" stroke="#E1E4EA" stroke-width="1"/>
<path d="M 19 321 L 68 67 Q 71 53 82 54 L 285 84" stroke="#FFFFFF" stroke-width="1.5" stroke-opacity="0.95" fill="none"/>
<circle cx="97.8" cy="79.6" r="4.5" fill="#C4C9D2"/>
<circle cx="114.7" cy="82.2" r="4.5" fill="#C4C9D2"/>
<circle cx="131.6" cy="84.7" r="4.5" fill="#C4C9D2"/>
<path d="M 85 144 L 245 168 L 243 184 L 82 160Z" fill="#DFE3EA"/>
<path d="M 79 180 L 248 205.5 L 246 218.5 L 76.5 193Z" fill="#E5E8EE"/>
<path d="M 73 214 L 240 239 L 238 252 L 70.5 227Z" fill="#E5E8EE"/>
</g>
<g transform="translate(34, 14) rotate(3, 390, 260)">
<path d="M 301.5 74.0 L 542 110 Q 552 112 555 120 L 540 130 Q 536 123 526 121 L 286.2 84.2Z" fill="url(#slabTop500)"/>
<path d="M 540 130 L 555 120 Q 559 125 557 136 L 506 390 Q 504 398 497 402 L 482 411 Q 489 406 491 398 L 542 142 Q 544 134 540 130Z" fill="url(#slabRight500)"/>
<polygon points="286.2,84.2 290.5,84.8 275.0,371.7 270.7,371.1" fill="#D4231E"/>
<path d="M 290.5 84.8 L 528 120 Q 544 123 541 139 L 491 395 Q 488 409 472 406 L 275.0 371.7 L 290.5 84.8Z" fill="url(#slabFront500R)" stroke="#E1E4EA" stroke-width="1"/>
<path d="M 290.5 84.8 L 528 120 Q 540 122 541 133" stroke="#FFFFFF" stroke-width="1.5" stroke-opacity="0.95" fill="none"/>
<path d="M 318 179 L 478 202.5 L 475 218.5 L 316 195Z" fill="#DFE3EA"/>
<path d="M 315 215 L 462 237 L 459.5 250 L 313 228Z" fill="#E5E8EE"/>
<path d="M 312 249 L 435 267.5 L 432.5 280.5 L 310 262Z" fill="#E5E8EE"/>
</g>
</svg>''',
    'maintenance': '''<svg aria-hidden="true" viewBox="0 0 600 440" fill="none">
<defs>
<linearGradient id="slabFrontMaint" x1="55" y1="50" x2="495" y2="405" gradientUnits="userSpaceOnUse">
<stop offset="0%" stop-color="#FFFFFF"/>
<stop offset="60%" stop-color="#F8F9FA"/>
<stop offset="100%" stop-color="#F1F3F6"/>
</linearGradient>
<linearGradient id="slabTopMaint" x1="70" y1="42" x2="555" y2="122" gradientUnits="userSpaceOnUse">
<stop offset="0%" stop-color="#E8EAEE"/>
<stop offset="100%" stop-color="#D8DCE3"/>
</linearGradient>
<linearGradient id="slabRightMaint" x1="540" y1="112" x2="489" y2="404" gradientUnits="userSpaceOnUse">
<stop offset="0%" stop-color="#D2D6DE"/>
<stop offset="100%" stop-color="#BFC5D0"/>
</linearGradient>
<linearGradient id="slotFloorMaint" x1="190" y1="160" x2="440" y2="310" gradientUnits="userSpaceOnUse">
<stop offset="0%" stop-color="#E62923"/>
<stop offset="100%" stop-color="#CC211C"/>
</linearGradient>
<linearGradient id="panelFrontMaint" x1="185" y1="150" x2="440" y2="305" gradientUnits="userSpaceOnUse">
<stop offset="0%" stop-color="#FFFFFF"/>
<stop offset="100%" stop-color="#F2F4F7"/>
</linearGradient>
<filter id="contactShadowMaint" x="-15%" y="-15%" width="130%" height="140%">
<feGaussianBlur stdDeviation="4.5"/>
</filter>
<filter id="ambientShadowMaint" x="-20%" y="-20%" width="140%" height="160%">
<feGaussianBlur stdDeviation="16"/>
</filter>
<filter id="panelShadowMaint" x="-25%" y="-25%" width="150%" height="160%">
<feGaussianBlur stdDeviation="10"/>
</filter>
</defs>
<path d="M 40 340 L 495 408 L 538 382 L 85 318Z" fill="#1F1F1F" fill-opacity="0.08" filter="url(#ambientShadowMaint)"/>
<path d="M 28 337 L 486 405 L 502 396 L 44 328Z" fill="#1F1F1F" fill-opacity="0.16" filter="url(#contactShadowMaint)"/>
<path d="M 80 51 Q 84 42 96 44 L 542 110 Q 552 112 555 120 L 540 130 Q 536 123 526 121 L 80 55 Q 72 54 68 60Z" fill="url(#slabTopMaint)"/>
<path d="M 540 130 L 555 120 Q 559 125 557 136 L 506 390 Q 504 398 497 402 L 482 411 Q 489 406 491 398 L 542 142 Q 544 134 540 130Z" fill="url(#slabRightMaint)"/>
<path d="M 82 54 L 528 120 Q 544 123 541 139 L 491 395 Q 488 409 472 406 L 30 340 Q 15 337 18 321 L 68 67 Q 71 52 82 54Z" fill="url(#slabFrontMaint)" stroke="#E1E4EA" stroke-width="1"/>
<path d="M 19 321 L 68 67 Q 71 53 82 54 L 528 120 Q 540 122 541 133" stroke="#FFFFFF" stroke-width="1.5" stroke-opacity="0.95" fill="none"/>
<circle cx="97.8" cy="79.6" r="4.5" fill="#C4C9D2"/>
<circle cx="114.7" cy="82.2" r="4.5" fill="#C4C9D2"/>
<circle cx="131.6" cy="84.7" r="4.5" fill="#C4C9D2"/>
<path d="M 185 88 L 305 106 L 302.5 119 L 182.5 101Z" fill="#DFE3EA"/>
<path d="M 85 144 L 165 156 L 162 172 L 82 160Z" fill="#DFE3EA"/>
<path d="M 79 180 L 148 190.5 L 145.5 203.5 L 76.5 193Z" fill="#E5E8EE"/>
<path d="M 73 214 L 142 224.5 L 139.5 237.5 L 70.5 227Z" fill="#E5E8EE"/>
<polygon points="199.7,161.7 458.0,200.0 434.0,322.0 175.7,283.7" fill="url(#slotFloorMaint)"/>
<polygon points="199.7,161.7 458.0,200.0 448.0,208.0 190.0,169.7" fill="#B51B16"/>
<polygon points="448.0,208.0 458.0,200.0 434.0,322.0 424.5,320.5" fill="#C21F1A"/>
<polygon points="185,172 442,210 418,332 161,294" fill="#1F1F1F" fill-opacity="0.18" filter="url(#panelShadowMaint)"/>
<g transform="translate(-22, -26)">
<polygon points="199.7,161.7 458.0,200.0 469.0,192.5 210.7,154.2" fill="#EAECEF"/>
<polygon points="458.0,200.0 469.0,192.5 445.0,314.5 434.0,322.0" fill="#CFD4DC"/>
<polygon points="199.7,161.7 458.0,200.0 434.0,322.0 175.7,283.7" fill="url(#panelFrontMaint)" stroke="#E1E4EA" stroke-width="1"/>
<polyline points="175.7,283.7 199.7,161.7 458.0,200.0" stroke="#FFFFFF" stroke-width="1.5" fill="none"/>
<path d="M 220 192 L 335 209 L 332.5 222 L 217.5 205Z" fill="#DFE3EA"/>
<path d="M 213 224 L 395 251 L 392.5 263 L 210.5 236Z" fill="#E5E8EE"/>
<path d="M 207 254 L 365 277.5 L 362.5 289.5 L 204.5 266Z" fill="#E5E8EE"/>
</g>
</svg>''',
    'suspended': '''<svg aria-hidden="true" viewBox="0 0 600 440" fill="none">
<defs>
<linearGradient id="slabFrontSusp" x1="55" y1="50" x2="495" y2="405" gradientUnits="userSpaceOnUse">
<stop offset="0%" stop-color="#FFFFFF"/>
<stop offset="60%" stop-color="#F8F9FA"/>
<stop offset="100%" stop-color="#F1F3F6"/>
</linearGradient>
<linearGradient id="slabTopSusp" x1="70" y1="42" x2="555" y2="122" gradientUnits="userSpaceOnUse">
<stop offset="0%" stop-color="#E8EAEE"/>
<stop offset="100%" stop-color="#D8DCE3"/>
</linearGradient>
<linearGradient id="slabRightSusp" x1="540" y1="112" x2="489" y2="404" gradientUnits="userSpaceOnUse">
<stop offset="0%" stop-color="#D2D6DE"/>
<stop offset="100%" stop-color="#BFC5D0"/>
</linearGradient>
<linearGradient id="bandFrontSusp" x1="250" y1="80" x2="310" y2="375" gradientUnits="userSpaceOnUse">
<stop offset="0%" stop-color="#EC332D"/>
<stop offset="100%" stop-color="#DC231D"/>
</linearGradient>
<linearGradient id="bandTopSusp" x1="262" y1="70" x2="362" y2="93" gradientUnits="userSpaceOnUse">
<stop offset="0%" stop-color="#F04742"/>
<stop offset="100%" stop-color="#E62923"/>
</linearGradient>
<filter id="contactShadowSusp" x="-15%" y="-15%" width="130%" height="140%">
<feGaussianBlur stdDeviation="4.5"/>
</filter>
<filter id="ambientShadowSusp" x="-20%" y="-20%" width="140%" height="160%">
<feGaussianBlur stdDeviation="16"/>
</filter>
</defs>
<path d="M 40 340 L 495 408 L 538 382 L 85 318Z" fill="#1F1F1F" fill-opacity="0.08" filter="url(#ambientShadowSusp)"/>
<path d="M 28 337 L 486 405 L 502 396 L 44 328Z" fill="#1F1F1F" fill-opacity="0.16" filter="url(#contactShadowSusp)"/>
<path d="M 80 51 Q 84 42 96 44 L 542 110 Q 552 112 555 120 L 540 130 Q 536 123 526 121 L 80 55 Q 72 54 68 60Z" fill="url(#slabTopSusp)"/>
<path d="M 540 130 L 555 120 Q 559 125 557 136 L 506 390 Q 504 398 497 402 L 482 411 Q 489 406 491 398 L 542 142 Q 544 134 540 130Z" fill="url(#slabRightSusp)"/>
<path d="M 82 54 L 528 120 Q 544 123 541 139 L 491 395 Q 488 409 472 406 L 30 340 Q 15 337 18 321 L 68 67 Q 71 52 82 54Z" fill="url(#slabFrontSusp)" stroke="#E1E4EA" stroke-width="1"/>
<path d="M 19 321 L 68 67 Q 71 53 82 54 L 528 120 Q 540 122 541 133" stroke="#FFFFFF" stroke-width="1.5" stroke-opacity="0.95" fill="none"/>
<circle cx="97.8" cy="79.6" r="4.5" fill="#C4C9D2"/>
<circle cx="114.7" cy="82.2" r="4.5" fill="#C4C9D2"/>
<circle cx="131.6" cy="84.7" r="4.5" fill="#C4C9D2"/>
<path d="M 85 144 L 478 202.5 L 475 218.5 L 82 160Z" fill="#DFE3EA"/>
<path d="M 79 180 L 462 237 L 459.5 250 L 76.5 193Z" fill="#E5E8EE"/>
<path d="M 73 214 L 435 267.5 L 432.5 280.5 L 70.5 227Z" fill="#E5E8EE"/>
<polygon points="260.0,82.0 349.5,95.0 298.5,376.5 209.0,363.5" fill="#1F1F1F" fill-opacity="0.09"/>
<polygon points="211.5,362.3 296.1,374.9 295.3,378.6 210.7,366.0" fill="#B51B16"/>
<polygon points="262.7,80.7 347.3,93.3 362.6,83.1 278.0,70.5" fill="url(#bandTopSusp)"/>
<polygon points="262.7,80.7 347.3,93.3 296.1,374.9 211.5,362.3" fill="url(#bandFrontSusp)"/>
<line x1="262.7" y1="80.7" x2="347.3" y2="93.3" stroke="#F58682" stroke-width="1" stroke-opacity="0.65"/>
</svg>''',
    'new': '''<svg aria-hidden="true" viewBox="0 0 600 440" fill="none">
<defs>
<linearGradient id="slabFrontNew" x1="55" y1="50" x2="495" y2="405" gradientUnits="userSpaceOnUse">
<stop offset="0%" stop-color="#FFFFFF"/>
<stop offset="60%" stop-color="#F8F9FA"/>
<stop offset="100%" stop-color="#F1F3F6"/>
</linearGradient>
<linearGradient id="slabTopNew" x1="70" y1="42" x2="555" y2="122" gradientUnits="userSpaceOnUse">
<stop offset="0%" stop-color="#E8EAEE"/>
<stop offset="100%" stop-color="#D8DCE3"/>
</linearGradient>
<linearGradient id="slabRightNew" x1="540" y1="112" x2="489" y2="404" gradientUnits="userSpaceOnUse">
<stop offset="0%" stop-color="#D2D6DE"/>
<stop offset="100%" stop-color="#BFC5D0"/>
</linearGradient>
<linearGradient id="greenBlockFront" x1="94" y1="160" x2="205" y2="285" gradientUnits="userSpaceOnUse">
<stop offset="0%" stop-color="#15B058"/>
<stop offset="100%" stop-color="#12A150"/>
</linearGradient>
<filter id="contactShadowNew" x="-15%" y="-15%" width="130%" height="140%">
<feGaussianBlur stdDeviation="4.5"/>
</filter>
<filter id="ambientShadowNew" x="-20%" y="-20%" width="140%" height="160%">
<feGaussianBlur stdDeviation="16"/>
</filter>
<filter id="blockShadowNew" x="-20%" y="-20%" width="140%" height="150%">
<feGaussianBlur stdDeviation="3.5"/>
</filter>
</defs>
<path d="M 40 340 L 495 408 L 538 382 L 85 318Z" fill="#1F1F1F" fill-opacity="0.08" filter="url(#ambientShadowNew)"/>
<path d="M 28 337 L 486 405 L 502 396 L 44 328Z" fill="#1F1F1F" fill-opacity="0.16" filter="url(#contactShadowNew)"/>
<path d="M 80 51 Q 84 42 96 44 L 542 110 Q 552 112 555 120 L 540 130 Q 536 123 526 121 L 80 55 Q 72 54 68 60Z" fill="url(#slabTopNew)"/>
<path d="M 540 130 L 555 120 Q 559 125 557 136 L 506 390 Q 504 398 497 402 L 482 411 Q 489 406 491 398 L 542 142 Q 544 134 540 130Z" fill="url(#slabRightNew)"/>
<path d="M 82 54 L 528 120 Q 544 123 541 139 L 491 395 Q 488 409 472 406 L 30 340 Q 15 337 18 321 L 68 67 Q 71 52 82 54Z" fill="url(#slabFrontNew)" stroke="#E1E4EA" stroke-width="1"/>
<path d="M 19 321 L 68 67 Q 71 53 82 54 L 528 120 Q 540 122 541 133" stroke="#FFFFFF" stroke-width="1.5" stroke-opacity="0.95" fill="none"/>
<circle cx="97.8" cy="79.6" r="4.5" fill="#C4C9D2"/>
<circle cx="114.7" cy="82.2" r="4.5" fill="#C4C9D2"/>
<circle cx="131.6" cy="84.7" r="4.5" fill="#C4C9D2"/>
<polygon points="92,163 219,182 199,289 72,270" fill="#1F1F1F" fill-opacity="0.11" filter="url(#blockShadowNew)"/>
<polygon points="93.9,159.5 220.8,178.4 224.4,176.0 97.5,157.1" fill="#26C269"/>
<polygon points="220.8,178.4 224.4,176.0 205.2,281.6 201.6,284.0" fill="#0D823F"/>
<polygon points="93.9,159.5 220.8,178.4 201.6,284.0 74.7,265.1" fill="url(#greenBlockFront)"/>
<polygon points="237.7,180.9 364.6,199.8 345.4,305.4 218.5,286.5" fill="#F0F2F5" stroke="#D8DCE3" stroke-width="1.2"/>
<polygon points="381.5,202.3 485.0,217.7 465.8,323.3 362.3,307.9" fill="#F0F2F5" stroke="#D8DCE3" stroke-width="1.2"/>
</svg>''',
}


if __name__ == '__main__':
    if sys.argv[1:] == ['install']:
        install()
    else:
        sys.exit('usage: site_pages.py install')
