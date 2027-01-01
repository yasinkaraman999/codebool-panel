"""Attack detectors of the server firewall (docs/firewall.md).

Shared by the panel (settings) and the root job ``cloudpanel-guard`` (which
feeds it access-log lines). Pure Python, no I/O. The detectors and the penalty
steps come from CodeboolSecure; the differences are written next to each one.
"""
from __future__ import annotations

import re
from collections import Counter, OrderedDict, defaultdict, deque
from fnmatch import fnmatchcase
from urllib.parse import unquote

MODES = ('off', 'observe', 'block')
# Minutes: first offence, second, third, every further one. Seven quiet days
# after the last penalty start again.
PENALTIES = (60, 120, 720, 1440)
PENALTY_RANGE = (5, 43200)
MEMORY_DAYS = 7
WINDOW = 300                    # the longest look back of any detector, seconds
MAX_KEYS = 20000

# rule -> {field: (default, lowest, highest)}
FIELDS = {
    'honeypot': {},
    'scan404': {'paths': (5, 3, 200)},
    'sweep': {'sites': (3, 2, 50)},
    'flood': {'short': (100, 20, 5000), 'long': (400, 60, 20000)},
    'login': {'errors': (8, 3, 200), 'posts': (15, 5, 500)},
    'fakebot': {},
}
RULES = tuple(FIELDS)
# Files nobody links to: asking for one is reason enough.
HONEYPOTS = ('*/.env', '*/.env.*', '*/.git/config', '*/.git/head', '*/.aws/*', '*/.ssh/*', '*/.svn/entries', '*/id_rsa',
             '*/sftp-config.json', '*/.vscode/sftp.json', '*/wp-config.php.*', '*/wp-config.php~', '*/phpunit/*eval-stdin.php',
             '*/boaform/*', '*/cgi-bin/luci*', '*/hnap1')
MAX_HONEYPOTS = 60

LOGIN_RE = re.compile(r'\A/(?:.*/)?(?:wp-login\.php|xmlrpc\.php|administrator/index\.php|administrator/?|admin/login(?:\.php)?/?'
                      r'|login(?:\.php)?/?|signin/?|giris/?|user/login/?|(?:api/(?:.*/)?(?:login|auth|token|signin)/?))\Z')
IGNORED_RE = re.compile(r'\A/(?:favicon|robots\.txt|sitemap[^/]*\.xml|\.well-known/|apple-touch-icon|browserconfig\.xml'
                        r'|site\.webmanifest|manifest\.json|(?:app-)?ads\.txt|humans\.txt|security\.txt|llms\.txt)')
STATIC_RE = re.compile(r'\.(?:css|js|mjs|map|png|jpe?g|gif|webp|avif|svg|ico|bmp|woff2?|ttf|otf|eot|mp[34]|webm|ogg|m4a|mov|webmanifest)\Z')
SCRIPT_RE = re.compile(r'\.(?:ph(?:p\d?|tml|ar)|cgi|pl|py|aspx?|jsp|shtml)(?=[/.])')
# family -> (what the browser text says, the names its addresses must resolve to)
CRAWLERS = {
    'Google': (re.compile(r'googlebot|adsbot-google|googleother|google-inspectiontool|mediapartners-google', re.I), ('googlebot.com', 'google.com')),
    'Bing': (re.compile(r'bingbot|adidxbot|bingpreview', re.I), ('search.msn.com',)),
    'Yandex': (re.compile(r'yandex(?:bot|images|mobilebot)', re.I), ('yandex.ru', 'yandex.net', 'yandex.com')),
    'Apple': (re.compile(r'applebot', re.I), ('applebot.apple.com',)),
}


def crawler(ua):
    return next((family for family, (pattern, _names) in CRAWLERS.items() if pattern.search(ua or '')), None)


def crawler_name(family, name):
    name = str(name).rstrip('.').lower()
    return any(name.endswith('.' + suffix) for suffix in CRAWLERS[family][1])


def normal_path(url):
    path = unquote(str(url or '').split('?', 1)[0].split('#', 1)[0])
    path = re.sub(r'/{2,}', '/', path.replace('\\', '/')).lower()
    return re.sub(r'[\x00-\x1f\x7f]', '', path if path.startswith('/') else '/' + path)[:512]


def is_static(path):
    found = STATIC_RE.search(path)
    # /index.php/a.css is a script wearing a picture's name.
    return bool(found) and not SCRIPT_RE.search(path[:found.start()] + '.')


def defaults():
    out = {rule: {'on': True, **{name: spec[0] for name, spec in fields.items()}} for rule, fields in FIELDS.items()}
    out['honeypot']['list'] = list(HONEYPOTS)
    out['penalty'] = {'steps': list(PENALTIES)}
    return out


def changes(rules):
    """Only what differs, so a better default later reaches everybody."""
    base = defaults()
    return {rule: diff for rule, values in rules.items()
            if (diff := {name: value for name, value in values.items() if value != base[rule][name]})}


def clean_pattern(text):
    """One decoy path, or ValueError with the reason."""
    text = str(text).strip().lower()
    if not text:
        return ''
    if len(text) > 100 or not re.match(r'\A[/*][^\s?"\'\\]*\Z', text):
        raise ValueError('Tuzak adres / ya da * ile başlamalı; boşluk ve soru işareti içeremez: ' + text[:60])
    if len(re.sub(r'[*/]', '', text)) < 4 or any(fnmatchcase(path, text) for path in (
            '/', '/index.php', '/index.html', '/wp-login.php', '/robots.txt', '/favicon.ico', '/login', '/admin', '/assets/app.css')):
        raise ValueError('Bu tuzak gerçek ziyaretçileri de yakalar: ' + text[:60])
    return text


def clean_rules(value):
    """Stored or posted settings over the defaults; ValueError when wrong."""
    out = defaults()
    if not isinstance(value, dict) or set(value) - set(FIELDS) - {'penalty'}:
        raise ValueError('Dedektör ayarı geçersiz')
    for rule, given in value.items():
        if rule == 'penalty':
            steps, (low, high) = given.get('steps') if isinstance(given, dict) else None, PENALTY_RANGE
            if (not isinstance(steps, list) or set(given) != {'steps'} or len(steps) != len(PENALTIES)
                    or any(type(step) is not int or not low <= step <= high for step in steps)):
                raise ValueError('Engel süreleri geçersiz')
            out[rule]['steps'] = steps
            continue
        if not isinstance(given, dict) or set(given) - set(FIELDS[rule]) - {'on'} - ({'list'} if rule == 'honeypot' else set()):
            raise ValueError('Dedektör ayarı geçersiz')
        if 'on' in given:
            if not isinstance(given['on'], bool):
                raise ValueError('Dedektör ayarı geçersiz')
            out[rule]['on'] = given['on']
        for name, (_default, low, high) in FIELDS[rule].items():
            if name in given:
                if isinstance(given[name], bool) or not isinstance(given[name], int) or not low <= given[name] <= high:
                    raise ValueError('Eşik %d ile %d arasında olmalı' % (low, high))
                out[rule][name] = given[name]
        if 'list' in given:
            if not isinstance(given['list'], list) or len(given['list']) > MAX_HONEYPOTS:
                raise ValueError('En çok %d tuzak adres yazılabilir' % MAX_HONEYPOTS)
            out[rule]['list'] = list(dict.fromkeys(filter(None, map(clean_pattern, given['list']))))
    if out['flood']['long'] < out['flood']['short']:
        raise ValueError('60 saniyelik eşik, 10 saniyelikten küçük olamaz')
    return out


def penalty(level, steps=PENALTIES):
    """Seconds."""
    return steps[max(1, min(level, len(steps))) - 1] * 60


class Hits:
    """What each key did lately: a bounded queue of (time, value)."""

    def __init__(self):
        self.keys = OrderedDict()

    def add(self, key, at, value, seconds, limit):
        queue = self.keys.get(key)
        if queue is None:
            while len(self.keys) >= MAX_KEYS:
                self.keys.popitem(last=False)
            queue = self.keys[key] = deque(maxlen=limit)
        else:
            self.keys.move_to_end(key)
        queue.append((at, value))
        while queue and queue[0][0] <= at - seconds:
            queue.popleft()
        return queue


class Engine:
    """Feed requests in time order; ``new`` ones may produce a finding.

    A request is a dict: at (seconds), ip, site, method, path, status, ua.
    ``crawlers`` maps an address that calls itself a crawler to True (proven),
    False (proven wrong) or None (not known; it is left alone).
    """

    def __init__(self, rules, crawlers=None):
        self.rules, self.crawlers = rules, crawlers or {}
        self.hits = {name: Hits() for name in ('scan404', 'sweep', 'short', 'long', 'errors', 'posts')}

    def feed(self, event, new=True, off=()):
        """Findings [(rule, detail)] of this request; ``off``: rules the site switched off."""
        rules, at, ip, status = self.rules, event['at'], event['ip'], event['status']
        path, family = normal_path(event['path']), crawler(event['ua'])
        proven = self.crawlers.get(ip) if family else False
        if proven or (family and proven is None):
            return []
        out = []

        def active(rule):
            return rules[rule]['on'] and rule not in off

        if family and active('fakebot'):
            out.append(('fakebot', {'claims': family, 'count': 1, 'paths': [path]}))
        if active('honeypot') and any(fnmatchcase(path, pattern) for pattern in rules['honeypot']['list']):
            out.append(('honeypot', {'count': 1, 'paths': [path]}))
        if active('scan404') and status in (404, 410) and not IGNORED_RE.match(path) and not is_static(path):
            queue = self.hits['scan404'].add(ip, at, path, 60, 400)
            paths = list(dict.fromkeys(value for _at, value in queue))
            if len(paths) >= rules['scan404']['paths']:
                out.append(('scan404', {'count': len(paths), 'paths': paths[-6:]}))
        # Only refused requests count here: a visitor, a monitor or a search
        # engine opening several working sites is not an attack.
        if active('sweep') and status in (400, 401, 403, 404, 405, 410, 444) and not IGNORED_RE.match(path) and not is_static(path):
            queue = self.hits['sweep'].add(ip, at, (event['site'], path), 10, 200)
            sites = list(dict.fromkeys(value[0] for _at, value in queue))
            if len(sites) >= rules['sweep']['sites']:
                out.append(('sweep', {'count': len(sites), 'sites': sites[-6:], 'paths': list(dict.fromkeys(v[1] for _at, v in queue))[-6:]}))
        if active('flood') and status not in (206, 304) and not is_static(path):
            for name, seconds in (('short', 10), ('long', 60)):
                limit = rules['flood'][name]
                queue = self.hits[name].add(ip, at, None, seconds, limit)
                if len(queue) >= limit:
                    out.append(('flood', {'count': limit, 'seconds': seconds, 'paths': [path]}))
                    break
        # A wrong password is 200 on WordPress and 302 on Laravel, so every try
        # at a login page counts. An API says 401, and its other calls are
        # programs renewing their session, so only refusals count there.
        if active('login') and LOGIN_RE.match(path) and event['method'] == 'POST' and 'jetpack' not in event['ua'].lower():
            key = (ip, event['site'])
            posts = () if '/api/' in path else self.hits['posts'].add(key, at, None, WINDOW, 500)
            errors = self.hits['errors'].add(key, at, None, WINDOW, 200) if status in (401, 403, 422, 429) else ()
            if len(posts) >= rules['login']['posts'] or len(errors) >= rules['login']['errors']:
                out.append(('login', {'count': max(len(posts), len(errors)), 'paths': [path]}))
        return out if new else []


# -- countries and ready lists ----------------------------------------------

LISTS = ('spamhaus', 'cins', 'blocklist_de', 'tor')         # their addresses are in ops/cloudpanel-firewall
COUNTRY_CODES = (
    'ADAEAFAGAIALAMAOAQARASATAUAWAXAZBABBBDBEBFBGBHBIBJBLBMBNBOBQBRBSBTBVBWBYBZCACCCDCFCGCHCICKCLCMCNCOCRCUCVCWCXCY'
    'CZDEDJDKDMDODZECEEEGEHERESETFIFJFKFMFOFRGAGBGDGEGFGGGHGIGLGMGNGPGQGRGSGTGUGWGYHKHMHNHRHTHUIDIEILIMINIOIQIRISIT'
    'JEJMJOJPKEKGKHKIKMKNKPKRKWKYKZLALBLCLILKLRLSLTLULVLYMAMCMDMEMFMGMHMKMLMMMNMOMPMQMRMSMTMUMVMWMXMYMZNANCNENFNGNI'
    'NLNONPNRNUNZOMPAPEPFPGPHPKPLPMPNPRPSPTPWPYQARERORSRURWSASBSCSDSESGSHSISJSKSLSMSNSOSRSSSTSVSXSYSZTCTDTFTGTHTJTK'
    'TLTMTNTOTRTTTVTWTZUAUGUMUSUYUZVAVCVEVGVIVNVUWFWSYEYTZAZMZW')
COUNTRIES = frozenset(COUNTRY_CODES[at:at + 2] for at in range(0, len(COUNTRY_CODES), 2))
COUNTRY_MODES = ('off', 'deny', 'allow')


def clean_countries(value):
    """Stored or posted country rule; ValueError when wrong."""
    value = value or {}
    mode, codes = value.get('mode', 'off'), sorted(set(value.get('list') or ()))
    if mode not in COUNTRY_MODES or set(codes) - COUNTRIES:
        raise ValueError('Ülke ayarı geçersiz')
    out = {'mode': mode, 'list': codes, 'web': bool(value.get('web', True)), 'ports': bool(value.get('ports', False))}
    if mode != 'off' and not codes:
        raise ValueError('En az bir ülke seçin')
    if mode != 'off' and not (out['web'] or out['ports']):
        raise ValueError('Kuralın nerede geçerli olacağını seçin')
    return out


def country_refused(rule, code):
    """Would the rule turn this country away?"""
    return rule['mode'] == 'deny' and code in rule['list'] or rule['mode'] == 'allow' and code not in rule['list']


# -- outgoing connections ---------------------------------------------------

OUT_RULES = ('listed', 'scan', 'flood', 'odd', 'mail', 'inner')
OUT_WINDOW = 300                # seconds looked at together
WEB_PORTS = {53, 80, 123, 443, 853}
# Coin mining pools and the chat networks that botnets are steered through.
ODD_PORTS = {3333, 4444, 5555, 7777, 9999, 14433, 14444, 45560, 45700, 6660, 6661, 6662, 6663, 6664, 6665, 6666, 6667, 6668, 6669, 6697}
SCAN_ADDRESSES = 30             # different addresses on one port that is not the web
FLOOD_TRIES = 20000             # to one address
FLOOD_BYTES = 2 << 30


def outbound_findings(rows):
    """[(owner, rule, target, detail)] for the connections of the last OUT_WINDOW
    seconds; at most three targets per owner and rule.

    ``rows``: dicts with owner, address, port, proto, tries, refused, bytes,
    ``inner`` (this server or a private network) and ``listed`` (list name or '').
    """
    owners = defaultdict(list)
    for row in rows:
        owners[row['owner']].append(row)
    out = []
    for owner, mine in sorted(owners.items()):
        ports, tries, sizes = defaultdict(set), Counter(), Counter()
        inner, mail, listed, odd = Counter(), Counter(), Counter(), Counter()
        for row in mine:
            address, port, count = row['address'], row['port'], row['tries']
            if row['inner']:
                inner[address, port] += row['refused']
                continue
            if port == 25 and row['refused']:
                mail[address] += row['refused']
                continue
            tries[address] += count
            sizes[address] += row['bytes']
            if not count:                   # an older connection that is still open
                continue
            if port not in WEB_PORTS:
                ports[port].add(address)
            if row['listed']:
                listed[address, port, row['listed']] += count
            if row['proto'] == 'tcp' and port in ODD_PORTS:
                odd[address, port] += count

        def add(rule, target, **detail):
            out.append((owner, rule, target, detail))  # noqa: B023 - used at once

        for (address, port, name), count in listed.most_common(3):
            add('listed', address, address=address, port=port, list=name, count=count)
        for port, places in sorted(ports.items(), key=lambda item: -len(item[1]))[:3]:
            if len(places) >= SCAN_ADDRESSES:
                add('scan', str(port), port=port, count=len(places))
        busy = [address for address in sizes if sizes[address] >= FLOOD_BYTES or tries[address] >= FLOOD_TRIES]
        for address in sorted(busy, key=lambda address: (-sizes[address], -tries[address]))[:3]:
            add('flood', address, address=address, count=tries[address], bytes=sizes[address])
        for (address, port), count in odd.most_common(3):
            add('odd', '%s:%d' % (address, port), address=address, port=port, count=count)
        if sum(mail.values()) >= 3:
            add('mail', '25', address=mail.most_common(1)[0][0], count=sum(mail.values()))
        if sum(inner.values()) >= 3:
            for (address, port), count in inner.most_common(3):
                if count:
                    add('inner', '%s:%d' % (address, port), address=address, port=port, count=count)
    return out
