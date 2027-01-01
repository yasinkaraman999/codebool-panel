"""URL rewrite rules a customer may write, in nginx syntax (stdlib only).

nginx runs as root on this host, so the text is never copied into a vhost: it
is parsed, every directive is checked against a short allow list, and the vhost
gets a freshly rendered copy of what was checked. Shared by the API
(web_rules_api.py: error messages, .htaccess conversion) and the root helper
(ops/cloudpanel-web-rules: the check that counts).

What keeps a rule inside its own site:

* no directive that names a file, a backend or another config (root, alias,
  proxy_pass, fastcgi_*, include, ...);
* ``..`` is refused everywhere outside a regular expression, and the vhost's
  dotfile guard (``location ~ /\\.``) stands before these rules, so a path put
  together from captures is refused too. ``location ^~``, named locations and
  ``break`` inside a location would step around that guard: not accepted;
* every rewrite carries a flag, so a rewritten path always goes back through
  the location search before anything is opened (the helper also adds a parent
  folder check to every ``location ^~`` of the vhost, which skips that guard);
* file tests and try_files only take the request's own path.
"""
from __future__ import annotations

import re
from urllib.parse import quote, unquote, urlsplit

MAX_BYTES = 16384
MAX_DIRECTIVES = 300
FLAGS = ('last', 'break', 'redirect', 'permanent')
REDIRECT_CODES = ('301', '302', '303', '307', '308')
ALLOWED = 'rewrite, return, if, set, break, location, try_files, deny all, add_header, expires'
VAR = re.compile(r'\$(?:\{(\w+)\}|(\w+))')
# Behind the front server nginx speaks plain HTTP to itself on :8080; these
# would describe that hop instead of the visitor's request.
FRONT = {'scheme': 'katman_scheme', 'https': 'katman_https', 'server_port': 'katman_port'}
PRELUDE = ('set $katman_scheme "https";', 'set $katman_https "on";', 'set $katman_port "443";')
NOT_HERE = {
    'fastcgi_pass': 'PHP\'yi panel çalıştırır; bu satırı silin',
    'proxy_pass': 'başka bir adrese aktarma bu alanda yapılamaz',
    'root': 'klasörü “Çalışma dizini” bölümünden seçin',
    'alias': 'klasörü “Çalışma dizini” bölümünden seçin',
    'error_page': '“Özel hata sayfaları” bölümünü kullanın',
    'auth_basic': '“Parola korumalı dizinler” bölümünü kullanın',
    'allow': '“IP adresi engelleme” bölümünü kullanın',
    'server': 'yalnız kuralları yapıştırın, server { } bloğunu değil',
}


class RewriteError(ValueError):
    def __init__(self, line, message):
        super().__init__('%d. satır: %s' % (line, message) if line else message)
        self.line = line


# -- reading ----------------------------------------------------------------

def tokenize(text):
    """[(kind, value, line)], kind: word | { | } | ;  -- nginx's own quoting."""
    out, i, line, size = [], 0, 1, len(text)
    escapes = {'"': '"', "'": "'", '\\': '\\', 't': '\t', 'r': '\r', 'n': '\n'}
    while i < size:
        c = text[i]
        if c == '\n':
            line += 1
        if c in ' \t\r\n':
            i += 1
        elif c == '#':
            while i < size and text[i] != '\n':
                i += 1
        elif c in '{};':
            out.append((c, c, line))
            i += 1
        else:
            quote = c if c in '"\'' else None
            start, value = line, []
            i += 1 if quote else 0
            while True:
                if i >= size:
                    if quote:
                        raise RewriteError(start, 'tırnak kapanmamış')
                    break
                c = text[i]
                if c == '\\' and i + 1 < size:
                    after = text[i + 1]
                    value.append(escapes.get(after, '\\' + after))
                    line += after == '\n'
                    i += 2
                    continue
                if quote:
                    if c == quote:
                        i += 1
                        break
                elif c in ' \t\r\n;' or (c == '{' and (not value or value[-1] != '$')):
                    break
                line += c == '\n'
                value.append(c)
                i += 1
            word = ''.join(value)
            if re.search(r'[\x00-\x1f\x7f]', word):
                raise RewriteError(start, 'görünmeyen karakter ya da satır sonu var')
            out.append(('word', word, start))
    return out


def tree(text):
    """[{'name', 'args', 'line', 'body': [...] | None}]"""
    if len(text.encode('utf-8')) > MAX_BYTES:
        raise RewriteError(0, 'Kurallar en çok 16 KB olabilir')
    root = []
    stack, words, first, count = [(root, 0)], [], 0, 0
    for kind, value, line in tokenize(text):
        if kind == 'word':
            first = first if words else line
            words.append(value)
            continue
        if kind == '}':
            if words:
                raise RewriteError(first, 'satır sonunda ; eksik')
            if len(stack) == 1:
                raise RewriteError(line, 'fazladan } var')
            stack.pop()
            continue
        if not words:
            raise RewriteError(line, 'beklenmeyen %s' % value)
        count += 1
        if count > MAX_DIRECTIVES:
            raise RewriteError(line, 'en çok %d kural yazılabilir' % MAX_DIRECTIVES)
        node = {'name': words[0], 'args': words[1:], 'line': first, 'body': [] if kind == '{' else None}
        stack[-1][0].append(node)
        if kind == '{':
            stack.append((node['body'], first))
        words = []
    if words:
        raise RewriteError(first, 'satır sonunda ; eksik')
    if len(stack) > 1:
        raise RewriteError(stack[-1][1], '{ kapanmamış')
    return root


# -- checking and writing ---------------------------------------------------

def quoted(value):
    return '"' + value.replace('\\', '\\\\').replace('"', '\\"') + '"'


def words(line, value):
    """A value that nginx expands: own variables only, no parent folders."""
    if '..' in value:
        raise RewriteError(line, '“..” kullanılamaz')

    def swap(match):
        name = match[1] or match[2]
        if name.lower().startswith('katman'):
            raise RewriteError(line, '$%s kullanılamaz' % name)
        return '${%s}' % FRONT[name] if name in FRONT else match[0]
    return VAR.sub(swap, value)


def regex(line, value):
    if len(value) > 1000:
        raise RewriteError(line, 'desen çok uzun')
    if re.search(r"\(\?P?[<'](?![=!])", value):
        raise RewriteError(line, 'adlandırılmış grup kullanılamaz; $1, $2 kullanın')
    if re.search(r'\([^()]*[+*]\)[+*{]', value):
        raise RewriteError(line, 'iç içe tekrar içeren desen sunucuyu yavaşlatır: %s' % value[:80])
    return value


def target(line, value, redirect):
    """Where a rewrite goes; a redirect to a path gets the visitor's address."""
    value = words(line, value)
    if not re.match(r'/|https?://|\$', value):
        raise RewriteError(line, 'hedef / ya da https:// ile başlamalı: %s' % value[:80])
    return 'https://$host' + value if redirect and value.startswith('/') else value


def condition(node):
    args, line = list(node['args']), node['line']
    if not args or not args[0].startswith('(') or not args[-1].endswith(')'):
        raise RewriteError(line, 'if koşulu parantez içinde olmalı')
    args[0] = args[0][1:]
    args[-1] = args[-1][:-1]
    args = [a for i, a in enumerate(args) if a or 0 < i < len(args) - 1]
    if len(args) == 2 and re.fullmatch(r'!?-[fdex]', args[0]):
        if not re.fullmatch(r'(?:\$request_filename|\$document_root(?:\$uri)?)[\w./-]*', args[1]) or '..' in args[1]:
            raise RewriteError(line, 'dosya denetimi yalnız $request_filename ya da $document_root ile yapılabilir')
        return '%s %s' % (args[0], args[1])
    if not args or not VAR.fullmatch(args[0]):
        raise RewriteError(line, 'if koşulu bir değişkenle başlamalı')
    name = words(line, args[0])
    if len(args) == 1:
        return name
    if len(args) == 3 and args[1] in ('=', '!='):
        return '%s %s %s' % (name, args[1], quoted(words(line, args[2])))
    if len(args) == 3 and args[1] in ('~', '~*', '!~', '!~*'):
        return '%s %s %s' % (name, args[1], quoted(regex(line, args[2])))
    raise RewriteError(line, 'if koşulu anlaşılamadı')


def simple(node, place):
    """One directive without a body; place: server | if | location | location-if."""
    name, args, line = node['name'], node['args'], node['line']
    inside = place.startswith('location')
    if name == 'rewrite':
        if len(args) not in (2, 3):
            raise RewriteError(line, 'rewrite desen hedef bayrak biçiminde olmalı')
        flag = args[2] if len(args) == 3 else 'redirect' if re.match(r'https?://', args[1]) else None
        if flag not in FLAGS:
            raise RewriteError(line, 'rewrite sonuna last, redirect ya da permanent yazın')
        if flag == 'break' and inside:
            raise RewriteError(line, 'location içinde break yerine last kullanın')
        away = flag in ('redirect', 'permanent') or bool(re.match(r'https?://', args[1]))
        return 'rewrite %s %s %s;' % (quoted(regex(line, args[0])), quoted(target(line, args[1], away)), flag)
    if name == 'return':
        if not args or not re.fullmatch(r'[1-5]\d\d', args[0]) or len(args) > 2:
            raise RewriteError(line, 'return kod [adres] biçiminde olmalı')
        if len(args) == 1:
            return 'return %s;' % args[0]
        away = args[0] in REDIRECT_CODES
        return 'return %s %s;' % (args[0], quoted(target(line, args[1], True) if away else words(line, args[1])))
    if name == 'set':
        if len(args) != 2 or not re.fullmatch(r'\$[A-Za-z_]\w{0,40}', args[0]) or args[0] == '$fastcgi_https':
            raise RewriteError(line, 'set $ad değer biçiminde olmalı')
        return 'set %s %s;' % (words(line, args[0]), quoted(words(line, args[1])))
    if name == 'break' and not args:
        if inside:
            raise RewriteError(line, 'break location içinde kullanılamaz; rewrite sonuna last yazmanız yeterli')
        return 'break;'
    if name == 'deny' and args == ['all'] and place == 'location':
        return 'deny all;'
    if name == 'try_files' and place == 'location':
        if len(args) < 2:
            raise RewriteError(line, 'try_files en az iki değer ister')
        for value in args[:-1]:
            if not re.fullmatch(r'/?[\w./-]*(?:\$uri)?[\w./-]*', value) or '..' in value:
                raise RewriteError(line, 'try_files yalnız $uri ve düz yol alır: %s' % value[:80])
        last = args[-1]
        if not re.fullmatch(r'=[1-5]\d\d', last) and not last.startswith('/'):
            raise RewriteError(line, 'try_files sonu /index.php gibi bir yol ya da =404 olmalı')
        return 'try_files %s;' % ' '.join(quoted(words(line, value)) for value in args)
    if name == 'add_header' and place in ('server', 'location'):
        if len(args) not in (2, 3) or not re.fullmatch(r'[A-Za-z0-9-]{1,64}', args[0]) or args[2:] not in ([], ['always']):
            raise RewriteError(line, 'add_header Ad "değer" [always] biçiminde olmalı')
        return 'add_header %s %s%s;' % (args[0], quoted(words(line, args[1])), ' always' if args[2:] else '')
    if name == 'expires' and place in ('server', 'location'):
        if len(args) != 1 or not re.fullmatch(r'off|max|epoch|-?\d{1,6}[smhdwMy]?', args[0]):
            raise RewriteError(line, 'expires 30d, max ya da off olmalı')
        return 'expires %s;' % args[0]
    if name == 'try_files':
        raise RewriteError(line, 'try_files bir location { } içinde olmalı')
    if name == 'deny':
        raise RewriteError(line, 'burada yalnız location içinde “deny all” yazılabilir; IP için “IP adresi engelleme” bölümünü kullanın')
    raise RewriteError(line, '“%s” kullanılamaz: %s' % (
        name[:40], NOT_HERE.get(name, 'kullanılabilenler ' + ALLOWED)))


def block_if(node, place):
    out = ['if (%s) {' % condition(node)]
    for child in node['body']:
        if child['body'] is not None:
            raise RewriteError(child['line'], 'if içinde başka blok açılamaz')
        out.append('  ' + simple(child, place))
    return out + ['}']


def location(node, proxy=False):
    """(lines, closes): closes = it always ends the request (deny all, return)."""
    args, line = node['args'], node['line']
    if len(args) == 1 and args[0][:1] in ('=', '~'):
        match = re.match(r'(=|~\*|~)(.+)', args[0])
        args = [match[1], match[2]] if match else args
    kind, path = (args if len(args) == 2 else ['', args[0]] if len(args) == 1 else [None, ''])
    if kind == '^~':
        raise RewriteError(line, 'location ^~ kullanılamaz; ^~ işaretini silin')
    if kind not in ('', '=', '~', '~*') or (path.startswith('@')):
        raise RewriteError(line, 'location /yol { } ya da location ~ desen { } biçiminde olmalı')
    if kind in ('', '='):
        if not path.startswith('/') or '..' in path or '$' in path:
            raise RewriteError(line, 'location yolu / ile başlamalı')
        if proxy and not kind and path.rstrip('/') in ('', '/.well-known'):
            raise RewriteError(line, 'bu site kendi uygulamasında çalışıyor; location %s kullanılamaz' % path)
    else:
        regex(line, path)
    closes = any(c['name'] == 'return' or (c['name'], c['args']) == ('deny', ['all']) for c in node['body'])
    if kind == '=' and re.search(r'\.ph', path, re.I) and not closes:
        raise RewriteError(line, 'PHP dosyası için location = yalnız return ya da deny all içerebilir')
    if closes and not kind and path != '/':
        # A closed folder is closed for its .php files too; a plain prefix
        # would lose to the PHP location. Safe here: it never serves a file.
        kind = '^~'
    out = ['location %s%s {' % (kind + ' ' if kind else '', quoted(path))]
    for child in node['body']:
        if child['name'] == 'if' and child['body'] is not None:
            out += ['  ' + row for row in block_if(child, 'location-if')]
        elif child['body'] is not None:
            raise RewriteError(child['line'], 'location içinde yalnız if bloğu açılabilir')
        else:
            out.append('  ' + simple(child, 'location'))
    return out + ['}'], closes


def compile_rules(text, proxy=False):
    """(before, after): vhost lines for before and after the PHP location.

    A regex location that serves files must come after PHP's, or a .php address
    matching it would be sent as source. One that only refuses comes first, so
    a ``deny all`` also holds for .php files. proxy: a Node/Python/.NET site,
    whose vhost already has its own ``location /``.
    """
    before, after = [], []
    for node in tree(text or ''):
        if node['body'] is None:
            before.append(simple(node, 'server'))
        elif node['name'] == 'if':
            before += block_if(node, 'if')
        elif node['name'] == 'location':
            lines, closes = location(node, proxy)
            (before if closes else after).extend(lines)
        else:
            simple(dict(node, body=None), 'server')
            raise RewriteError(node['line'], '“%s” blok açamaz' % node['name'][:40])
    if before or after:
        before = list(PRELUDE) + before
    return before, after


# -- Apache .htaccess -------------------------------------------------------

SERVER_VARS = {'REQUEST_URI': '$uri', 'QUERY_STRING': '$args', 'HTTP_HOST': '$host', 'SERVER_NAME': '$host',
               'HTTP_USER_AGENT': '$http_user_agent', 'HTTP_REFERER': '$http_referer', 'HTTP_COOKIE': '$http_cookie',
               'REMOTE_ADDR': '$remote_addr', 'REQUEST_METHOD': '$request_method', 'HTTPS': '$https',
               'SERVER_PORT': '$server_port', 'REQUEST_FILENAME': '$request_filename', 'REQUEST_SCHEME': '$scheme',
               'HTTP_ACCEPT': '$http_accept', 'DOCUMENT_ROOT': '$document_root', 'HTTP:X-Forwarded-Proto': '$scheme'}
FILE_TESTS = {'-f': '-f', '-d': '-d', '-e': '-e', '-F': '-f', '-s': '-f'}
SKIP = re.compile(r'(?i)^(</?If(Module|Version|Define)|RewriteEngine|Options|DirectoryIndex|php_(value|flag)|AddType|'
                  r'AddDefaultCharset|AddHandler|SetHandler|ServerSignature|FileETag)\b')


def apache_words(line):
    return [a or b.replace('\\ ', ' ') for a, b in re.findall(r'"((?:[^"\\]|\\.)*)"|((?:[^\s\\]|\\.)+)', line)]


def server_vars(value):
    lost = []

    def swap(match):
        if match[1] not in SERVER_VARS:
            lost.append(match[0])
        return SERVER_VARS.get(match[1], '')
    return re.sub(r'%\{([^}]+)\}', swap, value), lost


def nginx_word(value):
    return '"' + value.replace('"', '\\"') + '"' if re.search(r'[\s;{}"\'#]', value) else value


def from_htaccess(text):
    """(nginx rules, [notes about lines that were not converted])."""
    out, notes, conds, base, number = [], [], [], '/', 0
    joined = re.sub(r'\\\r?\n', ' ', text)
    for at, raw in enumerate(joined.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith('#') or SKIP.match(line):
            continue
        parts = apache_words(line)
        name, args = parts[0].lower(), parts[1:]

        def note(why):
            notes.append('%d. satır çevrilmedi (%s): %s' % (at, why, line[:120]))
        if name == 'rewritebase' and args:
            base = '/' + args[0].strip('/') + '/' if args[0].strip('/') else '/'
        elif name == 'rewritecond' and len(args) >= 2:
            conds.append((args, at))
        elif name == 'rewriterule' and len(args) >= 2:
            number += 1
            rows, why = rule(args, [c[0] for c in conds], base, number)
            conds = []
            if why:
                note(why)
            else:
                out += rows
        elif name in ('redirect', 'redirectpermanent', 'redirect301', 'redirectmatch'):
            codes = {'permanent': '301', 'temp': '302', 'seeother': '303', 'gone': '410'}
            code = '301' if name == 'redirectpermanent' else '302'
            if args and (args[0].isdigit() or args[0] in codes):
                code = codes.get(args[0], args[0])
                args = args[1:]
            if code == '410' and args:
                out.append('location %s { return 410; }' % nginx_word(args[0]))
            elif len(args) != 2 or code not in REDIRECT_CODES:
                note('biçim')
            else:
                match = args[0] if name == 'redirectmatch' else '^' + re.escape(args[0]) + '(.*)$'
                goal = args[1] if name == 'redirectmatch' else args[1] + '$1'
                out.append('rewrite %s %s %s;' % (nginx_word(match), nginx_word(goal),
                                                  'permanent' if code in ('301', '308') else 'redirect'))
        elif name == 'errordocument':
            note('Özel hata sayfaları bölümünü kullanın')
        else:
            note('karşılığı yok')
    if conds:
        notes.append('Sonunda RewriteRule olmayan RewriteCond satırları atlandı')
    return '\n'.join(out) + ('\n' if out else ''), notes


def rule(args, conds, base, number):
    pattern, goal = args[0], args[1]
    flags = {}
    for item in (args[2].strip('[]').split(',') if len(args) > 2 else []):
        key, _, value = item.strip().partition('=')
        flags[key.upper()] = value
    negate = pattern.startswith('!')
    pattern = pattern[1:] if negate else pattern
    if pattern.startswith('^'):
        pattern = '^' + base + pattern[1:].lstrip('/')
    if re.fullmatch(r'\^/\??\$', pattern):
        pattern = '^/$'
    nocase = 'NC' in flags or 'NOCASE' in flags
    if '%' in re.sub(r'%\{[^}]+\}', '', goal):
        return [], '%1 gibi RewriteCond karşılıkları desteklenmez'
    goal, lost = server_vars(goal)
    if lost:
        return [], 'bilinmeyen değişken ' + lost[0]
    # Groups joined with AND; conditions inside a group with OR.
    groups, joined = [], False
    for cond in conds:
        test, lost = server_vars(cond[0])
        want = cond[1]
        extra = (cond[2] if len(cond) > 2 else '').strip('[]').upper().split(',')
        if lost:
            return [], 'bilinmeyen değişken ' + lost[0]
        turn = want.startswith('!')
        want = want[1:] if turn else want
        if want in FILE_TESTS:
            if test not in ('$request_filename', '$document_root$uri', '$document_root/$uri'):
                return [], 'dosya denetimi'
            code = '(%s%s $request_filename)' % ('!' if turn else '', FILE_TESTS[want])
        elif want.startswith('-') or want[:1] in '<>' or not VAR.fullmatch(test):
            return [], 'koşul'
        elif want.startswith('='):
            code = '(%s %s %s)' % (test, '!=' if turn else '=', nginx_word(want[1:] or '""'))
        elif test == '$https':
            code = '($https %s on)' % ('!=' if (want.lower().strip('^$') == 'off') != turn else '=')
        else:
            code = '(%s %s%s %s)' % (test, '!' if turn else '', '~*' if 'NC' in extra else '~', nginx_word(want))
        if joined:
            groups[-1].append(code)
        else:
            groups.append([code])
        joined = 'OR' in extra or 'ORNEXT' in extra
    if 'F' in flags or 'FORBIDDEN' in flags or 'G' in flags or 'GONE' in flags or negate or nocase:
        if pattern not in ('^', '.*', '^/.*', '^/', '^/(.*)$', '(.*)', '.'):
            groups.append(['($uri %s%s %s)' % ('!' if negate else '', '~*' if nocase else '~', nginx_word(pattern))])
    if 'F' in flags or 'FORBIDDEN' in flags:
        act = 'return 403;'
    elif 'G' in flags or 'GONE' in flags:
        act = 'return 410;'
    elif goal == '-':
        act = 'break;'
        if not groups:
            groups.append(['($uri ~ %s)' % nginx_word(pattern)])
    else:
        if not re.match(r'/|https?://|\$', goal):
            goal = base + goal
        code = flags.get('R', flags.get('REDIRECT'))
        if '?' in goal and 'QSA' not in flags:
            goal += '?'
        if negate or pattern in ('^', '.', '.*'):
            pattern = '^'
        elif nocase:
            pattern = '(?i)' + pattern
        flag = 'last' if code is None and not re.match(r'https?://', goal) else \
            'permanent' if code in ('301', '308', 'permanent') else 'redirect'
        act = 'rewrite %s %s %s;' % (nginx_word(pattern), nginx_word(goal), flag)
    if not groups:
        return [act], None
    if len(groups) == 1:
        return ['if %s { %s }' % (code, act) for code in groups[0]], None
    rows, names = [], []
    for index, group in enumerate(groups, 1):
        name = '$kosul_%d_%d' % (number, index)
        names.append('${%s}' % name[1:])
        rows.append('set %s 0;' % name)
        rows += ['if %s { set %s 1; }' % (code, name) for code in group]
    rows.append('set $kosul_%d "%s";' % (number, ''.join(names)))
    rows.append('if ($kosul_%d = %s) { %s }' % (number, '1' * len(groups), act))
    return rows, None


# -- redirects (the easy screen) --------------------------------------------
#
# {'kind': page|prefix|site|404, 'from': path or alias, 'to': path or URL,
#  'code': 301|302, 'keep': bool}. Matching uses the raw request line, never a
# decoded path: a decoded line break could otherwise reach the Location header.

class RedirectError(RewriteError):
    def __init__(self, message):
        ValueError.__init__(self, message)


REDIRECT_KINDS = ('page', 'prefix', 'site', '404')
REDIRECT_MAX = 200
_HOST = re.compile(r'\A(?=.{4,253}\Z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]\Z')
_SAFE = "/-._~!'()*+,;=:@&"


def _encode(text, extra=''):
    """Percent-encoded once, whatever mix the customer pasted."""
    return quote(unquote(text), safe=_SAFE + extra)


def _source(value, hosts):
    text = value.strip()
    if re.match(r'(?i)https?://', text):
        parts = urlsplit(text)
        if (parts.hostname or '') not in hosts:
            raise RedirectError('Eski adres bu siteye ait olmalı: %s' % text[:80])
        text = (parts.path or '/') + ('?' + parts.query if parts.query else '')
    if not text.startswith('/') or text.startswith('//') or re.search(r'[\x00-\x20\x7f#]', text):
        raise RedirectError('Eski adres / ile başlamalı, boşluk içermemeli: %s' % text[:80])
    path, mark, query = text.partition('?')
    path = _encode(path).rstrip('/') or '/'
    if path.startswith('/.well-known') or '/..' in path:
        raise RedirectError('Bu adres yönlendirilemez: %s' % path[:80])
    return path + (mark + quote(query, safe=_SAFE + '%?') if query else '')


def _target(value):
    text = value.strip()
    if re.search(r'[\x00-\x1f\x7f]', text) or len(text) > 1000:
        raise RedirectError('Yeni adres geçersiz')
    if text.startswith('/') and not text.startswith('//'):
        base, rest = '', text
    else:
        try:
            parts = urlsplit(text)
            host = (parts.hostname or '').encode('idna').decode('ascii')
            port = parts.port
        except (ValueError, UnicodeError):
            host = ''
        if not host or parts.scheme not in ('http', 'https') or '@' in parts.netloc or not _HOST.match(host):
            raise RedirectError('Yeni adres / ya da https:// ile başlamalı: %s' % text[:80])
        base = '%s://%s%s' % (parts.scheme, host, ':%d' % port if port else '')
        rest = text[text.index(parts.netloc) + len(parts.netloc):]
    rest, _, fragment = rest.partition('#')
    path, mark, query = rest.partition('?')
    return (base + _encode(path) + (mark + quote(query, safe=_SAFE + '%?') if query else '')
            + ('#' + quote(fragment, safe=_SAFE + '%') if fragment else ''))


def clean_redirects(items, hosts=()):
    """Canonical rules. hosts: the site's own names, the first one is the main."""
    if not isinstance(items, list) or len(items) > REDIRECT_MAX:
        raise RedirectError('En çok %d yönlendirme yazılabilir' % REDIRECT_MAX)
    out, seen = [], set()
    for item in items:
        if not isinstance(item, dict) or item.get('kind') not in REDIRECT_KINDS or item.get('code') not in (301, 302):
            raise RedirectError('Yönlendirme türü geçersiz')
        kind, source = item['kind'], str(item.get('from') or '')
        target = _target(str(item.get('to') or ''))
        keep = bool(item.get('keep')) and kind in ('prefix', 'site')
        if kind == '404':
            source = ''
        elif kind == 'site':
            source = source.strip().lower()
            if source and (not _HOST.match(source) or (hosts and source not in hosts)):
                raise RedirectError('Alan adı bu siteye ait değil: %s' % source[:80])
            goal = urlsplit(target).hostname
            if not goal:
                raise RedirectError('Bütün site için yeni adres https:// ile başlamalı')
            if goal == source or (not source and goal in hosts):
                raise RedirectError('Site kendisine yönlendirilemez: %s' % goal)
        else:
            source = _source(source, hosts)
            if kind == 'prefix' and (source == '/' or '?' in source):
                raise RedirectError('Klasör yerine ana sayfa ya da ? içeren adres yazılamaz; bütün site için "Bütün site" türünü seçin')
        if keep and re.search(r'[?#]', target):
            raise RedirectError('Yeni adreste ? ya da # varken adresin devamı eklenemez: %s' % target[:80])
        key = (kind, source)
        if key in seen:
            raise RedirectError('Aynı adres iki kez yönlendirilmiş: %s' % (source or kind))
        seen.add(key)
        out.append({'kind': kind, 'from': source, 'to': target, 'code': item['code'], 'keep': keep})
    _refuse_loops(out, hosts)
    return out


def _refuse_loops(items, hosts):
    pages = {i['from']: i for i in items if i['kind'] == 'page'}
    prefixes = sorted((i for i in items if i['kind'] == 'prefix'), key=lambda i: -len(i['from']))

    def step(path):
        """Where the browser goes from here, or None when it stays."""
        bare = path.split('?')[0].rstrip('/') or '/'
        rule, rest = pages.get(path) or pages.get(bare), ''
        if not rule:
            rule = next((i for i in prefixes if (bare + '/').startswith(i['from'] + '/')), None)
            rest = bare[len(rule['from']):] if rule else ''
        if not rule:
            return None
        parts = urlsplit(rule['to'])
        if parts.hostname and parts.hostname not in hosts:
            return None
        path = (parts.path or '/') + ('?' + parts.query if parts.query else '')
        return path.rstrip('/') + rest if rule['keep'] else path
    for item in items:
        if item['kind'] not in ('page', 'prefix'):
            continue
        path = item['from'] + ('/x' if item['kind'] == 'prefix' else '')
        for _ in range(12):
            path = step(path)
            if path is None:
                break
        else:
            raise RedirectError('Yönlendirme kendine dönüyor: %s' % item['from'])


def _pattern(text):
    """Regex of an encoded address; %c3 and %C3 are the same letter."""
    return re.sub(r'%([0-9A-Fa-f]{2})', lambda m: '%' + ''.join(
        '[%s%s]' % (c.upper(), c.lower()) if c.isalpha() else c for c in m[1]), re.escape(text).replace('\\%', '%'))


def redirect_lines(items):
    """nginx lines for the front server; a suspended site keeps its own page."""
    order = {'page': 0, 'site': 1, 'prefix': 2}
    lines = []
    for item in sorted((i for i in items if i['kind'] != '404'),
                       key=lambda i: (order[i['kind']] if i['from'] else 3, -len(i['from']))):
        source, target = item['from'], item['to']
        host, args = r'[^|/]*', '$is_args$args'
        if item['kind'] == 'page':
            path = _pattern(source) + ('$' if '?' in source else r'/?(?:\?|$)' if source != '/' else r'(?:\?|$)')
            if '?' in source:
                args = ''
        elif item['kind'] == 'prefix':
            path = _pattern(source) + r'(/[^?]*)?(?:\?|$)'
        else:
            host = re.escape(source) if source else host
            path = r'(/(?!\.well-known/acme-challenge/)[^?]*)'
        if item['keep']:
            target = target.rstrip('/') + '$1'
        elif '?' in target:
            args = ''
        lines.append('if ($katman_rd ~ "^0?\\|%s\\|%s") { return %d "%s"; }' % (
            host, path, item['code'], _location(target, args)))
    if lines:
        # `if` wants a variable, not a text, on its left side.
        lines.insert(0, 'set $katman_rd "$katman_suspended|$host|$request_uri";')
    for item in items:
        if item['kind'] == '404':
            lines.append('error_page 404 =%d "%s";' % (item['code'], _location(item['to'], '')))
    return lines


def _location(target, args):
    target, mark, fragment = target.partition('#')
    return ('https://$host' if target.startswith('/') else '') + target + args + mark + fragment
