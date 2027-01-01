#!/usr/bin/env python3
"""Report UI strings that a language dictionary does not translate yet.

Source strings are Turkish literals in the static JS (docs/i18n.md). The
extractor collects:

  * t('...'), t("..."), t(`...`)  (template literals only without ${...})
  * tn('tekil', 'çoğul', n)       (both forms)
  * N_('...')                     (marker for strings translated later)
  * T('...')                      (alias of t in table/palette/tasks.js and uiDialog)
  * label:'...' entries of app.js UI_MENU (the menu contract test needs them
    as plain literals; the shell runs t() on them at render time)

and compares them with static/i18n/<lang>.js, which registers a map
``KatmanI18n.register('<lang>', {'Türkçe': 'Translation', ...})``.

  scripts/i18n-extract.py --lang en            # missing + unused keys
  scripts/i18n-extract.py --list               # every msgid with its files
  scripts/i18n-extract.py --lang en --stub     # JS lines to paste for missing
  scripts/i18n-extract.py --lang en --strict   # exit 1 when something is missing
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STATIC = ROOT / 'services' / 'control-api' / 'static'
DICT_DIR = STATIC / 'i18n'

# The callee must not be part of a longer identifier (e.g. split(, alert().
CALL = re.compile(r'(?<![\w$.])(?:window\.)?(t|T|tn|N_)\s*\(\s*')
STRING = re.compile(r"""'((?:[^'\\\n]|\\.)*)'|"((?:[^"\\\n]|\\.)*)"|`((?:[^`\\]|\\.)*)`""", re.S)
COMMA = re.compile(r'\s*,\s*')
IDENTIFIER = re.compile(r'[a-z][a-z0-9_-]*')
ESCAPES = {'n': '\n', 't': '\t', 'r': '\r', '\\': '\\', "'": "'", '"': '"', '`': '`', '0': '\0'}


def unescape(text):
    def repl(match):
        char = match.group(1)
        if char.startswith('u'):
            return chr(int(char[1:], 16))
        if char.startswith('x'):
            return chr(int(char[1:], 16))
        return ESCAPES.get(char, char)
    return re.sub(r'\\(u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2}|.)', repl, text)


def literal_at(text, pos):
    """Return (value, end) for a string literal starting at pos, else None."""
    match = STRING.match(text, pos)
    if not match:
        return None
    if match.group(3) is not None:
        if '${' in match.group(3):
            return None
        return unescape(match.group(3)), match.end()
    raw = match.group(1) if match.group(1) is not None else match.group(2)
    return unescape(raw), match.end()


def menu_labels(text):
    if 'const UI_MENU=[' not in text:
        return []
    block = text.split('const UI_MENU=[', 1)[1].split('\n];', 1)[0]
    return [unescape(m) for m in re.findall(r"label:'((?:[^'\\]|\\.)*)'", block)]


def extract(paths):
    found = {}

    def add(msgid, where):
        # Some older app.js helpers shadow t with a local function called with
        # lowercase keys (t('backups', ...)). Real msgids are UI text, never a
        # bare ASCII identifier, so those are skipped there. The view modules have
        # no such helper: t('kapat') is a real msgid in them.
        if msgid.strip() and not (not where.startswith('views/') and IDENTIFIER.fullmatch(msgid)):
            found.setdefault(msgid, set()).add(where)

    for path in paths:
        text = path.read_text(encoding='utf-8')
        rel = path.relative_to(STATIC).as_posix()
        for call in CALL.finditer(text):
            first = literal_at(text, call.end())
            if not first:
                continue
            add(first[0], rel)
            if call.group(1) == 'tn':
                comma = COMMA.match(text, first[1])
                second = literal_at(text, comma.end()) if comma else None
                if second:
                    add(second[0], rel)
        for label in menu_labels(text):
            add(label, rel)
    return found


def source_files():
    files = [STATIC / 'app.js']
    files += sorted((STATIC / 'views').glob('*.js'))
    return [path for path in files if path.is_file()]


def load_dictionary(lang):
    path = DICT_DIR / (lang + '.js')
    if not path.is_file():
        raise SystemExit('i18n-extract: %s not found' % path.relative_to(ROOT))
    text = path.read_text(encoding='utf-8')
    pairs = {}
    pair = re.compile(r"""('(?:[^'\\\n]|\\.)*'|"(?:[^"\\\n]|\\.)*")\s*:\s*('(?:[^'\\\n]|\\.)*'|"(?:[^"\\\n]|\\.)*")""")
    for key, value in pair.findall(text):
        pairs[unescape(key[1:-1])] = unescape(value[1:-1])
    return pairs


def js_quote(text):
    return "'" + text.replace('\\', '\\\\').replace("'", "\\'").replace('\n', '\\n') + "'"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    parser.add_argument('--lang', help='dictionary to check (static/i18n/<lang>.js)')
    parser.add_argument('--list', action='store_true', help='print every msgid')
    parser.add_argument('--stub', action='store_true', help='print JS entries for missing msgids')
    parser.add_argument('--json', action='store_true', help='machine-readable output')
    parser.add_argument('--strict', action='store_true', help='exit 1 when msgids are missing')
    args = parser.parse_args(argv)

    found = extract(source_files())
    if args.list or not args.lang:
        if args.json:
            print(json.dumps({k: sorted(v) for k, v in sorted(found.items())}, ensure_ascii=False, indent=1))
        else:
            for msgid in sorted(found):
                print('%s\t%s' % (msgid.replace('\n', '\\n'), ','.join(sorted(found[msgid]))))
            print('%d msgid' % len(found), file=sys.stderr)
        return 0

    have = load_dictionary(args.lang)
    missing = sorted(k for k in found if k not in have or not have[k])
    unused = sorted(k for k in have if k not in found)
    if args.json:
        print(json.dumps({'lang': args.lang, 'total': len(found), 'translated': len(found) - len(missing),
                          'missing': missing, 'unused': unused}, ensure_ascii=False, indent=1))
    elif args.stub:
        for msgid in missing:
            print('  %s: %s,' % (js_quote(msgid), js_quote('')))
    else:
        print('%s: %d/%d çevrilmiş, %d eksik, %d kullanılmayan' % (
            args.lang, len(found) - len(missing), len(found), len(missing), len(unused)))
        for msgid in missing:
            print('EKSİK\t%s\t%s' % (msgid.replace('\n', '\\n'), ','.join(sorted(found[msgid]))))
        for msgid in unused:
            print('FAZLA\t%s' % msgid.replace('\n', '\\n'))
    return 1 if args.strict and missing else 0


if __name__ == '__main__':
    sys.exit(main())
