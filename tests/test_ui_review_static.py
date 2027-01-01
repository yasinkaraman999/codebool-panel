"""Guards for the root causes found in the 2026-12-24 UI review."""
import datetime
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
API = ROOT / 'services/control-api'
STATIC = API / 'static'
sys.path.insert(0, str(API))

import backup_api  # noqa: E402

SCRIPTS = [STATIC / 'app.js', *sorted((STATIC / 'views').glob('*.js'))]
UTC = datetime.timezone.utc


def test_no_markup_uses_a_style_attribute():
    """CSP refuses style attributes: the bar or box would silently stay empty."""
    for path in SCRIPTS:
        text = path.read_text(encoding='utf-8')
        # The sample error page is the customer's own document, not panel markup.
        text = re.sub(r"(?m)^  var SAMPLE = .*$", '', text)
        assert not re.search(r'<[a-z][^<>\n]*\sstyle=|"\s+style="', text), path.name
        assert "setAttribute('style'" not in text, path.name


def test_node_helpers_route_style_through_cssom():
    for path in SCRIPTS:
        text = path.read_text(encoding='utf-8')
        if re.search(r"[{,]\s*style: ", text):
            assert '.style.cssText = String(value)' in text, path.name


def test_hidden_attribute_wins_and_text_is_readable():
    assert '[hidden]{display:none!important}' in (STATIC / 'skin-v2.css').read_text()
    for name in ('style', 'views', 'theme', 'skin-v2', 'mobile'):
        css = (STATIC / f'{name}.css').read_text()
        assert not re.search(r'font-size:(?:[0-9]|10)(?:\.\d+)?px', css), name


def test_next_backup_follows_the_schedule():
    now = datetime.datetime(2026, 12, 24, 0, 30, tzinfo=UTC)
    base = {'time': '03:40', 'timezone': 'Europe/Istanbul'}
    assert backup_api._next_run(now, base) == '2026-12-24T00:40:00Z'
    weekly = dict(base, frequency='weekly', weekday=7)
    assert backup_api._next_run(now, weekly) == '2026-12-27T00:40:00Z'
    monthly = dict(base, frequency='monthly', monthday=1)
    assert backup_api._next_run(now, monthly) == '2027-01-01T00:40:00Z'
    assert backup_api._next_run(now, dict(base, enabled=False)) is None


def test_no_function_silently_replaces_another_of_its_name():
    """Two functions of one name in one scope: the later one wins without an
    error (the caught addresses of the firewall page showed another list)."""
    static = pathlib.Path(__file__).resolve().parents[1] / 'services' / 'control-api' / 'static'
    clashes = []
    for path in [static / 'app.js', *sorted((static / 'views').glob('*.js'))]:
        seen = {}
        for number, line in enumerate(path.read_text().splitlines(), 1):
            if not line.strip():
                continue
            indent = len(line) - len(line.lstrip())
            for key in [k for k in seen if k[0] > indent]:
                del seen[key]                       # that scope has ended
            found = re.match(r'\s*(?:async )?function (\w+)\(', line)
            if found:
                key = (indent, found[1])
                if key in seen:
                    clashes.append('%s:%d and %d %s' % (path.name, seen[key], number, found[1]))
                seen[key] = number
    assert not clashes, clashes
