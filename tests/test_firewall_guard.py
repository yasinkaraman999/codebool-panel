"""Attack detectors and the job that feeds them (firewall_rules.py, ops/cloudpanel-guard)."""
import importlib.machinery
import importlib.util
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'services' / 'control-api'))
sys.dont_write_bytecode = True
import firewall_rules as r  # noqa: E402


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace('-', '_') + '_test', str(ROOT / 'ops' / name))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


g, job = load('cloudpanel-guard'), load('cloudpanel-logstats-job')


def hit(path='/', at=1000.0, ip='5.5.5.5', site='a', method='GET', status=200, ua=''):
    return {'at': at, 'ip': ip, 'site': site, 'method': method, 'path': path, 'status': status, 'ua': ua}


def caught(events, crawlers=None, off=(), **rules):
    engine = r.Engine(r.clean_rules(rules), crawlers)
    return [rule for event in events for rule, _detail in engine.feed(event, off=off)]


def test_decoys():
    for path in ('/.env', '/api/.env.production', '//%2eenv', '/.git/config', '/wp-config.php.bak', '/.aws/credentials'):
        assert caught([hit(path)]) == ['honeypot'], path
    for path in ('/', '/environment', '/wp-config.php', '/.well-known/acme-challenge/x', '/git/config', '/blog/.environment'):
        assert caught([hit(path)]) == [], path
    assert caught([hit('/.env')], off=('honeypot',)) == [] == caught([hit('/.env')], honeypot={'on': False})
    assert caught([hit('/gizli-tuzak')], honeypot={'list': ['/gizli-tuzak']}) == ['honeypot']


def test_missing_pages():
    probes = [hit('/x%d.php' % n, at=1000 + n, status=404) for n in range(5)]
    assert caught(probes) == ['scan404'] and caught(probes[:4]) == []
    assert caught([hit('/x.php', at=1000 + n, status=404) for n in range(9)]) == []         # one broken link
    assert caught([hit('/img/%d.png' % n, at=1000, status=404) for n in range(9)]) == []    # broken pictures
    assert caught([hit('/x%d.php' % n, at=1000 + 20 * n, status=404) for n in range(9)]) == []  # slow
    assert caught(probes, scan404={'paths': 6}) == []


def test_sweep_counts_only_refused_requests():
    assert caught([hit('/x', site=site, status=404) for site in 'abc']) == ['sweep']
    assert caught([hit('/x', site=site) for site in 'abcdef']) == []                        # a monitor
    assert caught([hit('/x', at=1000 + 9 * n, site=site, status=404) for n, site in enumerate('abc')]) == []


def test_flood():
    assert caught([hit('/p', at=1000 + n / 20) for n in range(100)]) == ['flood']
    assert caught([hit('/p.css', at=1000) for n in range(500)]) == [] == caught([hit('/p', at=1000, status=304) for n in range(500)])
    assert caught([hit('/p', at=1000 + n / 7) for n in range(399)]) == []
    assert caught([hit('/p', at=1000 + n / 7) for n in range(400)]) == ['flood']


def test_login():
    tries = [hit('/wp-login.php', at=1000 + n, method='POST') for n in range(15)]
    assert caught(tries) == ['login'] and caught(tries[:14]) == []
    assert caught([hit('/login', at=1000 + n, method='POST', status=401) for n in range(8)]) == ['login']
    assert caught([hit('/api/auth', at=1000 + n, method='POST') for n in range(200)][:99]) == []   # a renewed session
    assert caught([hit('/api/auth', at=1000 + n, method='POST', status=401) for n in range(8)]) == ['login']
    assert caught([hit('/login', at=1000 + n) for n in range(30)]) == []
    assert caught([hit('/wp-login.php', at=1000 + n, method='POST', site='ab'[n % 2]) for n in range(20)]) == []
    assert caught([hit('/xmlrpc.php', at=1000 + n, method='POST', ua='Jetpack by WordPress.com') for n in range(30)]) == []


def test_crawlers():
    bot = 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)'
    assert caught([hit(ua=bot)], {'5.5.5.5': False}) == ['fakebot']
    assert caught([hit(ua=bot)], {'5.5.5.5': None}) == [] == caught([hit(ua=bot)])
    assert caught([hit('/x%d.php' % n, status=404, ua=bot) for n in range(9)], {'5.5.5.5': True}) == []
    good = {('-x', '66.249.66.1'): (['crawl-66-249-66-1.googlebot.com.'], True),
            ('crawl-66-249-66-1.googlebot.com', 'A'): (['66.249.66.1'], True)}
    answer = lambda table: lambda *query: table.get(query, ([], True))  # noqa: E731
    assert g.verify('66.249.66.1', 'Google', answer(good)) is True
    assert g.verify('5.5.5.5', 'Google', answer(good)) is False
    assert g.verify('5.5.5.5', 'Google', answer({('-x', '5.5.5.5'): (['a.evilgooglebot.com.'], True)})) is False
    assert g.verify('5.5.5.5', 'Google', answer({('-x', '5.5.5.5'): (['crawl-66-249-66-1.googlebot.com.'], True), **{k: v for k, v in good.items() if k[1] == 'A'}})) is False
    assert g.verify('5.5.5.5', 'Google', lambda *query: ([], False)) is None
    calls = []
    events = [{**hit(ua=bot), 'raw': '5.5.5.5'}] * 3 + [{**hit(), 'raw': '6.6.6.6'}]
    cache = g.verdicts(events, {'old': [True, 5]}, 1000, lambda ip, family: calls.append(ip) or False)
    assert calls == ['5.5.5.5'] and cache == {'Google 5.5.5.5': [False, 4600]}


def test_old_requests_count_but_are_not_reported_again():
    engine = r.Engine(r.defaults())
    for n in range(4):
        assert engine.feed(hit('/x%d.php' % n, at=1000 + n, status=404), new=False) == []
    assert [rule for rule, _ in engine.feed(hit('/x9.php', at=1010, status=404))] == ['scan404']


def test_settings():
    assert r.clean_rules({}) == r.defaults() and r.changes(r.defaults()) == {}
    own = r.clean_rules({'scan404': {'paths': 9}, 'honeypot': {'list': ['/a-tuzak', '', '/a-tuzak']}})
    assert r.changes(own) == {'scan404': {'paths': 9}, 'honeypot': {'list': ['/a-tuzak']}} and r.clean_rules(r.changes(own)) == own
    longer = r.clean_rules({'penalty': {'steps': [30, 60, 120, 43200]}})
    assert r.changes(longer) == {'penalty': {'steps': [30, 60, 120, 43200]}} and [r.penalty(n) // 3600 for n in (1, 2, 3, 4, 9)] == [1, 2, 12, 24, 24]
    for bad in ({'x': {}}, {'scan404': {'paths': 2}}, {'scan404': {'paths': True}}, {'scan404': {'on': 1}}, {'login': {'list': []}}, [], {'penalty': {}}, {'penalty': []}, {'penalty': {'steps': [60, 120, 720]}},
                {'penalty': {'steps': [1, 120, 720, 1440]}}, {'penalty': {'steps': [60, 120, 720, True]}}, {'penalty': {'steps': [60, 120, 720, 99999]}},
                {'flood': {'short': 500, 'long': 400}}, *({'honeypot': {'list': [p]}} for p in ('/', '*', '/*', '*.php*', 'env', '/a b', '/x?y', '*login*'))):
        with pytest.raises(ValueError):
            r.clean_rules(bad)


def test_country_rule():
    rule = r.clean_countries({'mode': 'allow', 'list': ['TR', 'DE', 'TR']})
    assert rule == {'mode': 'allow', 'list': ['DE', 'TR'], 'web': True, 'ports': False} and r.clean_countries(None)['mode'] == 'off'
    assert r.country_refused(rule, 'US') and not r.country_refused(rule, 'TR')
    assert r.country_refused({**rule, 'mode': 'deny'}, 'TR') and not r.country_refused({**rule, 'mode': 'off'}, 'TR')
    for bad in ({'mode': 'x'}, {'mode': 'deny'}, {'mode': 'deny', 'list': ['ZZ']}, {'mode': 'deny', 'list': ['../']}, {'mode': 'deny', 'list': ['TR'], 'web': False}):
        with pytest.raises(ValueError):
            r.clean_countries(bad)


def test_decision():
    site = lambda mode: {'id': mode, 'hostname': mode + '.com', 'mode': mode}  # noqa: E731
    catch = lambda ip, mode='observe': (ip, 'honeypot', {}, site(mode))  # noqa: E731
    found, again = g.decide([catch('5.5.5.5'), catch('5.5.5.5'), catch('6.6.6.6', 'block')], [], 0)
    assert [(f['address'], f['action'], f['level'], f['seconds'], f['hits']) for f in found] == [
        ('5.5.5.5', 'observed', 1, 3600, 2), ('6.6.6.6', 'blocked', 1, 3600, 1)] and not again
    past = [{'id': 7, 'address': '5.5.5.5/32', 'action': 'observed', 'level': 1, 'left': 10},
            {'id': 8, 'address': '6.6.6.6/32', 'action': 'blocked', 'level': 1, 'left': -5},
            {'id': 9, 'address': '2a01:1::/64', 'action': 'blocked', 'level': 5, 'left': -5}]
    found, again = g.decide([catch('5.5.5.5'), catch('5.5.5.5'), catch('6.6.6.6', 'block'), catch('2a01:1::/64', 'block')], past, 0)
    assert again == [{'id': 7, 'hits': 2}] and [(f['level'], f['seconds']) for f in found] == [(2, 7200), (6, 86400)]
    found, _again = g.decide([catch('5.5.5.5', 'block'), catch('6.6.6.6', 'block')], past, 0, [15, 30, 60, 10080])
    assert [(f['level'], f['seconds']) for f in found] == [(1, 900), (2, 1800)]
    # Being watched on one site does not protect it on a site that blocks.
    found, again = g.decide([catch('5.5.5.5', 'block')], past, 0)
    assert found[0]['action'] == 'blocked' and found[0]['level'] == 1 and not again
    assert g.decide([catch('6.6.6.6', 'block')], [], g.MAX_BLOCKS)[0][0]['action'] == 'observed'


def test_log_reading(tmp_path):
    path = tmp_path / 'access.log'
    path.write_bytes(b'one\ntwo\nthr')
    fd = os.open(path, os.O_RDONLY)
    try:
        assert g.read_new(fd, 0) == ([b'one', b'two'], 8)
        assert g.read_new(fd, 8) == ([], 8)
        assert g.read_new(fd, 999) == ([b'one', b'two'], 8)         # truncated
        assert g.read_new(fd, 0, limit=8) == ([b'two'], 8)          # too much: only the end
    finally:
        os.close(fd)
    line = b'2a01:4f8:1:2:3::5 - - [24/Dec/2026:22:58:27 +0000] "GET /.env?x=1 HTTP/1.1" 404 19 "-" "curl/8" "-"'
    event = g.event_of(job, line, {'id': 'a'}, {})
    assert (event['ip'], event['raw'], event['path'], event['status'], event['ua']) == ('2a01:4f8:1:2::/64', '2a01:4f8:1:2:3::5', '/.env', 404, '')
    assert g.event_of(job, line.replace(b'/.env?x=1', b'/a.css'), {'id': 'a'}, {}) is None
    assert g.event_of(job, b'junk', {'id': 'a'}, {}) is None and g.group('::ffff:5.5.5.5') == '5.5.5.5'


def test_text_from_a_request_cannot_leave_the_sql_string():
    text = g.literal([{'path': "/'; DROP TABLE x;--\\' \ud83d\ude00"}])
    assert "'" not in text.replace("''", '') and text.isascii()
