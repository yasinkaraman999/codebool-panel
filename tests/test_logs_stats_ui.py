"""Static contract for the standalone Logs and Statistics views.

No DOM harness exists in this tree, so the source is asserted as text and the
real parser runs through ``node --check`` when Node is present. The security
invariant is the same as the other views: server strings only reach
``textContent``/``createTextNode``, never ``innerHTML``.
"""
from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest

VIEWS = Path(__file__).parents[1] / 'services' / 'control-api' / 'static' / 'views'
LOGS = VIEWS / 'logs.js'
STATS = VIEWS / 'stats.js'


@pytest.fixture(scope='module')
def logs():
    return LOGS.read_text()


@pytest.fixture(scope='module')
def stats():
    return STATS.read_text()


@pytest.mark.parametrize('path', [LOGS, STATS])
def test_view_exists_and_parses(path):
    assert path.is_file() and len(path.read_text()) > 4000
    node = shutil.which('node')
    if not node:
        pytest.skip('node is not installed; parser check skipped')
    result = subprocess.run([node, '--check', str(path)],
                            capture_output=True, text=True)
    assert result.returncode == 0, result.stderr


def test_logs_registers_domain_tab(logs):
    assert "window.KatmanDomainTabs.register('logs'" in logs
    assert "window.KatmanViews.logs = view" in logs


def test_stats_registers_domain_tab(stats):
    assert "window.KatmanDomainTabs.register('stats'" in stats
    assert "window.KatmanViews.stats = view" in stats


def _code(source):
    """Drop block comments so prose about ``innerHTML`` cannot fail the scan."""
    return re.sub(r'/\*.*?\*/', '', source, flags=re.S)


@pytest.mark.parametrize('path', [LOGS, STATS])
def test_never_writes_server_data_through_html(path):
    source = _code(path.read_text())
    for banned in ('innerHTML', 'outerHTML', 'insertAdjacentHTML',
                   'document.write', 'eval(', 'new Function'):
        assert banned not in source, banned
    assert 'textContent' in source
    assert 'createTextNode' in source


@pytest.mark.parametrize('path', [LOGS, STATS])
def test_no_inline_handlers_or_remote_assets(path):
    source = _code(path.read_text())
    assert not re.search(
        r'\son(?:click|change|submit|load|error|input|key[a-z]+)\s*=\s*["\']',
        source)
    assert 'addEventListener' in source
    assert source.count('http://') <= source.count('http://www.w3.org/2000/svg')
    assert 'https://' not in source


def test_logs_uses_documented_routes(logs):
    for suffix in ("'/logs/sources'", "'/logs/tail'", "'/logs/download'"):
        assert suffix in logs, suffix
    assert "'/logs'" in logs
    assert "'/domains/' + encodeURIComponent(domainId) + path" in logs


def test_logs_exposes_all_readable_sources(logs):
    for source in ("['access'", "['error'", "['php'", "['app'"):
        assert source in logs, source
    assert "['mail'" not in logs


def test_logs_is_one_merged_plesk_style_table(logs):
    for column in ("'Tarih'", "'IP'", "'Kod'", "'Mesaj'", "'Boyut'", "'Kaynak'"):
        assert column in logs, column
    assert "'günlükleri'" in logs
    assert 'sortEntries' in logs and 'b.sortTs - a.sortTs' in logs   # newest first
    assert 'el.scroll.scrollTop = 0' in logs   # pinned to the top
    assert 'lg-lv-' in logs and 'codeClass' in logs


def test_logs_has_source_multiselect_and_client_filters(logs):
    assert 'Tüm günlükler' in logs
    assert "type: 'checkbox'" in logs
    assert "type: 'datetime-local'" in logs
    for label in ("'Kimden'", "'IP süz'", "'Kod süz'", "'Mesaj süz'"):
        assert label in logs, label
    assert 'Filtreleri temizle' in logs
    assert "name: 'level'" in logs


def test_logs_live_mode_polls_tail_every_three_seconds(logs):
    assert 'POLL_MS = 3000' in logs
    assert 'Gerçek zamanlı güncellemeleri başlat' in logs
    assert 'Gerçek zamanlı güncellemeleri durdur' in logs
    assert 'function setLive' in logs and 'function liveTick' in logs
    assert 'state.cursors[item.id]' in logs
    assert 'data.rotated' in logs and 'döndü' in logs


def test_logs_destroy_stops_timers_and_menu(logs):
    body = logs[logs.index('destroy: function'):]
    assert 'state.live = false' in body
    assert 'clearTimeout(timers[key])' in body
    assert 'closeMenu()' in body


def test_logs_download_uses_central_menu_per_source(logs):
    assert "base('/logs/download')" in logs
    assert 'encodeURIComponent(id)' in logs
    assert "download: 'log.txt'" in logs
    assert 'window.KatmanMenu.open(el.download, items)' in logs
    assert 'Günlük dosyalarını indir' in logs


def test_logs_is_turkish(logs):
    for word in ('günlükleri', 'Yenile', 'Nginx erişim', 'Nginx hata',
                 'Çok sık istek', 'yetkiniz yok', 'Günlükler yükleniyor',
                 'Filtrelerle eşleşen kayıt yok'):
        assert word in logs, word


def test_logs_formats_size_like_plesk(logs):
    assert "(n / 1024).toFixed(2) + ' K'" in logs


def test_stats_uses_stats_route_and_ranges(stats):
    assert "base('/stats') + '?range='" in stats
    for window in ("['24h'", "['7d'", "['30d'"):
        assert window in stats, window


def test_stats_renders_inline_svg(stats):
    assert 'createElementNS' in stats
    assert 'http://www.w3.org/2000/svg' in stats
    assert "svgNode('rect'" in stats
    assert "svgNode('polyline'" in stats
    assert 'viewBox' in stats


def test_stats_has_cards_and_top_lists(stats):
    for label in ('Toplam istek', 'Trafik', 'Hata oranı', 'p95 gecikme'):
        assert label in stats, label
    for dimension in ("['urls'", "['ips'", "['uas'", "['statuses'"):
        assert dimension in stats, dimension
    assert 'Üst listeler' in stats


def test_stats_escapes_svg_text_through_text_content(stats):
    # ``text`` must be treated as content, not as an SVG attribute.
    assert "if (key === 'text') element.textContent" in stats


def test_stats_notes_retention_and_approximation(stats):
    assert '90 gün' in stats
    assert 'histogram' in stats


def test_stats_error_states_are_turkish(stats):
    assert 'yetkiniz yok' in stats
    assert 'Tekrar dene' in stats


def test_views_do_not_require_a_bundler(logs, stats):
    for source in (logs, stats):
        assert 'import ' not in source
        assert 'export ' not in source
        assert 'require(' not in source
