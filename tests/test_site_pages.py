"""The pages visitors see instead of a site come from one place."""
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'services' / 'control-api'))
import php_hardening_core as php  # noqa: E402
import site_pages as pages  # noqa: E402


@pytest.mark.parametrize('name', pages.PAGES)
def test_nginx_can_read_every_page(name, tmp_path):
    pages.install(str(tmp_path))
    text = (tmp_path / (name + '.conf')).read_text()
    assert all(len(line.encode()) < 4000 for line in text.splitlines())     # nginx: 4096 per value
    body = ''.join(re.findall(r"^set \$katman_page_\d '(.*)';$", text, re.M))
    assert body == pages.page(*pages.PAGES[name][1:]).rstrip('\n')
    assert 'return %d "$katman_page_0' % pages.PAGES[name][0] in text


def test_pages_load_nothing_from_elsewhere():
    for body in [pages.page(*row[1:]) for row in pages.PAGES.values()] + [pages.maintenance(), pages.new_site('a.test')]:
        assert not re.search(r'https?:|<script|@import|url\((?!#)', body)


def test_texts_of_the_customer_are_escaped():
    body = pages.maintenance('<b>x</b>', '<script>1</script>')
    assert '&lt;b&gt;x' in body and '<script' not in body and '<b>' not in body
    assert 'Kısa bir bakım yapıyoruz' in pages.maintenance(' ', '')


def test_starter_is_recognised_until_somebody_changes_it():
    text = pages.starter_php('ornek.com', '5b69544d-49ef-43cb-95aa-000000000000')
    assert '<title>ornek.com yayına hazır' in text and '<h1>ornek<wbr>.com yayına' in text and text.count('<?') == 1
    assert pages.is_starter(text.encode()) and len(text.encode()) < pages.STARTER_BYTES
    assert not pages.is_starter(text.encode() + b'<?php eval($_POST[1]);')
    assert pages.is_starter(b'<?php header("Content-Type: application/json"); echo json_encode(["status"=>"ok",'
                            b'"runtime"=>"php","site"=>"5b69544d-49ef-43cb-95aa-000000000000"]);')


def test_php_sites_get_pages_only_where_php_runs_and_keep_their_own_errors():
    text = (ROOT / 'tests' / 'fixtures' / 'web-rules-vhost.conf').read_text()
    once = php.ensure_vhost_guard(text)
    front, back = once.split('listen 127.0.0.1:8080;')
    assert 'katman_404' not in front and back.count('error_page 404 @katman_404;') == 1
    assert 'fastcgi_intercept_errors on;' not in once                       # the application's 404 stays
    assert php.ensure_vhost_guard(once) == once
    assert 'fastcgi_intercept_errors on;' in php.strip_vhost_guard(once) and 'katman_404' not in php.strip_vhost_guard(once)
