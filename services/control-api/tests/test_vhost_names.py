import importlib.util
from pathlib import Path
import pytest

spec = importlib.util.spec_from_file_location('site_check', Path(__file__).parents[3] / 'ops/check-demo-site.py')
checker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checker)


def test_exact_names_in_each_generated_server():
    content = '''server {
    server_name php.demo.test;
    location / { add_header X-Test "{};"; }
}
server { listen 8080; server_name php.demo.test; }
'''
    checker.validate_server_names(content, 'php.demo.test')
    checker.validate_server_names('server { server_name node.demo.test; }', 'node.demo.test')


@pytest.mark.parametrize('content', [
    'server { server_name wrong.test; }',
    'server { root /home/demophp/htdocs/php.demo.test; }',
    'server { server_name php.demo.test; } server { listen 8080; }',
    'server { server_name php.demo.test; } server { server_name wrong.test; }',
    'server { server_name php.demo.test evil.test; }',
    'server { server_name php.demo.test php.demo.test; }',
    'server { server_name *.demo.test; }',
    'server { server_name ~^php; }',
    'server { server_name "php.demo.test"; }',
    'server { server_name php.demo.test; server_name evil.test; }',
    'server { # server_name php.demo.test;\n listen 80; }',
    'server { location / { server_name php.demo.test; } }',
    '# server { server_name php.demo.test; }\n',
])
def test_wrong_missing_extra_or_unsafe_names_fail(content):
    with pytest.raises(RuntimeError):
        checker.validate_server_names(content, 'php.demo.test')
