"""Customer URL rules: what is accepted, what never reaches nginx, .htaccess conversion."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'services' / 'control-api'))
from rewrite_rules import RewriteError, compile_rules, from_htaccess  # noqa: E402


@pytest.mark.parametrize('text', [
    'root /etc;', 'location /x { alias /etc/; }', 'proxy_pass http://127.0.0.1:9000;', 'include /etc/passwd;',
    'location /x { root /; }', 'location /x { fastcgi_pass 127.0.0.1:18001; }', 'server { }', 'error_log /tmp/x;',
    'if (-f /etc/shadow) { return 200; }', 'if (-f $document_root/../x) { return 200; }',
    'rewrite ^ /../etc/passwd last;', 'rewrite ^ /x;', 'rewrite ^/(.*)$ file:///$1 permanent;',
    'location ^~ /x { return 200; }', 'location @x { return 200; }', 'location /x { break; }',
    'location /x { try_files $arg_f =404; }', 'location /x { try_files /../a =404; }',
    'set $katman_suspended 0;', 'set $x $katman_suspended;', 'set $x "${katman_https}";',
    'rewrite ^/(?<katman_x>.*)$ /a last;', "rewrite ^/(?'x'.*)$ /a last;", 'rewrite ^/(a+)+$ /b last;',
    'add_header X "a\nb";', 'return 200 "a";}', 'location /x { return 200; ', 'rewrite ^/a$ /b last',
    'if ($x) { if ($y) { return 200; } }', 'location = /config.php { expires 1d; }', 'load_module x.so;',
])
def test_refused(text):
    with pytest.raises(RewriteError):
        compile_rules(text)


def test_quoting_cannot_be_left():
    before, _ = compile_rules('return 200 "a\\"; } include /etc/passwd; #";')
    assert before[-1] == r'return 200 "a\"; } include /etc/passwd; #";'
    before, _ = compile_rules(r"rewrite '^/a\.b$' /c last;")
    assert before[-1] == r'rewrite "^/a\\.b$" "/c" last;'


def test_redirects_keep_the_visitors_address_and_errors_name_the_line():
    assert compile_rules('rewrite ^/a$ /b permanent;')[0][-1] == 'rewrite "^/a$" "https://$host/b" permanent;'
    assert compile_rules('if ($scheme = http) { return 301 /b; }')[0][-2:] == ['  return 301 "https://$host/b";', '}']
    with pytest.raises(RewriteError) as error:
        compile_rules('rewrite ^/a$ /b last;\n\nfoo bar;')
    assert str(error.value).startswith('3. satır')
    assert compile_rules('  # yorum\n') == ([], [])
    # a closed folder must not lose to the PHP location
    assert 'location ^~ "/ozel/" {' in compile_rules('location /ozel/ { deny all; }')[0]


def test_wordpress_htaccess_compiles():
    rules, notes = from_htaccess("""
<IfModule mod_rewrite.c>
RewriteEngine On
RewriteBase /blog/
RewriteRule ^index\\.php$ - [L]
RewriteCond %{REQUEST_FILENAME} !-f
RewriteCond %{REQUEST_FILENAME} !-d
RewriteRule . /blog/index.php [L]
</IfModule>
RewriteCond %{HTTP_HOST} ^www\\.(.+)$
RewriteRule ^(.*)$ https://%1/$1 [R=301,L]
""")
    assert 'rewrite ^ /blog/index.php last;' in rules and '^/blog/index' in rules
    assert len(notes) == 1 and '%1' in notes[0]
    compile_rules(rules)
