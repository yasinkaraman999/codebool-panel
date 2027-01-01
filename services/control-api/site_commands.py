"""Commands a PHP site may run: composer, artisan, or one of its PHP files.

Shared by the API (error messages) and the root helper ops/cloudpanel-tasks
(the check that counts). The text is split into arguments here and never
reaches a shell.
"""
from __future__ import annotations

import re
import shlex

TOOLS = ('composer', 'artisan', 'php')
FOLDER_RE = re.compile(r'\A(?:|(?:/[A-Za-z0-9_-][A-Za-z0-9._-]{0,63}){1,3})\Z')
FILE_RE = re.compile(r'\A(?!.*(?:^|/)\.\.(?:/|$))[A-Za-z0-9_][A-Za-z0-9_./-]{0,299}\Z')
MAX_TEXT = 1000


class CommandError(ValueError):
    pass


def parse(tool, text):
    """The arguments after composer / artisan / php."""
    if tool not in TOOLS:
        raise CommandError('Komut türü geçersiz')
    text = str(text or '').strip()
    if len(text) > MAX_TEXT or re.search(r'[\x00-\x1f\x7f]', text):
        raise CommandError('Komut tek satır ve en çok %d karakter olmalı' % MAX_TEXT)
    # People paste the whole line from a guide.
    text = re.sub(r'\A(?:php\s+)?artisan\s+' if tool == 'artisan' else r'\A%s\s+' % tool, '', text)
    try:
        args = shlex.split(text)
    except ValueError:
        raise CommandError('Komutta kapanmamış tırnak var') from None
    if not args:
        raise CommandError('Komut yazın')
    if any(arg in ('&&', '||', ';', '|', '>', '>>', '<', '&') for arg in args):
        raise CommandError('Her seferinde tek komut çalışır; &&, | ve > kullanılamaz')
    if tool == 'php' and not FILE_RE.match(args[0]):
        raise CommandError('PHP dosyasının yolunu proje klasörüne göre yazın, ör. islem.php')
    return args


def argv(tool, args, version):
    php = '/usr/bin/php' + version
    if tool == 'composer':
        return [php, '/usr/local/lib/cloudpanel/composer.phar', '--no-interaction', '--no-ansi'] + args
    if tool == 'artisan':
        return [php, 'artisan'] + args + ['--no-interaction', '--no-ansi']
    return [php] + args
