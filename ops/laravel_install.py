#!/usr/bin/python3 -I
"""A new Laravel project in the empty folder of a PHP site.

Runs as the site's own user inside the sandbox of cloudpanel-tasks, which opens
the site folder for it and closes it again. The order arrives as JSON on stdin:
php, project, home, url, name, database {name, user, password}.

The project is made ready in a folder of its own and moved into the site at the
end: a step that fails leaves the site as it was. Composer picks the newest
Laravel that the site's PHP version can run.

Output is the log the panel shows. A line ``@@version ...`` or ``@@error ...``
is the result.
"""
import json
import os
import re
import shutil
import signal
import subprocess
import sys
from pathlib import Path

PHP = '/usr/bin/php'
COMPOSER = '/usr/local/lib/cloudpanel/composer.phar'
WORK = '.katman-laravel'
OWN_ENTRIES = {'.well-known', '.cpfm-trash', 'index.php'}


class Failed(Exception):
    pass


def say(text):
    print(text, flush=True)


def step(title, args, folder, env=None):
    say('\n» ' + title)
    out = subprocess.run(args, cwd=folder, env={**os.environ, **(env or {})}, stdin=subprocess.DEVNULL,
                         stderr=subprocess.STDOUT, check=False)
    if out.returncode:
        raise Failed('Laravel kurulamadı: “%s” adımı tamamlanmadı' % title)


def set_values(text, values):
    """KEY=value lines of an .env file: the line that is there (also commented out), else a new one."""
    for key, value in values.items():
        line = '%s="%s"' % (key, re.sub(r'([\\"$])', r'\\\1', value))
        text, found = re.subn(r'(?m)^#?[ \t]*%s=.*$' % re.escape(key), lambda _: line, text, count=1)
        if not found:
            text = text.rstrip('\n') + '\n' + line + '\n'
    return text


def move(source, target):
    """All of it or nothing."""
    if set(os.listdir(target)) - OWN_ENTRIES:
        raise Failed('Kurulum sürerken site klasörüne dosya eklendi; klasörü boşaltıp yeniden deneyin')
    moved = []
    try:
        for name in sorted(os.listdir(source)):
            os.rename(source / name, target / name)
            moved.append(name)
    except BaseException:                                   # also when it is told to stop
        for name in moved:
            os.rename(target / name, source / name)
        raise


def install(order):
    php, project = PHP + order['php'], Path(order['project'])
    work = Path(order['home']) / WORK
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(mode=0o700)
    app = work / 'app'
    try:
        step('Laravel indiriliyor', [php, COMPOSER, 'create-project', 'laravel/laravel', str(app), '--no-dev', '--no-scripts',
                                     '--no-plugins', '--prefer-dist', '--remove-vcs', '--no-progress', '--no-interaction',
                                     '--no-ansi'], work, {'COMPOSER_CACHE_DIR': str(work / 'cache')})
        example, database = app / '.env.example', order['database']
        env = os.open(app / '.env', os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(env, 'w', encoding='utf-8') as out:
            out.write(set_values(example.read_text('utf-8') if example.exists() else 'APP_KEY=\n', {
                'APP_NAME': order['name'], 'APP_ENV': 'production', 'APP_DEBUG': 'false', 'APP_URL': order['url'],
                'DB_CONNECTION': 'mysql', 'DB_HOST': 'localhost', 'DB_PORT': '3306', 'DB_DATABASE': database['name'],
                'DB_USERNAME': database['user'], 'DB_PASSWORD': database['password']}))
        artisan = lambda *args: [php, 'artisan', *args, '--no-interaction', '--no-ansi']  # noqa: E731
        step('Uygulama anahtarı', artisan('key:generate', '--force'), app)
        step('Paketler tanıtılıyor', artisan('package:discover'), app)
        step('Veritabanı tabloları', artisan('migrate', '--force'), app)
        say('\n» Siteye taşınıyor')
        move(app, project)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    # Needs the final path; a project works without it too.
    subprocess.run(artisan('storage:link'), cwd=project, stdin=subprocess.DEVNULL, stderr=subprocess.STDOUT, check=False)
    shown = subprocess.run(artisan('--version'), cwd=project, stdin=subprocess.DEVNULL, capture_output=True, check=False)
    found = re.search(r'(\d+\.\d+\.\d+)', shown.stdout.decode('utf-8', 'replace'))
    say('@@version ' + (found[1] if found else ''))


def main():
    os.umask(0o022)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))   # the work folder goes in any case
    try:
        install(json.load(sys.stdin))
    except Failed as error:
        say('@@error ' + str(error))
        return 1
    except OSError as error:
        say('@@error Laravel kurulamadı: ' + (error.strerror or 'dosya yazılamadı'))
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
