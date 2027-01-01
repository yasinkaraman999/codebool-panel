"""Administrator-only local migration/bootstrap. Never accepts a password argument."""
import argparse
import getpass
import json
import os
import secrets
from pathlib import Path
import sqlite3
import tempfile
from contextlib import closing
from uuid import uuid4
from database import connect, migrate, serialize
from identity import PASSWORDS


def validate_snapshot(path):
    if path.is_symlink():
        raise ValueError('SQLite snapshot must not be a symlink')
    with closing(sqlite3.connect('file:'+str(path)+'?mode=ro', uri=True)) as db:
        if db.execute('PRAGMA integrity_check').fetchone()[0] != 'ok':
            raise ValueError('SQLite snapshot integrity check failed')
        db.execute('SELECT id,operation,quota,status,result,created_at,updated_at FROM jobs LIMIT 0')


def snapshot_sqlite(source, backup):
    """Publish only a complete, validated snapshot; ignore abandoned temp files."""
    source, backup = Path(source), Path(backup)
    if backup.exists():
        validate_snapshot(backup)
        return
    if source.is_symlink():
        raise ValueError('SQLite source must not be a symlink')
    fd, temporary_name = tempfile.mkstemp(prefix='.sqlite-snapshot-', dir=backup.parent)
    os.close(fd)
    temporary = Path(temporary_name)
    try:
        with closing(sqlite3.connect('file:'+str(source)+'?mode=ro', uri=True)) as old, closing(sqlite3.connect(temporary)) as target:
            old.backup(target)
        validate_snapshot(temporary)
        with temporary.open('rb') as stream:
            os.fsync(stream.fileno())
        # Hard-link publication is atomic and cannot replace an existing backup.
        try:
            os.link(temporary, backup)
        except FileExistsError:
            validate_snapshot(backup)
        directory_fd = os.open(backup.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        temporary.unlink(missing_ok=True)


def import_jobs(db, source):
    source = Path(source)
    if not source.exists():
        return 0, None
    backup = source.with_name(source.name + '.pre-postgres.backup')
    snapshot_sqlite(source, backup)
    count = 0
    with closing(sqlite3.connect('file:'+str(backup)+'?mode=ro', uri=True)) as old:
        old.row_factory = sqlite3.Row
        for row in old.execute('SELECT * FROM jobs'):
            data = dict(row)
            if data['status'] in ('queued', 'running'):
                data['status'] = 'failed'
                data['result'] = json.dumps({'error': 'Service restarted; inspect infrastructure state before retrying'})
            count += db.execute('INSERT INTO jobs(id,operation,quota,status,result,created_at,updated_at) VALUES(%s,%s,%s,%s,%s,%s,%s) ON CONFLICT(id) DO NOTHING', tuple(data[k] for k in ('id','operation','quota','status','result','created_at','updated_at'))).rowcount
    return count, str(backup)


def bootstrap(db, username, password):
    serialize(db)
    if db.execute("SELECT 1 FROM users WHERE role='superadmin'").fetchone():
        raise ValueError('Superadmin already exists; use account management')
    if not username or len(username)>64 or not all(c.isascii() and (c.isalnum() or c in '._-') for c in username):
        raise ValueError('Invalid username')
    if not 12 <= len(password) <= 256:
        raise ValueError('Password must have 12–256 characters')
    db.execute("INSERT INTO users(id,username,password_hash,role) VALUES(%s,%s,%s,'superadmin')", (str(uuid4()),username.lower(),PASSWORDS.hash(password)))


def generated_password(length=24):
    """Random password with every character class the panel UI expects."""
    alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789'
    core = ''.join(secrets.choice(alphabet) for _ in range(length - 3))
    return core + secrets.choice('ABCDEFGHJKLMNPQRSTUVWXYZ') + \
        secrets.choice('abcdefghijkmnopqrstuvwxyz') + secrets.choice('23456789')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=['migrate','bootstrap'])
    parser.add_argument('--sqlite', default='/var/lib/cloudpanel-control/jobs.sqlite3')
    parser.add_argument('--generate', action='store_true',
                        help='non-interactive: create the superadmin with a random '
                             'password and print {"username","password"} JSON once '
                             '(the installer writes it to a root-only file)')
    parser.add_argument('--username', default='admin')
    args = parser.parse_args()
    if args.command == 'migrate':
        with connect() as db:
            migrate(db)
            count, backup = import_jobs(db, args.sqlite)
        print(f'Migrations complete; imported {count} jobs; backup: {backup}')
    elif args.generate:
        username = args.username.strip().lower()
        with connect() as db:
            if db.execute("SELECT 1 FROM users WHERE role='superadmin'").fetchone():
                print(json.dumps({'status': 'exists'}))
                return
            password = generated_password()
            bootstrap(db, username, password)
        print(json.dumps({'status': 'created', 'username': username, 'password': password}))
    else:
        if not os.isatty(0):
            parser.error('Bootstrap requires an interactive terminal')
        username = input('Superadmin username: ').strip().lower()
        password = getpass.getpass('New independent password (12–256 characters): ')
        if password != getpass.getpass('Confirm new password: '):
            parser.error('Passwords differ')
        with connect() as db:
            bootstrap(db, username, password)
        print('Superadmin created. Password was not printed or stored in plaintext.')

if __name__ == '__main__':
    main()
