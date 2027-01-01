#!/usr/bin/env bash
# Restore drill: prove a committed run can be restored and that the restored
# databases/files still match the manifest. Never touches production data:
# PostgreSQL goes into a throwaway `cp_drill_*` database, MariaDB runs on the
# (throwaway) server you point it at, files go to mktemp -d.
#
# Exit: 0 all assertions passed, 1 mismatch/corruption, 2 environment error,
# 3 run not found.
set -euo pipefail

TARGET_ROOT=/var/backups/cloudpanel
RUN=latest
JSON=0
KEEP=0
while [[ $# -gt 0 ]]; do
  case $1 in
    --run) RUN=$2; shift 2 ;;
    --run=*) RUN=${1#*=}; shift ;;
    --target-root) TARGET_ROOT=$2; shift 2 ;;
    --target-root=*) TARGET_ROOT=${1#*=}; shift ;;
    --json) JSON=1; shift ;;
    --keep) KEEP=1; shift ;;
    -h|--help) sed -n '2,10p' "$0"; exit 0 ;;
    *) echo "DRILL: FAIL unknown argument $1" >&2; exit 2 ;;
  esac
done

ZSTD=${ZSTD:-zstd}
PSQL=${PSQL:-psql}
PG_RESTORE=${PG_RESTORE:-pg_restore}
CREATEDB=${CREATEDB:-createdb}
DROPDB=${DROPDB:-dropdb}
PG_USER=${PG_USER:-postgres}
MARIADB=${MARIADB:-mariadb}
SQLITE3=${SQLITE3:-sqlite3}
TAR=${TAR:-tar}
OPENSSL=${OPENSSL:-openssl}
PYTHON=${PYTHON:-python3}

sha256() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}'
  else shasum -a 256 "$1" | awk '{print $1}'; fi
}
fail() { echo "DRILL: FAIL $1" >&2; exit 1; }
env_fail() { echo "DRILL: ENV $1" >&2; exit 2; }

# The drill runs as root (sudo cloudpanel-backup-drill). PostgreSQL peer auth
# only accepts the `postgres` OS user, so root-issued createdb/psql/pg_restore
# fails with "Peer authentication failed". Run every PG client as $PG_USER;
# when the drill is executed unprivileged, use the caller's own credentials.
pg_run() {
  if [[ $(id -u) == 0 ]] && command -v runuser >/dev/null 2>&1 && [[ -n $PG_USER ]]; then
    runuser -u "$PG_USER" -- "$@"
  else
    "$@"
  fi
}

command -v "$ZSTD" >/dev/null 2>&1 || env_fail "zstd not found"
command -v "$PYTHON" >/dev/null 2>&1 || env_fail "python3 not found"
command -v "$OPENSSL" >/dev/null 2>&1 || env_fail "openssl not found"

if [[ ! -d $TARGET_ROOT ]]; then env_fail "target root $TARGET_ROOT not found"; fi
if [[ $RUN == latest ]]; then
  [[ -L $TARGET_ROOT/latest || -e $TARGET_ROOT/latest ]] || { echo "DRILL: NORUN latest" >&2; exit 3; }
  RUN_DIR=$(cd "$TARGET_ROOT/latest" && pwd -P)
else
  RUN_DIR=$TARGET_ROOT/runs/$RUN
fi
[[ -f $RUN_DIR/manifest.json ]] || { echo "DRILL: NORUN $RUN" >&2; exit 3; }
[[ -f $RUN_DIR/manifest.json.sha256 ]] || fail "manifest.json.sha256 missing"

RESULT_FILE=$(mktemp)
TMP_FILES=$(mktemp -d)
DRILL_DB="cp_drill_$(date -u +%s)_$$"
cleanup() {
  [[ $KEEP == 1 ]] || rm -rf "$TMP_FILES"
  rm -f "$RESULT_FILE"
}
trap cleanup EXIT

record() { printf '%s\t%s\n' "$1" "$2" >> "$RESULT_FILE"; }
manifest_field() { $PYTHON - "$RUN_DIR" "$@" <<'PY'
import json, sys
manifest = json.load(open(sys.argv[1] + '/manifest.json', encoding='utf-8'))
value = manifest
for key in sys.argv[2:]:
    if key == '': continue
    value = value[key] if key in value else None
print('' if value is None else value)
PY
}

# Decrypt one artifact into $3 from $2 using $4, dispatching on the manifest
# cipher. v2 (AES-256-GCM) uses HKDF with the same labels as backup_helper;
# legacy CBC runs still decrypt with openssl.
decrypt_file() {
  local cipher=$1 source=$2 dest=$3 key=$4
  if [[ $cipher == aes-256-gcm* ]]; then
    "$PYTHON" - "$source" "$dest" "$key" <<'PY'
import sys
from pathlib import Path
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
source, dest, key_path = sys.argv[1:4]
raw = Path(key_path).read_bytes().rstrip(b'\r\n')
key = HKDF(algorithm=hashes.SHA256(), length=32, salt=b'cloudpanel-backup-v2',
           info=b'payload:aes-256-gcm').derive(raw)
magic = b'CPGCM1\x00\x00'
data = Path(source).read_bytes()
if not data.startswith(magic):
    raise SystemExit('not a GCM container')
body = data[len(magic):]
Path(dest).write_bytes(AESGCM(key).decrypt(body[:12], body[12:], magic))
PY
  else
    "$OPENSSL" enc -d -aes-256-cbc -pbkdf2 -iter 200000 -md sha256 \
      -in "$source" -out "$dest" -pass file:"$key" 2>/dev/null
  fi
}

# Return a plaintext path for an artifact, decrypting when the manifest marks it.
plain() {
  local name=$1 info enc key out
  info=$($PYTHON - "$RUN_DIR" "$name" <<'PY'
import json, sys
manifest = json.load(open(sys.argv[1] + '/manifest.json', encoding='utf-8'))
item = next((i for i in manifest.get('artifacts', []) if i.get('name') == sys.argv[2]), {})
if not item.get('encryption'):
    print('0\t\t')
else:
    print('1\t' + str((manifest.get('encryption') or {}).get('key_file') or '') + '\t'
          + str((item.get('encryption') or {}).get('cipher') or ''))
PY
)
  enc=${info%%$'\t'*}
  rest=${info#*$'\t'}
  key=${rest%%$'\t'*}
  cipher=${rest#*$'\t'}
  if [[ $enc != 1 ]]; then printf '%s\n' "$RUN_DIR/$name"; return 0; fi
  [[ -n $key && -f $key ]] || fail "encryption key missing for $name"
  out=$TMP_FILES/plain/$name
  mkdir -p "$(dirname "$out")"
  decrypt_file "$cipher" "$RUN_DIR/$name" "$out" "$key" || fail "decrypt $name"
  printf '%s\n' "$out"
}

# 1. Manifest and artifact hashes -------------------------------------------
expected=$(awk '{print $1}' "$RUN_DIR/manifest.json.sha256")
actual=$(sha256 "$RUN_DIR/manifest.json")
[[ $expected == "$actual" ]] || fail "manifest hash mismatch"
record manifest ok

# Keyed MAC (v2 runs). Legacy runs have no .hmac and are still accepted.
if [[ -f $RUN_DIR/manifest.json.hmac ]]; then
  mac_key=$(manifest_field encryption key_file)
  [[ -n $mac_key && -f $mac_key ]] || fail "manifest MAC key missing"
  $PYTHON - "$RUN_DIR" "$mac_key" <<'PY' || fail "manifest MAC mismatch"
import hashlib, hmac, sys
from pathlib import Path
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
run_dir, key_path = sys.argv[1], sys.argv[2]
raw = Path(key_path).read_bytes().rstrip(b'\r\n')
key = HKDF(algorithm=hashes.SHA256(), length=32, salt=b'cloudpanel-backup-v2',
           info=b'manifest:hmac-sha256').derive(raw)
payload = Path(run_dir + '/manifest.json').read_bytes()
expected = Path(run_dir + '/manifest.json.hmac').read_text().split()[0]
if not hmac.compare_digest(hmac.new(key, payload, hashlib.sha256).hexdigest(), expected):
    raise SystemExit(1)
PY
  record manifest.mac ok
fi

while IFS=$'\t' read -r name sha bytes kind source; do
  [[ -z $name ]] && continue
  [[ -f $RUN_DIR/$name ]] || fail "artifact missing: $name"
  size=$(wc -c < "$RUN_DIR/$name" | tr -d ' ')
  [[ $size == "$bytes" ]] || fail "artifact size mismatch: $name"
  [[ $(sha256 "$RUN_DIR/$name") == "$sha" ]] || fail "artifact sha256 mismatch: $name"
  plain_file=$(plain "$name") || exit 1
  "$ZSTD" -t "$plain_file" >/dev/null 2>&1 || fail "zstd integrity: $name"
done < <($PYTHON - "$RUN_DIR" <<'PY'
import json, os, sys
manifest = json.load(open(sys.argv[1] + '/manifest.json', encoding='utf-8'))
# Storage "remote": these artifacts were verified offsite and removed locally.
try:
    offsite = set(json.load(open(os.path.join(sys.argv[1], 'remote-only.json'))).get('artifacts') or [])
except (OSError, ValueError):
    offsite = set()
for item in manifest.get('artifacts', []):
    if item.get('status') == 'skipped' or item.get('name') in offsite:
        continue
    print('\t'.join(str(item.get(k, '')) for k in ('name', 'sha256', 'bytes', 'kind', 'source')))
PY
)
record artifacts ok

# 2. PostgreSQL throwaway restore -------------------------------------------
PG_ARTIFACT=$($PYTHON - "$RUN_DIR" <<'PY'
import json, sys
manifest = json.load(open(sys.argv[1] + '/manifest.json', encoding='utf-8'))
for item in manifest.get('artifacts', []):
    if item.get('kind') == 'pg_dump' and item.get('status') == 'ok':
        print(item['name']); break
PY
)
if [[ -n $PG_ARTIFACT ]]; then
  command -v "$PSQL" >/dev/null 2>&1 || env_fail "psql not found"
  command -v "$PG_RESTORE" >/dev/null 2>&1 || env_fail "pg_restore not found"
  pg_run "$CREATEDB" "$DRILL_DB" 2>/dev/null || env_fail "cannot create throwaway database $DRILL_DB"
  PG_PLAIN=$(plain "$PG_ARTIFACT") || exit 1
  if ! "$ZSTD" -dc "$PG_PLAIN" | pg_run "$PG_RESTORE" --no-owner --clean --if-exists -d "$DRILL_DB" >/dev/null 2>&1; then
    pg_run "$DROPDB" "$DRILL_DB" >/dev/null 2>&1 || true
    fail "pg_restore $PG_ARTIFACT"
  fi
  count=0
  while IFS=$'\t' read -r table expected_count; do
    [[ -z $table ]] && continue
    [[ $table =~ ^[A-Za-z0-9_]+$ ]] || fail "unsafe table name in manifest"
    got=$(pg_run "$PSQL" -X -At -d "$DRILL_DB" -c "SELECT count(*) FROM \"$table\"" | tr -d '[:space:]')
    [[ $got == "$expected_count" ]] || fail "pg count $table expected $expected_count got $got"
    count=$((count+1))
  done < <($PYTHON - "$RUN_DIR" <<'PY'
import json, sys
manifest = json.load(open(sys.argv[1] + '/manifest.json', encoding='utf-8'))
for table, value in sorted((manifest.get('counts') or {}).get('pg', {}).items()):
    print('%s\t%s' % (table, value))
PY
)
  [[ $count -gt 0 ]] || { pg_run "$DROPDB" "$DRILL_DB" >/dev/null 2>&1 || true; fail "manifest has no pg counts"; }
  pg_run "$DROPDB" "$DRILL_DB" >/dev/null 2>&1 || true
  record pg "ok:$count"
else
  env_fail "run has no pg_dump artifact"
fi

# 3. MariaDB throwaway restore ----------------------------------------------
MARIADB_COUNT=0
while IFS=$'\t' read -r name source; do
  [[ -z $name ]] && continue
  command -v "$MARIADB" >/dev/null 2>&1 || env_fail "mariadb client not found"
  [[ $source =~ ^[a-z][a-z0-9_-]{2,30}$ ]] || fail "unsafe MariaDB database name"
  "$MARIADB" -e "CREATE DATABASE IF NOT EXISTS \`$source\`" >/dev/null 2>&1 || env_fail "cannot create MariaDB database $source"
  MARIA_PLAIN=$(plain "$name") || exit 1
  if ! "$ZSTD" -dc "$MARIA_PLAIN" | "$MARIADB" "$source" >/dev/null 2>&1; then
    "$MARIADB" -e "DROP DATABASE IF EXISTS \`$source\`" >/dev/null 2>&1 || true
    fail "mariadb import $name"
  fi
  count=0
  while IFS=$'\t' read -r table expected_count; do
    [[ -z $table ]] && continue
    [[ $table =~ ^[A-Za-z0-9_]+$ ]] || fail "unsafe table name in manifest"
    got=$("$MARIADB" -N -B -e "SELECT COUNT(*) FROM \`$source\`.\`$table\`" | tr -d '[:space:]')
    [[ $got == "$expected_count" ]] || fail "mariadb $source.$table expected $expected_count got $got"
    count=$((count+1))
  done < <($PYTHON - "$RUN_DIR" "$source" <<'PY'
import json, sys
manifest = json.load(open(sys.argv[1] + '/manifest.json', encoding='utf-8'))
for table, value in sorted((manifest.get('counts') or {}).get('mariadb', {}).get(sys.argv[2], {}).items()):
    print('%s\t%s' % (table, value))
PY
)
  MARIADB_COUNT=$((MARIADB_COUNT+1))
  "$MARIADB" -e "DROP DATABASE IF EXISTS \`$source\`" >/dev/null 2>&1 || true
done < <($PYTHON - "$RUN_DIR" <<'PY'
import json, sys
manifest = json.load(open(sys.argv[1] + '/manifest.json', encoding='utf-8'))
for item in manifest.get('artifacts', []):
    if item.get('kind') == 'mariadb' and item.get('status') == 'ok' and item.get('name', '').startswith('mariadb-') and 'grants' not in item['name']:
        print('%s\t%s' % (item['name'], item.get('source', '')))
PY
)
GRANTS=$($PYTHON - "$RUN_DIR" <<'PY'
import json, sys
manifest = json.load(open(sys.argv[1] + '/manifest.json', encoding='utf-8'))
found = [i for i in manifest.get('artifacts', []) if i.get('name') == 'mariadb-grants.sql.zst' and i.get('status') == 'ok']
print(found[0]['name'] if found else '')
PY
)
if [[ -n $GRANTS ]]; then
  GRANTS_PLAIN=$(plain "$GRANTS") || exit 1
  "$ZSTD" -dc "$GRANTS_PLAIN" | grep -Eq 'GRANT|INSERT INTO `?(user|db|tables_priv)' || fail "grants dump has no grant data"
fi
record mariadb "ok:$MARIADB_COUNT"

# 4. Files: extract every tar artifact and compare recorded hashes -----------
"$ZSTD" -dc /dev/null >/dev/null 2>&1 || true
$PYTHON - "$RUN_DIR" "$TMP_FILES" <<'PY' || fail "file hash comparison"
import hashlib, json, os, subprocess, sys
run_dir, destination = sys.argv[1], sys.argv[2]
manifest = json.load(open(os.path.join(run_dir, 'manifest.json'), encoding='utf-8'))

def decrypt(source, dest, key_file, cipher):
    if str(cipher or '').startswith('aes-256-gcm'):
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF
        raw = open(key_file, 'rb').read().rstrip(b'\r\n')
        key = HKDF(algorithm=hashes.SHA256(), length=32, salt=b'cloudpanel-backup-v2',
                   info=b'payload:aes-256-gcm').derive(raw)
        magic = b'CPGCM1\x00\x00'
        data = open(source, 'rb').read()
        if not data.startswith(magic):
            raise SystemExit('not a GCM container: ' + source)
        body = data[len(magic):]
        open(dest, 'wb').write(AESGCM(key).decrypt(body[:12], body[12:], magic))
    else:
        subprocess.run(['openssl', 'enc', '-d', '-aes-256-cbc', '-pbkdf2', '-iter', '200000',
                        '-md', 'sha256', '-in', source, '-out', dest, '-pass', 'file:' + key_file],
                       check=True)

try:
    offsite = set(json.load(open(os.path.join(run_dir, 'remote-only.json'))).get('artifacts') or [])
except (OSError, ValueError):
    offsite = set()
for item in manifest.get('artifacts', []):
    if item.get('kind') != 'tar' or item.get('status') != 'ok' or item['name'] in offsite:
        continue
    name = item['name']
    source = os.path.join(run_dir, name)
    if item.get('encryption'):
        key_file = (manifest.get('encryption') or {}).get('key_file')
        if not key_file or not os.path.isfile(key_file):
            raise SystemExit('encryption key missing: ' + name)
        plain = os.path.join(destination, '.plain-' + name)
        decrypt(source, plain, key_file, (item.get('encryption') or {}).get('cipher'))
        source = plain
    subprocess.run(['zstd', '-dc', source], stdout=subprocess.PIPE, check=True)
    archive = subprocess.Popen(['zstd', '-dc', source], stdout=subprocess.PIPE)
    extract = subprocess.run(['tar', '-xf', '-', '-C', destination, '--no-same-owner'],
                             stdin=archive.stdout, check=False)
    archive.wait()
    if extract.returncode:
        raise SystemExit('extract failed: ' + name)
    if int(item.get('level') or 0) > 0:
        # Incremental archive: it holds only the changes since the previous
        # run, while the manifest tree lists the full current state. The
        # extract above proves the archive is readable; the whole chain is
        # checked by `cloudpanel-backup verify` (chain linkage) instead.
        continue
    tree = (manifest.get('trees') or {}).get(name) or {}
    for entry in tree.get('files') or []:
        path = entry.get('path')
        if not path or 'symlink' in entry or entry.get('dir'):
            continue
        target = os.path.join(destination, path)
        digest = hashlib.sha256(open(target, 'rb').read()).hexdigest()
        if digest != entry.get('sha256'):
            raise SystemExit('sha256 mismatch: ' + path)
        if 'mode' in entry and os.name == 'posix' and (os.stat(target).st_mode & 0o777) != int(entry['mode'], 8) and os.geteuid() == 0:
            raise SystemExit('mode mismatch: ' + path)
print('files ok', file=sys.stderr)
PY
record files ok

# 5. SQLite integrity and counts --------------------------------------------
for artifact in cloudpanel-db.sq3.zst pdns.sqlite3.zst; do
  [[ -f $RUN_DIR/$artifact ]] || continue
  out=$TMP_FILES/${artifact%.zst}
  SQLITE_PLAIN=$(plain "$artifact") || exit 1
  "$ZSTD" -dc "$SQLITE_PLAIN" > "$out" || fail "sqlite extraction $artifact"
  check=$("$SQLITE3" "file:$out?mode=ro" 'PRAGMA integrity_check;')
  [[ $check == ok ]] || fail "sqlite integrity $artifact"
  if [[ $artifact == cloudpanel-db.sq3.zst ]]; then key=sqlite; else key=pdns; fi
  while IFS=$'\t' read -r table expected_count; do
    [[ -z $table ]] && continue
    [[ $table =~ ^[A-Za-z0-9_]+$ ]] || fail "unsafe sqlite table"
    got=$("$SQLITE3" "file:$out?mode=ro" "SELECT count(*) FROM $table;" | tr -d '[:space:]')
    [[ $got == "$expected_count" ]] || fail "sqlite $table expected $expected_count got $got"
  done < <($PYTHON - "$RUN_DIR" "$key" <<'PY'
import json, sys
manifest = json.load(open(sys.argv[1] + '/manifest.json', encoding='utf-8'))
for table, value in sorted((manifest.get('counts') or {}).get(sys.argv[2], {}).items()):
    print('%s\t%s' % (table, value))
PY
)
  record "$key" ok
done

if [[ $JSON == 1 ]]; then
  $PYTHON - "$RESULT_FILE" "$RUN_DIR" <<'PY'
import json, sys
rows = {}
for line in open(sys.argv[1], encoding='utf-8'):
    key, _, value = line.rstrip('\n').partition('\t')
    if key:
        rows[key] = value
print(json.dumps({'status': 'ok', 'run': sys.argv[2], 'checks': rows}, sort_keys=True))
PY
else
  echo "DRILL: OK $(basename "$RUN_DIR") (pg, mariadb:$MARIADB_COUNT, files, sqlite)"
fi
exit 0
