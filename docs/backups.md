# Backups and restore (M1)

## What is covered

One run stages these artifacts under `/var/backups/cloudpanel/runs/<UTC>/`:

| Artifact | Source |
|---|---|
| `control-db.dump.zst` | `pg_dump -Fc cloudpanel_control`, zstd |
| `mariadb-<db>.sql.zst` | per-database `mariadb-dump --single-transaction --routines --events --triggers` |
| `mariadb-grants.sql.zst` | named MySQL grant tables only (never `--all-databases`) |
| `cloudpanel-db.sq3.zst` | CloudPanel `db.sq3` through the SQLite backup API |
| `pdns.sqlite3.zst` | PowerDNS sqlite through the SQLite backup API |
| `site-<unit>.tar.zst` | one per site: `/home/ks<hex>/{htdocs,storage}`, `/opt/cloudpanel-sites/<x>` + `/opt/cloudpanel-releases/<x>`, legacy demo docroots (generation 2; see "Backup manager") |
| `mail-<domain>.tar.zst` | one per mail domain: `/var/vmail/<domain>` (generation 2) |
| `sites.tar.zst` | generation 1 only: all of the above site roots in one archive (old runs still list, verify and restore) |
| `configs.tar.zst` | nginx/php/systemd/sudoers/logrotate/cron/tmpfiles/hosts |
| `secrets.tar.zst` | token, MariaDB admin cnf, local CA/leaf keys (mode 0600) |
| `api.tar.zst` | control-api code and bundle (venv excluded) |
| `accounts.json.zst` | Linux site accounts (name, uid/gid, home, shell, groups, locked flag, home directory skeleton) and the host's name↔id table; never a password hash (2026-12-13) |

Site units are enumerated at run time from managed `/home/ks<hex>/htdocs` roots
(the same way `/home/ks<hex>/storage` is found), so a PHP document root is in
the archive and can be restored per site. Expect the artifact to grow with
normal site content; the manifest caps only the *index* per tree, not the tar.

Excluded by default: `etc/nginx/geoip`, `opt/cloudpanel-control/venv`,
`home/clp/htdocs/app/files`, `home/clp/backups`, `var/backups`, Docker rootfs.
Docker images are recorded by reference in the manifest, not stored.

### CloudPanel's own snapshot tree (`/home/clp/backups`)

CloudPanel's GUI keeps its own snapshots there (cron.d/clp `04:15 UTC`,
`2026-11-19_04-15-01/app/files/...`, ~698 MB, including site `.env` files).
Decision: **excluded** from the encrypted chain — including it would duplicate
hundreds of MB per run on the same LUN — and protected by modes instead. The tree is
`clp:clp 0700/0600` (owner-only); `cloudpanel-backup-modes.timer` re-applies
that daily at `04:45 UTC` because the GUI recreates directories with 775/770.
Only mode/owner metadata changes; file contents and the restore path are
untouched, so the CloudPanel UI still lists and restores them.

Monitoring treats the tree as an **optional** source, not a required one:
exporter metric `clp_backup_age_seconds{source="clp_backups"}` (age from the
timestamped directory name, the tree is never walked), and the
`clp_backup_stale` warning at 14 days. It never feeds the hourly
`backup_stale` rule and no weekly artifact copies it.

Tar archives store owner names next to the ids since 2026-12-13 (manifest
`tar_owners: names`), so a rebuilt host with other system uids maps owners by
name; older numeric-only runs are mapped through the accounts table (or an
operator `--accounts-file`). The grants dump includes `global_priv` (MariaDB
accounts and password hashes). Full host rebuild: `cloudpanel-dr-restore`,
see docs/runbook-backup-restore.md.

## Configuration

`/etc/cloudpanel-control/backup.json`, mode 0600 root. See
`ops/backup.example.json`. Unknown keys are rejected; a remote target with
`encrypt=false` is rejected.

**Encryption is optional and off by default (2026-11-25).** The superadmin turns
it on in the panel (Yedekler → Yedek şifreleme) with a passphrase of 12–256
characters; the API calls `cloudpanel-backup encryption-set` with the passphrase
on stdin. The helper derives `scrypt(passphrase, random 16-byte salt, N=2^15,
r=8, p=1)` and writes the 32-byte result as 64 hex characters to
`/etc/cloudpanel-control/backup-keys/<key_id>.key` (root 0600). The passphrase is
never stored or logged; `backup.json` gets `encrypt=true`, `encrypt_key` and
`encrypt_kdf` (algorithm, salt, cost, key_id). Every encrypted manifest carries
the same public KDF parameters under `encryption.kdf`.

- Turning encryption off only sets `encrypt=false`; key files stay, so earlier
  encrypted runs remain restorable. Re-enabling can reuse the last key.
- Changing the passphrase creates a new key file; old ones are never deleted.
- Remote targets still require encryption (the panel cannot turn it off then).
- New host: restore `backup.json`/runs, then recreate the key from the
  passphrase (CLI only, checks `key_id` and the manifest MAC):
  `printf '{"run":"latest","passphrase":"..."}' | sudo cloudpanel-backup key-restore`
  (type it in a root shell; do not leave it in shell history).
- Older runs made with a random key file (`/etc/cloudpanel-control/backup.key`,
  cp1 run 20261125T182941Z) have no `kdf`; they need that file itself.

Encrypted artifacts use **AES-256-GCM**. The key file is expanded with HKDF-SHA256 into two
independent subkeys: `payload:aes-256-gcm` for artifact encryption and
`manifest:hmac-sha256` for the keyed `manifest.json.hmac`. Explicit key
separation means a leak of the payload key does not let an attacker forge the
manifest (and vice versa). The container is `CPGCM1\0\0 || nonce(12) || tag+ct`;
tampering fails authentication instead of yielding plaintext.

Legacy runs encrypted with AES-256-CBC + PBKDF2 stay readable: decryption
dispatches on each artifact's `cipher` field, and the drill checks
`manifest.json.hmac` only when it exists. New runs never emit CBC. The manifest
records `encryption.key_id` (key fingerprint), `cipher` and `key_file` (path
only, never key bytes). Restore, `verify` and the drill decrypt before
zstd/database checks. The key is intentionally **not** part of any backup run
(it would be circular); keep an offline copy in the disaster-recovery kit.
The target interface now implements `s3` (and generic `rclone`) through one
rclone transport; `ftp`/`gdrive` reuse the same code path once their rclone
remote is configured. See **Offsite S3/MinIO** below.

### Offsite: hook and target path (no credentials wired)

Two extension points are supported, both without secrets in code or argv:

1. **`post_run_hook`** (implemented): absolute path of a root-owned executable
   that is started after a run is committed and pruned, as
   `post_run_hook <run_id> <run_root>` — no shell, minimal environment,
   best-effort. Kept for operators with an existing external copier.
2. **`target=s3`** (implemented): the helper uploads the committed run through
   rclone, verifies the remote copy, prunes per GFS and can restore or verify
   from the remote copy. A remote target requires `encrypt=true`; credentials
   live only in `/etc/cloudpanel-control/rclone.conf` (0600). See below.

Retention is GFS: daily 7, weekly 4, monthly 3, `keep_last` 2, `min_runs` 2.
A run younger than 26 h, a pinned run and the newest `keep_last` are never
pruned. A failed prune leaves all data in place.

## Helper contract

`/usr/local/sbin/cloudpanel-backup <verb>` takes **one** verb and one JSON object
on stdin. No path, identifier or secret is accepted in argv.

| Verb | Purpose |
|---|---|
| `run` | Closes `running` rows left by a killed run, then claims the oldest queued run (or creates a scheduled one), stages, commits, records, prunes. |
| `drain` | Queue-only sweep (2-minute timer; the only place queued verifies run): frees the slot of a killed run and executes every queued `verify-backup` job (bounded by `VERIFY_DRAIN_LIMIT`) and makes each job terminal. Always exits 0; a corrupt artifact is recorded on the run/job and raised by monitoring, not as a unit failure. |
| `list` | Read-only run index from the target directory. |
| `verify` | Manifest hash, artifact size/sha256, `zstd -t`, `pg_restore -l`, `tar -tf`, SQLite `integrity_check`. |
| `backfill` | Bounded, idempotent repair of the derived index: rebuilds `backup_site_coverage` from any manifest that has a `sites.tar.zst` tree and fills a missing `backup_artifacts.encryption` from the artifact or manifest cipher. Never copies/deletes artifacts and never invents coverage for a run without a sites artifact. Optional stdin `{"limit": N}` (default 200, cap 1000). |
| `restore` | Verified per-artifact restore into PG, MariaDB or a directory. `confirm` must equal the run id. Incremental artifacts are replayed from their full archive with `tar --listed-incremental=/dev/null`. |
| `config-get` / `config-set` | Backup manager schedule + settings (see "Backup manager"). `config-set` validates, writes `backup.json` (0600) and rewrites the timer drop-in. |
| `schedule-apply` | Deploy hook: (re)write the timer drop-in from `backup.json`. Not in sudoers. |
| `delete-runs` | Chain-aware delete of whole runs, local and remote. Exit 4 + `has_dependents` when kept incrementals depend on the selection. |
| `restore-run` | Backup manager restore: scope `all`/`subscription`/`site`/`database`/`mail`. |
| `site-artifact-copy` | Customer download: `{run_id, site_id, part}`; re-derives the site's own artifact, refuses incremental file deltas (`incremental_files`) and remote-only artifacts (`remote_only`), decrypts into the download spool. |

Exit codes: 0 success, 1 failed/corrupt, 2 invalid input/config, 3 run not
found, 4 another backup/restore holds the lock. The lock is
`/run/lock/cloudpanel-backup.lock` (flock, 0600, no-follow). Restore uses a
separate lock and refuses to run during a backup.

A terminal never delivers EOF, so `run`, `restore` and `prune` fail fast with
`invalid_input` when stdin is a TTY instead of blocking on a read. `list`,
`verify` and `drain` treat a TTY as an empty object and use the host config.
Piped JSON and `/dev/null` behave exactly as before.

### Verify-job environment requirements

Both the weekly drill (`cloudpanel-backup-verify.service`) and the queue
sweeper (`cloudpanel-backup-verify-queue.timer` → `cloudpanel-backup drain`)
run as **root** under systemd with `ProtectSystem=full`,
`ProtectHome=read-only` and `PrivateTmp=true`. A verify therefore needs:

- **argv/stdin**: exactly one verb; no path, id or secret in argv. `drain`
  reads an empty stdin and loads `/etc/cloudpanel-control/backup.json` itself.
- **PATH/tools** resolvable from the unit environment
  (`/usr/sbin:/usr/bin:/sbin:/bin`): `psql` and `runuser` for state
  bookkeeping, plus `zstd`, `pg_restore`, `tar`, `sqlite3` and `sha256sum`
  (and `rclone` only for `verify --from remote`).
- **Read access** to `/etc/cloudpanel-control/backup.json`,
  `/etc/cloudpanel-control/backup.key` (0600 root, referenced by the manifest)
  and `/var/backups/cloudpanel` (`runs/`, `latest`, `manifest.json{,.sha256,.hmac}`).
- **Writable `/run/lock`** for the shared flock; `PrivateTmp` supplies a
  writable `/tmp` for transient decryption, so no other path is written.
- **Database**: `runuser -u postgres -- psql -d cloudpanel_control` over the
  local Unix socket, using peer auth only (no password, no env DSN). The
  working directory is `/`, so no relative path is ever resolved.
- **State written on completion**: `backup_runs.verified_at`,
  `verify_detail`, `status=verified|failed` + `error_code='verify_failed'`,
  and the queued job's `result={"status":…,"detail":…}` with the real cause
  redacted (`token|password|secret|authorization|…=…` → `<redacted>`,
  control bytes stripped, 300-char bound).

Queued verify jobs survive a control-API restart: the API never fails
`verify-backup` or `backup-run` rows on startup, and the 2-minute
`cloudpanel-backup-verify-queue.timer` executes anything still queued. A verify
that was already marked failed by a restart is **requeued**, not retried
forever: recovery applies only to idempotent operations (`verify-backup`), runs
once per startup, and increments `recovery_count`/`attempts` in the job payload
up to **2**. The third attempt is not made; the job stays `failed` with
`Restart recovery limit (2) reached; inspect the backup run and retry manually`.
The same bound applies to a verify that stayed `running` for more than 2 hours
(abandoned worker). Each change is logged as
`restart recovery requeued job=… run=… recovery_count=…`; a job whose run is
already verified is closed as `already verified; no duplicate verify
scheduled`, and a second queued verify for the same run is deduplicated.
Non-idempotent work (restore, prune, database mutation) is never requeued — it
stays failed for an operator to inspect. Older builds overwrote the payload and
lost `run_id`; `scripts/requeue-verify-jobs.py` (installed as
`/usr/local/lib/cloudpanel/requeue_verify_jobs.py`) is the documented one-off
that pairs those legacy rows with the oldest unverified runs. A failed verify
raises the `backup_verify_failed` critical alert whose summary contains the
redacted cause and the remedy (`sudo cloudpanel-backup verify`), and the alert
clears as soon as the newest `verify-backup` job succeeds.

Staging is `runs/.incoming-<snapshot>-<id>/` on the same filesystem as the final
run. Every artifact is written to `.part`, fsynced and renamed; the manifest and
`manifest.json.sha256` are written last; the **directory rename is the commit
point**. A crash before it leaves no run directory and does not move `latest`.

## Target abstraction

`services/control-api/backup_targets/` implements the contract
`preflight/put/get/list/stat/delete`. Keys are relative (`runs/<ts>/<artifact>`);
`..`, absolute keys and symlinks are rejected. `LocalTarget` writes atomically and
only deletes a directory that contains a manifest. `S3Target` (alias of
`RcloneTarget`) is implemented; `FtpTarget` and `GdriveTarget` remain
config-file-driven stubs until an operator enables their rclone remote.

Secrets never appear in argv, the manifest, logs or the API. MariaDB credentials
are copied to a 0600 temporary file for one call and unlinked. Manifests store
only names, sizes, hashes and modes; every `tar` artifact lists all of its
members under `trees`, including single-file sources and directory entries
(`"dir": true`, no hash).

## Alerts

`GET /admin/backups` exposes `backup_freshness` (and the same object as
`status`): `last_success_at`, `age_seconds`, `stale` at 26 h, `last_status`,
`last_error_code`. Monitoring owns delivery; M1 does not send webhooks. The unit
carries `OnFailure=cloudpanel-alert@%n.service` for the M2 notifier.

## Scheduled verify drill

`cloudpanel-backup-verify.timer` runs `cloudpanel-backup verify` on the newest
run every **Sunday 04:30 UTC** (±30 min jitter, `Persistent=true`). The unit is
`cloudpanel-backup-verify.service`; `verify` defaults to `latest`, reads an
empty JSON object from `StandardInput=null`, re-checks the manifest hash,
artifact sizes/sha256, `zstd -t`, `pg_restore -l`, `tar -tf` and SQLite
`integrity_check`, and records `verified_at`. Any non-zero exit triggers
`OnFailure=cloudpanel-alert@%n.service`, which inserts a `critical`
`systemd_failure` alert (fingerprint per unit, 1 h notification cooldown).
Prove it now: `sudo systemctl start cloudpanel-backup-verify.service` then
`journalctl -u cloudpanel-backup-verify.service -n 20`.

API-triggered verifies are jobs, not drill runs. They are executed by
`cloudpanel-backup drain`, which `cloudpanel-backup-verify-queue.timer` calls
every 2 minutes (`OnBootSec=2min`, `OnUnitActiveSec=2min`); the backup unit
itself never drains, so a queued verify cannot replace the nightly run. This closes the systemd coalescing
race: a verify enqueued while a sweep is already running is picked up by the
next tick instead of waiting for a restart. Inspect it with
`systemctl list-timers cloudpanel-backup-verify-queue.timer` and
`journalctl -u cloudpanel-backup-verify-queue.service -n 20`.

## Turkish UI copy

Tab `Yedekler`; states `Sırada · Çalışıyor · Başarılı · Başarısız · Doğrulandı ·
Saklama dışı`; actions `Şimdi yedek al`, `Yenile`, `Doğrula`; banner
`Son yedek 26 saatten eski. Yedekleri kontrol edin.`; error text
`Yedek alınamadı: disk alanı yetersiz.` / `Hedef yazılamıyor.` /
`Yedek zaten çalışıyor.`

## Tests

Unit tests use a recording executor and temporary trees; migration and API tests
use the throwaway `_test` schema. The drill runs real `pg_restore`/`mariadb`
against throwaway databases and extracts file archives to `mktemp -d`:

```
ops/backup-drill.sh --run latest --target-root /var/backups/cloudpanel --json
```

## Drill: PostgreSQL restore user and cipher dispatch (2026-11-20)

`cloudpanel-backup-drill` runs as root, but PostgreSQL peer authentication only
accepts the `postgres` OS user. Every PG client (`createdb`, `pg_restore`,
`psql`, `dropdb`) therefore runs through `runuser -u postgres --`
(`PG_USER`, override only if the cluster is named differently). A root-owned
`createdb` fails with `Peer authentication failed` and aborts the drill with
exit 2.

The drill dispatches decryption per artifact on the manifest `cipher` field:
`aes-256-gcm+hkdf-sha256-v2` is decrypted with HKDF-SHA256 subkeys
(`payload:aes-256-gcm`) and the `CPGCM1\0\0` container, legacy
`aes-256-cbc+pbkdf2-sha256-*` runs with openssl PBKDF2. This is what lets one
binary prove the newest GCM run and an older CBC run:

```
sudo cloudpanel-backup-drill --run latest --json
sudo cloudpanel-backup-drill --run 20261120T134510Z --json   # CBC run
```


## Offsite S3/MinIO (rclone transport, 2026-11-20)

One pinned static `rclone` binary (`v1.76.0`, sha256 in
`ops/install-rclone.sh`) is the only transport. S3/MinIO, SFTP/FTP and Google
Drive therefore share `services/control-api/backup_targets/rclone.py`; no
provider SDK is added to the API tree. Install/upgrade with
`sudo /usr/local/sbin/cloudpanel-install-rclone`; the deploy script calls it.
`ops/rclone.conf.example` documents the remote blocks.

The installer verifies integrity on every run, including when `rclone version`
already matches the pin: the archive sha256 is checked, the extracted binary is
hashed, and the hash is recorded in `/usr/local/lib/cloudpanel/rclone.sha256`
(0644). A repeat install exits 0 only when that sidecar still matches the
installed binary; a mismatched installed binary is not replaced unless
`--force` is passed, and an unverified archive is never installed.

### Configuration

```json
{
  "target": {"name": "s3", "remote": "minio", "bucket": "cloudpanel-backups",
             "path": "cloudpanel", "path_style": true,
             "config": "/etc/cloudpanel-control/rclone.conf",
             "retries": 4, "retry_delay": 1, "bandwidth": "20M"},
  "s3": {"endpoint": "https://s3.example.net", "bucket": "cloudpanel-backups",
         "region": "us-east-1", "path_style": true},
  "keep_remote": {"daily": 7, "weekly": 4, "monthly": 3,
                  "keep_last": 2, "min_runs": 2},
  "prune_remote": true,
  "verify_remote_after_upload": true,
  "encrypt_upload": true,
  "encrypt": true,
  "encrypt_key": "/etc/cloudpanel-control/backup.key"
}
```

- `target.remote` names the block in `rclone.conf`; `bucket` + `path` produce
  the remote object prefix. Internal keys stay `runs/<snapshot>/<file>`; the
  remote layout is `<bucket>/<path>/<snapshot>/<file>` (no extra `runs/`).
- `s3.*` is merged into `target` when `name=s3`, so an operator may keep
  endpoint/bucket/region/path-style in one place. `path_style=true` adds
  `--s3-force-path-style` (MinIO, Ceph, most gateways).
- `keep_remote` defaults to `retention`. `prune_remote=false` keeps every
  remote run while local GFS still runs.
- `encrypt_upload` must stay `true` for a remote target: artifacts are already
  AES-256-GCM with the local key; the remote never sees plaintext.
- `verify_remote_after_upload=true` re-reads each object (size + SHA-256; rclone
  streams `cat` when the backend exposes no SHA-256) before the run is marked
  `succeeded`. A mismatch deletes that remote object and fails the upload.

### Run, verify, prune, restore

| Verb | Offsite behaviour |
|---|---|
| `run` | Local staging → local verify → commit → upload artifacts → upload `manifest.json{,.sha256,.hmac}` last → remote verify → local GFS prune → remote GFS prune. |
| `verify` with `{"from":"remote"}` | Downloads the run and checks manifest hash + MAC, artifact sha256, zstd, `pg_restore -l`, `tar -tf`, SQLite integrity. |
| `prune` | Applies `retention` to the local tree and `keep_remote` to the remote tree; never deletes a local run whose remote `manifest.json` is absent. |
| `restore` with `--from remote` | Downloads and verifies the run, then restores PG/MariaDB/files exactly like a local run. |

Upload ordering is deliberate: the remote manifest is the commit point for the
offsite copy. A failure before it returns `status=partial`,
`error_code=remote_incomplete`; the local run is kept, `latest` stays on it, and
no prune runs. The next successful run is a clean restart (rclone overwrites the
same keys). Never delete a local run until its remote manifest is verified.

Every rclone invocation carries bounded connection flags
(`--contimeout=<connect_timeout>s`, `--low-level-retries`, `--retries`), so a
stopped or unreachable target fails in seconds instead of stalling on rclone's
default retry ladder. `GET /admin/backups/remote` then returns a clear
`remote_unavailable` (or `remote_bucket_missing` / `remote_auth_failed`) error
instead of hanging; the same applies to `remote-pull`. With the default local
target the endpoint returns `configured=false` and an empty run list.

### RPO / RTO

- **RPO** equals the schedule interval (default daily 03:40 UTC, ±10 min) plus
  the run duration; the offsite copy is as fresh as the last `succeeded` run.
  `partial` and `failed` runs do not advance the remote manifest.
- **RTO (files/PG/MariaDB)** is dominated by the download of the run plus
  database import. Measure with the drill on the real link:
  `time sudo cloudpanel-backup-drill --run latest --json` after a
  `cloudpanel-restore --from remote --run <snapshot> --dry-run` fetch.
  Keep the backup key offline: without it the remote ciphertext is unreadable.

### Offsite verification and alerts

Weekly `cloudpanel-backup-verify.timer` verifies the local newest run. Add a
remote check after each offsite run (or in monitoring):

```
sudo env CLOUDPANEL_BACKUP_CONFIG=/etc/cloudpanel-control/backup.json   sh -c 'echo "{\"from\":\"remote\"}" | cloudpanel-backup verify'
```

`backup_freshness` is the same signal for local and remote runs; a stale or
`partial` run raises the existing `systemd_failure` critical alert through
`OnFailure=cloudpanel-alert@%n.service`. `journalctl -u cloudpanel-backup`
never contains credential values — rclone is invoked with `--config <path>`
only, and any backend text is scrubbed/redacted.

### Credential rotation

1. Create the new access key in the provider (same bucket/policy).
2. Replace `access_key_id`/`secret_access_key` in
   `/etc/cloudpanel-control/rclone.conf` atomically (`install -m 600`).
3. `sudo rclone --config /etc/cloudpanel-control/rclone.conf lsd <remote>:`.
4. Run a manual backup (`sudo systemctl start cloudpanel-backup.service`) and a
   remote verify; only then revoke the old key.
5. Rotate `backup.key` with a new key id: old runs stay readable with the old
   key file, so keep archived keys until every retained run has aged out.

### Local MinIO lab and failure injection

MinIO community images/binaries were withdrawn upstream; `ops/minio-lab.sh`
pins the last static release (`RELEASE.2025-09-07T16-13-09Z`, sha256) and runs
it in Docker on `127.0.0.1:9000`. Credentials are generated once into
`/etc/cloudpanel-control/minio-lab.env` (0600) and never printed.

```
sudo ops/minio-lab.sh start
sudo ops/offsite-s3-test.sh          # stops MinIO at the end
sudo ops/minio-lab.sh stop
```

`ops/offsite-s3-test.sh` resets only its own lab bucket (`OFFSITE_RESET=1`,
default) and test root, then performs: two real backups to S3, remote sha256/zstd/
GCM/MAC verification, GFS prune of the older remote run, deletion of the local
copy, fetch from remote only, and the full `cloudpanel-backup-drill` (PG,
MariaDB, files, SQLite). It then injects a missing bucket and wrong credentials
and asserts `remote_bucket_missing` / `remote_auth_failed`.

Other failure modes are covered by tests and recover as follows:

| Failure | Expected |
|---|---|
| Endpoint down before preflight | `failed`, `remote_unavailable`/`target_unwritable`; no local run written. |
| Endpoint drops mid-upload | retries with backoff; if still failing, `partial` + `remote_incomplete`, local run kept, no prune. |
| Bucket missing | `remote_bucket_missing`; no run marked succeeded. |
| Wrong credentials | `remote_auth_failed`; no retry loop. |
| Checksum mismatch | offending remote object deleted, `sha256_mismatch`/`verify_failed`. |
| Disk full | `insufficient_space` before staging (local guard). |
| Stale/failed remote | `backup_freshness` stale + `OnFailure` critical alert. |

### FTP/SFTP/GDrive

Use `target.name="rclone"` and the corresponding rclone block; the helper code
path is identical. Only the remote block changes:

```
[offsite-sftp]
type = sftp
host = backup.example.net
user = cloudpanel
key_file = /etc/cloudpanel-control/id_ed25519
known_hosts_file = /etc/cloudpanel-control/known_hosts

[offsite-ftp]
type = ftp
host = backup.example.net
user = cloudpanel
pass = REPLACE
tls = true
```

## Granular restore (per site, per file, per database)

The backup shown above is host-wide, but a restore is scoped to one site. The
root helper (`/usr/local/sbin/cloudpanel-backup`) is the only process that reads
an artifact; the web process only queries the derived index and polls a job.

### What the run index stores

After a committed run the helper writes
`backup_site_coverage(run_id, site_id, artifact, files, bytes, truncated)` from
the manifest's `trees` (migration 031). New runs derive coverage **before** the
commit and write it in the same PostgreSQL transaction as `backup_runs` and
`backup_artifacts`, so a visible run can never answer "does it contain this
site?" with an empty index. A site is visible in a run when any archive member
is under one of its roots:

| Site kind | Roots |
|---|---|
| PHP | `/home/ks<hex>/htdocs/<domain>` and `/home/ks<hex>/storage` |
| Node/Python/.NET | `/opt/cloudpanel-sites/<site uuid>` and `/opt/cloudpanel-releases/<site uuid>` |
| Legacy `php-demo` / `node-demo` | `/home/demophp/htdocs` / `/home/demonode/htdocs` |

`truncated=true` means the manifest's per-tree file list hit its cap; counts are
an undercount, so the UI labels the run. The index is derived data: a failure to
write it never fails a durable backup.

A run whose manifest has no `sites.tar.zst` tree (for example a control-db-only
run) never gets per-site rows — coverage is not inferred from guesswork. Runs
committed before migration 031 (or with a missing derived row) are repaired with
`cloudpanel-backup backfill`; it reads only committed manifests, is idempotent
(`ON CONFLICT` upsert) and bounded by `limit`, and it also fills a NULL
`backup_artifacts.encryption` from the artifact or run-level cipher.

### Encryption display

The artifacts endpoint normalises the stored value before rendering it. A flat
cipher string (current `aes-256-gcm+hkdf-sha256-v2`, legacy
`aes-256-cbc+pbkdf2-sha256-200000`) means encrypted; the manifest
`{"enabled": bool, "cipher": str}` block is read by its `cipher` field; a
disabled block, an empty string or a NULL legacy row means **unencrypted** and
`downloadable=false`. The badge and the download button therefore agree:
encrypted-but-not-verified runs show the cipher and are downloadable only when
the run is completed and not pruned, while a legacy row with no cipher evidence
is never presented as encrypted. The helper still re-reads the signed manifest
on download and refuses plaintext regardless of what the row says.

### Restore prerequisites

A granular restore needs, in order: migration 031 applied; a completed,
non-pruned run with a snapshot; a coverage row for the target site (else
`409 This run does not contain the site`); for file restores a
`sites.tar.zst` coverage row; for database restores the matching
`mariadb-<db>.sql.zst` artifact; and a `confirm` value equal to the site
domain. The backup key must be readable by root at
`/etc/cloudpanel-control/backup.key`, and the restore spool
(`/var/lib/cloudpanel-restore`) must have room for a full decrypted copy plus
the pre-restore safety snapshot. Run `cloudpanel-backup backfill` after
upgrading a host whose runs predate coverage, then verify one run before
advertising granular restore.

### API surface

| Method and path | Role | Purpose |
|---|---|---|
| `GET /admin/backups/{run}/artifacts` | superadmin | manifest rows: size, hash, cipher, site count, downloadability |
| `GET /admin/backups/{run}/download/{artifact}` | superadmin | stream the **encrypted** artifact; refuses an unencrypted artifact |
| `GET /admin/backups/remote?prefix=runs` | superadmin | browse the configured S3/rclone target |
| `POST /admin/backups/remote/pull` | superadmin | fetch a remote run, verify it, adopt its index locally |
| `GET /sites/{site}/backups` | superadmin, reseller own, customer own | runs containing the site |
| `POST /sites/{site}/restore/preflight` | same readers | files/bytes, database availability, warnings, typed-confirm value |
| `POST /sites/{site}/restore` | superadmin, reseller own, customer own | files, database or both |
| `POST /sites/{site}/restore/file` | superadmin, reseller own, customer own | one file or directory |
| `POST /sites/{site}/restore/db` | superadmin, reseller own, customer own | one database |
| `GET /sites/{site}/restores` | same readers | recent restore jobs |
| `POST /sites/{site_id}/backups` | superadmin, reseller own, customer own | "Şimdi yedek al": queue a one-site full backup (202) |
| `GET /sites/{site_id}/backups/{run_id}/download?part=files\|db:<name>` | superadmin, reseller own, customer own | stream the site's own artifact, **decrypted** (still zstd) |
| `GET /admin/backups/restores` | superadmin | all recent restore jobs |

Every site/file restore body must carry `confirm` equal to the site domain; a
database restore carries the database name (the domain is still accepted from
older clients). A second
mutation for the same site while a restore job is `queued`/`running` returns
`409`. Admin artifact download is deliberately superadmin-only: a raw
`sites.tar.zst` spans every tenant. Customers read their own site history from
the domain detail's **Yedekler** tab; the main **Yedekler** menu stays the
superadmin host-wide view, and the admin page is never shown to them.

### Customer self-service (2026-12-16)

Customers manage backups of the sites they own from the domain detail's
**Yedekler** tab (same ownership rule as the read routes; a reseller still only
reaches their own customers' sites; legacy tokens are refused). Every action is
refused with `403` *"Abonelik veya site askıda…"* while the subscription or the
site's primary domain is suspended, and with `409` while the site is
pending/provisioning/deleting. Operators are not affected by suspension.

* **Restore** — the existing `restore`, `restore/file` and `restore/db` routes,
  unchanged safety: verify first, safety copy, typed confirmation, one active
  restore per site, audit line with `role`.
* **Download** — `GET /sites/{site_id}/backups/{run_id}/download?part=files`
  or `part=db:<name>`. Only the site's own per-site unit (`site-<unit>.tar.zst`,
  and only when coverage shows it holds exactly this one site; never the shared
  generation-1 `sites.tar.zst`/`sites-other.tar.zst`) or a dump of one of the
  site's own databases. The root verb `site-artifact-copy` re-derives the
  artifact name from the site row, checks the manifest hash and decrypts
  (AES-GCM v2 / legacy CBC) into the download spool; the file is streamed as
  `<domain>-<snapshot>-files.tar.zst` / `<domain>-<snapshot>-db-<name>.sql.zst`
  and unlinked after streaming. The files part of an **incremental** run is
  refused (`409`, it is only a delta: pick a full backup); database dumps are
  full in every run. A remote-only artifact returns `409` *"Bu yedek yalnızca
  uzak depolamada…"* (a superadmin can pull it back first). Audit:
  `backup.site.download`.
* **Şimdi yedek al** — `POST /sites/{site_id}/backups` queues a `backup_runs`
  row with `trigger='customer'` and `options.site_id` (migration 060 widens the
  trigger CHECK and indexes the site). The helper takes it as a **standalone
  full, local-only** run of that site's files unit and its own databases (no
  config, mail, grants, docker volumes or images), never moves `latest`, never
  advances `chains.json`/snar files (so it is never an incremental parent) and
  skips the offsite hook. Limits: one queued/running per site (`409`), at most
  3 per site per rolling 24 h (`429`; a run the unit never started does not
  count), and the server-wide one-active-run rule (`409` while another backup
  runs). After a customer run succeeds the helper keeps the newest **3** customer
  runs of that site and deletes the older ones (`prune_customer_runs`). Customer
  runs are excluded from the global GFS/max-full candidates
  (`_global_prune_candidates`). They are listed as **Müşteri yedeği**.

`GET /sites/{site}/backups` now also returns per run `trigger`, `backup_type`,
`storage`, `customer`, `incremental`, `remote_only` and `download`
(`{"files": bool, "databases": [...]}`), plus `can_download`, `suspended` and
`self_service` (`limit`, `used`, `remaining`, `active`, `keep`).

### Safety rules (fail closed)

1. **Verify first.** The selected artifacts (and only those) are checked against
   the manifest hash, the manifest MAC, AES-GCM decryption and `zstd -t`; a
   `sites.tar.zst` is also listed with `tar -tf`. Nothing is written before this
   passes.
2. **Pre-restore copy.** Current file roots are tarred to
   `/var/lib/cloudpanel-restore/safety/<site>/<UTC>-<token>/` (root 0700, last
   three kept). Database imports first write a `mariadb-dump` of the live
   database to `safety/<site>/pre-import/`. A single-file restore snapshots
   only that path. These safety copies are root-only, **plaintext** tar/dump
   snapshots for immediate rollback; they are not the encrypted offsite chain
   and must not be copied off the host.
3. **Jailed extraction.** Members are canonicalised (absolute paths, `..`,
   backslashes, NUL/control bytes rejected). Only roots belonging to the site
   are selected. Hard links, devices and FIFOs are rejected; symlinks are
   deferred until all regular files are written and may only point inside the
   same site root. Caps: 64 MiB per file, 4 GiB per site, 50 000 files.
4. **Atomic swap.** The staged tree is renamed over the target. A cross-mount
   spool falls back to a same-filesystem copy followed by `rename`. The previous
   tree is kept adjacent until the health check passes.
5. **Database order.** Pre-import dump → import → `information_schema` check.
   The rollback anchor is registered before the import starts.
6. **Health and rollback.** Missing file roots or a database that no longer
   answers fail the job; swaps are undone in reverse and, when a pre-import dump
   exists, it is re-imported (a database that did not exist before is dropped).
   If rollback itself fails the job reports `rollback_failed` and operators must
   inspect the maintenance marker directory.
7. **Locks.** `restore-site`, `restore-file` and `restore-db` take both
   `/run/lock/cloudpanel-restore.lock` and the backup lock, so a backup cannot
   read a half-swapped tree and two restores cannot overlap.
8. **No plaintext secrets leave the helper.** Download copies the ciphertext
   unchanged to a root-created, `controlapi`-readable spool under
   `/var/lib/cloudpanel-downloads`; the API streams and unlinks it. The helper
   refuses an unencrypted artifact. Restore decryption happens in the root
   process and staging is root-only.
9. **Audit.** Restore, file/database restore, artifact download and remote pull
   requests append one bounded JSON object to
   `/var/log/cloudpanel-audit/backup-restore.jsonl` (actor, role, site/run,
   artifact, size, hash; never a secret or plaintext payload), in addition to
   the durable `jobs` row.
10. **Maintenance marker.** Phase/status is written to the mirrored `jobs` row
   (`result.phases`) and to `/var/lib/cloudpanel-restore/state/<site>.json`, so
   the UI shows verification, safety, files, database, health and rollback and
   an operator can inspect a crashed restore. After a crash, the safety tar
   and any adjacent `.cp-pre-restore-*` directory next to a swapped root are
   the recovery anchors. Restore work runs in the control job queue, so it is
   serialised with provisioning/release jobs rather than competing with them.

### RPO and RTO

* **RPO** is the scheduled run interval: daily at `03:40 UTC` plus manual runs.
  A per-site restore can only return to a completed run, never to a point
  between runs. The pre-restore copy protects against a bad restore, not
  against data loss between backups.
* **RTO** is dominated by artifact verification and extraction, not by the UI.
  A single-file restore still verifies the shared `sites.tar.zst` before it
  extracts one member, so it is fast only while that archive is small. A small
  PHP site (a few hundred MB, one database) is minutes; a multi-GB site is
  bounded by decrypt + `zstd -dc` + tar + pre-import dump. Remote pulls add the
  transport time and a full `verify_run` before the run is adopted.

### Remote browse and pull

`remote-list` validates the prefix (`runs` or `runs/<UTC>`), groups objects by
snapshot and reports size/mtime. `remote-pull` downloads the manifest and every
artifact with per-object `sha256`, writes them under
`/var/backups/cloudpanel/runs/<snapshot>`, verifies the run, inserts a
`backup_runs` row with `target='remote'`, and records the site index. It never
sets `latest` and never prunes anything; retention remains the local policy.

### Operator commands

```
sudo cloudpanel-backup list </dev/null
sudo cloudpanel-backup verify </dev/null
sudo cloudpanel-backup remote-list <<< '{"prefix":"runs"}'
sudo cloudpanel-backup remote-pull <<< '{"run_id":"20261122T034002Z"}'
sudo cloudpanel-backup artifact-copy <<< '{"run_id":"<uuid>","artifact":"sites.tar.zst"}'
sudo cloudpanel-backup restore-site <<< '{"site_id":"<uuid>","run_id":"<uuid>","files":true,"db":true,"confirm":"example.com"}'
```
The last command also takes both locks and is the same path the API uses. Do not
put a root, jail, path or key path in the JSON: the helper ignores caller-supplied
destinations for these verbs.

## Backup manager (generation 2: full + incremental, 2026-12)

The superadmin page **Yedekler → Yedekleme Yöneticisi** is a Plesk-style
manager over the same engine. Generation-1 runs (one `sites.tar.zst`, no
`type` in the manifest) still list, verify and restore. They are treated as
full chains of length one.

### Units and content types

| Content (UI) | Key | Artifacts | Incremental |
|---|---|---|---|
| Yapılandırma | `config` | control-db, sqlite, pdns, configs, secrets, api, accounts | never (always full) |
| Posta mesajları | `mail` | `mail-<domain>.tar.zst` per `/var/vmail/<domain>` | yes |
| Kullanıcı dosyaları | `sites` | `site-<unit>.tar.zst` per site, `docker-volumes.tar.zst` | yes (docker volumes: always full) |
| Veritabanları | `databases` | `mariadb-*.sql.zst`, grants | never (always full) |

How units are named:

* `site-<unit>`: `<unit>` is the `ks<hex>` user, the demo name, or the
  `/opt/cloudpanel-sites|releases/<x>` directory name.
* `sites-other.tar.zst`: names that are not safe artifact names. Nothing is
  silently skipped.
* `mail-h<sha256[:24]>`: replaces `mail-<domain>` when the domain makes the
  name too long.
* Symlinks are never followed.

### Chains (GNU tar `--listed-incremental`)

**Where the chain state lives.**

* The state is root-only and kept in `/var/lib/cloudpanel-backup` (0700). The
  directory is not inside a run, so pruning or pulling runs never touches it.
* `snar/<unit>.snar` (0600) is GNU tar's snapshot file for each unit.
* `chains.json` (0600) records `chain_id` (the snapshot of the chain's full
  run), `base_run`, `last_run`, `level`, a fingerprint of the exclude rules,
  and the same fields for each unit.

**How runs build a chain.**

* A **full** run starts a new chain. Every unit is written at level 0.
* An **incremental** run continues the chain. Each unit is written at the
  previous level + 1.
* Incremental archives use `--format=gnu --no-check-device`. They always run
  from a *copy* of the snapshot file.
* Snapshot files and `chains.json` are promoted only after the run has been
  committed and its upload has been decided. A crash therefore leaves the old
  state, and the next incremental is a superset, which is always safe.
* GNU tar exit status 1 ("file changed as we read it") is kept as a run
  warning; the archive is still valid.

**When an incremental becomes a full run.** An incremental request is promoted
to a full run, with the warning `incremental_promoted_to_full:<reason>`, when:

* there is no chain (`no_chain`);
* the chain's full run or the previous run is no longer on disk
  (`base_missing`, `parent_missing`);
* the exclude rules changed (`excludes_changed`).

**Per-unit fallback inside an incremental.**

* A unit that cannot continue is written at level 0 inside the incremental
  run, and the fallback is recorded on the artifact.
* Reasons: `new_unit` (a new site or mail domain), `snar_missing`,
  `base_missing`, `chain_changed`.
* Every reason except `new_unit` is also a run warning.

**Runs that do not touch the chain.** A run whose content has neither files
nor mail is a standalone full run and leaves the chain unchanged.

**What the manifest records.**

* Run level: `type`, `requested_type`, `chain_id`, `parent_run`, `level`,
  `content`, `comment`, `storage`, `compression`, `exclude_logs`,
  `exclude_patterns`, `fallbacks`, `warnings`, `backup_generation: 2`.
* On each unit artifact: `unit`, `content`, `level`, `chain_id`, `base_run`,
  `prev_run` and, if a fallback happened, `fallback`.
* The manifest tree of a unit lists the full current state, even in an
  incremental run. Per-site coverage and the restore pickers therefore work
  for every run.

### Restore, verify, prune, delete

**Restore.**

* Restoring an incremental artifact replays the chain's full archive, then
  each incremental in order. The Python extractor reads GNU dumpdir members:
  it applies directory renames (`R`/`T`) and removes entries the directory no
  longer listed, so deletions are restored correctly.
* GNU incremental headers keep atime/ctime in the ustar prefix field.
  `GnuTarInfo` stops Python's `tarfile` from treating those values as a path
  prefix.
* A single-file restore from a chain first replays the whole site into
  scratch space, then moves the one path out. This is needed because a
  renamed directory's files stay in the older archive under their old name.
* Every link must exist with the same `chain_id` and the previous level.
  Otherwise the restore fails closed with `verify_failed`.
* Runs stored only on R2 (`remote-only.json`) fetch their artifacts
  (sha256-checked) before restoring.

**Verify.** `verify` additionally reports `chain: {complete,
incremental_artifacts, errors}` and fails when a link is missing. A remote
verify checks only the one fetched run.

**Prune works on whole chains.**

* Schedule `max_full_backups` keeps the newest N chains. Older chains go as
  a unit.
* Without it, the generation-1 daily/weekly/monthly rules pick runs.
* In both modes, a kept run keeps its whole chain prefix (its full run and
  every earlier incremental), and `keep_last`, `min_runs`, pinned runs and
  the young-run guard still apply.
* A run is pruned locally only after its remote copy exists. This applies
  only to runs whose storage includes R2.

**Delete (Sil) removes whole runs, locally and from R2, and nothing is
archived.**

* Selecting a run that later incrementals depend on is refused with HTTP 409.
  The response lists the dependents, and the UI confirm text names them.
* **Bağlı yedeklerle birlikte sil** deletes the run together with its
  dependents.
* Deleting the run that `chains.json` points at clears the chain state, so
  the next incremental starts over as a full run.

### Schedule (Çizelge) and timer

`backup.json` → `schedule`. Unknown keys are rejected. The keys:

| Key | Values | Meaning |
|---|---|---|
| `enabled` | bool | On or off. |
| `frequency` | `daily` \| `weekly` \| `monthly` | How often the timer runs. |
| `time` | `HH:MM` | Run time, in `timezone`. |
| `timezone` | `Europe/Istanbul` (default) \| `UTC` | |
| `weekday` | 1–7 | Day of the week for weekly runs. |
| `monthday` | 1–28 | Day of the month for monthly runs. |
| `incremental` | bool | Use incremental runs. |
| `full_every` | `weekly` \| `monthly` | The first scheduled run in each ISO week or calendar month (Istanbul time) is full. |
| `content` | object | Content types to back up. |
| `exclude_logs` | bool | Excludes `*.log` and `*/logs/*`. |
| `exclude_patterns` | list | At most 50 relative globs; no leading `-` or `/`, no `..`, no control bytes. |
| `storage` | `local` \| `remote` \| `both` | Default: `both` when a remote target exists, else `local`. |
| `max_full_backups` | 1–100 or null | Chain-count retention (see Prune). |

* The legacy `{"daily_at": "03:40", "timezone": "UTC"}` still means daily,
  full only, at 03:40 UTC.
* The helper writes
  `/etc/systemd/system/cloudpanel-backup.timer.d/schedule.conf`
  (`OnCalendar=` reset, then one expression, for example
  `Wed *-*-* 02:15:00 Europe/Istanbul`). It then runs `systemctl
  daemon-reload` and `try-restart cloudpanel-backup.timer`. The base timer
  keeps `RandomizedDelaySec=600`.
* When the schedule is off, the timer still fires, but `run` only takes a
  queued manual run. Otherwise it exits 0 with `skipped`.

### Settings (Ayarlar)

`backup.json` → `settings`:

* `compression`:

  | Value | zstd level |
  |---|---|
  | `none` | `--fast=100` |
  | `fastest` | `-1` |
  | `fast` (default) | `-3` |
  | `normal` | `-9` |
  | `max` | `-19` |

* `low_priority`: nice 19 plus `ionice -c 3` for the run, on top of the
  unit's `Nice=10` and `IOSchedulingClass=idle`.
* `keep_local_on_remote_failure`, default true. When it is false and a
  `storage: remote` upload fails, the local run is deleted and the run is
  marked failed.
* The minimum free disk setting is shown in MB and stored as
  `guards.min_free_bytes`.
* Encryption keeps its own panel and verbs (`encryption-status|set`).
  `encryption-set` and `config-set` share `/run/lock/cloudpanel-backup-config.lock`.

### Retention (Saklama, 2026-12-16)

The panel's **Saklama** button sets retention per storage, like Plesk:

| Field | Stored as | Meaning |
|---|---|---|
| Sunucuda: rule + count | `retention` (`max_full` or `daily/weekly/monthly`) | Local runs. |
| Uzak depolamada (R2): rule + count | `keep_remote` (same keys) | Remote runs. |
| Sunucuda yedekler en fazla (GB) | `guards.max_local_bytes` | Optional size cap for local runs. |

* Rule `count` keeps the newest N chains (a full backup with its incrementals);
  rule `gfs` keeps N daily, weekly and monthly runs. Either way the safety rules
  still hold: pinned runs, runs younger than the minimum age, the newest
  `keep_last` runs and `min_runs` are never pruned, and kept incrementals keep
  their whole chain.
* The size cap drops the oldest whole chains after the count/GFS rule until the
  local runs fit. The newest chain and any chain with a pinned run always stay.
  A run that needs an offsite copy is kept until that copy exists.
* `PUT /admin/backups/retention` with `{local, remote, max_local_gb}` (superadmin).
  Saving it clears the old single `schedule.max_full_backups`. That value is
  still honoured as a fallback for a storage without its own `max_full`.
* `GET /admin/backups/config` → `retention` returns both policies, the cap, the
  bytes used by local runs and the disk total/free.

### Storage

| Storage | What happens |
|---|---|
| `local` | Never uploads, and does not need R2 to be reachable. |
| `both` | Uploads to R2 and keeps the local copy. |
| `remote` | Uploads, verifies, then deletes the local artifacts. The manifest and `remote-only.json` stay, so the run still lists and its chain can be followed. |

If the upload fails, the run is `partial`, unless `keep_local_on_remote_failure`
is off (see Settings).

### API (superadmin only, like the rest of `/admin/backups`)

| Route | Purpose |
|---|---|
| `POST /admin/backups/run` | Body: `content`, `type` (`full`/`incremental`), `comment` (at most 200 characters), `exclude_logs`, `exclude_patterns`, `storage`. Validated in the API, stored in `backup_runs.options`, then validated again by the helper. |
| `GET /admin/backups` | Adds `backup_type`, `chain_id`, `parent_snapshot`, `comment`, `storage`, `warnings`, `content`, plus `totals {count, bytes}` and the live schedule from `config-get` (falls back to the legacy value). |
| `GET /admin/backups/config`, `PUT /admin/backups/schedule`, `PUT /admin/backups/settings` | Read and change the schedule and settings. |
| `GET /admin/backups/{id}/dependents`, `POST /admin/backups/delete` | `{run_ids, include_dependents}`. Returns 409 with the list of dependents. |
| `GET /admin/backups/{id}/contents` | The sites, subscriptions, databases and mail domains the run can restore. |
| `POST /admin/backups/{id}/restore` | Creates a `restore-run` job. Confirmation: the domain for `site`, the name for `database`/`mail`, the backup id (snapshot) for `all`/`subscription`. |

Migration `053_backup_manager.sql` adds the `backup_runs` columns.

### Not covered

* A whole-server rebuild (host configuration, secrets) stays on the CLI:
  `cloudpanel-dr-restore` (built on the `restore` verb).
* `restore-run all` restores the sites (files and databases) and the mail
  domains through the per-site and per-domain safety paths.
* Mailbox-level (single mailbox or message) restore is not offered; a mail
  restore replaces the whole domain's maildir after a safety copy.
* The scheduled drill (`cloudpanel-backup-drill`) extracts incremental
  archives but compares file hashes only for level-0 archives. Chain
  completeness is checked by `verify`.
