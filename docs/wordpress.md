# WordPress Toolkit (M1)

Per-domain WordPress lifecycle for managed PHP sites: detection, install,
inventory, updates with a mandatory pre-update backup, security scan, backup and
staging clone. The panel route module and the standalone tab are delivered but
**not wired into `app.py` or `static/app.js` by this change**; see the
deployment checklist.

## Feasibility findings (VM 10.20.55.12)

| Item | Observed |
| --- | --- |
| PHP CLI | `/usr/bin/php8.3` = PHP 8.3.36 (NTS), mysqli/curl/mbstring/xml/zip present |
| WP-CLI | `/usr/bin/wp` = WP-CLI 2.12.0, `sha256 ce34ddd8…20d85c` (identical to the pin) |
| Site layout | `/home/ks<uuid18>/htdocs/<domain>`; account `ks<uuid18>` |
| Docroot owner | starter tree is site-user owned on demo sites; `php-hardening apply` seals it `root:www-data 0755` |
| FPM jail | per-site pool sets `open_basedir=docroot:storage`; no effect on the CLI child |
| Nginx vhost | `/etc/nginx/sites-enabled/<domain>.conf`, `root <docroot>;` |
| DB helper | `cloudpanel-db-helper create <site> <name> <user>` with the password on stdin |

WP-CLI is executed as the **site user** (`setuid` in the helper child) with
`-d open_basedir=` and `-d disable_functions=`; the FPM pool keeps its jail for
web requests. The pinned phar is read-only root-owned; the helper re-verifies
its sha256 on every call and also accepts `/usr/bin/wp` only when it is
root-owned, not group/other writable and matches the same digest.

### Permission model

WordPress is writable in a way the starter site is not: WP-CLI runs as the site
user and must create `wp-admin/`, `wp-content/` and uploads. `install` therefore
claims an **empty** docroot: the helper re-owns the docroot and only the allowed
starter entries (`index.php`, `index.html`, `.gitignore`, `.htaccess`) to the
site account, then installs. A docroot with any other entry is refused. If an
operator later runs `cloudpanel-php-hardening apply` on that site, the docroot
is sealed back to root and the next WP operation fails closed with a conflict;
exclude WordPress docroots from that reconcile or re-run the installer path.

The helper refuses non-UUID sites and any docroot whose owner is neither the
site account nor root, so a request cannot aim WP-CLI at another user's tree.

## Files

| Path | Purpose |
| --- | --- |
| `services/control-api/wordpress_api.py` | FastAPI router factory `install_wordpress(app, connect, authenticate, …)` |
| `services/control-api/migrations/024_wordpress.sql` | `site_wordpress`, `wp_scan_results`, `wp_operations` |
| `ops/cloudpanel-wp` | root helper, one verb per process, JSON on stdin |
| `ops/wp/wp-cli.pin.json` | WP-CLI version + sha256 + install path |
| `ops/wp/install-wpcli.sh` | one-time root install of the pinned phar |
| `ops/wp/abandoned-plugins.json` | offline abandoned-plugin cache (no WordPress.org call at request time) |
| `services/control-api/static/views/wordpress.js` | standalone domain tab |

## Helper contract

`/usr/local/sbin/cloudpanel-wp <verb>` with exactly one verb and one JSON object
on stdin (max 64 KiB). No shell string is ever built: every child is an argv
list. Verbs: `detect`, `status`, `install`, `update`, `scan`, `backup`,
`restore`, `clone-staging`, `health`.

* Site id/domain come from stdin; the user and docroot are re-derived.
* One `flock` per site (clone takes both locks) — at most one operation per
  site at a time; a second request gets `busy` (HTTP 409).
* Lock files are pruned on every helper invocation (bounded: 50 entries, max
  one pass): a `*.lock` whose `/home/ks<hex>` home no longer exists, older than
  one hour and not currently flocked is removed. Deleted sites therefore leave
  no lock litter, without a new verb or sudoers entry.
* Timeouts: detect 60 s, status 120 s, install 900 s, update/backup/restore
  1200 s, clone 1800 s.
* `install` creates `wp-config.php` 0640 with fresh salts, runs
  `wp core download` + `wp eval-file` of a 0600 installer script that receives
  the admin password through the child environment (never argv), then hardens:
  `DISALLOW_FILE_EDIT`, `WP_DEBUG=false`, `FORCE_SSL_ADMIN`, index guards in
  `wp-content`, fixed permissions.
* A failed install removes only the files it created; the API deletes the
  freshly created database.
* `update`: health-checks the site, then takes a backup **before** any change
  (the request flag can never disable it; only `dry_run` skips it), runs core,
  `core update-db`, plugins and themes, flushes caches, then checks HTTP 200 and
  (when a core update was pending) that the installed version rose. An already
  unhealthy site is not updated. Any failure restores files and database and
  returns `rolled_back`.
* `backup`: `files.tar.zst` + `db.sql.zst` (`db.sql` if `zstd` is absent) with a manifest of sha256 digests,
  root-only 0700 directory; last 5 kept; at least 200 MiB free required.
* `scan`: core EOL, core/plugin/theme updates, abandoned plugins (offline cache
  + readme `Tested up to` heuristic), `wp-config.php`/docroot permissions,
  `WP_DEBUG`/`WP_DEBUG_DISPLAY`, admin count, `wp core verify-checksums`; score
  starts at 100 and subtracts per severity.
* `clone-staging`: copies the tree, **writes the target `wp-config.php` before
  importing** (otherwise the dump would land in the source database), imports
  the source dump, rewrites `home`/`siteurl` and every table with
  `wp search-replace --skip-columns=guid`, hardens, writes an `{SHA}` htpasswd,
  inserts `auth_basic` into the subdomain vhost and runs the health check.

Audit lines (`/var/log/cloudpanel/wp-audit.jsonl`, 0600) contain verb, site id,
status, code and duration only. Output is sanitized before it is returned:
passwords, `--dbpass`/`--user_pass` and long tokens are redacted.

## API

All routes are under `/domains/{domain_id}/wordpress`.

| Method | Path | Payload | Result |
| --- | --- | --- | --- |
| GET | `` | — | `detected`, `version`, `locale`, `core`, `plugins`, `themes`, `security`, `last_scan`, `db_size_bytes`, `capabilities` |
| POST | `/install` | `{title, admin_user, admin_email, locale}` | 201, admin password shown once; 409 if installed |
| POST | `/update` | `{targets, slugs?, dry_run, create_backup}` | backup + update + verify; 502 `rolled_back` on failure |
| POST | `/scan` | — | persists a `wp_scan_results` row, returns score/findings |
| POST | `/backup` | — | backup id, bytes, digests |
| POST | `/clone-staging` | `{subdomain}` | 201, staging URL + one-time basic-auth credentials; 422 on plan/host capacity |

`targets` is `core`, `plugins`, `themes` or `all`; `slugs` is only valid with
`plugins`/`themes`. Every mutating attempt (including refusals and dry runs) is
written to `wp_operations`.

### RBAC

| Role | Read | Install | Scan/backup | Plugin/theme update | Core update | Staging |
| --- | --- | --- | --- | --- | --- | --- |
| superadmin | all | yes | yes | yes | yes | yes |
| reseller (own subscription) | yes | yes | yes | yes | yes | yes |
| customer (own subscription) | yes | no | yes | yes, backup forced | no (403) | no |

A customer always gets a pre-update backup even if the request says otherwise;
a non-dry-run request from any role is normalized to `create_backup=true`.

## Rollback

Every non-dry-run update starts with `do_backup` (`tag=pre-wp`): files and
database are captured before WP-CLI runs at all, so a failed backup aborts the
operation with no change. If `core update`, `core update-db`, a plugin/theme
update, the post-update HTTP 200 check or the core version-bump check fails,
the helper restores `files.tar.zst` and `db.sql.zst` from that backup, re-runs
the health check and returns `rolled_back`. The API maps that to HTTP 502 with
`{"code":"rolled_back"}` and records `wp_operations.status='rolled_back'`.
Manual rollback: `cloudpanel-wp restore` with
`{"site_id":…,"domain":…,"backup_id":"…","restore_db":true}` (root only, same
site lock).

## Staging constraints

The staging runtime is created through the reviewed
`cloudpanel-site-helper provision-site` path, which only admits a site whose
owner is an enabled customer under an enabled reseller. A superadmin- or
reseller-owned subscription therefore gets HTTP 422
`Staging requires a customer-owned subscription`. The plan must allow one more
site and one more subdomain, and the 4 GB development envelope (512 MiB /
1000 milliCPU across sites) must have room for the staging profile (128 MiB /
250 milliCPU for micro). Failures leave the site row in `failed` for operator
inspection; the database is deleted.

## Database

`024_wordpress.sql` (applied by the normal migration runner, recorded as version
24):

* `site_wordpress` — one row per site, no secrets.
* `wp_scan_results` — append-only scans, newest wins.
* `wp_operations` — every mutating attempt and dry run.

`created_by` is `text` because `users.id` is `text` in `001_identity.sql`.

## Deployment checklist (not executed by this change)

1. Install the pinned phar as root:
   `ops/wp/install-wpcli.sh` (or verify the distribution `/usr/bin/wp` digest).
2. Copy `ops/cloudpanel-wp` to `/usr/local/sbin/` root:root 0755 and
   `ops/wp/abandoned-plugins.json` to
   `/usr/local/share/cloudpanel-wp/abandoned-plugins.json` 0644.
3. Create `/var/backups/cloudpanel/wp`, `/var/log/cloudpanel`,
   `/run/lock/cloudpanel-wp`, `/var/lib/cloudpanel/wp/nginx` root-only.
4. Add one sudoers line for the `controlapi` account, exact verb only:
   `controlapi ALL=(root) NOPASSWD: /usr/local/sbin/cloudpanel-wp detect` and
   one line per remaining verb (`status`, `install`, `update`, `scan`,
   `backup`, `restore`, `clone-staging`, `health`). No wildcard argv.
5. Apply migration 024 and grant the API role:
   `GRANT SELECT,INSERT,UPDATE,DELETE ON site_wordpress,wp_scan_results,wp_operations TO controlapi;`
   `GRANT USAGE,SELECT ON SEQUENCE wp_scan_results_id_seq TO controlapi;`
6. Wire `install_wordpress(app, connect, authenticate, visible_site, audit=…)`
   in `app.py` and load `static/views/wordpress.js`; register `wordpress` in the
   domain tab list. This change deliberately does not edit those files.

## Verification

`tests/test_wordpress_*.py` cover detection fixtures, install refusal and
cleanup, update ordering (backup strictly before WP-CLI), rollback on a failed
health check/version bump, scan persistence, RBAC, helper validation (no shell,
argv allow-list, lock, timeout, secret redaction), staging rewrite order and
credentials, migration shape, and the static UI contract. No test performs a
real install or needs root/PostgreSQL.
