# Private development management API

> **2026-12-25:** Node.js siteleri konteyner değildir; uçları `node_api.py` içinde (`/domains/{id}/node…`, `/node/apps`, `/node/versions`): [node-apps.md](node-apps.md).

The FastAPI control plane now stores users, opaque sessions, reseller quotas,
fixed-site ownership and durable jobs in PostgreSQL 16. It manages the reviewed PHP/Node
demonstrations and bounded new PHP/Node/Python starter sites plus run-only .NET
sites; see [New Site provisioning](new-sites.md). PHP sites can also own per-site
MariaDB [databases](new-sites.md#databases). This is a private development milestone, not a
production reseller hosting service. The private browser UI supports scoped provisioning. Bounded ZIP/public GitHub deployments are documented in [Project deployments](project-deployments.md). Mail and general shell endpoints are not implemented; managed `.test` sites receive automatic local DNS and local-CA TLS as described in [Local DNS and local CA TLS](local-network.md), while public delegation and ACME remain future work.

The API binds `127.0.0.1:18080`. PostgreSQL listens on its Unix socket only, with
peer authentication. The API OS/DB role `controlapi` has only CONNECT, schema
USAGE and table DML privileges (migration history is SELECT-only). It cannot
create databases, roles or tables. PostgreSQL owns the schema; migrations run as
local `postgres`. The control plane does not write CloudPanel's `db.sq3`
metadata; per-site MariaDB databases are created only through the root helper
and the PostgreSQL `site_databases` table is their source of truth (see
[Databases](new-sites.md#databases)). The `controlapi` role has no MariaDB
privileges. PostgreSQL uses 64MiB shared
buffers, 20 connections, 2MiB work_mem, 32MiB maintenance_work_mem and a separate
256MiB/40-task/0.5CPU systemd cap. The API remains 384MiB/64-task/0.5CPU.

## Authentication and lifecycle

Passwords use Argon2id (64MiB, three iterations, one lane), with at most two
simultaneous hash operations per process. New passwords have 12–256 characters.
A missing account still performs a dummy hash verification; unknown, disabled
and wrong-password logins return the same generic 401. Constant-time password
verification is supplied by Argon2; legacy token comparison uses compare_digest.
DB-backed 15-minute limits permit ten login attempts per normalized username
and fifty per client IP, counting successful attempts too. Excess attempts return
429. Two simultaneous login handlers are admitted. These are basic development
limits, not distributed abuse protection. No proxy/IP header should be used to
expose this loopback service publicly.

Login returns an opaque bearer token once in the JSON body. Only its SHA-256
hash is stored, with an eight-hour absolute expiry. Keep tokens in request
Authorization headers, never URLs or shell arguments/history. Logout revokes the
current session. Password change revokes all of that user's sessions. Disabling
a reseller denies descendant sessions/logins immediately and deletes those
sessions; re-enabling does not resurrect them. Customer disable/reset likewise
revokes sessions. The API disables access logging and strips validation inputs
from 422 responses so passwords are not echoed. There are no cookie/CORS flows.

Roles and reseller membership are immutable through the API. Superadmin creates
resellers, superadmins and reseller-owned customers. A reseller creates/updates
only its own customers and cannot set its own limits or assign infrastructure.
Customer user management is forbidden; customers can deploy to their own ready sites. A superadmin cannot disable itself or the
last enabled superadmin. Account removal is a soft disable; disabled customers
and their sites still consume reservations. Creating a replacement relationship
requires deliberate future lifecycle tooling, not an unguarded role update.

## Routes

All routes except health/login require a session (or explicit local compatibility).
Unknown or inaccessible user/site/job ownership returns 404 where appropriate.

| Request | Authorization and behavior |
| --- | --- |
| GET /health | Public process health; does not probe infrastructure |
| POST /auth/login | `{username,password}` → bearer session and public user |
| GET /auth/me | Current public identity |
| POST /auth/logout | Revoke current user session, 204 |
| POST /auth/password | `{current_password,new_password}`, revoke all own sessions, 204 |
| GET /users | Superadmin all; reseller own customers; max 1,000 |
| POST /users | `{username,password,role,reseller_id?}`, 201; scoped as above |
| PATCH /users/{id} | `{enabled?,password?}`; admin or owning reseller; no role/tenant change |
| GET /resellers/{id}/quota | Superadmin or that reseller; limits and reserved usage |
| PUT /resellers/{id}/quota | Superadmin only; all four limit fields required |
| PUT /sites/{id}/owner | Superadmin only; `{owner_id:customer_uuid}` or null |
| GET /sites | Superadmin all (`?infrastructure=true` adds the demo helper status); reseller own customers' sites; customer own sites |
| GET /sites/{id}/databases | Tenant-scoped list with `account_host`, `connection` and env state; all kinds |
| POST /sites/{id}/databases | `{name?,request_id?}`, 202; password returned once; all kinds |
| DELETE /sites/{id}/databases/{db_id} | `{confirm,request_id?}`, 202; dump then drop; all kinds |
| POST /sites/{id}/databases/{db_id}/rotate | `{request_id?}`, 202; new password once, replay returns null; all kinds |
| POST /jobs | Superadmin fixed operations; reseller/customer only owned Node restart, 202 |
| GET /jobs | Same site scope as inventory; superadmin all; latest 100 |
| GET /jobs/{uuid} | Same site scope; global deploy/reconcile jobs visible only to superadmin |
| GET /admin/reconcile | Superadmin only; read-only drift report with counts, items and pagination |
| GET /admin/waf | Superadmin only; engine mode, CRS version, module status, aggregated rule counts and per-site WAF state |
| POST /admin/waf/mode | Superadmin only; `{mode:off\|detection\|active, confirm:"<mode>"}`; typed confirmation; 409 on a busy or unsafe transition |
| POST /sites/{id}/waf | Superadmin or owning reseller; `{enabled:bool}`; site must be ready; 409 while a site job runs or the global engine is off |

Reseller quota fields are `max_customers`, `max_sites`, `ram_mb`, `cpu_millis`.
New resellers start at zero. The seeded `php-demo` and `node-demo` remain; new sites use generated UUIDs. Unassigned
sites belong to the operator and are invisible to other roles. Assignment requires
an enabled customer under an enabled reseller, no outstanding infrastructure job,
and sufficient quota. Fixed reservations are PHP:128MiB/500 milliCPU and
Node:256MiB/500 milliCPU. New site admission reserves the selected profile:
micro128MiB/250 milliCPU and small256MiB/500 milliCPU for Node, Python and .NET.
These are admission accounting reservations, not live
PHP process measurements or arbitrary resource provisioning. Node reserves the
largest existing profile even while micro is active. Quota reductions cannot fall
below existing usage. One PostgreSQL transaction advisory lock serializes user,
quota, ownership and job admission across connections; violations roll back.

POST /jobs bodies accept only these reviewed operations and optional quota:

```json
{"operation":"reconcile"}
{"operation":"deploy"}
{"operation":"restart-node"}
{"operation":"set-node-quota","quota":"micro"}
```

Reconcile/deploy converge the two fixed demos together and therefore require
superadmin. Micro is 128MiB, small is 256MiB; both use 0.5 CPU, no extra swap,
64 PIDs. A single worker serializes jobs, with at most four outstanding. The fixed
root helper additionally uses flock. Interrupted queued/running jobs become
failed at startup. Helper failure output is discarded. Inspect infrastructure
locally before retrying. The helper trust boundary, exact sudoers argv, root-owned
bundle, no Docker group/socket access and no arbitrary commands remain intact.

### Per-site databases

Database routes exist for all four runtimes. Container kinds require the site
to be `ready`; the root helper reads the persisted bridge address (allocating it
on first use) and records it in `site_databases.account_host`. All three routes
use the same tenant scope as the site (404 outside it) and require an enabled
owner and reseller (409). State-changing database routes reject the legacy
compatibility credential with 403. The list payload adds `account_host`,
`connection` (`mariadb:3306` or `unix socket`) and, for container rows,
`env` (`present`/`missing`) — never a password.

`POST /sites/{id}/databases` accepts only `name` (optional,
`^[a-z][a-z0-9-]{2,30}$`) and `request_id` (optional UUID) and returns 202:

```json
{"id":"<job-uuid>","name":"db-<uuid8>-1","username":"cp-<uuid6>-1",
 "password":"<40 chars>","status":"provisioning","url":"/jobs/<job-uuid>"}
```

The `password` appears in this response **exactly once**. It is never stored,
logged, or returned by `GET /jobs/{uuid}`. A replayed `request_id` returns the
original job with `"replayed":true` and `"password":null`; a changed site,
operation or name returns 409 `Request identifier conflict`.

`GET /sites/{id}/databases` returns:

```json
{"databases":[{"id":"<uuid>","name":"db-...","username":"cp-...",
  "charset":"utf8mb4","status":"ready","created_at":"...",
  "created_by":null,"deleted_at":null,"last_error":null}],
 "limit":3,
 "password_policy":"The password is displayed once at creation and cannot be retrieved again"}
```

`DELETE /sites/{id}/databases/{db_id}` requires `confirm` equal to the exact
database name and returns 202 with the job `id`, `database_id`, `status`
(`deleting`) and `url`. The helper dumps the database before dropping the
account and database.

`POST /sites/{id}/databases/{db_id}/rotate` accepts only `request_id` (optional
UUID) and returns 202. The new secret is generated after admission and appears
in this frame exactly once:

```json
{"id":"<job-uuid>","database_id":"<db-uuid>","name":"db-<uuid8>-1",
 "status":"provisioning","password":"<40 chars>","url":"/jobs/<job-uuid>"}
```

The helper changes the password in place, so after the `rotate-database` job
succeeds the old password stops working; the account, grants and database are
otherwise unchanged. Rotation requires a `ready` database on a `ready` PHP site,
no other active job, tenant scope over the site, and an enabled owner/reseller.
A replayed `request_id` returns the original job with `"replayed":true` and
`"password":null`. The secret is never stored in PostgreSQL, the job row, the
audit log or any later response; the panel keeps it in page memory only and
shows *şifre yalnızca ilk yanıtta gösterilir* for a null replay.

Deleted names are reusable: migration `008_site_databases_reuse.sql` keeps a
partial unique index over live rows (`status <> 'deleted'`), so a create may
reuse a deleted database's name; a concurrent create of the same live name is
still 409.

#### Drift report: `GET /admin/reconcile`

Superadmin only: an unauthenticated request gets **401**, while an
authenticated account of any other role (including a reseller/customer) gets
**403**. The report never repairs, drops or recreates anything and exposes no
credentials or account names.

```http
GET /admin/reconcile?limit=50&offset=0
```

`limit` defaults to 25 and must be 1-100 (422 outside that range); `offset`
defaults to 0. Paging is site-based: at most `limit` sites and a bounded number
of live rows per site per call.

```json
{"generated_at":"2026-11-18T00:00:00Z",
 "counts":{"missing_db":0,"missing_user":0,"extra_db":0,"orphan_row":0,
           "status_mismatch":0,"missing_env":0,"env_user_mismatch":0},
 "items":[{"category":"extra_db","site_id":"<uuid>","name":"db-orphan",
           "status":null,"detail":"listed by helper with no registry row"}],
 "errors":0,
 "sites":{"checked":50,"total":137,"limit":50,"offset":0,"next_offset":50,"truncated":true}}
```

| `category` | Meaning |
| --- | --- |
| `missing_db` | registry row is live but MariaDB has no such database |
| `missing_user` | database exists but its `'<user>'@'localhost'` account does not |
| `extra_db` | helper lists a database with no registry row |
| `orphan_row` | `site_databases` row whose `site_id` has no site |
| `status_mismatch` | database and account exist but state does not match |
| `missing_env` | container row is live but `/etc/cloudpanel-sites/<id>/db.env` is absent |
| `env_user_mismatch` | `db.env` names a different account than the registry row |

`errors` counts helper/inventory failures that were counted instead of raised;
a failed inventory also appears as an item with `category: "inventory_error"`,
`name: null` and `detail` set to the normalised helper failure kind
(`internal` when no kind could be derived), and `counts` stays unchanged. A
non-zero value means the report may be incomplete. Page forward with
`sites.next_offset` while `sites.truncated` is true; `sites.checked` is how many
sites this page inspected. Operator repair is manual after inspection: the
endpoint never repairs drift, but it is not write-free — it calls `settle()`
first, which flushes completed job bookkeeping (registry and job `UPDATE`s for
already-finished create/delete/rotate jobs).

Status codes: **409** on create for a non-ready site, the three-database limit,
another active site job, a conflicting `request_id`, or a name/account already
in use; **409** on delete while the database is still provisioning or another
job is active; **422** for a non-PHP site, an invalid or extra body field, or a
`confirm` that does not match; **404** for a site or database outside the
caller's scope, already deleted, or currently deleting. Privileges, the
dump-on-delete path, limits and the CloudPanel `db.sq3` caveat are in
[Databases](new-sites.md#databases).

## WAF (M1)

ModSecurity v3 + OWASP CRS 4.30 run in-process in the public nginx. The API never
edits nginx files: it invokes the root-owned `cloudpanel-waf-nginx` helper through
anchored sudoers verbs (`status --json`, `set-mode --global MODE`, `set-mode
--domain DOMAIN --mode MODE`). The helper rewrites one managed block, runs
`nginx -t` and rolls back on failure.

The global engine starts in `detection`. `active` is rejected with 409 when the
module is not loaded, and every global transition holds the PostgreSQL advisory
lock `74182013` so two requests cannot interleave. Site toggles write
`sites.waf_disabled`, require a ready kind site with no outstanding job, and are
limited to superadmins and the owning reseller (customers get 403). `GET
/admin/waf` upserts the helper's incremental audit events into `waf_events` and
returns the top rules; see [waf.md](waf.md) for tuning, false positives and
rollback.

## Bootstrap and local operator compatibility

No default admin or password was created. On the VM in the watched terminal,
choose a new independent admin password with the protected interactive CLI:

```sh
sudo -u postgres env CONTROL_DATABASE_URL='dbname=cloudpanel_control user=postgres host=/var/run/postgresql' /opt/cloudpanel-control/venv/bin/python /opt/cloudpanel-control/api/admin.py bootstrap
```

It requires a TTY, prompts using getpass and refuses if a superadmin already
exists. Do not reuse the SSH or CloudPanel password. Tests use throwaway random
passwords held only in memory; no smoke account is retained.

The shipped unit sets `CONTROL_LEGACY_TOKEN=0`. Bootstrap a real superadmin with
the CLI above; do not rely on a static bearer token. If a temporary bootstrap
window is unavoidable, enable it explicitly and remove it immediately afterwards:

```sh
sudo systemctl edit cloudpanel-control
# Add:
# [Service]
# Environment=CONTROL_LEGACY_TOKEN=1
sudo systemctl restart cloudpanel-control
# ... bootstrap/verify a real admin, then remove the drop-in and restart.
```

When explicitly enabled, the protected `/etc/cloudpanel-control/token` is a
superadmin credential accepted only from loopback clients. It is not a user
session and cannot log out/change password; rotate the file and restart to revoke
it. The API is loopback-only, and an SSH forward is effectively local
administrative access.

Do not paste/display the token. Server-local smoke checks should use a real user
session; keep the legacy script disabled. Superadmin can reset passwords through
the protected API; emergency lockout recovery remains a deliberate local DB-owner
administration task, not a default recovery secret.

## Install, migrate and verify

Install only required Ubuntu packages `python3-venv postgresql`. Transfer reviewed
source without `.venv`, AppleDouble sidecars, `__pycache__` or `.pytest_cache`.
Run in the visible remote `tmux codex:0.0` terminal:

```sh
sudo bash /opt/cloudpanel-examples/source/ops/setup-control-postgres.sh
sudo bash /opt/cloudpanel-examples/source/ops/deploy-control-api.sh
sudo python3 /opt/cloudpanel-examples/source/ops/check-control-api.py
sudo -u controlapi env CONTROL_DATABASE_URL='dbname=cloudpanel_control user=controlapi host=/var/run/postgresql' /opt/cloudpanel-control/venv/bin/python /opt/cloudpanel-examples/source/ops/check-identity-api.py
```

Setup is repeatable, uses a local peer-auth runtime role without a password and
revokes PUBLIC database access/schema CREATE. Deployment installs root-owned
reviewed app/migrations, stops the API, snapshots SQLite using SQLite's backup API
and runs versioned SQL migrations/import as postgres. Import preserves job IDs,
results/timestamps, marks interrupted jobs failed and uses ON CONFLICT DO NOTHING.
It is transactionally repeatable; the old SQLite file is retained unchanged.
Runtime app startup does not run DDL. Migrations use a transaction and advisory
lock. The current set ends with `007_site_databases.sql`, which adds the
`site_databases` registry (unique name/username, status check, `site_id`
reference); the `sites.kind` check remains `php`/`node`/`python`/`dotnet` and
unknown-kind rejection is unchanged. Application tests enforce a separate database name ending `_test` and use
random schemas, dropping only their own schema afterward.

First-migration snapshots on this VM:

- Original retained: `/var/lib/cloudpanel-control/jobs.sqlite3`
- Protected snapshot: `/var/lib/postgresql/control-migration/jobs.sqlite3`
- Import backup: `/var/lib/postgresql/control-migration/jobs.sqlite3.pre-postgres.backup`
- Previous installed source/runtime: `/opt/cloudpanel-control.pre-identity`

The PostgreSQL migration directory is postgres:postgres mode700 and its database
snapshots mode600. Snapshots are built in protected temporary files, integrity-checked and atomically published without replacing an existing valid backup; abandoned temporary files are ignored on retry. A rollback to SQLite would lose new PostgreSQL-era writes unless
they are exported deliberately: stop the API, make a protected pg_dump, assess and
restore the previous application/config under administrator supervision. Do not
simply restart the old binary against stale SQLite. No destructive down migration
or automatic data deletion is provided. For ongoing backups, run pg_dump as the
local postgres owner to a protected backup directory and rehearse restoration.

For isolated real PostgreSQL tests (create `cloudpanel_control_test` once):

```sh
sudo -u postgres createdb cloudpanel_control_test
# Install requirements.txt and requirements-test.txt into a test venv first.
sudo -u postgres env CONTROL_TEST_DATABASE_URL='dbname=cloudpanel_control_test user=postgres host=/var/run/postgresql' /path/to/test-venv/bin/python -m pytest services/control-api/tests -q -p no:cacheprovider
```

Local Macs without PostgreSQL run helper regressions and skip DB tests explicitly;
this is not a substitute for the real PostgreSQL suite. One worker is required;
do not increase uvicorn workers with this in-process execution queue. Jobs are
durable records, not a distributed worker protocol. All authorization is enforced
by this trusted API; database row-level security is not enabled. Identity/audit
event retention, pagination, production abuse defenses, TLS ingress and disaster
recovery automation are future work.

## Local browser preview

From this checkout on the Mac, run `python3 ops/local-preview.py`, then open
<http://127.0.0.1:18780/>. The page links to this documentation and the two
fixed demo health responses. It binds only to loopback and serves no directory
listing, arbitrary files, private API routes or credentials. Demo requests go
only to the fixed development VM at `10.20.55.12`, with each site's TLS name;
its self-signed certificates are accepted only for these fixed health requests.

The CloudPanel login link requires this separate local SSH tunnel:

```sh
ssh -fNT -o ExitOnForwardFailure=yes -o ServerAliveInterval=30 -o ServerAliveCountMax=3 -L 127.0.0.1:18443:127.0.0.1:8443 panel@10.20.55.12
```

Enter the SSH password only at the password prompt. Open
<https://127.0.0.1:18443/>; the development panel uses a self-signed certificate.
The preview and tunnel need restarting after a Mac restart. The VM must be running.

VM maintenance finding: `motd-news.service` failed with 203/EXEC because its
`/etc/update-motd.d/50-motd-news` executable was missing. CloudPanel's installed
`/var/lib/dpkg/info/cloudpanel.postinst`, `setupMotd()` explicitly removes every
existing update-motd script and installs `10-cloudpanel`, while Ubuntu's news timer
remained enabled. The stale optional `motd-news.timer` was disabled/stopped and
`motd-news.service` left static/inactive, then the diagnosed failure cleared. CloudPanel's own
login message remains. No package reinstall or upgrade was needed. To deliberately
restore Ubuntu news later, restore the package-owned executable first, enable its timer; CloudPanel package updates may replace MOTD again.

## Custom control UI

The actual Turkish control panel is served by the private API at
<http://127.0.0.1:18880/> through a dedicated SSH forward:

```sh
ssh -fNT -o ExitOnForwardFailure=yes -o ServerAliveInterval=30 -o ServerAliveCountMax=3 -L 127.0.0.1:18880:127.0.0.1:18080 panel@10.20.55.12
```

Enter the SSH password at its hidden prompt. The background SSH process survives
terminal closure; restart the command after Mac restart or connection loss. The
VM service is enabled under systemd; `sudo systemctl restart cloudpanel-control`
restarts it. The existing port18780 documentation/demo preview and port18443
CloudPanel forward are separate and unchanged.

For the first account, run **`sudo cloudpanel-bootstrap-admin`** in the protected
VM terminal. This root-owned, argument-free wrapper runs the existing bootstrap
as the database owner. Choose an independent password (12–256 characters) at the
hidden prompts. It refuses after any superadmin exists. No default account or
password is installed, and there is no web bootstrap endpoint. The login page
explains setup until an administrator exists. The owner still needs to complete
this step; temporary UI QA accounts are removed after verification.

The dependency-free frontend lives in `services/control-api/static/` and is
installed with the API deployment script. It shows real scoped sites and jobs,
user creation/enable/reset, quota management and site ownership where authorized.
Resellers can inspect their own quotas and manage only their customers. Customers
have no user management navigation. Existing server-side authorization applies to
every browser request. Bounded ZIP/public GitHub deployments, scoped build logs and rollback are described in [Project deployments](project-deployments.md). User removal, mail, public DNS delegation and live utilization metrics are not implemented; automatic local `.test` DNS and local-CA TLS are implemented in the separate [local network milestone](local-network.md).

Browser login uses the same 8-hour opaque server session in an HttpOnly,
SameSite=Strict cookie. The browser login response contains only the public user,
never an access token. No token is written to localStorage or client bundles.
State-changing cookie requests (including login/logout) require an exact trusted
Origin and a constant-time checked CSRF cookie/header pair. Host validation on
browser routes/cookie requests prevents DNS rebinding. By default only
`http://127.0.0.1:18880` and `http://localhost:18880` are trusted. Public ingress is
not configured. HTTP cookies are allowed for this loopback SSH tunnel only; any
future HTTPS deployment must set `CONTROL_COOKIE_SECURE=1` and explicitly configure
`CONTROL_BROWSER_ORIGINS` with its exact HTTPS origin. Forwarded headers are not
trusted. The legacy operator credential is accepted only in an explicit Bearer
header, never as a browser session cookie. CSP blocks inline scripts, third-party
resources and framing. Responses are not cached.

Validation: `node --check services/control-api/static/app.js`, Python compile,
real PostgreSQL `tests/test_browser.py` plus `tests/test_identity.py`. Browser tests
cover Host/Origin/CSRF denial, HttpOnly login, no token response, logout/revocation,
expiry, reseller403 isolation and legacy-token-as-cookie rejection. Desktop and
iPhone16 (393×852) visual QA used actual temporary admin/reseller/customer logins;
no infrastructure operation or site ownership mutation was needed for browser QA.

## Backups (M1)

Superadmin-only endpoints. The API only records a queue row and asks systemd to
start `cloudpanel-backup.service`; it never reads backup files, target
credentials or helper output.

| Method | Path | Behaviour |
|---|---|---|
| GET | `/admin/backups?limit=30` | Runs + `status`/`backup_freshness` (last success, age, stale at 26 h), disk free, next run, retention classes |
| POST | `/admin/backups/run` | 202 `{id,status}`; optional `{request_id}` replays the same run; 409 while queued/running; 403 for non-superadmin or legacy token |
| GET | `/admin/backups/{id}` | Run + artifacts (name, kind, bytes, sha256, verified) |
| POST | `/admin/backups/{id}/verify` | 202; queues a `verify-backup` job; 409 while the run is active or already being verified. A single helper `run` drains all queued verifies (bounded, idempotent), so a backlog cannot be marked failed by a restart. |

`POST /admin/backups/run` also inserts a `backup-run` row in `jobs`, and the
helper mirrors terminal status there, so the existing job timeline and polling
keep working. Stuck `running` rows older than two hours and queued rows older
than ten minutes are marked failed when the service starts.

The UI adds a `Yedekler` tab for superadmins: status pill, 26-hour stale banner,
`Şimdi yedek al`, `Doğrula`, run table and a 14-run size sparkline. There is no
download endpoint in M1; files remain root-only on the server.

## Mail hosting (M1)

Panel-side mail hosting for Postfix/Dovecot/OpenDKIM. The API stores domains,
mailboxes, aliases, service intent and dev/public settings; it never writes
service files. Every stack mutation calls the root-owned
`/usr/local/sbin/cloudpanel-mail-helper` with a JSON document on stdin. Helper
stdout is not returned and stderr is never forwarded; failures map to 503.
Deployment/runbook stays in [mail-server.md](mail-server.md).

Migration `018_mail_hosting.sql` (schema version 18) adds `mail_domains`,
`mailboxes`, `mail_aliases`, `mail_hosting_settings` (singleton; `mail_settings`
belongs to the outbound platform mailer from migration 017) and
`mail_service_state` (stack/postfix/dovecot/opendkim, all `desired=false`).
Audit rows reuse `mail_events` (nullable `domain_id`/`actor_id` added in 018).
Dovecot hashes are `{SHA512-CRYPT}` from `doveadm pw`, with a `crypt(3)`
fallback; no plaintext column exists and plaintext is never logged.

| Method | Path | Behaviour |
|---|---|---|
| GET | `/admin/mail/hosting/settings` | Superadmin dev/public runtime settings |
| PUT | `/admin/mail/hosting/settings` | Validates bind/host/limits; mode change needs the mode name as `confirm`; applies `apply-config` when the stack is on |
| GET | `/admin/mail/status` | Desired/actual per service from the DB plus helper `status`, stack health, last errors |
| POST | `/admin/mail/services/{stack\|postfix\|dovecot\|opendkim}` | `{on, confirm}`; `confirm` must be `etkinleştir` when enabling; sub-services require the stack (409); 503 on helper failure |
| GET | `/admin/mail/usage` | Domain/mailbox/alias counts, quota sum, optional helper disk |
| GET | `/admin/mail/domains` | Scoped list with mailboxes, aliases, quotas and measured usage |
| POST | `/admin/mail/domains` | Superadmin any valid domain; reseller only a site they own and the site's domain/subdomain; 409 duplicate; 503 when stack is off |
| PATCH | `/admin/mail/domains/{id}` | `active`, `dkim_selector`; `domain-apply` |
| DELETE | `/admin/mail/domains/{id}` | `{confirm}` must equal the domain |
| POST | `/admin/mail/domains/{id}/dkim` | `dkim-generate`; returns the TXT record once |
| GET | `/admin/mail/dns/{domain}` | MX/SPF/DKIM/DMARC guidance for a visible domain |
| GET/POST | `/admin/mail/mailboxes` | Scoped list / create; optional password is hashed, a generated password is returned exactly once |
| PATCH/DELETE | `/admin/mail/mailboxes/{id}` | Quota/active edit; delete `{confirm}` equals the local part |
| POST | `/admin/mail/mailboxes/{id}/password` | Reset; plaintext returned once, hash stored, `mailbox-set` gets the hash |
| GET/POST | `/admin/mail/aliases` | Scoped list / create; destination must be a valid address |
| PATCH/DELETE | `/admin/mail/aliases/{id}` | Active toggle / delete `{confirm}` equals the source local part |
| POST | `/admin/mail/sync` | Rebuilds helper maps from the DB (`sync-maps`) |

Scoping: superadmin sees all domains; a reseller sees domains attached to sites
owned by their customers; a customer sees their own domains read-only. Mutations
are 403 for customers. Quotas are `0..102400` MB, local parts are lower-case
`a-z0-9._-`, and conflicts return 409. `GET /admin/mail/settings` and
`/admin/mail/test` remain the outbound platform mailer endpoints from
[mail.md](mail.md); hosting settings live under `/admin/mail/hosting/settings`.

## Abonelikler, servis planları ve alan adları (M1)

Abonelik faturalanabilir birimdir; alan adı değildir. Bir abonelik bir planın
**dondurulmuş limit kopyasını** (`subscriptions.limits`) taşır ve altında N
alan adı barındırır. Plan düzenlemesi satılmış aboneliği değiştirmez; yalnız
açık `POST /subscriptions/{id}/sync-plan` çağrısı yeni anlık görüntüyü uygular.
Tasarım: [subscription-domain-model.md](subscription-domain-model.md).

Migration `021_subscriptions.sql` (şema sürümü 21) şunları ekler:
`service_plans` (`key` text PK, `limits` jsonb, `is_default`), `subscriptions`
(uuid, sahip/bayi, plan, limit+usage jsonb, `hosting_kind`, `primary_domain_id`,
durum), `domains` (uuid, `hostname citext UNIQUE`, `kind`, parent, `site_id`,
docroot, DNS/mail/SSL bayrakları, durum), `subscription_events` (append-only
denetim) ve `sites.subscription_id` (nullable FK). Seed planlar: `micro`
(varsayılan), `small` ve yalnız geriye dönük demolara atanan `legacy`.

**Backfill:** her mevcut site → 1 abonelik + 1 primary domain. Sahip ve bayi
korunur; UUID olmayan `php-demo`/`node-demo` satırları `owner_user_id NULL` ve
`legacy` planıyla eşlenir. Backfill idempotenttir: aynı gövde yeniden
çalıştırıldığında kopya üretmez; hiçbir kolon/tablo düşürülmez.

Limit anahtarları (jsonb): `max_sites`, `max_domains`, `max_addon`,
`max_subdomains`, `max_aliases`, `max_disk_mb`, `max_mailboxes`,
`max_databases` ve izin listesi `hosting_kinds` (`standard`, `mail_only`,
`dns_only`). `max_domains`, primary + tüm alt türleri kapsamak zorundadır.

Domain türleri: `primary|addon|subdomain|alias`. Hosting türleri:
`standard|mail_only|dns_only`. Alias hedef runtime'ı paylaşır (vhost, docroot,
WAF durumu, sertifika SAN'ı); **runtime slotu tüketmez**. Addon/subdomain
M1'de yalnız PHP'dir; konteyner addon isteği açık mesajla `422` döner.

| Method | Path | Rol / davranış |
|---|---|---|
| GET | `/service-plans` | Katalog; her rol okur, abonelik sayısı eklenir |
| POST | `/service-plans` | Superadmin; `key` verilmezse addan türetilir; limitler doğrulanır |
| PATCH | `/service-plans/{key}` | Superadmin; yalnız katalog değişir, mevcut snapshot etkilenmez |
| GET | `/subscriptions?status&owner&q&page` | Superadmin tümü, reseller kendi müşterileri, customer kendi |
| POST | `/subscriptions` | Admin/reseller (customer `403`); `201` + primary domain + varsa `site_id`/`job_id` |
| GET | `/subscriptions/{id}` | Kapsam; limit, taze usage ve `domain_counts` |
| PATCH | `/subscriptions/{id}` | Superadmin; `plan_key` (kullanım yeni planı aşarsa `409`), `status`, `limits_override` (kullanım altına inemez) |
| POST | `/subscriptions/{id}/sync-plan` | Superadmin; `{dry_run, force, confirm}`. Kullanım yeni limiti aşıyorsa `409` + `violations`; `force` primary hostname onayı ister |
| POST | `/subscriptions/{id}/suspend` \| `/resume` | Superadmin; domain durumları birlikte değişir; tekrar aynı durum `409` |
| DELETE | `/subscriptions/{id}?confirm=<primary hostname>` | Superadmin; soft delete, domain satırları `deleted`, runtime korunur ve abonelikten ayrılır |
| GET | `/subscriptions/{id}/domains` | Kapsam; primary → addon → subdomain → alias sırası |
| POST | `/subscriptions/{id}/domains` | Admin/reseller; `{hostname, kind, parent_id?, docroot?, mail_enabled?, runtime?}` |
| GET | `/domains/{id}` | Kapsam; parent, site ve abonelik özeti |
| DELETE | `/domains/{id}?confirm=<hostname>` | Primary `409`; alias helper `remove` çağırır; runtime silinmez, abonelikten ayrılır |
| POST | `/domains/{id}/promote` | Superadmin; yalnız addon → primary **rol takası**; vhost yeniden adlandırılmaz |
| GET | `/ui/menu` | Rol bazlı menü ağacı + rozet sayaçları (`role`, `groups[].items[]`) |
| GET | `/ui/counts` | `sites, domains, customers, resellers, subscriptions, mailboxes, databases, aliases, open_alerts, jobs_open` |

`POST /subscriptions` gövdesi: `{hostname, plan_key, owner_user_id,
reseller_id?, hosting_kind, mail_enabled, dns_enabled, php_version?}`.
`standard` primary bir PHP runtime açar (M1'de yalnız PHP 8.3); `mail_only` ve
`dns_only` runtime açmaz, primary domain `site_id NULL` olur. Bu türler yalnız
planın `hosting_kinds` izin listesinde varsa kabul edilir.

Runtime alan adları (addon/subdomain/primary) `sites` satırını `/sites` ile
**aynı admission yolundan** açar (`app.admit_site`); job `202` semantiğiyle
arkaplanda çalışır, domain satırı önce `pending`, provision bitince `active`
olur. Alias satırı root-owned `cloudpanel-domain-alias` fiilini JSON stdin ile
çağırır: `{action: add|remove, hostname, target_domain}`. Helper kurulu değilse
`503` döner ve satır yazılmaz; sahte başarı üretilmez.

Posta kutusu ve veritabanı modülleri kendi uçlarını korur; abonelik kotasını
okumaları gerektiğinde `subscription_api.enforce_resource_limit(db, site_id,
resource)` aynı sayımı kullanır (`sites`, `domains`, `databases`, `mailboxes`,
`aliases`, `disk_bytes`). Domain oluşturma ve `sync-plan` bu sayımın aynısını
kullanır; `subscription_usage` yerine `subscriptions.usage` anlık görüntüsü
tutulur.

RBAC: superadmin tümü; reseller yalnız kendi müşterilerinin abonelik/domain
kayıtları (oluşturma ve silme dahil); customer yalnız kendi kayıtlarını okur,
mutasyon `403`. Hata kodları: kapsam dışı `404`, yetki `403`, hostname çakışması
`409`, doğrulama/limit/tür `422`, helper yokluğu `503`.

`/sites` uçları uyumluluk için değişmedi. Yeni bir `/sites` kaydı aynı
transaction içinde varsayılan `micro` abonelik + primary domain açar
(`ensure_default_subscription`), böylece runtime sahipsiz kalmaz.

## Alan adı başına SSL/TLS (`ssl_api.py`)

`GET /domains/{id}/ssl` alan adının (alias ise hedef alan adının) sertifikasını
döndürür: `issuer`, `subject`, `sans`, `not_before`, `not_after`, `days_left`,
`source` (`local-ca` | `letsencrypt` | `imported`), `key_mode`,
`key_matches`, `chain_valid`, `vhosts` ve yönetilen `hsts` / `force_https`
durumu. Alias satırı `alias_of` ve hedefin SAN kapsamını (`aliases[].covered`,
`alias_sans_missing`) taşır. Anahtar materyali ve ACME kimliği hiçbir yanıtta
yer almaz.

| Method | Path | Rol | Davranış |
|---|---|---|---|
| GET | `/domains/{id}/ssl` | kapsam | Durum + SAN + vhost listesi |
| POST | `/domains/{id}/ssl/reissue` | superadmin, kendi reseller’ı | `{include_aliases, confirm}`; `202` + `job_id`, `confirm` alan adıyla eşleşmeli |
| GET/POST | `/domains/{id}/ssl/hsts` | GET kapsam, POST admin/reseller | `{enabled, max_age, include_subdomains, preload}`; preload ≥ 31536000 ve includeSubDomains ister |
| GET/POST | `/domains/{id}/ssl/force-https` | GET kapsam, POST admin/reseller | `{enabled}`; HTTP→HTTPS `301` ve döngüsüzlük doğrulanır |
| POST | `/domains/{id}/ssl/upload` | superadmin, kendi reseller’ı | `{private_key, certificate}`; anahtar eşleşmesi, süre ve alan adı denetlenir, CloudPanel’e “içe aktarılmış” olarak kaydedilir (gece yenilemesi üstüne yazmaz); anahtar geri dönmez, loglanmaz |
| POST | `/domains/{id}/ssl/letsencrypt` | superadmin, kendi reseller’ı | `{email, include_aliases, confirm}`; uygun değilse senkron `422`, uygun ise `202` + `job_id` |
| GET | `/domains/{id}/ssl/jobs/{job_id}` | kapsam | `queued\|running\|succeeded\|failed`, sonuç veya hata |

Tüm mutasyonlar root-owned `/usr/local/sbin/cloudpanel-domain-ssl`
yardımcısının `status|reissue|hsts|force-https|letsencrypt|upload` fiillerine JSON
stdin ile gider; sudoers her fiil için tek çapa satırı içerir, alan adı ve
parametreler argv’ye girmez. Yardımcı yalnız
`/etc/nginx/sites-enabled/<domain>.conf` ile
`/etc/nginx/ssl-certificates/<domain>.{crt,key}` çiftine dokunur, `flock` ile
serileşir, her dosyayı `/var/backups/cloudpanel-domain-ssl/` altına yedekler,
`nginx -t` ve reload sonrası hata varsa anlık görüntüyü geri yükler.
HTTP-01 ile alınan sertifikayı CloudPanel’in gece işi yeniler. DNS-01 ile alınanlar
`/var/lib/cloudpanel-domain-ssl/<domain>.json` içine yazılır ve son 30 gününde
`cloudpanel-domain-ssl-renew.timer` (03:50, `renew` fiili, API’ye kapalı) ile yenilenir.

HSTS ve HTTPS yönlendirmesi işaretli bloklarla (`BEGIN/END CLOUDPANEL ...`)
yazılır: tekrar uygulamak kopya üretmez, kapatmak yalnız işaretli bloğu siler.
Panel dışı bir HSTS başlığı ya da yönlendirme varsa yardımcı çakışmayı
raporlar (`hsts_unmanaged`, `force_https_unmanaged`) ve ikinci kural eklemez.
`reissue` yalnız yerel CA sertifikasını yeniler; genel sertifika
(`use_letsencrypt`) ve içe aktarılmış sertifika (`imported_certificate`)
`409` ile reddedilir, böylece güven zinciri sessizce düşürülmez.

Let’s Encrypt yalnız alan adı bu sunucuya veya `*.cfargotunnel.com`
CNAME’ine çözümleniyorsa denenir; özel/test adları, çözümlenmeyen ve başka
sunucuya giden adlar `422` ile gerekçeli reddedilir. ACME istemcisi veya
Cloudflare kimliği yoksa `503`. Verme işlemi mevcut sertifikayı önce
yedekler; ACME ya da kurulum hatasında çalışan sertifika korunur.

RBAC: superadmin tüm alan adları; reseller yalnız kendi müşterilerinin
aboneliklerindeki alan adları; customer yalnız okuma (M1). Kapsam dışı `404`,
müşteri mutasyonu `403`, çakışma `409`, doğrulama/uygunluk `422`, yardımcı
yokluğu `503`, altyapı hatası `502`.

## Alan adı başına DNS yönetimi (`dns_api.py`)

Kaynak doğruluk PowerDNS'tir: SQLite backend, `127.0.0.1:1053` (UDP/TCP) ve
`127.0.0.1:8081` REST API. Kontrol API'si PowerDNS anahtarını okumaz; her işlem
root sahipli `/usr/local/sbin/cloudpanel-dns` yardımcısına JSON stdin ile gider
(`list`, `read`, `apply`). Yardımcı, `dns_api.py` dosyasının root sahipli
kopyasıdır ve yalnız stdlib kullanır; `api.key` dosyasını yalnız o açar.

Bölge çözümü: `domains.hostname` için en uzun ata PowerDNS bölgesi seçilir
(`blog.ornek.com` → `ornek.com`). Kayıt adı hem bu bölgenin hem alan adının
altında olmak zorundadır; iki kontrol de (API ve yardımcı) ayrı ayrı uygulanır.
Bölge yoksa GET `zone.exists=false` + `zone_missing` uyarısı döner, yazma `409`.

| Method | Path | Rol | Davranış |
|---|---|---|---|
| GET | `/domains/{id}/dns` | kapsam | Bölge (ad, tür, serial), kayıtlar (`id,name,type,ttl,content,priority,managed,editable`), uyarılar, yetenekler |
| POST | `/domains/{id}/dns/records` | superadmin, kendi reseller’ı | A/AAAA/CNAME/MX/TXT/SRV/CAA; `409` çakışma, `422` doğrulama |
| PATCH | `/domains/{id}/dns/records/{record_id}` | superadmin, kendi reseller’ı | Ad/tür/TTL/içerik/öncelik; `record_id` içerikten türetilen kararlı hash’tir |
| DELETE | `/domains/{id}/dns/records/{record_id}?confirm=<ad>` | superadmin, kendi reseller’ı | Yazılı onay kayıt adıyla eşleşmeli; NS için `force=true` + superadmin |
| POST | `/domains/{id}/dns/template` | önizleme: kapsam, uygulama: yazma | `{dry_run,site_ip,mail,caa,spf,dmarc,dkim,overwrite,confirm}` |

Şablon varsayılanları: kök ve `www` için A → `site_ip` (verilmezse mevcut kök
A, sonra `CLOUDPANEL_DNS_DEFAULT_IP`), isteğe bağlı MX + `mail` A, SPF, DMARC,
isteğe bağlı DKIM TXT ve CAA. Önizleme her değişikliği
`create|update|skip|conflict` olarak listeler ve hiçbir şey yazmaz. Uygulama
`confirm` alan adıyla eşleşmeli; çakışma varsa `overwrite` olmadan `409`.

Doğrulama: TTL `60..86400` (varsayılan 300), CNAME yalnız tek kayıt ve bölge
kökünde yasak, CNAME ile aynı adda başka tür yasak, aynı içerik `409`, SRV
`_servis._protokol` etiketi ister, TXT 255 baytlık parçalara bölünür ve kontrol
karakteri kabul etmez, CAA `flags tag "value"` biçimindedir. NS/SOA panel
yönetimindedir: SOA hiç düzenlenemez, NS yalnız superadmin `force` ile.
`record_id` deterministiktir (ad + tür + içerik); TTL değişimi kimliği bozmaz.

Eşzamanlılık: okunan bölgenin SHA-256 özeti `apply` ile gönderilir; yardımcı
yazmadan önce bölgeyi yeniden okur, özet değişmişse `stale` → `409` döner.
Böylece oku-değiştir-yaz yarışı başka bir kaydı ezmez. Her mutasyon
`subscription_events` tablosuna `dns.record.create|update|delete` ve
`dns.template.apply` olarak yazılır; audit detayında kayıt içeriği tutulmaz.

RBAC: superadmin tüm alan adları; reseller yalnız kendi müşterilerinin
aboneliklerindeki alan adları; customer okuma + şablon önizleme, mutasyon
`403` (M1 salt okunur). Kapsam dışı `404`, çakışma `409`, doğrulama `422`,
yardımcı/PowerDNS yokluğu `503`. Anahtar, yardımcı stderr'i ve PowerDNS yanıt
gövdesi hiçbir yanıtta yer almaz.

Kurulum (entegrasyon ajanı): `install_dns(app, connect, authenticate)` çağırın;
`dns_api.py` dosyasını root sahipli `/usr/local/sbin/cloudpanel-dns` olarak
kopyalayın (`0755`, sahibi root) ve sudoers’a tek çapa satırları ekleyin:

```
controlapi ALL=(root) NOPASSWD: /usr/local/sbin/cloudpanel-dns ^list$
controlapi ALL=(root) NOPASSWD: /usr/local/sbin/cloudpanel-dns ^read$
controlapi ALL=(root) NOPASSWD: /usr/local/sbin/cloudpanel-dns ^apply$
```

UI: `static/views/dns.js` bağımsız modüldür; `window.KatmanDomainTabs.register`
varsa `dns` anahtarıyla kaydolur, yoksa `window.KatmanViews.dns` olarak açılır.
`ctx` alanları: `domainId` (zorunlu), `hostname`, `api.request(method,path,body)`
veya `request`, `token`. Tüm değerler `textContent` ile yazılır; kayıt içeriği
hiçbir zaman HTML olarak yorumlanmaz.

### Alan adı bazlı Mail sekmesi (`mail_domain_api.py`)

Global posta yönetimi (`/admin/mail/*`, `mail_hosting_api.py`) değişmez. Yeni
yüzey aynı `mail_domains` / `mailboxes` / `mail_aliases` satırlarını abonelik
domaini (`domains.id`, UUID) üzerinden sunar; `mail_domains` satırı hostname ile
eşlenir ve `POST .../enable` sırasında yoksa oluşturulur (migration gerekmez).

| Metot | Yol | Not |
| --- | --- | --- |
| GET | `/domains/{id}/mail` | `enabled`, posta hostname'i, sayaçlar, kota, DKIM durumu, MX/SPF/DKIM/DMARC + `copy`, yığın durumu, limit ve izinler |
| POST | `/domains/{id}/mail/enable` | `{create_dns?}`; `true` → `501` (otomatik DNS yok). Idempotent; helper `domain-apply` |
| POST | `/domains/{id}/mail/disable` | `{confirm: <hostname>}`; yalnız domaini pasifleştirir, posta kutuları silinmez |
| GET/POST | `/domains/{id}/mail/mailboxes` | Liste / oluşturma; parola yalnızca oluşturma yanıtında bir kez |
| POST | `/domains/{id}/mail/mailboxes/{mailbox_id}/password` | Parola sıfırlama; yeni parola bir kez döner |
| PATCH/DELETE | `/domains/{id}/mail/mailboxes/{mailbox_id}` | Kota/aktif; silme `{confirm: <local_part>}` |
| GET/POST | `/domains/{id}/mail/aliases` | Takma ad listesi / ekleme |
| DELETE | `/domains/{id}/mail/aliases/{alias_id}` | `{confirm: <source_local>}` |
| GET | `/domains/{id}/mail/capabilities` | `forwarder`, `autoresponder`, `create_dns` = `false` |
| POST | `.../mailboxes/{mailbox_id}/forward` \| `/autoresponder` | `501`: yüklü helper bu fiilleri desteklemiyor |

Limitler abonelik anlık görüntüsünden okunur: `max_mailboxes` toplam posta
kutusu sayısına uygulanır (`422`, `max_mailboxes (kullanılan/limit)`), planın
`hosting_kinds` listesi `standard` veya `mail_only` içermeli, `dns_only`
abonelik posta açamaz. Etkin olmayan abonelikte yazma `409`, posta yığını
kapalıyken yazma `503`.

RBAC: superadmin ve aboneliğin sahibi reseller tam yönetir. Customer kendi
aboneliğinde okur ve **posta kutusu parolasını sıfırlayabilir** (posta
kutusunun ayrı bir sahip kimliği yok; abonelik sahibi en dürüst vekildir).
Customer etkinleştirme/devre dışı bırakma, posta kutusu ve takma ad yazma
yapamaz (`403`). Kapsam dışı domain/mailbox/alias `404` döner (varlık sızdırmaz).

Güvenlik: `password_crypt` hiçbir okuma yanıtına/select listesine girmez;
parolalar helper'a `{SHA512-CRYPT}` olarak gider ve log'a yazılmaz. Takma ad
yazımı helper'ın kendi PostgreSQL bağlantısıyla görmesi için satır commit
edildikten sonra `sync-maps` çağırır; senkron başarısızsa satır geri alınır.
Denetim `mail_events` tablosuna `domain-create`/`domain-update`/
`mailbox-*`/`alias-*` olarak, parolasız `detail` ile yazılır.

UI `static/views/mail.js` bağımsız modüldür: `KatmanDomainTabs.register('mail',
...)` varsa kaydolur, yoksa `KatmanViews.mail` olarak açılır. Durum kartı, kota
çubukları, posta kutusu ekle/düzenle/sil, tek seferlik parola, takma adlar ve
"Kopyala" düğmeli DNS bloklarını DOM API'siyle (HTML metni yorumlamadan) çizer.
