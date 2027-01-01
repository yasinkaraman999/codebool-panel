# PHP, Node, Python and .NET site creation (private development milestone)

> Node.js, Python ve .NET siteleri konteynerde çalışmaz: [node-apps.md](node-apps.md), [python-apps.md](python-apps.md), [dotnet-apps.md](dotnet-apps.md). Konteyner ve uyku modu kodu 2027-01-01'de kaldırıldı.

`POST /sites` accepts only `domain`, `kind` (`php`/`node`/`python`/`dotnet`), `profile`
(`micro`/`small`), enabled customer UUID `owner_id`, and caller-generated UUID
`request_id`. Administrators can create for any enabled reseller's enabled
customer; resellers only for their own enabled customers. Customers cannot create
or retry sites. The UI links to user setup when no eligible customer exists.
Ownership of newly provisioned sites is immutable in this milestone.

Domains use nontransitional UTS46/IDNA normalization and lowercase ASCII storage.
No schemes, ports, IP addresses, paths, wildcards, trailing dots or whitespace;
labels follow DNS hostname rules. Limit is 128 ASCII characters (CloudPanel's
schema). `www`, mail/FTP/panel/admin/localhost prefixes, internal/reserved suffixes
and existing demonstrations are refused. `.test` is deliberately allowed for
private smoke testing. CloudPanel creates www aliases; helper preflight rejects
existing names/aliases and external CloudPanel records. No domain ownership or
public DNS verification is implied.

A single PostgreSQL advisory transaction lock serializes enabled ownership,
reseller limits, global development capacity, unique domain, request idempotency,
site reservation and durable job admission. Identical actor/request replay returns
the original job; changed fields return 409. Reservations survive failures,
disabled owners and retries. The new-site host budget is 512 MiB / 1000 milliCPU
in addition to the two existing demos. Admission allows four outstanding jobs,
executed by the existing one-worker executor. This is a small private VM budget,
not a live memory meter or a general hosting scheduler.

New jobs/sites progress `pending` → `provisioning` → `ready` or `failed`.
GET /sites and GET /jobs preserve tenant scope. POST /sites/{UUID}/retry requires
an enabled customer/parent and a failed site, reuses its reservation and original
job. Interrupted jobs become failed at process startup. Initial DB writes retry three times before any helper executes. Terminal results are retained in memory until a committed transaction succeeds; inventory/job reads reconcile completed outcomes after DB recovery. A root helper has already exited before its terminal result becomes retryable. Subcommands kill their entire process group on timeout; the API helper timeout exceeds the sum of the bounded provisioning stages. No general delete, reassignment or mail is exposed. Managed `.test` sites receive automatic local DNS and local-CA TLS in the separate [local network milestone](local-network.md); public delegation and ACME remain out of scope. Ready sites now support [bounded project deployments](project-deployments.md) and per-site MariaDB [databases](#databases) for PHP sites.
Fixed demo operations remain routed exclusively to the old fixed helper.

## Privileged boundary and partial failures

Root-owned `cloudpanel-site-helper` accepts exactly `provision-site UUID` via a
sudo argv regex plus independent canonical UUID validation. It reads only selected
manifest fields from PostgreSQL through local postgres, validates their grammar
again, derives user/container/path/port itself, and never evaluates shell text.
Application data is not executable or trusted infrastructure configuration. The
API has no Docker socket/group access and cannot change helper code, images,
commands, templates, runtime scripts or root journal files.

Before CLI create it checks CloudPanel's SQLite inventory read-only, nginx names,
Linux account/home, runtime paths, listening ports and stopped Docker port
bindings. CloudPanel official CLI creates PHP 8.3 with Generic template, or a
reverse proxy for Node, Python and .NET. Random disposable site password exists only in helper
memory/CLI argv (required by CloudPanel); stdout/stderr are discarded. Password
is immediately locked and shell changed to nologin. No SSH key is installed.
CloudPanel normally clears its internal user_password field after creation;
validation checks only that NULL boolean, never prints credentials.

A root-owned mode600 journal binds the complete validated manifest before create.
Only a successful CLI return advances `creating` to `created`; an interrupted or
failed CLI at `creating` is deliberately **not** automatically retried. The job
reports a sanitized stage; an administrator must inspect that exact journal,
CloudPanel record, Linux account, vhost and services before deliberate repair.
Never delete a reservation to make a failed job disappear: live resources may
remain. For PHP, Node and Python, starter publication advances `created` through
`installing` to `configured` (.NET has no starter and is covered below).
An interrupted `installing` also requires manual inspection. After `configured`,
retries validate exact starter contents and fail on edits; they never republish
or overwrite application content. Runtime configuration remains bounded and
resource ownership is revalidated. Drifted containers or changed manifest fail closed.
Ready journals are idempotent. No broad cleanup or destructive rollback exists.

PHP micro: one ondemand FPM child, small: two, each memory_limit64M and30s request
termination. RAM and CPU in the UI are admission reservations; PHP has **no hard
aggregate RAM/CPU cgroup quota** in this milestone. Applications (Node.js, Python, .NET) run as the
site user; the plan's RAM/CPU ceiling is applied by `cloudpanel-node`.
No firewall/public port changes are performed. Starter returns JSON with site UUID.
`ready` means local HTTPS through nginx responded correctly; managed `.test` names
also receive automatic local DNS and local-CA TLS. Real public domains/ACME are
outside this milestone.

## Python runtime

Python runs natively since migration 096; see [python-apps.md](python-apps.md).

.NET runs natively since migration 097; see [dotnet-apps.md](dotnet-apps.md).

## Databases

Per-site MariaDB databases are a separate M1 capability layered on the reviewed
site lifecycle. **All four runtimes** can own a database. PHP/FPM uses the unix
socket (`'<user>'@'localhost'`); Node.js, Python and .NET applications connect over
TCP (`'<user>'@'127.0.0.1'`). The control plane's PostgreSQL table `site_databases` is
the source of truth; CloudPanel's own `db.sq3` metadata is never written, so
these databases do not appear in CloudPanel's UI.

Inputs are a canonical site UUID in the path, an optional `name` and an optional
`request_id` (UUID) for idempotent replay. Deletion additionally requires
`confirm` matching the database name exactly. Database and account names must
match `^[a-z][a-z0-9-]{2,30}$`. When `name` is omitted the panel derives a
deterministic name from the site UUID (`db-<first 8 hex>-<sequence>`); the
account is always generated (`cp-<first 6 hex>-<n>`) and uniqueness-checked
across live rows. Each site may own at most **3** databases, counted in
`provisioning`, `ready` and `deleting`. This is a fixed product limit that does
not consume reseller quota. Creation requires a `ready` site; all three operations
require no other active job on the site and use the same one-worker durable job
executor.

Passwords are generated by the API (40 alphanumeric characters, never
caller-supplied), handed to the root helper on **stdin only**, and returned to
the caller **exactly once** in the create response. They are never stored in
PostgreSQL, the job row, the journal, the audit log or any later response.

Password rotation closes the first M1 risk. `POST
/sites/{site_id}/databases/{db_id}/rotate` (body `{request_id?}`) returns 202
with the new password in that response frame only, using the same durable
`rotate-database` job and the same one-job-per-site gate as create/delete. The
helper changes the account password in place; nothing else about the database
or its grants changes. After the job succeeds the old password no longer
authenticates and any deploy that still has it fails until updated. A replayed
`request_id` returns `"replayed":true` and `"password":null`; the panel then
shows the fixed note *şifre yalnızca ilk yanıtta gösterilir* instead of a value.
Rotation requires a `ready` database on a `ready` site (409 otherwise, 404
outside the tenant scope) and never writes the secret to PostgreSQL, the job
row, the audit log or web storage. For container kinds rotation also rewrites
`/etc/cloudpanel-sites/<id>/db.env` (0640 root:root) and recreates the container
with `--env-file`; a failed health check restores the old password, env file and
container (`db.env.prev`). The container receives `DB_HOST=mariadb`,
`DB_PORT=3306`, `DB_NAME`, `DB_USER`, `DB_PASSWORD`.

Privileges: each database has exactly one account with the exact db-scoped list
`SELECT, INSERT, UPDATE, DELETE, CREATE, DROP, ALTER, INDEX, CREATE TEMPORARY
TABLES, LOCK TABLES, REFERENCES, CREATE VIEW, SHOW VIEW, TRIGGER` and **no
`GRANT OPTION`**, no `FILE`/`PROCESS`/`EXECUTE`/`EVENT`, no global grants and no
wildcard host. PHP uses `@'localhost'`; container kinds use their exact bridge
IP. Accounts are never shared between sites. MariaDB binds
`127.0.0.1,172.30.0.1` only and UFW allows 3306 on `cpsites0` alone, so the
listener stays non-public. The
master credential stays in CloudPanel's encrypted store and is mirrored to
`/etc/cloudpanel-control/mariadb-admin.cnf` (root, mode 0600) for the helper,
which copies it to a per-call 0600 temporary file and unlinks it. The API's
PostgreSQL role has DML only and no MariaDB privileges of its own.

Lifecycle: create, delete and rotation are durable jobs (`create-database`,
`delete-database`, `rotate-database`) executed through
`/usr/local/sbin/cloudpanel-db-helper` with exact-argv sudoers. Deletion dumps
the database first (`/var/lib/cloudpanel-db-dumps/<site>-<name>-<UTC>.sql`, root
0600) and only then drops the account and the database; a failed dump aborts
before any `DROP`. A deleted name becomes reusable: migration
`008_site_databases_reuse.sql` replaces the hard `UNIQUE` on name/username with
partial unique indexes over live rows (`status <> 'deleted'`), so a new create
with the same name starts a fresh row while the deleted row keeps its history.
Creating the same live name concurrently is still rejected with 409.
Interrupted `provisioning`/`deleting` rows and their jobs become `failed` at API
startup and are not retried automatically. A failed create attempts a
compensating drop and stores only sanitized `last_error` text; helper
stdout/stderr is discarded and failures map to fixed messages.

Failure modes: a non-ready site, a fourth database, an active site job, a
duplicate name/account or a conflicting `request_id` is refused before any
helper runs (409). Helper `not_found`, `invalid`, `conflict` and `internal`
outcomes become that job's `failed` status with reviewed static text, never
helper output. An interrupted or failed operation is left for local inspection
and a new request; nothing is replayed against MariaDB automatically.

| Status | Meaning | Retry |
| --- | --- | --- |
| provisioning | helper creating the database and account | submit a new request after the job ends |
| ready | database and account exist | none needed |
| failed | create/delete failed; inspect `last_error` | new request after local inspection |
| deleting | helper dumping, then dropping | wait for the job |
| deleted | objects removed; dump retained | name can be created again |

Retention and audit close two more M1 risks. Dumps are pruned per database on
every delete and by the `prune-dumps` helper action: a dump is removable only
when it is **older than 30 days** or beyond the **newest 10** for that database,
and never when it is **younger than 24 hours**. Policy constants live in
`db_helper.py` (`DUMP_MAX_AGE`, `DUMP_MIN_AGE`, `DUMP_KEEP_NEWEST`). Every
helper action appends one bounded JSON line to
`/var/log/cloudpanel-db-helper.log` (mode `0640`, `root:adm`, no password or
credential fields, in-helper rename at 5 MiB) and
`ops/cloudpanel-db-helper.logrotate` rotates it weekly with compression and
eight retained generations (`create 0640 root adm`).

`GET /admin/reconcile` is the fourth closure: a superadmin-only, read-only drift
report that compares `site_databases` with MariaDB inventory and never repairs.
It is documented with its request/response, 403 and pagination contract in
[control-api.md](control-api.md#per-site-databases); the panel exposes it as
*Tutarlılık raporu* with per-category counts, an itemized table and paging.

| Risk closed | Before | Now |
| --- | --- | --- |
| Lost password | delete and recreate only | one-time rotate via `/rotate`, replay returns null |
| Name reuse | hard `UNIQUE` reserved deleted names | partial unique over live rows only |
| Unbounded dumps | dumps accumulated indefinitely | 30 days / newest 10, never younger than 24 h |
| Undetected drift | no inventory comparison | read-only `/admin/reconcile`, superadmin, paginated |

Not supported in this milestone: databases for `node`, `python` and `dotnet`
containers, password retrieval (only rotation is offered), automatic backups
beyond the dump taken at deletion, per-database size or connection quotas,
multiple accounts per database, remote hosts, and managing these databases from
the CloudPanel UI. Container-runtime database access remains deferred until a
reviewed network path exists for those namespaces.

### UI verification

There is no JavaScript DOM harness in this tree, so the panel changes are
covered by source-text contract tests (`tests/test_db_ui.py`,
`tests/test_db_ui_extra.py`) plus these manual checks against the deployed UI:

- `node --check services/control-api/static/app.js` passes.
- A superadmin opens *Siteler → Veritabanları*: a `ready` row shows
  *Şifreyi yenile*; the typed-name dialog states the old password stops working;
  the 202 renders the new password once in the same
  *TEK SEFERLİK PAROLA* box with **Kopyala**, and a page reload no longer shows
  it. A replayed request renders *şifre yalnızca ilk yanıtta gösterilir*.
- The delete dialog shows *30 gün / en yeni 10 dump saklanır* and the 24-hour
  floor, and states that a deleted name can be reused.
- Only a superadmin sees the *Tutarlılık raporu* tab; reseller and customer
  sessions do not. It shows the five category counts, the itemized table and
  *Önceki/Sonraki sayfa* paging, labelled *salt okunur* with the no-repair note.
- `grep -n "localStorage\|sessionStorage\|indexedDB" static/app.js` prints
  nothing; the only secret sink is the in-memory `dbSecret` variable rendered by
  the one-time box.

## WAF (M1)

Every new site is wired into ModSecurity + OWASP CRS in `detection` mode: the
vhost gets a managed marker block and an always-present
`site-mode/<domain>.conf`. Detection only logs; an administrator can enable
blocking per site from the site card or with `POST /admin/sites/{id}/waf`.
Disabling a site writes `sites.waf_disabled=true` and turns the engine off for
that server block; the include stays so `nginx -t` never sees a missing file.

Uploads performed by the control panel (`:8443`) are a separate nginx and are
not scanned. Application uploads pass the site WAF: 12.5 MiB body limit,
`SecRequestBodyLimitAction Reject`, and the `Expect: 100-continue` false
positive is tuned before CRS. A running site job blocks a WAF toggle (409).
See [waf.md](waf.md).

## Deployment and validation

From the reviewed source on the VM, in the watched `tmux codex:0.0`:

```sh
sudo bash ops/deploy-control-api.sh
```

Deployment stops the API, preserves the entire old trusted runtime/bundle and
helpers under `/opt/cloudpanel-control.pre-provisioning-TIMESTAMP-PID`, and makes
mode600 PostgreSQL custom-format dump under
`/var/lib/postgresql/control-migration/pre-provisioning-TIMESTAMP-PID.dump` before
copying code or applying migration002. Migration adds columns/checks/indexes
without deleting users, sessions, sites or jobs; migrate is versioned and repeatable.
The DB runtime grants remain DML only. Inspect the printed paths. Restore requires
an administrator-maintained stopped-service plan for both database and code;
never run old source against a newer database without assessment.

```sh
sudo -u postgres env CONTROL_TEST_DATABASE_URL='dbname=cloudpanel_control_test user=postgres host=/var/run/postgresql' /tmp/cloudpanel-backend-test-venv/bin/python -m pytest services/control-api/tests/test_provisioning.py services/control-api/tests/test_identity.py services/control-api/tests/test_browser.py -q -p no:cacheprovider
node --check services/control-api/static/app.js
```

Tests create random schemas only in an explicit *_test database. Cover domain
injection/IDN, role/tenant/disabled isolation, exact quotas/concurrent admission,
request replay/conflicts, durable failure stages/reservation/retry, helper argv,
untrusted manifests, root path/symlink refusal and external CloudPanel conflict.
Real deployment additionally requires unique .test PHP/Node/Python/.NET sites, nginx Host/SNI
health, resource inspection, retained demo health and desktop/mobile UI creation.
Smoke fixture cleanup must identify its exact UUID/domain/account/container and
journal; wait for independent verification, use supported CloudPanel delete for
only those fixtures, and remove matching DB fixture relationships coherently.
Never broad-delete sites/users or print sessions/passwords.

## Mail hosting

Mail hosting is a separate, opt-in milestone: domains, mailboxes and aliases are
managed under the superadmin `E-posta` tab and attach to existing sites
(`mail_domains.site_id`) without changing provisioning. Resellers only manage
domains of their own customers' sites; customers are read-only. The dev default
(loopback + relay) does not accept inbound MX. Stack, Postfix, Dovecot and
OpenDKIM toggles call the root helper and are audited in `mail_events`. See
[control-api.md](control-api.md#mail-hosting-m1) and the deployment runbook
[mail-server.md](mail-server.md).

## Domain aliases (root helper)

An alias is a second hostname on an existing site vhost. `/usr/local/sbin/cloudpanel-domain-alias`
accepts JSON on stdin only:

```json
{"action":"add","hostname":"alias.example.com","target_domain":"primary.example.com"}
{"action":"remove","hostname":"alias.example.com","target_domain":"primary.example.com"}
{"action":"status","hostname":"alias.example.com"}
```

`add` appends the alias to every `server_name` directive that lists the target,
re-issues the site leaf from the local CA with the union of the existing SANs and
the alias (deduplicated, maximum 100 SANs), installs the key 0600 and the cert
0644, then runs `nginx -t` and reloads. `remove` drops the alias from the vhost
and, only when the SAN set changes, re-issues the leaf; the target and every
other SAN stay. Both verbs are idempotent: a repeat is a no-op and returns
`server_name_added=false`, `cert_reissued=false`. Two parallel adds are
serialised by `flock`, so both hostnames end up in the same certificate.

Routing: no second vhost, upstream, or WAF marker is created. The
alias resolves to the same site, nginx keeps the Host header (`$host`) and
passes the alias to the application and to the WAF rules of that vhost.
A
name that already lives only in a different server block of the same vhost
(CloudPanel's `www` redirect block) is not adopted; remove is likewise a no-op
for it.

Safety: the helper refuses an alias equal to the target, a hostname already used
by another vhost, an apex/parent zone of another vhost, wildcards, uppercase or
single-label names, and any TLS path outside
`/etc/nginx/ssl-certificates/<target>.{crt,key}`. Every touched file is copied
to `/var/backups/cloudpanel-domain-alias/` before the write. If issuance,
`nginx -t` or the reload fails, the vhost, certificate and key are restored from
the snapshot and `nginx -t` is re-run; there is no partial state. The helper
never prints key material.
