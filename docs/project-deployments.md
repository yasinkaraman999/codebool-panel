# Private project deployments

> **2026-12-25:** Node.js siteleri bu yolu kullanmaz; ZIP/sürüm/geri dönüş yalnız PHP, Python ve .NET içindir. Node: [node-apps.md](node-apps.md).

The loopback panel at http://127.0.0.1:18880/ supports source deployment for newly
created PHP/Node/Python/.NET sites. Fixed php-demo/node-demo remain unchanged and cannot use
these routes. Customers deploy only their own sites, resellers their customers,
and administrators all enabled customer sites. Disabled customers or parents block
source, history and rollback access. No real public domain or Internet ingress is
required for local `.test` verification.

## Source and application contract

Use **Proje dağıtımı ve sürümler** on a ready site. Upload a root-level ZIP or use
`https://github.com/OWNER/REPOSITORY` and a branch, such as `main`. This first Git
version supports public GitHub branches only: it downloads the branch archive from
GitHub codeload, not a working Git checkout. No SSH, credentials, private repos,
submodules, tags, arbitrary servers or user Git configuration. Mutable branches
are snapshotted and content-hashed for that release. Replaying the same request
returns its original job; a changed ZIP/options with that request ID is rejected.

Limits: 12 MiB ZIP, 24 MiB expanded source plus fetched package archives, 1500
entries, path depth16, at most3000 total files/implicit directories, 8 MiB single file, at most 200:1 compression above 1 MiB. Names use a
restricted ASCII character set. Traversal, absolute/drive/backslash/control paths,
ambiguous case, duplicates, file/directory collisions, encrypted entries, archive
symlinks, FIFO/devices and nested `.git`/`.hg`/`.svn` metadata are rejected. ZIPs
are parsed without privileges; root never opens/extracts hostile archives.

PHP 8.3 accepts prebuilt `index.php` at ZIP/repository root, with vendor included.
Composer install/build is not implemented. Publication changes nginx root to a
sealed release. Dotfiles such as `.env` are denied before asset/PHP regex locations.
The published tree is read-only to PHP; writable application storage and custom
public subdirectories are future work. Existing FPM process/memory limits remain.
PHP aggregate CPU/RAM are still admission reservations, not hard cgroup limits.

Node24 apps listen on `0.0.0.0:3000`, or use supplied `PORT=3000`. Choose
`node server.mjs` or fixed `npm run start`; scripts execute only inside the
nonroot runtime. Optional dependency install requires package-lock version3 and
package.json. Only integrity-pinned SHA512 HTTPS tarballs from
registry.npmjs.org are accepted, <=100 distinct packages, <=3 MiB/package,
<=24 MiB total source+compressed packages, fetch budget90s. `git:`, `file:`,
linked/bundled packages and alternate registries are refused. Install-only omits
dev dependencies. Build includes dev dependencies and requires a `build` script.

Package tarballs are fetched as inert bytes with public IP validation and pinned
HTTPS, no proxy/config/redirect. The fixed sandbox seeds its private npm cache from
verified tarballs, runs `npm ci --offline --ignore-scripts` (optionally omit=dev),
then optionally `npm run build --offline`. Lifecycle install scripts never run;
explicit build scripts run with no network. Native compilation and network-needing
builds are unsupported. Already bundled JS dependencies also work.

Python 3.12 is **run-only**; no build or dependency step exists. The release root
must contain exactly one of `app.py`, `main.py` or `wsgi.py`. `app.py`/`main.py`
run as `python3 -B <file>` and must serve HTTP on `0.0.0.0:3000`; `wsgi.py` is
served by a stdlib `wsgiref` bootstrap and must expose `application`. Zero
entrypoints are rejected as missing and multiple entrypoints as ambiguous, with
distinct errors and no fallback. pip, virtualenv, `requirements.txt`, arbitrary
commands, custom start commands, Dockerfiles and npm-style install/build options
are refused, so deploy
options with build, install or a non-server start return 422 naming the field. The
runtime image is the pinned `python:3.12-slim` multi-arch index digest with `--pull=never`.
Releases keep the same active-plus-two retention and rollback journal as the other
container kind.

.NET is **run-only** as well; the server never runs `dotnet publish`, NuGet
restore or any source build. Upload the output of a local publish. The release
root must contain exactly one application: a real apphost `<name>` (executable
ELF whose basename matches an existing `<name>.dll`, started as `./<name>`) is
preferred; otherwise exactly one `<name>.dll` with both
`<name>.runtimeconfig.json` and `<name>.deps.json` (framework dependent, started
as `dotnet <name>.dll`). `createdump`, `lib*.so`/`*.so` runtime files and
dependency DLLs never count as candidates, so a self-contained publish is not
ambiguous. A `<name>.dll` beside its own apphost is the same application, and
`*.runtimeconfig.json`/`*.deps.json` never identify it on their own. Zero
applications are rejected as `Dotnet entrypoint missing; publish exactly one
executable apphost or one <name>.dll with a sibling <name>.runtimeconfig.json
and <name>.deps.json`; more than one real candidate as `Ambiguous Dotnet
entrypoint (<names>)`, with no fallback.
NuGet restore, source build, Dockerfiles, custom start commands and build/install
options are refused, so deploy options with build, install or a non-server start
return 422 naming the field. The runtime image is
`mcr.microsoft.com/dotnet/aspnet:10.0` multi-arch index digest
`sha256:12b1135f5f8b3c0a214f2a680ff2033dff4f684f445d6c697d9524ceeb303586` with
`--pull=never`; 10.0 is used because .NET 8/9 are EOL as of 2026-11-10. Container
port is 8080. The 8 MiB per-file and 24 MiB total upload budgets are unchanged,
with dotnet-specific oversize errors that state the limit, observed size and the
run-only hint. Releases keep the same active-plus-two retention and rollback
journal.

Build sandbox: pinned cached image, pull=never, UID1000, network=none, read-only
root, dropped capabilities, no-new-privileges, 256 MiB memory+same swap cap,
0.5CPU,32PIDs, /work64MiB tmpfs and /tmp64MiB noexec tmpfs. No Docker socket,
platform secrets or writable host cache/work mount. Hard wall time180s,
stdout36MiB and stderr64KiB; overflow/timeouts kill the exact container.
Docker daemon build logging is disabled. Only the fixed readonly exporter emits
canonical regular files, <=24MiB/1500files. Internal npm `.bin` links to Node
shebang scripts become fixed launchers invoking the original target path, retaining
relative-import behavior. Other output links/special files are refused.

Runtime stays bounded by its site's original Docker resource/read-only-bind policy.
Readiness checks the selected relative path for local nginx HTTP200, with a bounded
retry budget: in this release path, container kinds get a 20 s monotonic deadline
(PHP keeps the short budget). Node, Python and .NET use stop/replace/start on their
fixed loopback port; this causes brief downtime. Failure restores and starts the prior container.
PHP changes its root then verifies readiness; failure restores prior nginx text and
reloads. A failed container readiness check captures a bounded, redacted
`docker logs --tail 40` in the release logs and reports `OOMKilled`/`ExitCode`
before restoring the previous release.
Runtime network behavior remains the reviewed Docker bridge policy; the **build**
has no network. Public DNS/certificates are a separate phase.

## Trust boundary, history and retention

Root helper accepts exactly `deploy-release UUID`; sudoers and helper independently
validate canonical UUID grammar. It independently reads enabled ownership/site and
release options from PostgreSQL, derives every path/user/container/port, and uses
the existing global infrastructure flock. API admission serializes jobs per site,
with one executor and one upload/fetch semaphore through source processing. Uploads have an absolute60s deadline.

The API's source spool is `/var/lib/cloudpanel-control/sources/<releaseUUID>.json`.
Root opens one nonblocking/no-follow FD, requires a regular controlapi-owned file,
linkcount1 and size cap, checks the DB whole-file SHA256, then revalidates every
canonical path/digest before sealing root-owned files. No API pathname is reused
after that snapshot. Root publication never follows tenant paths or sandbox output.

Root state: `/opt/cloudpanel-releases/<siteUUID>/state.json` mode0600, containing
`active`, `releases` (configuration and every file SHA256), and `pending` only during
switch. PHP release ancestor/root are root:site-primary-group0750; unrelated site
UIDs cannot traverse. Node site ancestor root:root0700; Docker mounts only its exact
release child. Provision journal ends at configured for a dotnet site awaiting its
first deployment: sites.state is already ready once provisioning completes, and
active_release IS NULL marks the site as awaiting deployment; the journal only
advances configured→deployed after the first successful activation, and original
starter provisioning retries fail closed. Interrupted switches retain a bound pending transaction with the verified old Docker ID or exact old/new PHP vhost text. Startup reruns only the interrupted exact release helper; it verifies observed resources and restores the last verified application (or starter), including health, before clearing pending. Committed-but-unreported activation is verified and reconciled as success. Foreign/drifted resources fail closed for exact-site operator inspection. Orphan builders are removed only after exact name/label/image/sandbox/mount checks.

The active plus two prior successful source releases are retained. Rollback accepts
only an owned, successful, retained release already in the root journal and checks
its immutable hashes. It accepts no new source/config. Older metadata remains in
history with retained=false and cannot roll back. API spool and temporary root
source snapshots are deleted after the attempt; failed uncommitted releases are
removed only from root-derived UUID paths after regular-file/root-owner checks.
Completed helper outcomes stay in memory until DB commit succeeds; reads reconcile
a DB outage. A service restart schedules bounded exact-release reconciliation. Ambiguous or foreign root state still requires operator inspection.

Logs are scoped with the release, bounded64KiB, stripped of ANSI/control sequences
and common token/password/credential-URL patterns, and escaped in the UI. They
contain actual npm diagnostics, never root command output. Redaction cannot infer
every application secret: do not print secrets in builds. No user environment or
secret-management editor is exposed in this milestone.

## API

- POST `/sites/{UUID}/releases`: raw ZIP body, or empty body for GitHub;
  `X-Deployment-Options` JSON header (<=2048bytes) with request_id, source zip/github,
  repository/null, branch, install/build booleans, start server/npm, health_path.
- GET `/sites/{UUID}/releases`: scoped status/stage/logs/retention and active release.
- POST `/sites/{UUID}/rollback`: `{request_id,release_id}`.
- Existing scoped jobs include deploy-release/rollback-release and release_id.

Cookie requests preserve exact Origin/Host/CSRF validation; bearer callers require
the same scoped ownership. Project bytes, tokens and passwords are never logged.

## Install and verification

Run the reviewed `sudo bash ops/deploy-control-api.sh` in watched tmux codex:0.0.
It stops the API, makes a protected complete source/helper backup and custom-format
PostgreSQL dump before migration003. It preserves all real users/sessions/jobs,
adds releases/active pointer/job association and a per-site outstanding-job index;
no destructive down migration. Runtime database grants remain DML only.

Tests use a random schema in explicit `cloudpanel_control_test`, never production:

```sh
sudo -u postgres env CONTROL_TEST_DATABASE_URL='dbname=cloudpanel_control_test user=postgres host=/var/run/postgresql' /tmp/cloudpanel-backend-test-venv/bin/python -m pytest services/control-api/tests/test_deployment.py services/control-api/tests/test_releases.py services/control-api/tests/test_provisioning.py services/control-api/tests/test_browser.py -q -p no:cacheprovider
node --check services/control-api/static/app.js
```

Live fixtures must prove ZIP PHP+Node+Python+.NET, public GitHub dependency install, a real
sandbox build, CLI relative-import launcher, Python and .NET entrypoint rejection, health
failure preserving/restoring previous response, rollback, dotfile denial, cross-site
Unix read denial and actual desktop/mobile panel flows. Keep exact temporary fixture IDs/identities
through independent deployment and subsequent local DNS/TLS verification. Final
cleanup uses only those exact CloudPanel sites/users/containers/journals/release
roots and coherently deletes their jobs/releases/site and temporary identities;
never broad-delete by prefix or touch the actual admin or prior job history.

## Panelden dağıtım (2026-11-23)

Alan adı görünümünde **Dağıtım** sekmesi (Genel'in yanında) ZIP veya herkese açık GitHub dalı
ile dağıtır. Konteyner sitesi (Node/Python/.NET) ilk release'ten önce Genel sekmesinde
"Uygulama yüklenmedi" durumunu ve "Uygulama yükle" butonunu gösterir; ziyaretçi bu sürede UTF-8
"Uygulama hazırlanıyor" bekleme sayfasını görür. .NET örneği: `examples/dotnet-mvc`
(`dotnet publish -p:UseAppHost=false`, `UseForwardedHeaders`, `UseHttpsRedirection` yok).
