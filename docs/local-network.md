# Private local DNS and local CA TLS

Managed `.test` sites receive automatic local DNS and per-site local CA TLS after
application provisioning. Real domain names remain `pending_external`; this does
not claim public delegation, ACME issuance, browser trust or Internet ingress.
Mac DNS, hosts files and trust stores are not changed. The private panel remains
http://127.0.0.1:18880/ with its existing glass interface.

## Lifecycle and API

Migration004 adds `site_network`, certificate generations and independent network,
DNS/TLS states, and idempotent network job request IDs. Runtime database permissions
remain DML only. Application provisioning commits ready before admitting its
network job. A PostgreSQL-backed scan every60 seconds recovers missing automatic
admissions after database outages and admits up to4 eligible certificates due
within14 days. It shares the existing single executor, queue budget, per-site
outstanding-job index, PostgreSQL admission lock and root infrastructure flock.
No browser or second privileged queue is needed.

Automatic jobs have `actor_id=NULL`: this is an internal scheduler, not authority
inherited from a historical creator. Current owner and reseller must be enabled,
and root independently revalidates them. Eligibility is filtered before LIMIT;
failed jobs require explicit scoped retry and cannot monopolize renewal candidates.

Authenticated routes:

- GET `/sites/{UUID}/local-network`: ownership-scoped state and local test help.
- POST `/sites/{UUID}/local-network`: configure/reverify, `{request_id:UUID}`.
- POST `/sites/{UUID}/local-network/retry`: retry a failed generation, same body.
- POST `/sites/{UUID}/local-network/renew`: explicit renewal, same body.
- GET `/local-network/ca.crt`: public certificate bytes only, authenticated download.

Only superadmin/owning reseller can mutate. Customers can read their own site
status; cross-tenant requests fail closed. Disabled owner/parent blocks operations.
Fixed demonstration sites are excluded. Replayed request IDs retain original jobs;
a changed operation or site conflicts. Completion remains in memory until database
commit succeeds. Startup reconciles exact interrupted jobs through root journals.

The UI separates local DNS, local CA TLS, expiry and operation failure. Historical
fingerprints alone never imply fresh readiness: failure preserves ready DNS only
with explicit DNS verification, and previous TLS only with exact served fingerprint
plus current CA/hostname/validity proof. Old metadata remains available when a later
verification fails.

## Privileged ownership and rollback

Root helper accepts only `configure-local-network CANONICAL-SITE-UUID`. It imports
no application/project source and executes no project code. It derives its manifest
from PostgreSQL; validates enabled owner/parent, exact provision journal, CloudPanel
inventory/vhost and immutable runtime identity. Deployed PHP roots come from the
protected active release journal, including the dotfile deny guard. Node verification
requires exact name, site/release labels, image, command/environment, readonly sealed
mount, loopback port and all resource/security settings.

All mutations hold the exact shared root flock
`/run/lock/cloudpanel-demo-control.lock` used by provisioning and deployment. Helpers
never recursively acquire it. Pending release switches block network mutation.
Certificate imports retain every application directive while transplanting only
CloudPanel's imported TLS directives. Deployment changes only roots and preserves
current TLS; committed release recovery compares application configuration
independently of TLS filenames.

Per-site root0600 journals and root0700 versioned certificate directories live
under `/var/lib/cloudpanel-local-network`. Before import, root snapshots the owned
current key, certificate and vhost with protected active-release identity. A failed
import, failed SNI verification or unhealthy application reinstalls the saved key/
certificate through supported CloudPanel CLI and restores the original vhost.
Recovery accepts an owned partial/missing current key/cert pair; it independently
validates the saved pair. Stale snapshots never restore an earlier application.
After a completed rollback and legitimate new deployment, a retry can refresh its
snapshot only after validating the current activation and proving no import is pending.

The installed CloudPanel2.5 command implementation reads `privateKeyFile` and
`certificateFile` via `getFileContent`/`CatFileCommand`. Imports pass file paths:

```sh
clpctl site:install:certificate --domainName=app.test \
  --privateKey=/root-controlled/leaf.key --certificate=/root-controlled/leaf.crt
```

Private PEM is never an argv value. Exact imported paths are restricted to
`/etc/nginx/ssl-certificates/<domain>.key` and `.crt`, with protected root ancestry.
Existing keys are hardened before import; that verified SSL directory is temporarily
root-only throughout CLI execution, so an importer replacement cannot transiently
expose a key. The new key is root0600 before original directory permissions return.
Failures leave the directory safely root-only until recovery. Nginx already runs
with root workers on this VM and retains read access. CA key is never imported.

## DNS, CA and installation

PowerDNS authoritative listens only127.0.0.1:1053 (UDP/TCP), API127.0.0.1:8081.
Ubuntu24 ARM64's SQLite backend adds no database server. Each site owns one Native
zone with fixed SOA/NS/apex A→10.20.55.12/www CNAME and local NS-host A. Account UUID
plus protected journal binds ownership. Existing unbound, ancestor and child zones
or changed record sets are refused; API key authorization is never exposed to tenants.
Systemd-resolved's53 listeners and all public firewall bindings remain unchanged.

Raw API secret is root0600 in `/etc/cloudpanel-local-network/api.key`; daemon
configuration contains only its salted hash. API calls use direct loopback HTTP in
process, no proxies or secret-bearing argv. SQLite is isolated under
`/var/lib/cloudpanel-local-dns/data`. The service has128MiB memory/25% CPU bounds;
whole-VM memory must be measured during live validation.

CA key is root0600 under root0700 `.../ca`; public copy is
`/etc/cloudpanel-control/local-ca.crt`. Leaves have separate private keys, exact
apex+www SANs, CA:FALSE/serverAuth and90-day expiry. The helper rejects writable
ancestors, symlinks, hardlinks, FIFO/special files and caller-supplied paths/records.
It sets umask0077. Health uses the protected active release's validated health path,
fixed loopback/SNI, explicit CA, no redirects, discarded body and exact HTTP200.

Run reviewed `ops/setup-local-network.sh` as administrator after protected source/
PostgreSQL backups. It refuses unmanaged packages/overrides/masks, creates a
persistent owned systemd mask and root `/etc/cloudpanel-local-network-install.claim`
before apt, and keeps inhibition across reboot or partial failure. Only after private
config/schema/override are ready does it unmask/start. Existing CA/secret are reused;
no broad upgrades or reboot. A deliberately separate root0600
`/etc/cloudpanel-local-network/certificate-cli-reviewed` marker containing
`file-path-options-reviewed-v1` records installed command source review.
Then deploy reviewed API with `ops/deploy-control-api.sh`; it snapshots source/DB,
installs root helpers/sudoers, applies migration004 and restarts the private API.

## Verification

```sh
python3 services/control-api/tests/test_local_network.py
node --check services/control-api/static/app.js
bash -n ops/setup-local-network.sh ops/deploy-control-api.sh
```

PostgreSQL tests use the explicit `_test` database with isolated random schemas:
`tests/test_local_network_api.py` covers scoped/disabled access, automatic admission,
internal null/disabled historical creator handling, renewal/retry/replay, external
pending, per-site serialization, eligibility before LIMIT and DB commit-gap recovery.
Self-contained tests cover real OpenSSL3 wrong CA/hostname, exact SAN/key/generation,
zone conflicts/interrupted creation, private filesystem guards, failed renewal
restore, stale snapshots, partial pair recovery and persistent-mask reboot safety.

Live VM proof must retain current fixture application bodies and check:

```sh
dig @127.0.0.1 -p 1053 app.test A +norecurse
dig @127.0.0.1 -p 1053 www.app.test CNAME +norecurse +tcp
openssl verify -CAfile ca.crt -verify_hostname app.test leaf.crt
curl --noproxy '*' --cacert ca.crt --resolve app.test:443:127.0.0.1 https://app.test/
```

Also test NXDOMAIN, wrong CA/hostname, actual served fingerprint, imported-key
cross-UID denial, failed renewal preserving old certificate, deployment/rollback
preserving TLS, service persistence and actual desktop/mobile help/actions. Keep
known QA fixtures until independent verification; cleanup only exact audited IDs.

Official references: [CloudPanel certificate CLI](https://www.cloudpanel.io/docs/v2/cloudpanel-cli/root-user-commands/),
[PowerDNS zones API](https://doc.powerdns.com/authoritative/http-api/zone.html),
[PowerDNS settings](https://doc.powerdns.com/authoritative/settings.html),
[SQLite backend](https://doc.powerdns.com/authoritative/backends/generic-sqlite3.html),
[Ubuntu package](https://packages.ubuntu.com/noble/pdns-server),
[OpenSSL req](https://docs.openssl.org/3.0/man1/openssl-req/),
[OpenSSL x509](https://docs.openssl.org/3.0/man1/openssl-x509/).

> Container database access reuses the `cloudpanel-sites` bridge; the bridge
> name, subnet and interface are shared with `docs/database-remote.md`.
