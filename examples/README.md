# CloudPanel development examples

These two examples prove the hosting paths on the private VM at `10.20.55.12`.
They are development services, with CloudPanel-generated self-signed certificates.
No DNS, public ingress, mail, firewall or SSH configuration was added.

| Service | Domain | Runtime | Server source | Owner / limits |
| --- | --- | --- | --- | --- |
| PHP | php.demo.test | PHP 8.3 FPM | /home/demophp/htdocs/php.demo.test/index.php | demophp; ondemand, 2 children, PHP memory limit 64M |
| Node | node.demo.test | Node 24 official Alpine image pinned by digest | /opt/cloudpanel-examples/node | nonroot node; 0.5 CPU, 128MiB RAM/no extra swap, 64 PIDs |

Both expose `/` and `/health` as JSON and return 404 for unknown paths. PHP identifies
`cloudpanel-php-demo` and `fpm-fcgi`; Node identifies `docker-node-demo` and uptime.
Node publishes only `127.0.0.1:13001`, with CloudPanel NGINX forwarding HTTPS to it.
It has a read-only root filesystem/source mount, a bounded ephemeral `/tmp`, all
capabilities dropped and no Docker socket. Its image needs no build or npm install.

## Checks from the Mac

```sh
curl -ksSf --resolve php.demo.test:443:10.20.55.12 https://php.demo.test/health
curl -ksSf --resolve node.demo.test:443:10.20.55.12 https://node.demo.test/health
```

`-k` is necessary only for these self-signed development certificates. `.test` is
reserved, so no public DNS or Let's Encrypt registration is attempted. Browser
access requires a matching hostname mapping or a local tunnel plus hostname-aware
request tooling; these examples do not modify Mac hosts. Port 13001 is deliberately
unreachable through the VM's LAN IP.

## Deploy and operate

Transfer `examples/` and `ops/` together to the VM, then execute inside the watched
`tmux codex` terminal:

```sh
sudo bash /opt/cloudpanel-examples/source/ops/deploy-examples.sh
cd /opt/cloudpanel-examples/node
sudo docker compose ps
sudo docker compose logs --tail 30
sudo docker compose restart
curl -fsS http://127.0.0.1:13001/health
sudo nginx -t
sudo php-fpm8.3 -t
```

The current transferred copy is `/opt/cloudpanel-examples/source`. Re-transfer
changed local source before redeploying. The script creates missing sites through
supported `clpctl site:add:php` and `site:add:reverse-proxy` commands, installs PHP
as `demophp:demophp` mode 660, and launches Compose. Existing example domains must
belong to their expected users; do not run it against unrelated sites. Generated
CloudPanel vhosts and certificates remain CloudPanel-managed and are not copied
into source control. No CloudPanel database is edited.

CloudPanel requires a site user password argument. The script generates a fresh
random disposable password in memory, disables xtrace, never prints or retains
it, then locks password login for the site user. Admin/SSH credentials never enter
this script. Manage files through sudo; no site SSH key was installed.

The PHP pool change is intentionally small and specific to this VM. CloudPanel
settings changes may regenerate its pool, so rerun deployment and verify the limit
after changing PHP settings. PHP child/memory settings are not a hard per-tenant
CPU or total-RAM cgroup quota. Full hostile-tenant isolation has not been claimed.

To stop only the Node demo: `sudo docker compose stop` in its server directory.
To start again: `sudo docker compose up -d --wait`. Avoid deleting CloudPanel sites
unless deliberately retiring these examples.

## Management API inputs for the next milestone

- CloudPanel CLI binary: `/usr/bin/clpctl` (bare invocation lists supported examples;
  this installed version does not support generic `list` or `--help`).
- PHP site: `php.demo.test`, Linux user `demophp`, PHP `8.3`, pool
  `/etc/php/8.3/fpm/pool.d/php.demo.test.conf`, FPM listener `127.0.0.1:18001`.
- Container project: `cloudpanel-node-demo`, service `app`, container
  `cloudpanel-node-demo-app-1`, Compose directory `/opt/cloudpanel-examples/node`.
- Proxy site: `node.demo.test`, Linux user `demonode`, upstream
  `http://127.0.0.1:13001`; retain loopback-only publishing for future allocations.
- Discovery can inspect the two CloudPanel vhosts under `/etc/nginx/sites-enabled/`
  and Docker inspect. User-facing health routes contain no credentials or host paths.
- The future API must use a bounded privileged adapter for infrastructure changes;
  these example applications intentionally have no administrative privileges.

Validation on 2026-11-16: PHP syntax and FPM configuration passed; NGINX syntax
passed (expected self-signed stapling warnings); Node syntax and Compose config
passed; container healthy; both HTTPS proxies and Node direct loopback health
returned 200. NGINX, PHP-FPM, Docker and MariaDB remained active.
