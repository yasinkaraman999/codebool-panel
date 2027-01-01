# CloudPanel panel hardening (generated vhost)

Apply to `/home/clp/services/nginx/` after backing up the originals. Rollback is
restoring the `.bak` copies and reloading `clp-nginx`.

## `nginx.conf` (http context)

```
real_ip_recursive on;
set_real_ip_from 127.0.0.1;
set_real_ip_from ::1;
real_ip_header X-Forwarded-For;
limit_req_zone $binary_remote_addr zone=panel:10m rate=10r/m;
access_log /home/clp/logs/nginx/access.log;
```

Remove every `set_real_ip_from 10.0.0.0/8|172.16.0.0/12|192.168.0.0/16|0.0.0.0/0`.

## `sites-enabled/cloudpanel.conf` (server block)

```
listen 127.0.0.1:8443 ssl http2;
limit_req zone=panel burst=20 nodelay;
add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
location ^~ /file-manager/ { return 403; }
```

The loopback bind removes the LAN attack surface; reach it with
`ssh -L 8443:127.0.0.1:8443 panel@<host>` then `https://127.0.0.1:8443`.
The file-manager route and its root FPM pool are the published RCE amplifier;
the route is blocked and the pool is moved off `user = root`.

## `php-fpm/fpm/pool.d/file-manager.conf`

```
user = clp
group = clp
rlimit_core = 0
security.limit_extensions = .php
php_admin_value[disable_functions] = exec,passthru,shell_exec,system,proc_open,popen
php_admin_value[open_basedir] = /home/clp:/tmp
```

CloudPanel may rewrite this file on upgrade; re-check `user = root` after every
`apt` upgrade of `cloudpanel`.
