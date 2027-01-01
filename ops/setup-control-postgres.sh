#!/usr/bin/env bash
# Administrator-only PostgreSQL foundation; requires Ubuntu PostgreSQL 16 installed.
set -euo pipefail
[[ $(id -u) == 0 ]] || { echo 'Run with sudo' >&2; exit 1; }
runuser -u postgres -- psql -X -v ON_ERROR_STOP=1 <<'SQL'
ALTER SYSTEM SET listen_addresses = '';
ALTER SYSTEM SET shared_buffers = '64MB';
ALTER SYSTEM SET max_connections = '20';
ALTER SYSTEM SET work_mem = '2MB';
ALTER SYSTEM SET maintenance_work_mem = '32MB';
SELECT 'CREATE ROLE controlapi LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION' WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname='controlapi')\gexec
SELECT 'CREATE DATABASE cloudpanel_control OWNER postgres' WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname='cloudpanel_control')\gexec
REVOKE ALL ON DATABASE cloudpanel_control FROM PUBLIC;
GRANT CONNECT ON DATABASE cloudpanel_control TO controlapi;
SQL
install -d -m 755 /etc/systemd/system/postgresql@16-main.service.d
cat > /etc/systemd/system/postgresql@16-main.service.d/control-resources.conf <<'UNIT'
[Service]
MemoryMax=256M
TasksMax=40
CPUQuota=50%
UNIT
systemctl daemon-reload
systemctl restart postgresql@16-main
runuser -u postgres -- psql -X -v ON_ERROR_STOP=1 -d cloudpanel_control -c 'REVOKE CREATE ON SCHEMA public FROM PUBLIC;'
echo 'PostgreSQL uses Unix socket peer authentication; no network listener or DB password.'
