#!/usr/bin/env bash
set -euo pipefail
[[ $(id -u) == 0 ]] || { echo 'Run as root: sudo cloudpanel-bootstrap-admin [--generate]' >&2; exit 1; }
RUN=(/usr/sbin/runuser -u postgres -- /usr/bin/env -i PATH=/usr/bin:/bin CONTROL_DATABASE_URL='dbname=cloudpanel_control user=postgres host=/var/run/postgresql' /opt/cloudpanel-control/venv/bin/python /opt/cloudpanel-control/api/admin.py bootstrap)
if [[ $# == 1 && $1 == --generate ]]; then
  # Non-interactive (installer): random password, JSON on stdout exactly once.
  # The caller stores it root-only; it is never logged here.
  exec "${RUN[@]}" --generate --username admin
fi
[[ $# == 0 ]] || { echo 'Usage: sudo cloudpanel-bootstrap-admin [--generate]' >&2; exit 1; }
exec /usr/sbin/runuser -u postgres -- /usr/bin/env -i PATH=/usr/bin:/bin CONTROL_DATABASE_URL='dbname=cloudpanel_control user=postgres host=/var/run/postgresql' /opt/cloudpanel-control/venv/bin/python /opt/cloudpanel-control/api/admin.py bootstrap
