#!/usr/bin/env bash
set -euo pipefail
set +x
[[ $(id -u) == 0 ]] || { echo 'Run with sudo' >&2; exit 1; }
cd "$(dirname "$0")/.."
# Every module installed below is copied from this tree. The table mirrors the
# install lines (source|destination) so two guards can share it: the staging
# freshness check compares the reviewed tree with any pre-staged copy, and the
# post-install check proves each destination is byte-identical to its source.
installed_files=(
  'services/control-api/deployment.py|/opt/cloudpanel-control/api/deployment.py'
  'services/control-api/release_api.py|/opt/cloudpanel-control/api/release_api.py'
  'services/control-api/local_network.py|/opt/cloudpanel-control/api/local_network.py'
  'services/control-api/site_helper.py|/opt/cloudpanel-control/api/site_helper.py'
  'services/control-api/provisioning.py|/opt/cloudpanel-control/api/provisioning.py'
  'services/control-api/browser.py|/opt/cloudpanel-control/api/browser.py'
  'services/control-api/auth_2fa.py|/opt/cloudpanel-control/api/auth_2fa.py'
  'services/control-api/db_api.py|/opt/cloudpanel-control/api/db_api.py'
  'services/control-api/backup_api.py|/opt/cloudpanel-control/api/backup_api.py'
  'services/control-api/backup_helper.py|/opt/cloudpanel-control/api/backup_helper.py'
  'services/control-api/monitoring_api.py|/opt/cloudpanel-control/api/monitoring_api.py'
  'services/control-api/metrics_history.py|/opt/cloudpanel-control/api/metrics_history.py'
  'services/control-api/mail_rbl.py|/opt/cloudpanel-control/api/mail_rbl.py'
  'services/control-api/mail_ops_api.py|/opt/cloudpanel-control/api/mail_ops_api.py'
  'ops/systemd/cloudpanel-mail-rbl.service|/etc/systemd/system/cloudpanel-mail-rbl.service'
  'ops/systemd/cloudpanel-mail-rbl.timer|/etc/systemd/system/cloudpanel-mail-rbl.timer'
  'services/control-api/waf_api.py|/opt/cloudpanel-control/api/waf_api.py'
  'services/control-api/waf_soak.py|/opt/cloudpanel-control/api/waf_soak.py'
  'services/control-api/php_hardening.py|/opt/cloudpanel-control/api/php_hardening.py'
  'services/control-api/php_hardening_core.py|/opt/cloudpanel-control/api/php_hardening_core.py'
  'services/control-api/php_version_api.py|/opt/cloudpanel-control/api/php_version_api.py'
  'services/control-api/storage_api.py|/opt/cloudpanel-control/api/storage_api.py'
  'services/control-api/mailer.py|/opt/cloudpanel-control/api/mailer.py'
  'services/control-api/mail_templates.py|/opt/cloudpanel-control/api/mail_templates.py'
  'services/control-api/notifications.py|/opt/cloudpanel-control/api/notifications.py'
  'services/control-api/notifications_api.py|/opt/cloudpanel-control/api/notifications_api.py'
  'services/control-api/telegram.py|/opt/cloudpanel-control/api/telegram.py'
  'services/control-api/telegram_api.py|/opt/cloudpanel-control/api/telegram_api.py'
  'services/control-api/mail_hosting_api.py|/opt/cloudpanel-control/api/mail_hosting_api.py'
  'services/control-api/mail_templates.py|/opt/cloudpanel-control/api/mail_templates.py'
  'services/control-api/site_dns_api.py|/opt/cloudpanel-control/api/site_dns_api.py'
  'services/control-api/subscription_api.py|/opt/cloudpanel-control/api/subscription_api.py'
  'services/control-api/quota.py|/opt/cloudpanel-control/api/quota.py'
  'services/control-api/resource_quota.py|/opt/cloudpanel-control/api/resource_quota.py'
  'services/control-api/limits_core.py|/opt/cloudpanel-control/api/limits_core.py'
  'services/control-api/customer_api.py|/opt/cloudpanel-control/api/customer_api.py'
  'services/control-api/reseller_api.py|/opt/cloudpanel-control/api/reseller_api.py'
  'services/control-api/billing_api.py|/opt/cloudpanel-control/api/billing_api.py'
  'services/control-api/billing_core.py|/opt/cloudpanel-control/api/billing_core.py'
  'services/control-api/billing_ledger.py|/opt/cloudpanel-control/api/billing_ledger.py'
  'services/control-api/invoice_pdf.py|/opt/cloudpanel-control/api/invoice_pdf.py'
  'services/control-api/updates_api.py|/opt/cloudpanel-control/api/updates_api.py'
  'services/control-api/panel_release_api.py|/opt/cloudpanel-control/api/panel_release_api.py'
  'services/control-api/panel_release.py|/opt/cloudpanel-control/api/panel_release.py'
  'services/control-api/panel_release.py|/usr/local/lib/cloudpanel/panel_release.py'
  'ops/panel_update.py|/usr/local/lib/cloudpanel/panel_update.py'
  'ops/release-signers|/usr/local/lib/cloudpanel/release-signers'
  'ops/systemd/cloudpanel-panel-check.service|/etc/systemd/system/cloudpanel-panel-check.service'
  'ops/systemd/cloudpanel-panel-check.timer|/etc/systemd/system/cloudpanel-panel-check.timer'
  'services/control-api/releases.json|/opt/cloudpanel-control/api/releases.json'
  'services/control-api/static/views/panel-version.js|/opt/cloudpanel-control/api/static/views/panel-version.js'
  'services/control-api/site_preview.py|/opt/cloudpanel-control/api/site_preview.py'
  'services/control-api/impersonation.py|/opt/cloudpanel-control/api/impersonation.py'
  'services/control-api/cron_api.py|/opt/cloudpanel-control/api/cron_api.py'
  'services/control-api/dns_api.py|/opt/cloudpanel-control/api/dns_api.py'
  'services/control-api/dns_template.py|/opt/cloudpanel-control/api/dns_template.py'
  'services/control-api/cloudflare_dns.py|/opt/cloudpanel-control/api/cloudflare_dns.py'
  'services/control-api/ssl_api.py|/opt/cloudpanel-control/api/ssl_api.py'
  'services/control-api/mail_domain_api.py|/opt/cloudpanel-control/api/mail_domain_api.py'
  'services/control-api/mail_setup_api.py|/opt/cloudpanel-control/api/mail_setup_api.py'
  'services/control-api/files_api.py|/opt/cloudpanel-control/api/files_api.py'
  'services/control-api/static/views/dns.js|/opt/cloudpanel-control/api/static/views/dns.js'
  'services/control-api/static/views/customers.js|/opt/cloudpanel-control/api/static/views/customers.js'
  'services/control-api/static/views/resellers.js|/opt/cloudpanel-control/api/static/views/resellers.js'
  'services/control-api/static/views/updates.js|/opt/cloudpanel-control/api/static/views/updates.js'
  'services/control-api/static/views/resources.js|/opt/cloudpanel-control/api/static/views/resources.js'
  'services/control-api/static/views/commands.js|/opt/cloudpanel-control/api/static/views/commands.js'
  'services/control-api/static/views/services.js|/opt/cloudpanel-control/api/static/views/services.js'
  'services/control-api/static/views/firewall.js|/opt/cloudpanel-control/api/static/views/firewall.js'
  'services/control-api/static/views/world.js|/opt/cloudpanel-control/api/static/views/world.js'
  'services/control-api/static/views/security-overview.js|/opt/cloudpanel-control/api/static/views/security-overview.js'
  'services/control-api/static/views/sftp.js|/opt/cloudpanel-control/api/static/views/sftp.js'
  'services/control-api/static/views/dbremote.js|/opt/cloudpanel-control/api/static/views/dbremote.js'
  'services/control-api/static/views/redirects.js|/opt/cloudpanel-control/api/static/views/redirects.js'
  'services/control-api/static/views/web-rules.js|/opt/cloudpanel-control/api/static/views/web-rules.js'
  'services/control-api/static/views/site-alerts.js|/opt/cloudpanel-control/api/static/views/site-alerts.js'
  'services/control-api/static/views/uptime.js|/opt/cloudpanel-control/api/static/views/uptime.js'
  'services/control-api/static/views/menu.js|/opt/cloudpanel-control/api/static/views/menu.js'
  'services/control-api/static/views/table.js|/opt/cloudpanel-control/api/static/views/table.js'
  'services/control-api/static/views/billing.js|/opt/cloudpanel-control/api/static/views/billing.js'
  'services/control-api/static/views/billing-extra.js|/opt/cloudpanel-control/api/static/views/billing-extra.js'
  'services/control-api/static/views/addons.js|/opt/cloudpanel-control/api/static/views/addons.js'
  'services/control-api/static/views/notifications.js|/opt/cloudpanel-control/api/static/views/notifications.js'
  'services/control-api/static/views/palette.js|/opt/cloudpanel-control/api/static/views/palette.js'
  'services/control-api/static/views/tasks.js|/opt/cloudpanel-control/api/static/views/tasks.js'
  'services/control-api/static/views/mail-ops.js|/opt/cloudpanel-control/api/static/views/mail-ops.js'
  'services/control-api/static/invoice.css|/opt/cloudpanel-control/api/static/invoice.css'
  'services/control-api/static/share.css|/opt/cloudpanel-control/api/static/share.css'
  'services/control-api/site_alerts_api.py|/opt/cloudpanel-control/api/site_alerts_api.py'
  'services/control-api/uptime_api.py|/opt/cloudpanel-control/api/uptime_api.py'
  'services/control-api/site_commands_api.py|/opt/cloudpanel-control/api/site_commands_api.py'
  'services/control-api/site_commands.py|/opt/cloudpanel-control/api/site_commands.py'
  'services/control-api/site_commands.py|/usr/local/lib/cloudpanel/site_commands.py'
  'services/control-api/node_api.py|/opt/cloudpanel-control/api/node_api.py'
  'services/control-api/node_rules.py|/opt/cloudpanel-control/api/node_rules.py'
  'services/control-api/python_rules.py|/opt/cloudpanel-control/api/python_rules.py'
  'services/control-api/dotnet_rules.py|/opt/cloudpanel-control/api/dotnet_rules.py'
  'services/control-api/node_rules.py|/usr/local/lib/cloudpanel/node_rules.py'
  'services/control-api/python_rules.py|/usr/local/lib/cloudpanel/python_rules.py'
  'services/control-api/dotnet_rules.py|/usr/local/lib/cloudpanel/dotnet_rules.py'
  'services/control-api/static/views/node-app.js|/opt/cloudpanel-control/api/static/views/node-app.js'
  'services/control-api/static/views/node-page.js|/opt/cloudpanel-control/api/static/views/node-page.js'
  'ops/katman-pm2.js|/usr/local/lib/cloudpanel/katman-pm2.js'
  'ops/cloudpanel-node|/usr/local/sbin/cloudpanel-node'
  'ops/cloudpanel-site-type|/usr/local/sbin/cloudpanel-site-type'
  'services/control-api/site_type_api.py|/opt/cloudpanel-control/api/site_type_api.py'
  'ops/systemd/cloudpanel-node-sync.service|/etc/systemd/system/cloudpanel-node-sync.service'
  'ops/systemd/cloudpanel-node-sync.timer|/etc/systemd/system/cloudpanel-node-sync.timer'
  'services/control-api/panel_access.py|/opt/cloudpanel-control/api/panel_access.py'
  'services/control-api/host_api.py|/opt/cloudpanel-control/api/host_api.py'
  'services/control-api/firewall_api.py|/opt/cloudpanel-control/api/firewall_api.py'
  'services/control-api/disk_usage_api.py|/opt/cloudpanel-control/api/disk_usage_api.py'
  'services/control-api/firewall_rules.py|/opt/cloudpanel-control/api/firewall_rules.py'
  'services/control-api/firewall_rules.py|/usr/local/lib/cloudpanel/firewall_rules.py'
  'services/control-api/file_extras_api.py|/opt/cloudpanel-control/api/file_extras_api.py'
  'services/control-api/security_overview_api.py|/opt/cloudpanel-control/api/security_overview_api.py'
  'services/control-api/sftp_api.py|/opt/cloudpanel-control/api/sftp_api.py'
  'services/control-api/web_rules_api.py|/opt/cloudpanel-control/api/web_rules_api.py'
  'services/control-api/rewrite_rules.py|/opt/cloudpanel-control/api/rewrite_rules.py'
  'services/control-api/site_pages.py|/opt/cloudpanel-control/api/site_pages.py'
  'services/control-api/site_pages.py|/usr/local/lib/cloudpanel/site_pages.py'
  'services/control-api/rewrite_rules.py|/usr/local/lib/cloudpanel/rewrite_rules.py'
  'services/control-api/static/views/ssl.js|/opt/cloudpanel-control/api/static/views/ssl.js'
  'services/control-api/static/views/mail.js|/opt/cloudpanel-control/api/static/views/mail.js'
  'services/control-api/static/views/files.js|/opt/cloudpanel-control/api/static/views/files.js'
  'services/control-api/static/views/php.js|/opt/cloudpanel-control/api/static/views/php.js'
  'services/control-api/static/views/backups.js|/opt/cloudpanel-control/api/static/views/backups.js'
  'services/control-api/static/views/site-type.js|/opt/cloudpanel-control/api/static/views/site-type.js'
  'services/control-api/logs_api.py|/opt/cloudpanel-control/api/logs_api.py'
  'services/control-api/stats_api.py|/opt/cloudpanel-control/api/stats_api.py'
  'services/control-api/wordpress_api.py|/opt/cloudpanel-control/api/wordpress_api.py'
  'services/control-api/git_deploy_api.py|/opt/cloudpanel-control/api/git_deploy_api.py'
  'services/control-api/artifact_gc.py|/opt/cloudpanel-control/api/artifact_gc.py'
  'ops/cloudpanel-git|/usr/local/sbin/cloudpanel-git'
  'services/control-api/static/views/logs.js|/opt/cloudpanel-control/api/static/views/logs.js'
  'services/control-api/static/views/stats.js|/opt/cloudpanel-control/api/static/views/stats.js'
  'services/control-api/static/views/wordpress.js|/opt/cloudpanel-control/api/static/views/wordpress.js'
  'services/control-api/static/views/operations.js|/opt/cloudpanel-control/api/static/views/operations.js'
  'services/control-api/static/views/stats-page.js|/opt/cloudpanel-control/api/static/views/stats-page.js'
  'services/control-api/static/views/settings.js|/opt/cloudpanel-control/api/static/views/settings.js'
  'services/control-api/static/views/profile.js|/opt/cloudpanel-control/api/static/views/profile.js'
  'services/control-api/static/views/extensions.js|/opt/cloudpanel-control/api/static/views/extensions.js'
  'services/control-api/static/views/git.js|/opt/cloudpanel-control/api/static/views/git.js'
  'services/control-api/static/views/brand.js|/opt/cloudpanel-control/api/static/views/brand.js'
  'services/control-api/static/views/wordpress-page.js|/opt/cloudpanel-control/api/static/views/wordpress-page.js'
  'services/control-api/static/views/php-apps.js|/opt/cloudpanel-control/api/static/views/php-apps.js'
  'services/control-api/php_apps_api.py|/opt/cloudpanel-control/api/php_apps_api.py'
  'ops/laravel_install.py|/usr/local/lib/cloudpanel/laravel_install.py'
  'services/control-api/static/views/docker-page.js|/opt/cloudpanel-control/api/static/views/docker-page.js'
  'services/control-api/static/app.js|/opt/cloudpanel-control/api/static/app.js'
  'services/control-api/static/i18n.js|/opt/cloudpanel-control/api/static/i18n.js'
  'services/control-api/static/i18n/en.js|/opt/cloudpanel-control/api/static/i18n/en.js'
  'services/control-api/static/style.css|/opt/cloudpanel-control/api/static/style.css'
  'services/control-api/static/views.css|/opt/cloudpanel-control/api/static/views.css'
  'services/control-api/static/theme.css|/opt/cloudpanel-control/api/static/theme.css'
  'services/control-api/static/skin-v2.css|/opt/cloudpanel-control/api/static/skin-v2.css'
  'services/control-api/static/mobile.css|/opt/cloudpanel-control/api/static/mobile.css'
  'services/control-api/static/codebool-logo.svg|/opt/cloudpanel-control/api/static/codebool-logo.svg'
  'services/control-api/static/codebool-icon.svg|/opt/cloudpanel-control/api/static/codebool-icon.svg'
  'services/control-api/static/index.html|/opt/cloudpanel-control/api/static/index.html'
  'services/control-api/ui_api.py|/opt/cloudpanel-control/api/ui_api.py'
  'services/control-api/preferences_api.py|/opt/cloudpanel-control/api/preferences_api.py'
  'services/control-api/branding_api.py|/opt/cloudpanel-control/api/branding_api.py'
  'services/control-api/docker_apps_api.py|/opt/cloudpanel-control/api/docker_apps_api.py'
  'services/control-api/docker_admin_api.py|/opt/cloudpanel-control/api/docker_admin_api.py'
  'services/control-api/docker_templates.py|/opt/cloudpanel-control/api/docker_templates.py'
  'services/control-api/compose_core.py|/opt/cloudpanel-control/api/compose_core.py'
  'services/control-api/docker_access.py|/opt/cloudpanel-control/api/docker_access.py'
  'services/control-api/static/views/docker-admin.js|/opt/cloudpanel-control/api/static/views/docker-admin.js'
  'services/control-api/static/views/file-browser.js|/opt/cloudpanel-control/api/static/views/file-browser.js'
  'services/control-api/static/views/disk-usage.js|/opt/cloudpanel-control/api/static/views/disk-usage.js'
  'services/control-api/static/views/docker-ui.js|/opt/cloudpanel-control/api/static/views/docker-ui.js'
  'services/control-api/static/views/help.js|/opt/cloudpanel-control/api/static/views/help.js'
  'ops/cloudpanel-docker-admin|/usr/local/sbin/cloudpanel-docker-admin'
  'services/control-api/static/views/docker-apps.js|/opt/cloudpanel-control/api/static/views/docker-apps.js'
  'services/control-api/static/views/docker-plan.js|/opt/cloudpanel-control/api/static/views/docker-plan.js'
  'services/control-api/static/views/docker-board.js|/opt/cloudpanel-control/api/static/views/docker-board.js'
  'ops/cloudpanel-apps|/usr/local/sbin/cloudpanel-apps'
  'ops/systemd/cloudpanel-apps.service|/etc/systemd/system/cloudpanel-apps.service'
  'ops/systemd/cloudpanel-apps.timer|/etc/systemd/system/cloudpanel-apps.timer'
  'ops/systemd/cloudpanel-apps-firewall.service|/etc/systemd/system/cloudpanel-apps-firewall.service'
  'ops/systemd/cloudpanel-apps-mounts.service|/etc/systemd/system/cloudpanel-apps-mounts.service'
  'ops/cloudpanel-logreader|/usr/local/sbin/cloudpanel-logreader'
  'ops/cloudpanel-logstats-job|/usr/local/sbin/cloudpanel-logstats-job'
  'ops/cloudpanel-mailstats-job|/usr/local/sbin/cloudpanel-mailstats-job'
  'ops/cloudpanel-egress|/usr/local/sbin/cloudpanel-egress'
  'ops/cloudpanel-malware-scan|/usr/local/sbin/cloudpanel-malware-scan'
  'ops/cloudpanel-clp-ui|/usr/local/sbin/cloudpanel-clp-ui'
  'ops/cloudpanel-security-posture|/usr/local/sbin/cloudpanel-security-posture'
  'ops/cloudpanel-safe-update|/usr/local/sbin/cloudpanel-safe-update'
  'ops/clp-update|/usr/local/sbin/clp-update'
  'ops/cloudpanel-mail-limit|/usr/local/sbin/cloudpanel-mail-limit'
  'ops/systemd/cloudpanel-mail-limit.service|/etc/systemd/system/cloudpanel-mail-limit.service'
  'ops/systemd/cloudpanel-mail-limit.timer|/etc/systemd/system/cloudpanel-mail-limit.timer'
  'ops/systemd/cloudpanel-egress.service|/etc/systemd/system/cloudpanel-egress.service'
  'ops/systemd/cloudpanel-egress.path|/etc/systemd/system/cloudpanel-egress.path'
  'ops/systemd/cloudpanel-egress-resync.service|/etc/systemd/system/cloudpanel-egress-resync.service'
  'ops/systemd/cloudpanel-security-scan.service|/etc/systemd/system/cloudpanel-security-scan.service'
  'ops/systemd/cloudpanel-security-scan.timer|/etc/systemd/system/cloudpanel-security-scan.timer'
  'ops/cloudpanel-audit.logrotate|/etc/logrotate.d/cloudpanel-audit'
  'ops/mail-server/cloudpanel-dovecot.logrotate|/etc/logrotate.d/cloudpanel-dovecot'
  'ops/systemd/cloudpanel-artifact-gc.service|/etc/systemd/system/cloudpanel-artifact-gc.service'
  'ops/systemd/cloudpanel-artifact-gc.timer|/etc/systemd/system/cloudpanel-artifact-gc.timer'
  'ops/cloudpanel-wp|/usr/local/sbin/cloudpanel-wp'
  'ops/wp/wp-cli.pin.json|/usr/local/share/cloudpanel-wp/wp-cli.pin.json'
  'ops/wp/abandoned-plugins.json|/usr/local/share/cloudpanel-wp/abandoned-plugins.json'
  'ops/wp/install-wpcli.sh|/usr/local/sbin/cloudpanel-install-wpcli'
  'ops/systemd/cloudpanel-logstats.service|/etc/systemd/system/cloudpanel-logstats.service'
  'ops/systemd/cloudpanel-logstats.timer|/etc/systemd/system/cloudpanel-logstats.timer'
  'ops/systemd/cloudpanel-mailstats.service|/etc/systemd/system/cloudpanel-mailstats.service'
  'ops/systemd/cloudpanel-mailstats.timer|/etc/systemd/system/cloudpanel-mailstats.timer'
  'services/control-api/dns_api.py|/usr/local/sbin/cloudpanel-dns'
  'services/control-api/cloudflare_dns.py|/usr/local/sbin/cloudpanel-cfdns'
  'ops/cloudpanel-domain-ssl|/usr/local/sbin/cloudpanel-domain-ssl'
  'ops/cloudpanel-files-helper|/usr/local/sbin/cloudpanel-files-helper'
  'ops/cloudpanel-updates-helper|/usr/local/sbin/cloudpanel-updates-helper'
  'ops/cloudpanel-update-runner|/usr/local/sbin/cloudpanel-update-runner'
  'ops/waf/nginx-signing-keys.asc|/usr/local/lib/cloudpanel/nginx-signing-keys.asc'
  'ops/cloudpanel-quota|/usr/local/sbin/cloudpanel-quota'
  'ops/cloudpanel-dbadmin|/usr/local/sbin/cloudpanel-dbadmin'
  'ops/cloudpanel-tasks|/usr/local/sbin/cloudpanel-tasks'
  'ops/systemd/cloudpanel-tasks-sync.service|/etc/systemd/system/cloudpanel-tasks-sync.service'
  'ops/systemd/cloudpanel-tasks-sync.timer|/etc/systemd/system/cloudpanel-tasks-sync.timer'
  'ops/cloudpanel-panel-access|/usr/local/sbin/cloudpanel-panel-access'
  'ops/cloudpanel-login-watch|/usr/local/sbin/cloudpanel-login-watch'
  'ops/systemd/cloudpanel-login-watch.service|/etc/systemd/system/cloudpanel-login-watch.service'
  'ops/systemd/cloudpanel-login-watch.timer|/etc/systemd/system/cloudpanel-login-watch.timer'
  'ops/cloudpanel-hostctl|/usr/local/sbin/cloudpanel-hostctl'
  'ops/cloudpanel-firewall|/usr/local/sbin/cloudpanel-firewall'
  'ops/cloudpanel-guard|/usr/local/sbin/cloudpanel-guard'
  'ops/systemd/cloudpanel-guard.service|/etc/systemd/system/cloudpanel-guard.service'
  'ops/systemd/cloudpanel-guard.timer|/etc/systemd/system/cloudpanel-guard.timer'
  'ops/cloudpanel-outbound|/usr/local/sbin/cloudpanel-outbound'
  'ops/systemd/cloudpanel-outbound.service|/etc/systemd/system/cloudpanel-outbound.service'
  'ops/systemd/cloudpanel-outbound.timer|/etc/systemd/system/cloudpanel-outbound.timer'
  'ops/cloudpanel-disk-usage|/usr/local/sbin/cloudpanel-disk-usage'
  'ops/systemd/cloudpanel-disk-usage.service|/etc/systemd/system/cloudpanel-disk-usage.service'
  'ops/systemd/cloudpanel-disk-usage.timer|/etc/systemd/system/cloudpanel-disk-usage.timer'
  'ops/systemd/cloudpanel-blocks.service|/etc/systemd/system/cloudpanel-blocks.service'
  'ops/cloudpanel-db-tls|/usr/local/sbin/cloudpanel-db-tls'
  'ops/systemd/cloudpanel-db-tls.service|/etc/systemd/system/cloudpanel-db-tls.service'
  'ops/systemd/cloudpanel-db-tls.path|/etc/systemd/system/cloudpanel-db-tls.path'
  'ops/systemd/cloudpanel-blocks.timer|/etc/systemd/system/cloudpanel-blocks.timer'
  'ops/cloudpanel-sftp|/usr/local/sbin/cloudpanel-sftp'
  'ops/systemd/cloudpanel-sftp.service|/etc/systemd/system/cloudpanel-sftp.service'
  'ops/systemd/cloudpanel-sftp-sync.service|/etc/systemd/system/cloudpanel-sftp-sync.service'
  'ops/systemd/cloudpanel-sftp-sync.timer|/etc/systemd/system/cloudpanel-sftp-sync.timer'
  'ops/sftp/katman-sftpd.pam|/etc/pam.d/katman-sftpd'
  'ops/sftp/fail2ban-filter.conf|/etc/fail2ban/filter.d/katman-sftp.conf'
  'ops/sftp/fail2ban-jail.conf|/etc/fail2ban/jail.d/katman-sftp.conf'
  'ops/fail2ban/jail.conf|/etc/fail2ban/jail.d/katman-bantime.conf'
  'ops/fail2ban/fail2ban.conf|/etc/fail2ban/fail2ban.d/katman.conf'
  'ops/cloudpanel-web-rules|/usr/local/sbin/cloudpanel-web-rules'
  'ops/systemd/cloudpanel-web-rules.service|/etc/systemd/system/cloudpanel-web-rules.service'
  'ops/systemd/cloudpanel-web-rules.timer|/etc/systemd/system/cloudpanel-web-rules.timer'
  'ops/dbadmin/phpmyadmin.lock|/usr/local/lib/katman-dbadmin/phpmyadmin.lock'
  'ops/dbadmin/config.inc.php|/usr/local/lib/katman-dbadmin/config.inc.php'
  'ops/dbadmin/katman-signon.php|/usr/local/lib/katman-dbadmin/katman-signon.php'
  'ops/cloudpanel-domain-alias|/usr/local/sbin/cloudpanel-domain-alias'
  'ops/alias_helper.py|/usr/local/lib/cloudpanel/alias_helper.py'
  'services/control-api/backup_targets/rclone.py|/opt/cloudpanel-control/api/backup_targets/rclone.py'
  'services/control-api/php_hardening_helper.py|/usr/local/sbin/cloudpanel-php-hardening'
  'services/control-api/php_hardening_core.py|/usr/local/sbin/php_hardening_core.py'
  'ops/composer/composer.sha256|/usr/local/lib/cloudpanel/composer.sha256'
  'ops/cloudpanel-clpctl|/usr/local/bin/clpctl'
  'ops/systemd/cloudpanel-php-hardening-reconcile.service|/etc/systemd/system/cloudpanel-php-hardening-reconcile.service'
  'ops/systemd/cloudpanel-php-hardening-reconcile.timer|/etc/systemd/system/cloudpanel-php-hardening-reconcile.timer'
  'ops/systemd/cloudpanel-php-hardening-pool.path|/etc/systemd/system/cloudpanel-php-hardening-pool.path'
  'ops/cloudpanel-waf-nginx.py|/usr/local/sbin/cloudpanel-waf-nginx'
  'ops/harden-site-tls-keys.sh|/usr/local/sbin/cloudpanel-harden-tls-keys'
  'ops/waf/build-modsecurity.sh|/usr/local/sbin/cloudpanel-waf-build'
  'ops/waf/install-crs.sh|/usr/local/sbin/cloudpanel-waf-install-crs'
  'ops/waf/modsecurity-main.conf|/etc/nginx/modsecurity/main.conf'
  'ops/waf/site-waf.conf|/etc/nginx/modsecurity/site-waf.conf'
  'ops/waf/global-before.conf|/etc/nginx/modsecurity/global-before.conf'
  'ops/waf/cloudpanel-waf.logrotate|/etc/logrotate.d/cloudpanel-waf'
  'services/control-api/app.py|/opt/cloudpanel-control/api/app.py'
  'services/control-api/database.py|/opt/cloudpanel-control/api/database.py'
  'services/control-api/identity.py|/opt/cloudpanel-control/api/identity.py'
  'services/control-api/admin.py|/opt/cloudpanel-control/api/admin.py'
  'services/control-api/requirements.txt|/opt/cloudpanel-control/api/requirements.txt'
  'services/control-api/bootstrap-admin.sh|/usr/local/sbin/cloudpanel-bootstrap-admin'
  'services/control-api/helper.py|/usr/local/sbin/cloudpanel-demo-helper'
  'ops/cloudpanel-2fa-reset|/usr/local/sbin/cloudpanel-2fa-reset'
  'services/control-api/site_helper.py|/usr/local/sbin/cloudpanel-site-helper'
  'services/control-api/release_helper.py|/usr/local/sbin/cloudpanel-release-helper'
  'services/control-api/local_network_helper.py|/usr/local/sbin/cloudpanel-local-network-helper'
  'services/control-api/db_helper.py|/usr/local/sbin/cloudpanel-db-helper'
  'services/control-api/bridge_db.py|/usr/local/sbin/bridge_db.py'
  'services/control-api/network_helper.py|/usr/local/sbin/cloudpanel-net-helper'
  'services/control-api/backup_helper.py|/usr/local/sbin/cloudpanel-backup'
  'ops/restore.py|/usr/local/sbin/cloudpanel-restore'
  'ops/backup-drill.sh|/usr/local/sbin/cloudpanel-backup-drill'
  'ops/cloudpanel-dr-restore|/usr/local/sbin/cloudpanel-dr-restore'
  'ops/install-rclone.sh|/usr/local/sbin/cloudpanel-install-rclone'
  'ops/minio-lab.sh|/usr/local/sbin/cloudpanel-minio-lab'
  'ops/offsite-s3-test.sh|/usr/local/sbin/cloudpanel-offsite-s3-test'
  'scripts/requeue-verify-jobs.py|/usr/local/lib/cloudpanel/requeue_verify_jobs.py'
  'ops/rclone.conf.example|/usr/local/share/cloudpanel/rclone.conf.example'
  'ops/security/panel-nginx.conf|/home/clp/services/nginx/nginx.conf'
  'ops/security/panel-nginx-cloudpanel.conf|/home/clp/services/nginx/sites-enabled/cloudpanel.conf'
  'ops/cloudpanel-panel-nginx.py|/usr/local/sbin/cloudpanel-panel-nginx'
  'ops/cloudpanel-suspend-nginx.py|/usr/local/sbin/cloudpanel-suspend-nginx'
  'ops/cloudpanel-cron.py|/usr/local/sbin/cloudpanel-cron'
  'ops/cloudpanel-shot.py|/usr/local/sbin/cloudpanel-shot'
  'ops/systemd/cloudpanel-shot.service|/etc/systemd/system/cloudpanel-shot.service'
  'ops/systemd/cloudpanel-shot.timer|/etc/systemd/system/cloudpanel-shot.timer'
  'ops/cloudpanel-php-versions|/usr/local/sbin/cloudpanel-php-versions'
  'ops/systemd/cloudpanel-php-versions.service|/etc/systemd/system/cloudpanel-php-versions.service'
  'ops/systemd/cloudpanel-php-versions.timer|/etc/systemd/system/cloudpanel-php-versions.timer'
  'ops/cloudpanel-metrics.py|/usr/local/sbin/cloudpanel-metrics.py'
  'ops/cloudpanel-metrics-launch|/usr/local/sbin/cloudpanel-metrics'
  'ops/cloudpanel-metrics-collect|/usr/local/sbin/cloudpanel-metrics-collect'
  'ops/cloudpanel-mailer.py|/usr/local/sbin/cloudpanel-mailer'
  'ops/cloudpanel-smtp-secret|/usr/local/sbin/cloudpanel-smtp-secret'
  'ops/cloudpanel-telegram-secret|/usr/local/sbin/cloudpanel-telegram-secret'
  'ops/cloudpanel-cloudflare-ips|/usr/local/sbin/cloudpanel-cloudflare-ips'
  'ops/cloudpanel-host-hardening|/usr/local/sbin/cloudpanel-host-hardening'
  'ops/systemd/cloudpanel-mailer.service|/etc/systemd/system/cloudpanel-mailer.service'
  'ops/systemd/cloudpanel-mailer.timer|/etc/systemd/system/cloudpanel-mailer.timer'
  'ops/mail-server/cloudpanel-mail-helper|/usr/local/sbin/cloudpanel-mail-helper'
  'ops/mail-server/extras-install.sh|/usr/local/sbin/cloudpanel-mail-extras'
  'ops/mail-server/rspamd-resolver.sh|/usr/local/sbin/cloudpanel-mail-resolver'
  'ops/mail-server/dns.py|/usr/local/share/cloudpanel-mail/dns.py'
  'ops/mail-server/dkim-rotate.sh|/usr/local/sbin/cloudpanel-mail-dkim-rotate'
  'ops/systemd/cloudpanel-mail-dkim-expire.service|/etc/systemd/system/cloudpanel-mail-dkim-expire.service'
  'ops/systemd/cloudpanel-mail-dkim-expire.timer|/etc/systemd/system/cloudpanel-mail-dkim-expire.timer'
  'ops/mail-server/tls.sh|/usr/local/sbin/cloudpanel-mail-tls'
  'ops/mail-server/tls-reload.sh|/usr/local/sbin/cloudpanel-mail-tls-reload'
  'ops/mail-server/tls-from-panel.sh|/usr/local/sbin/cloudpanel-mail-tls-from-panel'
  'ops/mail-server/sudoers|/etc/sudoers.d/cloudpanel-mail'
  'ops/mail-server/templates/dovecot.conf|/usr/local/share/cloudpanel-mail/templates/dovecot.conf'
  'ops/mail-server/templates/dovecot-sql.conf.ext|/usr/local/share/cloudpanel-mail/templates/dovecot-sql.conf.ext'
  'ops/mail-server/templates/main.cf|/usr/local/share/cloudpanel-mail/templates/main.cf'
  'ops/mail-server/templates/master.cf|/usr/local/share/cloudpanel-mail/templates/master.cf'
  'ops/mail-server/templates/opendkim.conf|/usr/local/share/cloudpanel-mail/templates/opendkim.conf'
  'ops/systemd/cloudpanel-mail-acme.service|/etc/systemd/system/cloudpanel-mail-acme.service'
  'ops/systemd/cloudpanel-mail-acme.timer|/etc/systemd/system/cloudpanel-mail-acme.timer'
  'ops/systemd/cloudpanel-mail-names.service|/etc/systemd/system/cloudpanel-mail-names.service'
  'ops/systemd/cloudpanel-mail-names.timer|/etc/systemd/system/cloudpanel-mail-names.timer'
  'ops/cloudpanel-site-dns|/usr/local/sbin/cloudpanel-site-dns'
  'ops/cloudflare/cf_api.py|/usr/local/lib/cloudpanel/cf_api.py'
  'ops/systemd/cloudpanel-site-dns-reconcile.service|/etc/systemd/system/cloudpanel-site-dns-reconcile.service'
  'ops/systemd/cloudpanel-site-dns-reconcile.timer|/etc/systemd/system/cloudpanel-site-dns-reconcile.timer'
  'ops/systemd/cloudpanel-sites-network.service|/etc/systemd/system/cloudpanel-sites-network.service'
  'ops/systemd/cloudpanel-metrics.service|/etc/systemd/system/cloudpanel-metrics.service'
  'ops/systemd/cloudpanel-metrics-collect.service|/etc/systemd/system/cloudpanel-metrics-collect.service'
  'ops/systemd/cloudpanel-metrics-collect.timer|/etc/systemd/system/cloudpanel-metrics-collect.timer'
  'ops/systemd/cloudpanel-metrics-history.service|/etc/systemd/system/cloudpanel-metrics-history.service'
  'ops/systemd/cloudpanel-metrics-history.timer|/etc/systemd/system/cloudpanel-metrics-history.timer'
  'ops/tmpfiles/cloudpanel-metrics.conf|/etc/tmpfiles.d/cloudpanel-metrics.conf'
  'ops/systemd/cloudpanel-control.service.d/limits.conf|/etc/systemd/system/cloudpanel-control.service.d/limits.conf'
  'ops/systemd/nginx.service.d/limits.conf|/etc/systemd/system/nginx.service.d/limits.conf'
  'ops/sysctl/90-cloudpanel-conntrack.conf|/etc/sysctl.d/90-cloudpanel-conntrack.conf'
  'ops/sysctl/cloudpanel-conntrack-modules.conf|/etc/modules-load.d/cloudpanel-conntrack.conf'
)
# The reviewed tree is this script's parent directory. CONTROL_API_REPO_ROOT
# names another reviewed checkout when the operator deploys from a staged copy.
SOURCE_ROOT=$(pwd -P)
REPO_ROOT=${CONTROL_API_REPO_ROOT:-$SOURCE_ROOT}
# Pre-staged copy earlier deploys installed from. It is never trusted blindly:
# a stale file here would silently revert reviewed fixes, so the guard below
# aborts and asks for an explicit re-sync.
STAGING_ROOT=${CONTROL_API_STAGING_ROOT:-/root/cloudpanel-src}
[[ -d $REPO_ROOT ]] || { echo "Reviewed tree $REPO_ROOT does not exist; set CONTROL_API_REPO_ROOT to the reviewed checkout" >&2; exit 1; }
command -v sha256sum >/dev/null 2>&1 || { echo 'sha256sum is required to verify installed files' >&2; exit 1; }
command -v git >/dev/null 2>&1 || { echo 'git is required for Git deployments' >&2; exit 1; }
sha256_of() {
  local sum
  sum=$(sha256sum -- "$1")
  printf '%s' "${sum%% *}"
}
same_dir() {
  [[ $(cd "$1" && pwd -P) == "$(cd "$2" && pwd -P)" ]]
}
staging_freshness_check() {
  local tree=$1 source repo_file tree_file repo_hash tree_hash
  for pair in "${installed_files[@]}"; do
    source=${pair%%|*}
    repo_file=$REPO_ROOT/$source
    tree_file=$tree/$source
    if [[ ! -f $tree_file ]]; then
      echo "Staging tree $tree is incomplete: $source is missing. Re-sync staging from the reviewed tree before deploying: rsync -a --delete '$REPO_ROOT/' '$tree/'" >&2
      exit 1
    fi
    repo_hash=$(sha256_of "$repo_file")
    tree_hash=$(sha256_of "$tree_file")
    if [[ $repo_hash != "$tree_hash" ]]; then
      echo "Staging tree $tree is stale: $source has sha256 $tree_hash, repo copy $repo_file has sha256 $repo_hash. Re-sync staging from the reviewed tree before deploying: rsync -a --delete '$REPO_ROOT/' '$tree/'" >&2
      exit 1
    fi
  done
}
staging_freshness_guard() {
  local tree
  for tree in "$SOURCE_ROOT" "$STAGING_ROOT"; do
    if [[ ! -d $tree ]]; then
      if [[ $tree == "$STAGING_ROOT" && -n ${CONTROL_API_STAGING_ROOT:-} ]]; then
        echo "Missing staging tree $tree (CONTROL_API_STAGING_ROOT): create it from the reviewed tree with rsync -a --delete '$REPO_ROOT/' '$tree/'" >&2
        exit 1
      fi
      continue
    fi
    if same_dir "$tree" "$REPO_ROOT"; then
      continue
    fi
    staging_freshness_check "$tree"
  done
}
# Verify each installed destination after the copy, so a failed or partial
# install cannot leave a mix of old and new modules behind a green exit code.
verify_installed_files() {
  local pair source dest expected actual
  for pair in "${installed_files[@]}"; do
    source=${pair%%|*}
    dest=${pair#*|}
    if [[ ! -f $source ]]; then
      echo "Deploy aborted: reviewed source $REPO_ROOT/$source is missing" >&2
      exit 1
    fi
    if [[ ! -f $dest ]]; then
      echo "Deploy aborted: $dest was not installed from $source" >&2
      exit 1
    fi
    expected=$(sha256_of "$source")
    actual=$(sha256_of "$dest")
    if [[ $expected != "$actual" ]]; then
      echo "Deploy aborted: installed file $dest does not match source $source (source sha256 $expected, installed sha256 $actual)" >&2
      exit 1
    fi
  done
  echo "Verified ${#installed_files[@]} installed files against the reviewed tree"
}
staging_freshness_guard
# Preserve a coherent rollback point before installing code or applying DDL.
if [[ -d /opt/cloudpanel-control/api ]]; then
  # An interrupted first install leaves the tree without the unit: only stop
  # what exists, and back up only the files that are already installed.
  if systemctl cat cloudpanel-control.service >/dev/null 2>&1; then
    # The monitor does not report the API as down while this file is fresh.
    install -m 644 /dev/null /run/katman-deploy
    systemctl stop cloudpanel-control.service
    # A deploy that aborts after this point must not leave the panel down
    # (observed on the first production deploy: 502 until a manual start).
    trap 'systemctl start cloudpanel-control.service >/dev/null 2>&1 || true; rm -f /run/katman-deploy' EXIT
  fi
  backup_tag=$(date -u +%Y%m%dT%H%M%SZ)-$$
  backup_dir=/opt/cloudpanel-control.pre-provisioning-$backup_tag
  cp -a /opt/cloudpanel-control "$backup_dir"
  install -d -o postgres -g postgres -m 700 /var/lib/postgresql/control-migration
  umask 077
  runuser -u postgres -- pg_dump -Fc -d cloudpanel_control > "/var/lib/postgresql/control-migration/pre-provisioning-$backup_tag.dump"
  if [[ -f /etc/sudoers.d/cloudpanel-control ]]; then cp -a /etc/sudoers.d/cloudpanel-control "$backup_dir/sudoers.before"; fi
  if [[ -f /usr/local/sbin/cloudpanel-demo-helper ]]; then cp -a /usr/local/sbin/cloudpanel-demo-helper "$backup_dir/demo-helper.before"; fi
  if [[ -f /usr/local/sbin/cloudpanel-site-helper ]]; then cp -a /usr/local/sbin/cloudpanel-site-helper "$backup_dir/site-helper.before"; fi
  if [[ -f /usr/local/sbin/cloudpanel-release-helper ]]; then cp -a /usr/local/sbin/cloudpanel-release-helper "$backup_dir/release-helper.before"; fi
  if [[ -f /usr/local/sbin/cloudpanel-local-network-helper ]]; then cp -a /usr/local/sbin/cloudpanel-local-network-helper "$backup_dir/local-network-helper.before"; fi
  if [[ -f /usr/local/sbin/cloudpanel-db-helper ]]; then cp -a /usr/local/sbin/cloudpanel-db-helper "$backup_dir/db-helper.before"; fi
  echo "Protected source backup: $backup_dir"
  echo "Protected PostgreSQL backup: /var/lib/postgresql/control-migration/pre-provisioning-$backup_tag.dump"
fi
# Deployment is an administrator action; only reviewed source is copied.
id controlapi >/dev/null 2>&1 || useradd --system --home-dir /var/lib/cloudpanel-control --shell /usr/sbin/nologin controlapi
install -d -m 755 /opt/cloudpanel-control /opt/cloudpanel-control/api /opt/cloudpanel-control/bundle /opt/cloudpanel-control/bundle/examples /opt/cloudpanel-control/bundle/ops
cp -R examples/php examples/node /opt/cloudpanel-control/bundle/examples/
install -m 644 ops/deploy-examples.sh ops/check-demo-site.py /opt/cloudpanel-control/bundle/ops/
install -m 644 services/control-api/deployment.py services/control-api/release_api.py services/control-api/local_network.py services/control-api/site_helper.py services/control-api/provisioning.py services/control-api/browser.py services/control-api/auth_2fa.py services/control-api/db_api.py services/control-api/backup_api.py services/control-api/backup_helper.py services/control-api/monitoring_api.py services/control-api/metrics_history.py services/control-api/waf_api.py services/control-api/waf_soak.py services/control-api/php_hardening.py services/control-api/php_hardening_core.py services/control-api/php_version_api.py services/control-api/storage_api.py services/control-api/mailer.py services/control-api/mail_templates.py services/control-api/notifications.py services/control-api/notifications_api.py services/control-api/telegram.py services/control-api/telegram_api.py services/control-api/mail_hosting_api.py services/control-api/site_dns_api.py services/control-api/subscription_api.py services/control-api/quota.py services/control-api/resource_quota.py services/control-api/limits_core.py services/control-api/customer_api.py services/control-api/reseller_api.py services/control-api/billing_api.py services/control-api/billing_core.py services/control-api/billing_ledger.py services/control-api/invoice_pdf.py services/control-api/updates_api.py services/control-api/site_preview.py services/control-api/panel_release_api.py services/control-api/panel_release.py services/control-api/releases.json services/control-api/impersonation.py services/control-api/cron_api.py services/control-api/dns_api.py services/control-api/dns_template.py services/control-api/ssl_api.py services/control-api/web_rules_api.py services/control-api/sftp_api.py services/control-api/host_api.py services/control-api/firewall_api.py services/control-api/disk_usage_api.py services/control-api/firewall_rules.py services/control-api/file_extras_api.py services/control-api/security_overview_api.py services/control-api/panel_access.py services/control-api/site_commands_api.py services/control-api/site_commands.py services/control-api/node_api.py services/control-api/site_type_api.py services/control-api/node_rules.py services/control-api/python_rules.py services/control-api/dotnet_rules.py services/control-api/rewrite_rules.py services/control-api/site_pages.py services/control-api/site_alerts_api.py services/control-api/uptime_api.py services/control-api/mail_domain_api.py services/control-api/mail_setup_api.py services/control-api/mail_ops_api.py services/control-api/mail_rbl.py services/control-api/files_api.py services/control-api/logs_api.py services/control-api/stats_api.py services/control-api/wordpress_api.py services/control-api/php_apps_api.py services/control-api/git_deploy_api.py services/control-api/artifact_gc.py services/control-api/branding_api.py services/control-api/docker_apps_api.py services/control-api/docker_admin_api.py services/control-api/docker_templates.py services/control-api/compose_core.py services/control-api/docker_access.py services/control-api/ui_api.py services/control-api/preferences_api.py services/control-api/app.py services/control-api/database.py services/control-api/identity.py services/control-api/admin.py services/control-api/requirements.txt services/control-api/cloudflare_dns.py /opt/cloudpanel-control/api/
install -d -m 755 /opt/cloudpanel-control/api/backup_targets
install -m 644 services/control-api/backup_targets/*.py /opt/cloudpanel-control/api/backup_targets/
install -d -m 755 /opt/cloudpanel-control/api/static
install -m 644 services/control-api/static/index.html services/control-api/static/share.css services/control-api/static/style.css services/control-api/static/views.css services/control-api/static/theme.css services/control-api/static/skin-v2.css services/control-api/static/mobile.css services/control-api/static/invoice.css services/control-api/static/codebool-logo.svg services/control-api/static/codebool-icon.svg services/control-api/static/app.js services/control-api/static/i18n.js /opt/cloudpanel-control/api/static/
install -d -m 755 /opt/cloudpanel-control/api/static/i18n
install -m 644 services/control-api/static/i18n/*.js /opt/cloudpanel-control/api/static/i18n/
install -d -m 755 /opt/cloudpanel-control/api/static/views
install -m 644 services/control-api/static/views/*.js /opt/cloudpanel-control/api/static/views/
install -d -m 755 /opt/cloudpanel-control/api/migrations
install -m 644 services/control-api/migrations/*.sql /opt/cloudpanel-control/api/migrations/
chown -R root:root /opt/cloudpanel-control
chmod -R go-w /opt/cloudpanel-control
install -o root -g root -m 755 services/control-api/bootstrap-admin.sh /usr/local/sbin/cloudpanel-bootstrap-admin
install -o root -g root -m 755 services/control-api/helper.py /usr/local/sbin/cloudpanel-demo-helper
# Break-glass second-factor reset: one root-owned script that clears the TOTP
# factor, recovery codes and sessions for a single panel user and audits it.
install -o root -g root -m 755 ops/cloudpanel-2fa-reset /usr/local/sbin/cloudpanel-2fa-reset
# The pages nginx answers with; vhost helpers include them, so they come first.
install -d -o root -g root -m 755 /usr/local/lib/cloudpanel /etc/nginx/katman-pages
install -o root -g root -m 644 services/control-api/site_pages.py /usr/local/lib/cloudpanel/site_pages.py
python3 -I /usr/local/lib/cloudpanel/site_pages.py install
install -o root -g root -m 755 services/control-api/site_helper.py /usr/local/sbin/cloudpanel-site-helper
install -o root -g root -m 755 services/control-api/php_hardening_helper.py /usr/local/sbin/cloudpanel-php-hardening
install -o root -g root -m 644 services/control-api/php_hardening_core.py /usr/local/sbin/php_hardening_core.py
install -d -o root -g root -m 755 /usr/local/lib/cloudpanel
install -o root -g root -m 644 ops/composer/composer.sha256 /usr/local/lib/cloudpanel/composer.sha256
install -o root -g root -m 755 ops/cloudpanel-clpctl /usr/local/bin/clpctl
install -o root -g root -m 644 ops/systemd/cloudpanel-php-hardening-reconcile.service /etc/systemd/system/cloudpanel-php-hardening-reconcile.service
install -o root -g root -m 644 ops/systemd/cloudpanel-php-hardening-reconcile.timer /etc/systemd/system/cloudpanel-php-hardening-reconcile.timer
install -o root -g root -m 644 ops/systemd/cloudpanel-php-hardening-pool.path /etc/systemd/system/cloudpanel-php-hardening-pool.path
install -o root -g root -m 755 services/control-api/release_helper.py /usr/local/sbin/cloudpanel-release-helper
install -d -o controlapi -g controlapi -m 700 /var/lib/cloudpanel-control/sources
python3 -m venv /opt/cloudpanel-control/venv
# The backup block above set umask 077. pip would then install new packages
# root-only and the service (controlapi) could not import them, so restore a
# normal umask for the dependency install.
umask 022
/opt/cloudpanel-control/venv/bin/pip install --disable-pip-version-check -q -r /opt/cloudpanel-control/api/requirements.txt
# Payment-notice PDFs (invoice_pdf.py) embed DejaVu for Turkish glyphs; the
# endpoint answers 503 without it, so a failed install only warns.
[[ -f /usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf ]] || DEBIAN_FRONTEND=noninteractive apt-get install -y -q fonts-dejavu-core >/dev/null || echo 'warn: fonts-dejavu-core not installed (PDF download unavailable)' >&2
install -d -o root -g controlapi -m 750 /etc/cloudpanel-control
if [[ ! -e /etc/cloudpanel-control/token ]]; then
  python3 - <<'TOKEN'
import os, secrets
fd = os.open('/etc/cloudpanel-control/token', os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o640)
with os.fdopen(fd, 'w') as target:
    target.write(secrets.token_urlsafe(48) + '\n')
TOKEN
fi
chown root:controlapi /etc/cloudpanel-control/token
chmod 640 /etc/cloudpanel-control/token
# TOTP sealing key: 32 random bytes created once. auth_2fa refuses anything
# but 32 bytes in a 0600/0640 root:controlapi file, and never a symlink, so the
# key is created exclusively and the mode is re-asserted on every deploy.
if [[ ! -e /etc/cloudpanel-control/totp.key ]]; then
  python3 - <<'TOTPKEY'
import os, secrets
fd = os.open('/etc/cloudpanel-control/totp.key', os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o640)
with os.fdopen(fd, 'wb') as target:
    target.write(secrets.token_bytes(32))
TOTPKEY
fi
chown root:controlapi /etc/cloudpanel-control/totp.key
chmod 640 /etc/cloudpanel-control/totp.key
install -d -o controlapi -g controlapi -m 700 /var/lib/cloudpanel-control
# Stop before the SQLite backup/import so no job history can be missed.
systemctl stop cloudpanel-control.service || true
# Runtime uses local peer auth; only the DB owner can migrate schema.
install -d -o postgres -g postgres -m 700 /var/lib/postgresql/control-migration
if [[ -e /var/lib/cloudpanel-control/jobs.sqlite3 ]]; then
  /opt/cloudpanel-control/venv/bin/python - <<'BACKUP'
import sys
sys.path.insert(0, '/opt/cloudpanel-control/api')
from admin import snapshot_sqlite
snapshot_sqlite('/var/lib/cloudpanel-control/jobs.sqlite3', '/var/lib/postgresql/control-migration/jobs.sqlite3')
BACKUP
  chown postgres:postgres /var/lib/postgresql/control-migration/jobs.sqlite3
  chmod 600 /var/lib/postgresql/control-migration/jobs.sqlite3
fi
runuser -u postgres -- env CONTROL_DATABASE_URL='dbname=cloudpanel_control user=postgres host=/var/run/postgresql' /opt/cloudpanel-control/venv/bin/python /opt/cloudpanel-control/api/admin.py migrate --sqlite /var/lib/postgresql/control-migration/jobs.sqlite3
runuser -u postgres -- psql -X -v ON_ERROR_STOP=1 -d cloudpanel_control <<'SQL'
GRANT USAGE ON SCHEMA public TO controlapi;
GRANT SELECT,INSERT,UPDATE,DELETE ON users,reseller_quotas,sessions,login_limits,sites,jobs,releases,site_network,site_databases TO controlapi;
GRANT SELECT,INSERT,UPDATE ON backup_runs,backup_artifacts TO controlapi;
GRANT SELECT ON schema_migrations TO controlapi;
GRANT SELECT, INSERT, UPDATE, DELETE ON alerts, alert_ack TO controlapi;
GRANT USAGE,SELECT ON SEQUENCE alert_ack_id_seq TO controlapi;
GRANT SELECT, INSERT, UPDATE, DELETE ON mail_settings, mail_preferences, mail_outbox, mail_events, mail_suppression TO controlapi;
GRANT USAGE,SELECT ON SEQUENCE mail_events_id_seq TO controlapi;
GRANT SELECT, INSERT, UPDATE, DELETE ON notification_settings, notification_types, password_reset_tokens TO controlapi;
GRANT SELECT, INSERT, UPDATE, DELETE ON telegram_settings, telegram_outbox TO controlapi;
GRANT SELECT, INSERT, UPDATE, DELETE ON mail_domains, mailboxes, mail_aliases, mail_hosting_settings, mail_service_state TO controlapi;
GRANT USAGE,SELECT ON SEQUENCE mail_domains_id_seq, mailboxes_id_seq, mail_aliases_id_seq TO controlapi;
GRANT SELECT, INSERT, UPDATE, DELETE ON waf_events TO controlapi;
GRANT SELECT, INSERT, UPDATE, DELETE ON waf_rule_hits,waf_exceptions,waf_soak_state,waf_soak_audit TO controlapi;
GRANT USAGE,SELECT ON SEQUENCE waf_rule_hits_id_seq,waf_soak_audit_id_seq TO controlapi;
GRANT SELECT, INSERT, UPDATE, DELETE ON site_php_settings,site_storage TO controlapi;
-- PHP version switching (030): explicit switch audit plus the version columns
-- already covered by site_php_settings. The API writes the event row.
GRANT SELECT, INSERT, UPDATE, DELETE ON site_php_version_events TO controlapi;
GRANT USAGE,SELECT ON SEQUENCE site_php_version_events_id_seq TO controlapi;
-- Granular restore (031): the web process only reads the derived coverage
-- index; the root helper writes it as the database owner.
GRANT SELECT ON backup_site_coverage TO controlapi;
-- Mail extras (029): forwarders, autoresponders, webmail and spam settings,
-- per-domain overrides and DKIM selector state. The helper follows the same
-- rows through its own cloudpanel-mail role.
GRANT SELECT, INSERT, UPDATE, DELETE ON mail_forwarders, mail_autoresponders, mail_webmail_settings, mail_webmail_domains, mail_spam_settings, mail_spam_domains, mail_dkim_selectors TO controlapi;
GRANT USAGE,SELECT ON SEQUENCE mail_forwarders_id_seq, mail_autoresponders_id_seq, mail_dkim_selectors_id_seq TO controlapi;
-- Public site DNS (migration 020): the control plane records opt-in intent and
-- the root-owned helper is the only writer of Cloudflare records.
GRANT SELECT, INSERT, UPDATE, DELETE ON site_dns TO controlapi;
-- Subscriptions and domains (migration 021): the plan catalogue is seeded by
-- the migration and only superadmins may add or edit a plan through the API.
-- Aliases never write a site row; they only touch their own domain row.
GRANT SELECT, INSERT, UPDATE, DELETE ON service_plans TO controlapi;
GRANT SELECT, INSERT, UPDATE, DELETE ON subscriptions, domains, subscription_events TO controlapi;
GRANT USAGE,SELECT ON SEQUENCE subscription_events_id_seq TO controlapi;
-- DNS template (035): server-wide records rendered into new builtin zones.
GRANT SELECT, INSERT, UPDATE, DELETE ON dns_template_records TO controlapi;
GRANT USAGE,SELECT ON SEQUENCE dns_template_records_id_seq TO controlapi;
GRANT SELECT, INSERT, UPDATE, DELETE ON site_disk TO controlapi;
GRANT SELECT, INSERT, UPDATE, DELETE ON site_cron_jobs TO controlapi;
GRANT SELECT, INSERT, UPDATE, DELETE ON metric_thresholds, metric_history TO controlapi;
-- UI preferences (068): self-scoped theme/language/page size/landing page.
GRANT SELECT, INSERT, UPDATE, DELETE ON user_preferences TO controlapi;
GRANT SELECT ON mail_stats_hourly TO controlapi;
-- Logs/statistics (023) and WordPress toolkit (024). The stats job runs as
-- root; the API needs DML for the read-side rebuild audit and WP state.
GRANT SELECT, INSERT, UPDATE, DELETE ON domain_stats_hourly, domain_stats_state TO controlapi;
GRANT SELECT, INSERT, UPDATE, DELETE ON site_wordpress, wp_scan_results, wp_operations TO controlapi;
GRANT SELECT, INSERT, UPDATE, DELETE ON git_connections, git_deployments, git_webhook_deliveries TO controlapi;
-- Branding (027) and Docker control state (028) are also granted by their
-- migrations (guarded for throwaway test DBs); this explicit line keeps
-- the manifest reviewable in one place.
GRANT SELECT, INSERT, UPDATE, DELETE ON branding, brand_assets, branding_events TO controlapi;
GRANT SELECT, INSERT, UPDATE, DELETE ON docker_apps, docker_app_networks, docker_proxies TO controlapi;
GRANT USAGE,SELECT ON SEQUENCE branding_id_seq, branding_events_id_seq TO controlapi;
GRANT USAGE,SELECT ON SEQUENCE wp_scan_results_id_seq TO controlapi;
GRANT USAGE,SELECT ON SEQUENCE waf_events_id_seq TO controlapi;
-- Two-factor authentication (migration 019): policy, sealed TOTP secrets,
-- recovery code hashes, the auth audit trail and the step-up throttle.
GRANT SELECT, INSERT, UPDATE, DELETE ON auth_policy,user_totp,user_recovery_codes,auth_events,auth_limits TO controlapi;
GRANT USAGE,SELECT ON SEQUENCE auth_events_id_seq,user_recovery_codes_id_seq TO controlapi;
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='cloudpanel-metrics')
  THEN CREATE ROLE "cloudpanel-metrics" LOGIN; END IF;
END $$;
GRANT CONNECT ON DATABASE cloudpanel_control TO "cloudpanel-metrics";
GRANT USAGE ON SCHEMA public TO "cloudpanel-metrics";
GRANT SELECT ON sites,site_network,domains,jobs,schema_migrations,backup_runs TO "cloudpanel-metrics";
-- An application its owner stopped is not an outage (cloudpanel-metrics-collect).
GRANT SELECT (site_id,enabled) ON site_node_apps,site_python_apps,site_dotnet_apps TO "cloudpanel-metrics";
GRANT SELECT (id,domain_id) ON docker_apps TO "cloudpanel-metrics";
-- Panel threshold overrides (061): the exporter reads them, never writes.
GRANT SELECT ON metric_thresholds TO "cloudpanel-metrics";
-- 30-day history (062): the disk forecast reads the daily averages.
GRANT SELECT ON metric_history TO "cloudpanel-metrics";
GRANT SELECT, INSERT, UPDATE, DELETE ON alerts TO "cloudpanel-metrics";
GRANT SELECT ON alert_ack TO "cloudpanel-metrics";
-- Mail role (created by ops/mail-server/install.sh, possibly after the
-- migrations ran): migration 045 granted this only if the role already
-- existed, so a fresh install lost it and Dovecot logins failed with
-- "permission denied for table domains" (2026-11-26 rehearsal). Idempotent.
DO $$ BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='cloudpanel-mail') THEN
    GRANT SELECT (hostname, status) ON domains TO "cloudpanel-mail";
  END IF;
END $$;
SQL
# Log statistics job: a dedicated, non-superuser DB role. The root oneshot
# cannot use peer auth as another account and PostgreSQL listens on the Unix
# socket only, so the role authenticates with a generated password over TCP
# loopback (pg_hba: scram-sha-256). It may read one view (domains that are
# active and have a runtime, columns id/hostname/site_id only) and write the
# two stats tables - nothing else. The password is generated here, applied over
# stdin (never argv) and kept in a 0600 root DSN file read by the timer and by
# the API-triggered rebuild.
LOGSTATS_PASSWORD=$(openssl rand -hex 24)
runuser -u postgres -- psql -X -v ON_ERROR_STOP=1 -q -d cloudpanel_control <<SQL
DROP VIEW IF EXISTS logstats_domains;
CREATE VIEW logstats_domains AS
  SELECT d.id, d.hostname, d.site_id
    FROM domains d JOIN subscriptions sub ON sub.id = d.subscription_id
   WHERE d.status <> 'deleted' AND sub.status = 'active'
     AND d.site_id IS NOT NULL;
DO \$\$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='cloudpanel_logstats')
  THEN CREATE ROLE cloudpanel_logstats LOGIN; END IF;
END \$\$;
ALTER ROLE cloudpanel_logstats LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION;
ALTER ROLE cloudpanel_logstats PASSWORD '$LOGSTATS_PASSWORD';
GRANT CONNECT ON DATABASE cloudpanel_control TO cloudpanel_logstats;
GRANT USAGE ON SCHEMA public TO cloudpanel_logstats;
GRANT SELECT ON logstats_domains TO cloudpanel_logstats;
GRANT SELECT, INSERT, UPDATE, DELETE
  ON domain_stats_hourly, domain_stats_state, domain_visitors TO cloudpanel_logstats;
-- The peer-login role root no longer has any statistics or discovery access;
-- a regression check below asserts it.
-- A fresh host has no peer role root (it only existed on hosts set up by
-- hand), so the revoke is conditional.
DO \$\$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='root') THEN
    REVOKE ALL ON logstats_domains FROM root;
    REVOKE ALL ON domain_stats_hourly, domain_stats_state FROM root;
    REVOKE ALL ON domains, subscriptions FROM root;
  END IF;
END \$\$;
SQL
# PostgreSQL listens on the Unix socket only, so password auth has to be
# allowed there for this one role. The rule is inserted *above* the catch-all
# peer line, the original file is kept next to it, and every other local
# connection keeps using peer auth.
PGHBA_CONF=/etc/postgresql/16/main/pg_hba.conf
PGHBA_LOGSTATS='local   cloudpanel_control   cloudpanel_logstats   scram-sha-256'
if ! grep -qxF "$PGHBA_LOGSTATS" "$PGHBA_CONF"; then
  cp -a "$PGHBA_CONF" "$PGHBA_CONF.pre-logstats-$(date -u +%Y%m%dT%H%M%SZ)"
  pghba_tmp=$(mktemp)
  awk -v line="$PGHBA_LOGSTATS" 'BEGIN{d=0} /^local[ \t]+all[ \t]+all[ \t]+peer/ && !d {print line; d=1} {print} END{if(!d) print line}' "$PGHBA_CONF" > "$pghba_tmp"
  install -o postgres -g postgres -m 640 "$pghba_tmp" "$PGHBA_CONF"
  rm -f "$pghba_tmp"
  systemctl reload postgresql
fi
umask 077
printf 'dbname=cloudpanel_control user=cloudpanel_logstats password=%s host=/var/run/postgresql\n' "$LOGSTATS_PASSWORD" > /etc/cloudpanel-control/logstats.dsn
chown root:root /etc/cloudpanel-control/logstats.dsn
chmod 600 /etc/cloudpanel-control/logstats.dsn
unset LOGSTATS_PASSWORD
# Prove least privilege, not just that the grants ran: the role must read the
# one view and the two stats tables and nothing else, and the peer role root
# must have lost statistics access. A real login using the written DSN also
# proves the password and pg_hba path work before the timer is enabled.
runuser -u postgres -- psql -X -v ON_ERROR_STOP=1 -q -d cloudpanel_control <<'SQL'
DO $$
DECLARE denied text[] := ARRAY['users','sessions','auth_policy','user_totp',
                               'auth_events','sites','domains','subscriptions',
                               'service_plans','backup_runs','mail_outbox',
                               'mail_domains','mailboxes','waf_events',
                               'site_php_settings','login_limits'];
        item text;
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='cloudpanel_logstats'
             AND (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication))
  THEN RAISE EXCEPTION 'cloudpanel_logstats is over-privileged'; END IF;
  FOREACH item IN ARRAY denied LOOP
    IF has_table_privilege('cloudpanel_logstats', item, 'SELECT') THEN
      RAISE EXCEPTION 'cloudpanel_logstats can read %', item;
    END IF;
  END LOOP;
  IF NOT has_table_privilege('cloudpanel_logstats','logstats_domains','SELECT') THEN
    RAISE EXCEPTION 'cloudpanel_logstats cannot read logstats_domains';
  END IF;
  IF NOT has_table_privilege('cloudpanel_logstats','domain_stats_hourly','INSERT')
     OR NOT has_table_privilege('cloudpanel_logstats','domain_stats_state','DELETE') THEN
    RAISE EXCEPTION 'cloudpanel_logstats lacks statistics DML';
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='root')
     AND (has_table_privilege('root','domain_stats_hourly','SELECT')
          OR has_table_privilege('root','domains','SELECT')) THEN
    RAISE EXCEPTION 'peer role root still has statistics or domain access';
  END IF;
END $$;
SQL
grep -q 'user=root' /etc/cloudpanel-control/logstats.dsn && {
  echo 'logstats DSN still uses the superuser role' >&2; exit 1; }
LOGSTATS_PROBE_DSN=$(sed 's/ password=[^ ]*//' /etc/cloudpanel-control/logstats.dsn)
LOGSTATS_PROBE_PASSWORD=$(sed -n 's/.* password=\([^ ]*\).*/\1/p' /etc/cloudpanel-control/logstats.dsn)
PGPASSWORD=$LOGSTATS_PROBE_PASSWORD psql -X -tAq -d "$LOGSTATS_PROBE_DSN" -c 'SELECT count(*) FROM logstats_domains' >/dev/null || { echo 'cloudpanel_logstats cannot log in with the written DSN' >&2; exit 1; }
if PGPASSWORD=$LOGSTATS_PROBE_PASSWORD psql -X -tAq -d "$LOGSTATS_PROBE_DSN" -c 'SELECT 1 FROM users LIMIT 1' >/dev/null 2>&1; then echo 'cloudpanel_logstats can read users; aborting' >&2; exit 1; fi
unset LOGSTATS_PROBE_DSN LOGSTATS_PROBE_PASSWORD
umask 022
install -o root -g root -m 755 services/control-api/local_network_helper.py /usr/local/sbin/cloudpanel-local-network-helper
install -o root -g root -m 755 services/control-api/db_helper.py /usr/local/sbin/cloudpanel-db-helper
# Public site DNS: root-owned helper, its stdlib Cloudflare client and the
# drift-reconcile units. Deploy only installs them; the timer is enabled below
# and does nothing until a site opts in, so no record or row is touched here.
install -o root -g root -m 755 ops/cloudpanel-site-dns /usr/local/sbin/cloudpanel-site-dns
install -o root -g root -m 644 ops/cloudflare/cf_api.py /usr/local/lib/cloudpanel/cf_api.py
install -o root -g root -m 644 ops/systemd/cloudpanel-site-dns-reconcile.service /etc/systemd/system/cloudpanel-site-dns-reconcile.service
install -o root -g root -m 644 ops/systemd/cloudpanel-site-dns-reconcile.timer /etc/systemd/system/cloudpanel-site-dns-reconcile.timer
# Domain alias helper (subscriptions/domains M1). The wrapper is a root exec
# with no arguments; every action arrives as JSON on stdin, so no hostname or
# path crosses the sudo boundary on argv. The helper module lives in the root
# library directory and is imported by the wrapper from there.
install -o root -g root -m 755 ops/cloudpanel-domain-alias /usr/local/sbin/
install -o root -g root -m 644 ops/alias_helper.py services/control-api/rewrite_rules.py services/control-api/site_commands.py services/control-api/node_rules.py services/control-api/python_rules.py services/control-api/dotnet_rules.py services/control-api/firewall_rules.py ops/katman-pm2.js ops/laravel_install.py /usr/local/lib/cloudpanel/
# Per-domain DNS/SSL/file helpers. DNS is the same module as the router: its
# main() entry point is inert when imported, and only the root-owned copy can
# read the PowerDNS API key. Every verb reads JSON on stdin; one sudoers line
# per verb. The file manager spool is root-owned 0711 (traversable, not
# group-readable+traversable) and the upload staging directory is API-owned 0700.
install -o root -g root -m 755 services/control-api/dns_api.py /usr/local/sbin/cloudpanel-dns
install -o root -g root -m 755 services/control-api/cloudflare_dns.py /usr/local/sbin/cloudpanel-cfdns
install -o root -g root -m 755 ops/cloudpanel-domain-ssl /usr/local/sbin/cloudpanel-domain-ssl
install -o root -g root -m 755 ops/cloudpanel-files-helper /usr/local/sbin/cloudpanel-files-helper
# OS/package update status, `apt-get update` and the panel's update jobs (superadmin page).
# The helper only starts the detached runner unit; the runner (own systemd unit, own
# cgroup) does the apt/CloudPanel work so a PostgreSQL upgrade stopping the API cannot
# interrupt it. The nginx release keys let it verify a new nginx source tarball
# (GPG, pinned fingerprints) before it builds the WAF module for it.
install -o root -g root -m 755 ops/cloudpanel-updates-helper /usr/local/sbin/cloudpanel-updates-helper
install -o root -g root -m 644 services/control-api/panel_release.py ops/panel_update.py ops/release-signers /usr/local/lib/cloudpanel/
install -o root -g root -m 644 ops/systemd/cloudpanel-panel-check.service ops/systemd/cloudpanel-panel-check.timer /etc/systemd/system/
install -o root -g root -m 755 ops/cloudpanel-update-runner /usr/local/sbin/cloudpanel-update-runner
install -d -o root -g root -m 755 /usr/local/lib/cloudpanel
install -o root -g root -m 644 ops/waf/nginx-signing-keys.asc /usr/local/lib/cloudpanel/nginx-signing-keys.asc
install -d -o root -g root -m 750 /var/lib/cloudpanel-updates /var/lib/cloudpanel-updates/jobs /var/log/cloudpanel-updates
# Per-subscription hard disk quota (ext4 project quota). The helper answers
# "inactive" until the root FS has the feature; enabling it needs one reboot
# that deploy never does by itself (see ops/quota/enable-prjquota.sh).
install -o root -g root -m 755 ops/cloudpanel-quota /usr/local/sbin/cloudpanel-quota
# Database web UI (phpMyAdmin under the panel's /dbadmin/; ops/cloudpanel-dbadmin).
# The release is pinned in phpmyadmin.lock (version + sha256) and installed by
# `cloudpanel-dbadmin apply` at the end of the deploy.
install -o root -g root -m 755 ops/cloudpanel-dbadmin /usr/local/sbin/cloudpanel-dbadmin
install -d -o root -g root -m 755 /usr/local/lib/katman-dbadmin /opt/katman-dbadmin
install -o root -g root -m 644 ops/dbadmin/phpmyadmin.lock ops/dbadmin/config.inc.php ops/dbadmin/katman-signon.php /usr/local/lib/katman-dbadmin/
# Per-domain web rules (IP deny, protected dirs, error pages, hotlink) rendered
# into vhosts; the timer writes them back if CloudPanel regenerates a vhost.
install -o root -g root -m 755 ops/cloudpanel-web-rules /usr/local/sbin/cloudpanel-web-rules
# SFTP accounts of sites: a second sshd on port 2222 under its own program name
# (own PAM service, own log identity), so the operators' sshd is not involved.
install -o root -g root -m 755 ops/cloudpanel-sftp /usr/local/sbin/cloudpanel-sftp
install -o root -g root -m 755 ops/cloudpanel-tasks ops/cloudpanel-node ops/cloudpanel-site-type /usr/local/sbin/
install -o root -g root -m 644 ops/systemd/cloudpanel-tasks-sync.service ops/systemd/cloudpanel-tasks-sync.timer ops/systemd/cloudpanel-node-sync.service ops/systemd/cloudpanel-node-sync.timer /etc/systemd/system/
install -o root -g root -m 755 ops/cloudpanel-hostctl ops/cloudpanel-firewall ops/cloudpanel-guard ops/cloudpanel-outbound ops/cloudpanel-disk-usage ops/cloudpanel-panel-access ops/cloudpanel-login-watch /usr/local/sbin/
install -o root -g root -m 644 ops/systemd/cloudpanel-login-watch.service ops/systemd/cloudpanel-login-watch.timer ops/systemd/cloudpanel-blocks.service ops/systemd/cloudpanel-blocks.timer ops/systemd/cloudpanel-guard.service ops/systemd/cloudpanel-guard.timer ops/systemd/cloudpanel-outbound.service ops/systemd/cloudpanel-outbound.timer ops/systemd/cloudpanel-disk-usage.service ops/systemd/cloudpanel-disk-usage.timer /etc/systemd/system/
ln -sfn /usr/sbin/sshd /usr/local/sbin/katman-sftpd
install -o root -g root -m 644 ops/sftp/katman-sftpd.pam /etc/pam.d/katman-sftpd
install -o root -g root -m 644 ops/systemd/cloudpanel-sftp.service ops/systemd/cloudpanel-sftp-sync.service ops/systemd/cloudpanel-sftp-sync.timer /etc/systemd/system/
if [ -d /etc/fail2ban/jail.d ]; then
  # Longer bans for repeat offenders; the purge age is read at start only.
  if ! cmp -s ops/fail2ban/jail.conf /etc/fail2ban/jail.d/katman-bantime.conf || ! cmp -s ops/fail2ban/fail2ban.conf /etc/fail2ban/fail2ban.d/katman.conf; then
    install -D -o root -g root -m 644 ops/fail2ban/jail.conf /etc/fail2ban/jail.d/katman-bantime.conf
    install -D -o root -g root -m 644 ops/fail2ban/fail2ban.conf /etc/fail2ban/fail2ban.d/katman.conf
    systemctl try-restart fail2ban || echo 'fail2ban: katman-bantime could not be loaded' >&2
  fi
  # Neither file exists on the first install; pipefail must not stop the deploy.
  sftp_jail_before=$({ cat /etc/fail2ban/filter.d/katman-sftp.conf /etc/fail2ban/jail.d/katman-sftp.conf 2>/dev/null || true; } | sha256sum)
  install -o root -g root -m 644 ops/sftp/fail2ban-filter.conf /etc/fail2ban/filter.d/katman-sftp.conf
  install -o root -g root -m 644 ops/sftp/fail2ban-jail.conf /etc/fail2ban/jail.d/katman-sftp.conf
  if [ "$sftp_jail_before" != "$(cat /etc/fail2ban/filter.d/katman-sftp.conf /etc/fail2ban/jail.d/katman-sftp.conf | sha256sum)" ]; then
    fail2ban-client reload >/dev/null 2>&1 || echo 'fail2ban: katman-sftp jail could not be loaded' >&2
  fi
fi
install -o root -g root -m 644 ops/systemd/cloudpanel-web-rules.service ops/systemd/cloudpanel-web-rules.timer /etc/systemd/system/
# group-readable/traversable and group-writable, never other-accessible:
# controlapi can enumerate stale random spool files and unlink them (retention
# sweep), while the helper still rejects other-write and a foreign group owner.
install -d -o root -g controlapi -m 770 /var/lib/cloudpanel-control/files-spool
chown root:controlapi /var/lib/cloudpanel-control/files-spool
chmod 0770 /var/lib/cloudpanel-control/files-spool
install -d -o controlapi -g controlapi -m 700 /var/lib/cloudpanel-control/files-incoming
# Logs / statistics / WordPress tabs. The log reader and the stats job are
# root-owned executables reached only through exact-verb sudoers lines; the log
# spool is root:controlapi 0770 so the API can serve and prune one prepared
# file without ever naming a source path. WP-CLI is a pinned, digest-verified
# phar installed by an operator-run script (the helper has a pinned /usr/bin/wp
# fallback); the deploy attempts provisioning once and never fails on network.
install -o root -g root -m 755 ops/cloudpanel-logreader /usr/local/sbin/cloudpanel-logreader
install -o root -g root -m 755 ops/cloudpanel-logstats-job /usr/local/sbin/cloudpanel-logstats-job
install -o root -g root -m 755 ops/cloudpanel-egress /usr/local/sbin/cloudpanel-egress
install -o root -g root -m 755 ops/cloudpanel-malware-scan /usr/local/sbin/cloudpanel-malware-scan
install -o root -g root -m 755 ops/cloudpanel-clp-ui /usr/local/sbin/cloudpanel-clp-ui
install -o root -g root -m 755 ops/cloudpanel-security-posture /usr/local/sbin/cloudpanel-security-posture
install -o root -g root -m 755 ops/cloudpanel-safe-update /usr/local/sbin/cloudpanel-safe-update
# Shadows /usr/bin/clp-update in root's PATH: routine updates go through the wrapper.
install -o root -g root -m 755 ops/clp-update /usr/local/sbin/clp-update
install -o root -g root -m 755 ops/cloudpanel-mail-limit /usr/local/sbin/cloudpanel-mail-limit
install -d -o root -g controlapi -m 770 /var/lib/cloudpanel-control/log-spool
chown root:controlapi /var/lib/cloudpanel-control/log-spool
chmod 0770 /var/lib/cloudpanel-control/log-spool
install -o root -g root -m 755 ops/cloudpanel-wp /usr/local/sbin/cloudpanel-wp
# White-label branding assets (content-addressed PNG/JPEG/WebP, 0600) live
# outside the database and outside /opt so only the API user can read them.
install -d -o controlapi -g controlapi -m 700 /var/lib/cloudpanel-control/brand
# Docker applications and the administrator's containers (docs/docker-apps.md).
install -o root -g root -m 755 ops/cloudpanel-apps /usr/local/sbin/cloudpanel-apps
install -o root -g root -m 755 ops/cloudpanel-docker-admin /usr/local/sbin/cloudpanel-docker-admin
# Compose projects, image builds and the helper's YAML reader (docs/docker-manager.md).
for docker_pkg in docker-compose-v2 docker-buildx python3-yaml; do
  dpkg-query -W -f='${Status}' "$docker_pkg" 2>/dev/null | grep -q 'ok installed' && continue
  DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends --no-upgrade "$docker_pkg" >/dev/null || echo "warn: $docker_pkg not installed (Docker page: compose/build unavailable)" >&2
done
install -d -o root -g root -m 700 /etc/cloudpanel-docker
install -d -o root -g root -m 755 /var/lib/katman-docker
install -o root -g root -m 644 ops/systemd/cloudpanel-apps.service ops/systemd/cloudpanel-apps.timer ops/systemd/cloudpanel-apps-firewall.service ops/systemd/cloudpanel-apps-mounts.service /etc/systemd/system/
install -d -o root -g root -m 700 /etc/cloudpanel-apps /var/lib/katman-apps
# The application catalog is gone (WordPress and Laravel: docs/php-apps.md).
rm -rf --one-file-system /opt/catalog
rm -f /usr/local/sbin/cloudpanel-catalog /usr/local/sbin/cloudpanel-catalog-sign /etc/cloudpanel-control/catalog-index.key
rm -f /opt/cloudpanel-control/api/static/views/{catalog,laravel}.js
rm -f /opt/cloudpanel-control/api/catalog_api.py
install -o root -g root -m 755 ops/cloudpanel-git /usr/local/sbin/cloudpanel-git
install -d -o root -g root -m 755 /usr/local/share/cloudpanel-wp
install -o root -g root -m 644 ops/wp/wp-cli.pin.json /usr/local/share/cloudpanel-wp/wp-cli.pin.json
install -o root -g root -m 644 ops/wp/abandoned-plugins.json /usr/local/share/cloudpanel-wp/abandoned-plugins.json
install -o root -g root -m 755 ops/wp/install-wpcli.sh /usr/local/sbin/cloudpanel-install-wpcli
install -o root -g root -m 644 ops/systemd/cloudpanel-logstats.service /etc/systemd/system/cloudpanel-logstats.service
install -o root -g root -m 644 ops/systemd/cloudpanel-logstats.timer /etc/systemd/system/cloudpanel-logstats.timer
# Mail traffic (SMTP/IMAP) statistics: root job, 5-minute timer (enabled below).
install -o root -g root -m 755 ops/cloudpanel-mailstats-job /usr/local/sbin/cloudpanel-mailstats-job
install -o root -g root -m 644 ops/systemd/cloudpanel-mailstats.service /etc/systemd/system/cloudpanel-mailstats.service
install -o root -g root -m 644 ops/systemd/cloudpanel-mailstats.timer /etc/systemd/system/cloudpanel-mailstats.timer
install -o root -g root -m 644 ops/systemd/cloudpanel-egress.service /etc/systemd/system/cloudpanel-egress.service
install -o root -g root -m 644 ops/systemd/cloudpanel-egress.path /etc/systemd/system/cloudpanel-egress.path
install -o root -g root -m 644 ops/systemd/cloudpanel-egress-resync.service /etc/systemd/system/cloudpanel-egress-resync.service
install -o root -g root -m 644 ops/systemd/cloudpanel-security-scan.service /etc/systemd/system/cloudpanel-security-scan.service
install -o root -g root -m 644 ops/systemd/cloudpanel-security-scan.timer /etc/systemd/system/cloudpanel-security-scan.timer
install -o root -g root -m 644 ops/systemd/cloudpanel-mail-limit.service /etc/systemd/system/cloudpanel-mail-limit.service
install -o root -g root -m 644 ops/systemd/cloudpanel-mail-limit.timer /etc/systemd/system/cloudpanel-mail-limit.timer
install -d -o root -g root -m 700 /var/log/cloudpanel
install -o root -g root -m 644 ops/systemd/cloudpanel-artifact-gc.service /etc/systemd/system/cloudpanel-artifact-gc.service
install -o root -g root -m 644 ops/systemd/cloudpanel-artifact-gc.timer /etc/systemd/system/cloudpanel-artifact-gc.timer
# The API's own audit file (backup restores). /var/log/cloudpanel is 0700 root,
# so it lives in a directory of its own; logrotate copytruncates it.
install -d -o controlapi -g controlapi -m 750 /var/log/cloudpanel-audit
rmdir /var/log/cloudpanel/audit 2>/dev/null || true
install -o root -g root -m 644 ops/cloudpanel-audit.logrotate /etc/logrotate.d/cloudpanel-audit
install -o root -g root -m 644 ops/mail-server/cloudpanel-dovecot.logrotate /etc/logrotate.d/cloudpanel-dovecot
install -d -o root -g root -m 700 /var/backups/cloudpanel/wp
if [[ ! -e /usr/local/share/cloudpanel-wp/wp-cli-2.12.0.phar ]]; then
  env PIN_FILE=/usr/local/share/cloudpanel-wp/wp-cli.pin.json /usr/local/sbin/cloudpanel-install-wpcli || echo 'wp-cli phar provisioning failed (network); the helper will use the pinned /usr/bin/wp fallback' >&2
fi
# The bridge plan (a plain module both helpers import from their own directory)
# and the helper that creates that bridge.
install -o root -g root -m 644 services/control-api/bridge_db.py /usr/local/sbin/bridge_db.py
install -o root -g root -m 755 services/control-api/network_helper.py /usr/local/sbin/cloudpanel-net-helper
# Root backup engine and the offline restore/drill tools. The engine imports
# backup_targets from the API tree; both destinations are owner-checked below.
install -o root -g root -m 755 services/control-api/backup_helper.py /usr/local/sbin/cloudpanel-backup
install -o root -g root -m 755 ops/restore.py /usr/local/sbin/cloudpanel-restore
install -o root -g root -m 755 ops/backup-drill.sh /usr/local/sbin/cloudpanel-backup-drill
# Full host disaster recovery (root CLI only, never in sudoers).
install -o root -g root -m 755 ops/cloudpanel-dr-restore /usr/local/sbin/cloudpanel-dr-restore
# Offsite transport: one pinned static rclone binary serves S3/MinIO, SFTP and
# Drive. The template holds no secret; operators copy it to the 0600 rclone.conf.
install -d -o root -g root -m 755 /usr/local/share/cloudpanel
install -o root -g root -m 755 ops/install-rclone.sh /usr/local/sbin/cloudpanel-install-rclone
install -o root -g root -m 755 ops/offsite-setup.sh /usr/local/sbin/cloudpanel-offsite-setup
install -o root -g root -m 755 ops/minio-lab.sh /usr/local/sbin/cloudpanel-minio-lab
install -o root -g root -m 755 ops/offsite-s3-test.sh /usr/local/sbin/cloudpanel-offsite-s3-test
# Documented operator recovery for restart-failed verify jobs. It runs under
# the control venv as the database owner and only requeues; the helper drain
# performs the real verification.
install -o root -g root -m 644 scripts/requeue-verify-jobs.py /usr/local/lib/cloudpanel/requeue_verify_jobs.py
install -o root -g root -m 644 ops/rclone.conf.example /usr/local/share/cloudpanel/rclone.conf.example
# The offsite transport reads its credentials by path only, from a root-owned
# 0600 file. The containing directory already exists above (root:controlapi
# 0750); this deploy never creates or rewrites rclone.conf itself.
/usr/local/sbin/cloudpanel-install-rclone
# Pinned acme.sh for DNS-01 (site certificates fall back to it after HTTP-01).
bash ops/install-acme.sh
install -o root -g root -m 755 ops/cloudpanel-panel-nginx.py /usr/local/sbin/cloudpanel-panel-nginx
install -o root -g root -m 755 ops/cloudpanel-suspend-nginx.py /usr/local/sbin/cloudpanel-suspend-nginx
install -o root -g root -m 755 ops/cloudpanel-cron.py /usr/local/sbin/cloudpanel-cron
install -o root -g root -m 755 ops/cloudpanel-shot.py /usr/local/sbin/cloudpanel-shot
install -o root -g root -m 644 ops/systemd/cloudpanel-shot.service /etc/systemd/system/cloudpanel-shot.service
install -o root -g root -m 644 ops/systemd/cloudpanel-shot.timer /etc/systemd/system/cloudpanel-shot.timer
install -o root -g root -m 755 ops/cloudpanel-php-versions /usr/local/sbin/cloudpanel-php-versions
install -o root -g root -m 644 ops/systemd/cloudpanel-php-versions.service /etc/systemd/system/cloudpanel-php-versions.service
install -o root -g root -m 644 ops/systemd/cloudpanel-php-versions.timer /etc/systemd/system/cloudpanel-php-versions.timer
# Database dump uploads: the API writes, the root db helper reads once and deletes.
install -d -o controlapi -g controlapi -m 700 /var/lib/cloudpanel-db-import
# Weekly compression/retention for the db-helper audit log; the helper itself
# also caps the live file at 5 MiB so rotation never depends on this job.
install -d -o root -g root -m 755 /etc/logrotate.d
install -o root -g root -m 644 ops/cloudpanel-db-helper.logrotate /etc/logrotate.d/cloudpanel-db-helper
# Root-only MariaDB credentials the helper reads for every verb. They are
# operator-supplied: this script only validates them and never creates or
# prints a secret.
DB_CNF=/etc/cloudpanel-control/mariadb-admin.cnf
db_credentials_preflight() {
  if [[ ! -f $DB_CNF ]]; then
    echo "Missing $DB_CNF: create it as root (mode 0600, owner root) with a [client] section holding a MariaDB admin user/password/host, then re-run this deploy" >&2
    exit 1
  fi
  if [[ $(stat -c '%a %u' "$DB_CNF") != '600 0' ]]; then
    echo "Refusing $DB_CNF: it must be mode 0600 and owned by root (chown root:root $DB_CNF && chmod 0600 $DB_CNF)" >&2
    exit 1
  fi
}
db_credentials_preflight
# Dump target for delete-time backups; the helper re-asserts 0700 root itself.
install -d -o root -g root -m 700 /var/lib/cloudpanel-db-dumps
chown root:root /var/lib/cloudpanel-db-dumps
chmod 0700 /var/lib/cloudpanel-db-dumps
# Backup root is root-only; the helper creates run directories atomically.
install -d -o root -g root -m 700 /var/backups/cloudpanel
install -d -o root -g root -m 700 /var/backups/cloudpanel/runs
# Incremental chain state (GNU tar snapshot files + chains.json): root-only.
install -d -o root -g root -m 700 /var/lib/cloudpanel-backup
install -d -o root -g root -m 700 /var/lib/cloudpanel-backup/snar
if [[ ! -e /etc/cloudpanel-control/backup.json ]]; then
  install -o root -g root -m 600 ops/backup.example.json /etc/cloudpanel-control/backup.json
  echo 'Installed default /etc/cloudpanel-control/backup.json (review retention/guards before production)' >&2
fi
# Backups are unencrypted by default. Encryption is turned on from the panel
# (superadmin, passphrase -> scrypt key under /etc/cloudpanel-control/backup-keys);
# deploy never creates or replaces a key.
install -d -o root -g root -m 700 /etc/cloudpanel-control/backup-keys
# Import/writability preflight; no run is triggered by deploy.
/usr/local/sbin/cloudpanel-backup list </dev/null >/dev/null || {
  echo 'cloudpanel-backup list preflight failed; inspect /etc/cloudpanel-control/backup.json' >&2
  exit 1
}
# --- Bridge address of MariaDB (remote database access, docs/database-remote.md) ---
# Pinned bridge. The oneshot unit must exist before MariaDB is asked to bind
# 172.30.0.1 at boot; the drop-in only Wants= it, so a failure degrades to
# loopback-only instead of blocking MariaDB.
install -o root -g root -m 644 ops/systemd/cloudpanel-sites-network.service /etc/systemd/system/cloudpanel-sites-network.service
systemctl daemon-reload
systemctl enable cloudpanel-sites-network.service >/dev/null
systemctl start cloudpanel-sites-network.service
# Idempotent and fail-closed: refuses a mismatched existing network and never
# recreates one with a different subnet (that would break every persisted grant).
/usr/local/sbin/cloudpanel-net-helper ensure-network >/dev/null || {
  echo 'cloudpanel-net-helper ensure-network failed; resolve the subnet/bridge conflict and re-run' >&2
  exit 1
}
# MariaDB multi-bind. Never overwrite an operator-edited file or drop-in.
SITES_CNF=/etc/mysql/mariadb.conf.d/99-cloudpanel-sites.cnf
if [[ ! -e "$SITES_CNF" ]]; then
  install -d -o root -g root -m 755 /etc/mysql/mariadb.conf.d
  cat > "$SITES_CNF" <<'MARIADBCNF'
[mysqld]
bind-address = 127.0.0.1,172.30.0.1
skip-name-resolve = 1
MARIADBCNF
  chown root:root "$SITES_CNF"
  chmod 0644 "$SITES_CNF"
fi
MARIADB_DROPIN=/etc/systemd/system/mariadb.service.d/50-cloudpanel-sites.conf
if [[ ! -e "$MARIADB_DROPIN" ]]; then
  install -d -o root -g root -m 755 /etc/systemd/system/mariadb.service.d
  cat > "$MARIADB_DROPIN" <<'MARIADBDROPIN'
[Unit]
Wants=cloudpanel-sites-network.service
After=cloudpanel-sites-network.service
MARIADBDROPIN
  chown root:root "$MARIADB_DROPIN"
  chmod 0644 "$MARIADB_DROPIN"
  systemctl daemon-reload
  # Fail closed: if MariaDB cannot bind the new address, remove the change and
  # restore loopback-only so the sites keep working. Remote access stays off.
  if ! systemctl try-restart mariadb.service || ! systemctl is-active --quiet mariadb.service; then
    rm -f "$SITES_CNF" "$MARIADB_DROPIN"
    systemctl daemon-reload
    systemctl restart mariadb.service || true
    echo 'MariaDB rejected the multi-address bind; reverted to loopback-only' >&2
    exit 1
  fi
fi
# UFW: one INPUT rule on the pinned interface to the bridge gateway only. The
# global 3306 posture is unchanged; the rule is added once (comment is the key).
if command -v ufw >/dev/null 2>&1; then
  if ! ufw status 2>/dev/null | grep -q 'cloudpanel sites db'; then
    ufw allow in on cpsites0 from 172.30.0.0/24 to 172.30.0.1 port 3306 proto tcp comment 'cloudpanel sites db'
  fi
  # Containers (cpsites0, the shared webmail on docker0)
  # must never reach the host sshd: neither the bridge gateway nor the public
  # address arriving over the bridge. Inserted first so the global 22 ALLOW
  # (operator SSH from the internet) cannot match container traffic.
  for katman_if in cpsites0 docker0; do
    if ! ufw status 2>/dev/null | grep -q "katman container ssh $katman_if"; then
      katman_note="katman container ssh $katman_if"
      ufw insert 1 deny in on "$katman_if" to any port 22 proto tcp comment "$katman_note" >/dev/null 2>&1 || ufw deny in on "$katman_if" to any port 22 proto tcp comment "$katman_note" >/dev/null
    fi
    if ! ufw status 2>/dev/null | grep -q "katman container 2222 $katman_if"; then
      ufw insert 1 deny in on "$katman_if" to any port 2222 proto tcp comment "katman container 2222 $katman_if" >/dev/null 2>&1 || true
    fi
  done
fi
# Idempotent: checks migration 012, the dump directory and MariaDB reachability
# with the credentials validated above; stop the deploy if any of them fails.
if ! /usr/local/sbin/cloudpanel-db-helper init-schema >/dev/null; then
  echo 'cloudpanel-db-helper init-schema failed; resolve the reported cause and re-run this deploy' >&2
  exit 1
fi
# MariaDB shows the panel's certificate to programs that connect from outside.
install -o root -g root -m 755 ops/cloudpanel-db-tls /usr/local/sbin/cloudpanel-db-tls
install -o root -g root -m 644 ops/systemd/cloudpanel-db-tls.service ops/systemd/cloudpanel-db-tls.path /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now cloudpanel-db-tls.path >/dev/null
/usr/local/sbin/cloudpanel-db-tls || echo 'warn: MariaDB keeps its own certificate' >&2
# Monitoring is additive: one unprivileged exporter and one root oneshot that
# writes redacted snapshots. No sudoers line and no new listening port beyond
# 127.0.0.1:18081 (the unit denies every non-loopback address).
id cloudpanel-metrics >/dev/null 2>&1 || useradd --system --no-create-home --home-dir /var/lib/cloudpanel-metrics --shell /usr/sbin/nologin cloudpanel-metrics
install -d -o cloudpanel-metrics -g cloudpanel-metrics -m 700 /var/lib/cloudpanel-metrics
install -o root -g root -m 755 ops/cloudpanel-metrics.py /usr/local/sbin/cloudpanel-metrics.py
install -o root -g root -m 755 ops/cloudpanel-metrics-launch /usr/local/sbin/cloudpanel-metrics
install -o root -g root -m 755 ops/cloudpanel-metrics-collect /usr/local/sbin/cloudpanel-metrics-collect
install -o root -g root -m 644 ops/systemd/cloudpanel-metrics.service /etc/systemd/system/cloudpanel-metrics.service
install -o root -g root -m 644 ops/systemd/cloudpanel-metrics-collect.service /etc/systemd/system/cloudpanel-metrics-collect.service
install -o root -g root -m 644 ops/systemd/cloudpanel-metrics-collect.timer /etc/systemd/system/cloudpanel-metrics-collect.timer
# 30-day graph history: 5-minute oneshot as controlapi (metrics_history.py).
install -o root -g root -m 644 ops/systemd/cloudpanel-metrics-history.service /etc/systemd/system/cloudpanel-metrics-history.service
install -o root -g root -m 644 ops/systemd/cloudpanel-metrics-history.timer /etc/systemd/system/cloudpanel-metrics-history.timer
# Daily mail blocklist (RBL) check: oneshot as controlapi (mail_rbl.py), DNS
# only via the local Unbound resolver used by rspamd (127.0.0.1:5335).
install -o root -g root -m 644 ops/systemd/cloudpanel-mail-rbl.service /etc/systemd/system/cloudpanel-mail-rbl.service
install -o root -g root -m 644 ops/systemd/cloudpanel-mail-rbl.timer /etc/systemd/system/cloudpanel-mail-rbl.timer
install -o root -g root -m 755 ops/cloudpanel-mailer.py /usr/local/sbin/cloudpanel-mailer
install -o root -g root -m 755 ops/cloudpanel-smtp-secret /usr/local/sbin/cloudpanel-smtp-secret
install -o root -g root -m 755 ops/cloudpanel-telegram-secret /usr/local/sbin/cloudpanel-telegram-secret
install -o root -g root -m 644 ops/systemd/cloudpanel-mailer.service /etc/systemd/system/cloudpanel-mailer.service
install -o root -g root -m 644 ops/systemd/cloudpanel-mailer.timer /etc/systemd/system/cloudpanel-mailer.timer
# Local mail stack artefacts: the helper, its templates and sudoers line are
# installed from this tree so a redeploy cannot leave /usr/local/sbin behind at
# an older build. TLS wrapper + reload hook and the ACME units live here too;
# the timer is inert until tls.sh --install provisions a certificate.
install -o root -g root -m 755 ops/mail-server/cloudpanel-mail-helper /usr/local/sbin/cloudpanel-mail-helper
# Mail extras: pinned installer (dry-run by default), DKIM TXT publisher
# (dry-run unless --confirm is passed for the exact domain) and the daily
# selector-expiry oneshot. The timer only retires selectors whose 30-day
# retirement window has elapsed; this deploy never switches a live selector.
install -o root -g root -m 755 ops/mail-server/extras-install.sh /usr/local/sbin/cloudpanel-mail-extras
install -o root -g root -m 755 ops/mail-server/rspamd-resolver.sh /usr/local/sbin/cloudpanel-mail-resolver
# Hosts that already run rspamd: give it the local resolver (DNSBLs refuse
# public resolvers) and re-render its config (resolver + Redis/Bayes).
if command -v rspamd >/dev/null && systemctl is-enabled --quiet rspamd 2>/dev/null; then
  /usr/local/sbin/cloudpanel-mail-resolver || echo 'warn: rspamd resolver setup failed' >&2
  # reconcile restarts rspamd only when a rendered file changed.
  /usr/local/sbin/cloudpanel-mail-helper reconcile </dev/null >/dev/null || echo 'warn: mail reconcile failed (rspamd config)' >&2
fi
install -o root -g root -m 755 ops/mail-server/dkim-rotate.sh /usr/local/sbin/cloudpanel-mail-dkim-rotate
install -o root -g root -m 644 ops/systemd/cloudpanel-mail-dkim-expire.service /etc/systemd/system/cloudpanel-mail-dkim-expire.service
install -o root -g root -m 644 ops/systemd/cloudpanel-mail-dkim-expire.timer /etc/systemd/system/cloudpanel-mail-dkim-expire.timer
install -o root -g root -m 755 ops/mail-server/tls.sh /usr/local/sbin/cloudpanel-mail-tls
install -o root -g root -m 755 ops/mail-server/tls-reload.sh /usr/local/sbin/cloudpanel-mail-tls-reload
install -o root -g root -m 755 ops/mail-server/tls-from-panel.sh /usr/local/sbin/cloudpanel-mail-tls-from-panel
install -o root -g root -m 644 ops/systemd/cloudpanel-mail-tls-sync.service ops/systemd/cloudpanel-mail-tls-sync.path /etc/systemd/system/
install -o root -g root -m 644 ops/systemd/cloudpanel-webmail-acme.service ops/systemd/cloudpanel-webmail-acme.timer /etc/systemd/system/
systemctl daemon-reload
# Webmail LE renewal: the unit is a no-op (ConditionPathExists) until webmail-apply
# issued a first certificate in public mode.
systemctl enable --now cloudpanel-webmail-acme.timer
# Site certificates issued over DNS-01; CloudPanel renews only the HTTP-01 ones.
install -o root -g root -m 644 ops/systemd/cloudpanel-domain-ssl-renew.service ops/systemd/cloudpanel-domain-ssl-renew.timer /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now cloudpanel-domain-ssl-renew.timer
# Mail fail2ban jails (incl. the webmail jail) once the public mail stack exists.
if command -v fail2ban-client >/dev/null && command -v postconf >/dev/null && command -v doveconf >/dev/null; then
  bash ops/mail-server/fail2ban-mail.sh || echo 'warn: fail2ban-mail failed' >&2
fi
# Mail TLS from the panel host certificate: only where an operator chose it
# (/etc/cloudpanel-mail/tls-source.conf holds MAIL_HOST=<panel host>).
if [[ -f /etc/cloudpanel-mail/tls-source.conf ]]; then
  systemctl enable --now cloudpanel-mail-tls-sync.path
  /usr/local/sbin/cloudpanel-mail-tls-from-panel || true
fi
install -d -o root -g root -m 755 /usr/local/share/cloudpanel-mail /usr/local/share/cloudpanel-mail/templates
install -o root -g root -m 644 ops/mail-server/templates/* /usr/local/share/cloudpanel-mail/templates/
# POP3 (110 STARTTLS / 995 TLS) next to IMAP: dovecot-pop3d pinned to the
# installed dovecot-core version (no core upgrade). The helper renders the
# pop3 protocol only when /usr/lib/dovecot/pop3 exists, so a failed install
# leaves IMAP untouched. Then render the new templates (POP3, Junk filing +
# 30-day autoexpunge, imapsieve spam learning) instead of waiting for the timer.
if dpkg-query -W -f='${Status}' dovecot-core 2>/dev/null | grep -q 'install ok installed'; then
  if [[ ! -x /usr/lib/dovecot/pop3 ]]; then
    dovecot_version=$(dpkg-query -W -f='${Version}' dovecot-core)
    DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends "dovecot-pop3d=$dovecot_version" >/dev/null || echo 'warn: dovecot-pop3d not installed (POP3 stays off)' >&2
  fi
  /usr/local/sbin/cloudpanel-mail-helper reconcile </dev/null >/dev/null || echo 'warn: mail reconcile failed (templates)' >&2
fi
install -o root -g root -m 755 ops/mail-server/dns.py /usr/local/share/cloudpanel-mail/dns.py
visudo -cf ops/mail-server/sudoers >/dev/null
install -o root -g root -m 440 ops/mail-server/sudoers /etc/sudoers.d/cloudpanel-mail
install -o root -g root -m 644 ops/systemd/cloudpanel-mail-acme.service /etc/systemd/system/cloudpanel-mail-acme.service
install -o root -g root -m 644 ops/systemd/cloudpanel-mail-acme.timer /etc/systemd/system/cloudpanel-mail-acme.timer
install -o root -g root -m 644 ops/systemd/cloudpanel-mail-names.service /etc/systemd/system/cloudpanel-mail-names.service
install -o root -g root -m 644 ops/systemd/cloudpanel-mail-names.timer /etc/systemd/system/cloudpanel-mail-names.timer
install -o root -g root -m 644 ops/tmpfiles/cloudpanel-metrics.conf /etc/tmpfiles.d/cloudpanel-metrics.conf
systemd-tmpfiles --create /etc/tmpfiles.d/cloudpanel-metrics.conf

# --- WAF (M1): ModSecurity + OWASP CRS -------------------------------------
# Config and helpers are installed before any vhost is patched. The build
# script is idempotent and refuses below 300 MiB available memory; it exits 0
# without recompiling when the stamp matches the running nginx version.
install -o root -g root -m 755 ops/cloudpanel-waf-nginx.py /usr/local/sbin/cloudpanel-waf-nginx
install -o root -g root -m 755 ops/harden-site-tls-keys.sh /usr/local/sbin/cloudpanel-harden-tls-keys
install -o root -g root -m 755 ops/waf/build-modsecurity.sh /usr/local/sbin/cloudpanel-waf-build
install -o root -g root -m 755 ops/waf/install-crs.sh /usr/local/sbin/cloudpanel-waf-install-crs
install -d -o root -g root -m 755 /etc/nginx/modsecurity /etc/nginx/modsecurity/site-mode
install -o root -g root -m 644 ops/waf/modsecurity-main.conf /etc/nginx/modsecurity/main.conf
# main.conf includes the soak tool's exception list; a fresh host has none yet
# and nginx -t would reject every vhost the WAF is wired into.
[[ -e /etc/nginx/modsecurity/docker-apps.conf ]] || install -o root -g root -m 644 /dev/null /etc/nginx/modsecurity/docker-apps.conf
[[ -e /etc/nginx/modsecurity/exceptions.conf ]] || install -o root -g root -m 644 /dev/null /etc/nginx/modsecurity/exceptions.conf
install -o root -g root -m 644 ops/waf/site-waf.conf /etc/nginx/modsecurity/site-waf.conf
install -o root -g root -m 644 ops/waf/global-before.conf /etc/nginx/modsecurity/global-before.conf
# Panel host may use PUT/PATCH/DELETE (CRS 911100); customer sites may not.
bash ops/waf/panel-methods.sh
install -o root -g root -m 644 ops/waf/cloudpanel-waf.logrotate /etc/logrotate.d/cloudpanel-waf
# chrony: step the clock whenever it is >1 s off, not only during the first
# three updates (Ubuntu default `makestep 1 3`). A VM resumed from suspend
# drifted 6164 s once; slewing that takes days while 2FA, TLS and backup
# schedules are wrong. Edited in place: conf.d is read *before* the stock line,
# so a drop-in would be overridden by it.
if [[ -f /etc/chrony/chrony.conf ]] && grep -qx 'makestep 1 3' /etc/chrony/chrony.conf; then
  sed -i 's/^makestep 1 3$/makestep 1 -1/' /etc/chrony/chrony.conf
  systemctl restart chrony >/dev/null 2>&1 || true
fi
# CloudPanel replaces /etc/update-motd.d; Ubuntu's motd-news timer then runs a
# missing script (203/EXEC) and shows up as a failed unit every day.
if [[ ! -e /etc/update-motd.d/50-motd-news ]] && systemctl is-enabled --quiet motd-news.timer 2>/dev/null; then
  systemctl disable --now motd-news.timer >/dev/null 2>&1 || true
  systemctl reset-failed motd-news.service >/dev/null 2>&1 || true
fi
# The distro nginx entry globs /var/log/nginx/*.log, which also matches the
# WAF audit log rotated above: logrotate then rejects the whole nginx file
# ("duplicate log entry") and access/error logs stop rotating. Narrow it to the
# two files nginx owns (idempotent; the conffile keeps the local edit).
if [[ -f /etc/logrotate.d/nginx ]] && grep -q '^/var/log/nginx/\*\.log {' /etc/logrotate.d/nginx; then
  sed -i 's#^/var/log/nginx/\*\.log {#/var/log/nginx/access.log /var/log/nginx/error.log {#' /etc/logrotate.d/nginx
fi
install -d -o root -g root -m 750 /var/lib/modsecurity /var/lib/modsecurity/tmp /var/lib/modsecurity/data /var/lib/modsecurity/audit /var/lib/cloudpanel-waf
if [[ ! -e /var/log/nginx/modsec-audit.log ]]; then
  install -o root -g www-data -m 640 /dev/null /var/log/nginx/modsec-audit.log
fi
/usr/local/sbin/cloudpanel-waf-build
/usr/local/sbin/cloudpanel-waf-install-crs
# Existing vhosts need the marker too. Per-site creation (site_helper) and the
# deploy --all pass are both idempotent; the gate below proves the whole tree.
if [[ -d /etc/nginx/sites-enabled ]] && compgen -G '/etc/nginx/sites-enabled/*.conf' >/dev/null; then
  /usr/local/sbin/cloudpanel-waf-nginx apply --all
fi
# Let's Encrypt ended OCSP in 2025: stapling only prints "ssl_stapling ignored"
# for every certificate on each reload. Off in CloudPanel's main nginx.conf;
# re-applied on every deploy in case a CloudPanel update brings it back.
if grep -Eq '^[[:space:]]*ssl_stapling(_verify)?[[:space:]]+on;' /etc/nginx/nginx.conf; then
  cp -a /etc/nginx/nginx.conf /etc/nginx/nginx.conf.pre-stapling
  sed -Ei 's/^([[:space:]]*)ssl_stapling(_verify)?[[:space:]]+on;/\1ssl_stapling\2 off;/' /etc/nginx/nginx.conf
  if ! /usr/sbin/nginx -t -q; then
    cp -a /etc/nginx/nginx.conf.pre-stapling /etc/nginx/nginx.conf
  fi
fi
# Cloudflare real IP: behind a proxied record nginx would otherwise log, rate
# limit and IP-block Cloudflare's address instead of the visitor's.
install -o root -g root -m 755 ops/cloudpanel-cloudflare-ips /usr/local/sbin/cloudpanel-cloudflare-ips
install -d -o root -g root -m 755 /usr/local/share/cloudpanel
install -o root -g root -m 644 ops/security/cloudflare-ips.txt /usr/local/share/cloudpanel/cloudflare-ips.txt
install -o root -g root -m 644 ops/systemd/cloudpanel-cloudflare-ips.service /etc/systemd/system/cloudpanel-cloudflare-ips.service
install -o root -g root -m 644 ops/systemd/cloudpanel-cloudflare-ips.timer /etc/systemd/system/cloudpanel-cloudflare-ips.timer
/usr/local/sbin/cloudpanel-cloudflare-ips update
if [[ -f /etc/nginx/cloudflare-realip.conf ]] && ! grep -q 'include /etc/nginx/cloudflare-realip.conf;' /etc/nginx/nginx.conf; then
  cp -a /etc/nginx/nginx.conf /etc/nginx/nginx.conf.pre-cfrealip
  sed -i 's|^\([[:space:]]*\)real_ip_recursive on;|&\n\1include /etc/nginx/cloudflare-realip.conf;|' /etc/nginx/nginx.conf
  if ! /usr/sbin/nginx -t -q; then
    cp -a /etc/nginx/nginx.conf.pre-cfrealip /etc/nginx/nginx.conf
  fi
fi
install -o root -g root -m 755 ops/cloudpanel-host-hardening /usr/local/sbin/cloudpanel-host-hardening
install -o root -g root -m 644 ops/systemd/cloudpanel-host-hardening.service /etc/systemd/system/cloudpanel-host-hardening.service
install -o root -g root -m 644 ops/systemd/cloudpanel-host-hardening.timer /etc/systemd/system/cloudpanel-host-hardening.timer
systemctl daemon-reload
systemctl enable --now cloudpanel-cloudflare-ips.timer
# clpctlWrapper sudo line, clp sudo log, CloudPanel file-manager pool user,
# nginx real-ip trust: CloudPanel updates can undo these, the timer re-applies.
/usr/local/sbin/cloudpanel-host-hardening apply || echo 'host hardening reported a failure (see panel alert)' >&2
systemctl enable --now cloudpanel-host-hardening.timer
# multipathd only serves SAN multipath disks; on a VPS without any it holds
# ~27 MB of RAM for nothing.
if systemctl cat multipathd.service >/dev/null 2>&1 && ! lsblk -nro TYPE 2>/dev/null | grep -q '^mpath'; then
  systemctl disable --now multipathd.socket multipathd.service >/dev/null 2>&1 || true
fi
/usr/sbin/nginx -t
# main.conf was just re-installed from the reviewed tree. `apply --all` only
# reloads when a vhost changes, so an unchanged vhost set would leave the old
# rules file (and its engine mode) live in the running master. Reload here so
# the deployed main.conf takes effect on every deploy.
systemctl reload nginx
# Capacity tuning (load test 2026-11-20): the default soft fd limit of 1024 is
# too low for nginx proxy pairs and API sockets, and conntrack was exhausted by
# stale NAT entries. Both are installed persistently and verified by the gate.
install -d -o root -g root -m 755 /etc/systemd/system/cloudpanel-control.service.d /etc/systemd/system/nginx.service.d
install -o root -g root -m 644 ops/systemd/cloudpanel-control.service.d/limits.conf /etc/systemd/system/cloudpanel-control.service.d/limits.conf
install -o root -g root -m 644 ops/systemd/nginx.service.d/limits.conf /etc/systemd/system/nginx.service.d/limits.conf
bash "$SOURCE_ROOT/ops/install-sysctl-tuning.sh"
bash "$SOURCE_ROOT/ops/install-host-hardening.sh" journal
# Panel nginx (repo-managed since 2026-11-20): loopback-only vhost with
# rate-limit status 429 and no X-Forwarded-For trust. The panel is reached
# through an SSH tunnel, so a client-supplied forwarding header must never
# rewrite $remote_addr for limit_req or the access log. Keep a last-known-good
# copy for rollback if `nginx -t` rejects the reviewed file.
install -d -o clp -g clp -m 755 /home/clp/services/nginx/sites-enabled
panel_nginx_dir=/home/clp/services/nginx
panel_backup_dir=/var/backups/cloudpanel-panel-nginx
install -d -o root -g root -m 700 "$panel_backup_dir"
install -m 660 -o clp -g clp "$panel_nginx_dir/nginx.conf" "$panel_backup_dir/nginx.conf.previous" 2>/dev/null || true
install -m 660 -o clp -g clp "$panel_nginx_dir/sites-enabled/cloudpanel.conf" "$panel_backup_dir/cloudpanel.conf.previous" 2>/dev/null || true
install -o clp -g clp -m 660 ops/security/panel-nginx.conf "$panel_nginx_dir/nginx.conf"
install -o clp -g clp -m 660 ops/security/panel-nginx-cloudpanel.conf "$panel_nginx_dir/sites-enabled/cloudpanel.conf"
if ! /usr/sbin/nginx -t -q -c "$panel_nginx_dir/nginx.conf"; then
  echo "Deploy aborted: panel nginx rejected the reviewed config; restoring previous files" >&2
  [[ -f $panel_backup_dir/nginx.conf.previous ]] && install -m 660 -o clp -g clp "$panel_backup_dir/nginx.conf.previous" "$panel_nginx_dir/nginx.conf"
  [[ -f $panel_backup_dir/cloudpanel.conf.previous ]] && install -m 660 -o clp -g clp "$panel_backup_dir/cloudpanel.conf.previous" "$panel_nginx_dir/sites-enabled/cloudpanel.conf"
  exit 1
fi
# The CloudPanel UI is off by default (cloudpanel-clp-ui, H-01): the reviewed
# config is still validated above, but only a running instance is reloaded.
if systemctl is-active --quiet clp-nginx.service; then
  systemctl reload clp-nginx.service
fi
# Every module is on disk by now; prove the copies match before restarting.
verify_installed_files
visudo -cf services/control-api/sudoers
install -o root -g root -m 440 services/control-api/sudoers /etc/sudoers.d/cloudpanel-control
install -o root -g root -m 644 services/control-api/cloudpanel-control.service /etc/systemd/system/cloudpanel-control.service
# Backup unit/timer: nightly 03:40 UTC with jitter, catch-up after downtime.
install -o root -g root -m 644 ops/systemd/cloudpanel-backup.service /etc/systemd/system/cloudpanel-backup.service
install -o root -g root -m 644 'ops/systemd/cloudpanel-alert@.service' '/etc/systemd/system/cloudpanel-alert@.service'
install -o root -g root -m 644 ops/systemd/cloudpanel-backup.timer /etc/systemd/system/cloudpanel-backup.timer
install -o root -g root -m 644 ops/systemd/cloudpanel-backup-verify.service /etc/systemd/system/cloudpanel-backup-verify.service
install -o root -g root -m 644 ops/systemd/cloudpanel-backup-verify.timer /etc/systemd/system/cloudpanel-backup-verify.timer
install -o root -g root -m 644 ops/systemd/cloudpanel-backup-verify-queue.service /etc/systemd/system/cloudpanel-backup-verify-queue.service
install -o root -g root -m 644 ops/systemd/cloudpanel-backup-verify-queue.timer /etc/systemd/system/cloudpanel-backup-verify-queue.timer
systemctl daemon-reload

# Maintenance page of the panel address; also takes the old wake gate out of
# vhosts that still carry it. Rolled back if nginx refuses the result.
if [[ -d /etc/nginx/sites-enabled ]] && compgen -G '/etc/nginx/sites-enabled/*.conf' >/dev/null; then
  /usr/local/sbin/cloudpanel-panel-nginx apply
  # Suspended subscriptions/domains answer 503 (map + global_settings block);
  # re-applied every deploy because CloudPanel may rewrite global_settings.
  /usr/local/sbin/cloudpanel-suspend-nginx apply
fi
# Container sites are gone (2027-01-01): their gate, helpers and units go after
# the vhosts stopped using them.
for old_unit in cloudpanel-wake-hosts.path cloudpanel-wake-hosts.service cloudpanel-wake.socket cloudpanel-wake.service; do
  [[ -e /etc/systemd/system/$old_unit ]] || continue
  systemctl disable --now "$old_unit" >/dev/null 2>&1 || true
  rm -f "/etc/systemd/system/$old_unit"
done
rm -f /etc/nginx/katman-pages/waking.conf /usr/local/sbin/cloudpanel-{wake,wake-helper,wake-hosts-publish,sleep-nginx,docker} /etc/sudoers.d/cloudpanel-wake /etc/tmpfiles.d/cloudpanel-wake.conf
rm -f /opt/cloudpanel-control/api/{sleep_api,docker_api}.py /opt/cloudpanel-control/api/static/views/docker.js
rm -rf --one-file-system /etc/nginx/katman-sleep /run/cloudpanel-wake /run/cloudpanel-wake-incoming /run/cloudpanel-docker
rmdir /etc/cloudpanel-sites 2>/dev/null || true   # held container credentials; only when empty
if id cloudpanel-wake >/dev/null 2>&1; then userdel cloudpanel-wake || echo 'warning: user cloudpanel-wake not removed' >&2; fi
systemctl daemon-reload
# Scheduled tasks: rebuild /etc/cron.d/katman-cron from the database.
/usr/local/sbin/cloudpanel-cron sync >/dev/null || echo "warning: cloudpanel-cron sync failed" >&2
systemctl enable --now cloudpanel-mailstats.timer >/dev/null 2>&1 || echo "warning: mailstats timer not enabled" >&2
# Site preview screenshots need the Chromium snap (installed once by hand:
# `snap install chromium`); without it the preview card stays text-only.
if [[ -x /snap/bin/chromium ]]; then
  /usr/local/sbin/cloudpanel-shot setup >/dev/null || echo "warning: cloudpanel-shot setup failed" >&2
  systemctl daemon-reload
  systemctl enable --now cloudpanel-shot.timer >/dev/null 2>&1 || true
fi
# PHP versions below 8.0 stay stopped until a site uses one (or an admin runs
# `cloudpanel-php-versions enable <v>`); the hourly timer re-checks usage.
systemctl daemon-reload
/usr/local/sbin/cloudpanel-php-versions reconcile >/dev/null || echo "warning: php version parking failed" >&2
systemctl enable --now cloudpanel-php-versions.timer >/dev/null 2>&1 || echo "warning: php versions timer not enabled" >&2
/usr/local/sbin/cloudpanel-harden-tls-keys
/usr/sbin/nginx -t
# Only the old wake gate needed this membership; it also opened the WAF and webmail logs.
if id -nG controlapi | grep -qw www-data; then gpasswd -d controlapi www-data >/dev/null; fi
systemctl enable --now cloudpanel-control.service
systemctl restart cloudpanel-control.service
# The schedule (Çizelge) lives in backup.json; the helper writes the timer's
# OnCalendar drop-in from it and reloads systemd.
/usr/local/sbin/cloudpanel-backup schedule-apply </dev/null >/dev/null || {
  echo 'cloudpanel-backup schedule-apply failed; inspect /etc/cloudpanel-control/backup.json' >&2
  exit 1
}
systemctl enable --now cloudpanel-backup.timer
systemctl enable --now cloudpanel-backup-verify-queue.timer
systemctl enable --now cloudpanel-backup-verify.timer
systemctl enable --now cloudpanel-metrics-collect.timer
systemctl enable --now cloudpanel-metrics-history.timer
systemctl enable --now cloudpanel-mail-rbl.timer >/dev/null 2>&1 || echo "warning: mail rbl timer not enabled" >&2
systemctl enable --now cloudpanel-metrics.service
# enable --now does not restart a running exporter: load the code just installed.
systemctl restart cloudpanel-metrics.service
systemctl enable --now cloudpanel-mailer.timer
systemctl daemon-reload
# LimitNOFILE changes only take effect on a new process; this is a graceful
# master restart, and `nginx -t` already passed above.
systemctl try-restart nginx.service
systemctl enable --now cloudpanel-mail-acme.timer
systemctl enable --now cloudpanel-mail-names.timer
systemctl enable --now cloudpanel-mail-dkim-expire.timer
# Reconcile timer: inert until a site opts in; installs drift repair for the
# managed CNAMEs. It never creates a record for a site without a row.
systemctl enable --now cloudpanel-site-dns-reconcile.timer
# Log statistics aggregator: bounded 5-minute oneshot; enabling it is inert
# until a domain has an access log, and retention is enforced by the job.
systemctl enable --now cloudpanel-logstats.timer
# Site-user egress policy: validate the rendered ruleset before enabling it so a
# bad config never leaves a half-applied table (sync runs nft -c first).
/usr/local/sbin/cloudpanel-egress sync --dry-run >/dev/null
systemctl enable cloudpanel-egress.service
systemctl restart cloudpanel-egress.service
systemctl enable --now cloudpanel-egress.path
systemctl enable --now cloudpanel-security-scan.timer
# Outgoing mail limit: only when rspamd (the milter in the mail stack) exists.
if [[ -x /usr/bin/rspamadm ]]; then
  /usr/local/sbin/cloudpanel-mail-limit apply >/dev/null
  systemctl enable --now cloudpanel-mail-limit.timer
fi
# Project quota: install tools, initramfs hook and boot unit; activate when the
# FS already has the feature. Never reboots; a server that still needs the one
# reboot keeps the soft behaviour and says so here.
prjquota_state=$(bash ops/quota/enable-prjquota.sh 2>&1 | tail -1) || prjquota_state='PRJQUOTA_STATE=error'
echo "disk quota: $prjquota_state"
dbadmin_state=$(/usr/local/sbin/cloudpanel-dbadmin apply 2>&1 | tr -d '\n' | head -c 400) || true
echo "db web ui: $dbadmin_state"
systemctl daemon-reload
systemctl enable --now cloudpanel-web-rules.timer >/dev/null 2>&1 || true
web_rules_state=$(/usr/local/sbin/cloudpanel-web-rules reconcile 2>&1 | head -c 300) || true
echo "web rules: $web_rules_state"
systemctl enable --now cloudpanel-sftp-sync.timer >/dev/null 2>&1 || true
sftp_state=$(/usr/local/sbin/cloudpanel-sftp sync 2>&1 | head -c 300) || true
echo "sftp: $sftp_state"
systemctl enable --now cloudpanel-tasks-sync.timer cloudpanel-login-watch.timer cloudpanel-blocks.timer cloudpanel-guard.timer cloudpanel-outbound.timer cloudpanel-disk-usage.timer >/dev/null 2>&1 || true
tasks_state=$(/usr/local/sbin/cloudpanel-tasks sync 2>&1 | head -c 300) || true
echo "site tasks: $tasks_state"
# Node.js sites: shared NVM, at least one version, PM2; then units and vhosts.
node_state=$(/usr/local/sbin/cloudpanel-node ensure 2>&1 | tail -n 1 | head -c 300) || true
systemctl enable --now cloudpanel-node-sync.timer >/dev/null 2>&1 || true
node_state="$node_state $(/usr/local/sbin/cloudpanel-node sync 2>&1 | head -c 300)" || true
echo "node.js: $node_state"
systemctl enable cloudpanel-apps-firewall.service >/dev/null 2>&1 || true
systemctl enable cloudpanel-apps-mounts.service >/dev/null 2>&1 || true
systemctl enable --now cloudpanel-apps.timer
apps_state=$(/usr/local/sbin/cloudpanel-apps reconcile 2>&1 | head -c 300) || true
echo "docker apps: $apps_state"
# Artifact GC: hourly bounded sweep of unreferenced sealed artifacts. It runs
# as controlapi (spool owner) and needs no root.
systemctl enable --now cloudpanel-artifact-gc.timer
# PHP M1 envelope: shared-master include list, pinned Composer, reconcile timer
# and MariaDB tuning. Runs after migration 014 so the DB row exists.
bash "$SOURCE_ROOT/ops/php-hardening-install.sh"
systemctl daemon-reload
# Smoke gate: the exporter must serve host metrics even if a DB-backed source
# is still warming up. A silent monitoring failure must fail the deploy.
# The exporter can need >5 s after a restart on a busy 2 GB host (seen
# 2026-11-23) and >20 s when the same deploy restarts many units (seen
# 2026-12-15), so wait up to 45 s before failing the deploy.
# The answer is read whole before it is searched: under pipefail "curl | grep -q"
# fails when grep closes the pipe first (seen 2026-12-26 with a healthy exporter).
metrics_ok=false
for attempt in $(seq 1 45); do
  metrics_text=$(curl -fsS --max-time 3 http://127.0.0.1:18081/metrics 2>/dev/null || true)
  if [[ $'\n'$metrics_text == *$'\nhost_cpu_percent'* ]]; then
    metrics_ok=true
    break
  fi
  sleep 1
done
$metrics_ok || {
  echo 'cloudpanel-metrics did not serve host_cpu_percent; inspect systemctl status cloudpanel-metrics.service' >&2
  exit 1
}
curl -fsS --max-time 3 http://127.0.0.1:18081/summary >/dev/null || {
  echo 'cloudpanel-metrics /summary failed' >&2
  exit 1
}
systemctl is-active --quiet cloudpanel-metrics.service || {
  echo 'cloudpanel-metrics.service is not active' >&2
  exit 1
}
# A timer that lost its next run stays "elapsed" across daemon-reload; only a
# restart gives it one again.
mapfile -t stalled < <(systemctl list-units --type=timer --state=elapsed --plain --no-legend 'cloudpanel-*' 'katman-*' | awk '{print $1}')
for name in "${stalled[@]}"; do systemctl restart "$name" || echo "warn: $name not restarted" >&2; done
# The next panel update comes back to this tree if it fails (ops/panel_update.py).
python3 -I /usr/local/lib/cloudpanel/panel_update.py save-tree "$SOURCE_ROOT"
systemctl enable --now cloudpanel-panel-check.timer >/dev/null 2>&1 || echo "warning: panel check timer not enabled" >&2
# Rollback points: each deploy copies /opt/cloudpanel-control (~70 MB) and
# dumps the control database. Only after a deploy passed every gate above,
# keep the newest DEPLOY_KEEP_ROLLBACKS copies (default 5) and 4x as many
# database dumps (small); 72 copies had filled 5 GB on cp1 (2026-11-26).
keep=${DEPLOY_KEEP_ROLLBACKS:-5}
if [[ $keep =~ ^[0-9]+$ && $keep -ge 1 ]]; then
  mapfile -t old_dirs < <(find /opt -maxdepth 1 -type d -name 'cloudpanel-control.pre-provisioning-*' -printf '%f\n' | sort -r | tail -n +$((keep + 1)))
  for name in "${old_dirs[@]}"; do rm -rf --one-file-system "/opt/$name"; done
  mapfile -t old_dumps < <(find /var/lib/postgresql/control-migration -maxdepth 1 -type f -name 'pre-provisioning-*.dump' -printf '%f\n' 2>/dev/null | sort -r | tail -n +$((keep * 4 + 1)))
  for name in "${old_dumps[@]}"; do rm -f "/var/lib/postgresql/control-migration/$name"; done
  echo "Rollback points kept: $keep copies; pruned ${#old_dirs[@]} copies, ${#old_dumps[@]} dumps"
fi
