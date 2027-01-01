"""Deploy contract for the Logs, Statistics and WordPress tabs.

Pins router wiring, the browser asset allow-list, the shell's registry-driven
tab bar and every privileged artefact the deploy manifest must install. These
are literal checks on reviewed files, not behaviour tests.
"""
from pathlib import Path

ROOT = Path(__file__).parents[1]
API = ROOT / 'services' / 'control-api'
DEPLOY = (ROOT / 'ops' / 'deploy-control-api.sh').read_text()
SUDOERS = (API / 'sudoers').read_text()
APP = (API / 'app.py').read_text()
BROWSER = (API / 'browser.py').read_text()
INDEX = (API / 'static' / 'index.html').read_text()
SHELL = (API / 'static' / 'app.js').read_text()
JOB = (ROOT / 'ops' / 'cloudpanel-logstats-job').read_text()
DBH = (API / 'db_helper.py').read_text()

MODULES = ('logs_api.py', 'stats_api.py', 'wordpress_api.py')
VIEWS = ('logs.js', 'stats.js', 'wordpress.js')


def test_routers_are_wired_and_preserve_existing_tabs():
    for module in MODULES:
        assert f'from {module[:-3]} import ' in APP, module
    for installer in ('install_logs(', 'install_stats(', 'install_wordpress('):
        assert installer in APP, installer
    for existing in ('install_dns(', 'install_domain_ssl(', 'install_mail_domains(',
                     'install_files(', 'install_subscriptions('):
        assert existing in APP, existing


def test_manifest_installs_modules_views_helpers_and_units():
    for module in MODULES:
        assert f'services/control-api/{module}|/opt/cloudpanel-control/api/{module}' in DEPLOY
    for view in VIEWS:
        assert f'services/control-api/static/views/{view}|/opt/cloudpanel-control/api/static/views/{view}' in DEPLOY
    for helper in ('cloudpanel-logreader', 'cloudpanel-logstats-job', 'cloudpanel-wp'):
        assert f'ops/{helper}|/usr/local/sbin/{helper}' in DEPLOY, helper
        assert f'/usr/local/sbin/{helper}' in DEPLOY, helper
    assert 'ops/wp/wp-cli.pin.json|/usr/local/share/cloudpanel-wp/wp-cli.pin.json' in DEPLOY
    assert 'ops/wp/install-wpcli.sh|/usr/local/sbin/cloudpanel-install-wpcli' in DEPLOY
    assert 'ops/systemd/cloudpanel-logstats.service|/etc/systemd/system/cloudpanel-logstats.service' in DEPLOY
    assert 'ops/systemd/cloudpanel-logstats.timer|/etc/systemd/system/cloudpanel-logstats.timer' in DEPLOY
    assert 'systemctl enable --now cloudpanel-logstats.timer' in DEPLOY
    assert '/var/lib/cloudpanel-control/log-spool' in DEPLOY
    assert 'services/control-api/migrations/*.sql' in DEPLOY


def test_manifest_grants_the_new_tables():
    for table in ('domain_stats_hourly', 'domain_stats_state',
                  'site_wordpress', 'wp_scan_results', 'wp_operations'):
        assert table in DEPLOY, table
    assert 'wp_scan_results_id_seq' in DEPLOY


def test_sudoers_verbs_are_exact():
    for verb in ('sources', 'read', 'tail', 'download', 'paths'):
        assert f'/usr/local/sbin/cloudpanel-logreader ^{verb}$' in SUDOERS
    assert '/usr/local/sbin/cloudpanel-logstats-job ^--domain [0-9a-f-]{36}' in SUDOERS
    assert '/usr/local/sbin/cloudpanel-wp ^(detect|status|password|update|scan|backup|restore|clone-staging|health)$' in SUDOERS


def test_browser_serves_only_reviewed_views():
    assert "@app.get('/ui/views/{name}'" in BROWSER
    for view in VIEWS:
        assert f"'{view}'" in BROWSER, view
    assert "ASSETS / 'views' / name" in BROWSER


def test_index_loads_views_after_the_shell():
    app_at = INDEX.index('/ui/app.js')
    for view in VIEWS:
        assert f'/ui/views/{view}' in INDEX, view
        assert INDEX.index(f'/ui/views/{view}') > app_at, view


def test_stats_job_uses_a_dedicated_least_privilege_role():
    # A generated-password, non-superuser role; the DSN is 0600 root-only and
    # the peer role root is explicitly stripped of stats/domain access.
    assert "rolname='cloudpanel_logstats'" in DEPLOY
    assert 'NOSUPERUSER NOCREATEDB NOCREATEROLE' in DEPLOY
    assert 'GRANT SELECT ON logstats_domains TO cloudpanel_logstats' in DEPLOY
    assert ('ON domain_stats_hourly, domain_stats_state, domain_visitors TO cloudpanel_logstats'
            in DEPLOY)
    assert 'REVOKE ALL ON domain_stats_hourly, domain_stats_state FROM root' in DEPLOY
    assert "grep -q 'user=root' /etc/cloudpanel-control/logstats.dsn" in DEPLOY
    assert 'chmod 600 /etc/cloudpanel-control/logstats.dsn' in DEPLOY
    assert 'user=cloudpanel_logstats password=%s host=/var/run/postgresql' in DEPLOY
    assert 'PGHBA_LOGSTATS=' in DEPLOY
    assert '/etc/cloudpanel-control/logstats.dsn' in JOB


def test_php_staging_can_reserve_its_database_before_provisioning():
    # WordPress staging inserts the site as `provisioning`, then creates the DB
    # and only then runs the root provisioner. Containers still need `ready`.
    assert "AND (s.kind='php' OR s.state='ready')" in DBH


def test_domain_tab_bar_is_registry_driven():
    assert 'UI_TABS_DOMAIN_BASE' in SHELL
    assert 'function uiDomainTabs()' in SHELL
    # Tabs are now opened from the domain Pano tool grid (no tab bar);
    # titles still come from the registry-driven uiDomainTabs().
    assert 'uiDomainTabs().find(' in SHELL
    assert 'UI_TABS_DOMAIN=[' not in SHELL
