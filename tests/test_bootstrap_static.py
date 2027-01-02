"""Static guarantees for the fresh-host bootstrap script."""
from __future__ import annotations

import re
import subprocess
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / 'ops' / 'bootstrap-server.sh'
TEXT = SCRIPT.read_text()


def test_syntax_and_strict_mode():
    assert subprocess.run(['bash', '-n', str(SCRIPT)], capture_output=True).returncode == 0
    assert 'set -euo pipefail' in TEXT and 'set +H' in TEXT


def test_phases_run_in_dependency_order():
    order = ['packages', 'postgres', 'mariadb', 'trim', 'deploy', 'panel', 'dns',
             'localdns', 'mail', 'fail2ban', 'hardening', 'admin', 'finish']
    calls = re.findall(r'^want (\w+) && phase_\1$', TEXT, re.M)
    assert calls == order


def test_secrets_are_never_echoed():
    # master credentials are parsed from a pipe straight into a 0600 file
    assert 'O_EXCL | os.O_NOFOLLOW, 0o600' in TEXT
    assert not re.search(r'echo[^\n]*\$pw', TEXT)
    assert 'unset pw' in TEXT


def test_public_panel_is_hardened():
    for needle in ('CONTROL_COOKIE_SECURE=1', '--proxy-headers --forwarded-allow-ips 127.0.0.1',
                   'location ^~ /internal/ { return 404; }', 'lets-encrypt:install:certificate',
                   'passwd -l "$PANEL_PROXY_USER"', 'resolves to'):
        assert needle in TEXT, needle


def test_fail2ban_protects_sshd():
    assert '[sshd]' in TEXT and 'maxretry = 5' in TEXT and 'banaction = ufw' in TEXT


def test_mail_phase_installs_only_once_and_never_flips_mode():
    # Production mail was installed by seven hand steps (2026-11-23); the
    # phase codifies the safe ones. Re-running install.sh --mode dev on a
    # public host could close it, so an existing managed main.cf skips it.
    assert 'want mail && phase_mail' in TEXT
    assert "head -1 /etc/postfix/main.cf | grep -q 'cloudpanel-mail-helper'" in TEXT
    assert 'install.sh --install --mode dev --hostname "$mail_host" --no-relay' in TEXT
    assert 'local mail_host=${PANEL_DOMAIN:-$(hostname -f)}' in TEXT
    assert 'MAIL_HOST=%s' in TEXT and 'extras-install.sh --confirm' in TEXT
    mail = TEXT.split('phase_mail() {', 1)[1].split('\n}\n', 1)[0]
    # No public panel name: no TLS source / sync unit (it failed on "panel").
    assert mail.index('if [[ -n $PANEL_DOMAIN ]]; then') < mail.index('tls-source.conf')
    assert '[[ $mail_host == *.* ]] || mail_host=$mail_host.test' in mail
    assert TEXT.index('want panel && phase_panel') < TEXT.index('want mail && phase_mail')
    assert 'cutover.sh --apply' not in TEXT.split('phase_mail() {', 1)[1].split('\n}\n', 1)[0]


def test_chromium_snap_is_optional():
    assert "env -u SUDO_USER -u SUDO_UID -u SUDO_GID -u SUDO_COMMAND HOME=/root snap install chromium" in TEXT


def test_offsite_setup_never_echoes_the_secret():
    root = Path(__file__).resolve().parents[1]
    text = (root / 'ops' / 'offsite-setup.sh').read_text()
    assert "read -r -s -p 'Secret Access Key" in text
    assert 'umask 077' in text and 'chmod 600 "$tmp"' in text
    assert 'backup.json' not in text.split('set -euo pipefail', 1)[1].replace('does not touch backup.json', '')
    # The only place the secret is written is the 0600 config block.
    leaks = [line for line in text.splitlines()
             if re.search(r'echo\s+"[^"]*\$secret', line) and 'secret_access_key' not in line]
    assert leaks == []
    assert 'ops/offsite-setup.sh /usr/local/sbin/cloudpanel-offsite-setup' in (root / 'ops' / 'deploy-control-api.sh').read_text()


def test_finish_closes_cloudpanel_installer_port():
    finish = TEXT.split('phase_finish() {', 1)[1].split('\n}\n', 1)[0]
    assert "ufw delete allow 8433:8443/tcp" in finish
    assert finish.index('ufw delete allow 8433:8443/tcp') < finish.index('cloudpanel-clp-ui off')


INSTALL = SCRIPT.parent / 'install-server.sh'
PROVISION = SCRIPT.parents[1] / 'scripts' / 'provision-server.sh'


def test_one_shot_installer_pins_cloudpanel_and_creates_admins_without_printing():
    text = INSTALL.read_text()
    assert subprocess.run(['bash', '-n', str(INSTALL)], capture_output=True).returncode == 0
    assert 'CLP_INSTALLER_SHA256=8146dbe0a488e7088b04071b0c34d59aa0ab1fe9dcec382d395fd155c9e6c476' in text
    assert 'sha256sum -c -' in text and 'DB_ENGINE=$CLP_DB_ENGINE bash install.sh' in text
    assert 'clpctl user:add' in text and '--role=admin' in text
    # clpctl output (it can carry the MariaDB root password) never reaches the log.
    assert '</dev/null >/dev/null 2>&1' in text
    assert "db:show:master-credentials </dev/null 2>/dev/null | grep -q" in text
    assert not re.search(r'echo[^\n]*\$clp_pass', text)
    assert 'umask 077' in text and 'chmod 600 "$CREDENTIALS"' in text
    assert 'skip+=(panel)' in text and 'skip+=(localdns)' in text and 'skip+=(dns)' in text


def test_bootstrap_skip_and_generated_admin():
    assert '[[ " $SKIP_PHASES " != *" $1 "* ]]' in TEXT
    admin = TEXT.split('phase_admin() {', 1)[1].split('\n}\n', 1)[0]
    assert 'cloudpanel-bootstrap-admin --generate' in admin
    assert "KATMAN_ADMIN_JSON=$out python3 -" in admin and "os.O_NOFOLLOW, 0o600" in admin
    assert 'echo "$out"' not in admin and 'print(data' not in admin


def test_provision_script_validates_variables():
    text = PROVISION.read_text()
    assert subprocess.run(['bash', '-n', str(PROVISION)], capture_output=True).returncode == 0
    assert '(PANEL_DOMAIN|DNS_NS1|DNS_NS2|CLP_DB_ENGINE)=[A-Za-z0-9._-]*$' in text
    assert "sudo tmux send-keys -t claude:install" in text



def test_mail_role_can_read_domain_status_on_fresh_installs():
    # Migration 045 granted it only if the role existed; on a fresh host the
    # mail role is created later, so deploy and install.sh grant it too.
    deploy = (SCRIPT.parent / 'deploy-control-api.sh').read_text()
    install = (SCRIPT.parent / 'mail-server' / 'install.sh').read_text()
    assert 'GRANT SELECT (hostname, status) ON domains TO "cloudpanel-mail"' in deploy
    assert "GRANT SELECT (hostname, status) ON domains TO \"cloudpanel-mail\"" in install


def test_smoke_test_exists_and_cleans_up():
    smoke = (SCRIPT.parent / 'smoke-test.py').read_text()
    assert subprocess.run(['python3', '-m', 'py_compile', str(SCRIPT.parent / 'smoke-test.py')],
                          capture_output=True).returncode == 0
    assert 'def cleanup(self)' in smoke and 'finally:' in smoke
    assert "print(" not in smoke.split('def login(self)', 1)[1].split('def customer', 1)[0]
    # The 2FA step only prints its prompts, never the code or the token.
    prompts = [line for line in smoke.split('def second_step(self)', 1)[1].split('def login', 1)[0].splitlines()
               if 'print(' in line]
    assert len(prompts) == 2 and not any(re.search(r'\b(code|token)\b', line) for line in prompts)


def test_installer_retries_downloads_and_stops_after_a_failed_one(tmp_path):
    """A MariaDB mirror that did not answer left CloudPanel without a database (2027-01-02)."""
    shim = INSTALL.read_text().split("<<'APT'\n", 1)[1].split('\nAPT\n', 1)[0]
    real, log = tmp_path / 'real', tmp_path / 'log'
    real.write_text('#!/bin/bash\necho "$*" >> %s\n[[ $* != *broken* ]] || exit 100\n'
                    '[[ $* != *slow* || $(grep -c slow %s) -ge 3 ]]\n' % (log, log))
    (tmp_path / 'bin').mkdir()
    apt = tmp_path / 'bin' / 'apt'
    apt.write_text(shim.replace('/usr/bin/apt', str(real)).replace('sleep 5', ':') + '\n')
    real.chmod(0o755)
    apt.chmod(0o755)

    def run(*args):
        return subprocess.run([str(apt), *args], capture_output=True).returncode
    assert run('-y', 'install', 'slow') == 0 and log.read_text().count('slow') == 3
    assert run('-y', 'install', 'broken') == 1 and log.read_text().count('broken') == 5
    assert run('install', '-y', 'cloudpanel') == 1 and 'cloudpanel' not in log.read_text()
    assert run('clean') == 0


def test_installer_refuses_a_half_installed_cloudpanel():
    text = INSTALL.read_text()
    assert text.index('CloudPanel adımında yarım kalmış') < text.index("step 'Sistem güncellemesi'")


def test_install_survives_battery_and_an_early_mail_timer():
    ops = SCRIPT.parent
    assert 'Unattended-Upgrade::OnlyOnACPower "false";' in (ops / 'install-host-hardening.sh').read_text()
    flow = (ops / 'mail-server' / 'install.sh').read_text().split('install_flow() {', 1)[1]
    assert flow.index('apply_initial_config') < flow.index('systemctl start cloudpanel-mail-names.service')
