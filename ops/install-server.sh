#!/usr/bin/env bash
# One-shot installer: fresh Ubuntu 24.04 -> CloudPanel CE + katman panel.
#
#   sudo bash /root/cloudpanel-src/ops/install-server.sh
#   (or from the Mac: scripts/provision-server.sh user@host [VAR=value ...])
#
# Optional environment:
#   PANEL_DOMAIN=cp1.example.com   public panel + Let's Encrypt (DNS-only A record
#                                  to this host must already exist); without it the
#                                  panel stays on 127.0.0.1:18080 (SSH tunnel)
#   DNS_NS1/DNS_NS2=ns1/ns2 hosts  public authoritative DNS; without them a
#                                  loopback-only DNS (127.0.0.1:1053) is installed
#   CLP_DB_ENGINE=MARIADB_11.4     CloudPanel database engine (production: 11.4)
#
# No manual account steps: the CloudPanel admin and the panel superadmin get
# random passwords written to /root/katman-giris-bilgileri.txt (root 0600).
# Nothing secret is printed. Re-running is safe: every step checks first.
set -euo pipefail
set +H
[[ $(id -u) == 0 ]] || { echo 'Root olarak çalıştırın: sudo bash ops/install-server.sh' >&2; exit 1; }
cd "$(dirname "$0")/.."
SRC=$(pwd -P)
export DEBIAN_FRONTEND=noninteractive

# CloudPanel CE v2 installer, pinned. Compare with the official page
# (cloudpanel.io/docs/v2/getting-started/other) before changing it.
CLP_INSTALLER_URL=https://installer.cloudpanel.io/ce/v2/install.sh
CLP_INSTALLER_SHA256=8146dbe0a488e7088b04071b0c34d59aa0ab1fe9dcec382d395fd155c9e6c476
CLP_DB_ENGINE=${CLP_DB_ENGINE:-MARIADB_11.4}
CLP_DB=/home/clp/htdocs/app/data/db.sq3
CREDENTIALS=/root/katman-giris-bilgileri.txt
PANEL_DOMAIN=${PANEL_DOMAIN:-}
DNS_NS1=${DNS_NS1:-}
DNS_NS2=${DNS_NS2:-}

step() { printf '\n\033[1;36m######## %s  (%s)\033[0m\n' "$*" "$(date +%H:%M:%S)"; }

step 'Ön kontrol'
. /etc/os-release
[[ $ID == ubuntu && $VERSION_ID == 24.04 ]] || { echo "Ubuntu 24.04 gerekli (bulunan: $PRETTY_NAME)" >&2; exit 1; }
[[ $SRC == /root/cloudpanel-src ]] || { echo "Kaynak /root/cloudpanel-src olmalı (deploy bu dizine bakar); şu an: $SRC" >&2; exit 1; }
echo "$PRETTY_NAME $(uname -m), $(nproc) CPU, $(free -m | awk '/Mem:/{print $2}') MB RAM"
echo "panel: ${PANEL_DOMAIN:-yok (tünel)}   dns: ${DNS_NS1:+$DNS_NS1/$DNS_NS2}${DNS_NS1:-yerel 127.0.0.1:1053}"

clp_state() { dpkg-query -W -f='${db:Status-Status}' cloudpanel 2>/dev/null || echo none; }

# Its package script does not work a second time (it leaves the database half set up
# and still reports success), so a half-installed CloudPanel is not repaired here.
case $(clp_state) in installed|none|not-installed) ;; *)
  echo 'Önceki kurulum CloudPanel adımında yarım kalmış. Sunucuyu temiz Ubuntu 24.04 ile yeniden kurup betiği baştan çalıştırın.' >&2; exit 1 ;;
esac

step 'Sistem güncellemesi'
apt-get update -q
apt-get -y -q -o Dpkg::Options::=--force-confold full-upgrade
apt-get -y -q install curl sqlite3 tmux >/dev/null

step 'CloudPanel CE'
if [[ $(clp_state) == none || $(clp_state) == not-installed ]]; then
  work=$(mktemp -d)
  curl -fsS "$CLP_INSTALLER_URL" -o "$work/install.sh"
  echo "$CLP_INSTALLER_SHA256  $work/install.sh" | sha256sum -c -
  # The installer ignores a failed download (a slow MariaDB mirror is enough) and
  # goes on without a database server. This "apt" comes first in its PATH: every
  # update/install is tried again, and nothing is installed after one that never worked.
  mkdir "$work/bin"
  cat > "$work/bin/apt" <<'APT'
#!/bin/bash
failed=$(dirname "$0")/failed
case " $* " in *' install '*|*' update '*) tries=5 ;; *) exec /usr/bin/apt "$@" ;; esac
[[ ! -e $failed ]] || { echo "apt atlandı, önceki adım başarısız: $*" >&2; exit 1; }
for ((i = 1; i <= tries; i++)); do
  /usr/bin/apt "$@" && exit 0
  echo "apt $* başarısız (deneme $i/$tries)" >&2
  sleep 5
done
touch "$failed"
exit 1
APT
  chmod 755 "$work/bin/apt"
  (cd "$work" && PATH=$work/bin:$PATH DB_ENGINE=$CLP_DB_ENGINE bash install.sh) || true
  rm -rf "$work"
fi
[[ $(clp_state) == installed ]] || { echo 'CloudPanel kurulamadı; nedeni yukarıda. Sunucuyu temiz Ubuntu 24.04 ile yeniden kurup betiği baştan çalıştırın.' >&2; exit 1; }
echo "CloudPanel kurulu: $(dpkg-query -W -f='${Version}' cloudpanel)"

step 'CloudPanel yöneticisi'
users=$(sqlite3 "$CLP_DB" 'SELECT count(*) FROM user' 2>/dev/null || echo 0)
if [[ $users -gt 0 ]]; then
  echo "CloudPanel'de $users kullanıcı var; yeni yönetici açılmadı"
else
  clp_user=katman-admin
  clp_pass="$(openssl rand -base64 33 | tr -dc A-Za-z0-9 | cut -c1-24)Aa1"
  # clpctl takes the password only on argv (no stdin option): on a fresh host
  # nothing else runs yet, and the value is never echoed or logged.
  if ! timeout 120 clpctl user:add --userName="$clp_user" --email="admin@${PANEL_DOMAIN:-panel.invalid}" \
      --firstName=Katman --lastName=Admin --password="$clp_pass" --role=admin \
      --timezone=UTC --status=1 </dev/null >/dev/null 2>&1; then
    unset clp_pass
    echo 'clpctl user:add başarısız: CloudPanel yöneticisini web arayüzünden açın (https://<ip>:8443) ve betiği yeniden çalıştırın' >&2
    exit 1
  fi
  ( umask 077
    printf '[CloudPanel]\nadres: ssh -L 8443:127.0.0.1:8443 <sunucu>, sonra https://127.0.0.1:8443 (arayüz: sudo cloudpanel-clp-ui on 60)\nkullanici: %s\nsifre: %s\n\n' \
      "$clp_user" "$clp_pass" >> "$CREDENTIALS" )
  chmod 600 "$CREDENTIALS"
  unset clp_pass
  echo "CloudPanel yöneticisi \"$clp_user\" açıldı; bilgiler $CREDENTIALS (root 0600)"
fi
timeout 30 clpctl db:show:master-credentials </dev/null 2>/dev/null | grep -q 'User Name' \
  || { echo 'clpctl veritabanı bilgilerini vermiyor: CloudPanel kurulumu eksik' >&2; exit 1; }

step 'Katman paneli (bootstrap)'
skip=()
[[ -n $PANEL_DOMAIN ]] || skip+=(panel)
if [[ -n $DNS_NS1 && -n $DNS_NS2 ]]; then skip+=(localdns); else skip+=(dns); fi
PANEL_DOMAIN=$PANEL_DOMAIN DNS_NS1=$DNS_NS1 DNS_NS2=$DNS_NS2 CREDENTIALS=$CREDENTIALS \
  SKIP_PHASES="${skip[*]}" bash ops/bootstrap-server.sh

step 'Bitti'
echo "Başarısız systemd birimi: $(systemctl --failed --no-legend | wc -l)"
echo "Giriş bilgileri: sudo cat $CREDENTIALS  (ilk girişte şifreleri değiştirip dosyayı silin)"
