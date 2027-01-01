#!/usr/bin/env bash
# From the Mac: send this repository to a fresh Ubuntu 24.04 host and run the
# one-shot installer there inside a tmux session you can watch.
#
#   scripts/provision-server.sh panel@10.20.55.14
#   scripts/provision-server.sh root@1.2.3.4 PANEL_DOMAIN=cp1.example.com DNS_NS1=ns1.x DNS_NS2=ns2.x
#
# Needs key-based SSH and passwordless sudo (or root). Watch with:
#   /usr/bin/ssh -t <host> sudo tmux attach -t claude
set -euo pipefail
[[ $# -ge 1 ]] || { sed -n 2,9p "$0"; exit 2; }
HOST=$1; shift
vars=()
for item in "$@"; do
  [[ $item =~ ^(PANEL_DOMAIN|DNS_NS1|DNS_NS2|CLP_DB_ENGINE)=[A-Za-z0-9._-]*$ ]] \
    || { echo "geçersiz değişken: $item" >&2; exit 2; }
  vars+=("$item")
done
ROOT=$(cd "$(dirname "$0")/.." && pwd)
SSH=(/usr/bin/ssh -o BatchMode=yes)

"${SSH[@]}" "$HOST" 'sudo -n true' || { echo "$HOST: anahtarla giriş ve şifresiz sudo gerekli" >&2; exit 1; }
echo "kaynak gönderiliyor → $HOST:/root/cloudpanel-src"
rsync -a --delete --rsync-path='sudo rsync' -e "${SSH[*]}" \
  --exclude .git --exclude .venv --exclude __pycache__ --exclude .pytest_cache \
  --exclude .ruff_cache --exclude '._*' --exclude 'Gemini_Generated_Image_*' \
  --exclude 'examples/*/obj' --exclude 'examples/*/bin' \
  "$ROOT/" "$HOST:/root/cloudpanel-src/"
"${SSH[@]}" "$HOST" 'sudo chown -R root:root /root/cloudpanel-src'

cmd="clear; cd /root/cloudpanel-src && env ${vars[*]-} bash ops/install-server.sh 2>&1 | tee /root/katman-install.log; echo KURULUM_CIKIS=\${PIPESTATUS[0]} | tee -a /root/katman-install.log"
"${SSH[@]}" "$HOST" "command -v tmux >/dev/null || sudo apt-get install -y -q tmux >/dev/null
sudo tmux has-session -t claude 2>/dev/null || sudo tmux new-session -d -s claude -n kurulum
sudo tmux new-window -t claude -n install
sudo tmux send-keys -t claude:install $(printf '%q' "$cmd") Enter"
echo "kurulum başladı. İzlemek için: /usr/bin/ssh -t $HOST sudo tmux attach -t claude"
