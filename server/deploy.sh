#!/bin/sh
# Installs or updates the server on a Debian host: ./server/deploy.sh user@host
# Needs passwordless sudo and Tailscale on the host.
set -eu
host=${1:?usage: deploy.sh user@host}
here=$(cd "$(dirname "$0")" && pwd)
binary=$here/../dist/tosh-server
[ -f "$binary" ] || { echo "run server/build-linux.sh first" >&2; exit 1; }

stage=$(ssh "$host" mktemp -d)
scp -q "$binary" "$here/tosh-server.service" "$host:$stage/"
ssh "$host" "STAGE=$stage sh -s" <<'REMOTE'
set -eu
ip=$(tailscale ip -4 | head -1)
id tosh >/dev/null 2>&1 || sudo useradd --system --home-dir /var/lib/tosh-server --shell /usr/sbin/nologin tosh
sudo install -m 755 "$STAGE/tosh-server" /usr/local/bin/tosh-server
sudo install -m 644 "$STAGE/tosh-server.service" /etc/systemd/system/tosh-server.service
printf 'LISTEN=%s:8787\n' "$ip" | sudo tee /etc/tosh-server.env >/dev/null
rm -rf "$STAGE"
sudo systemctl daemon-reload
sudo systemctl enable --quiet tosh-server
sudo systemctl restart tosh-server
sleep 2
systemctl is-active tosh-server
echo "listening on http://$ip:8787"
REMOTE
