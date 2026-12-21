#!/bin/bash
# Run on the VPS with sudo, from the folder that prepare.sh created. To update,
# put new files in a folder without watch.json: the installed key is kept.
set -euo pipefail
cd "$(dirname "$0")"
[ "$(id -u)" = 0 ] || { echo "Run this with sudo"; exit 1; }
sha256sum -c fjord-guard.sha256
install -d -m 755 /var/lib/fjord-guard
install -d -m 700 /var/lib/fjord-guard/private /etc/fjord-guard
install -d -m 750 -o root -g 1000 /var/lib/fjord-guard/public
install -m 755 fjord-guard /usr/local/bin/fjord-guard.new
mv /usr/local/bin/fjord-guard.new /usr/local/bin/fjord-guard
[ ! -e watch.json ] || install -m 600 watch.json /etc/fjord-guard/watch.json
test -s /etc/fjord-guard/watch.json
nft --version >/dev/null
install -m 644 fjord-guard.service /etc/systemd/system/fjord-guard.service
systemctl daemon-reload
systemctl enable fjord-guard
systemctl restart fjord-guard
sleep 3
systemctl is-active fjord-guard
rm -f watch.json
echo "Installed. The key now exists only in /etc/fjord-guard."
