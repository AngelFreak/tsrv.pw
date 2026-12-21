#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
./tracking/build.sh
docker build -t micro-traffic:latest .
ssh hetzdock 'umask 077; mkdir -p ~/traffic/{db,run} ~/importtal/sites/.traffic'
scp -qr run/static hetzdock:traffic/
scp -q country.mmdb hetzdock:traffic/country.new
scp -q deploy/analytics.inc deploy/compose.yml hetzdock:traffic/
docker save micro-traffic:latest |gzip -1|ssh hetzdock 'docker load'
ssh hetzdock 'bash -se' <<'REMOTE'
cd ~/traffic
mv country.new country.mmdb
docker compose --compatibility -f compose.yml up -d --force-recreate -t 1 traffic
for n in {1..15}; do
 if curl --silent --fail --unix-socket run/dashboard.sock http://localhost/api >/dev/null; then break;fi
 sleep 1
done
curl -fsS --unix-socket run/dashboard.sock http://localhost/api >/dev/null
test -S ../importtal/sites/.traffic/ingest.sock
cd ../importtal
test -S sites/.traffic/events.sock
mkdir -p sites/_fjord
cp ~/traffic/static/*.js ~/traffic/static/*.js.gz sites/_fjord/
cp ~/traffic/analytics.inc sites/analytics.inc
backup=$(mktemp -d "$HOME/traffic/routes.XXXXXXXX")
cp sites/*.caddy "$backup/"
for file in sites/*.caddy;do
 if grep -q 'reverse_proxy ' "$file" && ! grep -Fq 'import *analytics.inc' "$file";then
  sed -i '/^[^[:space:]#].*\.dk.*{$/a\	import *analytics.inc' "$file"
 fi
done
caddy() { docker exec importtal_caddy_1 caddy "$@" --config /etc/caddy/Caddyfile; }
if ! caddy validate || ! caddy reload --force;then
 cp "$backup"/*.caddy sites/
 exit 1
fi
REMOTE
