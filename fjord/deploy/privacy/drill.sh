#!/bin/bash
set -euo pipefail
umask 077
cd "${1:?backup directory}"
sha256sum -c SHA256SUMS
tmp=$(mktemp -d)
prefix=drill-$$
cleanup(){
 for s in caddy importtal danmarkistatestik olverden tsrv traffic fjord-auth;do docker rm -fv "$prefix-$s" >/dev/null 2>&1 || true;done
 docker network rm "$prefix" "$prefix-statistik" >/dev/null 2>&1 || true
 docker image ls --format '{{.Repository}}:{{.Tag}}' |grep "^$prefix/" | xargs -r docker image rm >/dev/null || true
 rm -rf "$tmp"
}
trap cleanup EXIT
for n in services images;do
 mkdir "$tmp/$n"
 gpg --quiet --batch --pinentry-mode loopback --no-symkey-cache --passphrase-file "$HOME/.config/hetzdock/backup.key" -d "$n.tar.gz.gpg" | tar -xzf - --no-same-owner -C "$tmp/$n"
done
cd "$tmp/images"
python3 - "$prefix" <<'PY'
import json,sys
m=json.load(open('manifest.json'))
for entry in m:
 entry['RepoTags']=[sys.argv[1]+'/'+tag for tag in entry['RepoTags']]
json.dump(m,open('manifest.json','w'))
PY
tar cf - *.json */ | docker load >/dev/null
cd "$tmp/services"
cp -r snapshots/* .
tar xzf caddy.tar.gz
docker network create --internal "$prefix" >/dev/null
docker network create --internal "$prefix-statistik" >/dev/null
run(){ local service=$1 net=$prefix;shift;
 if [[ $service == danmarkistatestik ]];then net="$prefix-statistik";fi
 docker run --pull=never -d --name "$prefix-$service" --network "$net" --network-alias "$service" "$@" >/dev/null; }
for s in importtal danmarkistatestik olverden tsrv;do
 i=$s; if [[ $s == importtal ]];then i=importtal-importtal;fi
 run "$s" --read-only --cap-drop ALL "$prefix/$i:latest"
done
auth="$prefix/fjord-authelia:4.39.28-musl"
proxy="$prefix/caddy:2.11-alpine"
if docker image inspect "$prefix/local/caddy:2.11-alpine-updated" >/dev/null 2>&1;then
 auth="$prefix/local/fjord-authelia:4.39.28-musl-updated"
 proxy="$prefix/local/caddy:2.11-alpine-updated"
fi
run fjord-auth --user 1000:1000 -v "$PWD/fjord-auth/config:/config" -e AUTHELIA_SESSION_SECRET_FILE=/config/session.key -e AUTHELIA_STORAGE_ENCRYPTION_KEY_FILE=/config/storage.key "$auth"
docker run --pull=never -d --name "$prefix-traffic" --user 1000:1000 --network none --read-only -v "$PWD/traffic/db:/db" -v "$PWD/importtal/sites/.traffic:/in" -v "$PWD/importtal/sites/.traffic:/run" -v "$PWD/traffic/country.mmdb:/country.mmdb:ro" "$prefix/micro-traffic:latest" >/dev/null
run caddy -v "$PWD/config:/config" -v "$PWD/data:/data" -v "$PWD/importtal:/etc/caddy:ro" "$proxy"
docker network connect "$prefix-statistik" "$prefix-caddy"
test "$(docker network inspect -f '{{.Internal}} {{len .Containers}}' "$prefix-statistik")" = 'true 2'
test "$(docker inspect -f '{{len .NetworkSettings.Networks}} {{len .HostConfig.PortBindings}}' "$prefix-danmarkistatestik")" = '1 0'
echo 'Statistics network isolated with Caddy as sole peer'
sleep 3
docker ps -a --filter "name=$prefix" --format '{{.Names}} {{.Status}}'
for s in importtal:8080 danmarkistatestik:8080/en/ olverden:8087 tsrv:8080/compliance/ fjord-auth:9091/auth/; do
 docker exec "$prefix-caddy" wget -T 5 -q -O /dev/null "http://$s";echo "$s ok"
done
test -S importtal/sites/.traffic/dashboard.sock
echo 'Fjord socket restored'
