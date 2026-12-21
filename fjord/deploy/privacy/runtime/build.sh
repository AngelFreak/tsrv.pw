#!/bin/bash
# Produce review tags only. Run the offline assurance scan and isolated drill before promotion.
set -euo pipefail
pins=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
export GOTOOLCHAIN=go1.27.5 GOMAXPROCS=6
fetch(){
 mkdir "$1"
 curl -fsSL "https://codeload.github.com/$2/tar.gz/refs/tags/$3" |tar -xz -C "$1" --strip-components=1
 cp "$pins/$1"/go.{mod,sum} "$1/"
 (cd "$1";go mod download;go mod verify)
}
fetch caddy caddyserver/caddy v2.11.9
fetch authelia authelia/authelia v4.39.28
(
 cd caddy
CGO_ENABLED=0 go build -trimpath -ldflags '-s -w -X github.com/caddyserver/caddy/v2.CustomVersion=v2.11.9-local.1' -o ../caddy.bin ./cmd/caddy
)
npm install --prefix ./node --no-audit --no-fund node@24.24.0 pnpm@12.29.0
export PATH="$PWD/node/node_modules/.bin:$PATH"
(cd authelia/web;pnpm install --frozen-lockfile --ignore-scripts;pnpm run build)
(
cd authelia
cp -r api internal/server/public_html/
curl -fsSL https://codeload.github.com/swagger-api/swagger-ui/tar.gz/refs/tags/v5.33.0 | tar -C internal/server/public_html/api --exclude=index.html --exclude='*.map' --exclude='*-es-*' --exclude=swagger-{ui,initializer}.js --strip-components=2 -xz swagger-ui-5.33.0/dist
go mod verify
go build -trimpath -tags netgo,osusergo,sqlite_omit_load_extension -ldflags "-s -w -linkmode external -extldflags '-static -Wl,-z,relro,-z,now' -X github.com/authelia/authelia/v4/internal/utils.BuildTag=v4.39.28 -X github.com/authelia/authelia/v4/internal/utils.BuildExtra=local.1" -o ../authelia.bin ./cmd/authelia
)
for bin in caddy authelia; do
mkdir -p image
cp "$bin.bin" image/
if [ "$bin" = caddy ];then
 tag=local/caddy:review
 printf 'FROM local/caddy:2.11-alpine-updated\nCOPY caddy.bin /usr/bin/caddy\nRUN setcap cap_net_bind_service=+ep /usr/bin/caddy\n' >image/Dockerfile
else
 tag=local/fjord-authelia:review
 printf 'FROM local/fjord-authelia:4.39.28-musl-updated\nCOPY authelia.bin /usr/local/bin/authelia\n' > image/Dockerfile
fi
docker build -q -t "$tag" image
done
