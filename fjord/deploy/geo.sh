#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
curl -fsSL https://db-ip.com/db/download/ip-to-country-lite -o "$tmp/info"
url=$(grep -Eo 'https://download.db-ip.com/free/dbip-country-lite-[0-9]{4}-[0-9]{2}\.mmdb\.gz' "$tmp/info" | head -1)
curl -fsSL "$url" -o "$tmp/country.gz"
gzip -dc "$tmp/country.gz" >"$tmp/country.mmdb"
grep -aq 'MaxMind.com' "$tmp/country.mmdb"
mv "$tmp/country.mmdb" country.mmdb
