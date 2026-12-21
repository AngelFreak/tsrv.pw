#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p ../run/static
for file in consent measure; do
  out=../run/static/$file.js
  npx --yes esbuild@0.25.12 "$file.js" --minify --outfile="$out"
  gzip -9nc "$out" > "$out.gz"
  wc -c "$out.gz"
done
