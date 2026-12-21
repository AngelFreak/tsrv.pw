#!/bin/bash
# Keep private operational reports off the public sites. No Docker socket in the scanner.
set -euo pipefail
umask 077
export PATH="$HOME/.local/bin:/usr/local/bin:/usr/bin:/bin"
out="$HOME/backups/hetzdock/assurance"
cache="$HOME/.cache/hetzdock-trivy"
mkdir -p "$out" "$cache"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
scanner=aquasec/trivy@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36
base=(docker run --rm --user "$(id -u):$(id -g)" -v "$cache:/cache")
"${base[@]}" "$scanner" image --cache-dir /cache --download-db-only --no-progress
run_scan(){
 "${base[@]}" --network none -v "$work:/input:ro" "$scanner" "$1" --cache-dir /cache --offline-scan --skip-db-update --skip-java-db-update --no-progress --scanners vuln --format "$2" "${@:3}"
}
for name in importtal danmarkistatestik ølverden tsrv.pw traffic; do
 mkdir -p "$work/$name"
 cd "$HOME/dev/$name"
 cp Cargo.toml Cargo.lock "$work/$name/"
 if [[ -f build-tools/package-lock.json ]]; then cp build-tools/package*.json "$work/$name/";fi
 run_scan fs cyclonedx "/input/$name" > "$out/$name-dependencies.cdx.tmp"
 mv "$out/$name-dependencies.cdx.tmp" "$out/$name-dependencies.cdx.json"
done
for image in importtal-importtal:latest danmarkistatestik:latest olverden:latest tsrv:latest micro-traffic:latest local/fjord-authelia:4.39.28-musl-updated local/caddy:2.11-alpine-updated;do
 name=${image%:*};name=${name##*/}
 ssh -o StrictHostKeyChecking=yes -o BatchMode=yes -o ConnectTimeout=10 hetzdock "docker save $image" > "$work/service.tar"
 run_scan image cyclonedx --input /input/service.tar > "$out/$name-image.cdx.tmp"
 mv "$out/$name-image.cdx.tmp" "$out/$name-image.cdx.json"
done
python3 - "$out" <<'PY'
from pathlib import Path
import json,sys
from collections import Counter
attention=False
for p in sorted(Path(sys.argv[1]).glob('*.cdx.json')):
    d=json.loads(p.read_bytes())
    severity=Counter((v.get('ratings') or [{}])[0].get('severity','unknown') for v in d.get('vulnerabilities',[]))
    print(p.stem,len(d.get('components',[])),'components',dict(severity))
    attention |= any(severity[s] for s in ('critical','high'))
if attention: sys.exit('Review high or critical advisories in the private reports')
PY
