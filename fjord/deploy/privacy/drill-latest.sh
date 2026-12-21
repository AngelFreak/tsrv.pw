#!/bin/bash
set -euo pipefail
umask 077
cd "$HOME/backups/hetzdock"
exec 9>.lock
flock -w 1800 9
latest=$(find . -mindepth 2 -maxdepth 2 -name restore-ok -type f -mtime -3 -printf '%h\n' | grep -E '^\./20[0-9]{6}T[0-9]{6}Z$' | sort | tail -1)
test -n "$latest"
"$HOME/.local/bin/hetzdock-verify" "$PWD/$latest"
./drill.sh "$PWD/$latest"
date -u +%FT%TZ > assurance/last-application-drill
