#!/bin/bash
# Run on the workstation after building guard/out. Puts files on both machines.
# Usage: NAS=user@100.105.25.38 NAS_DIR=/mnt/POOL/fjord-relay SIGNAL_CLI=path ./prepare.sh
# The key is created here, goes to both machines and is never shown or kept.
set -euo pipefail
umask 077
cd "$(dirname "$0")"
vps=${VPS:-hetzdock}
guard=../../guard/out/fjord-guard
key=$(python3 -I -c 'import secrets; print(secrets.token_hex(32))')
ssh "$NAS" "mkdir -p '$NAS_DIR/bin' && test ! -e '$NAS_DIR/relay.json'" || { echo "Cannot write to $NAS_DIR, or it is already set up"; exit 1; }
scp -q "$guard" "$SIGNAL_CLI" truenas/link-signal.sh "$NAS:$NAS_DIR/bin/"
ssh "$NAS" "umask 077; cat > '$NAS_DIR/relay.json'" <<JSON
{"listen": "0.0.0.0:8797", "key": "$key", "state": "/relay/state",
 "signal": ["/relay/bin/signal-cli", "--config", "/relay/signal"], "account": ""}
JSON
ssh "$vps" 'install -d -m 700 ~/fjord-guard-setup'
scp -q "$guard" fjord-guard.service install-watch.sh "$vps":fjord-guard-setup/
ssh "$vps" 'umask 077; cat > ~/fjord-guard-setup/watch.json' <<JSON
{"host": "hetzdock", "relay": "100.105.25.38:8797", "key": "$key",
 "state": "/var/lib/fjord-guard/private", "public": "/var/lib/fjord-guard/public", "group": 1000,
 "docker": "/var/run/docker.sock",
 "journal": ["journalctl", "-q", "-f", "-o", "json", "_COMM=sshd-session", "_COMM=sshd-auth", "_COMM=sshd", "_COMM=sudo", "_COMM=su"]}
JSON
(cd ../../guard/out && sha256sum fjord-guard) | ssh "$vps" 'cd ~/fjord-guard-setup && cat > fjord-guard.sha256 && sha256sum -c fjord-guard.sha256'
echo "Now make $NAS_DIR belong to user 568 and add truenas/compose.yaml as a custom app."
