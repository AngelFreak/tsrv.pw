#!/bin/bash
# Run inside the app's container. Links it to your Signal account and sends a test.
set -euo pipefail
umask 077
signal=(/relay/bin/signal-cli --config /relay/signal)
accounts() { "${signal[@]}" listAccounts | grep -oE '\+[0-9]+' || true; }
mkdir -p /relay/signal
if [ -z "$(accounts)" ]; then
  echo "On your phone: Signal > Settings > Linked devices > Link new device, then scan:"
  # Without the encoding the QR code is drawn as question marks.
  /relay/bin/signal-cli -Dstdout.encoding=UTF-8 --config /relay/signal link -n "Fjord alerts"
fi
number=$(accounts)
[[ $number =~ ^\+[0-9]+$ ]] || { echo "Expected exactly one linked account"; exit 1; }
sed -i -E "s/(\"account\": *\")[^\"]*/\1$number/" /relay/relay.json
"${signal[@]}" -a "$number" receive --timeout 5 --ignore-attachments --ignore-stories >/dev/null
/relay/bin/fjord-guard test /relay/relay.json
echo "Sent a test message. Did your phone notify you?"
echo "Restarting the relay with the linked account."
kill 1
