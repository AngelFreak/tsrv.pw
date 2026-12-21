#!/usr/bin/env bash
set -eEuo pipefail
cd "$(dirname "$0")/.."
export TSRV_TEST_PORT="${TSRV_TEST_PORT:-42445}"
project="tsrv-test-$(openssl rand -hex 6)"
compose() { docker compose -p "$project" -f deploy/test/compose.yml "$@"; }
trap 'compose down --timeout 3 >/dev/null 2>&1 || true' EXIT
trap 'echo "Failed at line $LINENO" >&2; compose logs --tail 8 caddy >&2' ERR
compose up --no-build -d
base="https://tsrv.pw:$TSRV_TEST_PORT"
edge() {
  curl -ksS --noproxy '*' --resolve "tsrv.pw:$TSRV_TEST_PORT:127.0.0.1" --path-as-is "$@"
}
edge --fail --retry 8 --retry-delay 1 --retry-all-errors "$base/style.css" >/dev/null 2>&1
for path in /_fjord/events /_fjord/consent.js /_fjord/measure.js; do
  [[ $(edge -o /dev/null -w '%{http_code}' "$base$path") == 404 ]]
done
[[ $(edge -o /dev/null -w '%{http_code}' -X POST "$base/_fjord/events") == 404 ]]
[[ $(edge -o /dev/null -w '%{http_code}' -X POST "$base/?statistics=on") == 403 ]]
[[ $(edge -o /dev/null -w '%{http_code}' -X POST -H 'Origin: https://example.invalid' "$base/?statistics=on") == 403 ]]
for path in /privacy/ /privacy/en; do
  html=$(edge --fail "$base$path")
  [[ "$html" == *'site@tsrv.pw'* && "$html" == *'__Host-fjord1'* ]]
done
for signal in 'DNT: 1' 'Sec-GPC: 1'; do
  html=$(edge --fail -H "$signal" -H 'X-Tsrv-Statistics: on' "$base/")
  [[ "$html" == *'Your browser has turned statistics off.'* ]]
done
html=$(edge --fail -H 'Cookie: test=ok; __Host-fjord1=off' -H 'X-Tsrv-Statistics: on' "$base/r/newsletter")
[[ "$html" == *'Turn on site statistics'* ]]
html=$(edge --fail -H 'Cookie: __Host-fjord1=off' -H 'Sec-GPC: 1' "$base/")
[[ "$html" == *'Your browser has turned statistics off.'* ]]
edge -I "$base/" >/dev/null
edge --fail -A 'TSRV availability monitor' "$base/" >/dev/null
for path in '/?private=1' '/blog/?query' '/private/../blog' '/BLOG' '/r/custom' '/style.css'; do
  edge "$base$path" >/dev/null
done
for path in / /blog /compliance /r/github /r/linkedin /r/newsletter; do
  edge --fail -H 'X-Tsrv-Statistics: off' "$base$path" >/dev/null
done
node tools/browser-test.cjs
compose logs --no-log-prefix caddy | python3 -c '
import json, sys
requests = [json.loads(line) for line in sys.stdin if line.startswith("{")]
records = [r for r in requests if r.get("logger") == "http.log.access.test_routes"]
expected = ["/", "/blog", "/compliance", "/r/github", "/r/linkedin", "/r/newsletter"] + ["/", "/blog/"]*2
actual = [r["request"]["uri"] for r in records]
assert actual == expected, actual
assert all(r["request"]["method"] == "GET" and r["status"] == 200 for r in records)
print("Caddy counted exactly the 10 eligible requests and excluded opt-outs and privacy signals.")
'
