# Fjord

Private analytics for the shared Caddy server. A single Rust process reads a filtered Caddy event stream, resolves countries offline, writes minute aggregates to SQLite and serves a small dashboard over a second Unix socket. The production container uses no network interface outside loopback and publishes no ports.

## Open

[Open Fjord](https://fjord.tsrv.pw/) with the `fjord` account, password and authenticator code. [Manage your session](https://fjord.tsrv.pw/auth/). Sessions expire after 30 minutes idle or eight hours total. Caddy sends only the `/auth` portal to Authelia directly. Every dashboard and API request requires two factors through Caddy forward authentication.

### Local SSH access

[Dashboard on this workstation](http://127.0.0.1:8471/) · [Audience](http://127.0.0.1:8471/#audience) · [Errors](http://127.0.0.1:8471/#errors)

The user service `fjord-dashboard.service` keeps a loopback-only SSH tunnel open while this Linux user is logged in. Use `systemctl --user status fjord-dashboard.service` to check it. For another trusted computer with SSH access to the same `hetzdock` alias, run `deploy/connect.sh` there and leave it running. Access relies on SSH and the local machine's security. Other processes and users on the same workstation can reach the local port. Do not expose it on a LAN or the public internet.

## Metrics

- Requests, body bytes, HTTP status, recent grouped errors and response time buckets include bots and assets. The p95 is the bucket upper bound at the proxy.
- **Human visits** estimate sessions per site. Likely human page views require a recognized browser signature, a GET document navigation with status 200 or 304 and no known bot or prefetch signal. Older browsers can qualify with an HTML Accept header when both fetch metadata headers are absent. Other non-bot requests remain unclassified.
- A session starts after 30 minutes without a qualifying page view. The collector matches site, peer IP and user agent using a process-keyed digest in temporary memory. Restarting clears matches. Shared addresses can merge visits, changing IPs can split them and browsers can be automated. The chart counts starts, the Agents tab counts matching page views and Requests marks individual starts. No historical estimates are backfilled.
- Page views filter out known automated user agents and count successful GET documents and revalidations. There is a fallback for clients without Sec-Fetch-Dest. Cached visits and client-side interactions can be missed. The bot filter is heuristic.
- Visitor-days use a 1,024-register HyperLogLog sketch. A daily keyed hash of the masked network and user agent selects a register and rank. The aggregate for all sites merges registers across hosts. A returning visitor on another UTC date counts again. Shared networks and generic browsers can merge visitors.
- [IP history](https://fjord.tsrv.pw/?span=-1#requests) is stored in the mounted SQLite database. Select All for the full history. The grouped view shows the most recent matching client per IP, request count, number of sites and last activity. Selecting an IP opens matching individual requests. Filters run before grouping. Results are paginated in batches of 100. While paging, a snapshot ID excludes new rows until the first page is refreshed.
- The authenticated Caddy route overwrites the viewer header with the direct peer IP. Hide my IP & Fjord checks filters that IP and both named Fjord check agents from this view only. Shared connections can hide multiple users. The local SSH view only filters the two check agents. The private request feed is excluded from MCP tools.
- Caddy sends the direct peer IP, the masked network (IPv4 /24 and IPv6 /48) and user agent through the private socket. It removes the original request and response header objects and trims HTTP referrers to their origin. SQLite stores aggregates including domains, normalized paths, supported Importtal sections and counters. A separate requests table keeps direct peer addresses, user agents up to 1,024 characters, site, normalized path, method, status, time, derived country and classification. Paths and user agents can contain sensitive text. Review access and retention before onboarding new sites.
- Fjord removes request history and detailed route, agent, error and source counts after 30 days on startup and hourly. Summary totals can span longer periods. Preserve only necessary incident evidence separately with a documented review date. Restrict access to the database and backups, monitor disk usage and review the need to keep personal information regularly. Daily HLL secrets, temporary visit matches and active tabs expire separately. Reports show the leading 50 entries for most dimensions and 60 recent minute-grouped errors. The service has a bounded queue. Dropped events are reported since startup. On socket failure, Caddy can send filtered records to its own stderr and events during downtime are not replayed. Check Docker logging policies separately.
- The interface refreshes every 15 seconds while visible. Times are displayed in Europe/Copenhagen. The daily visitor key rotates in UTC. Counts start when logging is enabled.

## Build and update

```sh
./deploy/geo.sh
cargo test --locked
cargo build --locked
python3 tests/check.py
./deploy/install.sh
```

The test uses temporary Unix sockets and a temporary database. The installer is specific to the shared Hetzner host. It installs the Docker image, database of countries and the Caddy include, backs up the active site files, validates the configuration and reloads Caddy. It does not copy the development SQLite database. Run the geo script and installer when refreshing the monthly DB-IP data. Replace the mapped file atomically, never edit it in place.

The server stores aggregates in `~/traffic/db`. Protect this directory and its backups. The backend listens on `~/traffic/run/dashboard.sock`. Caddy writes to `~/importtal/sites/.traffic/ingest.sock`. Both sockets are mode 0600. The Docker UID in this installation matches the site owner.

## Public sign-in deployment

The production `~/traffic/run` directory is a symbolic link to `../importtal/sites/.traffic` so Caddy can reach the dashboard socket via its existing read-only mount. Create this link before the collector starts on a new host. The SSH tunnel uses the same socket.

The separate `~/fjord-auth` Compose project runs Authelia on the shared Docker network without publishing a port. Keep the directory private. Back up the entire `config` directory securely, including the user file, SQLite database and encryption keys. Never commit credentials or QR codes. Use the Authelia storage CLI to provision TOTP privately before routing traffic.

To rebuild the authentication image on the server, place `deploy/auth/Dockerfile` in `~/fjord-auth/build` and run

```sh
cd ~/fjord-auth/build
curl -fLSs https://github.com/authelia/authelia/releases/download/v4.39.28/authelia-v4.39.28-linux-amd64-musl.tar.gz -o release.tar.gz
docker build -t fjord-authelia:4.39.28-musl .
cd ..
docker-compose -f compose.yml up -d
docker exec importtal_caddy_1 curl -fsS http://fjord-auth:9091/auth/api/health
```

The Dockerfile verifies the archive digest. Deploy `deploy/auth/configuration.yml` under `~/fjord-auth/config` and `deploy/auth/compose.yml` under `~/fjord-auth`. Install `deploy/auth/fjord.caddy` under `~/importtal/sites` only after the health check passes. Validate and reload Caddy, then verify both `/` and `/api` redirect unauthenticated visitors to the portal. Keep this hostname out of the analytics feed.

## More sites

In the reverse-proxied domain block under the shared frontend's `sites/` directory, include this line once. The wildcard makes it optional for standalone deployments.

```caddyfile
import *analytics.inc
```

The installer adds it to existing standard .dk reverse proxy blocks. With the include in place, new hosts appear on first traffic. The collector combines www and apex. To stop collection, remove the include from the route files, validate and reload Caddy, then stop the collector. Keep the database directory if you intend to resume.

## Sources

The aggregate design draws on [Coolify Sentinel](https://github.com/coollabsio/sentinel#traffic-analytics). The implementation is independent. See [Caddy access logging](https://caddyserver.com/docs/caddyfile/directives/log) for network writer behavior. Country data comes from [DB-IP Lite](https://db-ip.com/db/download/ip-to-country-lite), licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). The map uses simplified public-domain [Natural Earth](https://www.naturalearthdata.com/) country boundaries from the local Ølverden dataset.

## Agents

[Agents](http://127.0.0.1:8471/#agents) groups declared AI agents, security scanners, general crawlers and other automation separately. The ARTEX label is opt-in. The collector recognizes ARTEX-Assessment and ARTEX tokens, in the aggregate reports. The separate saved Requests view includes raw user agents, which may contain assessment references. Requests that do not identify themselves cannot be reliably attributed. A matching name is neither proof of identity nor evidence of malicious activity.

The latest 60 groups per category show the minute, domain, agent, estimated country, HTTP method, normalized path, response code and count. A one-time migration compares historical bot counts against known detail rows by minute, site and agent. Missing hits are included with unavailable fields left blank. This does not create IP records for historical counts.

## Site suggestions and local AI tools

Use [IPs & requests](https://fjord.tsrv.pw/#requests) for the saved request log. Each website has an IP shortcut. The dashboard time range also applies to the log.

[Site suggestions](https://fjord.tsrv.pw/#improvements) highlights server errors and missing well-known site files. The collector remembers the latest observed GET response among 200, 304, 404 and 410 for five fixed paths per site. A successful response clears the missing-file suggestion. These checks are passive. Automated checks and crawlers can trigger them. Verify relevance before adding a file.

The local stdio MCP server uses the existing SSH tunnel on port 8471. It exposes traffic_summary, site_suggestions, engagement_summary and traffic_trend for the four configured domains or all sites over 1h, 24h, 7d, 30d or all time. It excludes the live request feed, arbitrary paths and raw headers. It has no write tools. No public MCP endpoint is deployed.

Run from the repository root to register on another trusted workstation with uv and the tunnel running.

```sh
codex mcp add fjord -- "$(which uv)" run --locked --script "$PWD/integrations/fjord_mcp.py"
uv run --no-project --with mcp==1.30.0 python tests/check_mcp.py
```

## Optional engagement

[Engagement](https://fjord.tsrv.pw/#engagement) covers Importtal, Danmark i Statistik, Ølverden and tsrv.pw. The normal server request feed is independent of browser consent. Optional browser activity is a separate dataset. Avoid adding those counts to server visits.

- Each page defers the first-party consent script. A visitor can refuse or withdraw under Privacy. The personal site opens the choice on request. Global Privacy Control and Do Not Track disable measurement. A secure, host-only preference lasts 90 days. An optional activity timestamp expires after 30 days and is cleared on withdrawal. A 30-minute gap starts a new visit.
- The opt-in script samples active visible time every five seconds until 30 seconds idle. A random page token is used only in the collector's memory to estimate live tabs in a 45-second window. Up to 8,192 active tabs are counted. The token is omitted from queued data and SQLite. A visit or a click does not establish a person's identity.
- Caddy excludes the script and beacon paths from the access feed, checks for a positive preference, limits bodies and strips sensitive headers. The dedicated Unix socket validates the origin, fetch metadata, method, site and event vocabulary. The dashboard socket is separate. Batches can be dropped, spoofed or blocked. The counts should not be used for billing or authentication.
- Only aggregate engagement counts persist, without automatic deletion. Features, scroll milestones, common pairs of adjacent actions, style IDs and errors are allowlisted. No search values, raw messages, stacks, form contents, persistent identifiers or individual histories are collected by the engagement feed. The site selector and time range apply to these totals. Window boundaries can separate actions from page loads.
- The MCP server adds `engagement_summary` and includes engagement suggestions in `site_suggestions`. It reads per-site totals only. Search exits and low tour completion suggest follow-up testing, not verified usability problems.
- Edit `tracking/` and `src/engagement.rs` together when adding features. The installer uses npm and pinned esbuild to prepare scripts. Each participating site includes `<script defer src="/_fjord/consent.js"></script>` after its own scripts. Run the five Rust tests and isolated integration test before deploying. Test refusal, acceptance and withdrawal with a fresh browser context.

### Controls for the four public sites

The production gateway publishes Danish and English notices and a shared security contact. Serve the shared routes from Importtal's sites directory. Deploy the consent and measurement scripts together using tracking/build.sh. Never publish databases, tokens, private recovery instructions or individual findings with the public pages.

The scripts in deploy/privacy run on the operator workstation unless indicated. The uptime timer checks HTTPS, the dashboard login redirect, certificate lifetime and backup freshness every 15 minutes. A local desktop notification requires a working user session. The expiry timer checks the UTC rolling folders each hour. The weekly assurance timer builds private CycloneDX reports from lockfiles and image archives. A high or critical rating causes a failure for operator review. Scratch containers may have no package metadata, so keep the lockfile reports. The quarterly drill timer requires the local backup key, verifier, Docker and a recent successful backup. It does not rebuild a VM or authenticate to production.

Before upgrading the two Alpine base images, review the upstream releases, run patch-runtime.sh on the host and verify configuration loading and authentication in isolation. Keep Compose image tags, backup commands, assurance jobs and the restore drill consistent. Recheck the public sign-in redirect and recovery after deployment.

## Host security alerts

`guard/` builds `fjord-guard`, one binary with two modes. `watch` runs as root on the VPS, records events for the Server security section and sends the critical ones over Tailscale. `relay` runs as a TrueNAS app at home, passes them to Signal through signal-cli and warns when the VPS has been silent for five minutes. Undelivered alerts wait on disk at both ends. A crash while sending can repeat an alert.

- **Sent to Signal:** a right Fjord password with a wrong code, SSH logins with a new key or from a new address, sudo and su to root, root shells, shells controlled over the network, new open TCP ports, containers that can control the host, changes to accounts, SSH keys, sudo rules, scheduled jobs and services, and the watcher starting or going silent.
- **Only in Fjord:** logins seen before, failed attempts per hour, ordinary containers, and startup files changed during a system update.
- **Charts:** failed logins, successful logins and alerts over time, plus the countries and addresses behind failed logins. They follow the time filter in steps of at least an hour. The watcher keeps 30 days of counts per hour and address in `attempts.json`. On first start it fills them from the system journal. Older hours keep the 20 busiest addresses and one total for the rest, so the address count is a minimum.
- **Blocking:** 5 failed logins within 24 hours block an address from SSH for 7 days, in the watcher's own nftables table `inet fjord_guard`. Only port 22 on IPv4 is affected, so websites stay reachable. Addresses that have logged in before, private addresses and Tailscale are never blocked. The kernel removes expired blocks. A restart of the VPS clears the list. If Fjord is out of reach, unblock one with `sudo nft delete element inet fjord_guard blocked '{ 192.0.2.1 }'`. Hourly summaries count new blocks in Fjord, and Signal only hears about it if blocking stops working.
- **Address details:** selecting an address shows why it is blocked, its attempts per day and the latest 20 attempts with usernames. **Unblock for now** counts from zero again. **Always allow** also keeps it from being blocked later, but does not let it log in. The list of always allowed addresses can be edited in the same dialog.
- **Changes from Fjord:** the page sends them to `POST /api/address`, which only accepts requests from the page itself. Fjord passes them to the watcher over `control.sock` in its otherwise read-only folder. The watcher accepts three requests, each with one IPv4 address: unblock, allow and disallow. Every change is recorded as an event. Whoever controls Fjord, or can open its socket or the SSH tunnel, can therefore lift blocks, but not log in or block anyone.
- **Failed sign-ins to Fjord:** read from Authelia's container log. A wrong password is only recorded. A right password with a wrong code, from an address that has not logged in over SSH, is sent to Signal. These do not count towards SSH blocks, because Authelia has its own limit. Successful sign-ins are not in that log.
- **Usernames:** the latest attempts per address are kept in `tries.json` for up to 30 days. People sometimes type a password as a username, so treat that file as sensitive.
- **Signal group:** alerts go to a group that the relay creates with only the linked account in it. If the group fails, they are sent directly. The key, Signal link and phone number exist only on the two machines and never belong in this repository.
- **Limits:** root shells are checked once a second and files every ten seconds, so something shorter can be missed. An intruder with root can stop the watcher or forge its messages afterwards. The alert about how they got in should already have been sent.

Build and test with `cd guard && docker build -o out . && python3 tests/check.py`. Run `deploy/guard/prepare.sh` here, add `deploy/guard/truenas/compose.yaml` as a custom app, run `/relay/bin/link-signal.sh` in its shell, then `sudo ~/fjord-guard-setup/install-watch.sh` on the VPS. To update the watcher, put the new binary, its `fjord-guard.sha256`, the service file and `install-watch.sh` in a folder there without `watch.json`, and run the script again. The key is kept. Update signal-cli every couple of months, because old versions stop working with Signal.
