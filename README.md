# tsrv.pw

[Teis Angel Clausen](https://tsrv.pw/) · Denmark · [Contact](mailto:site@tsrv.pw)

A small personal site about privacy, sovereign AI, companies, public projects and independent websites. The original lighthouse illustration is drawn once with Canvas. The page content and navigation work without JavaScript.

## Local preview

```sh
docker build -t tsrv:latest .
docker run --rm -p 127.0.0.1:8080:8080 tsrv:latest
```

Open [localhost](http://127.0.0.1:8080/). The build tests the Rust HTTP routes, embeds Brotli, gzip and identity variants, and hashes asset URLs. The final image uses an unprivileged user in a scratch container. The self-hosted Instrument Sans font is distributed with its [licence](dist/instrument-sans.txt).

## Hosting

Production uses the existing micro-sites network and shared Caddy server. Load the image, start the service with `docker-compose -f deploy/compose.yml up -d` and install the [site route](deploy/tsrv.caddy) alongside the shared crawler and analytics includes. Validate Caddy before reloading. The frontend repository maintains the apex sitemap and crawler policy. The www host redirects to the apex.

## Fjord

[`fjord/`](fjord/) holds the private dashboard for this server: website statistics, plus `fjord-guard`, which watches the host for logins, root access and changes to accounts or startup files and sends alerts to a private Signal group. It also blocks addresses that keep failing to log in over SSH. It is built and deployed separately and is not part of the website image. See the [Fjord README](fjord/README.md) for setup.

## Fjord statistics

The tsrv.pw Caddy route counts ordinary GET requests to the homepage, blog, compliance page and three fixed referral paths by default. It excludes queries, unrecognised paths, privacy notices, static assets, form submissions and the availability monitor. Requests with DNT or Sec-GPC set to 1 are always excluded. The initial page request may count before the visitor makes a choice.

The footer offers **Opt out of site statistics** and **Turn on site statistics**, even without JavaScript. The Danish notice offers the same choices in Danish. Refusing sets a host-only `__Host-fjord1=off` cookie for 365 days with Secure, HttpOnly and SameSite=Lax. Turning counts back on clears it. Clearing cookies or expiry also restores the default. Older off preferences are honoured when sent, until they expire. On HTML requests the service clears obsolete on and last-activity cookies when received. It never sets an activity ID or loads the shared browser measurement script.

Caddy sets `X-Tsrv-Statistics` using the same conditions as its log exclusions. Keep port 8080 private. The direct Rust preview has no statistics controls. The application serves its own notices at `/privacy/` and `/privacy/en`. The shared service still owns the other sites' settings.

### Local integration test

Use Docker Compose v2, Bash, curl, OpenSSL, Python 3 and Node with Playwright and Chromium. Run from the repository root.

```sh
docker build -t tsrv:optout-check .
npm install --prefix target/browser --no-save playwright@1.62.1
target/browser/node_modules/.bin/playwright install chromium
NODE_PATH="$PWD/target/browser/node_modules" bash tools/test-edge.sh
```

The test maps tsrv.pw to loopback in its own requests and starts a disposable HTTPS listener on port 42445. Set `TSRV_TEST_PORT` to change it. The [test include](deploy/test/analytics.inc) simulates legacy handlers and captures filtered logs. It does not send records to Fjord or exercise the live analytics configuration.

### Rollout checks

Deploy the Rust image and tsrv.pw Caddy site route together. Keep the existing shared includes. Inspect the adapted configuration and run `caddy validate --config /etc/caddy/Caddyfile` on the frontend before reloading. Check the real log fields, retention, privacy notices and routing order. Ensure the shared analytics include collects the intended access log and that no separate collector records excluded requests.

Check both privacy URLs and confirm the old `/_fjord/consent.js`, `/_fjord/measure.js` and `/_fjord/events` endpoints return 404 on this host. Compare a controlled referral visit before refusal, after refusal and after re-enabling with the shared Caddy log and Fjord route report. Confirm the middle visit is absent. Roll back the site route and image together if these checks fail.

## Referral links

After deployment, use `https://tsrv.pw/r/github` in the GitHub profile,
`https://tsrv.pw/r/linkedin` on LinkedIn and `https://tsrv.pw/r/newsletter`
in email. Each fixed path serves the homepage directly, with the usual
canonical URL. There are no per-person codes, redirects or new cookies.

Before sharing, open one link and confirm that Fjord's 30-day route report
shows the exact path under tsrv.pw. Check that the frontend preserves the path.
Count the first landing per estimated browser visit where available. Treat raw
route counts as requests, including possible repeat loads and link previews.
A forwarded link retains its label. Keep the observed referring domain separate.
Exclude the `TSRV availability monitor` user agent from audience totals.

The homepage links to Importtal, Danmark i Statistik and Ølverden permit the
browser to send only the HTTPS origin (`https://tsrv.pw/`). The default
`same-origin` policy omits referrers on other external links and allows the browser
to identify the origin of the preference form. Verify each receiving
site reports tsrv.pw as a referring domain in a browser that permits referrers.
