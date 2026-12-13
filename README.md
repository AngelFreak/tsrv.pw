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

The shared frontend serves the optional first-party analytics scripts. In standalone mode these routes are absent. On the public site, use Privacy to opt in or withdraw. Only link categories are counted, never the URLs of links in interaction events.
