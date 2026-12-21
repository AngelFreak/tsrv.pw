# Gateway maintenance, December 2026

These local builds use Caddy v2.11.9 and Authelia v4.39.28 with pinned Go module graphs and Go 1.27.5. Caddy uses the upstream Smallstep certificates commit 328269e80519 from before its next release to move to go-jose v4. Prefer a tested official release once it contains the fixes. Authelia includes a rebuilt web UI and static SQLite support. The inherited image tag describes the base image only.

Run build.sh from a Linux amd64 workstation with Docker, GCC, Go, npm and both patched Alpine base images loaded. The distribution maintenance script in the parent directory alone rebuilds the bases with their original application binaries. Never promote those bases on their own. Use a disposable builder for upstream package scripts. Compare checksums of the upstream source archives before rebuilding. This is a build recipe, not a byte-for-byte reproduction guarantee.

Scan the two review images, validate the deployed configurations with networking disabled, and run the seven-service isolated restore using the review tags. Preserve the running tags for rollback, load the reviewed images and promote one service at a time. Verify the login form, static assets, redirect, dashboard API and four homepages, then trigger a fresh encrypted backup and drill. Keep all private configuration and archives outside Git.
