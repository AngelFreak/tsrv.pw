# Browser checks

Use a trusted workstation with Python Playwright, Chrome and npm. Run these checks against staging before switching images. Include each language and key interaction state. The command returns a failure for detected WCAG A or AA issues, missing footer contacts or an unavailable page.

```sh
npm ci --ignore-scripts --no-audit
python3 check.py http://127.0.0.1:8080/ http://127.0.0.1:8080/en/
```

Include the shared Caddy routes when checking privacy notices. Check keyboard navigation, dialogs, zoom, motion, contrast and chart alternatives manually. Automated rules cover only part of WCAG.
