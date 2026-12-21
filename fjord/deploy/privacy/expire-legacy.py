"""One-time expiry of superseded migration copies. Never target live files."""
from pathlib import Path
from time import time
root = Path.home() / 'traffic'
for name in ['db/pre-cutover.sqlite', 'db/before-persistent-requests.sqlite', 'db/pre-upgrade.json',
             'history-test/db/traffic.sqlite', 'history-test/db/traffic.sqlite-shm',
             'history-test/db/traffic.sqlite-wal']:
    path = root / name
    if path.resolve() == path and path.is_file() and time() - path.stat().st_mtime >= 30 * 86400:
        path.unlink()
