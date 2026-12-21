"""Expire only known artifacts in Hetzdock UTC backup folders, including failed attempts."""
from pathlib import Path
from datetime import datetime, timedelta, timezone
import fcntl
import re

def expire(root, now):
    for folder in root.iterdir():
        match = re.fullmatch(r'(?:incomplete-)?(\d{8}T\d{6}Z)', folder.name)
        if not match or folder.is_symlink() or not folder.is_dir():
            continue
        stamp = datetime.strptime(match[1], '%Y%m%dT%H%M%SZ').replace(tzinfo=timezone.utc)
        if now - stamp < timedelta(days=30):
            continue
        for name in ['services.tar.gz.gpg', 'images.tar.gz.gpg', 'images.tar.gz.gpg.list',
                     'services.tar.gz.gpg.list', 'SHA256SUMS', 'restore-ok']:
            path = folder / name
            if path.is_file() and not path.is_symlink():
                path.unlink()
        if not any(folder.iterdir()):
            folder.rmdir()
        print('Expired rolling backup', folder.name)

if __name__ == '__main__':
    root = Path.home() / 'backups/hetzdock'
    with (root / '.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        expire(root, datetime.now(timezone.utc))
