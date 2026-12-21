"""Workstation checks, without cookies, visitor identifiers or third-party alerting."""
from datetime import datetime, timezone, timedelta
from pathlib import Path
import ssl, http.client, subprocess, time, sys

errors=[]
def check(host):
    conn=http.client.HTTPSConnection(host,timeout=10)
    try:
        conn.connect()
        if ssl.cert_time_to_seconds(conn.sock.getpeercert()['notAfter']) < time.time()+7*86400:
            errors.append(host+' certificate expires within a week')
        conn.request('HEAD','/',headers={'Accept':'text/html','User-Agent':'Fjord uptime check'})
        r=conn.getresponse()
        if host=='fjord.tsrv.pw':
            if r.status not in (302,303) or '/auth' not in r.getheader('Location',''):
                errors.append('Fjord sign-in redirect')
        elif r.status!=200 or not r.getheader('Content-Security-Policy'):
            errors.append(host+' homepage or security headers')
        r.read()
    finally:conn.close()

for host in ('importtal.dk','danmarkistatestik.dk','xn--lverden-p1a.dk','tsrv.pw','fjord.tsrv.pw'):
    try:check(host)
    except Exception as e: errors.append(host+' '+type(e).__name__)
root=Path.home()/'backups/hetzdock'
now=datetime.now(timezone.utc)
markers=list(root.glob('20??????T??????Z/restore-ok'))
if not markers or time.time()-max(p.stat().st_mtime for p in markers)>36*3600:
    errors.append('No verified backup within 36 hours')
if now.date().isoformat()>='2027-11-01':errors.append('Check expiry of security.txt')
if errors:
    message=' · '.join(errors)
    print(message,file=sys.stderr)
    subprocess.run(['notify-send','-u','critical','Website checks',message],check=False)
    sys.exit(1)
print('All four sites, sign-in redirect, certificates and backup freshness passed')
