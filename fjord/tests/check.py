"""Run a complete isolated ingestion and reporting check without touching live data."""
import json
from pathlib import Path
import socket
import sqlite3
import subprocess
import tempfile
import time

root = Path(__file__).resolve().parents[1]
with tempfile.TemporaryDirectory() as work:
    here = Path(work)
    for folder in ("run", "in", "db"):
        (here / folder).mkdir()
    (here / "country.mmdb").symlink_to(root / "country.mmdb")
    server = subprocess.Popen([root / "target/debug/traffic"], cwd=work)
    try:
        for i in range(50):
            if (here / "run/dashboard.sock").exists():
                break
            time.sleep(.1)
        with socket.socket(socket.AF_UNIX) as s:
            s.connect(str(here / "in/ingest.sock"))
            for status, host, agent in [(200,"a.test","Mozilla Chrome"),(304,"a.test","Mozilla Chrome"),
                                        (404,"a.test","Googlebot"),(503,"b.test","curl/8"),(200,"b.test","ARTEX-Assessment/1.0 (engagement=private-tag)"),(200,"a.test","ChatGPT-User/1.0")]:
                event = dict(site=host, status=status, verb="GET", route="/", section="energy",
                             network="8.8.8.0", peer="8.8.8.8" if host=="a.test" else "2001:db8::1", origin="https://test.example/path?secret=hidden",
                             duration=.006, agent=agent, dest="document", ts=time.time(), size=50)
                s.sendall((json.dumps(event)+"\n").encode())
        def api(suffix=""):
            return json.loads(subprocess.check_output(["curl","-fsS","--unix-socket",
                str(here/"run/dashboard.sock"), "http://localhost/api"+suffix]))
        for _ in range(25):
            time.sleep(.1)
            data = api()
            if data["total"]["requests"] == 6:
                break
        assert data["total"]["views"] == 2 and data["visitors"] == 1
        assert data["total"]["bots"] == 4 and data["total"]["bytes"] == 300
        assert data["total"]["client"] == data["total"]["server"] == 1
        assert data["groups"]["source"] == [["test.example", 2]]
        assert data["groups"]["country"][0][0] != "??"
        assert api("?site=a.test&span=60")["total"]["requests"] == 4
        assert data["groups"]["AI"] == [["ChatGPT-User",1]]
        assert data["groups"]["Security"] == [["ARTEX Assessment",1]]
        assert data["agents"]["Security"][0][2][2:] == ["GET","/?page=energy",200]
        assert "Security" not in api("?site=a.test")["agents"]
        assert "hidden" not in json.dumps(data) and "private-tag" not in json.dumps(data)
        empty = api("/security")
        assert empty["status"] is None and empty["events"] == [] and len(empty["series"]) == 24
        (here / "guard").mkdir()
        (here / "guard/events.jsonl").write_text('{"id":1,"text":"first"}\n{"id":2,"text":"second"}\n')
        (here / "guard/status.json").write_text('{"pending":0}')
        assert [e["id"] for e in api("/security")["events"]] == [2, 1]
        rows = api("/requests")
        assert len(rows)==6 and rows[0]["ip"]=="8.8.8.8"
        assert rows[-1]["agent"]=="Mozilla Chrome" and rows[-1]["client"]=="Chrome"
        assert rows[0]["kind"]=="AI" and rows[1]["kind"]=="Security"
        assert [r["ip"] for r in api("/requests?site=b.test")]==["2001:db8::1"]*2
        assert "8.8.8.8" not in json.dumps(data)
        assert data["total"]["visits"] == 0
        with socket.socket(socket.AF_UNIX) as s:
            s.connect(str(here/"in/ingest.sock"))
            stamp=time.time()
            nav=dict(event,site="a.test",agent="Mozilla/5.0 Chrome/131",mode="navigate")
            for changes in [dict(ts=stamp-1900),dict(ts=stamp-1850),dict(ts=stamp),
                            dict(site="b.test"),dict(dest="image"),dict(status=404),
                            dict(purpose="prefetch"),dict(agent="Mozilla/5.0 Chrome/131 Googlebot"),
                            dict(agent="Mozilla/5.0 HeadlessChrome/131"),dict(status=304)]:
                s.sendall((json.dumps(dict(nav,**changes))+"\n").encode())
        for _ in range(25):
            time.sleep(.1)
            data = api()
            if data["total"]["requests"] == 16:
                break
        assert data["total"]["visits"]==3 and data["total"]["humanViews"]==5
        assert sum(r["visits"] for r in data["series"])==3
        assert api("?site=a.test")["total"]["visits"]==2
        assert data["groups"]["Likely human"]==[["Chrome",5]]
        assert sum(r["visitStart"] for r in api("/requests"))==3
        assert len([r for r in api("/requests") if r["kind"]=="Likely human"])==5
        assert any(i["site"]=="b.test" and i["count"]==1 for i in data["suggestions"])
        for code in (404,200):
            with socket.socket(socket.AF_UNIX) as s:
                s.connect(str(here/"in/ingest.sock"))
                s.sendall((json.dumps(dict(event,site="a.test",route="/favicon.ico",status=code,ts=time.time()))+"\n").encode())
            for _ in range(25):
                time.sleep(.1)
                issues = api("?site=a.test")["suggestions"]
                if bool(issues) == (code==404):
                    break
            assert bool(issues) == (code==404)
            if issues:
                assert issues[0]["path"]=="/favicon.ico"
        with socket.socket(socket.AF_UNIX) as s:
            s.connect(str(here/"in/ingest.sock"))
            for _ in range(510):
                s.sendall((json.dumps(dict(event,agent="Googlebot",site="a.test",ts=time.time()))+"\n").encode())
        for _ in range(50):
            time.sleep(.1)
            if api()["total"]["requests"] == 528:
                break
        assert api()["total"]["requests"]==528
        server.terminate()
        server.wait()
        db=sqlite3.connect(here/"db/traffic.sqlite")
        old=int(time.time()/60)-45*1440
        db.execute("UPDATE meta SET started=?",(old,))
        db.execute("UPDATE requests SET ts=? WHERE id=1",(old*60,))
        db.execute("INSERT INTO counts VALUES(?, 'a.test','bot','OAI-SearchBot',2)",(old,))
        db.execute("INSERT INTO counts VALUES(?, 'a.test','bot','Googlebot',17)",(old,))
        db.execute("PRAGMA user_version=0")
        db.commit()
        db.close()
        server=subprocess.Popen([root/"target/debug/traffic"],cwd=work)
        for _ in range(50):
            time.sleep(.1)
            with socket.socket(socket.AF_UNIX) as probe:
                if probe.connect_ex(str(here/"run/dashboard.sock"))==0:
                    break
        all_data=api("?span=-1")
        for group in ("AI","Crawler"):
            assert sum(item[1] for item in all_data["groups"][group])==sum(row[-1] for row in all_data["agents"][group])
            assert any(row[2][1:] == [None]*4 for row in all_data["agents"][group])
        assert all_data["total"]["bots"]==api()["total"]["bots"]+19
        assert "8.8.8.8" not in json.dumps(all_data) and "private-tag" not in json.dumps(all_data)
        grouped=api("/requests?mode=ips&span=-1")
        assert len(grouped["rows"])==2 and sum(r["hits"] for r in grouped["rows"])==528
        assert sum(r["hits"] for r in api("/requests?mode=ips&span=43200")["rows"])==527
        assert api("/requests?mode=ips&kind=Crawler")["rows"][0]["hits"]==512
        assert len(api("/requests?mode=rows&page=5")["rows"])==28
        assert api("/requests?mode=rows&q=2001%3Adb8%3A%3A1")["rows"][0]["ip"]=="2001:db8::1"
        assert api("/requests?mode=rows&kind=Likely+human")["rows"]
        assert len(api("/requests?mode=rows&kind=AI")["rows"])==3
        assert not api("/requests?mode=rows&q=hidden")["rows"]
        hidden=json.loads(subprocess.check_output(["curl","-fsS","--unix-socket",str(here/"run/dashboard.sock"),
            "-H","X-Fjord-Viewer: 8.8.8.8","http://localhost/api/requests?mode=ips&hide=1"]))
        assert [r["ip"] for r in hidden["rows"]]==["2001:db8::1"]
        print("Restart, 45-day history, 528 requests, old agent counts, grouping, filters and pagination passed")
    finally:
        server.terminate()
        server.wait()
