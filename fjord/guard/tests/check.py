"""End-to-end check: watch -> relay -> a stand-in for signal-cli, in a throwaway container.

Build first: docker build -o out .    Then: python3 tests/check.py
"""
import json, pathlib, shutil, socket, subprocess, tempfile, threading, time

here = pathlib.Path(__file__).resolve().parent.parent
work = pathlib.Path(tempfile.mkdtemp(prefix="guard-check-"))
name = "guard-check"
key = "ab" * 32


def docker(*args, **kw):
    return subprocess.run(["docker", *args], check=True, capture_output=True, text=True, **kw).stdout


def inside(command, *flags):
    return docker("exec", *flags, name, "sh", "-c", command)


# A stand-in for Docker's API: one harmless and one dangerous container.
containers = {
    "aa": {"HostConfig": {}, "Mounts": []},
    "bb": {"HostConfig": {"Privileged": True}, "Mounts": [{"Type": "bind", "Source": "/"}]},
}
release = threading.Event()


def docker_api():
    server = socket.socket(socket.AF_UNIX)
    server.bind(str(work / "docker.sock"))
    (work / "docker.sock").chmod(0o666)
    server.listen()

    def answer(conn):
        path = conn.recv(4096).split()[1].decode()
        conn.sendall(b"HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n")
        if path.startswith("/events"):
            release.wait()
            for cid, label in (("aa", "harmless"), ("bb", "dangerous")):
                event = {"Action": "create", "Actor": {"ID": cid, "Attributes": {"name": label, "image": "x"}}}
                conn.sendall(json.dumps(event).encode() + b"\n")
            time.sleep(120)
        else:
            conn.sendall(json.dumps(containers[path.split("/")[2]]).encode())
        conn.close()

    while True:
        threading.Thread(target=answer, args=(server.accept()[0],), daemon=True).start()


threading.Thread(target=docker_api, daemon=True).start()

(work / "signal").write_text(
    '#!/bin/sh\necho "$*" >>/work/calls\ncase "$*" in *receive*) exit 0;; *updateGroup*) touch /work/group; exit 0;;\n'
    '*listGroups*) [ -e /work/group ] && echo \'[{"id":"abc=","name":"Fjord","isMember":true,"members":[{}]}]\' || echo "[]"; exit 0;; esac\n'
    "[ -e /work/signal-down ] && exit 3\ncat >>/work/sent; echo >>/work/sent\n")
(work / "journal").write_text("#!/bin/sh\ncase \"$*\" in *--since*) cat /work/past; exit;; esac\nexec tail -n +1 -f /work/feed\n")
for file in ("feed", "sent", "calls"):
    (work / file).touch()
for script in ("signal", "journal"):
    (work / script).chmod(0o755)
(work / "watch.json").write_text(json.dumps({
    "host": "vps", "relay": "127.0.0.1:8797", "key": key, "state": "/state", "public": "/public",
    "group": 1000, "docker": "/work/docker.sock", "journal": ["/work/journal"]}))
(work / "relay.json").write_text(json.dumps({
    "listen": "127.0.0.1:8797", "key": key, "state": "/relay", "signal": ["/work/signal"],
    "account": "+4500000000", "group": "Fjord", "silence_seconds": 80}))
(work / "past").write_text(json.dumps({"_COMM": "sshd-session", "_SYSTEMD_UNIT": "ssh.service", "_UID": "0",
    "MESSAGE": "Invalid user bot from 198.51.100.9 port 1", "__REALTIME_TIMESTAMP": str(int((time.time() - 86400) * 1e6))}) + "\n")
sent = work / "sent"


def journal(exe, message):
    with open(work / "feed", "a") as feed:
        feed.write(json.dumps({"_EXE": exe, "MESSAGE": message, "__CURSOR": str(time.time()),
                               "__REALTIME_TIMESTAMP": str(int(time.time() * 1e6))}) + "\n")


def text():
    return sent.read_text() if sent.exists() else ""


def expect(what, seconds=40):
    end = time.time() + seconds
    while what not in text():
        assert time.time() < end, f"never sent: {what!r}\n--- sent\n{text()}\n--- log\n{docker('logs', name)}"
        time.sleep(0.3)
    print("sent:", what)


SSHD, SUDO = "/usr/lib/openssh/sshd-session", "/usr/bin/sudo.ws"
LOGIN = "Accepted publickey for anna from 192.0.2.7 port 1 ssh2: ED25519 SHA256:abc"
try:
    docker("run", "-d", "--rm", "--name", name, "--network", "none", "-v", f"{here}/out/fjord-guard:/guard:ro",
           "-v", f"{work}:/work", "alpine", "sh", "-c", "mkdir /public; sleep 600")
    inside("/guard relay /work/relay.json 2>>/work/relay.log", "-d")
    inside("/guard watch /work/watch.json 2>>/work/watch.log", "-d")
    expect("Security monitoring started")
    time.sleep(12)  # the first look at files and ports is learned silently
    assert "open port" not in text() and "/etc/" not in text(), text()

    journal(SSHD, LOGIN)
    expect("anna logged in from 192.0.2.7 with a new key")
    journal(SUDO, "anna : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/bash")
    expect("anna ran as root: /bin/bash")
    subprocess.Popen(["docker", "exec", "-t", name, "sh", "-c", "sleep 4; true"], stdout=subprocess.DEVNULL)
    expect("Root shell")
    inside("nc -l -p 9000 -s 127.0.0.1 -e /bin/sh", "-d")
    time.sleep(1)
    inside("(sleep 5) | nc 127.0.0.1 9000", "-d")
    expect("controlled over the network from 127.0.0.1")
    inside("echo 'eve:x:0:0::/:/bin/sh' >>/etc/passwd; mkdir -p /home/anna/.ssh; echo key >/home/anna/.ssh/authorized_keys")
    expect("/etc/passwd changed")
    expect("/home/anna/.ssh/authorized_keys added")
    inside("nc -l -p 4444", "-d")
    expect("New open port 4444")
    release.set()
    expect("Container dangerous (x) can control the host: privileged, host folder /")

    # Fjord sees everything, but the quiet events are not sent.
    journal(SSHD, LOGIN)
    time.sleep(8)
    log = inside("cat /public/events.jsonl")
    assert "seen before" in log and "harmless" in log
    assert "seen before" not in text() and "harmless" not in text()
    assert inside("stat -c '%a %g' /public/events.jsonl /public/status.json").split() == ["640", "1000"] * 2
    print("quiet events stay in Fjord")
    past = json.loads(inside("cat /public/attempts.json"))["hours"]
    assert any(h["failed"] == {"198.51.100.9": 1} for h in past.values()), past

    # Signal is down: the alert waits.
    (work / "signal-down").touch()
    journal(SUDO, "anna : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/while-signal-down")
    time.sleep(8)
    assert "while-signal-down" not in text()
    (work / "signal-down").unlink()
    expect("while-signal-down")

    # The relay is down: the alert waits on the VPS, even if the watcher restarts.
    time.sleep(2)  # killed between sending and saving, it would send again
    inside("pkill -f 'guard [r]elay'")
    journal(SUDO, "anna : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/while-relay-down")
    time.sleep(4)
    inside("pkill -f 'guard [w]atch'; : >/work/feed")
    inside("/guard relay /work/relay.json 2>>/work/relay.log", "-d")
    inside("/guard watch /work/watch.json 2>>/work/watch.log", "-d")
    expect("while-relay-down")

    # The watcher is killed: the relay notices by itself.
    time.sleep(3)
    inside("pkill -f 'guard [w]atch'")
    expect("No contact with vps", 100)
    inside("/guard watch /work/watch.json 2>>/work/watch.log", "-d")
    expect("vps is reporting again")

    for once in ("while-relay-down", "while-signal-down", "/etc/passwd changed", "No contact with vps"):
        assert text().count(once) == 1, f"repeated: {once}\n{text()}"
    calls = (work / "calls").read_text()
    assert "-a +4500000000 send --notify-self --message-from-stdin --group-id abc=" in calls
    assert calls.count("updateGroup") == 1, "the group must be created once and remembered"
    assert "message-from-stdin +4500000000" in calls, "with the group failing, it must also try a direct message"
    assert "logged in" not in calls, "alert text must not be visible in the process list"
    print("OK")
finally:
    subprocess.run(["docker", "rm", "-f", name], capture_output=True)
    print((work / "watch.log").read_text()[-600:] if (work / "watch.log").exists() else "")
    shutil.rmtree(work, ignore_errors=True)
