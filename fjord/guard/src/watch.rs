//! Runs on the VPS: gathers findings, records them for Fjord, sends them on.
use crate::{
    Result,
    attempts::{Attempts, Forgiven, Tries},
    block::{self, Blocker},
    control::{self, Request},
    docker, host,
    journal::{self, Entry},
    signin::{self, SignIn},
    wire::{self, Batch, Event, Finding, Level, critical, info},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpStream},
    os::unix::fs::{OpenOptionsExt, chown},
    path::PathBuf,
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

const LOG_LIMIT: u64 = 4 << 20;
const PENDING_LIMIT: usize = 5000;
const ALLOWED_LIMIT: usize = 1000;
/// More failed sign-ins than this in an hour are only counted.
const SIGNIN_EVENTS: u64 = 20;

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    host: String,
    relay: SocketAddr,
    key: String,
    /// Private state. Only root can read it.
    state: PathBuf,
    /// Shared read-only with Fjord.
    public: PathBuf,
    /// Group that Fjord runs as.
    group: u32,
    docker: String,
    journal: Vec<String>,
    #[serde(default = "block::command")]
    nft: Vec<String>,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct State {
    next: u64,
    cursor: Option<String>,
    /// Last time this was running, to catch up on Docker events after a restart.
    alive: u64,
    logins: BTreeSet<String>,
    /// None until the first look, which is learned without alerting.
    ports: Option<BTreeSet<host::Port>>,
    files: Option<host::Files>,
    pending: VecDeque<Event>,
    /// Never blocked, chosen in Fjord, and since when.
    allowed: BTreeMap<Ipv4Addr, u64>,
    /// Failures from before an address was unblocked in Fjord.
    forgiven: BTreeMap<Ipv4Addr, Forgiven>,
    /// Latest failed sign-in seen on Fjord's own page.
    signin: u64,
}

pub enum Signal {
    Journal(Option<Entry>, u64, String),
    Found(Finding),
    SignIn(SignIn),
    Control(Request, mpsc::SyncSender<String>),
}

struct Watch {
    config: Config,
    key: [u8; 32],
    state: State,
    failed: (u64, BTreeSet<String>),
    attempts: Attempts,
    tries: Tries,
    blocker: Blocker,
    /// Addresses blocked in the last hour.
    blocked: u64,
    /// Failed sign-ins on Fjord recorded one by one in the last hour.
    signins: u64,
    /// Older sign-ins were found in the log on the first start. They only count.
    signins_live: u64,
    /// So a broken firewall alerts once, not on every attempt.
    blocking_failed: bool,
}

impl Watch {
    fn state_file(&self) -> PathBuf {
        self.config.state.join("state.json")
    }
    fn record(&mut self, finding: Finding) -> Result<()> {
        self.state.next += 1;
        let event = Event { id: self.state.next, time: wire::now(), level: finding.level, kind: finding.kind.into(), text: finding.text };
        self.log(&event)?;
        if event.level == Level::Critical {
            if self.state.pending.len() == PENDING_LIMIT {
                // Keep the first alerts: they show how it started.
                self.state.pending.pop_back();
            }
            self.state.pending.push_back(event);
        }
        Ok(())
    }
    fn log(&self, event: &Event) -> Result<()> {
        let path = self.config.public.join("events.jsonl");
        if fs::metadata(&path).is_ok_and(|m| m.len() > LOG_LIMIT) {
            fs::rename(&path, self.config.public.join("events.old.jsonl"))?;
        }
        let mut file = fs::OpenOptions::new().append(true).create(true).mode(0o640).open(&path)?;
        chown(&path, None, Some(self.config.group))?;
        writeln!(file, "{}", serde_json::to_string(event)?)?;
        Ok(())
    }
    fn entry(&mut self, entry: Entry) -> Result<()> {
        match entry {
            Entry::Report(finding) => self.record(finding),
            Entry::FailedLogin { ip, .. } => {
                self.failed.0 += 1;
                if self.failed.1.len() < 10_000 {
                    self.failed.1.insert(ip);
                }
                Ok(())
            }
            Entry::Login { user, ip, key } => {
                let new = self.state.logins.insert(format!("{user} {ip} {key}"));
                let same_key = self.state.logins.iter().filter(|l| l.ends_with(&key)).count() > usize::from(new);
                self.record(match (new, same_key) {
                    (false, _) => info("login", format!("{user} logged in from {ip}, seen before")),
                    (true, true) => critical("login", format!("{user} logged in from a new address, {ip}, with a known key")),
                    (true, false) => critical("login", format!("{user} logged in from {ip} with a new key: {key}")),
                })
            }
        }
    }
    fn known(&self, ip: &str) -> bool {
        self.attempts.accepted(ip) || self.state.logins.iter().any(|l| l.split(' ').nth(1) == Some(ip))
    }
    fn sign_in(&mut self, SignIn { time, ip, user, code }: SignIn) -> Result<()> {
        self.state.signin = self.state.signin.max(time);
        self.attempts.add_web(&ip, time);
        self.tries.push(&ip, time, &user, if code { "code" } else { "password" });
        if time < self.signins_live {
            return Ok(());
        }
        if code && !self.known(&ip) {
            return self.record(critical("signin", format!("Someone at {ip} entered the right password for Fjord, but a wrong code. If it was not you, change the password")));
        }
        self.signins += 1;
        if self.signins > SIGNIN_EVENTS {
            return Ok(());
        }
        let name = if user.is_empty() { "an unknown user".into() } else { format!("\"{user}\"") };
        self.record(info("signin", format!("Failed sign-in to Fjord as {name} from {ip}, wrong {}", if code { "code" } else { "password" })))
    }
    /// Anyone who has logged in before is never blocked, however often they fail.
    fn block(&mut self, ip: &str, time: u64) -> Result<()> {
        let address = ip.parse().ok();
        let allowed = address.is_some_and(|ip: Ipv4Addr| self.state.allowed.contains_key(&ip));
        let forgiven = address.and_then(|ip| self.state.forgiven.get(&ip));
        if allowed || self.known(ip) || self.attempts.recent(ip, time, forgiven) < block::LIMIT {
            return Ok(());
        }
        let result = self.blocker.block(ip).map(|new| self.blocked += u64::from(new));
        self.blocking(result)
    }
    fn blocking(&mut self, result: Result<()>) -> Result<()> {
        let failed = result.is_err();
        if let Err(e) = result {
            eprintln!("block: {e}");
            if !self.blocking_failed {
                self.record(critical("guard", "Cannot block addresses. Failed logins are only counted"))?;
            }
        }
        self.blocking_failed = failed;
        Ok(())
    }
    fn refresh_blocks(&mut self) -> Result<()> {
        let result = self.blocker.refresh();
        self.blocking(result)?;
        let hour = wire::now() / 3600;
        self.state.forgiven.retain(|_, f| f.hour + 24 > hour);
        self.publish_blocks()
    }
    fn publish_blocks(&self) -> Result<()> {
        self.blocker.save(&self.config.public.join("blocked.json"), self.config.group)?;
        let (allowed, forgiven) = (self.config.public.join("allowed.json"), self.config.public.join("forgiven.json"));
        wire::save(&allowed, &self.state.allowed, 0o640)?;
        chown(allowed, None, Some(self.config.group))?;
        wire::save(&forgiven, &self.state.forgiven, 0o640)?;
        Ok(chown(forgiven, None, Some(self.config.group))?)
    }
    /// A change made in Fjord.
    fn control(&mut self, request: Request) -> Result<()> {
        let now = wire::now();
        let text = match request {
            Request::Unblock(ip) => {
                self.blocker.unblock(ip)?;
                let forgiven = self.attempts.forgive(&ip.to_string(), now);
                self.state.forgiven.insert(ip, forgiven);
                format!("{ip} was unblocked in Fjord")
            }
            Request::Allow(ip) => {
                if self.state.allowed.len() >= ALLOWED_LIMIT {
                    return Err("The allowed list is full".into());
                }
                self.blocker.unblock(ip)?;
                self.state.allowed.entry(ip).or_insert(now);
                format!("{ip} was added to the always allowed list in Fjord")
            }
            Request::Disallow(ip) => {
                self.state.allowed.remove(&ip);
                format!("{ip} was removed from the always allowed list in Fjord")
            }
        };
        self.record(info("block", text))?;
        wire::save(&self.state_file(), &self.state, 0o600)?;
        self.publish_blocks()
    }
    fn failed_logins(&mut self) -> Result<()> {
        self.signins = 0;
        let ((count, addresses), blocked) = (std::mem::take(&mut self.failed), std::mem::take(&mut self.blocked));
        if count == 0 {
            return Ok(());
        }
        self.record(info("login", format!("{count} failed login attempts from {} addresses in the last hour, {blocked} newly blocked", addresses.len())))
    }
    fn files(&mut self, updating: bool) -> Result<()> {
        let now = host::snapshot();
        if let Some(before) = self.state.files.replace(now) {
            for finding in host::compare(&before, self.state.files.as_ref().unwrap_or(&before), updating) {
                self.record(finding)?;
            }
        }
        Ok(())
    }
    fn ports(&mut self) -> Result<()> {
        let now = host::ports();
        let Some(known) = &mut self.state.ports else {
            self.state.ports = Some(now);
            return Ok(());
        };
        // Closed ports stay known, or every container restart would alert.
        let new: Vec<_> = now.difference(known).cloned().collect();
        known.extend(new.iter().cloned());
        for port in new {
            self.record(critical("port", format!("New open port {} on {}", port.port, port.ip)))?;
        }
        Ok(())
    }
    /// Also runs with nothing to send, so the relay knows this side is alive.
    fn deliver(&mut self) -> Result<()> {
        let events: Vec<Event> = self.state.pending.iter().take(100).cloned().collect();
        let count = events.len();
        let line = wire::seal(&self.key, &Batch { host: self.config.host.clone(), sent: wire::now(), events })?;
        let mut stream = TcpStream::connect_timeout(&self.config.relay, Duration::from_secs(5))?;
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        stream.set_write_timeout(Some(Duration::from_secs(5)))?;
        stream.write_all(line.as_bytes())?;
        let mut answer = String::new();
        BufReader::new(stream.take(64)).read_line(&mut answer)?;
        if answer != "ok\n" {
            return Err("the relay did not confirm".into());
        }
        self.state.pending.drain(..count);
        Ok(())
    }
    fn status(&self, delivered: u64) -> Result<()> {
        let path = self.config.public.join("status.json");
        let status = serde_json::json!({"checked": wire::now(), "delivered": delivered, "pending": self.state.pending.len()});
        wire::save(&path, &status, 0o640)?;
        Ok(chown(path, None, Some(self.config.group))?)
    }
}

fn sources(config: &Config, cursor: Option<String>, alive: u64, signin: u64, tx: mpsc::SyncSender<Signal>) {
    let (command, sender) = (config.journal.clone(), tx.clone());
    thread::spawn(move || {
        let mut cursor = cursor;
        loop {
            let result = journal::follow(&command, cursor.clone().as_deref(), |entry, time, at| {
                cursor = Some(at.clone());
                let _ = sender.send(Signal::Journal(entry, time, at));
            });
            eprintln!("journal: {:?}", result.err());
            thread::sleep(Duration::from_secs(5));
        }
    });
    let (socket, sender) = (config.docker.clone(), tx.clone());
    thread::spawn(move || {
        let mut since = if alive == 0 { wire::now() } else { alive };
        loop {
            let started = wire::now();
            let result = docker::follow(&socket, since, |finding| {
                let _ = sender.send(Signal::Found(finding));
            });
            eprintln!("docker: {:?}", result.err());
            since = started.max(wire::now().saturating_sub(10));
            thread::sleep(Duration::from_secs(5));
        }
    });
    let (socket, sender) = (config.docker.clone(), tx.clone());
    thread::spawn(move || {
        let mut since = if signin == 0 { wire::now().saturating_sub(30 * 86400) } else { signin + 1 };
        loop {
            let result = signin::follow(&socket, since, |found| {
                since = since.max(found.time + 1);
                let _ = sender.send(Signal::SignIn(found));
            });
            eprintln!("signin: {:?}", result.err());
            thread::sleep(Duration::from_secs(15));
        }
    });
    thread::spawn(move || {
        let mut shells = host::Shells::default();
        loop {
            for finding in shells.check() {
                let _ = tx.send(Signal::Found(finding));
            }
            thread::sleep(Duration::from_secs(1));
        }
    });
}

pub fn run(config: Config) -> Result<()> {
    fs::create_dir_all(&config.state)?;
    let key = wire::key(&config.key)?;
    let state: State = wire::load(&config.state.join("state.json"))?;
    let (tx, rx) = mpsc::sync_channel(4096);
    control::listen(&config.public.join("control.sock"), config.group, tx.clone())?;
    sources(&config, state.cursor.clone(), state.alive, state.signin, tx);
    let signins_live = if state.signin == 0 { wire::now() } else { 0 };
    let (attempts_file, tries_file) = (config.public.join("attempts.json"), config.public.join("tries.json"));
    let (mut attempts, mut tries) = (wire::load(&attempts_file)?, wire::load(&tries_file)?);
    if !attempts_file.exists() || !tries_file.exists() {
        let past = Attempts::history(&config.journal)?;
        if !attempts_file.exists() {
            attempts = past.0;
        }
        if !tries_file.exists() {
            tries = past.1;
        }
    }
    let blocker = Blocker::new(config.nft.clone());
    let mut watch = Watch { config, key, state, failed: Default::default(), attempts, tries, blocker, blocked: 0, signins: 0, signins_live, blocking_failed: false };
    watch.attempts.save(&attempts_file, watch.config.group)?;
    watch.tries.save(&tries_file, watch.config.group)?;
    // Also reveals a quick stop and start that the silence check would miss.
    watch.record(critical("guard", "Security monitoring started"))?;
    let (mut checked, mut sent, mut hour) = (None::<Instant>, None::<Instant>, Instant::now());
    let (mut delivered, mut update_seen) = (0, None::<Instant>);
    let mut blocks_read = None::<Instant>;
    let (mut counted, mut stored) = (false, Instant::now());
    let due = |last: Option<Instant>, seconds| last.is_none_or(|t| t.elapsed() >= Duration::from_secs(seconds));
    loop {
        let mut dirty = false;
        let first = rx.recv_timeout(Duration::from_secs(1));
        if matches!(first, Err(mpsc::RecvTimeoutError::Disconnected)) {
            return Err("all watchers stopped".into());
        }
        for signal in first.into_iter().chain(rx.try_iter().take(1000)) {
            dirty = true;
            match signal {
                Signal::Found(finding) => watch.record(finding)?,
                Signal::SignIn(found) => {
                    watch.sign_in(found)?;
                    counted = true;
                }
                Signal::Control(request, reply) => {
                    let result = watch.control(request);
                    let _ = reply.try_send(result.map_or_else(|e| e.to_string(), |()| "ok".into()));
                }
                Signal::Journal(entry, time, cursor) => {
                    if let Some(entry) = entry.as_ref().filter(|_| time >= watch.attempts.live) {
                        watch.attempts.add(entry, time);
                        counted = true;
                        if let Entry::FailedLogin { ip, .. } = entry {
                            watch.block(ip, time)?;
                        }
                    }
                    if let Some(entry) = entry.as_ref().filter(|_| time >= watch.tries.live) {
                        watch.tries.add(entry, time);
                    }
                    entry.map_or(Ok(()), |e| watch.entry(e))?;
                    if !cursor.is_empty() {
                        watch.state.cursor = Some(cursor);
                    }
                }
            }
        }
        if due(checked, 10) {
            if host::updating() {
                update_seen = Some(Instant::now());
            }
            watch.files(!due(update_seen, 60))?;
            watch.ports()?;
            watch.state.alive = wire::now();
            checked = Some(Instant::now());
            dirty = true;
        }
        if due(blocks_read, 30) {
            watch.refresh_blocks()?;
            blocks_read = Some(Instant::now());
            dirty = true;
        }
        if hour.elapsed() >= Duration::from_secs(3600) {
            watch.failed_logins()?;
            hour = Instant::now();
        }
        if counted && stored.elapsed() >= Duration::from_secs(30) {
            watch.attempts.save(&attempts_file, watch.config.group)?;
            watch.tries.save(&tries_file, watch.config.group)?;
            (counted, stored) = (false, Instant::now());
        }
        // Save first: an alert must survive a crash while sending.
        if dirty {
            wire::save(&watch.state_file(), &watch.state, 0o600)?;
        }
        let wait = if watch.state.pending.is_empty() { 60 } else { 5 };
        if due(sent, wait) || dirty && !watch.state.pending.is_empty() && due(sent, 1) {
            match watch.deliver() {
                Ok(()) => delivered = wire::now(),
                Err(e) => eprintln!("relay: {e}"),
            }
            sent = Some(Instant::now());
            wire::save(&watch.state_file(), &watch.state, 0o600)?;
            watch.status(delivered)?;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn watch(name: &str) -> Watch {
        let dir = std::env::temp_dir().join(format!("guard-{name}-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let group = std::os::unix::fs::MetadataExt::gid(&fs::metadata(&dir).unwrap());
        let config = Config { host: "vps".into(), relay: "127.0.0.1:1".parse().unwrap(), key: String::new(), state: dir.clone(), public: dir, group, docker: String::new(), journal: vec![], nft: vec!["/bin/true".into()] };
        let (blocker, signins_live) = (Blocker::new(config.nft.clone()), 0);
        Watch { config, key: [1; 32], state: State::default(), failed: Default::default(), attempts: Default::default(), tries: Default::default(), blocker, blocked: 0, signins: 0, signins_live, blocking_failed: false }
    }
    fn login(watch: &mut Watch, ip: &str, key: &str) -> usize {
        let before = watch.state.pending.len();
        watch.entry(Entry::Login { user: "anna".into(), ip: ip.into(), key: key.into() }).unwrap();
        watch.state.pending.len() - before
    }
    #[test]
    fn only_new_logins_alert() {
        let mut w = watch("logins");
        assert_eq!(login(&mut w, "192.0.2.1", "A"), 1);
        assert_eq!(login(&mut w, "192.0.2.1", "A"), 0);
        assert_eq!(login(&mut w, "192.0.2.2", "A"), 1);
        assert_eq!(login(&mut w, "192.0.2.1", "B"), 1);
        assert!(w.state.pending[1].text.contains("new address"));
        assert!(w.state.pending[2].text.contains("new key"));
    }
    #[test]
    fn failed_logins_are_counted_not_sent() {
        let mut w = watch("failed");
        for ip in ["1.1.1.1", "1.1.1.1", "2.2.2.2"] {
            w.entry(Entry::FailedLogin { user: "root".into(), ip: ip.into() }).unwrap();
        }
        w.failed_logins().unwrap();
        assert!(w.state.pending.is_empty());
        let log = fs::read_to_string(w.config.public.join("events.jsonl")).unwrap();
        assert!(log.lines().last().unwrap().contains("3 failed login attempts from 2 addresses"));
    }
    fn fail(watch: &mut Watch, ip: &str, times: u64) {
        for _ in 0..times {
            watch.attempts.add(&Entry::FailedLogin { user: "root".into(), ip: ip.into() }, 5000 * 3600);
            watch.block(ip, 5000 * 3600).unwrap();
        }
    }
    #[test]
    fn hammering_is_blocked_but_not_known_addresses() {
        let mut w = watch("block");
        fail(&mut w, "198.51.100.1", block::LIMIT - 1);
        assert!(w.blocker.until.is_empty());
        fail(&mut w, "198.51.100.1", 3);
        assert_eq!((w.blocker.until.len(), w.blocked), (1, 1));
        login(&mut w, "192.0.2.1", "A");
        w.attempts.add(&Entry::Login { user: "anna".into(), ip: "192.0.2.2".into(), key: "A".into() }, 5000 * 3600);
        fail(&mut w, "192.0.2.1", 50);
        fail(&mut w, "192.0.2.2", 50);
        assert_eq!(w.blocker.until.len(), 1);
    }
    #[test]
    fn unblocked_and_allowed_in_fjord() {
        let mut w = watch("control");
        let (a, b): (Ipv4Addr, Ipv4Addr) = ("198.51.100.1".parse().unwrap(), "198.51.100.2".parse().unwrap());
        // Forgiving uses the real clock, so these attempts must too.
        let fail = |w: &mut Watch, ip: Ipv4Addr, times: u64| {
            for _ in 0..times {
                w.attempts.add(&Entry::FailedLogin { user: "root".into(), ip: ip.to_string() }, wire::now());
                w.block(&ip.to_string(), wire::now()).unwrap();
            }
            w.blocker.until.contains_key(&ip)
        };
        assert!(fail(&mut w, a, 9) && fail(&mut w, b, 9));
        w.control(Request::Unblock(a)).unwrap();
        assert!(!fail(&mut w, a, block::LIMIT - 1), "it must start from zero");
        assert!(fail(&mut w, a, 1), "and be blocked again if it continues");
        w.control(Request::Allow(b)).unwrap();
        assert!(!fail(&mut w, b, 50));
        w.control(Request::Disallow(b)).unwrap();
        assert!(fail(&mut w, b, 1));
        assert!(w.state.pending.is_empty());
    }
    #[test]
    fn a_right_password_with_a_wrong_code_alerts() {
        let mut w = watch("signin");
        let mut fail = |ip: &str, code| {
            w.sign_in(SignIn { time: wire::now(), ip: ip.into(), user: "fjord".into(), code }).unwrap();
            w.state.pending.len()
        };
        assert_eq!((fail("198.51.100.1", false), fail("198.51.100.1", true)), (0, 1));
        login(&mut w, "192.0.2.1", "A");
        let before = w.state.pending.len();
        w.sign_in(SignIn { time: wire::now(), ip: "192.0.2.1".into(), user: "fjord".into(), code: true }).unwrap();
        assert_eq!(w.state.pending.len(), before, "a known address only mistyped");
        assert_eq!(w.tries.addresses["198.51.100.1"].len(), 2);
        // Failed sign-ins on the page do not count towards the SSH block.
        assert_eq!(w.attempts.recent("198.51.100.1", wire::now(), None), 0);
    }
    #[test]
    fn old_state_still_loads() {
        let state: State = serde_json::from_str(r#"{"next":7,"cursor":"c","alive":1,"logins":["a b c"],"ports":[],"files":null,"pending":[]}"#).unwrap();
        assert!(state.next == 7 && state.allowed.is_empty());
    }
    #[test]
    fn a_broken_firewall_alerts_once() {
        let mut w = watch("broken");
        w.blocker = Blocker::new(vec!["/bin/false".into()]);
        fail(&mut w, "198.51.100.1", 20);
        assert_eq!(w.state.pending.len(), 1);
    }
    #[test]
    fn unreachable_relay_keeps_alerts() {
        let mut w = watch("offline");
        w.record(critical("test", "x")).unwrap();
        assert!(w.deliver().is_err());
        assert_eq!(w.state.pending.len(), 1);
    }
}
