//! Runs away from the VPS: receives events, notices silence, sends to Signal.
use crate::{
    Result,
    wire::{self, Event},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::VecDeque,
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    path::PathBuf,
    process::{Command, Stdio},
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

const PER_MESSAGE: usize = 10;
const QUEUE_LIMIT: usize = 5000;

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    listen: SocketAddr,
    key: String,
    state: PathBuf,
    /// signal-cli and any global options.
    signal: Vec<String>,
    account: String,
    /// Name of a Signal group with only this account in it. Created if missing.
    #[serde(default)]
    group: Option<String>,
    #[serde(default = "silence")]
    silence_seconds: u64,
}
fn silence() -> u64 {
    300
}

#[derive(Default, Serialize, Deserialize)]
struct State {
    host: String,
    last_id: u64,
    seen: u64,
    silent: bool,
    #[serde(default)]
    group: Option<String>,
    queue: VecDeque<String>,
}

struct Relay {
    config: Config,
    key: [u8; 32],
    state: Mutex<State>,
    created: AtomicBool,
}

impl Relay {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
    fn save(&self, state: &State) -> Result<()> {
        wire::save(&self.config.state.join("relay.json"), state, 0o600)
    }
    fn receive(&self, stream: TcpStream) -> Result<()> {
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        stream.set_write_timeout(Some(Duration::from_secs(5)))?;
        let mut line = String::new();
        BufReader::new((&stream).take(1 << 20)).read_line(&mut line)?;
        let now = wire::now();
        let batch = wire::open(&self.key, &line, now)?;
        {
            let mut state = self.state();
            state.accept(batch.host, batch.events, now);
            self.save(&state)?;
        }
        Ok((&stream).write_all(b"ok\n")?)
    }
    fn signal(&self, args: &[&str], input: Option<&str>) -> Result<String> {
        let (program, global) = self.config.signal.split_first().ok_or("signal command is empty")?;
        let mut child = Command::new(program)
            .args(global)
            .args(["--output", "json", "-a", &self.config.account])
            .args(args)
            .stdin(if input.is_some() { Stdio::piped() } else { Stdio::null() })
            // Output can hold private messages and group names. Never log it.
            .stdout(Stdio::piped())
            .spawn()?;
        let mut stdout = child.stdout.take().ok_or("signal-cli has no output")?;
        let reader = thread::spawn(move || {
            let mut text = String::new();
            stdout.read_to_string(&mut text).map(|_| text)
        });
        if let (Some(mut stdin), Some(text)) = (child.stdin.take(), input) {
            stdin.write_all(text.as_bytes())?;
        }
        let deadline = Instant::now() + Duration::from_secs(90);
        while Instant::now() < deadline {
            if let Some(status) = child.try_wait()? {
                if !status.success() {
                    return Err(format!("signal-cli {}: {status}", args[0]).into());
                }
                return Ok(reader.join().map_err(|_| "could not read signal-cli")??);
            }
            thread::sleep(Duration::from_millis(100));
        }
        child.kill()?;
        child.wait()?;
        Err("signal-cli took too long".into())
    }
    /// Finds or creates the group, once. The ID is then kept.
    fn group(&self) -> Result<Option<String>> {
        let Some(name) = &self.config.group else { return Ok(None) };
        if let Some(id) = self.state().group.clone() {
            return Ok(Some(id));
        }
        let find = || Ok::<_, Box<dyn std::error::Error + Send + Sync>>(own_group(&self.signal(&["listGroups", "--detailed"], None)?, name));
        let mut id = find()?;
        if id.is_none() {
            // At most one try per start, so a misunderstanding cannot create many groups.
            if self.created.swap(true, Ordering::Relaxed) {
                return Err("already tried to create the Signal group".into());
            }
            self.signal(&["updateGroup", "--name", name, "--description", "Security alerts from Fjord"], None)?;
            id = find()?;
        }
        let id = id.ok_or("the new Signal group did not appear")?;
        let mut state = self.state();
        state.group = Some(id.clone());
        self.save(&state)?;
        Ok(Some(id))
    }
    fn send(&self, text: &str) -> Result<()> {
        // A problem with the group must not hold back an alert.
        let group = self.group().unwrap_or_else(|e| {
            eprintln!("group: {e}");
            None
        });
        // Without --notify-self this becomes a silent note to self.
        let base = ["send", "--notify-self", "--message-from-stdin"];
        if let Some(id) = &group {
            match self.signal(&[&base[..], &["--group-id", id]].concat(), Some(text)) {
                Ok(_) => return Ok(()),
                Err(e) => eprintln!("group: {e}"),
            }
        }
        self.signal(&[&base[..], &[&self.config.account]].concat(), Some(text)).map(drop)
    }
}

/// Only a group with a single member counts: others must never see alerts.
fn own_group(list: &str, name: &str) -> Option<String> {
    let groups: Vec<serde_json::Value> = serde_json::from_str(list).ok()?;
    let own = groups.iter().find(|g| {
        let count = |field: &str| g[field].as_array().map_or(0, Vec::len);
        g["name"] == name && g["isMember"] == true && count("members") == 1 && count("pendingMembers") == 0 && g["groupInviteLink"].is_null()
    })?;
    own["id"].as_str().map(Into::into)
}

impl State {
    fn push(&mut self, line: String) {
        if self.queue.len() < QUEUE_LIMIT {
            self.queue.push_back(line);
        }
    }
    fn accept(&mut self, host: String, events: Vec<Event>, now: u64) {
        if self.silent {
            self.push(format!("{host} is reporting again after {} minutes", now.saturating_sub(self.seen) / 60));
        }
        self.host = host;
        self.silent = false;
        self.seen = now;
        for event in events {
            // A retry after a lost confirmation repeats IDs.
            if event.id > self.last_id {
                self.last_id = event.id;
                self.push(format!("{} {}", clock(event.time), event.text));
            }
        }
    }
    fn check_silence(&mut self, now: u64, limit: u64) -> bool {
        if self.silent || self.seen == 0 || now.saturating_sub(self.seen) < limit {
            return false;
        }
        self.silent = true;
        self.push(format!("No contact with {} for {} minutes. It may be down, offline or tampered with.", self.host, limit / 60));
        true
    }
    fn message(&self) -> Option<(String, usize)> {
        let count = self.queue.len().min(PER_MESSAGE);
        let lines: Vec<&str> = self.queue.iter().take(count).map(String::as_str).collect();
        let more = self.queue.len() - count;
        let more = if more > 0 { format!("\n({more} more follow)") } else { String::new() };
        (count > 0).then(|| (format!("⚠️ {}\n{}{more}", self.host, lines.join("\n")), count))
    }
}

/// Uses the system's timezone rather than adding a date library.
fn clock(time: u64) -> String {
    let output = Command::new("date").args([&format!("-d@{time}"), "+%H:%M"]).output();
    output.ok().filter(|o| o.status.success()).map_or_else(|| time.to_string(), |o| String::from_utf8_lossy(&o.stdout).trim().into())
}

pub fn test(config: Config) -> Result<()> {
    let relay = Relay { key: wire::key(&config.key)?, config, state: Default::default(), created: Default::default() };
    relay.send("Fjord guard test. If your phone notified you, alerts will too.")
}

pub fn run(config: Config) -> Result<()> {
    fs::create_dir_all(&config.state)?;
    let mut state: State = wire::load(&config.state.join("relay.json"))?;
    if state.seen > 0 && !state.silent {
        // Time spent switched off is not silence from the VPS.
        state.seen = wire::now();
    }
    let listener = TcpListener::bind(config.listen)?;
    let relay = Arc::new(Relay { key: wire::key(&config.key)?, config, state: Mutex::new(state), created: Default::default() });
    let receiver = relay.clone();
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            if let Err(e) = receiver.receive(stream) {
                eprintln!("rejected: {e}");
            }
        }
    });
    let (mut retry, mut synced) = (Instant::now(), None::<Instant>);
    loop {
        thread::sleep(Duration::from_secs(2));
        let message = {
            let mut state = relay.state();
            if state.check_silence(wire::now(), relay.config.silence_seconds) {
                relay.save(&state)?;
            }
            state.message()
        };
        if let Some((text, count)) = message.filter(|_| Instant::now() >= retry) {
            match relay.send(&text) {
                Ok(()) => {
                    let mut state = relay.state();
                    state.queue.drain(..count);
                    relay.save(&state)?;
                    // Gives a burst time to gather into one message.
                    retry = Instant::now() + Duration::from_secs(5);
                }
                Err(e) => {
                    eprintln!("{e}");
                    retry = Instant::now() + Duration::from_secs(30);
                }
            }
        } else if synced.is_none_or(|t| t.elapsed() >= Duration::from_secs(3600)) {
            // Signal expects linked devices to fetch messages regularly.
            if let Err(e) = relay.signal(&["receive", "--timeout", "5", "--ignore-attachments", "--ignore-stories"], None) {
                eprintln!("sync: {e}");
            }
            synced = Some(Instant::now());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::Level;
    #[test]
    fn only_a_private_group_is_used() {
        let list = |members: &str, extra: &str| format!(r#"[{{"id":"x","name":"Other","isMember":true,"members":[{{}}]}},{{"id":"y=","name":"Fjord","isMember":true,"members":{members}{extra}}}]"#);
        assert_eq!(own_group(&list("[{}]", r#","pendingMembers":[],"groupInviteLink":null"#), "Fjord"), Some("y=".into()));
        assert_eq!(own_group(&list("[{},{}]", ""), "Fjord"), None);
        assert_eq!(own_group(&list("[{}]", r#","pendingMembers":[{}]"#), "Fjord"), None);
        assert_eq!(own_group(&list("[{}]", r#","groupInviteLink":"https://signal.group/x""#), "Fjord"), None);
        assert_eq!(own_group("", "Fjord"), None);
    }
    fn event(id: u64) -> Event {
        Event { id, time: 0, level: Level::Critical, kind: "test".into(), text: format!("event {id}") }
    }
    #[test]
    fn retries_do_not_repeat_alerts() {
        let mut s = State::default();
        s.accept("vps".into(), vec![event(1), event(2)], 100);
        s.accept("vps".into(), vec![event(1), event(2), event(3)], 105);
        assert_eq!(s.queue.len(), 3);
    }
    #[test]
    fn silence_alerts_once_and_recovers() {
        let mut s = State::default();
        assert!(!s.check_silence(9999, 300));
        s.accept("vps".into(), vec![], 1000);
        assert!(!s.check_silence(1299, 300));
        assert!(s.check_silence(1300, 300));
        assert!(!s.check_silence(2000, 300));
        s.accept("vps".into(), vec![], 1600);
        assert_eq!(s.queue.back().unwrap(), "vps is reporting again after 10 minutes");
    }
    #[test]
    fn bursts_are_grouped() {
        let mut s = State::default();
        s.accept("vps".into(), (1..=25).map(event).collect(), 100);
        let (text, count) = s.message().unwrap();
        assert_eq!(count, 10);
        assert!(text.ends_with("(15 more follow)"));
    }
}
