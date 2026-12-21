//! Login attempts per hour and address, for Fjord's charts.
use crate::{Result, journal::Entry, wire};
use serde::{Deserialize, Serialize};
use std::{collections::{BTreeMap, VecDeque}, os::unix::fs::chown, path::Path, process::Command};

const DAYS: u64 = 30;
const OTHER: &str = "other";

#[derive(Default, Serialize, Deserialize)]
pub struct Hour {
    failed: BTreeMap<String, u64>,
    accepted: BTreeMap<String, u64>,
    /// Failed sign-ins on Fjord's own page.
    #[serde(default)]
    web: BTreeMap<String, u64>,
}

#[derive(Default, Serialize, Deserialize)]
pub struct Attempts {
    /// Everything before this came from the journal's history.
    pub live: u64,
    pub hours: BTreeMap<u64, Hour>,
}

impl Attempts {
    pub fn add(&mut self, entry: &Entry, time: u64) {
        let (ip, failed) = match entry {
            Entry::FailedLogin { ip, .. } => (ip, true),
            Entry::Login { ip, .. } => (ip, false),
            Entry::Report(_) => return,
        };
        let hour = self.hours.entry(time / 3600).or_default();
        let counts = if failed { &mut hour.failed } else { &mut hour.accepted };
        *counts.entry(ip.clone()).or_default() += 1;
    }
    pub fn add_web(&mut self, ip: &str, time: u64) {
        let web = &mut self.hours.entry(time / 3600).or_default().web;
        let name = if web.len() < 200 || web.contains_key(ip) { ip } else { OTHER };
        *web.entry(name.into()).or_default() += 1;
    }
    /// Failed logins from this address in the day up to `time`, not counting forgiven ones.
    pub fn recent(&self, ip: &str, time: u64, forgiven: Option<&Forgiven>) -> u64 {
        let hour = time / 3600;
        let first = hour.saturating_sub(23).max(forgiven.map_or(0, |f| f.hour)).min(hour);
        let count: u64 = self.hours.range(first..=hour).filter_map(|(_, counts)| counts.failed.get(ip)).sum();
        count.saturating_sub(forgiven.map_or(0, |f| f.count))
    }
    /// Everything up to now, so that a removed block starts from zero.
    pub fn forgive(&self, ip: &str, time: u64) -> Forgiven {
        let hour = time / 3600;
        Forgiven { hour, count: self.hours.get(&hour).and_then(|h| h.failed.get(ip)).copied().unwrap_or_default() }
    }
    pub fn accepted(&self, ip: &str) -> bool {
        self.hours.values().any(|counts| counts.accepted.contains_key(ip))
    }
    /// Keeps the file small: the busiest addresses, fewer for older hours.
    pub fn trim(&mut self, now: u64) {
        let hour = now / 3600;
        self.hours.retain(|h, _| h + DAYS * 24 > hour);
        for (h, counts) in &mut self.hours {
            let keep = if h + 48 > hour { 200 } else { 20 };
            if counts.failed.len() > keep + 1 {
                let mut all: Vec<_> = std::mem::take(&mut counts.failed).into_iter().collect();
                all.sort_by_key(|(ip, n)| (ip == OTHER, std::cmp::Reverse(*n)));
                let rest: u64 = all.split_off(keep).iter().map(|(_, n)| n).sum();
                counts.failed = all.into_iter().collect();
                counts.failed.insert(OTHER.into(), rest);
            }
        }
    }
    /// Reads past attempts once, so the charts do not start empty.
    pub fn history(command: &[String]) -> Result<(Self, Tries)> {
        let mut attempts = Attempts { live: wire::now(), ..Default::default() };
        let mut tries = Tries { live: attempts.live, ..Default::default() };
        let (program, args) = command.split_first().ok_or("journal command is empty")?;
        let args = args.iter().filter(|a| *a != "-f");
        let output = Command::new(program).args(args).arg(format!("--since=-{DAYS}d")).output()?;
        for line in output.stdout.split(|b| *b == b'\n') {
            let Ok(value) = serde_json::from_slice(line) else { continue };
            let time = crate::journal::time(&value);
            if let Some(entry) = crate::journal::parse(&value).filter(|_| time < attempts.live) {
                attempts.add(&entry, time);
                tries.add(&entry, time);
            }
        }
        attempts.trim(attempts.live);
        Ok((attempts, tries))
    }
    pub fn save(&mut self, path: &Path, group: u32) -> Result<()> {
        self.trim(wire::now());
        wire::save(path, self, 0o640)?;
        Ok(chown(path, None, Some(group))?)
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Forgiven {
    pub hour: u64,
    count: u64,
}

const TRIES: usize = 20;
const ADDRESSES: usize = 2000;

/// The last part is `ssh`, or `password` or `code` on Fjord's own page.
type Try = (u64, String, String);

/// The latest failed logins per address, to show why it was blocked.
#[derive(Default, Serialize, Deserialize)]
pub struct Tries {
    pub live: u64,
    /// Time, username and what failed, oldest first.
    pub addresses: BTreeMap<String, VecDeque<Try>>,
}

impl Tries {
    pub fn add(&mut self, entry: &Entry, time: u64) {
        let Entry::FailedLogin { user, ip } = entry else { return };
        self.push(ip, time, user, "ssh");
    }
    pub fn push(&mut self, ip: &str, time: u64, user: &str, what: &str) {
        let list = self.addresses.entry(ip.into()).or_default();
        list.push_back((time, user.into(), what.into()));
        if list.len() > TRIES {
            list.pop_front();
        }
    }
    fn trim(&mut self, now: u64) {
        let last = |list: &VecDeque<Try>| list.back().map_or(0, |(time, ..)| *time);
        self.addresses.retain(|_, list| last(list) + DAYS * 86400 > now);
        if self.addresses.len() > ADDRESSES {
            let mut times: Vec<_> = self.addresses.values().map(last).collect();
            times.sort_unstable();
            let oldest = times[times.len() - ADDRESSES];
            self.addresses.retain(|_, list| last(list) >= oldest);
        }
    }
    pub fn save(&mut self, path: &Path, group: u32) -> Result<()> {
        self.trim(wire::now());
        wire::save(path, self, 0o640)?;
        Ok(chown(path, None, Some(group))?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn recent_covers_one_day() {
        let (mut a, now) = (Attempts::default(), 5000 * 3600);
        for hours in [0, 5, 23, 24, 48] {
            a.add(&Entry::FailedLogin { user: "root".into(), ip: "x".into() }, now - hours * 3600);
        }
        assert_eq!((a.recent("x", now, None), a.recent("y", now, None)), (3, 0));
        let forgiven = a.forgive("x", now);
        assert_eq!(a.recent("x", now, Some(&forgiven)), 0);
        a.add(&Entry::FailedLogin { user: "root".into(), ip: "x".into() }, now);
        a.add(&Entry::FailedLogin { user: "root".into(), ip: "x".into() }, now + 3600);
        assert_eq!(a.recent("x", now + 3600, Some(&forgiven)), 2);
    }
    #[test]
    fn tries_keep_the_latest() {
        let mut t = Tries::default();
        for i in 0..30 {
            t.add(&Entry::FailedLogin { user: format!("u{i}"), ip: "x".into() }, 40 * 86400 + i);
        }
        t.add(&Entry::FailedLogin { user: "root".into(), ip: "old".into() }, 1);
        t.trim(40 * 86400);
        assert_eq!((t.addresses.len(), t.addresses["x"].len(), t.addresses["x"][0].1.as_str()), (1, TRIES, "u10"));
    }
    #[test]
    fn trimming_keeps_totals_and_the_busiest() {
        let mut a = Attempts::default();
        let now = 5000 * 3600;
        for i in 0..100u64 {
            for _ in 0..=i {
                a.add(&Entry::FailedLogin { user: "root".into(), ip: format!("ip{i}") }, now - 72 * 3600);
            }
        }
        a.add(&Entry::FailedLogin { user: "root".into(), ip: "old".into() }, now - 31 * 86400);
        a.trim(now);
        a.trim(now);
        assert_eq!(a.hours.len(), 1);
        let failed = &a.hours[&(5000 - 72)].failed;
        assert_eq!((failed.len(), failed.values().sum::<u64>(), failed["ip99"]), (21, 5050, 100));
    }
}
