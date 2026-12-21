//! Login attempts per hour and address, for Fjord's charts.
use crate::{Result, journal::Entry, wire};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, os::unix::fs::chown, path::Path, process::Command};

const DAYS: u64 = 30;
const OTHER: &str = "other";

#[derive(Default, Serialize, Deserialize)]
pub struct Hour {
    failed: BTreeMap<String, u64>,
    accepted: BTreeMap<String, u64>,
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
            Entry::FailedLogin { ip } => (ip, true),
            Entry::Login { ip, .. } => (ip, false),
            Entry::Report(_) => return,
        };
        let hour = self.hours.entry(time / 3600).or_default();
        let counts = if failed { &mut hour.failed } else { &mut hour.accepted };
        *counts.entry(ip.clone()).or_default() += 1;
    }
    /// Failed logins from this address in the day up to `time`.
    pub fn recent(&self, ip: &str, time: u64) -> u64 {
        let hour = time / 3600;
        self.hours.range(hour.saturating_sub(23)..=hour).filter_map(|(_, counts)| counts.failed.get(ip)).sum()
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
    pub fn history(command: &[String]) -> Result<Self> {
        let mut attempts = Attempts { live: wire::now(), ..Default::default() };
        let (program, args) = command.split_first().ok_or("journal command is empty")?;
        let args = args.iter().filter(|a| *a != "-f");
        let output = Command::new(program).args(args).arg(format!("--since=-{DAYS}d")).output()?;
        for line in output.stdout.split(|b| *b == b'\n') {
            let Ok(value) = serde_json::from_slice(line) else { continue };
            let time = crate::journal::time(&value);
            if let Some(entry) = crate::journal::parse(&value).filter(|_| time < attempts.live) {
                attempts.add(&entry, time);
            }
        }
        attempts.trim(attempts.live);
        Ok(attempts)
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
            a.add(&Entry::FailedLogin { ip: "x".into() }, now - hours * 3600);
        }
        assert_eq!((a.recent("x", now), a.recent("y", now)), (3, 0));
    }
    #[test]
    fn trimming_keeps_totals_and_the_busiest() {
        let mut a = Attempts::default();
        let now = 5000 * 3600;
        for i in 0..100u64 {
            for _ in 0..=i {
                a.add(&Entry::FailedLogin { ip: format!("ip{i}") }, now - 72 * 3600);
            }
        }
        a.add(&Entry::FailedLogin { ip: "old".into() }, now - 31 * 86400);
        a.trim(now);
        a.trim(now);
        assert_eq!(a.hours.len(), 1);
        let failed = &a.hours[&(5000 - 72)].failed;
        assert_eq!((failed.len(), failed.values().sum::<u64>(), failed["ip99"]), (21, 5050, 100));
    }
}
