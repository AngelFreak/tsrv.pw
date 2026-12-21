//! Follows the system journal for logins and privilege changes.
use crate::{Result, wire::{Finding, clean, critical}};
use serde_json::Value;
use std::{
    io::{BufRead, BufReader},
    process::{Command, Stdio},
};

#[derive(Debug, PartialEq)]
pub enum Entry {
    Login { user: String, ip: String, key: String },
    FailedLogin { user: String, ip: String },
    Report(Finding),
}

/// `_EXE` is recorded by journald from the kernel, so unlike the syslog tag it
/// cannot be set by whoever writes the message.
pub fn parse(entry: &Value) -> Option<Entry> {
    // journald leaves _EXE out when the process ended before it could look.
    // The service and program name also come from the kernel.
    let exe = entry["_EXE"].as_str().or_else(|| match entry["_COMM"].as_str()? {
        "sudo" => Some("/usr/bin/sudo"),
        "su" => Some("/usr/bin/su"),
        _ => (entry["_SYSTEMD_UNIT"] == "ssh.service" && entry["_UID"] == "0").then_some("/usr/sbin/sshd"),
    })?;
    let text = message(&entry["MESSAGE"])?;
    match exe {
        "/usr/lib/openssh/sshd-session" | "/usr/lib/openssh/sshd-auth" | "/usr/sbin/sshd" => ssh(&text),
        "/usr/bin/sudo" | "/usr/bin/sudo.ws" | "/usr/lib/cargo/bin/sudo" => sudo(&text),
        "/usr/bin/su" => su(&text),
        _ => None,
    }
}

/// When it was logged, in seconds.
pub fn time(entry: &Value) -> u64 {
    entry["__REALTIME_TIMESTAMP"].as_str().and_then(|t| t.parse::<u64>().ok()).unwrap_or_default() / 1_000_000
}

/// journald encodes messages that are not plain UTF-8 text as byte arrays.
fn message(value: &Value) -> Option<String> {
    if let Some(text) = value.as_str() {
        return Some(text.into());
    }
    let bytes: Vec<u8> = value.as_array()?.iter().filter_map(|b| b.as_u64().map(|b| b as u8)).collect();
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

fn ssh(text: &str) -> Option<Entry> {
    if let Some(rest) = text.strip_prefix("Accepted ") {
        // METHOD for USER from IP port N ssh2[: TYPE FINGERPRINT]
        let (method, rest) = rest.split_once(" for ")?;
        let (user, rest) = rest.split_once(" from ")?;
        let ip = rest.split(' ').next()?;
        let key = rest.split_once("ssh2: ").map_or(method, |(_, key)| key);
        return Some(Entry::Login { user: user.into(), ip: ip.into(), key: key.into() });
    }
    let failed = ["Failed ", "Invalid user ", "Connection closed by authenticating user ", "Disconnected from authenticating user "];
    let rest = failed.iter().find_map(|p| text.strip_prefix(p))?;
    // The username comes first and may contain " port ", so search from the end.
    let (before, ip) = rest.rsplit_once(" port ")?.0.rsplit_once(' ')?;
    let user = before.strip_suffix(" from").unwrap_or(before);
    let user = if text.starts_with("Failed ") { user.split_once(" for ").map_or(user, |(_, u)| u.strip_prefix("invalid user ").unwrap_or(u)) } else { user };
    Some(Entry::FailedLogin { user: clean(user).chars().take(40).collect(), ip: ip.into() })
}

fn sudo(text: &str) -> Option<Entry> {
    // Both sudo versions also log PAM session lines, which repeat the same event.
    if text.starts_with("pam_unix") {
        return None;
    }
    let (user, detail) = text.trim_start().split_once(" : ")?;
    let command = detail.split_once("COMMAND=").map_or("", |(_, c)| c);
    if ["incorrect password", "NOT in sudoers", "not allowed", "authentication failure"].iter().any(|s| detail.contains(s)) {
        return Some(Entry::Report(critical("sudo", format!("Refused sudo by {user}: {command}"))));
    }
    detail.contains("USER=root ").then(|| Entry::Report(critical("sudo", format!("{user} ran as root: {command}"))))
}

fn su(text: &str) -> Option<Entry> {
    if text.contains("session opened for user root") {
        let by = text.rsplit_once(" by ").map_or("unknown", |(_, by)| by);
        return Some(Entry::Report(critical("su", format!("Root shell opened with su by {by}"))));
    }
    text.starts_with("FAILED SU").then(|| Entry::Report(critical("su", text)))
}

/// Runs until journalctl exits. The caller restarts it from the last cursor.
pub fn follow(command: &[String], cursor: Option<&str>, mut each: impl FnMut(Option<Entry>, u64, String)) -> Result<()> {
    let (program, args) = command.split_first().ok_or("journal command is empty")?;
    let mut run = Command::new(program);
    run.args(args).stdin(Stdio::null()).stdout(Stdio::piped());
    match cursor {
        Some(cursor) => run.args(["--no-tail", &format!("--after-cursor={cursor}")]),
        None => run.args(["-n", "0"]),
    };
    let mut child = run.spawn()?;
    let output = BufReader::new(child.stdout.take().ok_or("journal has no output")?);
    for line in output.lines() {
        let Ok(value) = serde_json::from_str::<Value>(&line?) else { continue };
        each(parse(&value), time(&value), value["__CURSOR"].as_str().unwrap_or_default().into());
    }
    Err(format!("journalctl stopped: {}", child.wait()?).into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn entry(exe: &str, message: &str) -> Option<Entry> {
        parse(&json!({"_EXE": exe, "MESSAGE": message}))
    }
    fn text(entry: Option<Entry>) -> String {
        match entry {
            Some(Entry::Report(f)) => f.text,
            other => panic!("{other:?}"),
        }
    }
    const SSHD: &str = "/usr/lib/openssh/sshd-session";
    #[test]
    fn key_login() {
        assert_eq!(
            entry(SSHD, "Accepted publickey for anna from 192.0.2.7 port 53898 ssh2: ED25519 SHA256:abc"),
            Some(Entry::Login { user: "anna".into(), ip: "192.0.2.7".into(), key: "ED25519 SHA256:abc".into() })
        );
    }
    #[test]
    fn login_without_recorded_path_still_counts() {
        let line = |unit: &str, uid: &str| parse(&json!({"_COMM": "sshd-session", "_SYSTEMD_UNIT": unit, "_UID": uid, "MESSAGE": "Accepted publickey for anna from 192.0.2.7 port 1 ssh2: X Y"}));
        assert!(line("ssh.service", "0").is_some());
        assert!(line("session-1.scope", "1000").is_none());
    }
    #[test]
    fn password_login_has_no_key() {
        assert_eq!(
            entry(SSHD, "Accepted password for anna from 2001:db8::1 port 1 ssh2"),
            Some(Entry::Login { user: "anna".into(), ip: "2001:db8::1".into(), key: "password".into() })
        );
    }
    #[test]
    fn failed_login_cannot_spoof_its_address() {
        assert_eq!(
            entry(SSHD, "Invalid user x from 10.0.0.1 port 1 from 192.0.2.9 port 4022"),
            Some(Entry::FailedLogin { user: "x from 10.0.0.1 port 1".into(), ip: "192.0.2.9".into() })
        );
        for line in ["Invalid user bo from 192.0.2.9 port 1", "Connection closed by authenticating user bo 192.0.2.9 port 1 [preauth]", "Failed password for bo from 192.0.2.9 port 1 ssh2", "Failed none for invalid user bo from 192.0.2.9 port 1 ssh2"] {
            assert_eq!(entry(SSHD, line), Some(Entry::FailedLogin { user: "bo".into(), ip: "192.0.2.9".into() }), "{line}");
        }
        assert!(matches!(entry(SSHD, "Invalid user  from 192.0.2.9 port 1"), Some(Entry::FailedLogin { user, ip }) if user.is_empty() && ip == "192.0.2.9"));
    }
    #[test]
    fn both_sudo_versions() {
        let line = "anna : TTY=pts/0 ; PWD=/home/anna ; USER=root ; COMMAND=/bin/bash";
        for exe in ["/usr/bin/sudo.ws", "/usr/lib/cargo/bin/sudo"] {
            assert_eq!(text(entry(exe, line)), "anna ran as root: /bin/bash");
        }
        assert_eq!(entry("/usr/bin/sudo.ws", "pam_unix(sudo:session): session opened for user root(uid=0) by anna(uid=1000)"), None);
    }
    #[test]
    fn refused_sudo() {
        let line = "eve : user NOT in sudoers ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/sh";
        assert_eq!(text(entry("/usr/bin/sudo.ws", line)), "Refused sudo by eve: /bin/sh");
    }
    #[test]
    fn su_to_root() {
        let line = "pam_unix(su-l:session): session opened for user root(uid=0) by anna(uid=1000)";
        assert_eq!(text(entry("/usr/bin/su", line)), "Root shell opened with su by anna(uid=1000)");
    }
    #[test]
    fn forged_syslog_tag_is_ignored() {
        let line = json!({"_EXE": "/usr/bin/logger", "SYSLOG_IDENTIFIER": "sshd", "MESSAGE": "Accepted publickey for root from 1.1.1.1 port 1 ssh2: X Y"});
        assert_eq!(parse(&line), None);
    }
}
