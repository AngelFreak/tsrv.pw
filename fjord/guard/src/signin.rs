//! Follows failed sign-ins on Fjord's own login page, from Authelia's log.
use crate::{Result, docker, wire::clean};
use serde_json::Value;
use std::io::Read;

#[derive(Debug, PartialEq)]
pub struct SignIn {
    pub time: u64,
    pub ip: String,
    /// Empty when the username does not exist.
    pub user: String,
    /// The password was right and the one-time code was wrong.
    pub code: bool,
}

/// Seconds since 1970 for `2026-12-21T20:12:06Z`.
fn seconds(text: &str) -> Option<u64> {
    let part = |from: usize, to: usize| text.get(from..to)?.parse::<u64>().ok();
    let (year, month, day) = (part(0, 4)?, part(5, 7)?, part(8, 10)?);
    // Counting years from March puts the leap day last.
    let (y, m) = if month > 2 { (year, month - 3) } else { (year.checked_sub(1)?, month + 9) };
    let days = (y * 365 + y / 4 - y / 100 + y / 400 + (m * 153 + 2) / 5 + day).checked_sub(719_469)?;
    text.ends_with('Z').then_some(days * 86400 + part(11, 13)? * 3600 + part(14, 16)? * 60 + part(17, 19)?)
}

fn parse(line: &str) -> Option<SignIn> {
    let (time, rest) = line.strip_prefix("time=\"")?.split_once('"')?;
    // The username is attacker's text, so take the message from the front and the address from the end.
    let message = rest.strip_prefix(" level=error msg=\"Unsuccessful ")?;
    let (factor, message) = message.split_once(" authentication attempt by user '")?;
    let user = message.split_once("' and they are banned until ").or_else(|| message.split_once("'\" ")).map_or("", |(user, _)| user);
    let ip = line.trim_end().rsplit_once(" remote_ip=")?.1;
    ip.parse::<std::net::IpAddr>().ok()?;
    Some(SignIn { time: seconds(time)?, ip: ip.into(), user: clean(user).chars().take(40).collect(), code: factor != "1FA" })
}

/// Runs until the container stops. Docker puts eight bytes in front of each
/// piece of output: which stream, three zeros and the length.
pub fn follow(socket: &str, since: u64, mut each: impl FnMut(SignIn)) -> Result<()> {
    let mut raw = String::new();
    // {"label":["com.docker.compose.service=fjord-auth"]}
    docker::get(socket, "/containers/json?filters=%7B%22label%22%3A%5B%22com.docker.compose.service%3Dfjord-auth%22%5D%7D")?.read_to_string(&mut raw)?;
    let found: Value = serde_json::from_str(&raw)?;
    let id = found[0]["Id"].as_str().filter(|id| id.bytes().all(|b| b.is_ascii_hexdigit())).ok_or("fjord-auth is not running")?;
    let mut log = docker::get(socket, &format!("/containers/{id}/logs?follow=1&stdout=1&stderr=1&since={since}"))?;
    log.get_ref().set_read_timeout(None)?;
    let mut head = [0; 8];
    loop {
        log.read_exact(&mut head)?;
        let length = u32::from_be_bytes([head[4], head[5], head[6], head[7]]);
        if length > 1 << 20 {
            return Err("unexpected log format".into());
        }
        let mut piece = vec![0; length as usize];
        log.read_exact(&mut piece)?;
        String::from_utf8_lossy(&piece).lines().filter_map(parse).for_each(&mut each);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // Lines from Authelia 4.39.28.
    const TAIL: &str = " method=POST path=/api/firstfactor path_raw=/auth/api/firstfactor remote_ip=198.51.100.9";
    fn line(message: &str) -> Option<SignIn> {
        parse(&format!("time=\"2026-12-21T20:12:06Z\" level=error msg=\"{message}\"{TAIL}\n"))
    }
    #[test]
    fn failed_sign_ins() {
        let hit = |user: &str, code| Some(SignIn { time: 1797883926, ip: "198.51.100.9".into(), user: user.into(), code });
        assert_eq!(line("Unsuccessful 1FA authentication attempt by user 'fjord'"), hit("fjord", false));
        assert_eq!(line("Unsuccessful 1FA authentication attempt by user 'fjord' and they are banned until 8:27:14PM on December 21 2026 (+00:00)"), hit("fjord", false));
        assert_eq!(line("Unsuccessful TOTP authentication attempt by user 'fjord'"), hit("fjord", true));
        assert_eq!(line("Unsuccessful 1FA authentication attempt by user ''"), hit("", false));
        assert_eq!(line("Unsuccessful 1FA authentication attempt by user 'x' remote_ip=1.1.1.1'").unwrap().ip, "198.51.100.9");
        assert_eq!(line("https://fjord.tsrv.pw/ requires 2FA, cannot be redirected yet"), None);
        assert_eq!(line("Error occurred getting details for user with username input 'nobody' which usually indicates they do not exist"), None);
    }
    #[test]
    fn dates() {
        assert_eq!(seconds("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(seconds("2024-02-29T12:00:01Z"), Some(1709208001));
        assert_eq!(seconds("2026-01-01"), None);
    }
}
