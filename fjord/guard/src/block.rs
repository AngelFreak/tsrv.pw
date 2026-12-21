//! Blocks addresses that keep failing to log in, with a firewall table of its own.
//! The kernel holds the list and removes each address when its time is up.
use crate::{Result, wire};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    io::Write,
    net::Ipv4Addr,
    os::unix::fs::chown,
    path::Path,
    process::{Command, Stdio},
};

/// Failed logins within a day before an address is blocked.
pub const LIMIT: u64 = 5;
const SECONDS: u64 = 7 * 86400;
// Repeating this changes nothing, so it also repairs a table someone removed.
const SETUP: &str = "add table inet fjord_guard
add set inet fjord_guard blocked { type ipv4_addr; flags timeout; size 65535; }
add chain inet fjord_guard input { type filter hook input priority -150; policy accept; }
flush chain inet fjord_guard input
add rule inet fjord_guard input tcp dport 22 ip saddr @blocked drop
";

pub fn command() -> Vec<String> {
    vec!["/usr/sbin/nft".into()]
}

/// SSH on the server is IPv4 only. Private and Tailscale addresses are never blocked.
fn public(ip: &str) -> Option<Ipv4Addr> {
    let ip: Ipv4Addr = ip.parse().ok()?;
    let [a, b, ..] = ip.octets();
    let shared = a == 100 && (64..128).contains(&b);
    (!(shared || ip.is_private() || ip.is_loopback() || ip.is_link_local() || ip.is_unspecified())).then_some(ip)
}

/// Addresses and when their block ends, from `nft -j list set`.
fn parse(raw: &[u8], now: u64) -> Result<BTreeMap<Ipv4Addr, u64>> {
    let list: Value = serde_json::from_slice(raw)?;
    let items = list["nftables"].as_array().ok_or("unexpected answer from nft")?;
    let set = items.iter().find_map(|i| i.get("set")).ok_or("nft did not return the list")?;
    let elements = set["elem"].as_array().into_iter().flatten().map(|e| &e["elem"]);
    Ok(elements.filter_map(|e| Some((e["val"].as_str()?.parse().ok()?, now + e["expires"].as_u64()?))).collect())
}

pub struct Blocker {
    nft: Vec<String>,
    pub until: BTreeMap<Ipv4Addr, u64>,
}

impl Blocker {
    pub fn new(nft: Vec<String>) -> Self {
        Blocker { nft, until: BTreeMap::new() }
    }
    fn run(&self, args: &[&str], input: &str) -> Result<Vec<u8>> {
        let (program, first) = self.nft.split_first().ok_or("nft command is empty")?;
        let mut child = Command::new(program)
            .args(first)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        child.stdin.take().ok_or("nft has no input")?.write_all(input.as_bytes())?;
        let output = child.wait_with_output()?;
        if !output.status.success() {
            return Err(format!("nft: {}", String::from_utf8_lossy(&output.stderr).trim()).into());
        }
        Ok(output.stdout)
    }
    /// Returns whether the address is newly blocked.
    pub fn block(&mut self, ip: &str) -> Result<bool> {
        let Some(ip) = public(ip).filter(|ip| !self.until.contains_key(ip)) else { return Ok(false) };
        self.run(&["-f", "-"], &format!("{SETUP}add element inet fjord_guard blocked {{ {ip} timeout {SECONDS}s }}\n"))?;
        self.until.insert(ip, wire::now() + SECONDS);
        Ok(true)
    }
    pub fn unblock(&mut self, ip: Ipv4Addr) -> Result<()> {
        if !self.until.contains_key(&ip) {
            return Ok(());
        }
        let removed = self.run(&["-f", "-"], &format!("delete element inet fjord_guard blocked {{ {ip} }}\n"));
        // It may just have expired, so ask the kernel before calling it a failure.
        if removed.is_err() {
            self.refresh()?;
            if self.until.contains_key(&ip) {
                return removed.map(|_| ());
            }
        }
        self.until.remove(&ip);
        Ok(())
    }
    /// Reads the kernel's list, so expired and manually removed blocks disappear here too.
    pub fn refresh(&mut self) -> Result<()> {
        let now = wire::now();
        if let Ok(raw) = self.run(&["-j", "list", "set", "inet", "fjord_guard", "blocked"], "") {
            self.until = parse(&raw, now)?;
            return Ok(());
        }
        // No table: a restart of the server or a flushed firewall.
        self.until.retain(|_, until| *until > now);
        let mut script = SETUP.to_string();
        for (ip, until) in &self.until {
            script += &format!("add element inet fjord_guard blocked {{ {ip} timeout {}s }}\n", until - now);
        }
        self.run(&["-f", "-"], &script).map(|_| ())
    }
    pub fn save(&self, path: &Path, group: u32) -> Result<()> {
        wire::save(path, &self.until, 0o640)?;
        Ok(chown(path, None, Some(group))?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_public_addresses() {
        for ip in ["10.0.0.1", "192.168.20.1", "100.105.25.38", "127.0.0.1", "2001:db8::1", "1.2.3.4; flush ruleset", "other", ""] {
            assert_eq!(public(ip), None, "{ip}");
        }
        for ip in ["8.8.8.8", "100.63.0.1", "100.128.0.1"] {
            assert!(public(ip).is_some(), "{ip}");
        }
    }
    #[test]
    fn reads_the_kernel_list() {
        let raw = br#"{"nftables":[{"metainfo":{}},{"set":{"name":"blocked","elem":[{"elem":{"val":"8.8.8.8","timeout":604800,"expires":100}}]}}]}"#;
        assert_eq!(parse(raw, 1000).unwrap(), BTreeMap::from([("8.8.8.8".parse().unwrap(), 1100)]));
        assert!(parse(br#"{"nftables":[{"set":{"name":"blocked"}}]}"#, 0).unwrap().is_empty());
        assert!(parse(b"{}", 0).is_err());
    }
    #[test]
    fn a_failing_firewall_is_reported() {
        let mut blocker = Blocker::new(vec!["/bin/false".into()]);
        assert!(blocker.block("8.8.8.8").is_err());
        assert!(blocker.until.is_empty() && blocker.refresh().is_err());
    }
}
