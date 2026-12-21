//! Looks at the host itself: running shells, sensitive files and open ports.
use crate::wire::{Finding, critical, info};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    fs,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

const SHELLS: &[&str] = &["sh", "bash", "dash", "zsh", "ash", "fish", "ksh", "mksh", "busybox"];
/// These log to the journal, so a shell under them has already been reported.
const REPORTED_ELSEWHERE: &[&str] = &["/usr/bin/sudo", "/usr/bin/sudo.ws", "/usr/lib/cargo/bin/sudo", "/usr/bin/su"];
const UPDATERS: &[&str] = &["/usr/bin/dpkg", "/usr/bin/apt-get", "/usr/bin/apt"];

struct Process {
    parent: u32,
    tty: i64,
    started: u64,
}

fn stat(raw: &str) -> Option<Process> {
    // The name in parentheses can itself contain spaces and parentheses.
    let fields: Vec<&str> = raw.rsplit_once(')')?.1.split_whitespace().collect();
    Some(Process { parent: fields.get(1)?.parse().ok()?, tty: fields.get(4)?.parse().ok()?, started: fields.get(19)?.parse().ok()? })
}
fn process(pid: u32) -> Option<Process> {
    stat(&fs::read_to_string(format!("/proc/{pid}/stat")).ok()?)
}
/// Read from the kernel's link, which a process cannot rename.
fn exe(pid: u32) -> Option<String> {
    let path = fs::read_link(format!("/proc/{pid}/exe")).ok()?.to_string_lossy().into_owned();
    Some(path.trim_end_matches(" (deleted)").into())
}
fn pids() -> impl Iterator<Item = u32> {
    fs::read_dir("/proc").into_iter().flatten().flatten().filter_map(|e| e.file_name().to_str()?.parse().ok())
}
fn ancestors(pid: u32) -> Vec<String> {
    let mut names = Vec::new();
    let mut next = process(pid).map_or(0, |p| p.parent);
    while next > 1 && names.len() < 12 {
        names.extend(exe(next));
        next = process(next).map_or(0, |p| p.parent);
    }
    names
}
fn effective_uid(pid: u32) -> Option<u32> {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    status.lines().find_map(|l| l.strip_prefix("Uid:"))?.split_whitespace().nth(1)?.parse().ok()
}
fn in_container(pid: u32) -> bool {
    fs::read_to_string(format!("/proc/{pid}/cgroup")).is_ok_and(|c| c.contains("docker"))
}
/// A shell reading its commands from a TCP connection is a reverse shell.
fn remote_input(pid: u32) -> Option<IpAddr> {
    let link = fs::read_link(format!("/proc/{pid}/fd/0")).ok()?;
    let inode = link.to_str()?.strip_prefix("socket:[")?.strip_suffix(']')?.to_owned();
    // The process's own network namespace, so this also works for containers.
    ["tcp", "tcp6"].iter().find_map(|table| {
        let raw = fs::read_to_string(format!("/proc/{pid}/net/{table}")).ok()?;
        raw.lines().skip(1).find_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            (*f.get(9)? == inode).then(|| address(f[2]).map(|(ip, _)| ip))?
        })
    })
}

#[derive(Default)]
pub struct Shells {
    seen: HashSet<(u32, u64)>,
}
impl Shells {
    pub fn check(&mut self) -> Vec<Finding> {
        let mut current = HashSet::new();
        let mut found = Vec::new();
        for pid in pids() {
            let Some(path) = exe(pid) else { continue };
            if !SHELLS.contains(&path.rsplit('/').next().unwrap_or_default()) {
                continue;
            }
            let Some(stat) = process(pid) else { continue };
            let id = (pid, stat.started);
            if self.seen.contains(&id) {
                current.insert(id);
                continue;
            }
            let place = if in_container(pid) { " inside a container" } else { "" };
            let finding = if let Some(ip) = remote_input(pid) {
                Some(critical("reverse-shell", format!("Shell{place} controlled over the network from {ip}: {path}")))
            } else if stat.tty != 0 && effective_uid(pid) == Some(0) {
                let parents = ancestors(pid);
                let known = parents.iter().any(|p| REPORTED_ELSEWHERE.contains(&p.as_str()));
                let from = parents.iter().map(|p| p.rsplit('/').next().unwrap_or_default()).collect::<Vec<_>>().join(" < ");
                let from = if from.is_empty() { String::new() } else { format!(", started by {from}") };
                (!known).then(|| critical("root-shell", format!("Root shell{place}: {path}{from}")))
            } else {
                // Not remembered: it can still become root or be connected later.
                continue;
            };
            current.insert(id);
            found.extend(finding);
        }
        self.seen = current;
        found
    }
}

pub fn updating() -> bool {
    pids().filter_map(exe).any(|p| UPDATERS.contains(&p.as_str()))
}

pub type Files = BTreeMap<String, String>;

/// Accounts and access. A change here is critical even during updates.
const ACCESS: &[&str] = &["/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow", "/etc/sudoers", "/etc/sudoers.d", "/etc/ssh", "/etc/ld.so.preload", "/root/.ssh"];
/// Ways to start a program automatically. Updates change these too.
const STARTUP: &[&str] = &["/etc/crontab", "/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly", "/var/spool/cron/crontabs", "/etc/systemd/system", "/etc/pam.d", "/etc/profile", "/etc/profile.d", "/etc/rc.local", "/root/.bashrc", "/root/.profile"];
const HOME: &[&str] = &[".ssh/authorized_keys", ".ssh/rc", ".bashrc", ".profile", ".config/systemd/user"];

pub fn snapshot() -> Files {
    let homes = fs::read_dir("/home").into_iter().flatten().flatten();
    let homes = homes.flat_map(|home| HOME.iter().map(move |f| home.path().join(f)));
    snapshot_of(ACCESS.iter().chain(STARTUP).map(PathBuf::from).chain(homes))
}
fn snapshot_of(paths: impl Iterator<Item = PathBuf>) -> Files {
    let mut files = Files::new();
    for path in paths {
        visit(&path, &mut files, 0);
    }
    files
}
fn visit(path: &Path, files: &mut Files, depth: u8) {
    let Ok(meta) = fs::symlink_metadata(path) else { return };
    if meta.is_dir() {
        if depth < 6 {
            for entry in fs::read_dir(path).into_iter().flatten().flatten() {
                visit(&entry.path(), files, depth + 1);
            }
        }
        return;
    }
    let content = if meta.is_symlink() {
        fs::read_link(path).map(|t| t.to_string_lossy().into_owned())
    } else if meta.is_file() {
        fs::read(path).map(|raw| blake3::hash(&raw).to_hex().to_string())
    } else {
        Ok("special".into())
    };
    let content = content.unwrap_or_else(|e| format!("unreadable: {}", e.kind()));
    files.insert(path.to_string_lossy().into_owned(), format!("{:o} {}:{} {content}", meta.mode(), meta.uid(), meta.gid()));
}
pub fn compare(before: &Files, after: &Files, updating: bool) -> Vec<Finding> {
    let paths: BTreeSet<&String> = before.keys().chain(after.keys()).collect();
    paths
        .into_iter()
        .filter_map(|path| {
            let what = match (before.get(path), after.get(path)) {
                (None, Some(_)) => "added",
                (Some(_), None) => "removed",
                (Some(a), Some(b)) if a != b => "changed",
                _ => return None,
            };
            let startup = STARTUP.iter().any(|p| Path::new(path).starts_with(p));
            Some(if updating && startup {
                info("file", format!("{path} {what} during a system update"))
            } else {
                critical("file", format!("{path} {what}"))
            })
        })
        .collect()
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Port {
    pub ip: IpAddr,
    pub port: u16,
}
fn address(raw: &str) -> Option<(IpAddr, u16)> {
    let (ip, port) = raw.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    // The kernel prints addresses as native-endian 32-bit words.
    let mut bytes = Vec::new();
    for i in (0..ip.len()).step_by(8) {
        bytes.extend(u32::from_str_radix(ip.get(i..i + 8)?, 16).ok()?.to_ne_bytes());
    }
    let ip = match bytes.len() {
        4 => IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(bytes).ok()?)),
        16 => IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(bytes).ok()?)),
        _ => return None,
    };
    Some((ip.to_canonical(), port))
}
fn local(ip: &IpAddr) -> bool {
    match ip {
        // Tailscale opens changing ports on its own address, which --shields-up closes to others.
        IpAddr::V4(ip) => ip.is_loopback() || ip.octets()[0] == 100 && (64..128).contains(&ip.octets()[1]),
        IpAddr::V6(ip) => ip.is_loopback() || ip.segments()[..3] == [0xfd7a, 0x115c, 0xa1e0],
    }
}
fn listening(table: &str) -> impl Iterator<Item = Port> {
    table.lines().skip(1).filter_map(|line| {
        let f: Vec<&str> = line.split_whitespace().collect();
        let (ip, port) = address(f.get(1)?)?;
        (*f.get(3)? == "0A" && !local(&ip)).then_some(Port { ip, port })
    })
}
pub fn ports() -> BTreeSet<Port> {
    let read = |name| fs::read_to_string(format!("/proc/net/{name}")).unwrap_or_default();
    listening(&read("tcp")).chain(listening(&read("tcp6"))).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn stat_with_hostile_name() {
        let raw = "42 (a) b (c) S 7 42 42 34816 42 0 0 0 0 0 0 0 0 0 20 0 1 0 9999 0 0";
        let p = stat(raw).unwrap();
        assert_eq!((p.parent, p.tty, p.started), (7, 34816, 9999));
    }
    #[test]
    fn listening_ports_skip_loopback_tailscale_and_clients() {
        let table = "  sl  local_address rem_address   st\n\
   0: 00000000:0016 00000000:0000 0A 0 0 0 0 0 1\n\
   1: 0100007F:0035 00000000:0000 0A 0 0 0 0 0 2\n\
   2: 73F17B64:E1F2 00000000:0000 0A 0 0 0 0 0 3\n\
   3: 00000000:01BB 00000000:0000 01 0 0 0 0 0 4\n";
        assert_eq!(listening(table).collect::<Vec<_>>(), [Port { ip: "0.0.0.0".parse().unwrap(), port: 22 }]);
    }
    #[test]
    fn file_changes() {
        let files = |list: &[(&str, &str)]| list.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect::<Files>();
        let before = files(&[("/etc/passwd", "1"), ("/etc/cron.d/a", "1"), ("/etc/crontab", "1")]);
        let after = files(&[("/etc/passwd", "2"), ("/etc/cron.d/a", "1"), ("/etc/systemd/system/x.service", "1")]);
        let texts = |updating| compare(&before, &after, updating).into_iter().map(|f| (f.level, f.text)).collect::<Vec<_>>();
        use crate::wire::Level::*;
        assert_eq!(texts(false), [(Critical, "/etc/crontab removed".into()), (Critical, "/etc/passwd changed".into()), (Critical, "/etc/systemd/system/x.service added".into())]);
        // An update excuses startup files, never accounts.
        assert_eq!(texts(true).iter().map(|t| t.0).collect::<Vec<_>>(), [Info, Critical, Info]);
    }
}
