//! Follows Docker. Whoever can start a container can become root on the host.
use crate::{Result, wire::{Finding, Level, critical, info}};
use serde_json::Value;
use std::{
    collections::HashSet,
    io::{BufRead, BufReader, Read, Write},
    os::unix::net::UnixStream,
    path::Path,
    time::Duration,
};

/// Host paths that give control of the host when shared with a container.
const SENSITIVE: &[&str] = &["/etc", "/root", "/boot", "/proc", "/sys", "/dev", "/usr", "/bin", "/sbin", "/lib", "/var/run", "/run", "/var/lib/docker", "/var/spool/cron"];
const CAPABILITIES: &[&str] = &["ALL", "SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE", "DAC_READ_SEARCH", "SYS_RAWIO", "BPF"];

/// HTTP/1.0 makes Docker answer without chunking and close when done.
pub fn get(socket: &str, path: &str) -> Result<BufReader<UnixStream>> {
    let mut stream = UnixStream::connect(socket)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    write!(stream, "GET {path} HTTP/1.0\r\nHost: docker\r\n\r\n")?;
    let mut reader = BufReader::new(stream);
    let mut status = String::new();
    reader.read_line(&mut status)?;
    if status.split(' ').nth(1) != Some("200") {
        return Err(format!("Docker answered {}", status.trim()).into());
    }
    let mut line = String::new();
    while reader.read_line(&mut line)? > 2 {
        line.clear();
    }
    Ok(reader)
}

pub fn risks(container: &Value) -> Vec<String> {
    let host = &container["HostConfig"];
    let mut risks = Vec::new();
    if host["Privileged"] == true {
        risks.push("privileged".into());
    }
    for (field, name) in [("PidMode", "host processes"), ("NetworkMode", "host network"), ("IpcMode", "host IPC"), ("UsernsMode", "host users")] {
        if host[field] == "host" {
            risks.push(name.into());
        }
    }
    for cap in host["CapAdd"].as_array().into_iter().flatten().filter_map(Value::as_str) {
        if CAPABILITIES.contains(&cap.trim_start_matches("CAP_")) {
            risks.push(format!("capability {cap}"));
        }
    }
    for mount in container["Mounts"].as_array().into_iter().flatten().filter(|m| m["Type"] == "bind") {
        let source = mount["Source"].as_str().unwrap_or_default();
        let path = Path::new(source);
        // Sharing a parent such as /home also shares the login keys below it.
        let homes = path == Path::new("/home") || path.starts_with("/home") && path.components().count() == 3 || path.components().any(|c| c.as_os_str() == ".ssh");
        if source == "/" || homes || SENSITIVE.iter().any(|p| path.starts_with(p)) {
            risks.push(format!("host folder {source}"));
        }
    }
    risks
}

fn describe(socket: &str, event: &Value) -> Option<Finding> {
    let id = event["Actor"]["ID"].as_str().filter(|id| id.bytes().all(|b| b.is_ascii_hexdigit()))?;
    let name = event["Actor"]["Attributes"]["name"].as_str().unwrap_or("unnamed");
    let image = event["Actor"]["Attributes"]["image"].as_str().unwrap_or("unknown image");
    let action = event["Action"].as_str()?;
    if let Some(command) = action.strip_prefix("exec_create: ") {
        return Some(info("docker", format!("Command run in {name}: {command}")));
    }
    if action != "create" {
        return None;
    }
    let mut raw = String::new();
    let inspected = get(socket, &format!("/containers/{id}/json")).and_then(|mut r| Ok(r.read_to_string(&mut raw)?));
    let container = inspected.ok().and_then(|_| serde_json::from_str::<Value>(&raw).ok());
    let Some(container) = container else {
        return Some(critical("docker", format!("Container {name} ({image}) was gone before it could be checked")));
    };
    let risks = risks(&container);
    Some(if risks.is_empty() {
        info("docker", format!("Container {name} created from {image}"))
    } else {
        critical("docker", format!("Container {name} ({image}) can control the host: {}", risks.join(", ")))
    })
}

/// Runs until Docker closes the stream. `since` covers a gap after a restart.
pub fn follow(socket: &str, since: u64, mut each: impl FnMut(Finding)) -> Result<()> {
    // {"type":["container"]}
    let reader = get(socket, &format!("/events?since={since}&filters=%7B%22type%22%3A%5B%22container%22%5D%7D"))?;
    reader.get_ref().set_read_timeout(None)?;
    // Health checks run the same command every few seconds. Report each once.
    let mut commands = HashSet::new();
    for line in reader.lines() {
        let Ok(event) = serde_json::from_str(&line?) else { continue };
        let Some(finding) = describe(socket, &event) else { continue };
        if finding.level == Level::Critical || commands.insert(finding.text.clone()) {
            each(finding);
        }
        if commands.len() > 1000 {
            commands.clear();
        }
    }
    Err("Docker closed the event stream".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn bind(source: &str) -> Vec<String> {
        risks(&json!({"HostConfig": {}, "Mounts": [{"Type": "bind", "Source": source}]}))
    }
    #[test]
    fn dangerous_containers() {
        assert_eq!(risks(&json!({"HostConfig": {"Privileged": true, "PidMode": "host", "CapAdd": ["CAP_SYS_ADMIN", "NET_BIND_SERVICE"]}})), ["privileged", "host processes", "capability CAP_SYS_ADMIN"]);
        for path in ["/", "/etc", "/etc/cron.d", "/var/run/docker.sock", "/home", "/home/anna", "/home/anna/.ssh"] {
            assert_eq!(bind(path).len(), 1, "{path}");
        }
    }
    #[test]
    fn the_sites_on_this_server_are_fine() {
        for path in ["/home/angelfreak/traffic/run", "/home/angelfreak/importtal/sites", "/home/angelfreak/fjord-auth/config"] {
            assert!(bind(path).is_empty(), "{path}");
        }
    }
}
