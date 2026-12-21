//! Reads what fjord-guard records on the host, and passes on changes to who is
//! blocked. The folder is mounted read-only. Changes go through its socket.
use maxminddb::{Reader, geoip2};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{IpAddr, Ipv4Addr},
    os::unix::net::UnixStream,
    path::Path,
    sync::OnceLock,
    time::Duration,
};

const SHOWN: usize = 200;
/// How long fjord-guard blocks an address.
const BLOCK_SECONDS: u64 = 7 * 86400;
static GEO: OnceLock<Option<Reader<Vec<u8>>>> = OnceLock::new();

fn country(ip: &str) -> String {
    let geo = GEO.get_or_init(|| Reader::open_readfile("country.mmdb").ok()).as_ref();
    let hit = geo.zip(ip.parse::<IpAddr>().ok()).and_then(|(geo, ip)| geo.lookup(ip).ok());
    hit.and_then(|hit| hit.decode::<geoip2::Country>().ok().flatten())
        .and_then(|r| r.country.iso_code)
        .unwrap_or("??")
        .into()
}

fn ranked(counts: BTreeMap<String, u64>, keep: usize) -> Vec<(String, u64)> {
    let mut list: Vec<_> = counts.into_iter().collect();
    list.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
    list.truncate(keep);
    list
}

fn load(dir: &Path, name: &str) -> Option<Value> {
    fs::read(dir.join(name)).ok().and_then(|raw| serde_json::from_slice(&raw).ok())
}

/// One address: why it is or is not blocked. `now` is in seconds.
pub fn address(dir: &Path, ip: &str, now: u64) -> Value {
    if ip.parse::<IpAddr>().is_err() {
        return json!({"error": "Not an IP address"});
    }
    let until = load(dir, "blocked.json").and_then(|b| b[ip].as_u64()).filter(|until| *until > now);
    let since = until.map(|until| until.saturating_sub(BLOCK_SECONDS));
    // The day before the block, or the last day if there is none.
    let end = since.unwrap_or(now) / 3600;
    // Failures from before it was unblocked by hand do not count, as in the watcher.
    let forgiven = load(dir, "forgiven.json").map(|f| f[ip].clone()).filter(|f| f.is_object() && until.is_none());
    let (from, spared) = forgiven.as_ref().map_or((0, 0), |f| (f["hour"].as_u64().unwrap_or_default(), f["count"].as_u64().unwrap_or_default()));
    let today = now / 86400;
    let (mut days, mut totals, mut recent) = (vec![0u64; 30], [0u64; 3], 0);
    let (mut first, mut last) = (None::<u64>, None::<u64>);
    for (hour, counts) in load(dir, "attempts.json").unwrap_or_default()["hours"].as_object().into_iter().flatten() {
        let Ok(hour) = hour.parse::<u64>() else { continue };
        let found = ["failed", "accepted", "web"].map(|field| counts[field][ip].as_u64().unwrap_or_default());
        if found == [0; 3] {
            continue;
        }
        for (total, n) in totals.iter_mut().zip(found) {
            *total += n;
        }
        if let Some(day) = today.checked_sub(hour / 24).filter(|d| *d < 30) {
            days[29 - day as usize] += found[0] + found[2];
        }
        if hour <= end && hour + 24 > end && hour >= from {
            recent += found[0];
        }
        first = Some(first.map_or(hour, |f| f.min(hour)));
        last = Some(last.map_or(hour, |l| l.max(hour)));
    }
    let tries: Vec<_> = load(dir, "tries.json").and_then(|t| t["addresses"][ip].as_array().cloned()).unwrap_or_default().into_iter().rev().collect();
    // Without this list the watcher is too old to take changes.
    let allowed = load(dir, "allowed.json");
    json!({
        "ip": ip, "country": country(ip), "since": since, "until": until, "manage": allowed.is_some(), "allowed": allowed.map(|a| a[ip].clone()),
        "recent": recent.saturating_sub(spared), "unblocked": forgiven.is_some(), "failed": totals[0], "accepted": totals[1], "web": totals[2],
        "first": first.map(|h| h * 60), "last": last.map(|h| h * 60), "days": days, "tries": tries,
    })
}

/// Asks the watcher to unblock, allow or disallow an address.
pub fn change(dir: &Path, ip: &str, action: &str) -> Value {
    let ask = || -> Result<String, String> {
        let ip: Ipv4Addr = ip.parse().map_err(|_| "Enter an IPv4 address, such as 192.0.2.1")?;
        if !["unblock", "allow", "disallow"].contains(&action) {
            return Err("Unknown action".into());
        }
        let send = || -> std::io::Result<String> {
            let mut stream = UnixStream::connect(dir.join("control.sock"))?;
            stream.set_read_timeout(Some(Duration::from_secs(9)))?;
            stream.set_write_timeout(Some(Duration::from_secs(2)))?;
            writeln!(stream, "{}", json!({"action": action, "ip": ip}))?;
            let mut answer = String::new();
            BufReader::new(stream.take(1024)).read_line(&mut answer)?;
            Ok(answer.trim().into())
        };
        send().map_err(|_| "Could not reach the watcher on the server".into())
    };
    match ask() {
        Ok(answer) if answer == "ok" => json!({"ok": true}),
        Ok(answer) if answer.is_empty() => json!({"error": "The watcher gave no answer"}),
        Ok(error) | Err(error) => json!({"error": error}),
    }
}

/// `span` is in minutes, as in the rest of Fjord. `now` is in seconds.
pub fn read(dir: &Path, span: i64, now: u64) -> Value {
    let load = |name: &str| load(dir, name);
    // Attempts are stored per hour, so an hour is the smallest useful bar.
    let (step, bars) = match span {
        60 | 1440 => (1, 24),
        10080 => (6, 28),
        _ => (24, 30),
    };
    let first = now / 3600 + 1 - step * bars;
    let mut series = vec![[0u64; 4]; bars as usize]; // failed, accepted, alerts, failed on Fjord's page
    let slot = |hour: u64| hour.checked_sub(first).map(|h| (h / step) as usize).filter(|i| *i < bars as usize);

    let attempts = load("attempts.json").unwrap_or_default();
    let (mut addresses, mut countries) = (BTreeMap::new(), BTreeMap::new());
    for (hour, counts) in attempts["hours"].as_object().into_iter().flatten() {
        let Some(i) = hour.parse().ok().and_then(slot) else { continue };
        for (column, field) in [(0, "failed"), (1, "accepted"), (3, "web")] {
            for (ip, n) in counts[field].as_object().into_iter().flatten() {
                let n = n.as_u64().unwrap_or_default();
                series[i][column] += n;
                if column == 0 && ip != "other" {
                    *addresses.entry(ip.clone()).or_default() += n;
                }
            }
        }
    }
    for (ip, n) in &addresses {
        *countries.entry(country(ip)).or_default() += n;
    }

    let mut events = Vec::new();
    // Newest first, continuing into the previous file if needed.
    for name in ["events.jsonl", "events.old.jsonl"] {
        let raw = fs::read_to_string(dir.join(name)).unwrap_or_default();
        for event in raw.lines().rev().filter_map(|l| serde_json::from_str::<Value>(l).ok()) {
            if event["level"] == "critical" {
                if let Some(i) = event["time"].as_u64().and_then(|t| slot(t / 3600)) {
                    series[i][2] += 1;
                }
            }
            if events.len() < SHOWN {
                events.push(event);
            }
        }
    }
    // Address and when its block ends. Null when fjord-guard does not block.
    let blocked = load("blocked.json").and_then(|b| serde_json::from_value::<BTreeMap<String, u64>>(b).ok()).map(|mut b| {
        b.retain(|_, until| *until > now);
        b
    });
    let is_blocked = |ip: &str| blocked.as_ref().is_some_and(|b| b.contains_key(ip));
    let sources: Vec<_> = ranked(addresses.clone(), 8).into_iter().map(|(ip, n)| json!([ip, country(&ip), n, is_blocked(&ip)])).collect();
    // Null when the watcher is too old to take changes.
    let allowed = load("allowed.json").and_then(|a| serde_json::from_value::<BTreeMap<String, u64>>(a).ok());
    let listed = |list: BTreeMap<String, u64>| ranked(list, usize::MAX).into_iter().map(|(ip, time)| json!([ip, country(&ip), time])).collect::<Vec<_>>();
    let mut signins = Vec::new();
    for (ip, tries) in load("tries.json").unwrap_or_default()["addresses"].as_object().into_iter().flatten() {
        for one in tries.as_array().into_iter().flatten().filter(|t| t[2] != "ssh") {
            signins.push((one[0].as_u64().unwrap_or_default(), json!([one[0], ip, country(ip), one[1], one[2]])));
        }
    }
    signins.sort_by_key(|(time, _)| std::cmp::Reverse(*time));
    signins.truncate(SHOWN);
    let signins: Vec<_> = signins.into_iter().map(|(_, row)| row).collect();
    let blocked = blocked.as_ref().map(|b| listed(b.clone()));
    json!({
        "status": load("status.json"), "events": events, "start": first * 60, "step": step * 60, "series": series,
        "addresses": addresses.len(), "sources": sources, "countries": ranked(countries, 8), "blocked": blocked, "allowed": allowed.map(listed), "signins": signins,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn events_and_attempts() {
        let dir = std::env::temp_dir().join(format!("security-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let now = 1000 * 3600 + 10;
        let empty = read(&dir, 1440, now);
        assert_eq!((&empty["status"], &empty["events"], &empty["sources"]), (&Value::Null, &json!([]), &json!([])));
        fs::write(dir.join("events.old.jsonl"), "{\"id\":1}\n").unwrap();
        fs::write(dir.join("events.jsonl"), format!("{{\"id\":2}}\n{{\"id\":3,\"level\":\"critical\",\"time\":{now}}}\n{{\"id\":")).unwrap();
        fs::write(dir.join("attempts.json"), r#"{"hours":{"1000":{"failed":{"a":2,"other":5},"accepted":{"b":1}},"999":{"failed":{"a":1,"c":9},"web":{"d":4}},"900":{"failed":{"c":50}}}}"#).unwrap();
        fs::write(dir.join("blocked.json"), format!(r#"{{"a":{},"c":{},"d":{}}}"#, now - 1, now + 5, now + 9)).unwrap();
        let day = read(&dir, 1440, now);
        assert_eq!((&empty["blocked"], &day["blocked"]), (&Value::Null, &json!([["d", "??", now + 9], ["c", "??", now + 5]])));
        assert_eq!(day["events"].as_array().unwrap().iter().map(|e| e["id"].as_u64().unwrap()).collect::<Vec<_>>(), [3, 2, 1]);
        assert_eq!((&day["series"][23], &day["series"][22]), (&json!([7, 1, 1, 0]), &json!([10, 0, 0, 4])));
        assert_eq!((&day["sources"], &day["addresses"]), (&json!([["c", "??", 9, true], ["a", "??", 3, false]]), &json!(2)));
        let month = read(&dir, 43200, now);
        assert_eq!(month["series"].as_array().unwrap().iter().map(|b| b[0].as_u64().unwrap()).sum::<u64>(), 67);
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn one_address() {
        let dir = std::env::temp_dir().join(format!("address-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let now = 1000 * 3600 + 10;
        assert!(address(&dir, "x", now)["error"].is_string());
        let empty = address(&dir, "8.8.8.8", now);
        assert_eq!((&empty["until"], &empty["manage"], &empty["failed"]), (&Value::Null, &json!(false), &json!(0)));
        // Blocked at hour 990, after 6 failures in the day before. One older failure does not count.
        let until = 990 * 3600 + 5 + BLOCK_SECONDS;
        fs::write(dir.join("blocked.json"), json!({"8.8.8.8": until}).to_string()).unwrap();
        fs::write(dir.join("allowed.json"), "{}").unwrap();
        fs::write(dir.join("attempts.json"), r#"{"hours":{"990":{"failed":{"8.8.8.8":4}},"967":{"failed":{"8.8.8.8":2}},"960":{"failed":{"8.8.8.8":1},"web":{"8.8.8.8":3}}}}"#).unwrap();
        assert_eq!((&address(&dir, "8.8.8.8", until + 1)["recent"], &address(&dir, "8.8.8.8", now)["unblocked"]), (&json!(0), &json!(false)));
        fs::write(dir.join("blocked.json"), "{}").unwrap();
        fs::write(dir.join("forgiven.json"), r#"{"8.8.8.8":{"hour":990,"count":3}}"#).unwrap();
        let freed = address(&dir, "8.8.8.8", now);
        assert_eq!((&freed["recent"], &freed["unblocked"]), (&json!(1), &json!(true)));
        fs::write(dir.join("blocked.json"), json!({"8.8.8.8": until}).to_string()).unwrap();
        fs::write(dir.join("tries.json"), r#"{"addresses":{"8.8.8.8":[[1,"root","ssh"],[2,"fjord","code"]]}}"#).unwrap();
        let one = address(&dir, "8.8.8.8", now);
        assert_eq!((&one["since"], &one["recent"], &one["failed"], &one["web"]), (&json!(990 * 3600 + 5), &json!(6), &json!(7), &json!(3)));
        assert_eq!((&one["manage"], &one["allowed"]), (&json!(true), &Value::Null));
        assert_eq!((&one["first"], &one["last"], &one["tries"][0][1]), (&json!(960 * 60), &json!(990 * 60), &json!("fjord")));
        assert_eq!(one["days"].as_array().unwrap().iter().map(|d| d.as_u64().unwrap()).sum::<u64>(), 10);
        assert_eq!(read(&dir, 1440, now)["signins"], json!([[2, "8.8.8.8", "??", "fjord", "code"]]));
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn changes_go_through_the_socket() {
        let dir = std::env::temp_dir().join(format!("change-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        assert!(change(&dir, "8.8.8.8", "allow")["error"].as_str().unwrap().contains("reach"));
        let socket = std::os::unix::net::UnixListener::bind(dir.join("control.sock")).unwrap();
        let server = std::thread::spawn(move || {
            let (stream, _) = socket.accept().unwrap();
            let mut line = String::new();
            BufReader::new(&stream).read_line(&mut line).unwrap();
            writeln!(&stream, "ok").unwrap();
            line
        });
        assert!(change(&dir, "8.8.8.8", "destroy")["error"].is_string() && change(&dir, "::1", "allow")["error"].is_string());
        assert_eq!(change(&dir, "8.8.8.8", "allow"), json!({"ok": true}));
        assert_eq!(server.join().unwrap(), "{\"action\":\"allow\",\"ip\":\"8.8.8.8\"}\n");
        fs::remove_dir_all(dir).unwrap();
    }
}
