//! Reads what fjord-guard records on the host. Mounted read-only.
use maxminddb::{Reader, geoip2};
use serde_json::{Value, json};
use std::{collections::BTreeMap, fs, net::IpAddr, path::Path, sync::OnceLock};

const SHOWN: usize = 200;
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

/// `span` is in minutes, as in the rest of Fjord. `now` is in seconds.
pub fn read(dir: &Path, span: i64, now: u64) -> Value {
    let load = |name: &str| fs::read(dir.join(name)).ok().and_then(|raw| serde_json::from_slice::<Value>(&raw).ok());
    // Attempts are stored per hour, so an hour is the smallest useful bar.
    let (step, bars) = match span {
        60 | 1440 => (1, 24),
        10080 => (6, 28),
        _ => (24, 30),
    };
    let first = now / 3600 + 1 - step * bars;
    let mut series = vec![[0u64; 3]; bars as usize]; // failed, accepted, alerts
    let slot = |hour: u64| hour.checked_sub(first).map(|h| (h / step) as usize).filter(|i| *i < bars as usize);

    let attempts = load("attempts.json").unwrap_or_default();
    let (mut addresses, mut countries) = (BTreeMap::new(), BTreeMap::new());
    for (hour, counts) in attempts["hours"].as_object().into_iter().flatten() {
        let Some(i) = hour.parse().ok().and_then(slot) else { continue };
        for (column, field) in ["failed", "accepted"].iter().enumerate() {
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
    let blocked = blocked.as_ref().map(|b| ranked(b.clone(), usize::MAX).into_iter().map(|(ip, until)| json!([ip, country(&ip), until])).collect::<Vec<_>>());
    json!({
        "status": load("status.json"), "events": events, "start": first * 60, "step": step * 60, "series": series,
        "addresses": addresses.len(), "sources": sources, "countries": ranked(countries, 8), "blocked": blocked,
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
        fs::write(dir.join("attempts.json"), r#"{"hours":{"1000":{"failed":{"a":2,"other":5},"accepted":{"b":1}},"999":{"failed":{"a":1,"c":9}},"900":{"failed":{"c":50}}}}"#).unwrap();
        fs::write(dir.join("blocked.json"), format!(r#"{{"a":{},"c":{},"d":{}}}"#, now - 1, now + 5, now + 9)).unwrap();
        let day = read(&dir, 1440, now);
        assert_eq!((&empty["blocked"], &day["blocked"]), (&Value::Null, &json!([["d", "??", now + 9], ["c", "??", now + 5]])));
        assert_eq!(day["events"].as_array().unwrap().iter().map(|e| e["id"].as_u64().unwrap()).collect::<Vec<_>>(), [3, 2, 1]);
        assert_eq!((&day["series"][23], &day["series"][22]), (&json!([7, 1, 1]), &json!([10, 0, 0])));
        assert_eq!((&day["sources"], &day["addresses"]), (&json!([["c", "??", 9, true], ["a", "??", 3, false]]), &json!(2)));
        let month = read(&dir, 43200, now);
        assert_eq!(month["series"].as_array().unwrap().iter().map(|b| b[0].as_u64().unwrap()).sum::<u64>(), 67);
        fs::remove_dir_all(dir).unwrap();
    }
}
