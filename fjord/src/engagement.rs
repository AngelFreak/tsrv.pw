use super::*;
use std::collections::HashMap;
use std::sync::Mutex;

const SITES: [&str; 4] = [
    "importtal.dk",
    "danmarkistatestik.dk",
    "xn--lverden-p1a.dk",
    "tsrv.pw",
];
const COMMON: &[&str] = &[
    "page",
    "session",
    "return",
    "interaction",
    "active5",
    "scroll25",
    "scroll50",
    "scroll75",
    "scroll100",
    "error",
    "rejection",
    "searchExit",
];
const ACTIONS: [&[&str]; 4] = [
    &[
        "year",
        "search",
        "sector",
        "chart",
        "breakdown",
        "detail",
        "csv",
        "method",
        "trade",
        "energy",
        "ports",
        "directory",
    ],
    &[
        "year",
        "law",
        "violence",
        "counts",
        "cohort",
        "replay",
        "compare",
        "countrySearch",
        "countries",
        "csv",
        "countryCsv",
        "method",
    ],
    &[
        "map",
        "style",
        "filter",
        "search",
        "tourStart",
        "tourFinish",
        "save",
        "share",
        "flavour",
        "tree",
    ],
    &["company", "project", "website", "social", "contact"],
];
type Tabs = HashMap<(String, String), u64>;
static TABS: Mutex<Option<Tabs>> = Mutex::new(None);
pub fn live(filter: &str) -> BTreeMap<String, usize> {
    let mut guard = TABS.lock().unwrap();
    let tabs = guard.get_or_insert_with(HashMap::new);
    tabs.retain(|_, t| seconds().saturating_sub(*t) < 45);
    let mut counts = BTreeMap::new();
    for (host, _) in tabs.keys() {
        if filter.is_empty() || host == filter {
            *counts.entry(host.clone()).or_default() += 1;
        }
    }
    counts
}
fn allowed(index: usize, v: &str) -> bool {
    let actions = ACTIONS[index];
    if COMMON.contains(&v) || actions.contains(&v) {
        return true;
    }
    if let Some((a, b)) = v.split_once('>') {
        return actions.contains(&a) && actions.contains(&b);
    }
    index == 2
        && v.strip_prefix("style:")
            .is_some_and(|id| include_str!("styles.txt").lines().any(|name| name == id))
}
fn accept(stream: &mut UnixStream, tx: &mpsc::SyncSender<String>) -> Option<u16> {
    let mut buf = [0u8; 8192];
    let mut n = 0;
    let (start, size, host, index) = loop {
        let read = stream.read(&mut buf[n..]).ok()?;
        if read == 0 {
            return None;
        }
        n += read;
        let mut headers = [httparse::EMPTY_HEADER; 48];
        let mut req = httparse::Request::new(&mut headers);
        if let httparse::Status::Complete(offset) = req.parse(&buf[..n]).ok()? {
            let header = |name: &str| {
                req.headers
                    .iter()
                    .find(|h| h.name.eq_ignore_ascii_case(name))
                    .and_then(|h| std::str::from_utf8(h.value).ok())
                    .unwrap_or_default()
            };
            let raw = header("host");
            let host = site(raw);
            let index = SITES.iter().position(|&s| s == host)?;
            if req.method != Some("POST")
                || req.path != Some("/_fjord/events")
                || header("origin") != format!("https://{raw}")
                || header("sec-fetch-site") != "same-origin"
                || !header("content-type").starts_with("text/plain")
                || !header("transfer-encoding").is_empty()
            {
                return None;
            }
            let size = header("content-length").parse::<usize>().ok()?;
            if size > 1536 || offset + size > buf.len() {
                return None;
            }
            break (offset, size, host, index);
        }
    };
    if n < start + size {
        stream.read_exact(&mut buf[n..start + size]).ok()?;
    }
    let (id, active, events): (String, bool, Vec<String>) =
        serde_json::from_slice(&buf[start..start + size]).ok()?;
    if id.len() != 16
        || !id.bytes().all(|c| c.is_ascii_hexdigit())
        || events.len() > 48
        || !events.iter().all(|e| allowed(index, e))
    {
        return None;
    }
    if !events.is_empty()
        && tx
            .try_send(json!({"site":host,"engagement":events}).to_string())
            .is_err()
    {
        return Some(503);
    }
    let mut guard = TABS.lock().unwrap();
    let tabs = guard.get_or_insert_with(HashMap::new);
    let key = (host, id);
    if !active {
        tabs.remove(&key);
    } else if tabs.len() < 8192 || tabs.contains_key(&key) {
        tabs.insert(key, seconds());
    }
    Some(204)
}
pub fn listen(tx: mpsc::SyncSender<String>) -> io::Result<()> {
    let listener = Arc::new(bind("in/events.sock")?);
    for _ in 0..2 {
        let listener = listener.clone();
        let tx = tx.clone();
        thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let timeout = Some(Duration::from_secs(2));
                let _ = stream.set_read_timeout(timeout);
                let _ = stream.set_write_timeout(timeout);
                let status = accept(&mut stream, &tx).unwrap_or(400);
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status} {}\r\nCache-Control: no-store\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    if status == 204 {
                        "No Content"
                    } else {
                        "Rejected"
                    }
                );
            }
        });
    }
    Ok(())
}

pub fn advice(host: &str, events: &BTreeMap<String, i64>, out: &mut Vec<Value>) {
    let n = |key: &str| events.get(key).copied().unwrap_or_default();
    let mut suggest = |count: i64, action: &str| {
        out.push(json!({"site":host,"path":"","count":count,"signal":"engagement","action":action}))
    };
    let errors = n("error") + n("rejection");
    if errors > 0 {
        suggest(
            errors,
            "Check browser errors. Reproduce key flows on mobile and desktop. No error text was collected.",
        );
    }
    if n("page") >= 30 && n("interaction") * 5 < n("page") {
        suggest(
            n("page"),
            "Fewer than 20% of opted-in page loads recorded a feature action. Check whether the primary controls are visible on mobile.",
        );
    }
    if n("searchExit") >= 10 && n("searchExit") * 2 > n("search") + n("countrySearch") {
        suggest(
            n("searchExit"),
            "Search was the last measured action on many exits. Test result clarity and empty states. Visitors may also have found the answer.",
        );
    }
    if n("tourStart") >= 10 && n("tourFinish") * 2 < n("tourStart") {
        suggest(
            n("tourStart"),
            "Tour completions are below half of starts in this period. Test a shorter introduction and clearer progress controls.",
        );
    }
    if n("page") >= 50 {
        let feature = match host {
            "importtal.dk" => "chart",
            "danmarkistatestik.dk" => "compare",
            "tsrv.pw" => "project",
            _ => "filter",
        };
        if n(feature) == 0 {
            suggest(
                n("page"),
                &format!(
                    "No {feature} actions were recorded. Verify collection and placement before changing the feature."
                ),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_known_site_actions() {
        assert!(allowed(2, "style:german-pils"));
        assert!(allowed(0, "search>detail"));
        assert!(!allowed(0, "style:german-pils"));
        assert!(!allowed(1, "search>detail"));
        assert!(!allowed(2, "style:private"));
        assert!(!allowed(2, "error:stack"));
        assert!(!allowed(0, "search>private"));
    }

    #[test]
    fn validate_and_queue_without_tab_ids() {
        let (tx, rx) = mpsc::sync_channel(4);
        for (origin, event, ok) in [
            ("importtal.dk", "search", true),
            ("other.test", "search", false),
            ("importtal.dk", "private", false),
        ] {
            let (mut client, mut server) = UnixStream::pair().unwrap();
            let body = json!(["1234567890abcdef", false, [event]]).to_string();
            write!(client,"POST /_fjord/events HTTP/1.1\r\nHost: importtal.dk\r\nContent-Type: text/plain\r\nSec-Fetch-Site: same-origin\r\nOrigin: https://{origin}\r\nContent-Length: {}\r\n\r\n{body}",body.len()).unwrap();
            assert_eq!(accept(&mut server, &tx) == Some(204), ok);
        }
        let line = rx.try_recv().unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&line).unwrap(),
            json!({"site":"importtal.dk","engagement":["search"]})
        );
        assert!(rx.try_recv().is_err());
    }
}
