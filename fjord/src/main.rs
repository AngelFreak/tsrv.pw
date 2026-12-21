mod engagement;
mod history;
mod security;
use maxminddb::{Reader, geoip2};
use rusqlite::{Connection, params};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs,
    io::{self, BufRead, BufReader, Read, Write},
    net::IpAddr,
    os::unix::{
        fs::PermissionsExt,
        net::{UnixListener, UnixStream},
    },
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

const LIMITS: [i64; 20] = [
    1, 2, 3, 5, 8, 12, 16, 25, 40, 65, 100, 150, 250, 400, 650, 1000, 2000, 5000, 10000, 60000,
];
static CONNECTED: AtomicUsize = AtomicUsize::new(0);
static DROPPED: AtomicUsize = AtomicUsize::new(0);
fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
        / 60
}
fn open() -> rusqlite::Result<Connection> {
    let c = Connection::open("db/traffic.sqlite")?;
    c.execute_batch(
        "PRAGMA cache_size=-1024; PRAGMA temp_store=MEMORY; PRAGMA busy_timeout=2000;",
    )?;
    Ok(c)
}
fn setup(db: &Connection) -> rusqlite::Result<()> {
    db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA secure_delete=ON; PRAGMA synchronous=NORMAL;
 CREATE TABLE IF NOT EXISTS counts(m INTEGER,host TEXT,k TEXT,v TEXT,n INTEGER,PRIMARY KEY(m,host,k,v)) WITHOUT ROWID;
 CREATE TABLE IF NOT EXISTS sites(host TEXT PRIMARY KEY,seen INTEGER);
 CREATE TABLE IF NOT EXISTS salt(day INTEGER PRIMARY KEY, secret BLOB);
 CREATE TABLE IF NOT EXISTS visit_tracking(started INTEGER);
 INSERT INTO visit_tracking SELECT unixepoch()/60 WHERE NOT EXISTS (SELECT 1 FROM visit_tracking);
 CREATE TEMP TABLE IF NOT EXISTS active(id BLOB PRIMARY KEY,seen INTEGER) WITHOUT ROWID;
 CREATE INDEX IF NOT EXISTS temp.active_seen ON active(seen);
 CREATE TABLE IF NOT EXISTS resources(host TEXT,path TEXT,status INTEGER,observed REAL,PRIMARY KEY(host,path)) WITHOUT ROWID;
 CREATE TABLE IF NOT EXISTS meta(started INTEGER);
 INSERT INTO meta SELECT unixepoch()/60 WHERE NOT EXISTS (SELECT 1 FROM meta);")
}
fn site(raw: &str) -> String {
    let x = raw.trim_end_matches('.').to_ascii_lowercase();
    let s = x.strip_prefix("www.").unwrap_or(&x);
    if s.len() > 253
        || !s.contains('.')
        || !s
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b".-".contains(&c))
        || s.parse::<IpAddr>().is_ok()
    {
        return String::new();
    }
    s.to_string()
}
fn referer(raw: &str, host: &str) -> String {
    let name = raw
        .split_once("://")
        .map(|(_, x)| site(x.split(['/', ':', '?', '#']).next().unwrap_or("")))
        .unwrap_or_default();
    if name.is_empty() {
        "Direct / unknown".into()
    } else if name == host {
        "Internal".into()
    } else {
        name
    }
}
// Self-declared product tokens, not verified identities. Never store free-form UA text.
const AGENTS: &[(&str, &str, &str)] = &[
    ("artex-assessment", "ARTEX Assessment", "Security"),
    ("artex", "ARTEX", "Security"),
    ("nuclei", "Nuclei", "Security"),
    ("nikto", "Nikto", "Security"),
    ("zgrab", "ZGrab", "Security"),
    ("zaproxy", "ZAP", "Security"),
    ("owasp zap", "ZAP", "Security"),
    ("burpsuite", "Burp Suite", "Security"),
    ("burp suite", "Burp Suite", "Security"),
    ("sqlmap", "sqlmap", "Security"),
    ("nessus", "Nessus", "Security"),
    ("security scanner", "Security scanner", "Security"),
    ("oai-searchbot", "OAI-SearchBot", "AI"),
    ("chatgpt-user", "ChatGPT-User", "AI"),
    ("gptbot", "GPTBot", "AI"),
    ("claude-searchbot", "Claude-SearchBot", "AI"),
    ("claude-user", "Claude-User", "AI"),
    ("claudebot", "ClaudeBot", "AI"),
    ("anthropic-ai", "Anthropic AI", "AI"),
    ("perplexity-user", "Perplexity-User", "AI"),
    ("perplexitybot", "PerplexityBot", "AI"),
    ("mistralai-user", "MistralAI-User", "AI"),
    ("meta-externalagent", "Meta-ExternalAgent", "AI"),
    ("meta-externalfetcher", "Meta-ExternalFetcher", "AI"),
    ("google-cloudvertexbot", "Google-CloudVertexBot", "AI"),
    ("amazonbot", "Amazonbot", "Crawler"),
    ("ccbot", "CCBot", "Crawler"),
    ("bytespider", "Bytespider", "Crawler"),
    ("applebot", "Applebot", "Crawler"),
];
fn category(name: &str) -> &'static str {
    AGENTS
        .iter()
        .find(|(_, label, _)| name == *label)
        .map(|a| a.2)
        .unwrap_or(match name {
            "Googlebot" | "Bingbot" | "DuckDuckBot" => "Crawler",
            _ => "Other",
        })
}
fn bot(ua: &str) -> Option<&'static str> {
    for &(token, label, _) in AGENTS {
        if ua.match_indices(token).any(|(i, _)| {
            let plain = |c: char| c.is_ascii_alphanumeric() || c == '_';
            !ua[..i].ends_with(plain) && !ua[i + token.len()..].starts_with(plain)
        }) {
            return Some(label);
        }
    }
    for (key, n) in [
        ("googlebot", "Googlebot"),
        ("bingbot", "Bingbot"),
        ("duckduckbot", "DuckDuckBot"),
        ("facebookexternalhit", "Facebook"),
        ("uptime", "Monitoring"),
        ("curl/", "CLI / scripts"),
        ("wget/", "CLI / scripts"),
        ("python", "CLI / scripts"),
        ("go-http", "CLI / scripts"),
    ] {
        if ua.contains(key) {
            return Some(n);
        }
    }
    if ua.is_empty()
        || [
            "bot",
            "crawler",
            "spider",
            "headless",
            "scrapy",
            "preview",
            "scanner",
            "fetcher",
            "httpclient",
            "lighthouse",
        ]
        .iter()
        .any(|k| ua.contains(k))
    {
        Some("Other automation")
    } else {
        None
    }
}
fn browser(ua: &str) -> &'static str {
    for (s, n) in [
        ("edg", "Edge"),
        ("opr/", "Opera"),
        ("firefox", "Firefox"),
        ("fxios", "Firefox"),
        ("chrome", "Chrome"),
        ("crios", "Chrome"),
        ("safari", "Safari"),
    ] {
        if ua.contains(s) {
            return n;
        }
    }
    "Other"
}
fn device(ua: &str) -> &'static str {
    if ua.contains("ipad")
        || ua.contains("tablet")
        || (ua.contains("android") && !ua.contains("mobile"))
    {
        "Tablet"
    } else if ua.contains("mobile") || ua.contains("iphone") {
        "Mobile"
    } else {
        "Desktop"
    }
}
fn path(raw: &str, section: &str) -> String {
    if raw == "/" && matches!(section, "trade" | "energy" | "ports" | "directory") {
        return format!("/?page={section}");
    }
    let p = raw.split(['?', '#']).next().unwrap_or("/");
    if p.len() > 100
        || p.contains('@')
        || p.contains('%')
        || p.chars().any(|x| x.is_control())
        || p.split('/')
            .any(|s| s.len() > 40 || s.len() > 6 && s.bytes().all(|b| b.is_ascii_digit()))
    {
        return "/[redacted]".into();
    }
    p.into()
}
fn seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
// Keep only counters without free-form request data beyond the investigation window.
fn expire_requests(db: &Connection, now: i64) -> rusqlite::Result<()> {
    let cutoff = now - 30 * 86400;
    db.execute("DELETE FROM requests WHERE ts <= ?", [cutoff])?;
    db.execute(
        "DELETE FROM counts WHERE m < ? AND k IN ('agent','human_detail','page','error','source')",
        [cutoff / 60],
    )?;
    Ok(())
}

#[test]
fn retention_preserves_recent_and_summary_counts() {
    let db = Connection::open_in_memory().unwrap();
    setup(&db).unwrap();
    history::setup(&db).unwrap();
    db.execute_batch("INSERT INTO requests VALUES(1,120,'a','192.0.2.1','test','{}'),(2,121,'a','192.0.2.2','test','{}');
        INSERT INTO counts VALUES(1,'a','page','/old',1),(1,'a','status','200',1),
        (2,'a','page','/recent',1),(1,'a','source','example.org',1)").unwrap();
    expire_requests(&db, 30 * 86400 + 120).unwrap();
    let remaining: i64 = db
        .query_row("SELECT sum(id) FROM requests", [], |r| r.get(0))
        .unwrap();
    assert_eq!(remaining, 2);
    let count: i64 = db
        .query_row("SELECT count(*) FROM counts", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 2);
}

struct Collector {
    db: Connection,
    geo: Reader<Vec<u8>>,
    day: i64,
    secret: [u8; 32],
    last_cleanup: i64,
    session_key: [u8; 32],
    last_prune: i64,
}
impl Collector {
    fn new(db: Connection, geo: Reader<Vec<u8>>) -> Result<Self> {
        setup(&db)?;
        history::setup(&db)?;
        Ok(Self {
            session_key: db.query_row("SELECT randomblob(32)", [], |r| r.get(0))?,
            last_prune: -1,
            db,
            geo,
            day: -1,
            secret: [0; 32],
            last_cleanup: -1,
        })
    }
    fn flush(&mut self, lines: &[String], m: i64) -> Result<()> {
        let time = seconds();
        engagement::live("");

        if lines.is_empty() && self.last_cleanup == m / 60 && self.last_prune == m {
            return Ok(());
        }
        let day = m / 1440;
        if day != self.day {
            self.db
                .execute("INSERT OR IGNORE INTO salt VALUES(?,randomblob(32))", [day])?;
            self.secret = self
                .db
                .query_row("SELECT secret FROM salt WHERE day=?", [day], |r| r.get(0))?;
            self.day = day;
        }
        let tx = self.db.transaction()?;
        if self.last_prune != m {
            tx.execute(
                "DELETE FROM active WHERE seen <= ?",
                [time.saturating_sub(1800)],
            )?;
        }
        if self.last_cleanup != m / 60 {
            expire_requests(&tx, time as i64)?;
            // Daily HLL secrets are transient cryptographic state, not traffic records.
            tx.execute("DELETE FROM salt WHERE day != ?", [day])?;
        }
        {
            let mut inc=tx.prepare_cached("INSERT INTO counts VALUES(?,?,?,?,?) ON CONFLICT(m,host,k,v) DO UPDATE SET n=CASE WHEN k='unique' THEN max(n,excluded.n) ELSE n+excluded.n END")?;
            for line in lines {
                let Ok(obj) = serde_json::from_str::<Value>(line) else {
                    DROPPED.fetch_add(1, Ordering::Relaxed);
                    continue;
                };
                let val = |k: &str| obj[k].as_str().unwrap_or_default();
                let host = site(val("site"));
                if let Some(events) = obj["engagement"].as_array() {
                    for event in events.iter().filter_map(Value::as_str) {
                        inc.execute(params![m, host, "engagement", event, 1])?;
                    }
                    continue;
                }
                let status = obj["status"].as_i64().unwrap_or(0);
                if host.is_empty() || !(100..600).contains(&status) {
                    continue;
                }
                let min = (obj["ts"].as_f64().unwrap_or(0.) / 60.) as i64;
                let min = if min.abs_diff(m) < 3 && min / 1440 == day {
                    min
                } else {
                    m
                };
                tx.execute("INSERT INTO sites VALUES(?,?) ON CONFLICT(host) DO UPDATE SET seen=max(seen,excluded.seen)",params![host,min])?;
                let mut add =
                    |k: &str, v: &str, n: i64| inc.execute(params![min, host, k, v, n]).map(|_| ());
                let ua = val("agent").to_ascii_lowercase();
                let duration = obj["duration"].as_f64().unwrap_or(0.) * 1000.;
                let upper = LIMITS
                    .iter()
                    .find(|&&x| duration <= x as f64)
                    .copied()
                    .unwrap_or(60001);
                add("latency", &upper.to_string(), 1)?;
                add("status", &status.to_string(), 1)?;
                add("bytes", "", obj["size"].as_i64().unwrap_or(0))?;
                let route = path(val("route"), val("section"));
                if val("verb") == "GET"
                    && matches!(
                        route.as_str(),
                        "/favicon.ico"
                            | "/robots.txt"
                            | "/sitemap.xml"
                            | "/apple-touch-icon.png"
                            | "/manifest.json"
                    )
                    && matches!(status, 200 | 304 | 404 | 410)
                {
                    let observed = obj["ts"].as_f64().unwrap_or(time as f64);
                    tx.execute("INSERT INTO resources VALUES(?,?,?,?) ON CONFLICT(host,path) DO UPDATE SET status=excluded.status,observed=excluded.observed WHERE excluded.observed>=resources.observed",params![host,route,status,observed])?;
                }
                if status >= 400 {
                    add("error", &format!("{status} {route}"), 1)?
                }
                let ip = val("network").parse::<IpAddr>().ok();
                let country = ip
                    .and_then(|addr| self.geo.lookup(addr).ok())
                    .and_then(|hit| hit.decode::<geoip2::Country>().ok().flatten())
                    .and_then(|r| r.country.iso_code)
                    .unwrap_or("??");
                let automation = bot(&ua);
                let method = match val("verb") {
                    m @ ("GET" | "HEAD" | "POST" | "PUT" | "DELETE" | "OPTIONS" | "PATCH"
                    | "TRACE" | "CONNECT") => m,
                    _ => "OTHER",
                };
                let ts = obj["ts"].as_f64().unwrap_or_default() as u64;
                let ts = if ts == 0 { time } else { ts.min(time) };
                let mut kind = automation.map(category).unwrap_or("Unclassified");
                let mut visit_start = false;
                if let Ok(peer) = val("peer").parse::<IpAddr>() {
                    let family = browser(&ua);
                    let navigation = val("dest") == "document" && val("mode") == "navigate"
                        || val("dest").is_empty()
                            && val("mode").is_empty()
                            && val("accept").contains("text/html");
                    if automation.is_none()
                        && method == "GET"
                        && matches!(status, 200 | 304)
                        && navigation
                        && family != "Other"
                        && ua.starts_with("mozilla/")
                        && val("purpose").is_empty()
                        && val("legacy_purpose").is_empty()
                    {
                        kind = "Likely human";
                        let id = blake3::keyed_hash(
                            &self.session_key,
                            format!("{host}|{peer}|{ua}").as_bytes(),
                        );
                        let key = &id.as_bytes()[..16];
                        visit_start = tx.execute("INSERT INTO active VALUES(?,?) ON CONFLICT(id) DO UPDATE SET seen=excluded.seen WHERE active.seen <= excluded.seen-1800",params![key,ts])? == 1;
                        if visit_start {
                            add("visit", "", 1)?;
                        } else {
                            tx.execute(
                                "UPDATE active SET seen=max(seen,?) WHERE id=?",
                                params![ts, key],
                            )?;
                        }
                        add("Likely human", family, 1)?;
                        add(
                            "human_detail",
                            &json!([family, country, method, route, status]).to_string(),
                            1,
                        )?;
                    }
                    let row = json!({"time":ts,"site":host,"ip":peer.to_string(),
                        "agent":val("agent").chars().take(1024).collect::<String>(),
                        "client":automation.unwrap_or_else(|| browser(&ua)),
                        "kind":kind,"visitStart":visit_start,
                        "country":country,"method":method,"path":route,"status":status});
                    history::insert(&tx, &row)?;
                }
                if let Some(b) = automation {
                    let detail = json!([b, country, method, route, status]);
                    add("agent", &detail.to_string(), 1)?;
                    add("bot", b, 1)?;
                    continue;
                }
                if val("verb") != "GET" || !((200..300).contains(&status) || status == 304) {
                    continue;
                }
                let doc = val("dest") == "document"
                    || val("dest").is_empty()
                        && (val("accept").contains("text/html")
                            || !route.contains('.')
                            || route.ends_with(".html"));
                if !doc {
                    continue;
                }
                add("page", &route, 1)?;
                add("device", device(&ua), 1)?;
                add("browser", browser(&ua), 1)?;
                add("source", &referer(val("origin"), &host), 1)?;
                add("country", country, 1)?;
                // The discarded hash leaves only an HLL register and its rank.
                let hash = blake3::keyed_hash(
                    &self.secret,
                    format!("{}|{}", val("network"), ua).as_bytes(),
                );
                let bits = u64::from_le_bytes(hash.as_bytes()[..8].try_into()?);
                add(
                    "unique",
                    &(bits & 1023).to_string(),
                    ((bits >> 10).leading_zeros() - 10 + 1) as i64,
                )?;
            }
        }
        tx.commit()?;
        self.last_prune = m;
        self.last_cleanup = m / 60;
        Ok(())
    }
}
#[derive(Default)]
struct Summary {
    req: i64,
    views: i64,
    visits: i64,
    human_views: i64,
    bots: i64,
    bytes: i64,
    c4: i64,
    c5: i64,
    hist: BTreeMap<i64, i64>,
}
impl Summary {
    fn add(&mut self, k: &str, v: &str, n: i64) {
        match k {
            "status" => {
                self.req += n;
                if v.starts_with('4') {
                    self.c4 += n
                }
                if v.starts_with('5') {
                    self.c5 += n
                }
            }
            "visit" => self.visits += n,
            "Likely human" => self.human_views += n,
            "page" => self.views += n,
            "bot" => self.bots += n,
            "bytes" => self.bytes += n,
            "latency" => *self.hist.entry(v.parse().unwrap_or_default()).or_default() += n,
            _ => {}
        }
    }
    fn value(&self) -> Value {
        let mut count = 0;
        let p95 = self
            .hist
            .iter()
            .find(|&(_, v)| {
                count += v;
                count * 100 >= self.req * 95
            })
            .map(|(k, _)| *k);
        json!({"visits":self.visits,"humanViews":self.human_views,"requests":self.req,"views":self.views,"bots":self.bots,"bytes":self.bytes,"client":self.c4,"server":self.c5,"p95":p95})
    }
}
fn estimate(regs: &[u8; 1024]) -> u64 {
    let zeros = regs.iter().filter(|v| **v == 0).count();
    let raw = 0.7213 / (1. + 1.079 / 1024.) * 1024. * 1024.
        / regs.iter().map(|&v| 2f64.powi(-(v as i32))).sum::<f64>();
    if raw <= 2560. && zeros > 0 {
        (1024. * (1024. / zeros as f64).ln()).round() as u64
    } else {
        raw.round() as u64
    }
}
fn report(db: &Connection, filter: &str, span: i64, m: i64) -> Result<Value> {
    let started = db.query_row("SELECT started FROM meta", [], |r| r.get::<_, i64>(0))?;
    let (step, len) = match span {
        -1 => {
            let minutes = (m + 1 - started).max(1);
            let step = (minutes + 59) / 60;
            (step, (minutes + step - 1) / step)
        }
        60 => (1, 60),
        10080 => (180, 56),
        43200 => (720, 60),
        _ => (30, 48),
    };
    let start = m + 1 - step * len;
    let mut sites: BTreeMap<String, Summary> = BTreeMap::new();
    for h in db
        .prepare("SELECT host FROM sites")?
        .query_map([], |r| r.get::<_, String>(0))?
    {
        sites.insert(h?, Summary::default());
    }
    let mut engagement: BTreeMap<String, BTreeMap<String, i64>> = BTreeMap::new();
    let mut total = Summary::default();
    let mut series: Vec<Summary> = (0..len).map(|_| Summary::default()).collect();
    let mut groups: BTreeMap<String, BTreeMap<String, i64>> = BTreeMap::new();
    let mut recent = 0;
    let mut hll: BTreeMap<i64, [u8; 1024]> = BTreeMap::new();
    let mut errors = Vec::new();
    let mut agents: BTreeMap<&str, Vec<Value>> = BTreeMap::new();
    let mut q =
        db.prepare("SELECT m,host,k,v,n FROM counts WHERE m BETWEEN ? AND ? ORDER BY m DESC")?;
    let mut rows = q.query([start, m])?;
    while let Some(row) = rows.next()? {
        let ts: i64 = row.get(0)?;
        let host = row.get_ref(1)?.as_str()?;
        let k = row.get_ref(2)?.as_str()?;
        let v = row.get_ref(3)?.as_str()?;
        let n: i64 = row.get(4)?;
        if let Some(s) = sites.get_mut(host) {
            s.add(k, v, n)
        }
        if !filter.is_empty() && filter != host {
            continue;
        }
        if k == "engagement" {
            *engagement
                .entry(host.to_owned())
                .or_default()
                .entry(v.to_owned())
                .or_default() += n;
            continue;
        }
        total.add(k, v, n);
        series[((ts - start) / step) as usize].add(k, v, n);
        match k {
            "unique" => {
                let slot = &mut hll.entry(ts / 1440).or_insert([0; 1024])[v.parse::<usize>()?];
                *slot = (*slot).max(n as u8)
            }
            "agent" | "human_detail" => {
                let info: Value = serde_json::from_str(v)?;
                let kind = if k == "human_detail" {
                    "Likely human"
                } else {
                    category(info[0].as_str().unwrap_or(""))
                };
                let log = agents.entry(kind).or_default();
                if log.len() < 60 {
                    log.push(json!([ts, host, info, n]));
                }
            }
            "bytes" | "latency" | "visit" => {}
            _ => {
                if ts > m - 5 && k == "status" {
                    recent += n
                }
                if k == "error" && errors.len() < 60 {
                    errors.push(json!([ts, host, v, n]));
                }
                if k == "bot" {
                    let counts = groups.entry(category(v).to_string()).or_default();
                    *counts.entry(v.to_string()).or_default() += n;
                }
                let g = groups.entry(k.to_owned()).or_default();
                if g.len() < 3000 || g.contains_key(v) {
                    *g.entry(v.to_string()).or_default() += n
                } else {
                    *g.entry("Other".to_string()).or_default() += n
                }
            }
        }
    }
    let mut suggestions = Vec::new();
    for (host, counts) in &engagement {
        engagement::advice(host, counts, &mut suggestions);
    }
    for (host, summary) in &sites {
        if !filter.is_empty() && filter != host {
            continue;
        }
        if summary.c5 > 0 {
            suggestions.push(json!({"site":host,"path":"","count":summary.c5,"action":"Review server errors in HTTP health and check the affected service logs."}));
        }
        let mut stmt=db.prepare("SELECT path,status,CAST(observed/60 AS INTEGER) FROM resources WHERE host=? AND observed>=? ORDER BY path")?;
        let mut resources = stmt.query(params![host, start * 60])?;
        while let Some(row) = resources.next()? {
            let resource = row.get_ref(0)?.as_str()?;
            let status: i64 = row.get(1)?;
            if status != 404 && status != 410 {
                continue;
            }
            let action = match resource {
                "/favicon.ico" => {
                    "Serve the site icon at /favicon.ico for browsers that request it automatically."
                }
                "/robots.txt" => {
                    "Review the shared robots.txt route and restore the crawler policy."
                }
                "/sitemap.xml" => {
                    "Consider a sitemap listing canonical public pages if the site has multiple indexable URLs."
                }
                "/apple-touch-icon.png" => {
                    "Consider a home-screen icon for visitors saving this site on iOS."
                }
                "/manifest.json" => {
                    "Check whether the site advertises an app manifest before adding one."
                }
                _ => continue,
            };
            let count:i64=db.query_row("SELECT COALESCE(sum(n),0) FROM counts WHERE m BETWEEN ? AND ? AND host=? AND k='error' AND v=?",params![start,m,host,format!("{status} {resource}")],|r|r.get(0))?;
            if count > 0 {
                suggestions.push(json!({"site":host,"path":resource,"status":status,"last":row.get::<_,i64>(2)?,"count":count,"action":action}));
            }
        }
    }
    let tracking: i64 = db.query_row("SELECT started FROM visit_tracking", [], |r| r.get(0))?;
    let sites = sites
        .iter()
        .map(|(name, s)| json!([name, s.value()]))
        .collect::<Vec<_>>();
    let mut top = BTreeMap::new();
    for (k, g) in groups {
        let mut v: Vec<_> = g.into_iter().collect();
        v.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
        if k != "country" {
            v.truncate(50)
        }
        top.insert(k, v);
    }
    Ok(
        json!({"engagement":engagement,"liveTabs":engagement::live(filter),"suggestions":suggestions,"tracking":tracking,"at":m,"start":start,"started":started,"step":step,"recent":recent,"visitors":hll.values().map(estimate).sum::<u64>(),
 "connected":CONNECTED.load(Ordering::Relaxed)>0,"dropped":DROPPED.load(Ordering::Relaxed),"total":total.value(),
 "sites":sites,"series":series.iter().map(Summary::value).collect::<Vec<_>>(),"groups":top,"errors":errors,"agents":agents}),
    )
}

fn serve(mut stream: UnixStream) -> Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    stream.set_write_timeout(Some(Duration::from_secs(3)))?;
    let mut buf = [0; 8192];
    let mut used = 0;
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut request = httparse::Request::new(&mut headers);
    loop {
        let n = stream.read(&mut buf[used..])?;
        if n == 0 {
            return Ok(());
        }
        used += n;
        if buf[..used].windows(4).any(|s| s == b"\r\n\r\n") {
            break;
        }
    }
    if request.parse(&buf[..used])?.is_partial() {
        return Ok(());
    }
    let header = |name: &str| {
        request
            .headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case(name))
            .and_then(|h| std::str::from_utf8(h.value).ok())
            .unwrap_or_default()
    };
    let host = header("host").split(':').next().unwrap_or("");
    // Only the page itself may change anything: another website cannot send
    // this header without permission, and the browser reports where it came from.
    let post = request.method == Some("POST")
        && header("x-fjord") == "1"
        && header("sec-fetch-site") == "same-origin"
        && request.path.is_some_and(|p| p.starts_with("/api/address?"));
    if !(request.method == Some("GET") || post)
        || !matches!(host, "127.0.0.1" | "localhost")
        || header("sec-fetch-site") == "cross-site" && header("sec-fetch-mode") != "navigate"
    {
        stream.write_all(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n")?;
        return Ok(());
    }
    let uri = request.path.unwrap_or("/");
    let (path, query) = uri.split_once('?').unwrap_or((uri, ""));
    let arg = |k: &str| {
        query
            .split('&')
            .filter_map(|s| s.split_once('='))
            .find(|(a, _)| *a == k)
            .map(|(_, b)| b)
            .unwrap_or_default()
    };
    if path == "/favicon.ico" {
        let icon = include_bytes!("../web/favicon.ico");
        write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Type: image/x-icon\r\nCache-Control: private, max-age=3600\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            icon.len()
        )?;
        stream.write_all(icon)?;
        return Ok(());
    }
    let data;
    let (mime, body) = match path {
        "/" => ("text/html", include_str!("../web/index.html")),
        "/icon.svg" => ("image/svg+xml", include_str!("../web/icon.svg")),
        "/style.css" => ("text/css", include_str!("../web/style.css")),
        "/app.js" => ("text/javascript", include_str!("../web/app.js")),
        "/world.json" => ("application/json", include_str!("../web/world.json")),
        "/api/requests" => {
            data = history::read(arg, header("x-fjord-viewer"))?;
            ("application/json", data.as_str())
        }
        "/api/security" => {
            data = security::read(
                Path::new("guard"),
                arg("span").parse().unwrap_or(1440),
                now() as u64 * 60,
            )
            .to_string();
            ("application/json", data.as_str())
        }
        "/api/address" => {
            let (dir, ip) = (Path::new("guard"), arg("ip").replace("%3A", ":"));
            data = if post {
                security::change(dir, &ip, arg("action"))
            } else {
                security::address(dir, &ip, now() as u64 * 60)
            }
            .to_string();
            ("application/json", data.as_str())
        }
        "/api" => {
            data = report(
                &open()?,
                arg("site"),
                arg("span").parse().unwrap_or(1440),
                now(),
            )?
            .to_string();
            ("application/json", data.as_str())
        }
        _ => {
            stream.write_all(b"HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n")?;
            return Ok(());
        }
    };
    write!(
        stream,
        "HTTP/1.1 200 OK\r\nContent-Type: {mime}; charset=utf-8\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nContent-Security-Policy: default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )?;
    Ok(())
}
fn bind(path: &str) -> io::Result<UnixListener> {
    if Path::new(path).exists() {
        fs::remove_file(path)?;
    }
    let socket = UnixListener::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(socket)
}
fn main() -> Result<()> {
    let mut store = Collector::new(open()?, Reader::open_readfile("country.mmdb")?)?;
    store.flush(&[], now())?;
    let input = bind("in/ingest.sock")?;
    let output = bind("run/dashboard.sock")?;
    let (tx, rx) = mpsc::sync_channel::<String>(4096);
    engagement::listen(tx.clone())?;
    thread::spawn(move || {
        for conn in input.incoming().flatten() {
            let sender = tx.clone();
            thread::spawn(move || {
                CONNECTED.fetch_add(1, Ordering::Relaxed);
                for line in BufReader::new(conn).lines().map_while(|r| r.ok()) {
                    if line.len() > 32768 || sender.try_send(line).is_err() {
                        DROPPED.fetch_add(1, Ordering::Relaxed);
                    }
                }
                CONNECTED.fetch_sub(1, Ordering::Relaxed);
            });
        }
    });
    let output = Arc::new(output);
    for _ in 0..3 {
        let listener = output.clone();
        thread::spawn(move || {
            for conn in listener.incoming().flatten() {
                if let Err(err) = serve(conn) {
                    eprintln!("dashboard: {err}");
                }
            }
        });
    }
    loop {
        let mut batch = Vec::new();
        match rx.recv_timeout(Duration::from_secs(30)) {
            Ok(line) => {
                batch.push(line);
                thread::sleep(Duration::from_millis(300));
                batch.extend(rx.try_iter().take(2047));
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => return Err("receiver closed".into()),
            _ => (),
        }
        if let Err(e) = store.flush(&batch, now()) {
            DROPPED.fetch_add(batch.len(), Ordering::Relaxed);
            eprintln!("aggregate: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn privacy_and_classification() {
        assert_eq!(site("www.IMPORTTAL.DK"), "importtal.dk");
        assert_eq!(
            referer("https://www.example.org/x?token=abcdef", "importtal.dk"),
            "example.org"
        );
        assert_eq!(
            referer("https://www.importtal.dk/a", "importtal.dk"),
            "Internal"
        );
        assert_eq!(path("/", "energy"), "/?page=energy");
        assert_eq!(path("/?token=secret", "other"), "/");
        assert_eq!(path("/account/123456789", ""), "/[redacted]");
        assert!(bot("googlebot").is_some());
        assert!(bot("mozilla/5.0 firefox").is_none());
    }
    #[test]
    fn declared_agents() {
        for (ua, label, group) in [
            (
                "ARTEX-Assessment/1.0 (engagement=private)",
                "ARTEX Assessment",
                "Security",
            ),
            ("ARTEX/1.2", "ARTEX", "Security"),
            (
                "Mozilla/5.0 (compatible; OAI-SearchBot/1.0)",
                "OAI-SearchBot",
                "AI",
            ),
            ("Claude-SearchBot/1", "Claude-SearchBot", "AI"),
            ("ChatGPT-User/1.0", "ChatGPT-User", "AI"),
            ("Perplexity-User/1", "Perplexity-User", "AI"),
            ("Googlebot/2.1", "Googlebot", "Crawler"),
        ] {
            assert_eq!(bot(&ua.to_ascii_lowercase()), Some(label));
            assert_eq!(category(label), group);
        }
        assert_eq!(bot("mozilla/5.0 startexplorer"), None);
    }
    #[test]
    fn reports() {
        let db = Connection::open_in_memory().unwrap();
        setup(&db).unwrap();
        db.execute_batch("INSERT INTO sites VALUES('a.test',100),('b.test',102);
 INSERT INTO counts VALUES(100,'a.test','status','200',10),(100,'a.test','page','/',2),(101,'a.test','unique','4',2),
 (100,'a.test','unique','4',1),(102,'a.test','unique','8',2),(100,'a.test','latency','2',10),
 (102,'b.test','error','503 /',1),(102,'b.test','status','503',1),(2,'b.test','status','500',1);").unwrap();
        let all = report(&db, "", 60, 102).unwrap();
        assert_eq!(all["total"]["requests"], 11);
        assert_eq!(all["errors"][0][2], "503 /");
        assert_eq!(all["visitors"], 2);
        let one = report(&db, "a.test", 60, 102).unwrap();
        assert_eq!(one["total"]["p95"], 2);
        assert_eq!(one["total"]["server"], 0);
        assert_eq!(one["total"]["views"], 2);
        assert_eq!(one["series"][57]["requests"], 10);
    }
}
