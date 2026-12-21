use super::*;

pub fn setup(db: &Connection) -> Result<()> {
    db.execute_batch("CREATE TABLE IF NOT EXISTS requests(
      id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, host TEXT NOT NULL, ip TEXT NOT NULL, kind TEXT NOT NULL, body TEXT NOT NULL);
      CREATE INDEX IF NOT EXISTS req_time ON requests(ts);
      CREATE INDEX IF NOT EXISTS req_site ON requests(host,id);
      CREATE INDEX IF NOT EXISTS req_peer ON requests(ip,id);
      CREATE INDEX IF NOT EXISTS req_kind ON requests(kind,id);")?;
    // Older collectors stored minute totals without a route. Fill only the missing hits.
    if db.query_row("PRAGMA user_version", [], |row| row.get::<_, i64>(0))? == 0 {
        db.execute_batch(
            "BEGIN IMMEDIATE;
          WITH details AS (
           SELECT m,host,json_extract(v,'$[0]') AS label,sum(n) AS hits
           FROM counts WHERE k='agent' GROUP BY m,host,label
          )
          INSERT INTO counts(m,host,k,v,n)
          SELECT b.m,b.host,'agent',json_array(b.v,null,null,null,null),b.n-coalesce(d.hits,0)
          FROM counts b LEFT JOIN details d ON (b.m=d.m AND b.host=d.host AND b.v=d.label)
          WHERE b.k='bot' AND b.n>coalesce(d.hits,0);
          PRAGMA user_version=1;
          COMMIT;",
        )?;
    }
    Ok(())
}
pub fn insert(db: &Connection, row: &Value) -> Result<()> {
    db.prepare_cached("INSERT INTO requests(ts,host,ip,kind,body) VALUES(?,?,?,?,?)")?
        .execute(params![
            row["time"].as_i64(),
            row["site"].as_str(),
            row["ip"].as_str(),
            row["kind"].as_str(),
            row.to_string()
        ])?;
    Ok(())
}
// URLSearchParams encodes spaces as '+'. Bound the work on malformed filter input.
fn decode(raw: &str) -> String {
    let mut bytes = raw.bytes().take(768);
    let mut out = Vec::new();
    while let Some(c) = bytes.next() {
        match c {
            b'+' => out.push(b' '),
            b'%' => {
                let mut digit = || bytes.next().and_then(|b| (b as char).to_digit(16));
                if let (Some(a), Some(b)) = (digit(), digit()) {
                    out.push((a * 16 + b) as u8)
                }
            }
            _ => out.push(c),
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn read<'a>(arg: impl Fn(&str) -> &'a str, viewer: &str) -> Result<String> {
    let db = open()?;
    let span = arg("span").parse::<i64>().unwrap_or(-1);
    let from = if matches!(span, 60 | 1440 | 10080 | 43200) {
        (now() + 1 - span) * 60
    } else {
        0
    };
    let grouped = arg("mode") == "ips";
    let search = decode(arg("q"));
    let kind = decode(arg("kind"));
    let mut clause = String::from("ts>=?1 AND id<=?2");
    let limit = arg("until")
        .parse::<i64>()
        .ok()
        .filter(|v| *v > 0)
        .unwrap_or(db.query_row("SELECT COALESCE(max(id),0) FROM requests", [], |r| r.get(0))?);
    let page = arg("page").parse::<u32>().unwrap_or(0);
    let mut bindings: Vec<rusqlite::types::Value> = vec![from.into(), limit.into()];
    if !arg("site").is_empty() {
        clause.push_str(" AND host=?");
        bindings.push(arg("site").to_owned().into());
    }
    if arg("hide") == "1" {
        clause.push_str(" AND ip<>? AND lower(json_extract(body,'$.agent')) NOT IN ('fjord uptime check','fjord server uptime check')");
        bindings.push(viewer.to_owned().into());
    }
    match kind.as_str() {
        "" => (),
        "Errors" => clause.push_str(" AND json_extract(body,'$.status')>=400"),
        "Visit starts" => clause.push_str(" AND json_extract(body,'$.visitStart')=1"),
        _ => {
            clause.push_str(" AND kind=?");
            bindings.push(kind.into());
        }
    }
    if let Ok(ip) = search.parse::<IpAddr>() {
        clause.push_str(" AND ip=?");
        bindings.push(ip.to_string().into());
    } else if !search.is_empty() {
        clause.push_str(" AND instr(lower(body),lower(?))>0");
        bindings.push(search.replace("ølverden.dk", "xn--lverden-p1a.dk").into());
    }
    let sql = if grouped {
        format!(
            "SELECT r.body,g.hits,g.sites FROM (SELECT max(id) AS latest,count(*) AS hits,count(DISTINCT host) AS sites FROM requests WHERE {clause} GROUP BY ip ORDER BY latest DESC LIMIT 101 OFFSET ?) g JOIN requests r ON r.id=g.latest ORDER BY r.id DESC"
        )
    } else {
        format!("SELECT body,1,1 FROM requests WHERE {clause} ORDER BY id DESC LIMIT 101 OFFSET ?")
    };
    bindings.push((i64::from(page) * 100).into());
    let mut stmt = db.prepare(&sql)?;
    let mut rows = stmt.query(rusqlite::params_from_iter(bindings))?;
    let mut data = Vec::new();
    while let Some(r) = rows.next()? {
        let mut item: Value = serde_json::from_str(r.get_ref(0)?.as_str()?)?;
        if grouped {
            item["hits"] = json!(r.get::<_, i64>(1)?);
            item["siteCount"] = json!(r.get::<_, i64>(2)?);
        }
        data.push(item);
    }
    let more = data.len() > 100;
    data.truncate(100);
    if arg("mode").is_empty() {
        return Ok(serde_json::to_string(&data)?);
    }
    Ok(json!({"rows":data,"more":more,"until":limit,"viewerKnown":viewer.parse::<IpAddr>().is_ok()}).to_string())
}
