use http_body_util::Full;
use hyper::{
    Method, Request, Response, StatusCode, body::Bytes, header::*, server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use std::{convert::Infallible, io};
use std::{sync::Arc, time::Duration};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

#[derive(Clone, Copy)]
struct Variant {
    data: &'static [u8],
    etag: &'static str,
}

struct Asset {
    mime: &'static str,
    raw: Variant,
    br: Option<Variant>,
    gz: Option<Variant>,
    immutable: bool,
}

include!(concat!(env!("SITE_ASSETS"), "/routes.rs"));

impl Asset {
    fn select(&self, headers: &HeaderMap) -> Option<(&'static str, Variant)> {
        let mut br = None;
        let mut gzip = None;
        let mut identity = None;
        let mut wildcard = None;
        for value in headers.get_all(ACCEPT_ENCODING) {
            for part in value.to_str().unwrap_or("").split(',') {
                let (name, q) = match part.split_once(';') {
                    None => (part, 1.0),
                    Some((name, weight)) => {
                        let q = weight
                            .trim()
                            .split_once('=')
                            .filter(|(k, _)| k.trim().eq_ignore_ascii_case("q"))
                            .and_then(|(_, v)| v.trim().parse::<f32>().ok())
                            .filter(|v| (0.0..=1.0).contains(v))
                            .unwrap_or(0.0);
                        (name, q)
                    }
                };
                let name = name.trim();
                if name.eq_ignore_ascii_case("br") {
                    br = Some(q);
                } else if name.eq_ignore_ascii_case("gzip") {
                    gzip = Some(q);
                } else if name.eq_ignore_ascii_case("identity") {
                    identity = Some(q);
                } else if name == "*" {
                    wildcard = Some(q);
                }
            }
        }
        let mut best = None;
        let mut quality = 0.0;
        for (enc, variant, q) in [
            ("br", self.br, br.or(wildcard)),
            ("gzip", self.gz, gzip.or(wildcard)),
            ("identity", Some(self.raw), identity),
        ] {
            if let (Some(v), Some(weight)) = (variant, q)
                && weight > quality
            {
                best = Some((enc, v));
                quality = weight;
            }
        }
        best.or_else(|| {
            (identity.is_none() && wildcard != Some(0.0)).then_some(("identity", self.raw))
        })
    }
}

// Caddy overwrites this header using the same predicates as log_skip.
// The standalone server is not published on the shared host.
fn statistics(headers: &HeaderMap) -> &'static str {
    match headers.get("x-tsrv-statistics").map(HeaderValue::as_bytes) {
        Some(b"on") => "on",
        Some(b"off") => "off",
        Some(b"signal") => "signal",
        _ => "standalone",
    }
}

fn preference<B>(req: &Request<B>, mode: &str) -> Response<Full<Bytes>> {
    let reply = Response::builder()
        .header(CACHE_CONTROL, "no-store")
        .header(X_CONTENT_TYPE_OPTIONS, "nosniff");
    let headers = req.headers();
    let host = headers
        .get(HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if host.is_empty()
        || headers
            .get(ORIGIN)
            .is_none_or(|v| v != format!("https://{host}").as_str())
        || headers
            .get("sec-fetch-site")
            .is_some_and(|v| v != "same-origin")
        || mode == "signal"
    {
        return reply.status(403).body(Full::default()).unwrap();
    }
    let choice = match req.uri().query() {
        Some("statistics=off") => "off; Max-Age=31536000",
        Some("statistics=on") => "; Max-Age=0",
        _ => return reply.status(400).body(Full::default()).unwrap(),
    };
    // Only the embedded HTML routes reach here. Never redirect to user input.
    reply
        .status(303)
        .header(LOCATION, format!("{}#statistics", req.uri().path()))
        .header(
            SET_COOKIE,
            format!("__Host-fjord1={choice}; Path=/; Secure; HttpOnly; SameSite=Lax"),
        )
        .body(Full::default())
        .unwrap()
}

fn respond<B>(req: Request<B>) -> Response<Full<Bytes>> {
    let mode = statistics(req.headers());
    let mut res = Response::builder().header(X_CONTENT_TYPE_OPTIONS, "nosniff");
    let asset = lookup(req.uri().path(), mode);
    let interactive = mode != "standalone"
        && asset
            .as_ref()
            .is_some_and(|a| a.mime.starts_with("text/html"));
    if interactive && req.method() == Method::POST && req.uri().query().is_some() {
        return preference(&req, mode);
    }
    if !matches!(*req.method(), Method::GET | Method::HEAD) {
        return res
            .status(405)
            .header(
                ALLOW,
                if interactive {
                    "GET, HEAD, POST"
                } else {
                    "GET, HEAD"
                },
            )
            .body(Full::default())
            .unwrap();
    }
    let Some(asset) = asset else {
        return res.status(404).body(Full::default()).unwrap();
    };
    if interactive {
        res = res.header(VARY, "Accept-Encoding, Cookie, DNT, Sec-GPC");
        // Retire identifiers from the old script without extending refusals.
        for cookie in req
            .headers()
            .get_all(COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .flat_map(|line| line.split(';'))
            .map(str::trim)
        {
            if let Some((name, _)) = cookie.split_once('=')
                && (name == "__Host-fjordLast" || cookie == "__Host-fjord1=on")
            {
                res = res.header(
                    SET_COOKIE,
                    format!("{name}=; Max-Age=0; Path=/; Secure; HttpOnly; SameSite=Lax"),
                );
            }
        }
    } else {
        res = res.header(VARY, "Accept-Encoding");
    }
    let Some((enc, variant)) = asset.select(req.headers()) else {
        return res.status(406).body(Full::default()).unwrap();
    };
    res = res.header(ETAG, variant.etag).header(
        CACHE_CONTROL,
        if interactive {
            "private, no-store"
        } else if asset.immutable {
            "public, max-age=31536000, immutable"
        } else {
            "no-cache"
        },
    );
    if req.headers().get_all(IF_NONE_MATCH).iter().any(|v| {
        v.to_str()
            .unwrap_or("")
            .split(',')
            .map(str::trim)
            .any(|tag| tag == "*" || tag.strip_prefix("W/").unwrap_or(tag) == variant.etag)
    }) {
        return res
            .status(StatusCode::NOT_MODIFIED)
            .body(Full::default())
            .unwrap();
    }
    if enc != "identity" {
        res = res.header(CONTENT_ENCODING, enc);
    }
    let data = if req.method() == Method::HEAD {
        Bytes::new()
    } else {
        Bytes::from_static(variant.data)
    };
    res.header(CONTENT_TYPE, asset.mime)
        .header(CONTENT_LENGTH, variant.data.len())
        .body(Full::new(data))
        .unwrap()
}

async fn serve() -> io::Result<()> {
    let listener = TcpListener::bind("0.0.0.0:8080").await?;
    // Bound accepted connections and leave descriptors for the runtime.
    let slots = Arc::new(Semaphore::new(512));
    loop {
        let permit = Arc::clone(&slots)
            .acquire_owned()
            .await
            .expect("open semaphore");
        let (stream, _) = match listener.accept().await {
            Ok(client) => client,
            Err(error) => {
                eprintln!("accept failed: {error}");
                tokio::time::sleep(Duration::from_millis(250)).await;
                continue;
            }
        };
        let _ = stream.set_nodelay(true);
        tokio::spawn(async move {
            let _slot = permit;
            let service = service_fn(|req| async { Ok::<_, Infallible>(respond(req)) });
            let connection = http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(Duration::from_secs(15))
                .max_buf_size(65536)
                .serve_connection(TokioIo::new(stream), service);
            let _ = tokio::time::timeout(Duration::from_secs(120), connection).await;
        });
    }
}

fn main() -> io::Result<()> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(serve())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn get(path: &str, enc: &str) -> Response<Full<Bytes>> {
        respond(
            Request::get(path)
                .header(ACCEPT_ENCODING, enc)
                .body(())
                .unwrap(),
        )
    }

    #[test]
    fn negotiates_variants() {
        let br = get("/", "gzip, br");
        assert_eq!(br.headers()[CONTENT_ENCODING], "br");
        let gz = get("/", "br;q=0.2,gzip;q=1");
        assert_eq!(gz.headers()[CONTENT_ENCODING], "gzip");
        assert_ne!(br.headers()[ETAG], gz.headers()[ETAG]);
        assert_eq!(get("/", "*;q=0").status(), 406);
        assert!(!get("/", "br;q=0").headers().contains_key(CONTENT_ENCODING));
        assert_eq!(
            get("/", "identity;q=0, br;q=0, *;q=1").headers()[CONTENT_ENCODING],
            "gzip"
        );
    }

    #[test]
    fn handles_revalidation() {
        let res = get("/", "br");
        let etag = &res.headers()[ETAG];
        let req = Request::get("/")
            .header(ACCEPT_ENCODING, "br")
            .header(IF_NONE_MATCH, format!("W/{}", etag.to_str().unwrap()))
            .body(())
            .unwrap();
        let reply = respond(req);
        assert_eq!(reply.status(), 304);
        assert_eq!(reply.headers()[ETAG], etag);
        assert_eq!(reply.headers()[VARY], "Accept-Encoding");
    }

    #[test]
    fn referral_paths_serve_the_canonical_homepage() {
        let home = get("/", "br");
        for path in ["/r/github", "/r/linkedin", "/r/newsletter"] {
            let landing = get(path, "br");
            assert_eq!(landing.status(), 200);
            assert_eq!(landing.headers()[ETAG], home.headers()[ETAG]);
            assert_eq!(landing.headers()[CACHE_CONTROL], "no-cache");
            assert!(!landing.headers().contains_key(LOCATION));
        }
        for path in [
            "/r/",
            "/r/custom",
            "/r/github/more",
            "/r/https://example.org",
        ] {
            assert_eq!(get(path, "").status(), 404);
        }
    }

    #[test]
    fn serves_only_known_routes() {
        for path in [
            "/",
            "/index.html",
            "/blog",
            "/blog/",
            "/compliance",
            "/compliance/",
            "/icon.svg",
            "/favicon.ico",
            "/style.css",
            "/sans.woff2",
        ] {
            assert_eq!(get(path, "").status(), 200);
        }
        assert_eq!(get("/../Cargo.toml", "").status(), 404);
        assert_eq!(respond(Request::post("/").body(()).unwrap()).status(), 405);
        assert!(!lookup("/style.css", "standalone").unwrap().immutable);
    }

    #[test]
    fn statistics_variants_are_private_and_have_distinct_etags() {
        for path in [
            "/",
            "/blog/",
            "/compliance/",
            "/r/github",
            "/privacy/",
            "/privacy/en",
        ] {
            let mut tags = std::collections::HashSet::new();
            for mode in ["standalone", "on", "off", "signal"] {
                let asset = lookup(path, mode).unwrap();
                let html = std::str::from_utf8(asset.raw.data).unwrap();
                assert!(!html.contains("/_fjord/"));
                assert_eq!(html.contains("?statistics=off"), mode == "on");
                assert_eq!(html.contains("?statistics=on"), mode == "off");
                let r = respond(
                    Request::get(path)
                        .header("x-tsrv-statistics", mode)
                        .body(())
                        .unwrap(),
                );
                assert!(tags.insert(r.headers()[ETAG].clone()));
                if mode != "standalone" {
                    assert_eq!(r.headers()[CACHE_CONTROL], "private, no-store");
                }
            }
        }
    }

    #[test]
    fn preference_requires_a_public_page_and_same_origin_post() {
        let post = |path: &str, origin: &str, mode: &str| {
            respond(
                Request::post(path)
                    .header("x-tsrv-statistics", mode)
                    .header(HOST, "tsrv.pw")
                    .header(ORIGIN, origin)
                    .body(())
                    .unwrap(),
            )
        };
        let path = "/blog/?statistics=off";
        let origin = "https://tsrv.pw";
        let r = post(path, origin, "on");
        assert_eq!(r.status(), 303);
        assert_eq!(r.headers()[LOCATION], "/blog/#statistics");
        assert_eq!(
            r.headers()[SET_COOKIE],
            "__Host-fjord1=off; Max-Age=31536000; Path=/; Secure; HttpOnly; SameSite=Lax"
        );
        let r = post("/?statistics=on", origin, "off");
        assert!(
            r.headers()[SET_COOKIE]
                .to_str()
                .unwrap()
                .starts_with("__Host-fjord1=; Max-Age=0;")
        );
        for bad in ["", "null", "http://tsrv.pw", "https://tsrv.pw.invalid"] {
            assert_eq!(post(path, bad, "on").status(), 403);
        }
        assert_eq!(post(path, origin, "signal").status(), 403);
        assert_eq!(post(path, origin, "standalone").status(), 405);
        assert_eq!(
            post("/?statistics=on&statistics=off", origin, "on").status(),
            400
        );
        for invalid in ["/style.css?statistics=on", "//evil.invalid/?statistics=off"] {
            assert_eq!(post(invalid, origin, "on").status(), 405);
        }
    }

    #[test]
    fn previously_declined_visits_keep_their_choice() {
        for value in ["on", "off"] {
            let r = respond(
                Request::get("/")
                    .header("x-tsrv-statistics", value)
                    .header(
                        COOKIE,
                        format!("__Host-fjord1={value}; __Host-fjordLast=old"),
                    )
                    .body(())
                    .unwrap(),
            );
            let removed: Vec<_> = r
                .headers()
                .get_all(SET_COOKIE)
                .iter()
                .map(|v| v.to_str().unwrap().split('=').next().unwrap())
                .collect();
            assert!(removed.contains(&"__Host-fjordLast"));
            assert_eq!(removed.contains(&"__Host-fjord1"), value == "on");
        }
    }
}
