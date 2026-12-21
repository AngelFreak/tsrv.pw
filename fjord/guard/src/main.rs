//! Fjord's host watcher. `watch` runs as root on the VPS and reports events.
//! `relay` runs on a separate machine and turns them into Signal messages.
mod attempts;
mod block;
mod control;
mod docker;
mod host;
mod journal;
mod relay;
mod signin;
mod watch;
mod wire;

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let config = |path: &str| std::fs::read(path).map_err(|e| format!("{path}: {e}"));
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["watch", path] => watch::run(serde_json::from_slice(&config(path)?)?),
        ["relay", path] => relay::run(serde_json::from_slice(&config(path)?)?),
        ["test", path] => relay::test(serde_json::from_slice(&config(path)?)?),
        _ => Err("usage: fjord-guard watch|relay|test CONFIG.json".into()),
    }
}
