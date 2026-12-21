//! Lets Fjord change who is blocked, through a socket that only its group can use.
//! Nothing else can be asked for here.
use crate::{Result, watch::Signal, wire};
use serde::Deserialize;
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::Ipv4Addr,
    os::unix::{
        fs::{PermissionsExt, chown},
        net::{UnixListener, UnixStream},
    },
    path::Path,
    sync::mpsc,
    thread,
    time::Duration,
};

#[derive(Debug, PartialEq, Deserialize)]
#[serde(tag = "action", content = "ip", rename_all = "lowercase")]
pub enum Request {
    /// Remove the block and count from zero.
    Unblock(Ipv4Addr),
    /// Remove the block and never block it again.
    Allow(Ipv4Addr),
    Disallow(Ipv4Addr),
}

fn answer(stream: UnixStream, tx: &mpsc::SyncSender<Signal>) -> Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    let mut line = String::new();
    BufReader::new((&stream).take(256)).read_line(&mut line)?;
    let (reply, result) = mpsc::sync_channel(1);
    let text = match serde_json::from_str(&line) {
        Ok(request) => {
            tx.send(Signal::Control(request, reply))?;
            result.recv_timeout(Duration::from_secs(8)).unwrap_or_else(|_| "The watcher did not answer in time".into())
        }
        Err(_) => "Not a valid request".into(),
    };
    Ok(writeln!(&stream, "{}", wire::clean(&text))?)
}

pub fn listen(path: &Path, group: u32, tx: mpsc::SyncSender<Signal>) -> Result<()> {
    let _ = fs::remove_file(path);
    let socket = UnixListener::bind(path)?;
    chown(path, None, Some(group))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o660))?;
    thread::spawn(move || {
        for stream in socket.incoming().flatten() {
            if let Err(e) = answer(stream, &tx) {
                eprintln!("control: {e}");
            }
        }
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_known_requests() {
        let parse = |s: &str| serde_json::from_str::<Request>(s).ok();
        assert_eq!(parse(r#"{"action":"allow","ip":"8.8.8.8"}"#), Some(Request::Allow("8.8.8.8".parse().unwrap())));
        for bad in [r#"{"action":"allow","ip":"8.8.8.8 }; flush ruleset"}"#, r#"{"action":"run","ip":"8.8.8.8"}"#, r#"{"action":"allow"}"#, ""] {
            assert_eq!(parse(bad), None, "{bad}");
        }
    }
}
