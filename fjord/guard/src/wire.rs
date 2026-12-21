//! Types and signing shared by both ends.
use crate::Result;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    fs,
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    /// Sent to Signal.
    Critical,
    /// Only shown in Fjord.
    Info,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Event {
    pub id: u64,
    pub time: u64,
    pub level: Level,
    pub kind: String,
    pub text: String,
}

/// An observation, before it gets an ID and a timestamp.
#[derive(Clone, Debug, PartialEq)]
pub struct Finding {
    pub level: Level,
    pub kind: &'static str,
    pub text: String,
}

pub fn critical(kind: &'static str, text: impl AsRef<str>) -> Finding {
    Finding { level: Level::Critical, kind, text: clean(text.as_ref()) }
}
pub fn info(kind: &'static str, text: impl AsRef<str>) -> Finding {
    Finding { level: Level::Info, kind, text: clean(text.as_ref()) }
}

/// Usernames, commands and container names can be chosen by an attacker.
/// Drop control and text-direction characters and cap the length.
pub fn clean(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_control() && !matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'))
        .take(400)
        .collect()
}

#[derive(Serialize, Deserialize)]
pub struct Batch {
    pub host: String,
    pub sent: u64,
    pub events: Vec<Event>,
}

#[derive(Serialize, Deserialize)]
struct Signed {
    mac: String,
    body: String,
}

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

pub fn key(hex: &str) -> Result<[u8; 32]> {
    Ok(*blake3::Hash::from_hex(hex.trim()).map_err(|_| "key must be 64 hex characters")?.as_bytes())
}

/// One line of JSON, authenticated with a keyed BLAKE3 hash.
pub fn seal(key: &[u8; 32], batch: &Batch) -> Result<String> {
    let body = serde_json::to_string(batch)?;
    let mac = blake3::keyed_hash(key, body.as_bytes()).to_hex().to_string();
    Ok(serde_json::to_string(&Signed { mac, body })? + "\n")
}

pub fn open(key: &[u8; 32], line: &str, now: u64) -> Result<Batch> {
    let signed: Signed = serde_json::from_str(line)?;
    let mac = blake3::Hash::from_hex(&signed.mac)?;
    // blake3::Hash compares in constant time.
    if blake3::keyed_hash(key, signed.body.as_bytes()) != mac {
        return Err("bad signature".into());
    }
    let batch: Batch = serde_json::from_str(&signed.body)?;
    if batch.sent.abs_diff(now) > 300 {
        return Err("message is too old, or the clocks differ".into());
    }
    Ok(batch)
}

/// Missing state is a fresh start. Damaged state is an error, not a reset.
pub fn load<T: DeserializeOwned + Default>(path: &Path) -> Result<T> {
    match fs::read(path) {
        Ok(raw) => serde_json::from_slice(&raw).map_err(|e| format!("{}: {e}", path.display()).into()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(T::default()),
        Err(e) => Err(format!("{}: {e}", path.display()).into()),
    }
}

pub fn save<T: Serialize>(path: &Path, value: &T, mode: u32) -> Result<()> {
    let temp = path.with_extension("new");
    let mut file = fs::OpenOptions::new().write(true).create(true).truncate(true).mode(mode).open(&temp)?;
    file.write_all(&serde_json::to_vec(value)?)?;
    file.sync_all()?;
    fs::rename(temp, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn batch(sent: u64) -> Batch {
        Batch { host: "vps".into(), sent, events: vec![] }
    }
    #[test]
    fn accepts_its_own_message() {
        assert_eq!(open(&[7; 32], &seal(&[7; 32], &batch(1000)).unwrap(), 1010).unwrap().host, "vps");
    }
    #[test]
    fn rejects_wrong_key_tampering_and_replay() {
        let line = seal(&[7; 32], &batch(1000)).unwrap();
        assert!(open(&[8; 32], &line, 1000).is_err());
        assert!(open(&[7; 32], &line.replace("vps", "vpx"), 1000).is_err());
        assert!(open(&[7; 32], &line, 1301).is_err());
    }
    #[test]
    fn strips_control_and_direction_characters() {
        assert_eq!(clean("a\nb\u{202e}c\u{1b}[31m"), "abc[31m");
        assert_eq!(clean(&"x".repeat(900)).len(), 400);
    }
}
