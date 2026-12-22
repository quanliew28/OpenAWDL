//! The ownership journal: what this module asked the kernel to create, so a
//! later run can tell its own leftovers from anyone else's.
//!
//! A route, rule, neighbour, address or link is recorded as an *intent*
//! before the netlink request (or `TUNSETIFF`) is sent, marked *created*
//! once the kernel acknowledges it, and marked *removed* after its delete is
//! acknowledged. The file is append-only and fsynced at each of those
//! points; an intent whose creation was never acknowledged is still
//! recovered by exact verification, because the kernel may have acted on it.
//!
//! The format is one line per record after a version header:
//!
//! ```text
//! openawdl-journal v1
//! i <id> <object...>
//! c <id> [<ifindex>]
//! r <id>
//! ```
//!
//! Address-bearing records carry an explicit `6` family field (v1 is
//! IPv6-only, like the rest of the module). Only the last line can be torn
//! (the file is append-only), so a trailing fragment without a newline is
//! ignored on replay. The live set is bounded; an oversized file is compacted
//! to its live entries when it is opened.
//!
//! This module has no sockets, so it is host-testable everywhere.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::Ipv6Addr;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// The journal's file name inside the state directory.
pub const JOURNAL_FILE: &str = "journal";
/// The state directory Android uses by default.
pub const ANDROID_STATE_DIR: &str = "/data/local/tmp/openawdl";

const HEADER: &str = "openawdl-journal v1";
/// Most live entries: the link, address, two routes, the `oif` rule and two
/// entries per peer. Eight times the peer table is far beyond the design.
const MAX_LIVE: usize = 512;
/// Compact once the record count or file size reaches these.
const COMPACT_ENTRIES: usize = 1024;
const COMPACT_BYTES: u64 = 96 * 1024;

/// The private state directory for this build: `AWDL_STATE_DIR` if set, the
/// Android path on Android, and a per-user runtime path elsewhere.
pub fn default_state_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("AWDL_STATE_DIR") {
        return PathBuf::from(dir);
    }
    if cfg!(target_os = "android") {
        PathBuf::from(ANDROID_STATE_DIR)
    } else {
        let base = std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        base.join("openawdl")
    }
}

/// Creates the state directory if needed and makes it private.
pub fn ensure_state_dir(dir: &Path) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
}

/// One kernel object this session may own. The attributes are the ones the
/// recovery path compares exactly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Object {
    /// The TAP link itself.
    Link {
        name: String,
        /// Zero until `TUNSETIFF` assigns it; the created record carries it.
        index: u32,
        mac: [u8; 6],
        mtu: u32,
    },
    /// The link-local address.
    Addr {
        index: u32,
        addr: Ipv6Addr,
        prefix: u8,
    },
    /// A route: unicast `fe80::/64` or multicast `ff00::/8`.
    Route {
        table: u32,
        dst: Ipv6Addr,
        prefix: u8,
        index: u32,
        name: String,
        /// `true` for a unicast route, `false` for the multicast one.
        unicast: bool,
        priority: u32,
    },
    /// A policy rule. A destination rule has `dst` and no `oif`; the
    /// multicast rule has an output interface and no destination.
    Rule {
        table: u32,
        priority: u32,
        dst: Option<Ipv6Addr>,
        dst_len: u8,
        oif: Option<String>,
    },
    /// A permanent neighbour entry.
    Neigh {
        index: u32,
        dst: Ipv6Addr,
        mac: [u8; 6],
    },
}

/// Where one record is in its lifecycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// The request was appended but its acknowledgement is not known.
    Intent,
    /// The kernel acknowledged it; it must be removed at close.
    Created,
    /// Its delete was acknowledged.
    Removed,
}

/// One journal entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub id: u64,
    pub state: State,
    pub object: Object,
}

impl Object {
    fn encode(&self) -> String {
        match self {
            Object::Link {
                name,
                index,
                mac,
                mtu,
            } => format!("link {name} {index} {} {mtu}", mac_hex(*mac)),
            Object::Addr {
                index,
                addr,
                prefix,
            } => format!("addr 6 {index} {addr} {prefix}"),
            Object::Route {
                table,
                dst,
                prefix,
                index,
                name,
                unicast,
                priority,
            } => format!(
                "route 6 {table} {dst} {prefix} {index} {name} {} {priority}",
                if *unicast { 'u' } else { 'm' }
            ),
            Object::Rule {
                table,
                priority,
                dst,
                dst_len,
                oif,
            } => {
                let dst = dst.map_or_else(|| "-".into(), |d| d.to_string());
                format!(
                    "rule 6 {table} {priority} {dst} {dst_len} {}",
                    oif.as_deref().unwrap_or("-")
                )
            }
            Object::Neigh { index, dst, mac } => {
                format!("neigh 6 {index} {dst} {}", mac_hex(*mac))
            }
        }
    }

    fn decode(kind: &str, fields: &[&str]) -> Option<Object> {
        let num = |s: &str| s.parse::<u32>().ok();
        let addr = |s: &str| s.parse::<Ipv6Addr>().ok();
        match kind {
            "link" if fields.len() == 4 => Some(Object::Link {
                name: fields[0].to_string(),
                index: num(fields[1])?,
                mac: mac_from_hex(fields[2])?,
                mtu: num(fields[3])?,
            }),
            "addr" if fields.len() == 4 && fields[0] == "6" => Some(Object::Addr {
                index: num(fields[1])?,
                addr: addr(fields[2])?,
                prefix: fields[3].parse().ok()?,
            }),
            "route" if fields.len() == 8 && fields[0] == "6" => Some(Object::Route {
                table: num(fields[1])?,
                dst: addr(fields[2])?,
                prefix: fields[3].parse().ok()?,
                index: num(fields[4])?,
                name: fields[5].to_string(),
                unicast: match fields[6] {
                    "u" => true,
                    "m" => false,
                    _ => return None,
                },
                priority: num(fields[7])?,
            }),
            "rule" if fields.len() == 6 && fields[0] == "6" => Some(Object::Rule {
                table: num(fields[1])?,
                priority: num(fields[2])?,
                dst: match fields[3] {
                    "-" => None,
                    s => Some(addr(s)?),
                },
                dst_len: fields[4].parse().ok()?,
                oif: match fields[5] {
                    "-" => None,
                    s => Some(s.to_string()),
                },
            }),
            "neigh" if fields.len() == 4 && fields[0] == "6" => Some(Object::Neigh {
                index: num(fields[1])?,
                dst: addr(fields[2])?,
                mac: mac_from_hex(fields[3])?,
            }),
            _ => None,
        }
    }
}

fn mac_hex(mac: [u8; 6]) -> String {
    mac.iter().map(|b| format!("{b:02x}")).collect()
}

fn mac_from_hex(s: &str) -> Option<[u8; 6]> {
    if s.len() != 12 {
        return None;
    }
    let mut out = [0u8; 6];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

/// The append-only journal and its in-memory state.
pub struct Journal {
    path: PathBuf,
    file: File,
    entries: Vec<Entry>,
    next_id: u64,
    bytes: u64,
}

impl Journal {
    /// Opens (or creates) the journal in `dir`, replaying its records.
    pub fn open(dir: &Path) -> io::Result<Journal> {
        ensure_state_dir(dir)?;
        let path = dir.join(JOURNAL_FILE);
        let mut file = open_file(&path)?;
        let mut contents = Vec::new();
        file.read_to_end(&mut contents)?;
        // A torn header has no newline: treat a short, unterminated first
        // record as an empty journal rather than refusing to start forever.
        if !contents.is_empty() && !contents.contains(&b'\n') && contents.len() < HEADER.len() + 2 {
            file.set_len(0)?;
            contents.clear();
        }
        let (entries, next_id) = parse(&contents)?;
        let mut j = Journal {
            path,
            file,
            entries,
            next_id,
            bytes: contents.len() as u64,
        };
        if j.bytes == 0 {
            j.append_raw(HEADER)?;
        }
        let removed = j.entries.iter().any(|e| e.state == State::Removed);
        if removed || j.bytes > COMPACT_BYTES || j.entries.len() > COMPACT_ENTRIES {
            j.compact()?;
        }
        Ok(j)
    }

    /// Appends the intent for `object` and returns its id. Called before the
    /// kernel request, and fsynced so a crash cannot lose it.
    pub fn intent(&mut self, object: &Object) -> io::Result<u64> {
        if self.live().count() >= MAX_LIVE {
            self.compact()?;
            if self.live().count() >= MAX_LIVE {
                return Err(io::Error::other(format!(
                    "journal: more than {MAX_LIVE} live entries"
                )));
            }
        }
        let id = self.next_id;
        let line = format!("i {id} {}", object.encode());
        self.append_raw(&line)?;
        self.next_id += 1;
        self.entries.push(Entry {
            id,
            state: State::Intent,
            object: object.clone(),
        });
        Ok(id)
    }

    /// Marks `id` created after the kernel acknowledged its request.
    pub fn created(&mut self, id: u64) -> io::Result<()> {
        self.mark_created(id, None)
    }

    /// Marks a link created and records the ifindex `TUNSETIFF` assigned.
    pub fn created_link(&mut self, id: u64, index: u32) -> io::Result<()> {
        self.mark_created(id, Some(index))
    }

    fn mark_created(&mut self, id: u64, index: Option<u32>) -> io::Result<()> {
        let Some(entry) = self.entries.iter_mut().find(|e| e.id == id) else {
            return Ok(());
        };
        entry.state = State::Created;
        if let (Some(index), Object::Link { index: slot, .. }) = (index, &mut entry.object) {
            *slot = index;
        }
        let line = match index {
            Some(index) => format!("c {id} {index}"),
            None => format!("c {id}"),
        };
        self.append_raw(&line)
    }

    /// Marks `id` removed after its delete was acknowledged.
    pub fn removed(&mut self, id: u64) -> io::Result<()> {
        if let Some(entry) = self.entries.iter_mut().find(|e| e.id == id) {
            entry.state = State::Removed;
        }
        self.append_raw(&format!("r {id}"))
    }

    /// The id of the newest live entry for exactly `object`, if any.
    pub fn find(&self, object: &Object) -> Option<u64> {
        self.entries
            .iter()
            .rev()
            .find(|e| e.state != State::Removed && &e.object == object)
            .map(|e| e.id)
    }

    /// Every entry that may still exist in the kernel.
    pub fn live(&self) -> impl Iterator<Item = &Entry> {
        self.entries.iter().filter(|e| e.state != State::Removed)
    }

    /// The journal's path, for diagnostics.
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn append_raw(&mut self, line: &str) -> io::Result<()> {
        if self.bytes > COMPACT_BYTES || self.entries.len() > COMPACT_ENTRIES {
            self.compact()?;
        }
        self.file.write_all(line.as_bytes())?;
        self.file.write_all(b"\n")?;
        self.file.sync_data()?;
        self.bytes += line.len() as u64 + 1;
        Ok(())
    }

    /// Rewrites the journal with only its live entries. The temp file is
    /// fsynced before the rename, so a crash leaves either the old or the
    /// new file, never a mix.
    fn compact(&mut self) -> io::Result<()> {
        let tmp = self.path.with_extension("tmp");
        let mut fresh = open_file(&tmp)?;
        fresh.set_len(0)?;
        fresh.write_all(format!("{HEADER}\n").as_bytes())?;
        for e in self.entries.iter().filter(|e| e.state != State::Removed) {
            fresh.write_all(format!("i {} {}\n", e.id, e.object.encode()).as_bytes())?;
            match (&e.object, e.state) {
                (Object::Link { index, .. }, State::Created) => {
                    fresh.write_all(format!("c {} {index}\n", e.id).as_bytes())?;
                }
                (_, State::Created) => {
                    fresh.write_all(format!("c {}\n", e.id).as_bytes())?;
                }
                _ => {}
            }
        }
        let bytes = fresh.metadata()?.len();
        fresh.sync_all()?;
        fs::rename(&tmp, &self.path)?;
        // Best effort: make the rename durable too.
        if let Ok(dir) = File::open(self.path.parent().unwrap_or(Path::new("."))) {
            let _ = dir.sync_all();
        }
        self.file = open_file(&self.path)?;
        self.bytes = bytes;
        Ok(())
    }
}

fn open_file(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .append(true)
        .create(true)
        .mode(0o600)
        .open(path)?;
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    Ok(file)
}

/// Replays complete lines; a trailing line without a newline is dropped.
fn parse(contents: &[u8]) -> io::Result<(Vec<Entry>, u64)> {
    if contents.is_empty() {
        return Ok((Vec::new(), 1));
    }
    let text = String::from_utf8_lossy(contents);
    let mut lines: Vec<&str> = text.split('\n').collect();
    if lines.last().is_some_and(|l| !l.is_empty()) {
        lines.pop(); // the torn last record
    }
    let Some(header) = lines.first() else {
        return Ok((Vec::new(), 1));
    };
    if *header != HEADER {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("journal: unsupported header {header:?}"),
        ));
    }
    let mut entries: Vec<Entry> = Vec::new();
    let mut next_id = 1;
    for line in &lines[1..] {
        let mut it = line.split_whitespace();
        let Some(letter) = it.next() else {
            continue;
        };
        let Some(id) = it.next().and_then(|s| s.parse::<u64>().ok()) else {
            continue;
        };
        next_id = next_id.max(id + 1);
        match letter {
            "i" => {
                let fields: Vec<&str> = it.collect();
                let Some((kind, rest)) = fields.split_first() else {
                    continue;
                };
                if let Some(object) = Object::decode(kind, rest) {
                    entries.push(Entry {
                        id,
                        state: State::Intent,
                        object,
                    });
                }
            }
            "c" => {
                let index = it.next().and_then(|s| s.parse::<u32>().ok());
                if let Some(entry) = entries.iter_mut().find(|e| e.id == id) {
                    entry.state = State::Created;
                    if let (Some(index), Object::Link { index: slot, .. }) =
                        (index, &mut entry.object)
                    {
                        *slot = index;
                    }
                }
            }
            "r" => {
                if let Some(entry) = entries.iter_mut().find(|e| e.id == id) {
                    entry.state = State::Removed;
                }
            }
            _ => {}
        }
    }
    Ok((entries, next_id))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    static NEXT: AtomicU32 = AtomicU32::new(0);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> TempDir {
            let n = NEXT.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "awdl-journal-{}-{}-{n}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            fs::create_dir_all(&path).unwrap();
            TempDir(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn route() -> Object {
        Object::Route {
            table: 100,
            dst: "fe80::".parse().unwrap(),
            prefix: 64,
            index: 7,
            name: "awdl0".into(),
            unicast: true,
            priority: 0,
        }
    }

    fn link() -> Object {
        Object::Link {
            name: "awdl0".into(),
            index: 0,
            mac: [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
            mtu: 1450,
        }
    }

    #[test]
    fn intents_are_durable_across_reopen() {
        let dir = TempDir::new();
        let (id, link_id) = {
            let mut j = Journal::open(&dir.0).unwrap();
            let id = j.intent(&route()).unwrap();
            let link_id = j.intent(&link()).unwrap();
            j.created(id).unwrap();
            j.created_link(link_id, 9).unwrap();
            (id, link_id)
        };
        let j = Journal::open(&dir.0).unwrap();
        assert_eq!(j.live().count(), 2);
        assert_eq!(j.find(&route()), Some(id));
        let live_link = j.live().find(|e| e.id == link_id).unwrap();
        match &live_link.object {
            Object::Link {
                name,
                index,
                mac,
                mtu,
            } => {
                assert_eq!(
                    (name.as_str(), *index, *mac, *mtu),
                    ("awdl0", 9, [2, 0x11, 0x22, 0x33, 0x44, 0x55], 1450)
                );
            }
            other => panic!("expected a link, got {other:?}"),
        }
    }

    #[test]
    fn created_then_removed_leaves_nothing_live() {
        let dir = TempDir::new();
        let mut j = Journal::open(&dir.0).unwrap();
        let id = j.intent(&route()).unwrap();
        j.created(id).unwrap();
        j.removed(id).unwrap();
        assert_eq!(j.live().count(), 0);
        drop(j);
        let j = Journal::open(&dir.0).unwrap();
        assert_eq!(j.live().count(), 0);
    }

    #[test]
    fn an_unacknowledged_intent_is_replayed_for_verification() {
        let dir = TempDir::new();
        let id = {
            let mut j = Journal::open(&dir.0).unwrap();
            // The crash window: the request may have reached the kernel but
            // its created mark is not durable, so recovery must verify it.
            j.intent(&route()).unwrap()
        };
        let j = Journal::open(&dir.0).unwrap();
        assert_eq!(j.live().count(), 1);
        let entry = j.live().next().unwrap();
        assert_eq!((entry.id, entry.state), (id, State::Intent));
    }

    #[test]
    fn a_torn_last_record_is_ignored() {
        let dir = TempDir::new();
        let mut j = Journal::open(&dir.0).unwrap();
        j.intent(&route()).unwrap();
        let path = dir.0.join(JOURNAL_FILE);
        drop(j);
        let mut f = OpenOptions::new().append(true).open(&path).unwrap();
        f.write_all(b"i 99 route 100 fe80::").unwrap(); // no newline
        drop(f);
        let j = Journal::open(&dir.0).unwrap();
        assert_eq!(j.live().count(), 1, "only the complete record survives");
        assert!(j.find(&route()).is_some());
    }

    #[test]
    fn a_bad_version_is_refused() {
        let dir = TempDir::new();
        fs::write(dir.0.join(JOURNAL_FILE), b"openawdl-journal v2\n").unwrap();
        assert!(Journal::open(&dir.0).is_err());
    }

    #[test]
    fn a_torn_header_becomes_an_empty_journal() {
        let dir = TempDir::new();
        fs::write(dir.0.join(JOURNAL_FILE), b"openawdl-jou").unwrap();
        let j = Journal::open(&dir.0).unwrap();
        assert_eq!(j.live().count(), 0);
    }

    #[test]
    fn an_oversized_journal_is_compacted_on_open() {
        let dir = TempDir::new();
        let path = dir.0.join(JOURNAL_FILE);
        let mut text = format!("{HEADER}\n");
        for id in 1..=(COMPACT_ENTRIES as u64 + 100) {
            text.push_str(&format!("i {id} {}\n", route().encode()));
            text.push_str(&format!("r {id}\n"));
        }
        fs::write(&path, text).unwrap();
        let j = Journal::open(&dir.0).unwrap();
        assert_eq!(j.live().count(), 0);
        let len = fs::metadata(&path).unwrap().len();
        assert!(len < 100, "compacted journal is small, got {len}");
    }

    #[test]
    fn the_live_set_is_bounded() {
        let dir = TempDir::new();
        let mut j = Journal::open(&dir.0).unwrap();
        for _ in 0..MAX_LIVE {
            j.intent(&route()).unwrap();
        }
        assert!(j.intent(&route()).is_err());
    }

    #[test]
    fn every_object_round_trips() {
        let objects = [
            link(),
            Object::Addr {
                index: 3,
                addr: "fe80::1".parse().unwrap(),
                prefix: 64,
            },
            route(),
            Object::Route {
                table: 100,
                dst: "ff00::".parse().unwrap(),
                prefix: 8,
                index: 3,
                name: "awdl0".into(),
                unicast: false,
                priority: 256,
            },
            Object::Rule {
                table: 100,
                priority: 4900,
                dst: Some("fe80::1".parse().unwrap()),
                dst_len: 128,
                oif: None,
            },
            Object::Rule {
                table: 100,
                priority: 4900,
                dst: None,
                dst_len: 0,
                oif: Some("awdl0".into()),
            },
            Object::Neigh {
                index: 3,
                dst: "fe80::2".parse().unwrap(),
                mac: [2, 0, 0, 0, 0, 2],
            },
        ];
        for object in objects {
            let encoded = object.encode();
            let fields: Vec<&str> = encoded.split_whitespace().collect();
            let (kind, rest) = fields.split_first().unwrap();
            assert_eq!(Object::decode(kind, rest), Some(object));
        }
    }
}
