//! The backend's line-delimited JSON protocol: a fixed command set, strict
//! field checks, and file ids that can only name one component under the
//! app's own send directory.
//!
//! The protocol is the security boundary between the unprivileged app and
//! the root backend. It accepts no shell strings and no paths: the only file
//! names it carries are [`file_id`]s, resolved beneath the configured root.

use std::path::{Path, PathBuf};

use serde_json::{Map, Value};

#[cfg(unix)]
use std::os::unix::fs::MetadataExt;

/// A request line longer than this is rejected unread (and drained) before
/// it is buffered, so a broken app can't grow the backend's memory.
pub const MAX_LINE: usize = 64 * 1024;
/// Requests carry at most this many files.
pub const MAX_FILE_IDS: usize = 8;
/// The longest accepted file id.
pub const MAX_FILE_ID: usize = 200;
/// The usable frequency range for `session_start` (MHz).
pub const FREQ_RANGE: std::ops::RangeInclusive<u32> = 2400..=7125;
/// The default and longest `browse` duration (seconds).
pub const BROWSE_DEFAULT_SECONDS: u64 = 8;
/// The longest `browse` duration (seconds).
pub const BROWSE_MAX_SECONDS: u64 = 60;

/// A parsed, validated request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientMsg {
    CompatCheck {
        id: u64,
    },
    SessionStart {
        id: u64,
        freq: u32,
    },
    SessionStop {
        id: u64,
    },
    Browse {
        id: u64,
        seconds: u64,
    },
    Send {
        id: u64,
        peer: String,
        file_ids: Vec<String>,
    },
    ReceiveStart {
        id: u64,
    },
    Answer {
        id: u64,
        request_id: u64,
        accept: bool,
    },
    Cancel {
        id: u64,
        transfer_id: u64,
    },
    Diagnostics {
        id: u64,
    },
}

impl ClientMsg {
    /// The request id the reply must carry.
    pub fn id(&self) -> u64 {
        match self {
            ClientMsg::CompatCheck { id }
            | ClientMsg::SessionStart { id, .. }
            | ClientMsg::SessionStop { id }
            | ClientMsg::Browse { id, .. }
            | ClientMsg::Send { id, .. }
            | ClientMsg::ReceiveStart { id }
            | ClientMsg::Answer { id, .. }
            | ClientMsg::Cancel { id, .. }
            | ClientMsg::Diagnostics { id } => *id,
        }
    }
}

/// A rejected line. `id` is present when the line parsed far enough to know
/// which request to answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtocolError {
    /// The request id, when one was readable.
    pub id: Option<u64>,
    /// A stable code for the UI, for example `unknown_command`.
    pub code: &'static str,
    /// A human-readable explanation.
    pub message: String,
}

impl ProtocolError {
    /// A rejection without a request id (malformed JSON, oversized line).
    pub fn anonymous(code: &'static str, message: impl Into<String>) -> ProtocolError {
        ProtocolError {
            id: None,
            code,
            message: message.into(),
        }
    }

    fn for_id(id: Option<u64>, code: &'static str, message: impl Into<String>) -> ProtocolError {
        ProtocolError {
            id,
            code,
            message: message.into(),
        }
    }
}

/// The backend's own directories, created beneath the app's files root.
#[derive(Debug, Clone)]
pub struct Config {
    /// The canonical app files directory.
    pub root: PathBuf,
    /// Where the app copies documents to send.
    pub send_dir: PathBuf,
    /// Where accepted uploads are staged for the app to move over SAF.
    pub receive_dir: PathBuf,
    /// The AirDrop TLS identity and receiver state.
    pub state_dir: PathBuf,
    /// The TAP interface the session creates.
    pub ifname: String,
    /// The name/model shown to AirDrop peers (from the device).
    pub model: String,
    /// The app's UID/GID (the owner of `root`): send/receive staging is
    /// handed to it, since the backend runs as root.
    pub app_uid: u32,
    pub app_gid: u32,
}

impl Config {
    /// Creates the directory layout. `root` must already exist; it is
    /// canonicalised so every later containment check compares real paths.
    pub fn new(root: &Path, ifname: &str, model: &str) -> Result<Config, String> {
        let root = root
            .canonicalize()
            .map_err(|e| format!("{}: {e}", root.display()))?;
        if !root.is_dir() {
            return Err(format!("{}: not a directory", root.display()));
        }
        let send_dir = root.join("send");
        let receive_dir = root.join("receive");
        let state_dir = root.join("state");
        for dir in [&send_dir, &receive_dir, &state_dir] {
            std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        }
        let meta = std::fs::metadata(&root).map_err(|e| format!("{}: {e}", root.display()))?;
        #[cfg(unix)]
        let (app_uid, app_gid) = (meta.uid(), meta.gid());
        #[cfg(not(unix))]
        let (app_uid, app_gid) = (0, 0);
        // The app (not root) must write the SAF copy and delete moved
        // uploads. Root creates the directories, so hand them over.
        #[cfg(unix)]
        {
            hand_over(&send_dir, app_uid, app_gid, 0o700)?;
            hand_over(&receive_dir, app_uid, app_gid, 0o700)?;
            hand_over_tree(&receive_dir, app_uid, app_gid);
            let _ = set_mode(&state_dir, 0o700);
        }
        let _ = meta;
        Ok(Config {
            root,
            send_dir,
            receive_dir,
            state_dir,
            ifname: ifname.to_string(),
            model: model.to_string(),
            app_uid,
            app_gid,
        })
    }

    /// Resolves a protocol `file_id` to a path inside [`Config::send_dir`].
    ///
    /// A file id is one path component: no separators, no `.`/`..`, no
    /// absolute path, no NUL or control bytes. The app writes the SAF copy
    /// under that name; the backend never accepts a path from the app.
    pub fn resolve_file_id(&self, id: &str) -> Result<PathBuf, String> {
        if id.is_empty() {
            return Err("file_id is empty".into());
        }
        if id.len() > MAX_FILE_ID {
            return Err(format!("file_id is longer than {MAX_FILE_ID} bytes"));
        }
        if id == "." || id == ".." || id.starts_with('.') {
            return Err(format!("file_id {id:?} must not start with a dot"));
        }
        if id.contains(['/', '\\', '\0']) || id.chars().any(|c| c.is_control()) {
            return Err(format!("file_id {id:?} is not one path component"));
        }
        let path = self.send_dir.join(id);
        // Belt and braces: the id rules already exclude traversal, but the
        // resolved parent must still be the send directory.
        let parent = path.parent().unwrap_or(&self.send_dir);
        let parent = parent
            .canonicalize()
            .map_err(|e| format!("{}: {e}", parent.display()))?;
        if parent != self.send_dir {
            return Err(format!(
                "file_id {id:?} escapes {}",
                self.send_dir.display()
            ));
        }
        Ok(path)
    }
}

/// Gives one app-visible path to the app's UID/GID and mode.
#[cfg(unix)]
fn hand_over(path: &Path, uid: u32, gid: u32, mode: u32) -> Result<(), String> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let name = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| format!("{}: contains a NUL", path.display()))?;
    // SAFETY: name is a valid NUL-terminated path for the call.
    if unsafe { libc::chown(name.as_ptr(), uid, gid) } != 0 {
        return Err(format!(
            "{}: chown {uid}:{gid}: {}",
            path.display(),
            std::io::Error::last_os_error()
        ));
    }
    set_mode(path, mode)
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> Result<(), String> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let name = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| format!("{}: contains a NUL", path.display()))?;
    // SAFETY: name is a valid NUL-terminated path for the call.
    if unsafe { libc::chmod(name.as_ptr(), mode as libc::mode_t) } != 0 {
        return Err(format!(
            "{}: chmod {mode:o}: {}",
            path.display(),
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

/// Best-effort recursive hand-over of a completed receive tree (directories
/// that root created must also be deletable by the app). Symlinks are not
/// followed.
#[cfg(unix)]
pub fn hand_over_tree(path: &Path, uid: u32, gid: u32) {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(_) => return,
    };
    if meta.is_dir()
        && let Ok(entries) = std::fs::read_dir(path)
    {
        for entry in entries.flatten() {
            hand_over_tree(&entry.path(), uid, gid);
        }
    }
    if let Ok(name) = CString::new(path.as_os_str().as_bytes()) {
        // SAFETY: name is a valid NUL-terminated path; lchown does not
        // follow a symlink.
        let _ = unsafe { libc::lchown(name.as_ptr(), uid, gid) };
    }
}

/// Parses one line (without the newline). Unknown commands, fields and
/// types are rejected: the app and backend versions must match exactly.
pub fn parse(line: &str) -> Result<ClientMsg, ProtocolError> {
    let value: Value = serde_json::from_str(line)
        .map_err(|e| ProtocolError::anonymous("malformed", format!("invalid JSON: {e}")))?;
    let Value::Object(object) = value else {
        return Err(ProtocolError::anonymous(
            "malformed",
            "a request must be a JSON object",
        ));
    };
    let id = optional_u64(&object, "id")?;
    let Some(id) = id else {
        return Err(ProtocolError::for_id(
            None,
            "missing_id",
            "every request needs an integer \"id\"",
        ));
    };
    let cmd = match object.get("cmd") {
        Some(Value::String(cmd)) => cmd.as_str(),
        Some(_) => {
            return Err(ProtocolError::for_id(
                Some(id),
                "malformed",
                "\"cmd\" must be a string",
            ));
        }
        None => {
            return Err(ProtocolError::for_id(
                Some(id),
                "missing_cmd",
                "every request needs a \"cmd\"",
            ));
        }
    };
    let msg = match cmd {
        "compat_check" => {
            only(&object, &["id", "cmd"], id)?;
            ClientMsg::CompatCheck { id }
        }
        "session_start" => {
            only(&object, &["id", "cmd", "freq"], id)?;
            let freq = required_u64(&object, "freq", id)?;
            let freq = u32::try_from(freq)
                .map_err(|_| ProtocolError::for_id(Some(id), "bad_freq", "freq is out of range"))?;
            if !FREQ_RANGE.contains(&freq) {
                return Err(ProtocolError::for_id(
                    Some(id),
                    "bad_freq",
                    format!(
                        "freq {freq} is not in {}..={} MHz",
                        FREQ_RANGE.start(),
                        FREQ_RANGE.end()
                    ),
                ));
            }
            ClientMsg::SessionStart { id, freq }
        }
        "session_stop" => {
            only(&object, &["id", "cmd"], id)?;
            ClientMsg::SessionStop { id }
        }
        "browse" => {
            only(&object, &["id", "cmd", "seconds"], id)?;
            let seconds = optional_u64(&object, "seconds")?.unwrap_or(BROWSE_DEFAULT_SECONDS);
            if !(1..=BROWSE_MAX_SECONDS).contains(&seconds) {
                return Err(ProtocolError::for_id(
                    Some(id),
                    "bad_seconds",
                    format!("seconds {seconds} is not 1..={BROWSE_MAX_SECONDS}"),
                ));
            }
            ClientMsg::Browse { id, seconds }
        }
        "send" => {
            only(&object, &["id", "cmd", "peer", "file_ids"], id)?;
            let peer = required_string(&object, "peer", id)?;
            validate_peer(&peer, id)?;
            let file_ids = required_string_array(&object, "file_ids", id)?;
            if file_ids.is_empty() || file_ids.len() > MAX_FILE_IDS {
                return Err(ProtocolError::for_id(
                    Some(id),
                    "bad_file_ids",
                    format!("file_ids must have 1..={MAX_FILE_IDS} entries"),
                ));
            }
            for file_id in &file_ids {
                validate_file_id(file_id, id)?;
            }
            ClientMsg::Send { id, peer, file_ids }
        }
        "receive_start" => {
            only(&object, &["id", "cmd"], id)?;
            ClientMsg::ReceiveStart { id }
        }
        "answer" => {
            only(&object, &["id", "cmd", "request_id", "accept"], id)?;
            let request_id = required_u64(&object, "request_id", id)?;
            let accept = match object.get("accept") {
                Some(Value::Bool(accept)) => *accept,
                Some(_) => {
                    return Err(ProtocolError::for_id(
                        Some(id),
                        "malformed",
                        "\"accept\" must be a boolean",
                    ));
                }
                None => {
                    return Err(ProtocolError::for_id(
                        Some(id),
                        "malformed",
                        "\"accept\" is required",
                    ));
                }
            };
            ClientMsg::Answer {
                id,
                request_id,
                accept,
            }
        }
        "cancel" => {
            only(&object, &["id", "cmd", "transfer_id"], id)?;
            let transfer_id = required_u64(&object, "transfer_id", id)?;
            ClientMsg::Cancel { id, transfer_id }
        }
        "diagnostics" => {
            only(&object, &["id", "cmd"], id)?;
            ClientMsg::Diagnostics { id }
        }
        other => {
            return Err(ProtocolError::for_id(
                Some(id),
                "unknown_command",
                format!("unknown command {other:?}"),
            ));
        }
    };
    Ok(msg)
}

fn only(object: &Map<String, Value>, allowed: &[&str], id: u64) -> Result<(), ProtocolError> {
    if let Some(key) = object.keys().find(|k| !allowed.contains(&k.as_str())) {
        return Err(ProtocolError::for_id(
            Some(id),
            "unknown_field",
            format!("unknown field {key:?} for this command"),
        ));
    }
    Ok(())
}

fn optional_u64(object: &Map<String, Value>, key: &str) -> Result<Option<u64>, ProtocolError> {
    match object.get(key) {
        None => Ok(None),
        Some(Value::Number(n)) => n.as_u64().map(Some).ok_or_else(|| {
            ProtocolError::anonymous(
                "malformed",
                format!("\"{key}\" must be a non-negative integer"),
            )
        }),
        Some(_) => Err(ProtocolError::anonymous(
            "malformed",
            format!("\"{key}\" must be an integer"),
        )),
    }
}

fn required_u64(object: &Map<String, Value>, key: &str, id: u64) -> Result<u64, ProtocolError> {
    optional_u64(object, key)?.ok_or_else(|| {
        ProtocolError::for_id(Some(id), "malformed", format!("\"{key}\" is required"))
    })
}

fn required_string(
    object: &Map<String, Value>,
    key: &str,
    id: u64,
) -> Result<String, ProtocolError> {
    match object.get(key) {
        Some(Value::String(value)) => Ok(value.clone()),
        Some(_) => Err(ProtocolError::for_id(
            Some(id),
            "malformed",
            format!("\"{key}\" must be a string"),
        )),
        None => Err(ProtocolError::for_id(
            Some(id),
            "malformed",
            format!("\"{key}\" is required"),
        )),
    }
}

fn required_string_array(
    object: &Map<String, Value>,
    key: &str,
    id: u64,
) -> Result<Vec<String>, ProtocolError> {
    let Some(Value::Array(items)) = object.get(key) else {
        return Err(ProtocolError::for_id(
            Some(id),
            "malformed",
            format!("\"{key}\" must be an array of strings"),
        ));
    };
    items
        .iter()
        .map(|item| match item {
            Value::String(value) => Ok(value.clone()),
            _ => Err(ProtocolError::for_id(
                Some(id),
                "malformed",
                format!("\"{key}\" must contain only strings"),
            )),
        })
        .collect()
}

/// A peer is an IPv6 literal, optionally scoped to the session's own
/// interface. No host names, no ports and no other interfaces.
fn validate_peer(peer: &str, id: u64) -> Result<(), ProtocolError> {
    if peer.len() > 64 || peer.chars().any(|c| c.is_control()) {
        return Err(ProtocolError::for_id(
            Some(id),
            "bad_peer",
            "peer is not a valid IPv6 address",
        ));
    }
    if let Some((_, zone)) = peer.rsplit_once('%')
        && !zone.is_empty()
        && !zone.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(ProtocolError::for_id(
            Some(id),
            "bad_peer",
            "peer may be scoped only by a numeric interface index",
        ));
    }
    awdl_airdrop::addr::parse(peer, None)
        .map(|_| ())
        .map_err(|e| ProtocolError::for_id(Some(id), "bad_peer", e))
}

fn validate_file_id(file_id: &str, id: u64) -> Result<(), ProtocolError> {
    if file_id.is_empty() {
        return Err(ProtocolError::for_id(
            Some(id),
            "bad_file_id",
            "file_ids must not be empty",
        ));
    }
    if file_id.len() > MAX_FILE_ID {
        return Err(ProtocolError::for_id(
            Some(id),
            "bad_file_id",
            format!("a file id is longer than {MAX_FILE_ID} bytes"),
        ));
    }
    if file_id == "." || file_id == ".." || file_id.starts_with('.') {
        return Err(ProtocolError::for_id(
            Some(id),
            "bad_file_id",
            format!("file id {file_id:?} must not start with a dot"),
        ));
    }
    if file_id.contains(['/', '\\', '\0']) || file_id.chars().any(|c| c.is_control()) {
        return Err(ProtocolError::for_id(
            Some(id),
            "bad_file_id",
            format!("file id {file_id:?} is not one path component"),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_err(line: &str) -> ProtocolError {
        parse(line).expect_err("line should be rejected")
    }

    #[test]
    fn parses_every_command() {
        let cases = [
            (
                r#"{"id":1,"cmd":"compat_check"}"#,
                ClientMsg::CompatCheck { id: 1 },
            ),
            (
                r#"{"id":2,"cmd":"session_start","freq":5745}"#,
                ClientMsg::SessionStart { id: 2, freq: 5745 },
            ),
            (
                r#"{"id":3,"cmd":"session_stop"}"#,
                ClientMsg::SessionStop { id: 3 },
            ),
            (
                r#"{"id":4,"cmd":"browse","seconds":5}"#,
                ClientMsg::Browse { id: 4, seconds: 5 },
            ),
            (
                r#"{"id":5,"cmd":"send","peer":"fe80::1%7","file_ids":["a.txt"]}"#,
                ClientMsg::Send {
                    id: 5,
                    peer: "fe80::1%7".into(),
                    file_ids: vec!["a.txt".into()],
                },
            ),
            (
                r#"{"id":6,"cmd":"receive_start"}"#,
                ClientMsg::ReceiveStart { id: 6 },
            ),
            (
                r#"{"id":7,"cmd":"answer","request_id":9,"accept":true}"#,
                ClientMsg::Answer {
                    id: 7,
                    request_id: 9,
                    accept: true,
                },
            ),
            (
                r#"{"id":8,"cmd":"cancel","transfer_id":9}"#,
                ClientMsg::Cancel {
                    id: 8,
                    transfer_id: 9,
                },
            ),
            (
                r#"{"id":9,"cmd":"diagnostics"}"#,
                ClientMsg::Diagnostics { id: 9 },
            ),
        ];
        for (line, want) in cases {
            assert_eq!(parse(line).unwrap(), want, "{line}");
        }
    }

    #[test]
    fn browse_defaults_to_a_bounded_time() {
        let msg = parse(r#"{"id":1,"cmd":"browse"}"#).unwrap();
        assert_eq!(
            msg,
            ClientMsg::Browse {
                id: 1,
                seconds: BROWSE_DEFAULT_SECONDS
            }
        );
    }

    #[test]
    fn rejects_malformed_and_unknown() {
        assert_eq!(parse_err("{").code, "malformed");
        assert_eq!(parse_err("[]").code, "malformed");
        assert_eq!(parse_err(r#"{"cmd":"compat_check"}"#).code, "missing_id");
        assert_eq!(
            parse_err(r#"{"id":1,"cmd":"exec","command":"id"}"#).code,
            "unknown_command"
        );
        // Strict schema: no extra fields on a known command.
        assert_eq!(
            parse_err(r#"{"id":1,"cmd":"compat_check","path":"/etc/shadow"}"#).code,
            "unknown_field"
        );
    }

    #[test]
    fn rejects_wrong_types_and_ranges() {
        assert_eq!(
            parse_err(r#"{"id":1,"cmd":"session_start","freq":"5745"}"#).code,
            "malformed"
        );
        assert_eq!(
            parse_err(r#"{"id":1,"cmd":"session_start","freq":100}"#).code,
            "bad_freq"
        );
        assert_eq!(
            parse_err(r#"{"id":1,"cmd":"browse","seconds":0}"#).code,
            "bad_seconds"
        );
        assert_eq!(
            parse_err(r#"{"id":1,"cmd":"answer","request_id":3,"accept":"yes"}"#).code,
            "malformed"
        );
        assert_eq!(
            parse_err(r#"{"id":1,"cmd":"send","peer":"example.com","file_ids":["a"]}"#).code,
            "bad_peer"
        );
        assert_eq!(
            parse_err(r#"{"id":1,"cmd":"send","peer":"fe80::1%eth0","file_ids":["a"]}"#).code,
            "bad_peer"
        );
    }

    #[test]
    fn rejects_path_shaped_file_ids() {
        for id in [
            "../etc/passwd",
            "/etc/passwd",
            "a/b",
            "..",
            ".hidden",
            "a\0b",
        ] {
            let line = serde_json::json!({
                "id": 1, "cmd": "send", "peer": "fe80::1", "file_ids": [id]
            })
            .to_string();
            assert_eq!(
                parse(&line).map_err(|e| e.code),
                Err("bad_file_id"),
                "{id:?}"
            );
        }
        let too_long = "a".repeat(MAX_FILE_ID + 1);
        let line = serde_json::json!({
            "id": 1, "cmd": "send", "peer": "fe80::1", "file_ids": [too_long]
        })
        .to_string();
        assert_eq!(parse(&line).map_err(|e| e.code), Err("bad_file_id"));
    }

    #[test]
    fn file_ids_stay_under_the_send_directory() {
        let tmp = tempfile::tempdir().unwrap();
        let config = Config::new(tmp.path(), "awdl0", "Android").unwrap();
        let path = config.resolve_file_id("photo.jpg").unwrap();
        assert_eq!(path, config.send_dir.join("photo.jpg"));
        for id in ["../x", "/x", "a/b", ".", "..", ".x", "a\0b", ""] {
            assert!(config.resolve_file_id(id).is_err(), "{id:?}");
        }
    }
}
