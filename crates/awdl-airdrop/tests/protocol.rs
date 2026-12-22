//! Protocol-level regression tests: the archive round trip, every unsafe
//! CPIO entry, the size limits, file-name sanitising, and plist parsing of
//! malformed input.

use std::sync::Arc;

use flate2::Compression;
use owly_airdrop::proto::archive::compress::{Compressor, Encoder};
use owly_airdrop::proto::archive::cpio::{self, Entry, MODE_DIR, MODE_FILE};
use owly_airdrop::proto::archive::extract::{
    Allowed, Error as ExtractError, Limits, RelPath, Rules,
};
use owly_airdrop::proto::archive::{self, Unpacked, Unpacker};
use owly_airdrop::proto::messages::{AskRequest, DiscoverRequest};
use owly_airdrop::proto::plist::{self, Value};
use owly_airdrop::proto::receiver::{Config as ReceiverConfig, Connection, Event as ReceiverEvent};

fn entry(name: &str, mode: u32, size: u64) -> Entry {
    Entry {
        name: name.into(),
        mode,
        size,
        nlink: 1,
        ino: 1,
        uid: 0,
        gid: 0,
        mtime: 0,
    }
}

fn allowed(names: &[&str]) -> Vec<Allowed> {
    names
        .iter()
        .map(|name| Allowed {
            path: RelPath::parse(name).unwrap(),
            is_directory: false,
        })
        .collect()
}

fn make_rules(names: &[&str], max_entries: u32, max_total: u64) -> Rules {
    Rules::new(
        allowed(names),
        Limits {
            max_entries,
            max_total,
        },
    )
}

fn gzip(archive: &[u8]) -> Vec<u8> {
    let mut encoder = Encoder::new(Compressor::Gzip, Compression::fast());
    let mut body = encoder.write(archive);
    body.extend(encoder.finish());
    body
}

fn unpack(body: &[u8], rules: Rules) -> Result<Vec<Unpacked>, archive::Error> {
    let limits = Limits::default();
    let mut unpacker = Unpacker::new(Compressor::Gzip, rules, &limits, 1 << 20);
    let mut steps = Vec::new();
    let mut input = body;
    loop {
        let (used, step) = unpacker.next(input)?;
        input = &input[used..];
        match step {
            Some(Unpacked::Complete) => return Ok(steps),
            Some(step) => steps.push(step),
            None => {
                unpacker.finish()?;
                unreachable!("finish() accepted an incomplete archive");
            }
        }
    }
}

#[test]
fn archive_round_trip() {
    let data = b"hello from a CPIO archive";
    let mut archive = cpio::odc_header(&entry("./a.txt", MODE_FILE | 0o644, data.len() as u64));
    archive.extend_from_slice(data);
    archive.extend(cpio::odc_trailer());

    let steps = unpack(&gzip(&archive), make_rules(&["a.txt"], 10, 1024)).unwrap();
    assert!(steps.contains(&Unpacked::File(RelPath::parse("a.txt").unwrap())));
    let written: Vec<u8> = steps
        .iter()
        .filter_map(|step| match step {
            Unpacked::Data(data) => Some(data.clone()),
            _ => None,
        })
        .flatten()
        .collect();
    assert_eq!(written, data);
    assert!(steps.contains(&Unpacked::EndFile));
}

#[test]
fn directory_round_trip() {
    let mut archive = cpio::odc_header(&entry("./d", MODE_DIR | 0o755, 0));
    let data = b"nested";
    archive.extend(cpio::odc_header(&entry(
        "./d/f",
        MODE_FILE | 0o644,
        data.len() as u64,
    )));
    archive.extend_from_slice(data);
    archive.extend(cpio::odc_trailer());

    // The directory must be listed as a directory.
    let steps = unpack(
        &gzip(&archive),
        Rules::new(
            vec![Allowed {
                path: RelPath::parse("d").unwrap(),
                is_directory: true,
            }],
            Limits::default(),
        ),
    )
    .unwrap();
    assert!(steps.contains(&Unpacked::Dir(RelPath::parse("d").unwrap())));
    assert!(steps.contains(&Unpacked::File(RelPath::parse("d/f").unwrap())));
}

#[test]
fn every_unsafe_entry_is_refused() {
    let cases: &[(&str, Entry)] = &[
        ("absolute", entry("/etc/passwd", MODE_FILE | 0o644, 1)),
        ("parent", entry("../x", MODE_FILE | 0o644, 1)),
        ("embedded parent", entry("a/../../x", MODE_FILE | 0o644, 1)),
        ("backslash", entry("a\\b", MODE_FILE | 0o644, 1)),
        ("empty component", entry("a//b", MODE_FILE | 0o644, 1)),
        ("dot component", entry("a/./b", MODE_FILE | 0o644, 1)),
        ("control", entry("a\nb", MODE_FILE | 0o644, 1)),
        (
            "bidi override",
            entry("photo\u{202e}gpj.exe", MODE_FILE | 0o644, 1),
        ),
        ("symlink", entry("./link", 0o120777, 1)),
        (
            "hard link",
            Entry {
                nlink: 2,
                ..entry("./hard", MODE_FILE | 0o644, 1)
            },
        ),
        ("character device", entry("./char", 0o020666, 0)),
        ("block device", entry("./block", 0o060666, 0)),
        ("FIFO", entry("./fifo", 0o010666, 0)),
        ("socket", entry("./sock", 0o140777, 0)),
        ("directory with data", entry("./dir", MODE_DIR | 0o755, 1)),
    ];

    for (label, candidate) in cases {
        let mut rules = make_rules(&["safe"], 100, 1 << 20);
        assert!(
            rules.check(candidate).is_err(),
            "{label} entry {:?} was accepted",
            candidate.name
        );
    }

    // An unlisted entry, even with a safe path, is refused.
    let mut rules = make_rules(&["asked"], 100, 1 << 20);
    assert!(matches!(
        rules.check(&entry("./other", MODE_FILE | 0o644, 1)),
        Err(ExtractError::NotAsked(_))
    ));

    // The same destination twice is refused.
    let mut rules = make_rules(&["same"], 100, 1 << 20);
    assert!(rules.check(&entry("./same", MODE_FILE | 0o644, 1)).is_ok());
    assert!(matches!(
        rules.check(&entry("./same", MODE_FILE | 0o644, 1)),
        Err(ExtractError::Duplicate(_))
    ));
}

#[test]
fn size_and_entry_limits_are_enforced() {
    let mut rules = make_rules(&["a", "b"], 1, 100);
    assert!(rules.check(&entry("./a", MODE_FILE | 0o644, 1)).is_ok());
    assert!(matches!(
        rules.check(&entry("./b", MODE_FILE | 0o644, 1)),
        Err(ExtractError::TooManyEntries)
    ));

    let mut rules = make_rules(&["a"], 10, 3);
    assert!(matches!(
        rules.check(&entry("./a", MODE_FILE | 0o644, 4)),
        Err(ExtractError::TooLarge)
    ));

    // The unpacker also caps decompressed bytes, not just entry sizes.
    let mut archive = cpio::odc_header(&entry("./a", MODE_FILE | 0o644, 100));
    archive.extend_from_slice(&[0u8; 100]);
    archive.extend(cpio::odc_trailer());
    let limits = Limits {
        max_entries: 10,
        max_total: 10,
    };
    let mut unpacker = Unpacker::new(
        Compressor::Gzip,
        Rules::new(allowed(&["a"]), limits),
        &limits,
        1 << 20,
    );
    let compressed = gzip(&archive);
    let mut input = &compressed[..];
    let mut refused = false;
    loop {
        match unpacker.next(input) {
            Ok((used, Some(Unpacked::Complete))) => {
                let _ = used;
                break;
            }
            Ok((used, _)) => {
                input = &input[used..];
            }
            Err(archive::Error::Extract(ExtractError::TooLarge)) => {
                refused = true;
                break;
            }
            Err(e) => panic!("unexpected error: {e}"),
        }
    }
    assert!(refused, "the decompressed limit was not enforced");
}

#[test]
fn file_names_are_sanitised() {
    for bad in [
        "",
        "/",
        "/etc/passwd",
        "../x",
        "a/../../b",
        "a//b",
        "a/./b",
        "a\\b",
        "a\nb",
        "photo\u{202e}gpj.exe",
        "a/\u{2067}b",
    ] {
        assert!(RelPath::parse(bad).is_err(), "accepted {bad:?}");
    }
    assert_eq!(RelPath::parse("./a/b").unwrap().to_string(), "a/b");
    assert_eq!(RelPath::parse("a").unwrap().to_string(), "a");
    assert!(RelPath::file_name("a/b").is_err());
    assert!(RelPath::file_name("..").is_err());
    assert_eq!(
        owly_airdrop::proto::archive::extract::collision_name("photo.jpg", 1),
        "photo (1).jpg"
    );
    assert_eq!(
        owly_airdrop::proto::archive::extract::collision_name(".bashrc", 2),
        ".bashrc (2)"
    );
}

#[test]
fn malformed_plists_are_refused() {
    let limits = plist::Limits::default();
    for bad in [
        &b"<?xml version=\"1.0\"?><plist/>"[..],
        &b"bplist00"[..],
        &b"bplist99"[..],
        &b""[..],
        &[0xff; 64][..],
    ] {
        assert!(plist::from_bytes(bad, &limits).is_err(), "accepted {bad:?}");
    }

    let array = Value::Array(vec![]);
    assert!(AskRequest::from_plist(&array).is_err());
    assert!(DiscoverRequest::from_plist(&array).is_err());

    let mut no_offer = plist::Dict::new();
    no_offer.insert("SenderComputerName".into(), "Mac".into());
    assert!(AskRequest::from_plist(&Value::Dict(no_offer)).is_err());

    let mut both = plist::Dict::new();
    both.insert(
        "Files".into(),
        Value::Array(vec![Value::Dict(plist::Dict::from([
            ("FileName".into(), Value::String("x".into())),
            ("FileBomPath".into(), Value::String("./x".into())),
            ("FileSize".into(), Value::Integer(1)),
        ]))]),
    );
    both.insert(
        "Items".into(),
        Value::Array(vec![Value::String("https://x/".into())]),
    );
    assert!(AskRequest::from_plist(&Value::Dict(both)).is_err());

    let mut bad_files = plist::Dict::new();
    bad_files.insert("Files".into(), Value::String("nope".into()));
    assert!(AskRequest::from_plist(&Value::Dict(bad_files)).is_err());

    let mut bad_transfer = plist::Dict::new();
    bad_transfer.insert("TransferID".into(), Value::Dict(plist::Dict::new()));
    bad_transfer.insert("Files".into(), Value::Array(vec![]));
    assert!(AskRequest::from_plist(&Value::Dict(bad_transfer)).is_err());
}

#[test]
fn malformed_http_is_refused_or_waits_for_more() {
    use owly_airdrop::proto::http;
    let limits = http::Limits::default();
    assert!(
        http::parse_request(b"GET / HTTP/1.1\r\n", &limits)
            .unwrap()
            .is_none()
    );
    assert!(http::parse_request(b"NOPE\r\n\r\n", &limits).is_err());
    assert!(http::parse_request(&[b'x'; 32 << 10], &limits).is_err());
}

fn ask_body(name: &str, size: u64) -> Vec<u8> {
    let mut file = plist::Dict::new();
    file.insert("FileName".into(), Value::String(name.into()));
    file.insert("FileType".into(), Value::String("public.data".into()));
    file.insert("FileSize".into(), Value::Integer(size as i64));
    file.insert("FileBomPath".into(), Value::String(format!("./{name}")));
    file.insert("FileIsDirectory".into(), Value::Bool(false));
    let mut body = plist::Dict::new();
    body.insert("Files".into(), Value::Array(vec![Value::Dict(file)]));
    plist::to_bytes(&Value::Dict(body))
}

fn post_head(target: &str, length: usize) -> Vec<u8> {
    format!(
        "POST {target} HTTP/1.1\r\nContent-Type: application/octet-stream\r\nContent-Length: {length}\r\n\r\n"
    )
    .into_bytes()
}

fn drain(connection: &mut Connection) -> Vec<ReceiverEvent> {
    let mut events = Vec::new();
    while let Some(event) = connection.poll() {
        events.push(event);
    }
    events
}

// spec: UP-6
#[test]
fn an_upload_needs_an_accepted_ask_on_the_same_connection() {
    let mut connection = Connection::new(Arc::new(ReceiverConfig::new("receiver")));
    let mut head = b"POST /Upload HTTP/1.1\r\nContent-Type: application/x-cpio\r\n".to_vec();
    head.extend_from_slice(b"Content-Length: 0\r\n\r\n");
    connection.receive(&head);
    let events = drain(&mut connection);
    assert!(
        !events
            .iter()
            .any(|event| matches!(event, ReceiverEvent::UploadStarted)),
        "an upload without /Ask started"
    );
    assert!(
        events.iter().any(|event| matches!(
            event,
            ReceiverEvent::Transmit(bytes) if bytes.starts_with(b"HTTP/1.1 400")
        )),
        "no 400 was sent: {events:?}"
    );
}

// spec: UP-6
#[test]
fn an_upload_after_a_declined_ask_is_ignored() {
    let mut connection = Connection::new(Arc::new(ReceiverConfig::new("receiver")));
    let body = ask_body("x", 3);
    connection.receive(&post_head("/Ask", body.len()));
    connection.receive(&body);
    let events = drain(&mut connection);
    assert!(
        events
            .iter()
            .any(|event| matches!(event, ReceiverEvent::Ask(_))),
        "the /Ask was not parsed"
    );
    connection.decline();
    let events = drain(&mut connection);
    assert!(
        events.iter().any(|event| matches!(
            event,
            ReceiverEvent::Transmit(bytes) if bytes.starts_with(b"HTTP/1.1 401")
        )),
        "the decline was not sent"
    );

    let mut upload = b"POST /Upload HTTP/1.1\r\nContent-Type: application/x-cpio\r\n".to_vec();
    upload.extend_from_slice(b"Content-Length: 0\r\n\r\n");
    connection.receive(&upload);
    assert!(
        !drain(&mut connection)
            .iter()
            .any(|event| matches!(event, ReceiverEvent::UploadStarted)),
        "an upload after a decline started"
    );
}

// spec: SEC-1
#[test]
fn unsafe_cpio_entries_stop_the_unpacker() {
    let cases: Vec<(&str, Entry)> = vec![
        ("absolute", entry("/etc/passwd", MODE_FILE | 0o644, 1)),
        ("parent", entry("../x", MODE_FILE | 0o644, 1)),
        ("backslash", entry("a\\b", MODE_FILE | 0o644, 1)),
        ("control", entry("a\nb", MODE_FILE | 0o644, 1)),
        ("symlink", entry("./link", 0o120777, 0)),
        (
            "hard link",
            Entry {
                nlink: 2,
                ..entry("./hard", MODE_FILE | 0o644, 0)
            },
        ),
        ("character device", entry("./char", 0o020666, 0)),
        ("block device", entry("./block", 0o060666, 0)),
        ("FIFO", entry("./fifo", 0o010666, 0)),
        ("socket", entry("./sock", 0o140777, 0)),
        ("directory with data", entry("./dir", MODE_DIR | 0o755, 1)),
        ("unlisted", entry("./other", MODE_FILE | 0o644, 0)),
    ];
    for (label, unsafe_entry) in cases {
        let mut raw = cpio::odc_header(&unsafe_entry);
        raw.extend(cpio::odc_trailer());
        let result = unpack(&gzip(&raw), make_rules(&["safe", "dir"], 100, 1 << 20));
        assert!(
            result.is_err(),
            "{label} entry {:?} was unpacked",
            unsafe_entry.name
        );
    }
}

// spec: UP-6
#[test]
fn a_second_upload_on_the_same_connection_is_ignored() {
    let mut connection = Connection::new(Arc::new(ReceiverConfig::new("receiver")));
    let ask = ask_body("a", 1);
    connection.receive(&post_head("/Ask", ask.len()));
    connection.receive(&ask);
    assert!(
        drain(&mut connection)
            .iter()
            .any(|event| matches!(event, ReceiverEvent::Ask(_)))
    );
    connection.accept();
    let events = drain(&mut connection);
    assert!(
        events.iter().any(|event| matches!(
            event,
            ReceiverEvent::Transmit(bytes) if bytes.starts_with(b"HTTP/1.1 200")
        )),
        "the accept was not sent"
    );

    let mut raw = cpio::odc_header(&entry("./a", MODE_FILE | 0o644, 1));
    raw.extend_from_slice(b"x");
    raw.extend(cpio::odc_trailer());
    let body = gzip(&raw);
    let mut upload = b"POST /Upload HTTP/1.1\r\nContent-Type: application/x-cpio\r\n".to_vec();
    upload.extend_from_slice(format!("Content-Length: {}\r\n\r\n", body.len()).as_bytes());
    connection.receive(&upload);
    connection.receive(&body);
    let events = drain(&mut connection);
    assert!(
        events
            .iter()
            .any(|event| matches!(event, ReceiverEvent::UploadStarted)),
        "the first upload did not start"
    );
    assert!(
        events
            .iter()
            .any(|event| matches!(event, ReceiverEvent::UploadComplete))
    );
    connection.finish_upload(Ok(()));
    let _ = drain(&mut connection);

    let mut again = b"POST /Upload HTTP/1.1\r\nContent-Type: application/x-cpio\r\n".to_vec();
    again.extend_from_slice(format!("Content-Length: {}\r\n\r\n", body.len()).as_bytes());
    connection.receive(&again);
    connection.receive(&body);
    assert!(
        !drain(&mut connection)
            .iter()
            .any(|event| matches!(event, ReceiverEvent::UploadStarted)),
        "a replayed upload started"
    );
}
