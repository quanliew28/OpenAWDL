//! Adversarial end-to-end tests: malformed HTTP and plists, uploads without
//! (or after a declined) `/Ask`, extra files, size lies, decompression bombs,
//! same-name races, the shared storage budget and cancellation mid-upload.
//!
//! These run over real TLS on `[::1]`; no radio is involved.

use std::net::SocketAddrV6;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use flate2::Compression;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use awdl_airdrop::receiver::{Options, Receiver, ReceiverEvent, Request, RunSummary};
use awdl_airdrop::storage::Budget;
use owly_airdrop::driver::sender::{Payload, Sender};
use owly_airdrop::driver::tls::{self, Identity};
use owly_airdrop::proto::archive::compress::{Compressor, Encoder};
use owly_airdrop::proto::archive::cpio::{self, Entry, MODE_FILE};
use owly_airdrop::proto::messages::{AskFile, AskRequest, Offer};
use owly_airdrop::proto::plist;
use owly_airdrop::proto::receiver::Config;
use owly_airdrop::proto::sender::Outcome;

type Tls = tokio_rustls::client::TlsStream<TcpStream>;

const REQUEST_ID: &str = "00000000-0000-0000-0000-000000000001";

async fn start(
    config: Config,
    budget: Option<Arc<Budget>>,
) -> (Receiver, mpsc::Receiver<ReceiverEvent>, tempfile::TempDir) {
    awdl_airdrop::install_provider();
    let dir = tempfile::tempdir().unwrap();
    let identity = Identity::generate().unwrap();
    let addr = SocketAddrV6::new("::1".parse().unwrap(), 0, 0, 0);
    let mut options = Options::new(config, dir.path().to_path_buf());
    options.budget = budget;
    let (receiver, events) = Receiver::bind(addr, &identity, options).await.unwrap();
    (receiver, events, dir)
}

async fn connect(addr: SocketAddrV6) -> Tls {
    let config = tls::client_config(None).unwrap();
    let tcp = TcpStream::connect(addr).await.unwrap();
    TlsConnector::from(config)
        .connect(tls::server_name(), tcp)
        .await
        .unwrap()
}

async fn read_response(stream: &mut Tls) -> String {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    let _ = timeout(Duration::from_secs(5), async {
        while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
            match stream.read(&mut chunk).await {
                Ok(0) | Err(_) => break,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
            }
        }
    })
    .await;
    String::from_utf8_lossy(&buf).into_owned()
}

fn post(target: &str, headers: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
    let mut head = format!(
        "POST {target} HTTP/1.1\r\nHost: airdrop.local\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (name, value) in headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("\r\n");
    let mut out = head.into_bytes();
    out.extend_from_slice(body);
    out
}

fn ask(files: Vec<AskFile>) -> Vec<u8> {
    let ask = AskRequest {
        transfer_id: Some(REQUEST_ID.into()),
        transfer_type: Some("files".into()),
        sender_computer_name: "unverified sender".into(),
        sender_model_name: "Mac".into(),
        sender_id: "001122334455".into(),
        bundle_id: "com.apple.finder".into(),
        sender_record: None,
        file_icon: None,
        offer: Offer::Files(files),
        described: String::new(),
    };
    plist::to_bytes(&ask.to_plist())
}

fn file(name: &str, size: Option<u64>) -> AskFile {
    AskFile {
        name: name.into(),
        file_type: "public.data".into(),
        size,
        bom_path: format!("./{name}"),
        is_directory: false,
    }
}

fn entry(name: &str, mode: u32, data: &[u8]) -> Entry {
    Entry {
        name: name.into(),
        mode,
        size: data.len() as u64,
        nlink: 1,
        ino: 1,
        uid: 0,
        gid: 0,
        mtime: 0,
    }
}

fn archive(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, data) in files {
        out.extend(cpio::odc_header(&entry(name, MODE_FILE | 0o644, data)));
        out.extend_from_slice(data);
    }
    out.extend(cpio::odc_trailer());
    out
}

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut encoder = Encoder::new(Compressor::Gzip, Compression::fast());
    let mut out = encoder.write(data);
    out.extend(encoder.finish());
    out
}

async fn next_request(events: &mut mpsc::Receiver<ReceiverEvent>) -> Request {
    timeout(Duration::from_secs(5), async {
        while let Some(event) = events.recv().await {
            if let ReceiverEvent::Request(request) = event {
                return request;
            }
        }
        panic!("the receiver stopped without a request");
    })
    .await
    .expect("no /Ask within five seconds")
}

async fn wait_empty(dir: &Path) {
    timeout(Duration::from_secs(5), async {
        while !entries(dir).is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("files left behind: {:?}", entries(dir)));
}

fn entries(dir: &Path) -> Vec<PathBuf> {
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    entries.sort();
    entries
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn malformed_and_oversized_http_and_plists_are_refused() {
    let (receiver, _events, dir) = start(Config::new("test"), None).await;
    let addr = receiver.local_addr().unwrap();
    tokio::spawn(receiver.run());

    let mut client = connect(addr).await;
    let big = format!("POST /Ask HTTP/1.1\r\nX: {}\r\n\r\n", "a".repeat(20_000));
    client.write_all(big.as_bytes()).await.unwrap();
    let head = read_response(&mut client).await;
    assert!(head.starts_with("HTTP/1.1 431"), "{head}");
    drop(client);

    let mut client = connect(addr).await;
    client.write_all(b"NOPE\r\n\r\n").await.unwrap();
    let head = read_response(&mut client).await;
    assert!(head.starts_with("HTTP/1.1 400"), "{head}");
    drop(client);

    let mut client = connect(addr).await;
    client
        .write_all(&post(
            "/Ask",
            &[("Content-Type", "application/octet-stream")],
            b"<?xml version=\"1.0\"?><plist/>",
        ))
        .await
        .unwrap();
    let head = read_response(&mut client).await;
    assert!(head.starts_with("HTTP/1.1 400"), "{head}");

    assert!(
        entries(dir.path()).is_empty(),
        "a refused request wrote a file"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upload_without_an_ask_is_refused() {
    let (receiver, _events, dir) = start(Config::new("test"), None).await;
    let addr = receiver.local_addr().unwrap();
    tokio::spawn(receiver.run());

    let mut client = connect(addr).await;
    client
        .write_all(&post(
            "/Upload",
            &[
                ("Content-Type", "application/x-cpio"),
                ("TransferID", REQUEST_ID),
            ],
            &[],
        ))
        .await
        .unwrap();
    let head = read_response(&mut client).await;
    assert!(head.starts_with("HTTP/1.1 400"), "{head}");
    assert!(entries(dir.path()).is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upload_after_a_decline_is_refused_and_writes_nothing() {
    let (receiver, mut events, dir) = start(Config::new("test"), None).await;
    let addr = receiver.local_addr().unwrap();
    tokio::spawn(receiver.run());

    let mut client = connect(addr).await;
    client
        .write_all(&post("/Ask", &[], &ask(vec![file("no.txt", Some(3))])))
        .await
        .unwrap();
    next_request(&mut events).await.decline();
    let head = read_response(&mut client).await;
    assert!(head.starts_with("HTTP/1.1 401"), "{head}");

    // The connection is closed; a late `/Upload` must not be interpreted.
    let _ = client
        .write_all(&post(
            "/Upload",
            &[
                ("Content-Type", "application/x-cpio"),
                ("TransferID", REQUEST_ID),
            ],
            &gzip(&archive(&[("./no.txt", b"abc")])),
        ))
        .await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        entries(dir.path()).is_empty(),
        "a declined upload wrote a file"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_file_larger_than_the_ask_listed_is_refused() {
    let (receiver, mut events, dir) = start(Config::new("test"), None).await;
    let addr = receiver.local_addr().unwrap();
    tokio::spawn(receiver.run());

    let mut client = connect(addr).await;
    client
        .write_all(&post("/Ask", &[], &ask(vec![file("big.txt", Some(4))])))
        .await
        .unwrap();
    next_request(&mut events).await.accept();
    assert!(read_response(&mut client).await.starts_with("HTTP/1.1 200"));

    client
        .write_all(&post(
            "/Upload",
            &[
                ("Content-Type", "application/x-cpio"),
                ("TransferID", REQUEST_ID),
            ],
            &gzip(&archive(&[("./big.txt", b"12345678")])),
        ))
        .await
        .unwrap();
    let head = read_response(&mut client).await;
    assert!(head.starts_with("HTTP/1.1 500"), "{head}");
    wait_empty(dir.path()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_extra_file_beyond_the_accepted_list_is_refused() {
    let (receiver, mut events, dir) = start(Config::new("test"), None).await;
    let addr = receiver.local_addr().unwrap();
    tokio::spawn(receiver.run());

    let mut client = connect(addr).await;
    client
        .write_all(&post("/Ask", &[], &ask(vec![file("ok.txt", Some(3))])))
        .await
        .unwrap();
    next_request(&mut events).await.accept();
    assert!(read_response(&mut client).await.starts_with("HTTP/1.1 200"));

    client
        .write_all(&post(
            "/Upload",
            &[
                ("Content-Type", "application/x-cpio"),
                ("TransferID", REQUEST_ID),
            ],
            &gzip(&archive(&[("./ok.txt", b"abc"), ("./evil.txt", b"extra")])),
        ))
        .await
        .unwrap();
    let head = read_response(&mut client).await;
    assert!(head.starts_with("HTTP/1.1 400"), "{head}");
    wait_empty(dir.path()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_listed_file_missing_from_the_archive_is_refused() {
    let (receiver, mut events, dir) = start(Config::new("test"), None).await;
    let addr = receiver.local_addr().unwrap();
    tokio::spawn(receiver.run());

    let mut client = connect(addr).await;
    client
        .write_all(&post(
            "/Ask",
            &[],
            &ask(vec![file("one.txt", Some(1)), file("two.txt", Some(1))]),
        ))
        .await
        .unwrap();
    next_request(&mut events).await.accept();
    assert!(read_response(&mut client).await.starts_with("HTTP/1.1 200"));

    client
        .write_all(&post(
            "/Upload",
            &[
                ("Content-Type", "application/x-cpio"),
                ("TransferID", REQUEST_ID),
            ],
            &gzip(&archive(&[("./one.txt", b"a")])),
        ))
        .await
        .unwrap();
    let head = read_response(&mut client).await;
    assert!(head.starts_with("HTTP/1.1 500"), "{head}");
    wait_empty(dir.path()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_decompression_bomb_is_refused() {
    let mut config = Config::new("test");
    config.limits.extract.max_total = 1024;
    let (receiver, mut events, dir) = start(config, None).await;
    let addr = receiver.local_addr().unwrap();
    tokio::spawn(receiver.run());

    let mut client = connect(addr).await;
    client
        .write_all(&post("/Ask", &[], &ask(vec![file("bomb", Some(1000))])))
        .await
        .unwrap();
    next_request(&mut events).await.accept();
    assert!(read_response(&mut client).await.starts_with("HTTP/1.1 200"));

    let bomb = vec![0u8; 4 << 20];
    let mut raw = cpio::odc_header(&entry("./bomb", MODE_FILE | 0o644, &bomb));
    raw.extend_from_slice(&bomb);
    raw.extend(cpio::odc_trailer());
    let body = gzip(&raw);
    assert!(body.len() < 64 << 10, "the bomb was not compressed");
    client
        .write_all(&post(
            "/Upload",
            &[
                ("Content-Type", "application/x-cpio"),
                ("TransferID", REQUEST_ID),
            ],
            &body,
        ))
        .await
        .unwrap();
    let head = read_response(&mut client).await;
    assert!(
        head.starts_with("HTTP/1.1 413") || head.starts_with("HTTP/1.1 400"),
        "{head}"
    );
    wait_empty(dir.path()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_uploads_with_the_same_name_land_at_distinct_paths() {
    let (receiver, mut events, dir) = start(Config::new("test"), None).await;
    let addr = receiver.local_addr().unwrap();
    tokio::spawn(receiver.run());

    let source = tempfile::tempdir().unwrap();
    let one = source.path().join("one");
    let two = source.path().join("two");
    std::fs::create_dir_all(&one).unwrap();
    std::fs::create_dir_all(&two).unwrap();
    let a = one.join("same.txt");
    let b = two.join("same.txt");
    std::fs::write(&a, b"first").unwrap();
    std::fs::write(&b, b"second").unwrap();
    let mut senders = Vec::new();
    for (id, file) in [("111111111111", a), ("222222222222", b)] {
        senders.push(tokio::spawn(async move {
            let sender =
                Sender::new(owly_airdrop::proto::sender::Config::new("sender", id)).unwrap();
            sender
                .send(addr, &Payload::Files(vec![file]), 0, None)
                .await
                .unwrap()
        }));
    }

    let mut accepted = 0;
    while accepted < 2 {
        next_request(&mut events).await.accept();
        accepted += 1;
    }
    let mut paths = Vec::new();
    timeout(Duration::from_secs(10), async {
        while paths.len() < 2 {
            match events.recv().await {
                Some(ReceiverEvent::Received { paths: moved, .. }) => paths.extend(moved),
                Some(ReceiverEvent::Failed { reason, .. }) => panic!("transfer failed: {reason}"),
                Some(_) => {}
                None => panic!("the receiver stopped early"),
            }
        }
    })
    .await
    .expect("two uploads did not complete");
    for sender in senders {
        assert_eq!(sender.await.unwrap(), Outcome::Delivered);
    }
    paths.sort();
    assert_eq!(
        paths,
        [dir.path().join("same (1).txt"), dir.path().join("same.txt")],
        "same-name uploads overwrote each other"
    );
    let mut contents = vec![
        std::fs::read(dir.path().join("same (1).txt")).unwrap(),
        std::fs::read(dir.path().join("same.txt")).unwrap(),
    ];
    contents.sort();
    assert_eq!(contents, [b"first".to_vec(), b"second".to_vec()]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn existing_destination_collision_is_renamed_not_overwritten() {
    let (receiver, mut events, dir) = start(Config::new("test"), None).await;
    let addr = receiver.local_addr().unwrap();
    tokio::spawn(receiver.run());

    let original = dir.path().join("hello.txt");
    std::fs::write(&original, b"mine").unwrap();
    let source = tempfile::tempdir().unwrap();
    let file = source.path().join("hello.txt");
    std::fs::write(&file, b"theirs").unwrap();
    let sender = tokio::spawn(async move {
        let sender = Sender::new(owly_airdrop::proto::sender::Config::new(
            "sender",
            "333333333333",
        ))
        .unwrap();
        sender
            .send(addr, &Payload::Files(vec![file]), 0, None)
            .await
            .unwrap()
    });
    next_request(&mut events).await.accept();
    let mut moved = Vec::new();
    timeout(Duration::from_secs(10), async {
        while let Some(event) = events.recv().await {
            match event {
                ReceiverEvent::Received { paths, .. } => {
                    moved = paths;
                    break;
                }
                ReceiverEvent::Failed { reason, .. } => panic!("{reason}"),
                _ => {}
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(sender.await.unwrap(), Outcome::Delivered);
    assert_eq!(moved, [dir.path().join("hello (1).txt")]);
    assert_eq!(std::fs::read(&original).unwrap(), b"mine");
    assert_eq!(
        std::fs::read(dir.path().join("hello (1).txt")).unwrap(),
        b"theirs"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_paused_upload_holds_its_budget_and_a_second_one_is_refused() {
    const SIZE: usize = 600 << 10;
    let mut config = Config::new("test");
    config.limits.extract.max_total = 1 << 20;
    config.limits.max_upload_body = 1 << 20;
    let budget = Budget::new(1 << 20);
    let (receiver, mut events, dir) = start(config, Some(budget.clone())).await;
    let addr = receiver.local_addr().unwrap();
    tokio::spawn(receiver.run());

    let payload: Vec<u8> = (0..SIZE)
        .map(|i| (i.wrapping_mul(31) & 0xff) as u8)
        .collect();
    let raw = archive(&[("big.bin", &payload)]);
    let body = gzip(&raw);

    let mut first = connect(addr).await;
    first
        .write_all(&post(
            "/Ask",
            &[],
            &ask(vec![file("big.bin", Some(SIZE as u64))]),
        ))
        .await
        .unwrap();
    next_request(&mut events).await.accept();
    assert!(read_response(&mut first).await.starts_with("HTTP/1.1 200"));

    // Start the upload but keep half the body back, so it holds a reservation.
    let split = body.len() / 2;
    let full = post(
        "/Upload",
        &[
            ("Content-Type", "application/x-cpio"),
            ("TransferID", REQUEST_ID),
        ],
        &body,
    );
    let head_len = full.len() - body.len();
    let mut wire = full;
    wire.truncate(head_len + split);
    first.write_all(&wire).await.unwrap();
    timeout(Duration::from_secs(5), async {
        while budget.reserved() == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the first upload never reserved storage");

    let mut second = connect(addr).await;
    second
        .write_all(&post(
            "/Ask",
            &[],
            &ask(vec![file("big.bin", Some(SIZE as u64))]),
        ))
        .await
        .unwrap();
    next_request(&mut events).await.accept();
    assert!(read_response(&mut second).await.starts_with("HTTP/1.1 200"));
    second
        .write_all(&post(
            "/Upload",
            &[
                ("Content-Type", "application/x-cpio"),
                ("TransferID", REQUEST_ID),
            ],
            &body,
        ))
        .await
        .unwrap();
    let head = read_response(&mut second).await;
    assert!(
        head.starts_with("HTTP/1.1 503"),
        "the second upload was not refused: {head}"
    );

    // Finish the first upload; its reservation is released on completion.
    first.write_all(&body[split..]).await.unwrap();
    let head = read_response(&mut first).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert_eq!(budget.reserved(), 0);
    assert_eq!(std::fs::read(dir.path().join("big.bin")).unwrap(), payload);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelling_mid_upload_leaves_no_staging_or_partial_file() {
    const SIZE: usize = 600 << 10;
    let mut config = Config::new("test");
    config.limits.extract.max_total = 1 << 20;
    config.limits.max_upload_body = 1 << 20;
    let (receiver, mut events, dir) = start(config, None).await;
    let addr = receiver.local_addr().unwrap();
    let (cancel_tx, cancel_rx) = watch::channel(false);
    let server = tokio::spawn(receiver.run_until(cancel_rx));

    let payload: Vec<u8> = (0..SIZE)
        .map(|i| (i.wrapping_mul(17) & 0xff) as u8)
        .collect();
    let body = gzip(&archive(&[("big.bin", &payload)]));
    let mut client = connect(addr).await;
    client
        .write_all(&post(
            "/Ask",
            &[],
            &ask(vec![file("big.bin", Some(SIZE as u64))]),
        ))
        .await
        .unwrap();
    next_request(&mut events).await.accept();
    assert!(read_response(&mut client).await.starts_with("HTTP/1.1 200"));

    let mut wire = post(
        "/Upload",
        &[
            ("Content-Type", "application/x-cpio"),
            ("TransferID", REQUEST_ID),
        ],
        &body,
    );
    wire.truncate(wire.len() / 2);
    client.write_all(&wire).await.unwrap();
    timeout(Duration::from_secs(5), async {
        while !entries(dir.path()).iter().any(|path| {
            path.file_name()
                .is_some_and(|name| name.to_string_lossy().starts_with(".awdl-staging-"))
        }) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("no staging directory appeared");

    cancel_tx.send(true).unwrap();
    let summary: RunSummary = timeout(Duration::from_secs(10), server)
        .await
        .expect("the receiver did not stop")
        .unwrap();
    assert!(summary.completed == 0);
    drop(client);
    assert!(
        entries(dir.path()).is_empty(),
        "cancellation left staging or a partial file: {:?}",
        entries(dir.path())
    );
}
