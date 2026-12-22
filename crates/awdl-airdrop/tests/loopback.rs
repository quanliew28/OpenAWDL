//! A real TLS loopback transfer between this crate's receiver and the
//! upstream sender, with no radio. It checks consent, hashing and the
//! destination file; the archive and plist rules are covered in
//! `protocol.rs`.

use std::time::Duration;

use awdl_airdrop::receiver::{Options, Receiver, ReceiverEvent, Request};
use awdl_airdrop::sender::{self, SendError, Sent, sha256_file};
use owly_airdrop::driver::sender::{Payload, Sender};
use owly_airdrop::driver::tls::Identity;
use owly_airdrop::proto::receiver::Config;
use owly_airdrop::proto::sender::Outcome;
use tokio::sync::{mpsc, watch};
use tokio::time::timeout;

async fn start_with(
    config: Config,
) -> (Receiver, mpsc::Receiver<ReceiverEvent>, tempfile::TempDir) {
    awdl_airdrop::install_provider();
    let dir = tempfile::tempdir().unwrap();
    let identity = Identity::generate().unwrap();
    let addr = std::net::SocketAddrV6::new("::1".parse().unwrap(), 0, 0, 0);
    let (receiver, events) = Receiver::bind(
        addr,
        &identity,
        Options::new(config, dir.path().to_path_buf()),
    )
    .await
    .unwrap();
    (receiver, events, dir)
}

async fn start() -> (Receiver, mpsc::Receiver<ReceiverEvent>, tempfile::TempDir) {
    start_with(Config::new("test receiver")).await
}

fn spawn_send(
    addr: std::net::SocketAddrV6,
    files: Vec<std::path::PathBuf>,
    limit: Duration,
) -> (
    tokio::task::JoinHandle<Result<Sent, SendError>>,
    watch::Sender<bool>,
) {
    let (cancel, cancel_rx) = watch::channel(false);
    let options = sender::Options {
        receiver: addr,
        receiver_flags: 0x089,
        name: "test sender".into(),
        files,
        gzip: false,
        timeout: limit,
        ask_timeout: limit,
    };
    let handle = tokio::spawn(async move { sender::send(&options, None, cancel_rx).await });
    (handle, cancel)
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

async fn wait_for_received(
    events: &mut mpsc::Receiver<ReceiverEvent>,
) -> (Vec<std::path::PathBuf>, Vec<(String, String)>) {
    wait_for_received_within(events, Duration::from_secs(10)).await
}

async fn wait_for_received_within(
    events: &mut mpsc::Receiver<ReceiverEvent>,
    limit: Duration,
) -> (Vec<std::path::PathBuf>, Vec<(String, String)>) {
    timeout(limit, async {
        let mut hashes = Vec::new();
        while let Some(event) = events.recv().await {
            match event {
                ReceiverEvent::File { path, sha256, .. } => hashes.push((path, sha256)),
                ReceiverEvent::Received { paths, .. } => return (paths, hashes),
                ReceiverEvent::Failed { reason, .. } => panic!("transfer failed: {reason}"),
                _ => {}
            }
        }
        panic!("the receiver stopped before the upload completed");
    })
    .await
    .expect("no completed upload within the limit")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn receives_a_file_only_after_consent() {
    let (receiver, mut events, dir) = start().await;
    let addr = receiver.local_addr().unwrap();
    tokio::spawn(receiver.run());

    let source = tempfile::tempdir().unwrap();
    let file = source.path().join("hello.txt");
    std::fs::write(&file, b"hello air").unwrap();
    let expected = sha256_file(&file).unwrap();

    let sender = tokio::spawn(async move {
        let sender = Sender::new(owly_airdrop::proto::sender::Config::new(
            "test sender",
            "001122334455",
        ))
        .unwrap();
        sender
            .send(addr, &Payload::Files(vec![file]), 0, None)
            .await
            .unwrap()
    });

    let request = next_request(&mut events).await;
    assert_eq!(request.ask.sender_computer_name, "test sender");
    assert_eq!(request.offered, Some(9));
    assert!(
        std::fs::read_dir(dir.path()).unwrap().next().is_none(),
        "a file was written before consent"
    );

    request.accept();
    let (paths, hashes) = wait_for_received(&mut events).await;
    assert_eq!(sender.await.unwrap(), Outcome::Delivered);
    assert_eq!(paths, [dir.path().join("hello.txt")]);
    assert_eq!(std::fs::read(paths[0].as_path()).unwrap(), b"hello air");
    assert_eq!(
        hashes,
        [("hello.txt".to_string(), expected)],
        "the receiver's SHA-256 differs"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn declining_writes_nothing() {
    let (receiver, mut events, dir) = start().await;
    let addr = receiver.local_addr().unwrap();
    tokio::spawn(receiver.run());

    let source = tempfile::tempdir().unwrap();
    let file = source.path().join("no.txt");
    std::fs::write(&file, b"never").unwrap();
    let sender = tokio::spawn(async move {
        let sender = Sender::new(owly_airdrop::proto::sender::Config::new(
            "test sender",
            "001122334455",
        ))
        .unwrap();
        sender
            .send(addr, &Payload::Files(vec![file]), 0, None)
            .await
            .unwrap()
    });

    next_request(&mut events).await.decline();
    assert_eq!(sender.await.unwrap(), Outcome::Declined);
    assert!(
        std::fs::read_dir(dir.path()).unwrap().next().is_none(),
        "a declined transfer wrote something"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_oversized_upload_is_refused() {
    awdl_airdrop::install_provider();
    let dir = tempfile::tempdir().unwrap();
    let identity = Identity::generate().unwrap();
    let mut config = Config::new("test receiver");
    config.limits.max_upload_body = 8;
    let addr = std::net::SocketAddrV6::new("::1".parse().unwrap(), 0, 0, 0);
    let (receiver, mut events) = Receiver::bind(
        addr,
        &identity,
        Options::new(config, dir.path().to_path_buf()),
    )
    .await
    .unwrap();
    let addr = receiver.local_addr().unwrap();
    tokio::spawn(receiver.run());

    let source = tempfile::tempdir().unwrap();
    let file = source.path().join("big.bin");
    std::fs::write(&file, vec![7u8; 4096]).unwrap();
    let sender = tokio::spawn(async move {
        let sender = Sender::new(owly_airdrop::proto::sender::Config::new(
            "test sender",
            "001122334455",
        ))
        .unwrap();
        sender
            .send(addr, &Payload::Files(vec![file]), 0, None)
            .await
            .unwrap()
    });

    next_request(&mut events).await.accept();
    let outcome = timeout(Duration::from_secs(10), sender)
        .await
        .unwrap()
        .unwrap();
    assert!(
        matches!(outcome, Outcome::Failed(_)),
        "oversized body was not refused: {outcome:?}"
    );
    assert!(
        std::fs::read_dir(dir.path()).unwrap().next().is_none(),
        "an oversized upload left a file"
    );
}

/// The sender and receiver agree on every byte, at the sizes the hardware
/// runbook uses.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sends_every_runbook_size_with_matching_sha256() {
    let (receiver, mut events, dir) = start().await;
    let addr = receiver.local_addr().unwrap();
    tokio::spawn(receiver.run());
    let source = tempfile::tempdir().unwrap();

    for size in [57usize, 1 << 10, 100 << 10, 1 << 20, 10 << 20] {
        let name = format!("f{size}.bin");
        let path = source.path().join(&name);
        let data: Vec<u8> = (0..size)
            .map(|i| (i.wrapping_mul(31).wrapping_add(7)) as u8)
            .collect();
        std::fs::write(&path, &data).unwrap();
        let expected = sha256_file(&path).unwrap();

        let (send, _cancel) = spawn_send(addr, vec![path], Duration::from_secs(30));
        let request = next_request(&mut events).await;
        assert_eq!(request.offered, Some(size as u64));
        request.accept();
        let (paths, hashes) = wait_for_received_within(&mut events, Duration::from_secs(60)).await;
        assert_eq!(send.await.unwrap().unwrap(), Sent::Delivered);
        assert_eq!(paths, [dir.path().join(&name)]);
        assert_eq!(hashes, [(name, expected)]);
        assert_eq!(std::fs::read(&paths[0]).unwrap(), data);
    }
}

/// A declined `/Ask` sends no upload and writes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_declined_send_does_not_upload() {
    let (receiver, mut events, dir) = start().await;
    let addr = receiver.local_addr().unwrap();
    tokio::spawn(receiver.run());

    let source = tempfile::tempdir().unwrap();
    let file = source.path().join("no.txt");
    std::fs::write(&file, b"never").unwrap();
    let (send, _cancel) = spawn_send(addr, vec![file], Duration::from_secs(10));
    let request = next_request(&mut events).await;
    assert!(
        std::fs::read_dir(dir.path()).unwrap().next().is_none(),
        "a file was written before consent"
    );
    request.decline();
    assert_eq!(send.await.unwrap().unwrap(), Sent::Declined);
    assert!(
        std::fs::read_dir(dir.path()).unwrap().next().is_none(),
        "a declined transfer wrote something"
    );
}

/// Cancelling while the `/Ask` is pending ends the send without an upload.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancellation_stops_a_pending_send() {
    let (receiver, mut events, dir) = start().await;
    let addr = receiver.local_addr().unwrap();
    tokio::spawn(receiver.run());

    let source = tempfile::tempdir().unwrap();
    let file = source.path().join("cancel.txt");
    std::fs::write(&file, b"cancel me").unwrap();
    let (send, cancel) = spawn_send(addr, vec![file], Duration::from_secs(30));
    let request = next_request(&mut events).await;
    cancel.send(true).unwrap();
    assert_eq!(send.await.unwrap(), Err(SendError::Cancelled));
    request.decline();
    assert!(
        std::fs::read_dir(dir.path()).unwrap().next().is_none(),
        "a cancelled transfer wrote something"
    );
}

/// A receiver that never answers is a timeout, not a decline.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unanswered_ask_times_out() {
    let mut config = Config::new("silent receiver");
    config.ask_timeout = Duration::from_secs(30);
    let (receiver, mut events, _dir) = start_with(config).await;
    let addr = receiver.local_addr().unwrap();
    tokio::spawn(receiver.run());

    let source = tempfile::tempdir().unwrap();
    let file = source.path().join("slow.txt");
    std::fs::write(&file, b"wait").unwrap();
    let (send, _cancel) = spawn_send(addr, vec![file], Duration::from_secs(1));
    let request = next_request(&mut events).await;
    match send.await.unwrap() {
        Err(SendError::Timeout(message)) => assert!(message.contains("timed out"), "{message}"),
        other => panic!("expected a timeout, got {other:?}"),
    }
    request.decline();
}

/// A closed port is reported as an unreachable receiver, with the address.
#[tokio::test]
async fn an_unreachable_receiver_is_reported() {
    let listener = std::net::TcpListener::bind("[::1]:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);

    let source = tempfile::tempdir().unwrap();
    let file = source.path().join("lost.txt");
    std::fs::write(&file, b"lost").unwrap();
    let (_cancel, cancel_rx) = watch::channel(false);
    let options = sender::Options {
        receiver: std::net::SocketAddrV6::new("::1".parse().unwrap(), port, 0, 0),
        receiver_flags: 0,
        name: "test sender".into(),
        files: vec![file],
        gzip: false,
        timeout: Duration::from_secs(2),
        ask_timeout: Duration::from_secs(2),
    };
    match sender::send(&options, None, cancel_rx).await {
        Err(SendError::Unreachable(message)) => {
            let message = message.to_lowercase();
            assert!(message.contains("unreachable"), "{message}");
            assert!(message.contains("refused"), "{message}");
        }
        other => panic!("expected an unreachable receiver, got {other:?}"),
    }
}

/// The largest runbook size is slow, so it is opt-in.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "100 MiB; run with cargo test -- --ignored"]
async fn sends_a_hundred_megabytes() {
    let (receiver, mut events, dir) = start().await;
    let addr = receiver.local_addr().unwrap();
    tokio::spawn(receiver.run());

    let source = tempfile::tempdir().unwrap();
    let name = "f100MiB.bin";
    let path = source.path().join(name);
    let data = vec![0x5au8; 100 << 20];
    std::fs::write(&path, &data).unwrap();
    let expected = sha256_file(&path).unwrap();

    let (send, _cancel) = spawn_send(addr, vec![path], Duration::from_secs(300));
    let request = next_request(&mut events).await;
    request.accept();
    let (paths, hashes) = wait_for_received_within(&mut events, Duration::from_secs(300)).await;
    assert_eq!(send.await.unwrap().unwrap(), Sent::Delivered);
    assert_eq!(paths, [dir.path().join(name)]);
    assert_eq!(hashes, [(name.to_string(), expected)]);
    assert_eq!(std::fs::read(&paths[0]).unwrap(), data);
}
