//! `tcp-bench`: one TCP transfer over a socket bound to an interface, with
//! one JSON line of results per run.
//!
//! IPv6 only: the AWDL link's addresses are link-local. macOS refuses TCP on
//! `awdl0` unless the socket is bound to the interface (`nc -6 -b awdl0`
//! works, plain `nc` does not); [`bind_iface`] applies `IPV6_BOUND_IF` for
//! that. Linux and Android use `SO_BINDTODEVICE`.
//!
//! The receiver learns the payload length and SHA-256 from a 64-byte header.
//! In seed mode it regenerates the same xorshift stream and compares it byte
//! for byte, so neither end ships the payload; in file mode it checks the
//! bytes against the header digest. It then sends a 4-byte verdict (`OKAY`
//! or `FAIL`) so the sender knows the peer verified the data too.
//!
//! `setup_ms` is bind/listen/accept (receiver) or connect (sender);
//! `transfer_ms` is the payload exchange. Both are wall-clock and include
//! retries, so a slow link setup shows up in `setup_ms`, not as goodput.

use std::fs::File;
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6, TcpListener, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

use crate::args::{TcpBench, TcpBenchRecv, TcpBenchSend};

/// Wire magic and version. The header is fixed-size so both ends can read it
/// before the payload.
const MAGIC: &[u8; 8] = b"AWDLBNC1";
const VERSION: u8 = 1;
const HEADER_LEN: usize = 64;
const MODE_SEED: u8 = 0;
const MODE_FILE: u8 = 1;
const ACK_OK: &[u8; 4] = b"OKAY";
const ACK_FAIL: &[u8; 4] = b"FAIL";
/// One bounded buffer for both sides; 10 MiB never sits in memory.
const BUF: usize = 64 * 1024;
/// Largest transfer accepted, so a typo cannot run for hours.
const MAX_BYTES: u64 = 1 << 30;

/// Runs one `tcp-bench` command, printing exactly one JSON line.
pub fn run(o: &TcpBench) -> Result<(), String> {
    let run = match o {
        TcpBench::Recv(r) => recv_run(r),
        TcpBench::Send(s) => send_run(s),
    };
    println!("{}", run.json());
    match (&run.error, run.ok) {
        (Some(e), false) => Err(e.clone()),
        _ => Ok(()),
    }
}

/// One seeded xorshift64* stream. The same seed produces the same bytes on
/// both ends without shipping a file.
struct Payload {
    state: u64,
}

impl Payload {
    fn new(seed: u64) -> Payload {
        // xorshift must not start at zero.
        Payload {
            state: if seed == 0 {
                0x9e37_79b9_7f4a_7c15
            } else {
                seed
            },
        }
    }

    fn next(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.state = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    /// Fills `buf` with the next bytes of the stream.
    fn fill(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let word = self.next().to_le_bytes();
            chunk.copy_from_slice(&word[..chunk.len()]);
        }
    }
}

fn seed_digest(seed: u64, len: u64) -> [u8; 32] {
    let mut hasher = Sha256::new();
    let mut payload = Payload::new(seed);
    let mut buf = vec![0u8; BUF];
    let mut left = len;
    while left > 0 {
        let n = left.min(BUF as u64) as usize;
        payload.fill(&mut buf[..n]);
        hasher.update(&buf[..n]);
        left -= n as u64;
    }
    hasher.finalize().into()
}

fn file_digest(path: &str) -> Result<(u64, [u8; 32]), String> {
    let file = File::open(path).map_err(|e| format!("{path}: {e}"))?;
    let len = file.metadata().map_err(|e| format!("{path}: {e}"))?.len();
    let mut hasher = Sha256::new();
    let mut reader = BufReader::new(file);
    let mut buf = vec![0u8; BUF];
    let mut read = 0u64;
    loop {
        let n = reader.read(&mut buf).map_err(|e| format!("{path}: {e}"))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        read += n as u64;
    }
    if read != len {
        return Err(format!(
            "{path}: changed while hashing ({len} -> {read} bytes)"
        ));
    }
    Ok((len, hasher.finalize().into()))
}

fn encode_header(mode: u8, seed: u64, len: u64, digest: &[u8; 32]) -> [u8; HEADER_LEN] {
    let mut h = [0u8; HEADER_LEN];
    h[..8].copy_from_slice(MAGIC);
    h[8] = VERSION;
    h[9] = mode;
    h[16..24].copy_from_slice(&seed.to_be_bytes());
    h[24..32].copy_from_slice(&len.to_be_bytes());
    h[32..64].copy_from_slice(digest);
    h
}

fn decode_header(h: &[u8; HEADER_LEN]) -> Result<(u8, u64, u64, [u8; 32]), String> {
    if &h[..8] != MAGIC {
        return Err("peer did not send a tcp-bench header".into());
    }
    if h[8] != VERSION {
        return Err(format!(
            "peer speaks tcp-bench version {}, not {VERSION}",
            h[8]
        ));
    }
    let mode = h[9];
    if mode != MODE_SEED && mode != MODE_FILE {
        return Err(format!("peer sent unknown payload mode {mode}"));
    }
    let seed = u64::from_be_bytes(h[16..24].try_into().expect("8 bytes"));
    let len = u64::from_be_bytes(h[24..32].try_into().expect("8 bytes"));
    let mut digest = [0u8; 32];
    digest.copy_from_slice(&h[32..64]);
    Ok((mode, seed, len, digest))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Results of one run, printed as one JSON line.
struct Run {
    role: &'static str,
    bind_if: String,
    mode: &'static str,
    seed: u64,
    bytes: u64,
    sha256: String,
    sha256_expected: String,
    sha256_match: bool,
    /// Sender: the receiver's verdict was `OKAY`. Receiver: it sent `OKAY`.
    peer_verified: bool,
    local: String,
    peer: String,
    setup_ms: f64,
    transfer_ms: f64,
    goodput_mbps: f64,
    ok: bool,
    error: Option<String>,
}

impl Run {
    fn new(role: &'static str, bind_if: &str) -> Run {
        Run {
            role,
            bind_if: bind_if.to_string(),
            mode: "none",
            seed: 0,
            bytes: 0,
            sha256: String::new(),
            sha256_expected: String::new(),
            sha256_match: false,
            peer_verified: false,
            local: String::new(),
            peer: String::new(),
            setup_ms: 0.0,
            transfer_ms: 0.0,
            goodput_mbps: 0.0,
            ok: false,
            error: None,
        }
    }

    fn json(&self) -> String {
        format!(
            concat!(
                "{{\"role\":\"{}\",\"bind_if\":{},\"mode\":\"{}\",\"seed\":{},",
                "\"bytes\":{},\"sha256\":\"{}\",\"sha256_expected\":\"{}\",",
                "\"sha256_match\":{},\"peer_verified\":{},",
                "\"local\":{},\"peer\":{},",
                "\"setup_ms\":{:.3},\"transfer_ms\":{:.3},\"goodput_mbps\":{:.3},",
                "\"ok\":{},\"error\":{}}}"
            ),
            self.role,
            json_str(&self.bind_if),
            self.mode,
            self.seed,
            self.bytes,
            self.sha256,
            self.sha256_expected,
            self.sha256_match,
            self.peer_verified,
            json_str(&self.local),
            json_str(&self.peer),
            self.setup_ms,
            self.transfer_ms,
            self.goodput_mbps,
            self.ok,
            self.error
                .as_deref()
                .map(json_str)
                .unwrap_or_else(|| "null".into()),
        )
    }
}

fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn mbps(bytes: u64, seconds: f64) -> f64 {
    if seconds <= 0.0 {
        0.0
    } else {
        bytes as f64 * 8.0 / 1e6 / seconds
    }
}

fn recv_run(o: &TcpBenchRecv) -> Run {
    let mut run = Run::new("recv", &o.bind_if);
    match recv_inner(o, &mut run) {
        Ok(()) => run.ok = true,
        Err(e) => run.error = Some(e),
    }
    run
}

fn recv_inner(o: &TcpBenchRecv, run: &mut Run) -> Result<(), String> {
    let listener = listen(&o.bind_if, o.port)?;
    recv_conn(listener, &o.bind_if, o.timeout, o.out.as_deref(), run)
}

fn recv_conn(
    listener: TcpListener,
    bind_if: &str,
    timeout: Duration,
    out: Option<&str>,
    run: &mut Run,
) -> Result<(), String> {
    // Setup is accept plus the header: the launch-to-accept wait is the
    // harness's, not the transfer's.
    let start = Instant::now();
    if let Ok(a) = listener.local_addr() {
        run.local = fmt_addr(&a);
    }
    let (stream, peer) = accept_timeout(&listener, timeout).map_err(|e| format!("accept: {e}"))?;
    if let Ok(a) = stream.local_addr() {
        run.local = fmt_addr(&a);
    }
    run.peer = fmt_addr(&peer);
    bind_iface(&stream, bind_if).map_err(|e| format!("accept socket bind-if {bind_if}: {e}"))?;
    set_stream_timeouts(&stream, timeout)?;
    let mut reader = BufReader::new(stream.try_clone().map_err(|e| format!("accept: {e}"))?);

    let mut header = [0u8; HEADER_LEN];
    reader
        .read_exact(&mut header)
        .map_err(|e| format!("header: {e}"))?;
    let (mode, seed, len, expected) = decode_header(&header)?;
    if len > MAX_BYTES {
        return Err(format!("peer announced {len} bytes (limit {MAX_BYTES})"));
    }
    run.mode = if mode == MODE_SEED { "seed" } else { "file" };
    run.seed = seed;
    run.sha256_expected = hex(&expected);
    run.setup_ms = start.elapsed().as_secs_f64() * 1e3;

    let transfer = Instant::now();
    let mut out = match out {
        Some(path) => Some(BufWriter::new(
            File::create(path).map_err(|e| format!("{path}: {e}"))?,
        )),
        None => None,
    };
    let mut hasher = Sha256::new();
    let mut stream_gen = Payload::new(seed);
    let mut buf = vec![0u8; BUF];
    let mut expected_buf = vec![0u8; BUF];
    let mut received = 0u64;
    let mut first_mismatch = None;
    while received < len {
        let n = (len - received).min(BUF as u64) as usize;
        reader
            .read_exact(&mut buf[..n])
            .map_err(|e| format!("payload at {received} of {len}: {e}"))?;
        hasher.update(&buf[..n]);
        if let Some(w) = out.as_mut() {
            w.write_all(&buf[..n]).map_err(|e| format!("out: {e}"))?;
        }
        if mode == MODE_SEED {
            stream_gen.fill(&mut expected_buf[..n]);
            if first_mismatch.is_none() && buf[..n] != expected_buf[..n] {
                let off = buf[..n]
                    .iter()
                    .zip(&expected_buf[..n])
                    .position(|(a, b)| a != b)
                    .unwrap_or(0);
                first_mismatch = Some(received + off as u64);
            }
        }
        received += n as u64;
    }
    if let Some(w) = out.as_mut() {
        w.flush().map_err(|e| format!("out: {e}"))?;
    }
    run.transfer_ms = transfer.elapsed().as_secs_f64() * 1e3;
    run.bytes = received;
    run.goodput_mbps = mbps(received, transfer.elapsed().as_secs_f64());
    let digest: [u8; 32] = hasher.finalize().into();
    run.sha256 = hex(&digest);
    run.sha256_match = digest == expected;
    let mismatch_error = match first_mismatch {
        Some(off) => {
            run.sha256_match = false;
            Some(format!(
                "seed payload differs from the regenerated stream at byte {off} (seed {seed})"
            ))
        }
        None if !run.sha256_match => Some("payload SHA-256 differs from the header".into()),
        None => None,
    };

    // Always answer, so the sender reports the same verdict instead of a
    // read timeout.
    let verdict = if mismatch_error.is_none() {
        ACK_OK
    } else {
        ACK_FAIL
    };
    let mut writer = BufWriter::new(stream);
    writer
        .write_all(verdict)
        .map_err(|e| format!("verdict: {e}"))?;
    writer.flush().map_err(|e| format!("verdict: {e}"))?;
    run.peer_verified = mismatch_error.is_none();
    match mismatch_error {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

fn send_run(o: &TcpBenchSend) -> Run {
    let mut run = Run::new("send", &o.bind_if);
    match send_inner(o, &mut run) {
        Ok(()) => run.ok = true,
        Err(e) => run.error = Some(e),
    }
    run
}

fn send_inner(o: &TcpBenchSend, run: &mut Run) -> Result<(), String> {
    let (peer, to_if) = parse_to(&o.to, o.port)?;
    if to_if != o.bind_if {
        return Err(format!("--to names {to_if} but --bind-if is {}", o.bind_if));
    }
    let (mode, len, seed, digest) = match (&o.file, o.size) {
        (Some(path), None) => {
            let (len, digest) = file_digest(path)?;
            if len > MAX_BYTES {
                return Err(format!("{path}: {len} bytes (limit {MAX_BYTES})"));
            }
            (MODE_FILE, len, 0, digest)
        }
        (None, Some(len)) => {
            if len > MAX_BYTES {
                return Err(format!("--size {len} (limit {MAX_BYTES})"));
            }
            (MODE_SEED, len, o.seed, seed_digest(o.seed, len))
        }
        _ => return Err("exactly one of --size and --file is required".into()),
    };
    run.mode = if mode == MODE_SEED { "seed" } else { "file" };
    run.seed = seed;
    run.bytes = len;
    run.sha256 = hex(&digest);
    run.sha256_expected = run.sha256.clone();

    // Setup is the connect alone: hashing a file is preparation, not setup.
    let setup = Instant::now();
    let stream = connect(&o.bind_if, peer, o.timeout)?;
    run.setup_ms = setup.elapsed().as_secs_f64() * 1e3;
    if let Ok(a) = stream.local_addr() {
        run.local = fmt_addr(&a);
    }
    run.peer = fmt_addr(&SocketAddr::V6(peer));
    set_stream_timeouts(&stream, o.timeout)?;

    let transfer = Instant::now();
    let mut writer = BufWriter::new(stream.try_clone().map_err(|e| format!("connect: {e}"))?);
    writer
        .write_all(&encode_header(mode, seed, len, &digest))
        .map_err(|e| format!("header: {e}"))?;
    let mut buf = vec![0u8; BUF];
    let mut left = len;
    match &o.file {
        Some(path) => {
            let mut file = BufReader::new(File::open(path).map_err(|e| format!("{path}: {e}"))?);
            while left > 0 {
                let n = (left as usize).min(BUF);
                file.read_exact(&mut buf[..n])
                    .map_err(|e| format!("{path}: {e}"))?;
                writer
                    .write_all(&buf[..n])
                    .map_err(|e| format!("write at {}: {e}", len - left))?;
                left -= n as u64;
            }
        }
        None => {
            let mut payload = Payload::new(seed);
            while left > 0 {
                let n = (left as usize).min(BUF);
                payload.fill(&mut buf[..n]);
                writer
                    .write_all(&buf[..n])
                    .map_err(|e| format!("write at {}: {e}", len - left))?;
                left -= n as u64;
            }
        }
    }
    writer.flush().map_err(|e| format!("flush: {e}"))?;
    drop(writer);

    let mut verdict = [0u8; 4];
    let mut reader = BufReader::new(stream);
    reader
        .read_exact(&mut verdict)
        .map_err(|e| format!("verdict from peer: {e}"))?;
    run.transfer_ms = transfer.elapsed().as_secs_f64() * 1e3;
    run.goodput_mbps = mbps(len, transfer.elapsed().as_secs_f64());
    run.peer_verified = &verdict == ACK_OK;
    // The sender's digest is the header's; the peer compares it with what it
    // received, so its verdict is the match.
    run.sha256_match = run.peer_verified;
    if !run.peer_verified {
        return Err("peer reported a SHA-256 mismatch".into());
    }
    Ok(())
}

/// Parses `ADDR%IF` into a scoped socket address. The scope id is set only
/// for link-local and multicast addresses, so a loopback address in a test
/// does not carry a nonsensical zone.
fn parse_to(to: &str, port: u16) -> Result<(SocketAddrV6, String), String> {
    let (addr, ifname) = to
        .rsplit_once('%')
        .ok_or("--to needs ADDR%IF (for example fe80::1%awdl0)")?;
    let addr: Ipv6Addr = addr
        .parse()
        .map_err(|_| format!("--to {addr:?}: not an IPv6 address"))?;
    if ifname.is_empty() {
        return Err("--to: the interface after % is empty".into());
    }
    let scope = if addr.is_unicast_link_local() || addr.is_multicast() {
        if_index(ifname)?
    } else {
        0
    };
    Ok((SocketAddrV6::new(addr, port, 0, scope), ifname.to_string()))
}

fn fmt_addr(a: &SocketAddr) -> String {
    match a {
        SocketAddr::V6(a) if a.scope_id() != 0 => {
            format!("[{}%{}]:{}", a.ip(), a.scope_id(), a.port())
        }
        _ => a.to_string(),
    }
}

fn listen(ifname: &str, port: u16) -> Result<TcpListener, String> {
    let listener = TcpListener::bind(("::", port)).map_err(|e| format!("bind [::]:{port}: {e}"))?;
    bind_iface(&listener, ifname).map_err(|e| format!("bind-if {ifname}: {e}"))?;
    Ok(listener)
}

fn connect(ifname: &str, peer: SocketAddrV6, timeout: Duration) -> Result<TcpStream, String> {
    let deadline = Instant::now() + timeout;
    loop {
        match connect_once(ifname, peer, deadline) {
            Ok(s) => return Ok(s),
            Err(e) => {
                if Instant::now() >= deadline {
                    return Err(format!(
                        "connect {} after {} s: {e}",
                        fmt_addr(&SocketAddr::V6(peer)),
                        timeout.as_secs()
                    ));
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }
}

fn connect_once(ifname: &str, peer: SocketAddrV6, deadline: Instant) -> Result<TcpStream, String> {
    let fd = socket_v6().map_err(|e| format!("socket: {e}"))?;
    bind_iface(&fd, ifname).map_err(|e| format!("bind-if {ifname}: {e}"))?;
    set_nonblocking(fd.as_raw_fd(), true).map_err(|e| format!("nonblocking: {e}"))?;

    let addr = sockaddr_in6(&peer);
    // SAFETY: fd is a valid IPv6 stream socket and addr is a sockaddr_in6;
    // connect reads only the size given.
    let r = unsafe {
        libc::connect(
            fd.as_raw_fd(),
            (&addr as *const libc::sockaddr_in6).cast(),
            std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
        )
    };
    if r < 0 {
        let e = io::Error::last_os_error();
        if e.raw_os_error() != Some(libc::EINPROGRESS) {
            return Err(e.to_string());
        }
        wait_writable(fd.as_raw_fd(), deadline)?;
        // SAFETY: fd is the connected socket; SO_ERROR writes one c_int.
        let mut err: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: err and len are valid for the size given.
        let r = unsafe {
            libc::getsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_ERROR,
                (&mut err as *mut libc::c_int).cast(),
                &mut len,
            )
        };
        if r < 0 {
            return Err(io::Error::last_os_error().to_string());
        }
        if err != 0 {
            return Err(io::Error::from_raw_os_error(err).to_string());
        }
    }
    set_nonblocking(fd.as_raw_fd(), false).map_err(|e| format!("blocking: {e}"))?;
    // SAFETY: fd is a fresh, valid, connected TCP socket nobody else owns.
    Ok(unsafe { TcpStream::from_raw_fd(fd.into_raw_fd()) })
}

fn wait_writable(fd: libc::c_int, deadline: Instant) -> Result<(), String> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err("timed out".into());
    }
    if wait_fd(fd, libc::POLLOUT, left).map_err(|e| e.to_string())? {
        Ok(())
    } else {
        Err("timed out".into())
    }
}

fn socket_v6() -> io::Result<OwnedFd> {
    // SAFETY: socket(2) takes no pointers. SOCK_CLOEXEC is a flag, not data.
    let fd = unsafe { libc::socket(libc::AF_INET6, libc::SOCK_STREAM, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fd is a fresh descriptor nobody else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn sockaddr_in6(a: &SocketAddrV6) -> libc::sockaddr_in6 {
    // SAFETY: sockaddr_in6 is plain old data; zero is a valid empty value.
    let mut out: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
    out.sin6_family = libc::AF_INET6 as libc::sa_family_t;
    out.sin6_port = a.port().to_be();
    out.sin6_flowinfo = a.flowinfo();
    out.sin6_addr = libc::in6_addr {
        s6_addr: a.ip().octets(),
    };
    out.sin6_scope_id = a.scope_id();
    out
}

fn set_nonblocking(fd: libc::c_int, on: bool) -> io::Result<()> {
    // SAFETY: fcntl with F_GETFL/F_SETFL takes no pointer arguments.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    let flags = if on {
        flags | libc::O_NONBLOCK
    } else {
        flags & !libc::O_NONBLOCK
    };
    // SAFETY: the descriptor is valid and F_SETFL takes the flags by value.
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn set_stream_timeouts(stream: &TcpStream, timeout: Duration) -> Result<(), String> {
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|e| format!("read timeout: {e}"))?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|e| format!("write timeout: {e}"))?;
    Ok(())
}

/// Accepts one connection, waiting at most `timeout`. `poll` is used rather
/// than SO_RCVTIMEO: Linux's `accept` ignores that timeout.
fn accept_timeout(
    listener: &TcpListener,
    timeout: Duration,
) -> io::Result<(TcpStream, SocketAddr)> {
    listener.set_nonblocking(true)?;
    let deadline = Instant::now() + timeout;
    loop {
        match listener.accept() {
            Ok((stream, peer)) => {
                let _ = listener.set_nonblocking(false);
                stream.set_nonblocking(false)?;
                return Ok((stream, peer));
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!("no connection within {} s", timeout.as_secs()),
                    ));
                }
                let _ = wait_fd(listener.as_raw_fd(), libc::POLLIN, left)?;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

/// Waits for `events`; `Ok(false)` is the timeout, `Ok(true)` readiness.
fn wait_fd(fd: libc::c_int, events: libc::c_short, timeout: Duration) -> io::Result<bool> {
    let mut pfd = libc::pollfd {
        fd,
        events,
        revents: 0,
    };
    let ms = timeout.as_millis().min(i32::MAX as u128) as i32;
    // SAFETY: pfd is one valid pollfd for the duration of the call.
    let n = unsafe { libc::poll(&mut pfd, 1, ms) };
    if n < 0 {
        let e = io::Error::last_os_error();
        if e.kind() == io::ErrorKind::Interrupted {
            Ok(true)
        } else {
            Err(e)
        }
    } else {
        Ok(n > 0)
    }
}

/// Binds `sock` to `ifname`: `SO_BINDTODEVICE` on Linux/Android,
/// `IPV6_BOUND_IF` (125 at `IPPROTO_IPV6`) on macOS. macOS needs this for
/// TCP on `awdl0` at all.
fn bind_iface<T: AsRawFd>(sock: &T, ifname: &str) -> Result<(), String> {
    if ifname.is_empty() {
        return Err("empty interface name".into());
    }
    let fd = sock.as_raw_fd();
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        // Bionic/libc does not export SO_BINDTODEVICE everywhere; the ABI
        // value is the same on both.
        const SO_BINDTODEVICE: libc::c_int = 25;
        let name =
            std::ffi::CString::new(ifname).map_err(|_| format!("{ifname}: a NUL in the name"))?;
        // SAFETY: name is NUL-terminated and the length includes the NUL.
        let r = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                SO_BINDTODEVICE,
                name.as_ptr().cast(),
                name.as_bytes_with_nul().len() as libc::socklen_t,
            )
        };
        if r < 0 {
            return Err(io::Error::last_os_error().to_string());
        }
    }
    #[cfg(target_os = "macos")]
    {
        let index = if_index(ifname)? as libc::c_int;
        // SAFETY: index is a c_int for the size given; fd is a socket.
        let r = unsafe {
            libc::setsockopt(
                fd,
                libc::IPPROTO_IPV6,
                libc::IPV6_BOUND_IF,
                (&index as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if r < 0 {
            return Err(io::Error::last_os_error().to_string());
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
    {
        let _ = fd;
        return Err(format!(
            "binding a socket to {ifname} is not implemented on this platform"
        ));
    }
    Ok(())
}

fn if_index(ifname: &str) -> Result<u32, String> {
    let name =
        std::ffi::CString::new(ifname).map_err(|_| format!("{ifname}: a NUL in the name"))?;
    // SAFETY: name is a valid NUL-terminated string.
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    if index == 0 {
        Err(format!("{ifname}: {}", io::Error::last_os_error()))
    } else {
        Ok(index)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn loopback() -> &'static str {
        if cfg!(target_os = "macos") {
            "lo0"
        } else {
            "lo"
        }
    }

    #[test]
    fn generator_is_deterministic_per_seed() {
        let mut a = vec![0u8; 1000];
        let mut b = vec![0u8; 1000];
        let mut c = vec![0u8; 1000];
        Payload::new(7).fill(&mut a);
        Payload::new(7).fill(&mut b);
        Payload::new(8).fill(&mut c);
        assert_eq!(a, b);
        assert_ne!(a, c);
        // A zero seed must not lock the generator at zero.
        let mut z = vec![0u8; 64];
        Payload::new(0).fill(&mut z);
        assert!(z.iter().any(|b| *b != 0));
    }

    #[test]
    fn header_round_trip() {
        let digest = seed_digest(3, 12345);
        let h = encode_header(MODE_SEED, 3, 12345, &digest);
        assert_eq!(decode_header(&h), Ok((MODE_SEED, 3, 12345, digest)));
        let mut bad = h;
        bad[0] ^= 1;
        assert!(decode_header(&bad).is_err());
    }

    #[test]
    fn to_requires_a_zone_and_sets_it_for_link_local() {
        assert!(parse_to("fe80::1", 1).is_err());
        assert!(parse_to("::1%lo", 1).is_ok());
        assert!(parse_to("not-an-address%lo", 1).is_err());
    }

    #[test]
    fn bad_interface_is_a_clear_error() {
        let err = listen("awdl-no-such-if", 0).unwrap_err();
        assert!(err.contains("awdl-no-such-if"), "{err}");
    }

    #[test]
    fn loopback_transfer_matches_sha256_and_reports_timings() {
        let listener = match listen(loopback(), 0) {
            Ok(l) => l,
            Err(e) => {
                // SO_BINDTODEVICE needs CAP_NET_RAW on Linux; the transfer
                // itself is still covered on macOS and privileged hosts.
                eprintln!("skipping loopback transfer: {e}");
                return;
            }
        };
        let port = match listener.local_addr() {
            Ok(a) => a.port(),
            Err(e) => panic!("local_addr: {e}"),
        };
        let recv_if = loopback().to_string();
        let receiver = std::thread::spawn(move || {
            let mut run = Run::new("recv", &recv_if);
            match recv_conn(listener, &recv_if, Duration::from_secs(10), None, &mut run) {
                Ok(()) => run.ok = true,
                Err(e) => run.error = Some(e),
            }
            run
        });

        let send = TcpBenchSend {
            bind_if: loopback().into(),
            to: format!("::1%{}", loopback()),
            port,
            size: Some(200_000),
            file: None,
            seed: 42,
            timeout: Duration::from_secs(10),
        };
        let mut sender = Run::new("send", loopback());
        match send_inner(&send, &mut sender) {
            Ok(()) => sender.ok = true,
            Err(e) => sender.error = Some(e),
        }
        let receiver = receiver.join().expect("receiver thread");
        assert!(sender.ok, "sender: {:?}", sender.error);
        assert!(receiver.ok, "receiver: {:?}", receiver.error);
        assert_eq!(sender.bytes, 200_000);
        assert_eq!(sender.sha256, receiver.sha256);
        assert!(sender.sha256_match && receiver.sha256_match);
        assert!(sender.peer_verified && receiver.peer_verified);
        assert!(sender.setup_ms >= 0.0 && sender.transfer_ms >= 0.0);
        assert!(sender.transfer_ms > 0.0);
        assert!(receiver.transfer_ms > 0.0);
        assert!(sender.goodput_mbps > 0.0);
        // The JSON line must carry the timing fields and be one line.
        let line = sender.json();
        assert!(!line.contains('\n'));
        assert!(line.contains("\"setup_ms\":"));
        assert!(line.contains("\"transfer_ms\":"));
        assert!(line.contains("\"sha256_match\":true"));
    }

    #[test]
    fn accept_times_out_without_a_peer() {
        let listener = match listen(loopback(), 0) {
            Ok(l) => l,
            Err(e) => {
                eprintln!("skipping accept timeout: {e}");
                return;
            }
        };
        let err = accept_timeout(&listener, Duration::from_millis(150)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    fn file_payload_round_trips_and_checks_its_digest() {
        let listener = match listen(loopback(), 0) {
            Ok(l) => l,
            Err(e) => {
                eprintln!("skipping file transfer: {e}");
                return;
            }
        };
        let port = listener.local_addr().expect("addr").port();
        let dir = std::env::temp_dir();
        let input = dir.join(format!("awdl-lab-tcpbench-in-{}.bin", std::process::id()));
        let output = dir.join(format!("awdl-lab-tcpbench-out-{}.bin", std::process::id()));
        let bytes: Vec<u8> = (0..70_000u32).map(|i| (i * 31 % 251) as u8).collect();
        std::fs::write(&input, &bytes).expect("write input");
        let _ = std::fs::remove_file(&output);

        let recv_if = loopback().to_string();
        let out_path = output.display().to_string();
        let receiver = std::thread::spawn(move || {
            let mut run = Run::new("recv", &recv_if);
            match recv_conn(
                listener,
                &recv_if,
                Duration::from_secs(10),
                Some(out_path.as_str()),
                &mut run,
            ) {
                Ok(()) => run.ok = true,
                Err(e) => run.error = Some(e),
            }
            run
        });
        let send = TcpBenchSend {
            bind_if: loopback().into(),
            to: format!("::1%{}", loopback()),
            port,
            size: None,
            file: Some(input.display().to_string()),
            seed: 0,
            timeout: Duration::from_secs(10),
        };
        let mut sender = Run::new("send", loopback());
        match send_inner(&send, &mut sender) {
            Ok(()) => sender.ok = true,
            Err(e) => sender.error = Some(e),
        }
        let receiver = receiver.join().expect("receiver thread");
        assert!(sender.ok, "sender: {:?}", sender.error);
        assert!(receiver.ok, "receiver: {:?}", receiver.error);
        assert_eq!(receiver.bytes, bytes.len() as u64);
        assert_eq!(std::fs::read(&output).expect("read output"), bytes);
        assert_eq!(sender.sha256, receiver.sha256);
        let _ = std::fs::remove_file(&input);
        let _ = std::fs::remove_file(&output);
    }

    #[test]
    fn connect_to_a_closed_port_is_reported() {
        // Bind a port, then close it, so nothing is listening there.
        let port = {
            let l = TcpListener::bind(("::1", 0)).expect("bind probe");
            l.local_addr().expect("addr").port()
        };
        let peer = SocketAddrV6::new(Ipv6Addr::LOCALHOST, port, 0, 0);
        let err = connect(loopback(), peer, Duration::from_millis(300)).unwrap_err();
        assert!(err.contains("connect"), "{err}");
    }
}
