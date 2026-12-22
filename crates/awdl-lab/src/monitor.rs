//! An owly-awdl node on a monitor interface: receive every frame on the
//! channel through AF_PACKET (radiotap) and send the node's action frames
//! back through the same socket.
//!
//! Sending needs the kernel patch `kernel/poco-f3/0002` (monitor-mode
//! action-frame TX through a helper STA vdev); without it the kernel drops
//! what is written. A successful `send()` only means the driver queued the
//! frame: whether it went out is for a peer (the Mac's log) to tell.
//!
//! The event loop itself lives in [`crate::session`], which runs on any
//! host; this file is the AF_PACKET transport and the kernel's MAC rules.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::time::{Duration, Instant};

use owly_awdl::MacAddr;

use crate::session::{self, Air, Host, RADIOTAP_EMPTY, Ready};

/// The helper vdev's MAC, as the kernel patch derives it from the monitor
/// interface's MAC: locally administered, last bit flipped.
pub fn helper_mac(monitor: [u8; 6]) -> [u8; 6] {
    let mut m = monitor;
    m[0] |= 0x02;
    m[5] ^= 0x01;
    m
}

/// The kernel patch's experiment knob: the node uses the monitor MAC itself.
const NODE_IS_MONITOR_PARAM: &str = "/sys/module/wlan/parameters/awdl_node_mac_is_monitor";

/// The node's address, as the kernel will accept it in `addr2`.
fn node_mac(monitor: [u8; 6]) -> [u8; 6] {
    match std::fs::read_to_string(NODE_IS_MONITOR_PARAM) {
        Ok(v) if v.trim() == "1" => {
            println!("node address: the monitor MAC ({NODE_IS_MONITOR_PARAM} = 1)");
            monitor
        }
        _ => helper_mac(monitor),
    }
}

/// A raw AF_PACKET socket bound to one interface.
struct PacketSocket(OwnedFd);

impl PacketSocket {
    fn bind(ifindex: u32) -> io::Result<PacketSocket> {
        let proto = (libc::ETH_P_ALL as u16).to_be();
        // SAFETY: plain socket(2) call; the returned descriptor is owned
        // by the OwnedFd below and closed on drop.
        let fd = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_RAW, proto.into()) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: fd is a fresh, valid descriptor nobody else owns.
        let sock = PacketSocket(unsafe { OwnedFd::from_raw_fd(fd) });
        // SAFETY: sockaddr_ll is plain old data; all-zero is a valid value.
        let mut addr: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
        addr.sll_family = libc::AF_PACKET as u16;
        addr.sll_protocol = proto;
        addr.sll_ifindex = ifindex as i32;
        // SAFETY: addr is a valid sockaddr_ll and the length matches it.
        let r = unsafe {
            libc::bind(
                sock.0.as_raw_fd(),
                (&addr as *const libc::sockaddr_ll).cast(),
                std::mem::size_of::<libc::sockaddr_ll>() as u32,
            )
        };
        if r < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(sock)
    }
}

impl Air for PacketSocket {
    /// Waits up to `timeout` for the radio, the host link or the host's
    /// control channel; `Ok(0)` when none is ready. `MSG_TRUNC` makes the
    /// kernel return the datagram's real length, so a frame longer than the
    /// buffer is reported rather than silently cut in half.
    fn wait(
        &mut self,
        host_fd: Option<RawFd>,
        control_fd: Option<RawFd>,
        timeout: Duration,
    ) -> io::Result<Ready> {
        let mut fds = [
            libc::pollfd {
                fd: self.0.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: host_fd.unwrap_or(-1),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: control_fd.unwrap_or(-1),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let ms = timeout.as_millis().min(i32::MAX as u128) as i32;
        // SAFETY: fds holds three valid pollfds for the duration of the call;
        // -1 is ignored by poll(2).
        let n = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as _, ms) };
        if n < 0 {
            let e = io::Error::last_os_error();
            // A signal is not a receive: tell the loop there is no frame so
            // it can check its timers, as Owly's driver does after an error.
            return if e.kind() == io::ErrorKind::Interrupted {
                Ok(Ready::default())
            } else {
                Err(e)
            };
        }
        if n == 0 {
            return Ok(Ready::default());
        }
        let seen = libc::POLLIN | libc::POLLERR | libc::POLLHUP | libc::POLLNVAL;
        Ok(Ready {
            air: fds[0].revents & seen != 0,
            host: fds[1].revents & seen != 0 || fds[2].revents & seen != 0,
            host_hungup: host_fd.is_some()
                && fds[1].revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0,
        })
    }

    /// Reads one datagram without blocking; `Ok(0)` when none is ready.
    fn recv(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        // SAFETY: buf is valid for writes of buf.len() bytes.
        let r = unsafe {
            libc::recv(
                self.0.as_raw_fd(),
                buf.as_mut_ptr().cast(),
                buf.len(),
                libc::MSG_DONTWAIT | libc::MSG_TRUNC,
            )
        };
        if r < 0 {
            let e = io::Error::last_os_error();
            return if e.kind() == io::ErrorKind::WouldBlock {
                Ok(0)
            } else {
                Err(e)
            };
        }
        Ok(r as usize)
    }

    /// Writes radiotap and the frame in one `sendmsg`, without building a
    /// per-frame `Vec` for the header and the frame.
    fn send(&mut self, frame: &[u8]) -> io::Result<()> {
        let iov = [
            libc::iovec {
                iov_base: RADIOTAP_EMPTY.as_ptr().cast_mut().cast(),
                iov_len: RADIOTAP_EMPTY.len(),
            },
            libc::iovec {
                iov_base: frame.as_ptr().cast_mut().cast(),
                iov_len: frame.len(),
            },
        ];
        // SAFETY: msghdr is plain old data; zero is a valid empty value and
        // the iovec array outlives the call.
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = iov.as_ptr().cast_mut();
        msg.msg_iovlen = iov.len();
        // SAFETY: msg names the two valid buffers above for the call.
        let r = unsafe { libc::sendmsg(self.0.as_raw_fd(), &msg, 0) };
        if r < 0 {
            return Err(io::Error::last_os_error());
        }
        let want = RADIOTAP_EMPTY.len() + frame.len();
        if r as usize != want {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                format!("sendmsg wrote {r} of {want} bytes"),
            ));
        }
        Ok(())
    }
}

/// What a monitor session does.
pub struct MonOpts {
    pub ifindex: u32,
    pub monitor_mac: [u8; 6],
    pub freq: u32,
    pub duration: Duration,
    /// Run an owly-awdl node that transmits, with this host name.
    pub tx_name: Option<String>,
    /// Also send the node's data frames (needs the kernel patch's data
    /// path); without it they are counted and dropped.
    pub data: bool,
    /// Create `awdl0` and carry the node's IPv6 packets over it.
    pub netif: bool,
    /// The TAP's name.
    pub netif_name: String,
    /// The private state directory for the session lock and journal; the
    /// platform default when unset.
    pub state_dir: Option<std::path::PathBuf>,
    /// Experiment: a timer's actions go out after the next wait.
    pub defer_timer_tx: bool,
    /// Data frames per 16 TU availability window; `None` disables pacing.
    pub pace_budget: Option<u32>,
    /// Write the opt-in ICMPv6 stage trace here; `None` leaves it off.
    pub trace_icmp: Option<String>,
    /// Send a small unicast echo to the first valid peer every N ms.
    pub keepalive_ms: Option<u32>,
    /// Estimated airtime per 16 TU window instead of a frame budget.
    pub pace_airtime_us: Option<u32>,
    /// Stop reading the TAP above the pacer's high watermark.
    pub pace_backpressure: bool,
    /// Round-robin across peers rather than queue-order service.
    pub pace_fair: bool,
    /// The old open-loop pacer control.
    pub pace_legacy: bool,
    /// Adapt the budget from the sysfs `tx_errors` delta.
    pub pace_aimd: bool,
    /// Experiment: advertise only the sync master's slots.
    pub presence_share: bool,
    /// `/sys/class/net/<monitor>/statistics/tx_errors`, for AIMD.
    pub tx_errors_path: Option<std::path::PathBuf>,
}

/// Set by [`install_stop_handlers`]'s signal handler; read by the session
/// loop. The handler does nothing else, which keeps it async-signal-safe.
static STOP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

extern "C" fn request_stop(_: libc::c_int) {
    STOP.store(true, std::sync::atomic::Ordering::Relaxed);
}

/// Turns SIGINT/SIGTERM into an orderly stop: the session loop sees `STOP`
/// and leaves so the summary prints and the TAP (rules, route, address,
/// link) is cleaned up. `SA_RESTART` means a blocked `poll` simply resumes
/// and the loop notices the flag at its next iteration.
fn install_stop_handlers() -> io::Result<()> {
    STOP.store(false, std::sync::atomic::Ordering::Relaxed);
    for sig in [libc::SIGINT, libc::SIGTERM] {
        // SAFETY: sigaction is plain old data; zero is a valid start.
        let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
        action.sa_sigaction = request_stop as *const () as usize;
        action.sa_flags = libc::SA_RESTART;
        // SAFETY: `action.sa_mask` is a valid sigset_t to fill.
        unsafe {
            libc::sigemptyset(&mut action.sa_mask);
        }
        // SAFETY: `action` is a valid sigaction for this signal and lives for
        // the call; no old action is wanted.
        if unsafe { libc::sigaction(sig, &action, std::ptr::null_mut()) } < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Runs a session and prints a summary. On a `--netif` session SIGINT and
/// SIGTERM stop it in order (the TAP's rules and routes are removed).
pub fn session(o: MonOpts) -> Result<(), String> {
    let stop = if o.netif {
        // Only a session that owns kernel state needs the orderly-stop path;
        // everything else keeps the process's default signal behaviour.
        install_stop_handlers().map_err(|e| format!("signal handlers: {e}"))?;
        Some(&STOP)
    } else {
        None
    };
    run(o, stop, |line| println!("{line}"))
}

/// Runs a session that stops when `stop` is set, reporting its log through
/// `log`. The Android backend uses this so it owns shutdown (stdin EOF,
/// SIGTERM) instead of a process-wide handler.
pub fn session_with_stop(
    o: MonOpts,
    stop: &std::sync::atomic::AtomicBool,
    log: impl FnMut(&str),
) -> Result<(), String> {
    run(o, Some(stop), log)
}

fn run(
    o: MonOpts,
    stop: Option<&std::sync::atomic::AtomicBool>,
    mut log: impl FnMut(&str),
) -> Result<(), String> {
    let mut sock = PacketSocket::bind(o.ifindex).map_err(|e| format!("AF_PACKET: {e}"))?;
    let own = node_mac(o.monitor_mac);
    let mut tap = if o.netif {
        let state_dir = o
            .state_dir
            .clone()
            .unwrap_or_else(crate::netif::default_state_dir);
        let tap = crate::netif::Tap::open(
            &o.netif_name,
            MacAddr(own),
            crate::netif::TAP_MTU,
            &state_dir,
        )
        .map_err(|e| format!("netif {}: {e}", o.netif_name))?;
        log(&format!(
            "netif: {} up index {} mtu {} table {}",
            o.netif_name,
            tap.index(),
            crate::netif::TAP_MTU,
            crate::netif::TABLE
        ));
        Some(tap)
    } else {
        None
    };
    let mut trace = match o.trace_icmp.as_deref() {
        Some(path) => {
            Some(crate::trace::Trace::open(path).map_err(|e| format!("trace {path}: {e}"))?)
        }
        None => None,
    };
    if let Some(path) = o.trace_icmp.as_deref() {
        println!("trace: ICMPv6 stages to {path}");
    }
    if let Some(ms) = o.keepalive_ms {
        println!(
            "keepalive: a unicast echo to the first valid peer every {ms} ms (through the data path)"
        );
    }
    let start = Instant::now();
    let opts = session::Opts {
        own,
        freq: o.freq,
        duration_us: o.duration.as_micros().min(u64::MAX as u128) as u64,
        tx_name: o.tx_name.as_deref(),
        data: o.data,
        defer_timer_tx: o.defer_timer_tx,
        pace: o.pace_budget,
        pace_airtime_us: o.pace_airtime_us,
        pace_backpressure: o.pace_backpressure,
        pace_fair: o.pace_fair,
        pace_legacy: o.pace_legacy,
        pace_aimd: o.pace_aimd,
        presence_share: o.presence_share,
        keepalive_ms: o.keepalive_ms,
        tx_errors_path: o.tx_errors_path,
        stop,
    };
    let host: Option<&mut dyn Host> = tap.as_mut().map(|t| t as &mut dyn Host);
    let outcome = session::run_traced(
        &mut sock,
        host,
        &opts,
        trace.as_mut(),
        || start.elapsed().as_micros() as u64,
        &mut log,
    );
    // Always close explicitly: on a session error too, and with the kernel's
    // answers, so cleanup failures can reach the exit status (finding 5).
    let cleanup = tap.take().map(|t| t.close());
    if let Some(c) = cleanup {
        log(&format!(
            "netif cleanup: removed {}, failed {}, lost {}, foreign rules left {}, \
             journal missing {}, mismatched {}",
            c.removed, c.failed, c.lost, c.foreign, c.missing, c.mismatched
        ));
    }
    let report = outcome?;
    if let Some(c) = cleanup
        && !c.ok()
    {
        return Err(format!(
            "netif cleanup: {} delete(s) failed, {} request(s) unanswered; \
             rules may remain (run `awdl-lab netif-cleanup`)",
            c.failed, c.lost
        ));
    }
    // A TX path that systematically fails is not a successful session, even
    // though the receive side kept working: exit nonzero and say so.
    match report.tx_failure() {
        Some(why) => Err(why),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helper_mac_matches_the_kernel_rule() {
        assert_eq!(
            helper_mac([0x10, 0x22, 0x33, 0x44, 0x55, 0x34]),
            [0x12, 0x22, 0x33, 0x44, 0x55, 0x35]
        );
        assert_eq!(helper_mac([0x02, 0, 0, 0, 0, 0x35])[5], 0x34);
    }
}
