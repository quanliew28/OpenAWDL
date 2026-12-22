//! The browse loop: queries, interface filtering, and the record stream.

use crate::resolver::Receiver;

/// What one browse saw.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Summary {
    /// Queries sent.
    pub queries: u32,
    /// Responses received.
    pub responses: u32,
    /// Record lines reported.
    pub records: u32,
    /// Packets that did not parse.
    pub malformed: u32,
    /// Stopped by the caller's cancellation flag.
    pub cancelled: bool,
}

/// One thing a browse reports, in arrival order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// A record this crate can print.
    Record {
        /// The formatted line.
        line: String,
    },
    /// A receiver that just became complete, or whose port, address or
    /// flags changed.
    Receiver(Receiver),
    /// A packet that did not parse.
    Malformed {
        /// The formatted line.
        line: String,
    },
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod imp {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    use simple_dns::PacketFlag;

    use super::{Event, Summary};
    use crate::resolver::Resolver;
    use crate::socket::MdnsSocket;
    use crate::{BURST, QUERY_INTERVAL, parse, query, record_line, same_link};

    /// Browses `service` on `ifname` for up to `seconds`, calling `on_event`
    /// for each record, receiver and malformed packet. Returning `false`
    /// from `on_event` stops the browse; setting `cancel` also stops it
    /// (checked at least every 250 ms). Both are ordinary early stops, not
    /// errors.
    pub fn browse<F>(
        ifname: &str,
        service: &str,
        seconds: u64,
        cancel: &AtomicBool,
        mut on_event: F,
    ) -> Result<Summary, String>
    where
        F: FnMut(Event) -> bool,
    {
        let mut socket = MdnsSocket::open(ifname)?;
        let mut resolver = Resolver::new(service);
        let start = Instant::now();
        let deadline = start + Duration::from_secs(seconds);
        let mut next_query = start;
        let mut summary = Summary::default();
        while Instant::now() < deadline {
            if cancel.load(Ordering::Relaxed) {
                summary.cancelled = true;
                break;
            }
            let now = Instant::now();
            if now >= next_query {
                match query(&resolver.questions()) {
                    Ok(bytes) => match socket.send(&bytes) {
                        Ok(()) => summary.queries += 1,
                        Err(e) => eprintln!("mdns: query: {e}"),
                    },
                    Err(e) => eprintln!("mdns: query: {e}"),
                }
                next_query = now + QUERY_INTERVAL;
            }
            let wake = next_query.min(deadline);
            // Waking up to poll the cancellation flag keeps Ctrl-C prompt
            // even when the link is quiet; a 250 ms tick is negligible.
            let wait = wake
                .saturating_duration_since(Instant::now())
                .min(Duration::from_millis(250));
            if socket.wait(wait).map_err(|e| format!("poll: {e}"))? {
                for _ in 0..BURST {
                    let Some((bytes, from)) = socket.recv().map_err(|e| format!("recv: {e}"))?
                    else {
                        break;
                    };
                    if !same_link(from.scope_id(), socket.ifindex()) {
                        continue;
                    }
                    let elapsed = start.elapsed().as_micros() as u64;
                    match parse(&bytes) {
                        Ok(packet) => {
                            if !packet.has_flags(PacketFlag::RESPONSE) {
                                continue;
                            }
                            summary.responses += 1;
                            for record in packet.answers.iter().chain(&packet.additional_records) {
                                if let Some(line) =
                                    record_line(elapsed, socket.ifindex(), &from, record)
                                {
                                    summary.records += 1;
                                    if !on_event(Event::Record { line }) {
                                        return Ok(summary);
                                    }
                                }
                            }
                            for receiver in
                                resolver.receive(&packet, from.scope_id(), socket.ifindex())
                            {
                                if !on_event(Event::Receiver(receiver)) {
                                    return Ok(summary);
                                }
                            }
                        }
                        Err(e) => {
                            summary.malformed += 1;
                            let line = format!(
                                "+{:.3}s bad packet from [{}%{}]:{}: {e}",
                                elapsed as f64 / 1e6,
                                from.ip(),
                                from.scope_id(),
                                from.port()
                            );
                            if !on_event(Event::Malformed { line }) {
                                return Ok(summary);
                            }
                        }
                    }
                }
            }
        }
        Ok(summary)
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub use imp::browse;

/// Browsing needs the interface-bound socket, which exists only on
/// Linux/Android.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub fn browse<F>(
    _ifname: &str,
    _service: &str,
    _seconds: u64,
    _cancel: &std::sync::atomic::AtomicBool,
    _on_event: F,
) -> Result<Summary, String>
where
    F: FnMut(Event) -> bool,
{
    Err("mDNS browsing needs Linux or Android".into())
}
