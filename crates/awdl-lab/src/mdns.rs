//! mDNS/DNS-SD over `awdl0`: a benign test advertiser.
//!
//! The codec, the interface-bound socket and the browser live in
//! [`awdl_mdns`]; this module keeps the records this lab advertises (the
//! generic `_openawdl-test._tcp` shape and Owly's `_airdrop._tcp` shapes)
//! and the announce loop. It never opens a socket on another interface.
//!
//! The node side needs no change: `Input::Outbound` queues a multicast
//! `Ipv6Packet` by its group MAC, and a fixed-presence AWDL node transmits
//! it in any slot (with the unicast guard); received group data frames are
//! delivered when their transmitter is a known peer. See `session.rs` and
//! `research/mdns.md`.

use std::net::Ipv6Addr;

use awdl_mdns::{Error, local_name};
use owly_airdrop::proto::mdns as air;
use simple_dns::rdata::{AAAA, RData, SRV, TXT};
use simple_dns::{CLASS, Name, Packet, PacketFlag, Question, ResourceRecord, TYPE};

/// The test service type, without the `.local` suffix.
pub const DEFAULT_SERVICE: &str = "_openawdl-test._tcp";
/// `_airdrop._tcp`, the service Apple's AirDrop senders browse.
pub const AIRDROP_SERVICE: &str = "_airdrop._tcp";
/// Apple's AirDrop receiver port, and the default an AirDrop send probes.
pub const AIRDROP_PORT: u16 = 8770;
/// The flags a minimal AirDrop receiver publishes (Owly `MDNS-5`:
/// SupportsURLSharing | SupportsMixedTypes | SupportsDiscoverMaybe).
pub const DEFAULT_AIRDROP_FLAGS: u32 = air::RECEIVER_FLAGS;
/// Host records (AAAA, SRV) live 120 s (RFC 6762 §10).
pub const HOST_TTL: u32 = 120;
/// Other records (PTR, TXT) live 75 minutes.
pub const OTHER_TTL: u32 = 4500;
/// Unsolicited announcements repeat this often: an AWDL peer is on our
/// channel in only some slots, so one announcement is easily missed.
pub const ANNOUNCE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(10);
/// Copies per announcement burst, and the gap between them, so a peer that
/// visits our channel for only some slots still hears one.
pub const ANNOUNCE_BURST: u32 = 3;
/// Between copies of one announcement.
pub const ANNOUNCE_BURST_GAP: std::time::Duration = std::time::Duration::from_millis(200);

pub use awdl_mdns::MAX_PACKET;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub use awdl_mdns::link_local_addr;

/// Escapes one DNS-SD instance label (`.` and `\` are presentation-format
/// metacharacters in `simple-dns`).
fn escape_label(label: &str) -> String {
    let mut out = String::with_capacity(label.len());
    for c in label.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '.' => out.push_str("\\."),
            _ => out.push(c),
        }
    }
    out
}

/// A DNS-SD service description.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Service {
    /// The service type with `.local`, for example
    /// `_openawdl-test._tcp.local`.
    pub service: String,
    /// The instance label, unescaped, for display.
    pub instance: String,
    /// The instance's fully qualified name, escaped for the wire.
    pub instance_fqdn: String,
    /// The host name with `.local`, the SRV target.
    pub host: String,
    /// The SRV port.
    pub port: u16,
    /// TXT strings (`key=value`).
    pub txt: Vec<String>,
    /// The link-local AAAA address of the interface.
    pub addr: Ipv6Addr,
}

impl Service {
    /// Validates and normalises a service. `host` defaults to
    /// `awdl-<last three address bytes>` when `None`.
    pub fn new(
        service: &str,
        instance: &str,
        host: Option<&str>,
        port: u16,
        txt: Vec<String>,
        addr: Ipv6Addr,
    ) -> Result<Service, Error> {
        if instance.is_empty() {
            return Err(Error("an empty instance name".into()));
        }
        let service = local_name(service);
        // The name parser is the authority on labels (length and escapes).
        Name::new(&service)?;
        let escaped = escape_label(instance);
        let instance_fqdn = format!("{escaped}.{service}");
        Name::new(&instance_fqdn)?;
        let o = addr.octets();
        let host = host
            .map(local_name)
            .unwrap_or_else(|| format!("awdl-{:02x}{:02x}{:02x}.local", o[13], o[14], o[15]));
        Name::new(&host)?;
        let mut txt = txt;
        if txt.is_empty() {
            txt.push("ver=1".into());
        }
        for s in &txt {
            if s.len() > 255 {
                return Err(Error(format!(
                    "TXT string of {} bytes is longer than 255",
                    s.len()
                )));
            }
        }
        Ok(Service {
            service,
            instance: instance.into(),
            instance_fqdn,
            host,
            port,
            txt,
            addr,
        })
    }

    /// `PTR`, `SRV`, `TXT` and `AAAA`, as a receiver publishes them.
    pub fn records(&self) -> Result<Vec<ResourceRecord<'_>>, Error> {
        let service = Name::new(&self.service)?;
        let instance = Name::new(&self.instance_fqdn)?;
        let host = Name::new(&self.host)?;
        let mut txt = TXT::new();
        for s in &self.txt {
            txt.add_string(s)?;
        }
        Ok(vec![
            ResourceRecord::new(
                service,
                CLASS::IN,
                OTHER_TTL,
                RData::PTR(instance.clone().into()),
            ),
            ResourceRecord::new(
                instance.clone(),
                CLASS::IN,
                HOST_TTL,
                RData::SRV(SRV {
                    priority: 0,
                    weight: 0,
                    port: self.port,
                    target: host.clone(),
                }),
            )
            .with_cache_flush(true),
            ResourceRecord::new(instance, CLASS::IN, OTHER_TTL, RData::TXT(txt))
                .with_cache_flush(true),
            ResourceRecord::new(
                host,
                CLASS::IN,
                HOST_TTL,
                RData::AAAA(AAAA::from(self.addr)),
            )
            .with_cache_flush(true),
        ])
    }

    /// An unsolicited response with every record (RFC 6762 §8.3).
    pub fn announcement(&self) -> Result<Vec<u8>, Error> {
        self.response(0, Vec::new(), self.records()?, Vec::new())
    }

    /// The same records with TTL 0, withdrawing them (RFC 6762 §10.1).
    pub fn goodbye(&self) -> Result<Vec<u8>, Error> {
        let mut records = self.records()?;
        for r in &mut records {
            r.ttl = 0;
            r.cache_flush = false;
        }
        self.response(0, Vec::new(), records, Vec::new())
    }

    /// The reply to `query`, if it asks about this service. A query from a
    /// port other than 5353 is a legacy query: it gets a unicast reply that
    /// echoes its ID and questions, with TTLs of at most 10 s (RFC 6762
    /// §6.7). A query whose questions all ask for unicast (QU) is also
    /// answered unicast.
    pub fn answer(&self, query: &Packet<'_>, legacy: bool) -> Result<Option<Answer>, Error> {
        if query.has_flags(PacketFlag::RESPONSE) {
            return Ok(None);
        }
        let records = self.records()?;
        let ptr = &records[0];
        let srv = &records[1];
        let txt = &records[2];
        let aaaa = &records[3];
        let mut answers: Vec<ResourceRecord> = Vec::new();
        let mut additional: Vec<ResourceRecord> = Vec::new();
        for q in &query.questions {
            if q.qname == ptr.name && wants(q.qtype, TYPE::PTR) {
                answers.push(ptr.clone());
                additional.extend([srv.clone(), txt.clone(), aaaa.clone()]);
            }
            if q.qname == srv.name {
                if wants(q.qtype, TYPE::SRV) {
                    answers.push(srv.clone());
                    additional.push(aaaa.clone());
                }
                if wants(q.qtype, TYPE::TXT) {
                    answers.push(txt.clone());
                }
            }
            if q.qname == aaaa.name && wants(q.qtype, TYPE::AAAA) {
                answers.push(aaaa.clone());
            }
        }
        if answers.is_empty() {
            return Ok(None);
        }
        let mut answers = dedup(answers);
        let mut additional = dedup(additional)
            .into_iter()
            .filter(|r| !answers.contains(r))
            .collect::<Vec<_>>();
        let unicast = legacy || query.questions.iter().all(|q| q.unicast_response);
        let (id, questions) = if legacy {
            for r in answers.iter_mut().chain(&mut additional) {
                r.cache_flush = false;
                r.ttl = r.ttl.min(10);
            }
            (query.id(), query.questions.clone())
        } else {
            (0, Vec::new())
        };
        Ok(Some(Answer {
            bytes: self.response(id, questions, answers, additional)?,
            unicast,
        }))
    }

    fn response(
        &self,
        id: u16,
        questions: Vec<Question<'_>>,
        answers: Vec<ResourceRecord<'_>>,
        additional: Vec<ResourceRecord<'_>>,
    ) -> Result<Vec<u8>, Error> {
        let mut packet = Packet::new_reply(id);
        packet.questions = questions;
        packet.set_flags(PacketFlag::AUTHORITATIVE_ANSWER);
        packet.answers = answers;
        packet.additional_records = additional;
        let bytes = packet.build_bytes_vec()?;
        if bytes.len() > MAX_PACKET {
            return Err(Error(format!("response is {} bytes", bytes.len())));
        }
        Ok(bytes)
    }
}

fn wants(qtype: simple_dns::QTYPE, ty: TYPE) -> bool {
    qtype == simple_dns::QTYPE::ANY || qtype == simple_dns::QTYPE::TYPE(ty)
}

fn dedup(records: Vec<ResourceRecord<'_>>) -> Vec<ResourceRecord<'_>> {
    let mut out: Vec<ResourceRecord> = Vec::new();
    for r in records {
        if !out.contains(&r) {
            out.push(r);
        }
    }
    out
}

/// A reply to one query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    /// The encoded response.
    pub bytes: Vec<u8>,
    /// Send it to the asker, not to the group.
    pub unicast: bool,
}

/// The stable 12-hex-digit AirDrop service ID for an interface address,
/// recovering the MAC from a modified EUI-64 address, as Owly's receiver
/// does, so a restarted advertiser reuses its instance.
pub fn airdrop_instance(addr: Ipv6Addr) -> String {
    let o = addr.octets();
    let mut id = [o[8], o[9], o[10], o[13], o[14], o[15]];
    if o[11] == 0xff && o[12] == 0xfe {
        id[0] ^= 0x02;
    }
    id.iter().map(|b| format!("{b:02x}")).collect()
}

/// An `_airdrop._tcp` service, using Owly's record shapes, flags and codec
/// (`owly_airdrop::proto::mdns`) rather than a second definition of them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Airdrop {
    /// The record set Owly publishes.
    pub service: air::Service,
}

impl Airdrop {
    /// Builds a receiver's records. `instance` defaults to the stable
    /// [`airdrop_instance`] of `addr`; `host` defaults to
    /// `awdl-<instance>`. `txt` may be empty only: the AirDrop TXT record is
    /// exactly `flags=<decimal>`.
    pub fn new(
        instance: Option<&str>,
        host: Option<&str>,
        port: u16,
        flags: u32,
        addr: Ipv6Addr,
        txt: &[String],
    ) -> Result<Airdrop, Error> {
        if !txt.is_empty() {
            return Err(Error(
                "--airdrop publishes only the flags TXT record; drop --txt".into(),
            ));
        }
        let instance = instance
            .map(str::to_string)
            .unwrap_or_else(|| airdrop_instance(addr));
        if instance.len() != 12
            || !instance
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(Error(format!(
                "AirDrop instance {instance:?} is not 12 lowercase hex digits"
            )));
        }
        let host = host
            .map(|h| h.trim_end_matches(".local").to_string())
            .unwrap_or_else(|| format!("awdl-{instance}"));
        if host.is_empty()
            || host.len() > 63
            || !host.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(Error(format!("AirDrop host {host:?} is not one DNS label")));
        }
        Ok(Airdrop {
            service: air::Service {
                instance,
                host,
                port,
                addr,
                flags,
            },
        })
    }

    /// The service ID (the instance name).
    pub fn instance(&self) -> &str {
        &self.service.instance
    }

    /// The SRV target's label, without `.local`.
    pub fn host(&self) -> &str {
        &self.service.host
    }

    /// The receiver's TXT flags.
    pub fn flags(&self) -> u32 {
        self.service.flags
    }
}

/// What `mdns-advertise` publishes: the generic test service, or an AirDrop
/// receiver's records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Advertisement {
    /// `_openawdl-test._tcp` (or any `--service`), built here.
    Test(Service),
    /// `_airdrop._tcp`, with Owly's record definitions.
    Airdrop(Airdrop),
}

impl Advertisement {
    /// The instance name, for logging.
    pub fn instance(&self) -> &str {
        match self {
            Advertisement::Test(s) => &s.instance,
            Advertisement::Airdrop(a) => a.instance(),
        }
    }

    /// The service type with `.local`.
    pub fn service(&self) -> String {
        match self {
            Advertisement::Test(s) => s.service.clone(),
            Advertisement::Airdrop(_) => format!("{AIRDROP_SERVICE}.local"),
        }
    }

    /// The SRV target host.
    pub fn host(&self) -> &str {
        match self {
            Advertisement::Test(s) => &s.host,
            Advertisement::Airdrop(a) => a.host(),
        }
    }

    /// The SRV port.
    pub fn port(&self) -> u16 {
        match self {
            Advertisement::Test(s) => s.port,
            Advertisement::Airdrop(a) => a.service.port,
        }
    }

    /// A record, for the log.
    pub fn announcement(&self) -> Result<Vec<u8>, Error> {
        match self {
            Advertisement::Test(s) => s.announcement(),
            Advertisement::Airdrop(a) => Ok(a.service.announcement()),
        }
    }

    /// The withdrawal.
    pub fn goodbye(&self) -> Result<Vec<u8>, Error> {
        match self {
            Advertisement::Test(s) => s.goodbye(),
            Advertisement::Airdrop(a) => Ok(a.service.goodbye()),
        }
    }

    /// The reply to one query (`legacy`: from a port other than 5353).
    pub fn answer(&self, query: &[u8], legacy: bool) -> Result<Option<Answer>, Error> {
        match self {
            Advertisement::Test(s) => {
                let packet = awdl_mdns::parse(query)?;
                s.answer(&packet, legacy)
            }
            Advertisement::Airdrop(a) => {
                let message =
                    air::Message::decode(query).map_err(|e| Error(format!("DNS message: {e}")))?;
                Ok(a.service.answer(&message, legacy).map(|reply| Answer {
                    bytes: reply.message,
                    unicast: reply.unicast,
                }))
            }
        }
    }

    /// The TXT strings, for the log.
    pub fn txt(&self) -> Vec<String> {
        match self {
            Advertisement::Test(s) => s.txt.clone(),
            Advertisement::Airdrop(a) => vec![format!("flags={}", a.flags())],
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub use os::{advertise, advertise_until};

/// Browses `service` on `ifname` for `seconds`, printing every PTR, SRV,
/// TXT and AAAA record it receives, with its scope.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn browse(ifname: &str, service: &str, seconds: u64) -> Result<(), String> {
    let index = awdl_mdns::ifindex(ifname)?;
    println!(
        "mdns: browsing {} on {ifname} (index {index}) for {seconds} s",
        local_name(service)
    );
    let summary = awdl_mdns::browse(
        ifname,
        service,
        seconds,
        &std::sync::atomic::AtomicBool::new(false),
        |event| {
            match event {
                awdl_mdns::Event::Record { line } | awdl_mdns::Event::Malformed { line } => {
                    println!("{line}");
                }
                awdl_mdns::Event::Receiver(_) => {}
            }
            true
        },
    )?;
    println!(
        "mdns: {} queries, {} responses, {} records, {} malformed",
        summary.queries, summary.responses, summary.records, summary.malformed
    );
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod os {
    use std::time::{Duration, Instant};

    use awdl_mdns::{Error, MdnsSocket, parse, same_link};
    use simple_dns::PacketFlag;

    use super::{ANNOUNCE_BURST, ANNOUNCE_BURST_GAP, ANNOUNCE_INTERVAL, Advertisement};

    /// Advertises one service on `ifname` for `seconds`, answering queries
    /// and repeating the announcement.
    pub fn advertise(ifname: &str, ad: Advertisement, seconds: u64) -> Result<(), String> {
        let stop = std::sync::atomic::AtomicBool::new(false);
        advertise_until(ifname, ad, seconds, &stop)
    }

    /// Advertises until `seconds` or until `stop` is set; the Android backend
    /// uses this so stopping sharing also withdraws the records.
    pub fn advertise_until(
        ifname: &str,
        ad: Advertisement,
        seconds: u64,
        stop: &std::sync::atomic::AtomicBool,
    ) -> Result<(), String> {
        let mut socket = MdnsSocket::open(ifname)?;
        let start = Instant::now();
        let deadline = start + Duration::from_secs(seconds);
        println!(
            "mdns: advertising {}.{} as {} port {} on {} (index {}) for {seconds} s, TXT {:?}",
            ad.instance(),
            ad.service(),
            ad.host(),
            ad.port(),
            socket.ifname(),
            socket.ifindex(),
            ad.txt()
        );
        let mut next_announce = start;
        let mut burst = 0u32;
        let mut burst_at = start;
        let mut announcements = 0u32;
        let mut queries = 0u32;
        let mut answered = 0u32;
        let mut bad = 0u32;
        while Instant::now() < deadline && !stop.load(std::sync::atomic::Ordering::Relaxed) {
            let now = Instant::now();
            if now >= next_announce {
                burst = ANNOUNCE_BURST;
                burst_at = now;
                next_announce = now + ANNOUNCE_INTERVAL;
            }
            if burst > 0 && now >= burst_at {
                match ad.announcement().and_then(|b| {
                    socket.send(&b).map_err(|e| Error(e.to_string()))?;
                    Ok(())
                }) {
                    Ok(()) => announcements += 1,
                    Err(e) => eprintln!("mdns: announce: {e}"),
                }
                burst -= 1;
                burst_at = now + ANNOUNCE_BURST_GAP;
            }
            let wake = if burst > 0 {
                next_announce.min(burst_at).min(deadline)
            } else {
                next_announce.min(deadline)
            };
            let timeout = wake.saturating_duration_since(Instant::now());
            if socket.wait(timeout).map_err(|e| format!("poll: {e}"))? {
                for _ in 0..awdl_mdns::BURST {
                    let Some((bytes, from)) = socket.recv().map_err(|e| format!("recv: {e}"))?
                    else {
                        break;
                    };
                    if !same_link(from.scope_id(), socket.ifindex()) {
                        continue;
                    }
                    let elapsed = start.elapsed().as_micros() as u64;
                    match parse(&bytes) {
                        Ok(packet) if !packet.has_flags(PacketFlag::RESPONSE) => {
                            queries += 1;
                            for q in &packet.questions {
                                println!(
                                    "+{:.3}s query {} {} from [{}%{}]:{}",
                                    elapsed as f64 / 1e6,
                                    q.qname,
                                    qtype_name(q.qtype),
                                    from.ip(),
                                    from.scope_id(),
                                    from.port()
                                );
                            }
                            match ad.answer(&bytes, from.port() != awdl_mdns::MDNS_PORT) {
                                Ok(Some(reply)) => {
                                    let sent = if reply.unicast {
                                        socket.send_to(&reply.bytes, &from)
                                    } else {
                                        socket.send(&reply.bytes)
                                    };
                                    if let Err(e) = sent {
                                        eprintln!("mdns: reply: {e}");
                                    } else {
                                        answered += 1;
                                    }
                                }
                                Ok(None) => {}
                                Err(e) => eprintln!("mdns: answer: {e}"),
                            }
                        }
                        Ok(_) => {}
                        Err(e) => {
                            bad += 1;
                            println!(
                                "+{:.3}s bad packet from [{}%{}]:{}: {e}",
                                elapsed as f64 / 1e6,
                                from.ip(),
                                from.scope_id(),
                                from.port()
                            );
                        }
                    }
                }
            }
        }
        // RFC 6762 §10.1: withdraw, twice, for a peer that visits our
        // channel in only some slots.
        if let Ok(goodbye) = ad.goodbye() {
            let _ = socket.send(&goodbye);
            std::thread::sleep(Duration::from_millis(200));
            let _ = socket.send(&goodbye);
        }
        println!(
            "mdns: {announcements} announcements, {queries} queries, {answered} answered, {bad} malformed"
        );
        Ok(())
    }

    fn qtype_name(q: simple_dns::QTYPE) -> &'static str {
        match q {
            simple_dns::QTYPE::TYPE(simple_dns::TYPE::PTR) => "PTR",
            simple_dns::QTYPE::TYPE(simple_dns::TYPE::SRV) => "SRV",
            simple_dns::QTYPE::TYPE(simple_dns::TYPE::TXT) => "TXT",
            simple_dns::QTYPE::TYPE(simple_dns::TYPE::AAAA) => "AAAA",
            simple_dns::QTYPE::ANY => "ANY",
            _ => "?",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use simple_dns::PacketFlag;

    const ADDR: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0x0011, 0x22ff, 0xfe33, 0x4455);

    fn service() -> Service {
        Service::new(
            DEFAULT_SERVICE,
            "OpenAWDL test",
            None,
            12345,
            vec!["ver=1".into(), "path=/".into()],
            ADDR,
        )
        .unwrap()
    }

    fn parsed(bytes: &[u8]) -> Packet<'_> {
        awdl_mdns::parse(bytes).unwrap()
    }

    fn query(questions: &[(String, TYPE)]) -> Vec<u8> {
        awdl_mdns::query(questions).unwrap()
    }

    #[test]
    fn announcement_round_trips_every_record() {
        let s = service();
        assert_eq!(s.service, "_openawdl-test._tcp.local");
        assert_eq!(s.host, "awdl-334455.local");
        let bytes = s.announcement().unwrap();
        let packet = parsed(&bytes);
        assert!(packet.has_flags(PacketFlag::RESPONSE));
        assert!(packet.has_flags(PacketFlag::AUTHORITATIVE_ANSWER));
        assert_eq!(packet.questions.len(), 0);
        assert_eq!(packet.answers.len(), 4);
        let ptr = &packet.answers[0];
        assert_eq!(ptr.name.to_string(), "_openawdl-test._tcp.local");
        assert!(
            matches!(&ptr.rdata, RData::PTR(n) if n.0.to_string() == "OpenAWDL test._openawdl-test._tcp.local")
        );
        assert_eq!(ptr.ttl, OTHER_TTL);
        let srv = &packet.answers[1];
        assert!(
            matches!(&srv.rdata, RData::SRV(s) if s.port == 12345 && s.target.to_string() == "awdl-334455.local")
        );
        assert_eq!(srv.ttl, HOST_TTL);
        assert!(srv.cache_flush);
        let txt = &packet.answers[2];
        assert!(matches!(&txt.rdata, RData::TXT(t) if t.iter_raw().count() == 2));
        assert_eq!(txt.ttl, OTHER_TTL);
        let aaaa = &packet.answers[3];
        assert!(matches!(&aaaa.rdata, RData::AAAA(a) if Ipv6Addr::from(a.address) == ADDR));
        assert_eq!(aaaa.ttl, HOST_TTL);
    }

    #[test]
    fn answers_only_questions_about_this_service() {
        let s = service();
        let ask = |name: &str, ty: TYPE| {
            let bytes = query(&[(name.into(), ty)]);
            s.answer(&parsed(&bytes), false).unwrap()
        };
        let ptr = ask("_openawdl-test._tcp.local", TYPE::PTR)
            .expect("PTR asked")
            .bytes;
        let packet = parsed(&ptr);
        assert_eq!(packet.answers.len(), 1);
        assert_eq!(packet.additional_records.len(), 3);
        assert!(matches!(packet.answers[0].rdata, RData::PTR(_)));

        let srv = ask("OpenAWDL test._openawdl-test._tcp.local", TYPE::SRV)
            .expect("SRV asked")
            .bytes;
        let packet = parsed(&srv);
        assert!(matches!(packet.answers[0].rdata, RData::SRV(_)));
        assert_eq!(packet.additional_records.len(), 1);

        let aaaa = ask("awdl-334455.local", TYPE::AAAA)
            .expect("AAAA asked")
            .bytes;
        assert!(matches!(parsed(&aaaa).answers[0].rdata, RData::AAAA(_)));

        assert!(ask("_other._tcp.local", TYPE::PTR).is_none());
        assert!(ask("awdl-334455.local", TYPE::TXT).is_none());
    }

    #[test]
    fn a_legacy_query_gets_a_unicast_echo() {
        let s = service();
        let mut bytes = query(&[("_openawdl-test._tcp.local".into(), TYPE::PTR)]);
        bytes[0..2].copy_from_slice(&0x1234u16.to_be_bytes());
        let packet = parsed(&bytes);
        let reply = s.answer(&packet, true).unwrap().expect("answered");
        assert!(reply.unicast);
        let reply = parsed(&reply.bytes);
        assert_eq!(reply.id(), 0x1234);
        assert_eq!(reply.questions.len(), 1);
        assert!(reply.answers.iter().all(|r| r.ttl <= 10 && !r.cache_flush));
    }

    #[test]
    fn a_unicast_request_is_answered_unicast() {
        let s = service();
        let mut packet = Packet::new_query(0);
        packet.questions.push(Question::new(
            Name::new("_openawdl-test._tcp.local").unwrap().into_owned(),
            simple_dns::QTYPE::TYPE(TYPE::PTR),
            simple_dns::QCLASS::CLASS(CLASS::IN),
            true,
        ));
        let bytes = packet.build_bytes_vec().unwrap();
        let reply = s.answer(&parsed(&bytes), false).unwrap().expect("answered");
        assert!(reply.unicast);
        assert_eq!(reply.bytes[2] & 0x80, 0x80, "a response");
    }

    #[test]
    fn a_response_is_never_answered() {
        let s = service();
        let bytes = s.announcement().unwrap();
        let packet = parsed(&bytes);
        assert!(s.answer(&packet, false).unwrap().is_none());
    }

    #[test]
    fn airdrop_instance_is_stable_and_recovers_the_mac() {
        assert_eq!(airdrop_instance(ADDR), "021122334455");
        assert_eq!(airdrop_instance(ADDR), airdrop_instance(ADDR));
        let other = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2);
        assert_ne!(airdrop_instance(ADDR), airdrop_instance(other));
        assert_eq!(
            airdrop_instance(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)),
            "000000000001"
        );
    }

    #[test]
    fn airdrop_records_come_from_owly() {
        let ad = Airdrop::new(None, None, AIRDROP_PORT, DEFAULT_AIRDROP_FLAGS, ADDR, &[]).unwrap();
        assert_eq!(ad.instance(), airdrop_instance(ADDR));
        assert_eq!(ad.host(), format!("awdl-{}", ad.instance()));
        let bytes = ad.service.announcement();
        let message = air::Message::decode(&bytes).unwrap();
        assert!(message.response);
        assert_eq!(message.answers.len(), 4);
        match &message.answers[0].data {
            air::RData::Ptr(instance) => assert_eq!(
                instance.to_string(),
                air::Name::instance(ad.instance()).to_string()
            ),
            other => panic!("not a PTR: {other:?}"),
        }
        match &message.answers[1].data {
            air::RData::Srv { port, .. } => assert_eq!(*port, 8770),
            other => panic!("not an SRV: {other:?}"),
        }
        match &message.answers[2].data {
            air::RData::Txt(txt) => assert_eq!(
                txt,
                &vec![format!("flags={}", DEFAULT_AIRDROP_FLAGS).into_bytes()]
            ),
            other => panic!("not a TXT: {other:?}"),
        }
        assert!(matches!(&message.answers[3].data, air::RData::Aaaa(a) if *a == ADDR));
    }

    #[test]
    fn airdrop_answers_use_owlys_answers() {
        let ad = Airdrop::new(Some("0123456789ab"), Some("phone"), 8770, 0x89, ADDR, &[]).unwrap();
        let ad = Advertisement::Airdrop(ad);
        let query = query(&[("_airdrop._tcp.local".into(), TYPE::PTR)]);
        let reply = ad.answer(&query, false).unwrap().expect("answered");
        let message = air::Message::decode(&reply.bytes).unwrap();
        assert_eq!(message.answers.len(), 1);
        assert_eq!(message.additional.len(), 3);
        assert!(ad.instance() == "0123456789ab");
        assert!(ad.host() == "phone");
        assert!(ad.port() == 8770);
        assert_eq!(ad.txt(), vec!["flags=137".to_string()]);
    }

    #[test]
    fn airdrop_rejects_bad_instances_and_extra_txt() {
        assert!(Airdrop::new(Some("XYZ"), None, 8770, 0x89, ADDR, &[]).is_err());
        assert!(Airdrop::new(None, Some("a.b"), 8770, 0x89, ADDR, &[]).is_err());
        assert!(Airdrop::new(None, None, 8770, 0x89, ADDR, &["x=1".into()]).is_err());
    }

    #[test]
    fn goodbye_has_zero_ttls() {
        let bytes = service().goodbye().unwrap();
        let packet = parsed(&bytes);
        assert_eq!(packet.answers.len(), 4);
        assert!(packet.answers.iter().all(|r| r.ttl == 0));
    }

    #[test]
    fn oversized_records_are_rejected() {
        // A label over 63 bytes and a TXT string over 255.
        assert!(Service::new("_x._tcp", &"a".repeat(64), None, 1, vec![], ADDR).is_err());
        assert!(Service::new("_x._tcp", "i", None, 1, vec!["a".repeat(256)], ADDR).is_err());
        // Many large TXT strings overflow the RFC's message limit when built.
        let s = Service::new("_x._tcp", "i", None, 1, vec!["a".repeat(200); 60], ADDR).unwrap();
        assert!(s.announcement().is_err());
    }
}
