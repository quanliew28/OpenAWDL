//! The DNS message helpers shared by browsing and advertising: names,
//! queries, parsing and one human-readable record line.

use std::net::{Ipv6Addr, SocketAddrV6};

use simple_dns::rdata::RData;
use simple_dns::{Name, Packet, QCLASS, QTYPE, Question, ResourceRecord, TYPE};

use crate::{MAX_INSTANCES, MAX_PACKET};

/// What went wrong building or parsing a message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(pub String);

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for Error {}

impl From<simple_dns::SimpleDnsError> for Error {
    fn from(e: simple_dns::SimpleDnsError) -> Error {
        Error(format!("DNS message: {e}"))
    }
}

/// Adds `.local` unless the name already names the local domain.
pub fn local_name(name: &str) -> String {
    if name.trim_end_matches('.').ends_with(".local") {
        name.trim_end_matches('.').to_string()
    } else {
        format!("{}.local", name.trim_end_matches('.'))
    }
}

/// A query packet (ID 0, no flags) for `questions`, capped at
/// [`MAX_INSTANCES`] questions and deduplicated.
pub fn query(questions: &[(String, TYPE)]) -> Result<Vec<u8>, Error> {
    let mut packet = Packet::new_query(0);
    let mut seen: Vec<(String, TYPE)> = Vec::new();
    for (name, ty) in questions.iter().take(MAX_INSTANCES) {
        if seen.iter().any(|(n, t)| n == name && t == ty) {
            continue;
        }
        let qname = Name::new(name)?.into_owned();
        packet.questions.push(Question::new(
            qname,
            QTYPE::TYPE(*ty),
            QCLASS::CLASS(simple_dns::CLASS::IN),
            false,
        ));
        seen.push((name.clone(), *ty));
    }
    let bytes = packet.build_bytes_vec()?;
    if bytes.len() > MAX_PACKET {
        return Err(Error(format!("query is {} bytes", bytes.len())));
    }
    Ok(bytes)
}

/// Parses one message, refusing anything larger than RFC 6762 allows before
/// handing it to the codec.
pub fn parse(bytes: &[u8]) -> Result<Packet<'_>, Error> {
    if bytes.len() > MAX_PACKET {
        return Err(Error(format!(
            "{} bytes is larger than the {MAX_PACKET} mDNS allows",
            bytes.len()
        )));
    }
    Ok(Packet::parse(bytes)?)
}

/// Whether a received scope belongs to the interface we bound. The kernel
/// fills the scope for link-local sources; 0 is accepted because some paths
/// omit it, as Owly's responder does.
pub fn same_link(scope_id: u32, ifindex: u32) -> bool {
    scope_id == 0 || scope_id == ifindex
}

/// One human-readable line for a record, if it is a type this tool prints.
pub fn record_line(
    elapsed_us: u64,
    scope_id: u32,
    from: &SocketAddrV6,
    record: &ResourceRecord<'_>,
) -> Option<String> {
    let data = match &record.rdata {
        RData::PTR(target) => format!("-> {}", target.0),
        RData::SRV(srv) => format!(
            "-> {} {} {} {}",
            srv.priority, srv.weight, srv.port, srv.target
        ),
        RData::TXT(txt) => {
            let strings: Vec<String> = txt
                .iter_raw()
                .map(|(k, v)| match v {
                    Some(v) if k == b"flags" => {
                        match std::str::from_utf8(v)
                            .ok()
                            .and_then(|s| s.parse::<u32>().ok())
                        {
                            Some(flags) => format!("flags={flags} (0x{flags:x})"),
                            None => format!("flags={}", String::from_utf8_lossy(v)),
                        }
                    }
                    Some(v) => format!(
                        "{}={}",
                        String::from_utf8_lossy(k),
                        String::from_utf8_lossy(v)
                    ),
                    None => String::from_utf8_lossy(k).into_owned(),
                })
                .collect();
            format!("-> [{}]", strings.join(", "))
        }
        RData::AAAA(aaaa) => format!("-> {}", Ipv6Addr::from(aaaa.address)),
        _ => return None,
    };
    let kind = match record.rdata.type_code() {
        TYPE::PTR => "PTR",
        TYPE::SRV => "SRV",
        TYPE::TXT => "TXT",
        TYPE::AAAA => "AAAA",
        _ => return None,
    };
    Some(format!(
        "+{:.3}s {kind} {} {data} ttl={}{} scope={scope_id} from=[{}%{}]:{}",
        elapsed_us as f64 / 1e6,
        record.name,
        record.ttl,
        if record.cache_flush { " flush" } else { "" },
        from.ip(),
        from.scope_id(),
        from.port()
    ))
}

/// The link-local address of `ifname` from `/proc/net/if_inet6`, if it has
/// one.
pub fn link_local_from_proc(text: &str, ifname: &str) -> Option<Ipv6Addr> {
    'lines: for line in text.lines() {
        let mut fields = line.split_whitespace();
        let (Some(addr), Some(_index), Some(_plen), Some(_scope), Some(_flags), Some(name)) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        ) else {
            continue;
        };
        if name != ifname || addr.len() != 32 || !addr.starts_with("fe80") {
            continue;
        }
        let mut octets = [0u8; 16];
        for (i, chunk) in addr.as_bytes().chunks(2).enumerate() {
            let Some(s) = std::str::from_utf8(chunk).ok() else {
                continue 'lines;
            };
            let Some(byte) = u8::from_str_radix(s, 16).ok() else {
                continue 'lines;
            };
            octets[i] = byte;
        }
        return Some(Ipv6Addr::from(octets));
    }
    None
}

/// Reads [`link_local_from_proc`] on this host.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn link_local_addr(ifname: &str) -> Result<Ipv6Addr, String> {
    let text = std::fs::read_to_string("/proc/net/if_inet6")
        .map_err(|e| format!("/proc/net/if_inet6: {e}"))?;
    link_local_from_proc(&text, ifname).ok_or_else(|| {
        format!("{ifname} has no fe80:: address (is the session's TAP up, with --netif?)")
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use simple_dns::PacketFlag;
    use simple_dns::rdata::{AAAA, SRV, TXT};

    const ADDR: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0x0011, 0x22ff, 0xfe33, 0x4455);

    fn service() -> Vec<u8> {
        let service = Name::new("_openawdl-test._tcp.local").unwrap().into_owned();
        let instance = Name::new("OpenAWDL test._openawdl-test._tcp.local")
            .unwrap()
            .into_owned();
        let host = Name::new("awdl-334455.local").unwrap().into_owned();
        let mut txt = TXT::new();
        txt.add_string("ver=1").unwrap();
        let mut packet = Packet::new_reply(0);
        packet.set_flags(PacketFlag::AUTHORITATIVE_ANSWER);
        packet.answers = vec![
            ResourceRecord::new(
                service,
                simple_dns::CLASS::IN,
                4500,
                RData::PTR(instance.clone().into()),
            ),
            ResourceRecord::new(
                instance.clone(),
                simple_dns::CLASS::IN,
                120,
                RData::SRV(SRV {
                    priority: 0,
                    weight: 0,
                    port: 12345,
                    target: host.clone(),
                }),
            ),
            ResourceRecord::new(instance, simple_dns::CLASS::IN, 4500, RData::TXT(txt)),
            ResourceRecord::new(
                host,
                simple_dns::CLASS::IN,
                120,
                RData::AAAA(AAAA::from(ADDR)),
            ),
        ];
        packet.build_bytes_vec().unwrap()
    }

    #[test]
    fn a_query_round_trips() {
        let bytes = query(&[("_openawdl-test._tcp.local".into(), TYPE::PTR)]).unwrap();
        let packet = parse(&bytes).unwrap();
        assert!(!packet.has_flags(PacketFlag::RESPONSE));
        assert_eq!(packet.questions.len(), 1);
        assert_eq!(
            packet.questions[0].qname.to_string(),
            "_openawdl-test._tcp.local"
        );
        assert_eq!(packet.questions[0].qtype, QTYPE::TYPE(TYPE::PTR));
    }

    #[test]
    fn truncated_and_malformed_packets_are_errors_not_panics() {
        let bytes = service();
        for cut in 0..bytes.len() {
            let _ = parse(&bytes[..cut]);
        }
        assert!(parse(&[]).is_err());
        assert!(parse(&bytes[..11]).is_err());
        let mut header_only = bytes[..12].to_vec();
        header_only[6..8].copy_from_slice(&1u16.to_be_bytes());
        assert!(parse(&header_only).is_err());
        let mut looped = bytes.clone();
        looped[12] = 0xc0;
        looped[13] = 0x0c;
        assert!(parse(&looped).is_err());
        let mut outside = bytes.clone();
        outside[12] = 0xc0;
        outside[13] = 0xff;
        assert!(parse(&outside).is_err());
    }

    #[test]
    fn oversized_input_is_rejected() {
        assert!(parse(&vec![0; MAX_PACKET + 1]).is_err());
    }

    #[test]
    fn scope_must_match_the_bound_interface() {
        assert!(same_link(0, 7));
        assert!(same_link(7, 7));
        assert!(!same_link(3, 7));
        assert!(!same_link(8, 7));
    }

    #[test]
    fn link_local_is_read_from_proc_net_if_inet6() {
        let text = "\
00000000000000000000000000000001 01 80 10 80       lo
fe80000000000000021122fffe334455 05 40 20 80    awdl0
fe800000000000000000000000000001 03 40 20 80    wlan0
";
        assert_eq!(
            link_local_from_proc(text, "awdl0"),
            Some(Ipv6Addr::new(
                0xfe80, 0, 0, 0, 0x0211, 0x22ff, 0xfe33, 0x4455
            ))
        );
        assert_eq!(link_local_from_proc(text, "rmnet0"), None);
    }

    #[test]
    fn record_lines_name_the_type_scope_and_source() {
        let bytes = service();
        let packet = parse(&bytes).unwrap();
        let from: SocketAddrV6 = "[fe80::1%7]:5353".parse().unwrap();
        let lines: Vec<String> = packet
            .answers
            .iter()
            .filter_map(|r| record_line(1_234_000, 7, &from, r))
            .collect();
        assert_eq!(lines.len(), 4);
        assert!(lines[0].contains("+1.234s PTR "), "{}", lines[0]);
        assert!(lines[1].contains("SRV "), "{}", lines[1]);
        assert!(
            lines[2].contains("TXT ") && lines[2].contains("ver=1"),
            "{}",
            lines[2]
        );
        assert!(
            lines[3].contains("AAAA ") && lines[3].contains("fe80::"),
            "{}",
            lines[3]
        );
        assert!(lines.iter().all(|l| l.contains("scope=7")));
        assert!(lines.iter().all(|l| l.contains("from=[fe80::1%7]:5353")));
    }
}
