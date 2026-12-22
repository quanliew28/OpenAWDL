//! PTR -> SRV -> AAAA resolution for one DNS-SD service.
//!
//! The resolver is sans-IO: it takes parsed packets and returns receivers
//! that became resolvable (or changed). A receiver is emitted only when the
//! PTR, the SRV and a link-local AAAA for the SRV target have all arrived;
//! a missing SRV or AAAA leaves it unresolved. The port always comes from
//! the SRV record, never from a default.

use std::net::Ipv6Addr;

use simple_dns::rdata::RData;
use simple_dns::{Name, Packet, PacketFlag};

use crate::{MAX_INSTANCES, local_name, same_link};

/// A resolved DNS-SD receiver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Receiver {
    /// The instance label (the PTR target's first label).
    pub instance: String,
    /// The SRV target's first label, without `.local`.
    pub host: String,
    /// The port from the SRV record.
    pub port: u16,
    /// The SRV target's link-local AAAA address.
    pub addr: Ipv6Addr,
    /// The TXT `flags` value; `0` when no TXT arrived.
    pub flags: u32,
}

#[derive(Debug, Clone)]
struct Srv {
    /// The full target name, for matching AAAA records.
    host: String,
    /// The first target label, for display.
    label: String,
    port: u16,
}

#[derive(Debug, Default)]
struct Entry {
    fqdn: String,
    label: String,
    ptr: bool,
    srv: Option<Srv>,
    flags: Option<u32>,
    reported: Option<Receiver>,
}

/// Resolves receivers of one service.
#[derive(Debug)]
pub struct Resolver {
    service: String,
    entries: Vec<Entry>,
    hosts: Vec<(String, Ipv6Addr)>,
}

impl Resolver {
    /// A resolver for `service` (`.local` is added when missing).
    pub fn new(service: &str) -> Self {
        Resolver {
            service: local_name(service),
            entries: Vec::new(),
            hosts: Vec::new(),
        }
    }

    /// The service, with `.local`.
    pub fn service(&self) -> &str {
        &self.service
    }

    /// The questions to ask: PTR for the service, then SRV and TXT for each
    /// instance and AAAA for each SRV target still missing an address.
    pub fn questions(&self) -> Vec<(String, simple_dns::TYPE)> {
        let mut questions = vec![(self.service.clone(), simple_dns::TYPE::PTR)];
        for entry in &self.entries {
            questions.push((entry.fqdn.clone(), simple_dns::TYPE::SRV));
            questions.push((entry.fqdn.clone(), simple_dns::TYPE::TXT));
            if let Some(srv) = &entry.srv
                && !self
                    .hosts
                    .iter()
                    .any(|(host, _)| host.eq_ignore_ascii_case(&srv.host))
            {
                questions.push((srv.host.clone(), simple_dns::TYPE::AAAA));
            }
        }
        questions
    }

    /// Takes in one received packet and returns the receivers that became
    /// complete or changed. A packet from another interface (per
    /// [`same_link`]) or a query is ignored.
    pub fn receive(&mut self, packet: &Packet<'_>, scope_id: u32, ifindex: u32) -> Vec<Receiver> {
        if !same_link(scope_id, ifindex) || !packet.has_flags(PacketFlag::RESPONSE) {
            return Vec::new();
        }
        for record in packet.answers.iter().chain(&packet.additional_records) {
            match &record.rdata {
                RData::PTR(target) if name_eq(&record.name, &self.service) => {
                    let Some(label) = first_label(&target.0) else {
                        continue;
                    };
                    let fqdn = target.0.to_string();
                    if let Some(entry) = self.entry_mut(&fqdn, &label) {
                        entry.ptr = true;
                    }
                }
                RData::SRV(srv) => {
                    let Some(label) = first_label(&record.name) else {
                        continue;
                    };
                    let fqdn = record.name.to_string();
                    let host = srv.target.to_string();
                    let Some(host_label) = first_label(&srv.target) else {
                        continue;
                    };
                    if let Some(entry) = self.entry_mut(&fqdn, &label) {
                        entry.srv = Some(Srv {
                            host,
                            label: host_label,
                            port: srv.port,
                        });
                    }
                }
                RData::TXT(txt) => {
                    let Some(label) = first_label(&record.name) else {
                        continue;
                    };
                    let fqdn = record.name.to_string();
                    let flags = txt
                        .iter_raw()
                        .find_map(|(key, value)| {
                            if key != b"flags" {
                                return None;
                            }
                            std::str::from_utf8(value?).ok()?.parse().ok()
                        })
                        .unwrap_or(0);
                    if let Some(entry) = self.entry_mut(&fqdn, &label) {
                        entry.flags = Some(flags);
                    }
                }
                RData::AAAA(aaaa) => {
                    let addr = Ipv6Addr::from(aaaa.address);
                    if !is_link_local(&addr) {
                        continue;
                    }
                    let host = record.name.to_string();
                    if let Some(index) = self
                        .hosts
                        .iter()
                        .position(|(known, _)| known.eq_ignore_ascii_case(&host))
                    {
                        self.hosts[index].1 = addr;
                    } else if self.hosts.len() < MAX_INSTANCES {
                        self.hosts.push((host, addr));
                    }
                }
                _ => {}
            }
        }
        self.resolve()
    }

    fn entry_mut(&mut self, fqdn: &str, label: &str) -> Option<&mut Entry> {
        if let Some(index) = self
            .entries
            .iter()
            .position(|entry| entry.fqdn.eq_ignore_ascii_case(fqdn))
        {
            return Some(&mut self.entries[index]);
        }
        if self.entries.len() >= MAX_INSTANCES {
            return None;
        }
        self.entries.push(Entry {
            fqdn: fqdn.to_string(),
            label: label.to_string(),
            ..Entry::default()
        });
        self.entries.last_mut()
    }

    fn resolve(&mut self) -> Vec<Receiver> {
        let mut found = Vec::new();
        for entry in &mut self.entries {
            let receiver = entry.ptr.then(|| {
                let srv = entry.srv.as_ref()?;
                let (_, addr) = self
                    .hosts
                    .iter()
                    .find(|(host, _)| host.eq_ignore_ascii_case(&srv.host))?;
                Some(Receiver {
                    instance: entry.label.clone(),
                    host: srv.label.clone(),
                    port: srv.port,
                    addr: *addr,
                    flags: entry.flags.unwrap_or(0),
                })
            });
            let receiver = receiver.flatten();
            if receiver.is_some() && receiver != entry.reported {
                found.push(receiver.clone().expect("checked above"));
                entry.reported = receiver;
            } else if receiver.is_none() {
                entry.reported = None;
            }
        }
        found
    }
}

fn name_eq(name: &Name<'_>, text: &str) -> bool {
    name.to_string().eq_ignore_ascii_case(text)
}

fn first_label(name: &Name<'_>) -> Option<String> {
    name.get_labels()
        .first()
        .map(|label| String::from_utf8_lossy(label.as_ref()).into_owned())
}

fn is_link_local(addr: &Ipv6Addr) -> bool {
    addr.segments()[0] & 0xffc0 == 0xfe80
}

#[cfg(test)]
mod tests {
    use super::*;
    use simple_dns::rdata::{AAAA, RData, SRV, TXT};
    use simple_dns::{CLASS, Packet, PacketFlag, ResourceRecord, TYPE};

    const SERVICE: &str = "_airdrop._tcp";
    const ADDR_A: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0x0211, 0x22ff, 0xfe33, 0x4455);
    const ADDR_B: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0x0211, 0x22ff, 0xfe33, 0x4466);

    fn name(text: &str) -> Name<'static> {
        Name::new(text).unwrap().into_owned()
    }

    fn ptr(instance: &str) -> ResourceRecord<'static> {
        ResourceRecord::new(
            name("_airdrop._tcp.local"),
            CLASS::IN,
            4500,
            RData::PTR(name(&format!("{instance}._airdrop._tcp.local")).into()),
        )
    }

    fn srv(instance: &str, host: &str, port: u16) -> ResourceRecord<'static> {
        ResourceRecord::new(
            name(&format!("{instance}._airdrop._tcp.local")),
            CLASS::IN,
            120,
            RData::SRV(SRV {
                priority: 0,
                weight: 0,
                port,
                target: name(host),
            }),
        )
    }

    fn txt(instance: &str, flags: &'static str) -> ResourceRecord<'static> {
        let mut value = TXT::new();
        value.add_string(flags).unwrap();
        ResourceRecord::new(
            name(&format!("{instance}._airdrop._tcp.local")),
            CLASS::IN,
            4500,
            RData::TXT(value),
        )
    }

    fn aaaa(host: &str, addr: Ipv6Addr) -> ResourceRecord<'static> {
        ResourceRecord::new(name(host), CLASS::IN, 120, RData::AAAA(AAAA::from(addr)))
    }

    fn packet(records: Vec<ResourceRecord<'static>>) -> Vec<u8> {
        let mut packet = Packet::new_reply(0);
        packet.set_flags(PacketFlag::AUTHORITATIVE_ANSWER);
        packet.answers = records;
        packet.build_bytes_vec().unwrap()
    }

    fn receive(resolver: &mut Resolver, bytes: &[u8]) -> Vec<Receiver> {
        let packet = crate::parse(bytes).unwrap();
        resolver.receive(&packet, 7, 7)
    }

    #[test]
    fn resolves_multiple_instances_and_uses_the_srv_port() {
        let bytes = packet(vec![
            ptr("aaaaaaaaaaaa"),
            ptr("bbbbbbbbbbbb"),
            srv("aaaaaaaaaaaa", "awdl-aaaaaaaaaaaa.local", 61234),
            srv("bbbbbbbbbbbb", "awdl-bbbbbbbbbbbb.local", 8770),
            txt("aaaaaaaaaaaa", "flags=137"),
            txt("bbbbbbbbbbbb", "flags=139"),
            aaaa("awdl-aaaaaaaaaaaa.local", ADDR_A),
            aaaa("awdl-bbbbbbbbbbbb.local", ADDR_B),
        ]);
        let mut resolver = Resolver::new(SERVICE);
        let mut found = receive(&mut resolver, &bytes);
        found.sort_by(|a, b| a.instance.cmp(&b.instance));
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].instance, "aaaaaaaaaaaa");
        assert_eq!(found[0].host, "awdl-aaaaaaaaaaaa");
        assert_eq!(found[0].port, 61234);
        assert_eq!(found[0].addr, ADDR_A);
        assert_eq!(found[0].flags, 137);
        assert_eq!(found[1].port, 8770);
        assert_eq!(found[1].flags, 139);
    }

    #[test]
    fn a_repeated_packet_is_not_reported_twice() {
        let bytes = packet(vec![
            ptr("aaaaaaaaaaaa"),
            srv("aaaaaaaaaaaa", "awdl-aaaaaaaaaaaa.local", 8770),
            aaaa("awdl-aaaaaaaaaaaa.local", ADDR_A),
        ]);
        let mut resolver = Resolver::new(SERVICE);
        assert_eq!(receive(&mut resolver, &bytes).len(), 1);
        assert!(receive(&mut resolver, &bytes).is_empty());
    }

    #[test]
    fn missing_srv_stays_unresolved_until_it_arrives() {
        let mut resolver = Resolver::new(SERVICE);
        let without_srv = packet(vec![
            ptr("aaaaaaaaaaaa"),
            aaaa("awdl-aaaaaaaaaaaa.local", ADDR_A),
        ]);
        assert!(receive(&mut resolver, &without_srv).is_empty());
        assert!(
            resolver
                .questions()
                .contains(&("aaaaaaaaaaaa._airdrop._tcp.local".into(), TYPE::SRV))
        );
        let with_srv = packet(vec![srv("aaaaaaaaaaaa", "awdl-aaaaaaaaaaaa.local", 7000)]);
        let found = receive(&mut resolver, &with_srv);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].port, 7000);
    }

    #[test]
    fn missing_aaaa_stays_unresolved_until_it_arrives() {
        let mut resolver = Resolver::new(SERVICE);
        let without_addr = packet(vec![
            ptr("aaaaaaaaaaaa"),
            srv("aaaaaaaaaaaa", "awdl-aaaaaaaaaaaa.local", 8770),
        ]);
        assert!(receive(&mut resolver, &without_addr).is_empty());
        assert!(
            resolver
                .questions()
                .contains(&("awdl-aaaaaaaaaaaa.local".into(), TYPE::AAAA))
        );
        let with_addr = packet(vec![aaaa("awdl-aaaaaaaaaaaa.local", ADDR_A)]);
        let found = receive(&mut resolver, &with_addr);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].addr, ADDR_A);
    }

    #[test]
    fn a_non_link_local_address_is_ignored() {
        let bytes = packet(vec![
            ptr("aaaaaaaaaaaa"),
            srv("aaaaaaaaaaaa", "awdl-aaaaaaaaaaaa.local", 8770),
            aaaa(
                "awdl-aaaaaaaaaaaa.local",
                Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
            ),
        ]);
        let mut resolver = Resolver::new(SERVICE);
        assert!(receive(&mut resolver, &bytes).is_empty());
    }

    #[test]
    fn a_packet_from_another_interface_is_ignored() {
        let bytes = packet(vec![
            ptr("aaaaaaaaaaaa"),
            srv("aaaaaaaaaaaa", "awdl-aaaaaaaaaaaa.local", 8770),
            aaaa("awdl-aaaaaaaaaaaa.local", ADDR_A),
        ]);
        let packet = crate::parse(&bytes).unwrap();
        let mut resolver = Resolver::new(SERVICE);
        assert!(resolver.receive(&packet, 9, 7).is_empty());
        assert_eq!(resolver.receive(&packet, 7, 7).len(), 1);
        let mut resolver = Resolver::new(SERVICE);
        assert_eq!(resolver.receive(&packet, 0, 7).len(), 1);
    }

    #[test]
    fn a_query_is_not_answered_from_the_resolver() {
        let bytes = crate::query(&[("_airdrop._tcp.local".into(), TYPE::PTR)]).unwrap();
        let packet = crate::parse(&bytes).unwrap();
        let mut resolver = Resolver::new(SERVICE);
        assert!(resolver.receive(&packet, 7, 7).is_empty());
    }

    #[test]
    fn records_for_another_service_are_ignored() {
        let other = ResourceRecord::new(
            name("_other._tcp.local"),
            CLASS::IN,
            4500,
            RData::PTR(name("aaaaaaaaaaaa._other._tcp.local").into()),
        );
        let bytes = packet(vec![
            other,
            srv("aaaaaaaaaaaa", "awdl-aaaaaaaaaaaa.local", 8770),
            aaaa("awdl-aaaaaaaaaaaa.local", ADDR_A),
        ]);
        let mut resolver = Resolver::new(SERVICE);
        assert!(receive(&mut resolver, &bytes).is_empty());
    }

    #[test]
    fn malformed_packets_are_errors_not_panics() {
        for cut in 0..12 {
            assert!(crate::parse(&vec![0; cut]).is_err());
        }
        let mut looped = packet(vec![ptr("aaaaaaaaaaaa")]);
        looped[12] = 0xc0;
        looped[13] = 0x0c;
        assert!(crate::parse(&looped).is_err());
    }
}
