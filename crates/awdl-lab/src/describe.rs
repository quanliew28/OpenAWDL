//! One-line descriptions of received frames, with addresses cut to their
//! last octet and host names left out, so the output can go into evidence.

use std::fmt::Write;

use owly_awdl::frame::{self, Received};
use owly_awdl::tlv::Advert;
use owly_awdl::{BSSID, MacAddr};

/// A MAC address as `..:xx`, or `awdl-bssid`/`bcast` for the well-known ones.
pub fn short_mac(mac: [u8; 6]) -> String {
    match MacAddr(mac) {
        BSSID => "awdl-bssid".into(),
        MacAddr::BROADCAST => "bcast".into(),
        _ => format!("..:{:02x}", mac[5]),
    }
}

/// What kind of AWDL frame `bytes` is: `"psf"`, `"mif"`, `"addba"` or `"other"`.
pub fn kind(bytes: &[u8]) -> &'static str {
    match frame::parse(bytes) {
        Ok(Received::Action { subtype, .. }) if subtype == frame::subtype::PSF => "psf",
        Ok(Received::Action { .. }) => "mif",
        Ok(Received::AddBaRequest { .. }) => "addba",
        Ok(Received::Data { .. }) => "data",
        Ok(Received::Other) | Err(_) => "other",
    }
}

/// The transmitter address (addr2) of an 802.11 frame.
pub fn transmitter(bytes: &[u8]) -> Option<[u8; 6]> {
    frame::parse_header(bytes).map(|h| h.src.0)
}

/// One line describing a received frame.
pub fn describe(bytes: &[u8]) -> String {
    let mut out = String::new();
    match frame::parse(bytes) {
        Ok(Received::Action {
            header,
            subtype,
            phy_tx,
            tlvs,
            ..
        }) => {
            let name = if subtype == frame::subtype::PSF {
                "PSF"
            } else {
                "MIF"
            };
            let _ = write!(
                out,
                "{name} src={} dst={} bssid={} seq={} phy_tx={phy_tx}",
                short_mac(header.src.0),
                short_mac(header.dst.0),
                short_mac(header.bssid.0),
                header.seq,
            );
            match Advert::parse(tlvs) {
                Ok(a) => {
                    if let Some(s) = a.sync {
                        let _ = write!(
                            out,
                            " sync(master={} master_ch={} next_aw_ch={} aw={})",
                            short_mac(s.master.0),
                            s.master_channel,
                            s.next_aw_channel,
                            s.aw_counter
                        );
                    }
                    if let Some(e) = a.election {
                        let _ = write!(
                            out,
                            " election(v{} master={} metric={})",
                            if a.election_v2 { 2 } else { 1 },
                            short_mac(e.master.0),
                            e.master_metric
                        );
                    }
                    if let Some(seq) = a.sequence {
                        let _ = write!(out, " chseq={:?}", seq.channels());
                    }
                    if let Some((v, class)) = a.version {
                        let _ = write!(out, " version={v:#04x} devclass={class}");
                    }
                    if a.name.is_some() {
                        out.push_str(" name=<redacted>");
                    }
                    if a.data_path.is_some() {
                        out.push_str(" data_path");
                    }
                }
                Err(e) => {
                    let _ = write!(out, " tlv_error={e:?}");
                }
            }
        }
        Ok(Received::AddBaRequest { header, .. }) => {
            let _ = write!(out, "ADDBA src={}", short_mac(header.src.0));
        }
        Ok(Received::Data {
            header,
            amsdu,
            body,
        }) => {
            let _ = write!(
                out,
                "DATA src={} dst={} amsdu={amsdu} len={}",
                short_mac(header.src.0),
                short_mac(header.dst.0),
                body.len()
            );
        }
        Ok(Received::Other) => {
            let _ = write!(out, "non-AWDL len={}", bytes.len());
            if let Some(h) = frame::parse_header(bytes) {
                let _ = write!(
                    out,
                    " fc={:#06x} src={} bssid={}",
                    h.fc,
                    short_mac(h.src.0),
                    short_mac(h.bssid.0)
                );
            }
            if let Some(cat) = bytes.get(frame::HEADER_LEN..frame::HEADER_LEN + 4) {
                let _ = write!(out, " body={cat:02x?}");
            }
        }
        Err(e) => {
            let _ = write!(out, "malformed ({e:?}) len={}", bytes.len());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use owly_awdl::{Channel, Config, Input, Node, Presence, RadioConstraints, Time};

    #[test]
    fn own_psf_round_trips_without_leaking_name_or_mac() {
        let mac = MacAddr([0x02, 0x11, 0x22, 0x33, 0x44, 0x55]);
        let radio = RadioConstraints {
            channel: Channel(149),
            presence: Presence::Fixed,
        };
        let mut node = Node::new(Config::new(mac, "secret-host", radio), Time(0));
        let frames: Vec<_> = node
            .handle(Input::Timer(Time(10_000_000)))
            .filter_map(|a| match a {
                owly_awdl::Action::Transmit { frame, .. } => Some(frame),
                _ => None,
            })
            .collect();
        assert!(!frames.is_empty());
        let f = &frames[0].bytes;
        assert!(matches!(kind(f), "psf" | "mif"));
        assert_eq!(transmitter(f), Some(mac.0));
        let line = describe(f);
        assert!(line.contains("src=..:55"), "{line}");
        assert!(line.contains("bssid=awdl-bssid"), "{line}");
        assert!(!line.contains("secret"), "{line}");
        assert!(!line.contains("11:22"), "{line}");
    }

    #[test]
    fn junk_is_described_not_panicked() {
        for len in 0..64 {
            let buf: Vec<u8> = (0..len).map(|i| (i * 37) as u8).collect();
            let _ = describe(&buf);
            let _ = kind(&buf);
        }
    }
}
