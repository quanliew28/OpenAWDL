//! Numbers and parsers for the nl80211 commands that change state: interface
//! creation, IBSS, management-frame registration and TX. Pure and
//! host-independent; the socket is in `Client` (Linux and Android only).
//!
//! Names mirror the kernel's `<linux/nl80211.h>`, which documents them.
#![allow(missing_docs)]

use super::{Malformed, attrs, genl_attrs, genl_cmd};

/// nl80211 command numbers (`enum nl80211_commands`).
pub mod cmd {
    pub const GET_WIPHY: u8 = 1;
    pub const SET_WIPHY: u8 = 2;
    pub const GET_INTERFACE: u8 = 5;
    pub const SET_INTERFACE: u8 = 6;
    pub const NEW_INTERFACE: u8 = 7;
    pub const DEL_INTERFACE: u8 = 8;
    pub const GET_SCAN: u8 = 32;
    pub const JOIN_IBSS: u8 = 43;
    pub const LEAVE_IBSS: u8 = 44;
    pub const REMAIN_ON_CHANNEL: u8 = 55;
    pub const CANCEL_REMAIN_ON_CHANNEL: u8 = 56;
    pub const REGISTER_FRAME: u8 = 58;
    pub const FRAME: u8 = 59;
    pub const FRAME_TX_STATUS: u8 = 60;
}

/// nl80211 attribute numbers (`enum nl80211_attrs`).
pub mod attr {
    pub const WIPHY: u16 = 1;
    pub const IFINDEX: u16 = 3;
    pub const IFNAME: u16 = 4;
    pub const IFTYPE: u16 = 5;
    pub const MAC: u16 = 6;
    pub const WIPHY_FREQ: u16 = 38;
    pub const BSS: u16 = 47;
    pub const FRAME: u16 = 51;
    pub const SSID: u16 = 52;
    pub const FREQ_FIXED: u16 = 60;
    pub const DURATION: u16 = 87;
    pub const COOKIE: u16 = 88;
    pub const FRAME_MATCH: u16 = 91;
    pub const ACK: u16 = 92;
    pub const FRAME_TYPE: u16 = 101;
    pub const OFFCHANNEL_TX_OK: u16 = 108;
    pub const DONT_WAIT_FOR_ACK: u16 = 142;
    pub const RX_SIGNAL_DBM: u16 = 151;
}

/// `enum nl80211_bss` fields nested in [`attr::BSS`].
mod bss {
    pub const BSSID: u16 = 1;
    pub const FREQUENCY: u16 = 2;
    pub const STATUS: u16 = 9;
}

/// `NL80211_IFTYPE_ADHOC`.
pub const IFTYPE_ADHOC: u32 = 1;
/// `NL80211_IFTYPE_STATION`.
pub const IFTYPE_STATION: u32 = 2;
/// `NL80211_IFTYPE_MONITOR`.
pub const IFTYPE_MONITOR: u32 = 6;

/// One interface from a `GET_INTERFACE` reply or `NEW_INTERFACE` answer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Interface {
    pub ifindex: u32,
    pub name: String,
    pub iftype: Option<u32>,
    pub wiphy: Option<u32>,
    pub mac: Option<[u8; 6]>,
}

impl Interface {
    /// Parses one message body; `None` when it names no interface.
    pub fn parse(body: &[u8]) -> Result<Option<Interface>, Malformed> {
        let mut out = Interface::default();
        let mut has_index = false;
        for a in genl_attrs(body) {
            let a = a?;
            match a.kind {
                attr::IFINDEX => {
                    out.ifindex = a.u32().ok_or(Malformed)?;
                    has_index = true;
                }
                attr::IFNAME => out.name = a.string(),
                attr::IFTYPE => out.iftype = Some(a.u32().ok_or(Malformed)?),
                attr::WIPHY => out.wiphy = Some(a.u32().ok_or(Malformed)?),
                attr::MAC => out.mac = Some(mac(a.payload)?),
                _ => {}
            }
        }
        Ok(has_index.then_some(out))
    }
}

/// How an interface relates to a BSS in the scan table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BssStatus {
    Authenticated,
    Associated,
    IbssJoined,
    Other(u32),
}

/// A BSS the interface is in, from one `GET_SCAN` dump message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bss {
    pub bssid: [u8; 6],
    pub freq: Option<u32>,
    pub status: Option<BssStatus>,
}

impl Bss {
    /// Parses one `GET_SCAN` dump message body.
    pub fn parse(body: &[u8]) -> Result<Option<Bss>, Malformed> {
        for a in genl_attrs(body) {
            let a = a?;
            if a.kind != attr::BSS {
                continue;
            }
            let (mut bssid, mut freq, mut status) = (None, None, None);
            for f in attrs(a.payload) {
                let f = f?;
                match f.kind {
                    bss::BSSID => bssid = Some(mac(f.payload)?),
                    bss::FREQUENCY => freq = f.u32(),
                    bss::STATUS => {
                        status = Some(match f.u32().ok_or(Malformed)? {
                            0 => BssStatus::Authenticated,
                            1 => BssStatus::Associated,
                            2 => BssStatus::IbssJoined,
                            n => BssStatus::Other(n),
                        })
                    }
                    _ => {}
                }
            }
            return Ok(bssid.map(|bssid| Bss {
                bssid,
                freq,
                status,
            }));
        }
        Ok(None)
    }
}

/// An unsolicited nl80211 message the lab tool acts on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// A management frame delivered to a `REGISTER_FRAME` registration.
    Frame {
        ifindex: Option<u32>,
        freq: Option<u32>,
        signal_dbm: Option<i32>,
        frame: Vec<u8>,
    },
    /// The driver's report on a frame sent with `CMD_FRAME`.
    TxStatus {
        ifindex: Option<u32>,
        cookie: Option<u64>,
        ack: bool,
    },
    /// An IBSS was joined or merged (`mlme` multicast group).
    JoinIbss {
        ifindex: Option<u32>,
        bssid: Option<[u8; 6]>,
    },
    /// A remain-on-channel started (`mlme` multicast group).
    RocStarted { cookie: Option<u64> },
    /// A remain-on-channel ended or was cancelled (`mlme` multicast group).
    RocEnded { cookie: Option<u64> },
    /// Any other command.
    Other(u8),
}

impl Event {
    /// Parses one message body.
    pub fn parse(body: &[u8]) -> Result<Event, Malformed> {
        let command = genl_cmd(body).ok_or(Malformed)?;
        let (mut ifindex, mut freq, mut signal, mut frame) = (None, None, None, None);
        let (mut cookie, mut ack, mut mac_addr) = (None, false, None);
        for a in genl_attrs(body) {
            let a = a?;
            match a.kind {
                attr::IFINDEX => ifindex = a.u32(),
                attr::WIPHY_FREQ => freq = a.u32(),
                attr::RX_SIGNAL_DBM => signal = a.u32().map(|v| v as i32),
                attr::FRAME => frame = Some(a.payload.to_vec()),
                attr::COOKIE => cookie = a.u64(),
                attr::ACK => ack = true,
                attr::MAC => mac_addr = Some(mac(a.payload)?),
                _ => {}
            }
        }
        Ok(match command {
            cmd::FRAME => Event::Frame {
                ifindex,
                freq,
                signal_dbm: signal,
                frame: frame.ok_or(Malformed)?,
            },
            cmd::FRAME_TX_STATUS => Event::TxStatus {
                ifindex,
                cookie,
                ack,
            },
            cmd::REMAIN_ON_CHANNEL => Event::RocStarted { cookie },
            cmd::CANCEL_REMAIN_ON_CHANNEL => Event::RocEnded { cookie },
            cmd::JOIN_IBSS => Event::JoinIbss {
                ifindex,
                bssid: mac_addr,
            },
            other => Event::Other(other),
        })
    }
}

/// The cookie in a `CMD_FRAME` reply.
pub fn frame_cookie(body: &[u8]) -> Result<Option<u64>, Malformed> {
    for a in genl_attrs(body) {
        let a = a?;
        if a.kind == attr::COOKIE {
            return a.u64().ok_or(Malformed).map(Some);
        }
    }
    Ok(None)
}

fn mac(payload: &[u8]) -> Result<[u8; 6], Malformed> {
    payload
        .get(..6)
        .ok_or(Malformed)?
        .try_into()
        .map_err(|_| Malformed)
}
