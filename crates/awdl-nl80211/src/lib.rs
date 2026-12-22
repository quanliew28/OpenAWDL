//! Minimal nl80211: generic-netlink framing, the wiphy capability dump, and a
//! blocking client for the few commands the lab tool sends.
//!
//! The message parsing here is pure and host-independent. The socket
//! ([`Client`], [`dump_wiphys`]) exists only on Linux and Android.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

mod names;
pub mod ops;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod socket;

#[cfg(any(target_os = "linux", target_os = "android"))]
pub use socket::{Client, DumpError, Error, dump_wiphys};

// Values from <linux/netlink.h>, <linux/genetlink.h> and <linux/nl80211.h>.
/// Netlink error/ACK message type.
pub const NLMSG_ERROR: u16 = 2;
/// End of a multipart dump.
pub const NLMSG_DONE: u16 = 3;
/// Request flag.
pub const NLM_F_REQUEST: u16 = 0x1;
/// Part of a multipart reply.
pub const NLM_F_MULTI: u16 = 0x2;
/// Ask the kernel to acknowledge the request.
pub const NLM_F_ACK: u16 = 0x4;
/// Dump-everything flag (`NLM_F_ROOT | NLM_F_MATCH`).
pub const NLM_F_DUMP: u16 = 0x300;
/// Generic-netlink controller family id.
pub const GENL_ID_CTRL: u16 = 0x10;
/// Controller command resolving a family name.
pub const CTRL_CMD_GETFAMILY: u8 = 3;
/// Controller attribute: family id (u16).
pub const CTRL_ATTR_FAMILY_ID: u16 = 1;
/// Controller attribute: family name.
pub const CTRL_ATTR_FAMILY_NAME: u16 = 2;
/// Controller attribute: nested multicast groups.
pub const CTRL_ATTR_MCAST_GROUPS: u16 = 7;
const CTRL_ATTR_MCAST_GRP_NAME: u16 = 1;
const CTRL_ATTR_MCAST_GRP_ID: u16 = 2;
/// nl80211 command reading wiphy capabilities.
pub const NL80211_CMD_GET_WIPHY: u8 = 1;
/// Asks for the wiphy dump in parts (required for large wiphys).
pub const NL80211_ATTR_SPLIT_WIPHY_DUMP: u16 = 174;

const NL80211_ATTR_WIPHY: u16 = 1;
const NL80211_ATTR_WIPHY_NAME: u16 = 2;
const NL80211_ATTR_SUPPORTED_IFTYPES: u16 = 32;
const NL80211_ATTR_SUPPORTED_COMMANDS: u16 = 50;
const NL80211_ATTR_TX_FRAME_TYPES: u16 = 99;
const NL80211_ATTR_RX_FRAME_TYPES: u16 = 100;
const NL80211_ATTR_FRAME_TYPE: u16 = 101;
const NL80211_ATTR_OFFCHANNEL_TX_OK: u16 = 108;
const NL80211_ATTR_MAX_REMAIN_ON_CHANNEL_DURATION: u16 = 111;
const NL80211_ATTR_INTERFACE_COMBINATIONS: u16 = 120;
const NL80211_ATTR_SOFTWARE_IFTYPES: u16 = 121;
const NL80211_ATTR_EXT_FEATURES: u16 = 217;
const NL80211_IFACE_LIMIT_MAX: u16 = 1;
const NL80211_IFACE_LIMIT_TYPES: u16 = 2;
const NL80211_IFACE_COMB_LIMITS: u16 = 1;
const NL80211_IFACE_COMB_MAXNUM: u16 = 2;
const NL80211_IFACE_COMB_NUM_CHANNELS: u16 = 4;

/// `NL80211_IFTYPE_STATION`.
pub const IFTYPE_STATION: u16 = 2;
/// `NL80211_IFTYPE_MONITOR`.
pub const IFTYPE_MONITOR: u16 = 6;
/// `NL80211_IFTYPE_P2P_DEVICE`.
pub const IFTYPE_P2P_DEVICE: u16 = 10;
/// Frame-control value of an 802.11 action frame (type 0, subtype 13).
pub const STYPE_ACTION: u16 = 0x00d0;
/// `NL80211_CMD_REMAIN_ON_CHANNEL`.
pub const CMD_REMAIN_ON_CHANNEL: u32 = 55;
/// `NL80211_CMD_FRAME`.
pub const CMD_FRAME: u32 = 59;

const NLA_HDRLEN: usize = 4;
const NLA_TYPE_MASK: u16 = 0x3fff;
/// Size of `struct nlmsghdr`.
pub const NLMSG_HDRLEN: usize = 16;
/// Size of `struct genlmsghdr`.
pub const GENL_HDRLEN: usize = 4;

/// Input that does not follow netlink framing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Malformed;

impl std::fmt::Display for Malformed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("malformed netlink data")
    }
}

impl std::error::Error for Malformed {}

/// One netlink attribute.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Attr<'a> {
    /// Attribute type, with the nested and byte-order flags removed.
    pub kind: u16,
    /// Payload, without header or padding.
    pub payload: &'a [u8],
}

impl Attr<'_> {
    /// The payload as a native-endian `u16`.
    pub fn u16(&self) -> Option<u16> {
        Some(u16::from_ne_bytes(self.payload.get(..2)?.try_into().ok()?))
    }

    /// The payload as a native-endian `u32`.
    pub fn u32(&self) -> Option<u32> {
        Some(u32::from_ne_bytes(self.payload.get(..4)?.try_into().ok()?))
    }

    /// The payload as a native-endian `u64`.
    pub fn u64(&self) -> Option<u64> {
        Some(u64::from_ne_bytes(self.payload.get(..8)?.try_into().ok()?))
    }

    /// The payload as a NUL-terminated string.
    pub fn string(&self) -> String {
        let raw = self.payload.split(|&b| b == 0).next().unwrap_or_default();
        String::from_utf8_lossy(raw).into_owned()
    }
}

/// Iterates over a buffer of attributes. Yields one `Err` and stops on bad framing.
#[derive(Debug, Clone)]
pub struct Attrs<'a> {
    rest: &'a [u8],
}

/// Attributes packed in `buf`.
pub fn attrs(buf: &[u8]) -> Attrs<'_> {
    Attrs { rest: buf }
}

impl<'a> Iterator for Attrs<'a> {
    type Item = Result<Attr<'a>, Malformed>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.rest.is_empty() {
            return None;
        }
        let parsed = (|| {
            let len = usize::from(u16::from_ne_bytes(self.rest.get(..2)?.try_into().ok()?));
            let kind = u16::from_ne_bytes(self.rest.get(2..4)?.try_into().ok()?);
            let payload = self.rest.get(NLA_HDRLEN..len)?;
            // The final attribute may omit its padding.
            let advance = align4(len).min(self.rest.len());
            Some((
                Attr {
                    kind: kind & NLA_TYPE_MASK,
                    payload,
                },
                advance,
            ))
        })();
        match parsed {
            Some((attr, advance)) if advance >= NLA_HDRLEN => {
                self.rest = &self.rest[advance..];
                Some(Ok(attr))
            }
            _ => {
                self.rest = &[];
                Some(Err(Malformed))
            }
        }
    }
}

pub(crate) const fn align4(n: usize) -> usize {
    (n + 3) & !3
}

/// One netlink message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Message<'a> {
    /// `nlmsg_type`: a family id, `NLMSG_ERROR` or `NLMSG_DONE`.
    pub kind: u16,
    /// `nlmsg_flags`.
    pub flags: u16,
    /// `nlmsg_seq`: the request's for replies, 0 for unsolicited events.
    pub seq: u32,
    /// Everything after the 16-byte netlink header.
    pub body: &'a [u8],
}

/// Splits a datagram from a netlink socket into messages.
pub fn messages(buf: &[u8]) -> Result<Vec<Message<'_>>, Malformed> {
    let mut out = Vec::new();
    let mut rest = buf;
    while rest.len() >= NLMSG_HDRLEN {
        let len = u32::from_ne_bytes(rest[..4].try_into().map_err(|_| Malformed)?) as usize;
        let kind = u16::from_ne_bytes(rest[4..6].try_into().map_err(|_| Malformed)?);
        let flags = u16::from_ne_bytes(rest[6..8].try_into().map_err(|_| Malformed)?);
        let seq = u32::from_ne_bytes(rest[8..12].try_into().map_err(|_| Malformed)?);
        if len < NLMSG_HDRLEN || len > rest.len() {
            return Err(Malformed);
        }
        out.push(Message {
            kind,
            flags,
            seq,
            body: &rest[NLMSG_HDRLEN..len],
        });
        rest = &rest[align4(len).min(rest.len())..];
    }
    if rest.is_empty() {
        Ok(out)
    } else {
        Err(Malformed)
    }
}

/// Builds one generic-netlink request.
pub fn request(family: u16, flags: u16, seq: u32, cmd: u8, attrs: &[(u16, &[u8])]) -> Vec<u8> {
    let mut msg = vec![0u8; NLMSG_HDRLEN];
    msg.extend_from_slice(&[cmd, 1, 0, 0]); // genlmsghdr: cmd, version, reserved
    for (kind, payload) in attrs {
        let len = NLA_HDRLEN + payload.len();
        let len16 = u16::try_from(len).expect("attribute fits in u16");
        msg.extend_from_slice(&len16.to_ne_bytes());
        msg.extend_from_slice(&kind.to_ne_bytes());
        msg.extend_from_slice(payload);
        msg.resize(align4(msg.len()), 0);
    }
    let total = u32::try_from(msg.len()).expect("request fits in u32");
    msg[0..4].copy_from_slice(&total.to_ne_bytes());
    msg[4..6].copy_from_slice(&family.to_ne_bytes());
    msg[6..8].copy_from_slice(&flags.to_ne_bytes());
    msg[8..12].copy_from_slice(&seq.to_ne_bytes());
    // nlmsg_pid stays 0: the kernel addresses replies by socket.
    msg
}

/// The negated errno carried by an `NLMSG_ERROR` body (0 is an ACK).
pub fn error_code(body: &[u8]) -> Result<i32, Malformed> {
    Ok(i32::from_ne_bytes(
        body.get(..4)
            .ok_or(Malformed)?
            .try_into()
            .map_err(|_| Malformed)?,
    ))
}

/// The nl80211 family id in a `CTRL_CMD_NEWFAMILY` reply body.
pub fn family_id(body: &[u8]) -> Result<Option<u16>, Malformed> {
    for attr in attrs(body.get(GENL_HDRLEN..).ok_or(Malformed)?) {
        let attr = attr?;
        if attr.kind == CTRL_ATTR_FAMILY_ID {
            return attr.u16().ok_or(Malformed).map(Some);
        }
    }
    Ok(None)
}

/// The id of multicast group `name` in a `CTRL_CMD_NEWFAMILY` reply body.
pub fn mcast_group(body: &[u8], name: &str) -> Result<Option<u32>, Malformed> {
    for attr in attrs(body.get(GENL_HDRLEN..).ok_or(Malformed)?) {
        let attr = attr?;
        if attr.kind != CTRL_ATTR_MCAST_GROUPS {
            continue;
        }
        for group in attrs(attr.payload) {
            let (mut grp_name, mut grp_id) = (None, None);
            for field in attrs(group?.payload) {
                let field = field?;
                match field.kind {
                    CTRL_ATTR_MCAST_GRP_NAME => grp_name = Some(field.string()),
                    CTRL_ATTR_MCAST_GRP_ID => grp_id = field.u32(),
                    _ => {}
                }
            }
            if grp_name.as_deref() == Some(name) {
                return grp_id.ok_or(Malformed).map(Some);
            }
        }
    }
    Ok(None)
}

/// The generic-netlink command of a message body.
pub fn genl_cmd(body: &[u8]) -> Option<u8> {
    body.first().copied()
}

/// The attributes of a generic-netlink message body (after its header).
pub fn genl_attrs(body: &[u8]) -> Attrs<'_> {
    attrs(body.get(GENL_HDRLEN..).unwrap_or_default())
}

/// An interface combination the driver allows.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Combination {
    /// Per-type limits: at most `max` interfaces drawn from `iftypes`.
    pub limits: Vec<Limit>,
    /// Total interfaces in the combination.
    pub max_interfaces: u32,
    /// Distinct channels usable at once.
    pub num_channels: u32,
}

/// One limit within a [`Combination`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Limit {
    /// How many interfaces of these types.
    pub max: u32,
    /// Interface types (nl80211 numbers).
    pub iftypes: BTreeSet<u16>,
}

/// What one wireless PHY advertises.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Wiphy {
    /// `NL80211_ATTR_WIPHY`.
    pub index: u32,
    /// Name such as `phy0`.
    pub name: Option<String>,
    /// Interface types that can be created.
    pub iftypes: BTreeSet<u16>,
    /// Interface types handled in software.
    pub software_iftypes: BTreeSet<u16>,
    /// nl80211 commands the driver implements.
    pub commands: BTreeSet<u32>,
    /// Per interface type, management frame subtypes userspace may send.
    pub tx_frame_types: BTreeMap<u16, BTreeSet<u16>>,
    /// Per interface type, management frame subtypes userspace may register for.
    pub rx_frame_types: BTreeMap<u16, BTreeSet<u16>>,
    /// Longest remain-on-channel the driver accepts.
    pub max_remain_on_channel_ms: Option<u32>,
    /// Whether frames may be sent off the operating channel.
    pub offchannel_tx_ok: bool,
    /// Allowed interface combinations.
    pub combinations: Vec<Combination>,
    /// `NL80211_ATTR_EXT_FEATURES` bitmap.
    pub ext_features: Vec<u8>,
}

impl Wiphy {
    /// Whether extended feature `index` is set.
    pub fn has_ext_feature(&self, index: usize) -> bool {
        self.ext_features
            .get(index / 8)
            .is_some_and(|b| b & (1 << (index % 8)) != 0)
    }

    /// Folds one `NEW_WIPHY` message (one part of a split dump) into `self`.
    fn merge(&mut self, attrs_buf: &[u8]) -> Result<(), Malformed> {
        for attr in attrs(attrs_buf) {
            let attr = attr?;
            match attr.kind {
                NL80211_ATTR_WIPHY_NAME => self.name = Some(attr.string()),
                NL80211_ATTR_SUPPORTED_IFTYPES => self.iftypes.extend(flag_set(attr.payload)?),
                NL80211_ATTR_SOFTWARE_IFTYPES => {
                    self.software_iftypes.extend(flag_set(attr.payload)?)
                }
                NL80211_ATTR_SUPPORTED_COMMANDS => {
                    for cmd in attrs(attr.payload) {
                        self.commands.insert(cmd?.u32().ok_or(Malformed)?);
                    }
                }
                NL80211_ATTR_TX_FRAME_TYPES => frame_types(attr.payload, &mut self.tx_frame_types)?,
                NL80211_ATTR_RX_FRAME_TYPES => frame_types(attr.payload, &mut self.rx_frame_types)?,
                NL80211_ATTR_MAX_REMAIN_ON_CHANNEL_DURATION => {
                    self.max_remain_on_channel_ms = Some(attr.u32().ok_or(Malformed)?)
                }
                NL80211_ATTR_OFFCHANNEL_TX_OK => self.offchannel_tx_ok = true,
                NL80211_ATTR_INTERFACE_COMBINATIONS => {
                    for comb in attrs(attr.payload) {
                        self.combinations.push(combination(comb?.payload)?);
                    }
                }
                NL80211_ATTR_EXT_FEATURES => self.ext_features = attr.payload.to_vec(),
                _ => {}
            }
        }
        Ok(())
    }
}

/// Attribute types present in a nested set of flag attributes.
fn flag_set(buf: &[u8]) -> Result<BTreeSet<u16>, Malformed> {
    attrs(buf).map(|a| a.map(|a| a.kind)).collect()
}

fn frame_types(buf: &[u8], into: &mut BTreeMap<u16, BTreeSet<u16>>) -> Result<(), Malformed> {
    for per_iftype in attrs(buf) {
        let per_iftype = per_iftype?;
        let set = into.entry(per_iftype.kind).or_default();
        for frame in attrs(per_iftype.payload) {
            let frame = frame?;
            if frame.kind == NL80211_ATTR_FRAME_TYPE {
                set.insert(frame.u16().ok_or(Malformed)?);
            }
        }
    }
    Ok(())
}

fn combination(buf: &[u8]) -> Result<Combination, Malformed> {
    let mut comb = Combination::default();
    for attr in attrs(buf) {
        let attr = attr?;
        match attr.kind {
            NL80211_IFACE_COMB_LIMITS => {
                for lim in attrs(attr.payload) {
                    let mut limit = Limit::default();
                    for field in attrs(lim?.payload) {
                        let field = field?;
                        match field.kind {
                            NL80211_IFACE_LIMIT_MAX => limit.max = field.u32().ok_or(Malformed)?,
                            NL80211_IFACE_LIMIT_TYPES => limit.iftypes = flag_set(field.payload)?,
                            _ => {}
                        }
                    }
                    comb.limits.push(limit);
                }
            }
            NL80211_IFACE_COMB_MAXNUM => comb.max_interfaces = attr.u32().ok_or(Malformed)?,
            NL80211_IFACE_COMB_NUM_CHANNELS => comb.num_channels = attr.u32().ok_or(Malformed)?,
            _ => {}
        }
    }
    Ok(comb)
}

/// Accumulates the messages of a (possibly split) `GET_WIPHY` dump.
#[derive(Debug, Default)]
pub struct WiphyDump {
    by_index: BTreeMap<u32, Wiphy>,
}

impl WiphyDump {
    /// Adds the body (generic-netlink header onward) of one nl80211 message.
    pub fn push(&mut self, body: &[u8]) -> Result<(), Malformed> {
        let attrs_buf = body.get(GENL_HDRLEN..).ok_or(Malformed)?;
        let index = attrs(attrs_buf)
            .filter_map(Result::ok)
            .find(|a| a.kind == NL80211_ATTR_WIPHY)
            .and_then(|a| a.u32())
            .ok_or(Malformed)?;
        let wiphy = self.by_index.entry(index).or_insert_with(|| Wiphy {
            index,
            ..Wiphy::default()
        });
        wiphy.merge(attrs_buf)
    }

    /// The wiphys seen, in index order.
    pub fn finish(self) -> Vec<Wiphy> {
        self.by_index.into_values().collect()
    }
}

fn name_of(table: &[(u32, &'static str)], value: u32) -> String {
    match table.binary_search_by_key(&value, |&(v, _)| v) {
        Ok(i) => table[i].1.to_owned(),
        Err(_) => format!("#{value}"),
    }
}

/// nl80211 name of an interface type, such as `MONITOR`.
pub fn iftype_name(t: u16) -> String {
    name_of(names::IFTYPES, t.into())
}

/// nl80211 name of a command, such as `FRAME`.
pub fn command_name(c: u32) -> String {
    name_of(names::COMMANDS, c)
}

/// Names of the extended features set in `bitmap`.
pub fn ext_feature_names(bitmap: &[u8]) -> Vec<String> {
    (0..bitmap.len() * 8)
        .filter(|&i| bitmap[i / 8] & (1 << (i % 8)) != 0)
        .map(|i| name_of(names::EXT_FEATURES, i as u32))
        .collect()
}

#[cfg(test)]
mod tests;
