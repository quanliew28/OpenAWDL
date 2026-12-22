use super::*;

/// Encodes one attribute (with padding).
fn nla(kind: u16, payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&((NLA_HDRLEN + payload.len()) as u16).to_ne_bytes());
    v.extend_from_slice(&kind.to_ne_bytes());
    v.extend_from_slice(payload);
    v.resize(align4(v.len()), 0);
    v
}

fn nested(kind: u16, children: &[Vec<u8>]) -> Vec<u8> {
    nla(kind | 0x8000, &children.concat())
}

/// A NEW_WIPHY message body: genl header plus attributes.
fn body(children: &[Vec<u8>]) -> Vec<u8> {
    let mut b = vec![3, 1, 0, 0];
    b.extend(children.concat());
    b
}

#[test]
fn attrs_parse_and_strip_flags() {
    let buf = [nla(1, &[1, 2]), nested(7, &[nla(2, &[])])].concat();
    let got: Vec<_> = attrs(&buf).collect::<Result<_, _>>().unwrap();
    assert_eq!(got.len(), 2);
    assert_eq!(
        got[0],
        Attr {
            kind: 1,
            payload: &[1, 2]
        }
    );
    assert_eq!(got[1].kind, 7);
}

#[test]
fn attrs_reject_bad_framing() {
    // Length shorter than the header.
    assert_eq!(attrs(&[2, 0, 1, 0]).next(), Some(Err(Malformed)));
    // Length beyond the buffer.
    assert_eq!(attrs(&[9, 0, 1, 0, 0]).next(), Some(Err(Malformed)));
    // Truncated header.
    assert_eq!(attrs(&[4, 0]).next(), Some(Err(Malformed)));
    // Iteration stops after the error.
    let mut it = attrs(&[9, 0, 1, 0, 0]);
    it.next();
    assert_eq!(it.next(), None);
}

#[test]
fn unpadded_final_attribute_is_accepted() {
    let buf = [5u8, 0, 1, 0, 0xaa];
    let got: Vec<_> = attrs(&buf).collect::<Result<_, _>>().unwrap();
    assert_eq!(got[0].payload, &[0xaa]);
}

#[test]
fn request_round_trips_through_message_parser() {
    let req = request(
        GENL_ID_CTRL,
        NLM_F_REQUEST,
        7,
        CTRL_CMD_GETFAMILY,
        &[(CTRL_ATTR_FAMILY_NAME, b"nl80211\0")],
    );
    assert_eq!(req.len() % 4, 0);
    let msgs = messages(&req).unwrap();
    assert_eq!(msgs.len(), 1);
    assert_eq!(msgs[0].kind, GENL_ID_CTRL);
    assert_eq!(msgs[0].flags, NLM_F_REQUEST);
    assert_eq!(msgs[0].seq, 7);
    assert_eq!(msgs[0].body[0], CTRL_CMD_GETFAMILY);
    let a: Vec<_> = attrs(&msgs[0].body[GENL_HDRLEN..])
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(a[0].payload, b"nl80211\0");
}

#[test]
fn messages_reject_overlong_length() {
    let mut req = request(GENL_ID_CTRL, 0, 1, 0, &[]);
    req[0] = 200;
    assert_eq!(messages(&req), Err(Malformed));
}

#[test]
fn family_id_is_extracted() {
    let b = body(&[
        nla(CTRL_ATTR_FAMILY_NAME, b"nl80211\0"),
        nla(CTRL_ATTR_FAMILY_ID, &0x1cu16.to_ne_bytes()),
    ]);
    assert_eq!(family_id(&b), Ok(Some(0x1c)));
    assert_eq!(family_id(&body(&[])), Ok(None));
}

#[test]
fn split_dump_is_merged_per_wiphy() {
    let idx = nla(NL80211_ATTR_WIPHY, &0u32.to_ne_bytes());
    let part1 = body(&[
        idx.clone(),
        nla(NL80211_ATTR_WIPHY_NAME, b"phy0\0"),
        nested(
            NL80211_ATTR_SUPPORTED_IFTYPES,
            &[nla(IFTYPE_STATION, &[]), nla(IFTYPE_MONITOR, &[])],
        ),
        nla(
            NL80211_ATTR_MAX_REMAIN_ON_CHANNEL_DURATION,
            &5000u32.to_ne_bytes(),
        ),
        nla(NL80211_ATTR_OFFCHANNEL_TX_OK, &[]),
    ]);
    let part2 = body(&[
        idx,
        nested(
            NL80211_ATTR_SUPPORTED_COMMANDS,
            &[
                nla(1, &CMD_FRAME.to_ne_bytes()),
                nla(2, &CMD_REMAIN_ON_CHANNEL.to_ne_bytes()),
            ],
        ),
        nested(
            NL80211_ATTR_TX_FRAME_TYPES,
            &[nested(
                IFTYPE_STATION,
                &[nla(NL80211_ATTR_FRAME_TYPE, &STYPE_ACTION.to_ne_bytes())],
            )],
        ),
        nested(
            NL80211_ATTR_INTERFACE_COMBINATIONS,
            &[nested(
                1,
                &[
                    nested(
                        NL80211_IFACE_COMB_LIMITS,
                        &[nested(
                            1,
                            &[
                                nla(NL80211_IFACE_LIMIT_MAX, &2u32.to_ne_bytes()),
                                nested(NL80211_IFACE_LIMIT_TYPES, &[nla(IFTYPE_STATION, &[])]),
                            ],
                        )],
                    ),
                    nla(NL80211_IFACE_COMB_MAXNUM, &3u32.to_ne_bytes()),
                    nla(NL80211_IFACE_COMB_NUM_CHANNELS, &2u32.to_ne_bytes()),
                ],
            )],
        ),
        nla(NL80211_ATTR_EXT_FEATURES, &[0b0000_0010]),
    ]);
    let other = body(&[nla(NL80211_ATTR_WIPHY, &1u32.to_ne_bytes())]);

    let mut dump = WiphyDump::default();
    for b in [&part1, &other, &part2] {
        dump.push(b).unwrap();
    }
    let wiphys = dump.finish();
    assert_eq!(wiphys.len(), 2);
    let w = &wiphys[0];
    assert_eq!(w.name.as_deref(), Some("phy0"));
    assert_eq!(w.iftypes, BTreeSet::from([IFTYPE_STATION, IFTYPE_MONITOR]));
    assert_eq!(
        w.commands,
        BTreeSet::from([CMD_FRAME, CMD_REMAIN_ON_CHANNEL])
    );
    assert_eq!(
        w.tx_frame_types[&IFTYPE_STATION],
        BTreeSet::from([STYPE_ACTION])
    );
    assert_eq!(w.max_remain_on_channel_ms, Some(5000));
    assert!(w.offchannel_tx_ok);
    assert_eq!(w.combinations[0].max_interfaces, 3);
    assert_eq!(w.combinations[0].limits[0].max, 2);
    assert!(w.has_ext_feature(1) && !w.has_ext_feature(0) && !w.has_ext_feature(99));
}

#[test]
fn dump_message_without_index_is_rejected() {
    let mut dump = WiphyDump::default();
    assert_eq!(
        dump.push(&body(&[nla(NL80211_ATTR_WIPHY_NAME, b"x\0")])),
        Err(Malformed)
    );
    assert_eq!(dump.push(&[3, 1]), Err(Malformed));
}

#[test]
fn truncated_values_are_errors_not_panics() {
    let idx = nla(NL80211_ATTR_WIPHY, &0u32.to_ne_bytes());
    let short = body(&[
        idx,
        nla(NL80211_ATTR_MAX_REMAIN_ON_CHANNEL_DURATION, &[1, 2]),
    ]);
    assert_eq!(WiphyDump::default().push(&short), Err(Malformed));
}

#[test]
fn names_resolve_and_fall_back() {
    assert_eq!(iftype_name(IFTYPE_MONITOR), "MONITOR");
    assert_eq!(command_name(CMD_FRAME), "FRAME");
    assert_eq!(command_name(9999), "#9999");
    assert_eq!(ext_feature_names(&[0b1]), ["VHT_IBSS"]);
}

#[test]
fn mcast_group_is_found_by_name() {
    let group = |name: &[u8], id: u32| nested(0, &[nla(1, name), nla(2, &id.to_ne_bytes())]);
    let b = body(&[nested(
        CTRL_ATTR_MCAST_GROUPS,
        &[group(b"config\0", 4), group(b"mlme\0", 6)],
    )]);
    assert_eq!(mcast_group(&b, "mlme"), Ok(Some(6)));
    assert_eq!(mcast_group(&b, "scan"), Ok(None));
}

#[test]
fn interface_and_scan_and_events_parse() {
    use crate::ops::*;
    let b = body(&[
        nla(attr::IFINDEX, &42u32.to_ne_bytes()),
        nla(attr::IFNAME, b"awdl0\0"),
        nla(attr::IFTYPE, &IFTYPE_ADHOC.to_ne_bytes()),
        nla(attr::WIPHY, &0u32.to_ne_bytes()),
        nla(attr::MAC, &[2, 0, 0, 0, 0, 9]),
    ]);
    let i = Interface::parse(&b).unwrap().unwrap();
    assert_eq!((i.ifindex, i.name.as_str()), (42, "awdl0"));
    assert_eq!(
        (i.iftype, i.wiphy, i.mac),
        (Some(1), Some(0), Some([2, 0, 0, 0, 0, 9]))
    );
    assert_eq!(Interface::parse(&body(&[])), Ok(None));

    let bssid = [0x00, 0x25, 0x00, 0xff, 0x94, 0x73];
    let b = body(&[nested(
        attr::BSS,
        &[
            nla(1, &bssid),
            nla(2, &5745u32.to_ne_bytes()),
            nla(9, &2u32.to_ne_bytes()),
        ],
    )]);
    let s = Bss::parse(&b).unwrap().unwrap();
    assert_eq!(
        (s.bssid, s.freq, s.status),
        (bssid, Some(5745), Some(BssStatus::IbssJoined))
    );

    let mut b = body(&[
        nla(attr::IFINDEX, &42u32.to_ne_bytes()),
        nla(attr::COOKIE, &7u64.to_ne_bytes()),
        nla(attr::ACK, &[]),
    ]);
    b[0] = cmd::FRAME_TX_STATUS;
    assert_eq!(
        Event::parse(&b),
        Ok(Event::TxStatus {
            ifindex: Some(42),
            cookie: Some(7),
            ack: true
        })
    );
    assert_eq!(frame_cookie(&b), Ok(Some(7)));

    let mut b = body(&[
        nla(attr::WIPHY_FREQ, &5745u32.to_ne_bytes()),
        nla(attr::RX_SIGNAL_DBM, &(-48i32).to_ne_bytes()),
        nla(attr::FRAME, &[0xd0, 0]),
    ]);
    b[0] = cmd::FRAME;
    assert_eq!(
        Event::parse(&b),
        Ok(Event::Frame {
            ifindex: None,
            freq: Some(5745),
            signal_dbm: Some(-48),
            frame: vec![0xd0, 0]
        })
    );
    b[0] = cmd::JOIN_IBSS;
    assert_eq!(
        Event::parse(&b),
        Ok(Event::JoinIbss {
            ifindex: None,
            bssid: None
        })
    );
}

/// Arbitrary bytes must never panic any parser.
#[test]
fn parsers_survive_arbitrary_input() {
    let mut state = 0x2545_f491_4f6c_dd1du64;
    for len in 0..256usize {
        let buf: Vec<u8> = (0..len)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state as u8
            })
            .collect();
        let _ = attrs(&buf).count();
        let _ = messages(&buf);
        let _ = family_id(&buf);
        let _ = mcast_group(&buf, "mlme");
        let _ = crate::ops::Interface::parse(&buf);
        let _ = crate::ops::Bss::parse(&buf);
        let _ = crate::ops::Event::parse(&buf);
        let _ = WiphyDump::default().push(&buf);
        let _ = error_code(&buf);
    }
}
