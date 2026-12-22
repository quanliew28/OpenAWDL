//! Rewrites the election metrics in an outgoing AWDL action frame.
//!
//! owly-awdl always advertises AWDL-8's starting metric (60), and Apple
//! devices rank masters by metric first, so a Mac (510) never follows it.
//! Overriding the metric is an experiment to see whether a Mac adopts the
//! node as master. Without RX the node follows only itself, so its master is
//! itself and both its own and its master's metric are set.

const HEADER_LEN: usize = 24;
const ACTION_HEADER_LEN: usize = 16;
const ELECTION_PARAMS: u8 = 5;
const ELECTION_PARAMS_V2: u8 = 24;

/// Sets the master and self metrics in every election TLV of an AWDL
/// action frame. Returns how many TLVs were changed; other frames are left
/// alone.
pub fn override_metric(frame: &mut [u8], metric: u32) -> usize {
    let is_awdl = frame.len() > HEADER_LEN + ACTION_HEADER_LEN
        && frame[0] == 0xd0
        && frame[HEADER_LEN..HEADER_LEN + 5] == [127, 0x00, 0x17, 0xf2, 8];
    if !is_awdl {
        return 0;
    }
    let mut off = HEADER_LEN + ACTION_HEADER_LEN;
    let mut changed = 0;
    while off + 3 <= frame.len() {
        let kind = frame[off];
        let len = usize::from(u16::from_le_bytes([frame[off + 1], frame[off + 2]]));
        let value = off + 3;
        if value + len > frame.len() {
            break;
        }
        let at: &[usize] = match kind {
            ELECTION_PARAMS => &[11, 15],
            ELECTION_PARAMS_V2 => &[20, 24],
            _ => &[],
        };
        if !at.is_empty() && at.iter().all(|&o| o + 4 <= len) {
            for &o in at {
                frame[value + o..value + o + 4].copy_from_slice(&metric.to_le_bytes());
            }
            changed += 1;
        }
        off = value + len;
    }
    changed
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(tlvs: &[(u8, Vec<u8>)]) -> Vec<u8> {
        let mut f = vec![0xd0, 0];
        f.resize(HEADER_LEN, 0);
        f.extend([127, 0x00, 0x17, 0xf2, 8, 0x10, 3, 0]);
        f.extend([0u8; 8]);
        for (t, v) in tlvs {
            f.push(*t);
            f.extend((v.len() as u16).to_le_bytes());
            f.extend(v);
        }
        f
    }

    #[test]
    fn both_election_tlvs_are_rewritten_and_parse_back() {
        let mut f = frame(&[
            (4, vec![9; 5]),
            (ELECTION_PARAMS, vec![0; 21]),
            (ELECTION_PARAMS_V2, vec![0; 40]),
        ]);
        assert_eq!(override_metric(&mut f, 600), 2);
        let v1 = HEADER_LEN + ACTION_HEADER_LEN + 3 + 5 + 3;
        let e1 = owly_awdl::tlv::ElectionParams::parse_v1(&f[v1..v1 + 21]).unwrap();
        assert_eq!((e1.master_metric, e1.self_metric), (600, 600));
        let v2 = v1 + 21 + 3;
        let e2 = owly_awdl::tlv::ElectionParams::parse_v2(&f[v2..v2 + 40]).unwrap();
        assert_eq!((e2.master_metric, e2.self_metric), (600, 600));
        assert_eq!(
            f[HEADER_LEN + ACTION_HEADER_LEN + 3],
            9,
            "other TLVs untouched"
        );
    }

    #[test]
    fn other_and_malformed_frames_are_left_alone() {
        let mut data = vec![0x08, 0, 1, 2];
        assert_eq!(override_metric(&mut data, 600), 0);
        let mut short = frame(&[(ELECTION_PARAMS, vec![0; 10])]);
        let before = short.clone();
        assert_eq!(override_metric(&mut short, 600), 0);
        assert_eq!(short, before);
        let mut cut = frame(&[(ELECTION_PARAMS_V2, vec![0; 40])]);
        cut.truncate(cut.len() - 1);
        assert_eq!(override_metric(&mut cut, 600), 0);
    }
}
