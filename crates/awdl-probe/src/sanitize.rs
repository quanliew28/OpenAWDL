//! Removal of device identifiers from collected text.

/// Replaces every colon- or dash-separated 48-bit MAC address with `<mac>`.
///
/// Partially masked addresses (as printed by some drivers) are left alone; they
/// already omit the identifying octets.
pub fn redact_macs(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < bytes.len() {
        if is_mac_at(bytes, i) {
            out.push_str("<mac>");
            i += MAC_TEXT_LEN;
        } else {
            // Copy one whole UTF-8 character.
            let ch = text[i..]
                .chars()
                .next()
                .expect("index is on a char boundary");
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

const MAC_TEXT_LEN: usize = 17;

fn is_mac_at(b: &[u8], i: usize) -> bool {
    let Some(w) = b.get(i..i + MAC_TEXT_LEN) else {
        return false;
    };
    let sep = w[2];
    if sep != b':' && sep != b'-' {
        return false;
    }
    let boundary_before = i == 0 || (!b[i - 1].is_ascii_hexdigit() && b[i - 1] != sep);
    let boundary_after = b
        .get(i + MAC_TEXT_LEN)
        .is_none_or(|c| !c.is_ascii_hexdigit() && *c != sep);
    boundary_before
        && boundary_after
        && (0..6).all(|k| {
            let o = k * 3;
            w[o].is_ascii_hexdigit() && w[o + 1].is_ascii_hexdigit() && (k == 5 || w[o + 2] == sep)
        })
}

#[cfg(test)]
mod tests {
    use super::redact_macs;

    #[test]
    fn redacts_colon_and_dash_forms() {
        assert_eq!(
            redact_macs("a 02:1A:ff:00:9b:10 b 02-1a-ff-00-9b-10"),
            "a <mac> b <mac>"
        );
    }

    #[test]
    fn leaves_masked_and_mixed_separators() {
        let s = "02:1a:ff:**:**:10 02:1a-ff:00:9b:10";
        assert_eq!(redact_macs(s), s);
    }

    #[test]
    fn leaves_longer_hex_runs() {
        let s = "00:11:22:33:44:55:66";
        assert_eq!(redact_macs(s), s);
    }

    #[test]
    fn handles_non_ascii_and_short_input() {
        assert_eq!(redact_macs("é 00:11:22:33:44:55"), "é <mac>");
        assert_eq!(redact_macs("00:11"), "00:11");
    }
}
