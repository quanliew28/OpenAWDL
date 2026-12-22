#!/usr/bin/env python3
"""Unit tests for icmp_trace.py (stdlib only, run with -I).

    python3 -I tools/lab/test_icmp_trace.py
"""

import importlib.util
import os
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))


def load_module():
    spec = importlib.util.spec_from_file_location(
        "icmp_trace", os.path.join(HERE, "icmp_trace.py")
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def ev(name, t, kind="req", side="in", ident=0x1234, seq=0, **fields):
    parts = [f"ev={name}", f"t={t}", f"k={kind}", f"d={side}", f"id={ident}", f"seq={seq}"]
    for key, value in fields.items():
        parts.append(f"{key}={value}")
    return " ".join(parts)


def trace(*lines):
    return "\n".join(lines) + "\n"


def ping(seqs, transmitted=None, timeouts=()):
    out = []
    for seq in seqs:
        out.append(f"16 bytes from fe80::1%awdl0, icmp_seq={seq} hlim=64 time=1.5 ms")
    for seq in timeouts:
        out.append(f"Request timeout for icmp_seq {seq}")
    if transmitted is not None:
        out.append(
            f"{transmitted} packets transmitted, {len(seqs)} packets received, "
            f"{100.0 * (transmitted - len(seqs)) / transmitted:.1f}% packet loss"
        )
    return "\n".join(out) + "\n"


class TraceTests(unittest.TestCase):
    def setUp(self):
        self.m = load_module()

    def groups(self, text):
        events, start, end, bad = self.m.parse_trace(text)
        return events, self.m.build_groups(events), start, end, bad

    def loss_counts(self, text, ping_text=None):
        events, groups, _, _, _ = self.groups(text)
        subset = [g for g in groups.values() if g["dir"] == "mac2phone"]
        ping_data = self.m.parse_ping(ping_text) if ping_text is not None else None
        rows, losses, reasons = self.m.loss_table(subset, ping_data, "mac2phone")
        return rows, losses, reasons

    def test_parse_and_direction(self):
        text = trace(
            ev("rx", 10, kind="req", side="in", seq=0),
            ev("tap_read", 20, kind="req", side="out", seq=0),
            ev("rx", 30, kind="rep", side="in", seq=0),
            ev("tap_read", 40, kind="rep", side="out", seq=0),
        )
        events, groups, _, _, bad = self.groups(text)
        self.assertEqual(bad, 0)
        self.assertEqual(len(events), 4)
        self.assertEqual(events[0]["t"], 10)
        self.assertEqual(self.m.direction(events[0]), "mac2phone")
        self.assertEqual(self.m.direction(events[1]), "phone2mac")
        self.assertEqual(self.m.direction(events[2]), "phone2mac")
        self.assertEqual(self.m.direction(events[3]), "mac2phone")

    def test_malformed_lines_are_counted_not_fatal(self):
        events, groups, _, _, bad = self.groups(
            "not a trace line\n"
            + ev("rx", 1, seq=0)
            + "\n# a comment\n"
            + "ev=rx t=2 k=req d=in id=1 seq=0 extra-without-equals\n"
        )
        self.assertEqual(bad, 1)
        self.assertEqual(len(events), 2)

    def test_each_loss_stage_is_named(self):
        text = trace(
            # seq 1: rx only -> lost before deliver
            ev("rx", 100, seq=1),
            # seq 2: rx + deliver -> lost before the reply is read
            ev("rx", 200, seq=2),
            ev("deliver", 210, seq=2, r="ok"),
            # seq 3: + tap_read -> lost before the node decides
            ev("rx", 300, seq=3),
            ev("deliver", 310, seq=3, r="ok"),
            ev("tap_read", 320, kind="rep", side="out", seq=3),
            # seq 4: + tx -> lost in the held queue / pacer
            ev("rx", 400, seq=4),
            ev("deliver", 410, seq=4, r="ok"),
            ev("tap_read", 420, kind="rep", side="out", seq=4),
            ev("tx", 430, kind="rep", side="out", seq=4, at=430, wait=0, path="held"),
            # seq 5: a failed submission
            ev("rx", 500, seq=5),
            ev("deliver", 510, seq=5, r="ok"),
            ev("tap_read", 520, kind="rep", side="out", seq=5),
            ev("tx", 530, kind="rep", side="out", seq=5, at=530, wait=0, path="pace"),
            ev("sub", 531, kind="rep", side="out", seq=5, ok=0, err="EINVAL"),
            # seq 6: submitted, but the Mac reported no reply
            ev("rx", 600, seq=6),
            ev("deliver", 610, seq=6, r="ok"),
            ev("tap_read", 620, kind="rep", side="out", seq=6),
            ev("tx", 630, kind="rep", side="out", seq=6, at=630, wait=0, path="pace"),
            ev("sub", 631, kind="rep", side="out", seq=6, ok=1),
        )
        rows, losses, reasons = self.loss_counts(text, ping([], transmitted=7))
        self.assertEqual(losses["before_rx"], 1)  # seq 0 never seen
        self.assertEqual(losses["rx->deliver"], 1)
        self.assertEqual(losses["deliver->tap_read"], 1)
        self.assertEqual(losses["tap_read->tx"], 1)
        self.assertEqual(losses["tx->submit"], 1)
        self.assertEqual(losses["submit_failed"], 1)
        self.assertEqual(losses["after_submit"], 1)
        self.assertEqual(reasons["submit:EINVAL"], 1)
        by_seq = {row[0]: row[3] for row in rows}
        self.assertEqual(by_seq[0], "never seen")
        self.assertEqual(by_seq[3], "tap_read->tx")
        self.assertEqual(by_seq[5], "submit_failed")
        self.assertEqual(by_seq[6], "after_submit")

    def test_a_complete_exchange_has_no_loss(self):
        text = trace(
            ev("rx", 100, seq=0),
            ev("deliver", 110, seq=0, r="ok"),
            ev("tap_read", 120, kind="rep", side="out", seq=0),
            ev("tx", 130, kind="rep", side="out", seq=0, at=120, wait=0, path="pace"),
            ev("sub", 131, kind="rep", side="out", seq=0, ok=1),
        )
        rows, losses, _ = self.loss_counts(text, ping([0], transmitted=1))
        self.assertEqual(losses["none"], 1)
        self.assertEqual(rows[0][2], "submit")
        self.assertTrue(rows[0][4])

    def test_phone_to_mac_control_stage_order(self):
        text = trace(
            ev("tap_read", 100, kind="req", side="out", seq=0),
            ev("tx", 110, kind="req", side="out", seq=0, at=110, wait=0, path="pace"),
            ev("sub", 111, kind="req", side="out", seq=0, ok=1),
            ev("rx", 200, kind="rep", side="in", seq=0),
            ev("deliver", 210, kind="rep", side="in", seq=0, r="ok"),
        )
        _, groups, _, _, _ = self.groups(text)
        subset = [g for g in groups.values() if g["dir"] == "phone2mac"]
        rows, losses, _ = self.m.loss_table(subset, self.m.parse_ping(ping([0], 1)), "phone2mac")
        self.assertEqual(losses["none"], 1)
        self.assertEqual(rows[0][2], "deliver")

    def test_wait_histogram_uses_the_awdl_windows(self):
        counts, missing = self.m.histogram(
            [0, 500, 2_000, 10_000, 20_000, 70_000, 2_000_000, None]
        )
        self.assertEqual(counts[0], 1)  # 0
        self.assertEqual(counts[1], 1)  # 1 us - 1 ms
        self.assertEqual(counts[2], 1)  # 1 - 4 ms
        self.assertEqual(counts[3], 1)  # 4 - 16 ms (one availability window)
        self.assertEqual(counts[4], 1)  # 16 - 64 ms (one sequence slot)
        self.assertEqual(counts[5], 1)  # 64 ms - 1 s
        self.assertEqual(counts[6], 1)  # > 1 s
        self.assertEqual(missing, 1)

    def test_duplicate_retries_are_counted(self):
        text = trace(
            ev("rx", 100, seq=0, retry=0),
            ev("rx", 150, seq=0, retry=1),
            ev("deliver", 160, seq=0, r="ok"),
        )
        _, groups, _, _, _ = self.groups(text)
        group = next(iter(groups.values()))
        self.assertEqual(group["dups"], 1)
        self.assertEqual(group["counts"]["rx"], 2)

    def test_ping_parsing_macos_and_toybox(self):
        mac = ping([0, 2], transmitted=3)
        parsed = self.m.parse_ping(mac)
        self.assertEqual(parsed["received"], [0, 2])
        self.assertEqual(parsed["transmitted"], 3)
        toybox = (
            "PING fe80::1 (fe80::1) 56 data bytes\n"
            "64 bytes from fe80::1: icmp_seq=1 ttl=64 time=2.1 ms\n"
            "2 packets transmitted, 1 received, 50% packet loss\n"
        )
        parsed = self.m.parse_ping(toybox)
        self.assertEqual(parsed["received"], [1])
        self.assertEqual(parsed["transmitted"], 2)

    def test_radio_timestamp_to_delivery_delay(self):
        text = trace(
            ev("rx", 100, seq=0, tmap=50),
            ev("deliver", 120, seq=0, r="ok"),
        )
        _, groups, _, _, _ = self.groups(text)
        delays = self.m.delays(list(groups.values()))
        self.assertEqual(delays["rx_map->deliver"], [70])

    def test_keepalive_echo_is_ignored(self):
        text = trace(
            ev("rx", 100, seq=0),
            ev("deliver", 110, seq=0, r="ok"),
            ev("tx", 50, kind="req", side="out", ident=0x4B41, seq=0, at=50, wait=0, path="pace"),
            ev("sub", 51, kind="req", side="out", ident=0x4B41, seq=0, ok=1),
            ev("rx", 60, kind="rep", side="in", ident=0x4B41, seq=0),
            ev("deliver", 61, kind="rep", side="in", ident=0x4B41, seq=0, r="ok"),
        )
        events, groups, _, _, _ = self.groups(text)
        self.assertTrue(all(e.get("id") != 0x4B41 for e in events))
        self.assertTrue(all(g["id"] != 0x4B41 for g in groups.values()))
        self.assertEqual(len(events), 2)
        self.assertEqual(len(groups), 1)

    def test_neighbour_echo_does_not_mask_control_ping_losses(self):
        # The node's own neighbour echo (id 0x4f77) shares sequence numbers
        # with the phone ping (id 1). Its reply is deliberately not delivered
        # (node.rs suppresses echo replies to its own ECHO_ID); the control
        # ping's own reply at seq 2 is the real rx->deliver loss.
        text = trace(
            ev("tap_read", 100, kind="req", side="out", ident=1, seq=1),
            ev("tx", 110, kind="req", side="out", ident=1, seq=1, at=110, wait=0, path="pace"),
            ev("sub", 111, kind="req", side="out", ident=1, seq=1, ok=1),
            ev("rx", 200, kind="rep", side="in", ident=1, seq=1),
            ev("deliver", 210, kind="rep", side="in", ident=1, seq=1, r="ok"),
            ev("tap_read", 300, kind="req", side="out", ident=1, seq=2),
            ev("tx", 310, kind="req", side="out", ident=1, seq=2, at=310, wait=0, path="pace"),
            ev("sub", 311, kind="req", side="out", ident=1, seq=2, ok=1),
            ev("rx", 400, kind="rep", side="in", ident=1, seq=2),
            ev("tx", 150, kind="req", side="out", ident=0x4F77, seq=1, at=150, wait=0, path="pace"),
            ev("sub", 151, kind="req", side="out", ident=0x4F77, seq=1, ok=1),
            ev("rx", 250, kind="rep", side="in", ident=0x4F77, seq=1),
        )
        _, groups, _, _, _ = self.groups(text)
        subset = [g for g in groups.values() if g["dir"] == "phone2mac"]
        rows, losses, _ = self.m.loss_table(
            subset, self.m.parse_ping(ping([1], 3)), "phone2mac"
        )
        self.assertEqual(self.m.dominant_id(subset, "phone2mac"), 1)
        by_seq = {row[0]: row[3] for row in rows}
        self.assertEqual(by_seq[1], "none")
        self.assertEqual(by_seq[2], "rx->deliver")
        self.assertEqual(losses["rx->deliver"], 1)

    def test_pacer_aggregate_events_are_parsed_and_printed(self):
        text = trace(
            ev("rx", 100, seq=0),
            ev("deliver", 110, seq=0, r="ok"),
            ev("tap_read", 120, kind="rep", side="out", seq=0),
            ev("tx", 130, kind="rep", side="out", seq=0, at=130, wait=700_000, path="pace"),
            "ev=pace t=140 expired=1 queue_full=0 no_peer=0 permanent=0 retries=0 retried=0",
        )
        events, groups, _, _, _ = self.groups(text)
        self.assertIn("ev=pace", text)
        output = self.m.summarise(events, groups, None, None, "trace.txt")
        self.assertIn("pacer events", output)
        self.assertIn("expired=1", output)

    def test_trace_only_without_ping_uses_seen_sequences(self):
        text = trace(
            ev("rx", 100, seq=0),
            ev("deliver", 110, seq=0, r="ok"),
            ev("rx", 200, seq=4),
        )
        rows, losses, _ = self.loss_counts(text)
        self.assertEqual([row[0] for row in rows], [0, 4])
        self.assertEqual(losses["deliver->tap_read"], 1)
        self.assertEqual(losses["rx->deliver"], 1)


if __name__ == "__main__":
    unittest.main()
