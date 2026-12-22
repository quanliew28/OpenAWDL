#!/usr/bin/env python3
"""Unit tests for mac_awdl_log.py (stdlib only, run with -I).

    python3 -I tools/lab/test_mac_awdl_log.py
"""

import contextlib
import datetime as dt
import importlib.util
import io
import os
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = dt.datetime(2026, 12, 9, 23, 52, 45, tzinfo=dt.timezone(dt.timedelta(hours=8)))


def load_module():
    spec = importlib.util.spec_from_file_location(
        "mac_awdl_log", os.path.join(HERE, "mac_awdl_log.py")
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def stamp(offset):
    return (BASE + dt.timedelta(seconds=offset)).strftime("%Y-%m-%d %H:%M:%S.%f%z")


def line(offset, text):
    return f"{stamp(offset)} 0x1 Default 0x0 0 0 kernel: wlan0:com.apple.p2p.awdl0: {text}"


def cached(offset, q, txok):
    return line(
        offset,
        f"Cached:<02:00:00:00:00:35> txQ[{q}][BE:1,BK:0,VI:0,VO:1] txOk[{txok}]",
    )


def rxpkts(offset, rx):
    return line(offset, f"Cached:<02:00:00:00:00:35> RxPkts[{rx}]")


def stats(offset, fail, other, cumulative=False):
    c = "C: " if cumulative else ""
    return line(
        offset,
        f"p2p.stats.awdl0: Cached:<02:00:00:00:00:35> {c}"
        f"(txQ:{225 if cumulative else 8}, txFail:{fail}[7%], "
        f"txFIn:2 ms:0[0%]) txNoAck[{'0 ' * 16}] txFailOther[{other}]",
    )


def sequence(offset, slots):
    return line(offset, f"AWDL ON:[infra(48) 60%] [sdb:0] (6/149/149) [{slots}] Idle")


def trace(*lines):
    return "\n".join(lines) + "\n"


def ping(received, transmitted):
    out = [f"64 bytes from fe80::1%awdl0, icmp_seq={s} hlim=64 time=1 ms" for s in received]
    out.append(f"{transmitted} packets transmitted, {len(received)} received, x% packet loss")
    return "\n".join(out) + "\n"


class MacLogTests(unittest.TestCase):
    def setUp(self):
        self.m = load_module()
        self.seq = "149 149 149 0 0 0 0 0 6 149 149 0 0 0 0 0"
        self.slots = [149, 149, 149, 0, 0, 0, 0, 0, 6, 149, 149, 0, 0, 0, 0, 0]
        self.log = "\n".join(
            [
                sequence(0, self.seq),
                cached(1, 3, "0 1 0 0 0 0 0 0 0 1 0 0 0 0 0 0"),
                rxpkts(1, "1 0 0 0 0 0 0 0 0 1 0 0 0 0 0 0"),
                stats(12, 3, "0 0 0 0 0 0 0 0 3 0 0 0 0 0 0 0"),
                stats(18, 4, "0 0 0 0 0 0 0 0 4 0 0 0 0 0 0 0"),
                stats(22, 17, "0 0 0 0 0 0 0 0 17 0 0 0 0 0 0 0", True),
                line(22, "Cached:<02:00:00:00:00:35> C: txQ[225][BE:1,BK:0,VI:0,VO:1] "
                          "txOk[3 0 4 0 0 0 0 0 0 5 6 0 0 0 0 0]"),
                line(22, "Cached:<02:00:00:00:00:35> C: RxPkts[7 0 8 0 0 0 0 0 1 9 2 0 0 0 0 0]"),
                # After the session the Mac changes to an Infra Priority
                # sequence; the parser must keep the in-session one.
                sequence(26, "48 0 149 0 0 0 0 0 6 0 149 0 0 0 0 0"),
            ]
        )

    def test_parse_sequence_arrays_and_cumulative(self):
        log = self.m.parse_log(self.log)
        self.assertEqual(log["sequences"][0]["slots"], self.slots)
        self.assertEqual(log["stats"][-1]["fail"], 17)
        self.assertTrue(log["stats"][-1]["cumulative"])
        self.assertEqual(log["stats"][-1]["other"][8], 17)
        self.assertTrue(log["cached"][-1]["cumulative"])
        self.assertEqual(log["cached"][-1]["txok"][0], 3)
        self.assertEqual(log["cached"][-1]["txok"][9], 5)
        self.assertTrue(log["rxpkts"][-1]["cumulative"])
        self.assertEqual(log["rxpkts"][-1]["rx"][0], 7)
        self.assertEqual(log["rxpkts"][-1]["rx"][8], 1)

    def test_print_array_prints_values_not_indexes(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.m.print_array("txOk", [3, 0, 4])
        self.assertIn("  3   0   4", out.getvalue())

    def test_analyse_uses_the_in_session_sequence_and_sanitises_macs(self):
        seen = [0, 1, 2, 3, 4, 5, 6, 7, 11, 15]
        tr = trace(
            *[
                f"ev=rx t={1_000_000 + i * 1_000_000} k=req d=in id=1 seq={i} len=64 "
                "tx=02:00:00:00:00:35 sctrl=1 retry=0 amsdu=0 tsft=1 tmap=1"
                for i in seen
            ]
        )
        p = ping(seen, 17)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            result = self.m.analyse(
                self.m.parse_log(self.log), tr, p, stamp(0)
            )
        text = out.getvalue()
        self.assertEqual(result["sequence"], self.slots)
        self.assertEqual(result["cumulative"]["fail"], 17)
        self.assertIn("txFail  3", text)
        self.assertIn("txFail  4", text)
        self.assertIn("lost [8, 9, 10]", text)
        self.assertIn("lost [12, 13, 14, 16]", text)
        # No full MAC address in the output.
        self.assertNotIn("02:00:00:00:00:35", text)
        self.assertIn("..:35", text)

    def test_short_mac(self):
        self.assertEqual(self.m.short_mac("02:11:22:33:44:35"), "..:35")
        self.assertEqual(self.m.short_mac("02:00:00:00:00:aa"), "..:aa")

    def test_slot_class(self):
        self.assertEqual(self.m.slot_class(self.slots, 0), "149")
        self.assertEqual(self.m.slot_class(self.slots, 8), "6")
        self.assertEqual(self.m.slot_class(self.slots, 3), "off")

    def test_fit_times_uses_first_seen_non_retry(self):
        rxs = [
            {"seq": 0, "t": 1_000_000, "retry": 0},
            {"seq": 1, "t": 2_000_000, "retry": 0},
            {"seq": 1, "t": 2_100_000, "retry": 1},
            {"seq": 2, "t": 3_000_000, "retry": 0},
        ]
        base, interval = self.m.fit_times(rxs)
        self.assertAlmostEqual(base, 1_000_000)
        self.assertAlmostEqual(interval, 1_000_000)

    def test_ping_parser(self):
        p = self.m.parse_ping(ping([0, 2], 3))
        self.assertEqual(p["received"], [0, 2])
        self.assertEqual(p["transmitted"], 3)

    def test_phase_report_joins_requests_to_the_mac_sequence(self):
        seen = [0, 1, 2, 3, 4, 5]
        tr = trace(
            *[
                f"ev=rx t={1_000_000 + i * 1_000_000} k=req d=in id=1 seq={i} len=64 "
                "tx=02:00:00:00:00:35 sctrl=1 retry=0 amsdu=0 tsft=1 tmap=1"
                for i in seen
            ]
        )
        p = ping(seen, 10)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            result = self.m.phase_report(self.m.parse_log(self.log), tr, p)
        text = out.getvalue()
        self.assertIsNotNone(result)
        self.assertIn("phase join", text)
        self.assertIn("time since the last phone MIF", text)
        self.assertIn("over 200 ms", text)


if __name__ == "__main__":
    unittest.main()
