#!/usr/bin/env python3
"""Unit tests for bench_summarise.py (stdlib only, run with -I).

    python3 -I tools/lab/test_bench_summarise.py
"""

import importlib.util
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))


def load_module():
    spec = importlib.util.spec_from_file_location(
        "bench_summarise", os.path.join(HERE, "bench_summarise.py")
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def write(path, text):
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)


def run(sender=None, receiver=None, ok=True, sha=True, error=None, rc=0):
    def side(obj):
        out = {
            "ok": ok,
            "goodput_mbps": 2.5,
            "setup_ms": 40.0,
            "sha256_match": sha,
        }
        if obj:
            out.update(obj)
        if error:
            out["error"] = error
        return out

    return {
        "sender": side(sender),
        "receiver": side(receiver),
        "send_rc": rc,
        "recv_rc": 0,
    }


class SummaryTests(unittest.TestCase):
    def setUp(self):
        self.module = load_module()
        self.dir = tempfile.mkdtemp(prefix="bench-summary.")
        write(
            os.path.join(self.dir, "meta.txt"),
            "date=20260101-000000\n"
            "serial=0123abcd\nmodel=M2012K11AG\nfreq_mhz=5745\n"
            "session_seconds=600\nreps=2\nsizes=1024,102400\nseed=1\n"
            "host=Darwin arm64\nmode=started\nwifi_was=1\n",
        )
        entries = []
        for rep in (1, 2):
            good = run()
            good.update(
                {
                    "dir": "phone2mac",
                    "size": 1024,
                    "rep": rep,
                    "sender": {
                        "ok": True,
                        "goodput_mbps": 2.0 + rep,
                        "setup_ms": 30.0 + rep,
                        "sha256_match": True,
                    },
                    "receiver": {"ok": True, "sha256_match": True},
                }
            )
            entries.append(good)
        bad = run(error="connect timed out to aa:bb:cc:dd:ee:01", rc=1)
        bad.update({"dir": "phone2mac", "size": 102400, "rep": 1})
        entries.append(bad)
        mismatch = run(sha=False)
        mismatch.update({"dir": "mac2phone", "size": 1024, "rep": 1})
        entries.append(mismatch)
        with open(
            os.path.join(self.dir, "results.jsonl"), "w", encoding="utf-8"
        ) as f:
            for entry in entries:
                f.write(json.dumps(entry) + "\n")
        write(
            os.path.join(self.dir, "ping-phone2mac.txt"),
            "3 packets transmitted, 2 packets received, 33.3% packet loss\n"
            "16 bytes from fe80::1: icmp_seq=0 time=150.0 ms\n"
            "16 bytes from fe80::1: icmp_seq=1 time=160.0 ms\n",
        )
        write(
            os.path.join(self.dir, "ping-mac2phone.txt"),
            "3 packets transmitted, 3 received, 0% packet loss\n"
            "64 bytes from fe80::2: icmp_seq=0 time=1.0 ms\n"
            "64 bytes from fe80::2: icmp_seq=1 time=2.0 ms\n"
            "64 bytes from fe80::2: icmp_seq=2 time=3.0 ms\n",
        )
        write(
            os.path.join(self.dir, "session.log"),
            "rx: 123 frames, 0 without radiotap, 0 truncated, 0 of our own, "
            "0 AWDL frames not given to the node (timestamp quarantined), "
            "0 node inputs clamped to keep time monotonic\n"
            "netif: tap rx 10 tx 20, non-ipv6 0 runt 0 tx_full 0 tx_error 0 "
            "tx_too_big 0 peer_errors 0; outbound 5 delivered 6\n"
            "tx: queued to driver 30 {'data': 30}, errors 1 {'data: ENOBUFS': 1}, "
            "data frames not sent 0, held 0 dropped 2\n"
            "tx submit: 31 attempts, 1 failed (3%)\n"
            "timing: TX send minus decision: n=10 median=3 p95=5 p99=6 max=7 us\n"
            "timing: timer lateness: n=4 median=1 p95=2 p99=3 max=4 us\n"
            "RESULT monitor: 123 AWDL frames from 1 transmitters\n",
        )
        write(
            os.path.join(self.dir, "kernel-tx.txt"),
            "awdl-mon-tx: vdev 3 removed: sent mgmt 10 data 20; completed ok 25 "
            "no_ack 4 discard 1 other 0; stale 0; busy 9 nomem 0 submit_failed 1 "
            "not_ready 0 reg_blocked 0; lifecycle_failed 0; outstanding 0\n",
        )
        write(
            os.path.join(self.dir, "cleanup.txt"),
            "ok|awdl0 absent|\n"
            "ok|no pref-4900 rules|\n"
            "FAIL|table 100 empty|routes still present\n",
        )
        write(
            os.path.join(self.dir, "phone-samples.tsv"),
            "unix_s\tutime\tstime\trss_kb\n100\t10\t5\t2500\n110\t15\t7\t2600\n",
        )
        write(os.path.join(self.dir, "session.rc"), "0\n")

    def test_failed_runs_and_sha_mismatch_are_shown(self):
        markdown, _ = self.module.summarise(self.dir)
        self.assertIn("**FAIL**", markdown)
        self.assertIn("| phone2mac | 100 KiB | 1 |", markdown)
        self.assertIn("sender: connect timed out", markdown)
        # The mac2phone run "succeeded" but its SHA did not match.
        self.assertIn("| mac2phone | 1 KiB | 1/1 |", markdown)
        self.assertIn("0/1", markdown)
        self.assertIn("table 100 empty", markdown)

    def test_goodput_and_setup_aggregates(self):
        _, csv_text = self.module.summarise(self.dir)
        rows = csv_text.strip().splitlines()
        self.assertEqual(
            rows[0].split(",")[0:3], ["direction", "size_bytes", "size"]
        )
        phone = [r.split(",") for r in rows if r.startswith("phone2mac,1024,")][0]
        self.assertEqual(phone[3:6], ["2", "0", "2"])
        self.assertAlmostEqual(float(phone[6]), 3.0)
        self.assertAlmostEqual(float(phone[8]), 4.0)
        self.assertAlmostEqual(float(phone[11]), 31.0)
        # A failed run is still a row, with no goodput.
        failed = [r.split(",") for r in rows if r.startswith("phone2mac,102400,")][0]
        self.assertEqual(failed[3:6], ["0", "1", "1"])
        self.assertEqual(failed[6], "")

    def test_ping_and_counters_and_kernel(self):
        markdown, _ = self.module.summarise(self.dir)
        self.assertIn("| phone2mac | 3 | 2 | 33.3 | 150.00 / 155.00", markdown)
        self.assertIn("tx submit attempts/failed | 31 / 1 / 3", markdown)
        self.assertIn("| busy | 9 |", markdown)
        self.assertIn("| no_ack | 4 |", markdown)
        self.assertIn("CPU: 0.7%", markdown)

    def test_kernel_line_falls_back_to_the_session_log(self):
        os.remove(os.path.join(self.dir, "kernel-tx.txt"))
        with open(os.path.join(self.dir, "session.log"), "a", encoding="utf-8") as f:
            f.write(
                "awdl-mon-tx: vdev 3 removed: sent mgmt 1 data 2; "
                "completed ok 3 no_ack 4 discard 5 other 0; stale 0; busy 6 "
                "nomem 0 submit_failed 0 not_ready 0 reg_blocked 0; "
                "lifecycle_failed 0; outstanding 0\n"
            )
        markdown, _ = self.module.summarise(self.dir)
        self.assertIn("| busy | 6 |", markdown)
        self.assertIn("| no_ack | 4 |", markdown)

    def test_macs_are_sanitised(self):
        markdown, csv_text = self.module.summarise(self.dir)
        self.assertNotIn("aa:bb:cc:dd:ee:01", markdown)
        self.assertIn("..:01", markdown)
        self.assertNotIn("aa:bb:cc:dd:ee:01", csv_text)

    def test_missing_inputs_do_not_crash(self):
        empty = tempfile.mkdtemp(prefix="bench-summary-empty.")
        markdown, csv_text = self.module.summarise(empty)
        self.assertIn("**FAIL**", markdown)
        self.assertIn("No session summary lines found.", markdown)
        self.assertTrue(csv_text.startswith("direction,"))

    def test_writes_summary_files(self):
        rc = self.module.main([self.dir, "--out", self.dir])
        self.assertEqual(rc, 0)
        self.assertTrue(os.path.exists(os.path.join(self.dir, "summary.md")))
        self.assertTrue(os.path.exists(os.path.join(self.dir, "summary.csv")))


if __name__ == "__main__":
    unittest.main(verbosity=2)
