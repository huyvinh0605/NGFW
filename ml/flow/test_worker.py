"""Run: python -m unittest discover -s ml/flow"""
import json
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

import joblib

sys.path.insert(0, str(Path(__file__).resolve().parent))
import score_eve as SE
import worker as W

BASE = 1767225600   # 2026-01-01T00:00:00Z, the start of a window


def flow(fid, src, port, at, answered=True, dst="10.0.0.5"):
    return (json.dumps({"event_type": "flow", "flow_id": fid, "src_ip": src, "src_port": 40000 + fid, "dest_ip": dst, "dest_port": port,
                        "proto": "TCP", "flow": {"pkts_toclient": int(answered), "state": "closed" if answered else "new",
                                                 "start": W.utc(BASE + at).replace("+00:00", ".000000+0000")}}) + "\n").encode()


def scan(src="10.0.1.9", n=60, first=1, dst="10.0.0.5"):
    return [flow(first + i, src, 1000 + i, i * 50 // n, dst=dst) for i in range(n)]


class WindowsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bundle = joblib.load(SE.DEFAULT_MODEL)

    def windows(self, **kw):
        return W.Windows(self.bundle, "m", **{"grace": 90, "retention": 900, **kw})

    def feed(self, w, lines, now=BASE):
        for line in lines:
            w.add("ids", line, now)

    def test_one_event_per_source_after_grace(self):
        w = self.windows()
        alert = json.dumps({"event_type": "alert", "flow_id": 3, "alert": {"signature_id": 9000002, "signature": "LOCAL"}}).encode()
        self.feed(w, [alert] + scan() + [flow(500, "10.0.0.7", 443, 5, dst="10.0.0.8")])
        self.assertEqual(w.due(BASE + 149), [])
        events = w.due(BASE + 150)
        self.assertEqual([e["src_ip"] for e in events], ["10.0.1.9"])
        ml = events[0]["ml"]
        self.assertEqual((ml["flows"], ml["dest_ports"], ml["dest_ips"], ml["suricata_alerted"]), (60, 60, 1, True))
        self.assertGreaterEqual(ml["confidence"], round(self.bundle["threshold"], 4))
        self.assertEqual(w.due(BASE + 200), [])

    def test_late_flows_are_rescored_without_repeating_a_source(self):
        w = self.windows()
        self.feed(w, scan())
        self.assertEqual(len(w.due(BASE + 150)), 1)
        self.feed(w, scan("10.0.1.8", first=200, dst="10.0.0.6") + [flow(400, "10.0.1.9", 1000, 5)], BASE + 160)
        self.assertEqual(w.due(BASE + 161), [])      # rate limited
        self.assertEqual([e["src_ip"] for e in w.due(BASE + 181)], ["10.0.1.8"])

    def test_retention_and_bad_lines(self):
        w = self.windows()
        self.feed(w, [b"{", b"[]\n", b'{"event_type":"flow"}\n'])
        self.assertEqual(w.skipped["malformed"], 3)
        self.feed(w, scan())
        w.due(BASE + 961)
        self.assertFalse(w.rows or w.dirty or w.emitted or w.scored_at)
        self.feed(w, scan(), BASE + 961)
        self.assertEqual((w.skipped["late"], w.rows), (60, {}))

    def test_flow_cap(self):
        limit, W.MAX_FLOWS_PER_WINDOW = W.MAX_FLOWS_PER_WINDOW, 10
        try:
            w = self.windows()
            self.feed(w, scan())
        finally:
            W.MAX_FLOWS_PER_WINDOW = limit
        self.assertEqual((len(w.rows[BASE // 60]), w.skipped["over_limit"]), (10, 50))


class FilesTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)

    def test_tail_partial_line_rotation_and_truncation(self):
        p = self.dir / "eve.json"
        t = W.Tail(p)
        self.addCleanup(lambda: t.fh and t.fh.close())
        self.assertEqual(list(t.lines()), [])
        p.write_bytes(b"a\nb")
        self.assertEqual(list(t.lines()), [b"a\n"])
        with p.open("ab") as old:
            old.write(b"b\n")
            p.rename(self.dir / "eve.json.1")
            old.write(b"c\n")
            old.flush()
            self.assertEqual(list(t.lines()), [b"bb\n", b"c\n"])
            old.write(b"d\n")
        p.write_bytes(b"e\nf\n")
        self.assertEqual(list(t.lines()), [b"d\n", b"e\n", b"f\n"])
        p.write_bytes(b"g\n")
        self.assertEqual(list(t.lines()), [b"g\n"])

    def test_output_remembers_and_rotates(self):
        o = W.Output(self.dir / "events.json")
        self.assertEqual(list(o.emitted()), [])
        o.write([{"event_type": "stats"}, {"event_type": "ml", "src_ip": "10.0.1.9", "ml": {"window_start": W.utc(BASE)}}])
        self.assertEqual(list(o.emitted()), [(BASE // 60, "10.0.1.9")])
        limit, W.MAX_OUTPUT_BYTES = W.MAX_OUTPUT_BYTES, 10
        self.addCleanup(setattr, W, "MAX_OUTPUT_BYTES", limit)
        o.write([{"event_type": "stats"}])
        self.assertEqual(sorted(p.name for p in self.dir.iterdir()), ["events.json.1"])

    def test_service_follows_a_live_file(self):
        """The real process, live clock, zero grace: a scan in the previous window must come out as one event."""
        global BASE
        saved, BASE = BASE, (int(time.time()) // 60 - 1) * 60
        try:
            lines = scan()
        finally:
            BASE = saved
        (self.dir / "ids").mkdir()
        (self.dir / "ml").mkdir()
        out = self.dir / "ml" / "events.json"
        p = subprocess.Popen([sys.executable, str(Path(W.__file__)), "--inspection-root", str(self.dir), "--grace", "0"],
                             stderr=subprocess.DEVNULL)
        try:
            deadline = time.time() + 40
            while not out.exists() and time.time() < deadline:
                time.sleep(0.2)
            (self.dir / "ids" / "eve.json").write_bytes(b"".join(lines))
            events = []
            while not events and time.time() < deadline:
                time.sleep(0.2)
                events = [e for e in map(json.loads, out.read_bytes().splitlines()) if e["event_type"] == "ml"]
        finally:
            p.kill()
            p.wait()
        self.assertEqual([(e["src_ip"], e["ml"]["flows"]) for e in events], [("10.0.1.9", 60)])


if __name__ == "__main__":
    unittest.main()
