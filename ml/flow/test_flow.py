"""Run: python -m unittest discover -s ml/flow"""
import json
import sys
import unittest
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent))
import features as FT
import score_eve as SE


def flow(fid, src, dst, port, second, answered=True):
    return json.dumps({"event_type": "flow", "flow_id": fid, "src_ip": src, "src_port": 40000 + fid, "dest_ip": dst, "dest_port": port,
                       "proto": "TCP", "flow": {"pkts_toclient": 3 if answered else 0, "state": "closed" if answered else "new",
                                                "start": f"2026-01-01T00:00:{second:02d}.000000+0700"}})


def alert(fid, sid, signature="LOCAL SCAN"):
    return json.dumps({"event_type": "alert", "flow_id": fid, "alert": {"signature_id": sid, "signature": signature}})


class FlowTest(unittest.TestCase):
    def setUp(self):
        scan = [flow(i, "203.0.113.9", "10.0.0.5", i, 1, answered=False) for i in range(1, 9)]
        self.lines = scan + [flow(50, "10.0.0.7", "10.0.0.5", 443, 2), alert(1, 9000002), alert(2, 9900001, "NGFW metadata HTTP"),
                             alert(3, 2200074, "SURICATA TCPv4 invalid checksum"), '{"event_type": "fl']

    def test_only_threat_alerts_count(self):
        d = SE.read_eve(self.lines)
        self.assertEqual(len(d), 9)
        self.assertEqual(d.loc[d.alert, "flow_id"].tolist(), [1])

    def test_window_features(self):
        X = FT.build(SE.read_eve(self.lines))
        self.assertAlmostEqual(X["src60_dports"][0], np.log1p(8), places=5)
        self.assertAlmostEqual(X["src60_suri_n"][5], np.log1p(1), places=5)   # neighbours of the alerted flow see the alert
        self.assertAlmostEqual(X["src60_suri_share"][0], 1 / 8, places=5)
        self.assertEqual(X["src60_suri_n"][8], 0)
        self.assertEqual(X["unanswered"].tolist(), [1.0] * 8 + [0.0])
        self.assertFalse(X.isna().any().any())

    def test_row_order_does_not_matter(self):
        d = SE.read_eve(self.lines)
        r = d.iloc[::-1]
        np.testing.assert_allclose(FT.build(d).to_numpy(), FT.build(r).to_numpy()[::-1], rtol=1e-6)

    def test_default_model_ignores_alerts_and_or_keeps_them(self):
        bundle = joblib.load(SE.DEFAULT_MODEL)
        self.assertFalse([c for c in bundle["columns"] if FT.is_suricata(c)])
        d = SE.read_eve(self.lines)
        with_alert, without = SE.score(bundle, d), SE.score(bundle, d.assign(alert=False))
        np.testing.assert_array_equal(with_alert.confidence, without.confidence)
        self.assertTrue(with_alert.malicious[with_alert.alert].all())

    def test_v2_separates_floods_from_a_repetitive_client(self):
        bundle = joblib.load(SE.DEFAULT_MODEL.with_name("flow-behaviour-v2.joblib"))

        def flagged(n, port, proto, state, reply):
            t0 = 1_767_225_602_000_000_000 + np.arange(n) * (38_000_000_000 // n)
            d = pd.DataFrame({"src_ip": "192.0.2.1", "dest_ip": "192.168.10.10", "dest_port": port, "proto": proto, "state": state,
                              "pkts_toclient": reply, "t0": t0, "alert": False})
            return SE.score(bundle, d).malicious.any()

        self.assertTrue(flagged(3000, 80, "TCP", "new", 0))
        self.assertTrue(flagged(3000, 53, "UDP", "new", 0))
        for n in (6, 20, 40, 188):
            self.assertFalse(flagged(n, 80, "TCP", "closed", 5), n)


if __name__ == "__main__":
    unittest.main()
