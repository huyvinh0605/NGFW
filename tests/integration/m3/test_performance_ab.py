"""Regression checks for the coverage accounting used by the M3 benchmark."""

import unittest

from performance_ab import comparable, selector_counts, stats_after_cutoff


def rule(expressions, packets):
    return {"rule": {"comment": "m3:published:original",
                     "expr": [{"counter": {"packets": packets}}, *expressions]}}


class CoverageAccountingTests(unittest.TestCase):
    def test_stats_barrier_requires_a_new_sensor_timestamp(self):
        self.assertFalse(stats_after_cutoff({"timestamp": "2026-11-30T00:00:00+0000"}, 1795996800))
        self.assertTrue(stats_after_cutoff({"timestamp": "2026-11-30T00:00:00.000001+0000"}, 1795996800))
        self.assertFalse(stats_after_cutoff({"timestamp": "2026-11-29T23:59:59+0000"}, 1795996800))

    def test_stats_barrier_rejects_missing_malformed_and_naive_timestamps(self):
        for value in (None, {}, {"timestamp": None}, {"timestamp": "broken"},
                      {"timestamp": "2026-11-30T00:00:00"}):
            self.assertFalse(stats_after_cutoff(value, 0))

    def test_ids_legacy_accept_counter_is_not_a_second_observation(self):
        old = {"nftables": [rule([{"log": {"group": 100}}], 13), rule([{"accept": None}], 13)]}
        new = {"nftables": [rule([{"log": {"group": 100}}, {"accept": None}], 13)]}
        policy = [{"id": "published", "security_profile_id": "ids"}]
        before, after = selector_counts(old, policy), selector_counts(new, policy)
        self.assertEqual(before["published:original"]["nflog_selected"], 13)
        self.assertEqual(after["published:original"]["nflog_selected"], 13)

    def test_queue_attempts_and_lease_fallback_are_distinct(self):
        nft = {"nftables": [rule([{"queue": {"num": 100}}], 17), rule([{"accept": None}], 3)]}
        counted = selector_counts(nft, [{"id": "published", "security_profile_id": "ips"}])
        self.assertEqual(counted["published:original"]["queue_attempt"], 17)
        self.assertEqual(counted["published:original"]["lease_fallback"], 3)

    def test_missing_sensor_evidence_never_qualifies_a_pair(self):
        before = {"coverage": True, "observation_drops_delta": 0, "delivered": 100,
                  "request_target": 100, "sensor_decoded": {"ids": None}}
        after = {**before, "sensor_decoded": {"ids": 1000}}
        self.assertFalse(comparable(before, after))
        before["sensor_decoded"]["ids"] = 1000
        self.assertTrue(comparable(before, after))
        after["observation_drops_delta"] = None
        self.assertFalse(comparable(before, after))
        after["observation_drops_delta"] = 0
        after["sensor_decoded"]["ids"] = 850
        self.assertFalse(comparable(before, after))
        after["sensor_decoded"]["ids"] = 1000
        after["observation_drops_delta"] = 1
        self.assertFalse(comparable(before, after))


if __name__ == "__main__":
    unittest.main()
