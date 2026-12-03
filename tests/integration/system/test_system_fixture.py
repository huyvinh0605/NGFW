import sys
import unittest


@unittest.skipUnless(sys.platform == 'linux', 'Native fixture imports Linux ownership controls')
class ConfigurationTests(unittest.TestCase):
    def test_udp_fixture_keeps_unique_priorities_and_exact_policy_count(self):
        from system_trial import fixture_config
        base = {'request_gate': {}, 'policies': [
            {'id': 'dmz-web', 'priority': 1000, 'services': ['tcp:18080']},
            {'id': 'dmz-ips', 'priority': 1001, 'services': ['tcp:18081']},
            {'id': 'udp-hold', 'priority': 1002, 'services': ['udp:18053']},
            {'id': 'app-guard-test', 'priority': 1006, 'services': ['tcp:18083']}]}
        for count in (32, 256):
            configured = fixture_config(base, count)
            self.assertEqual(len(configured['policies']), count)
            self.assertEqual(len({p['priority'] for p in configured['policies']}), count)
            udp = next(p for p in configured['policies'] if p['id'] == 'system-udp-ips')
            self.assertEqual(udp['services'], ['udp:18054'])
        self.assertEqual(len(base['policies']), 4)


if __name__ == '__main__':
    unittest.main()
