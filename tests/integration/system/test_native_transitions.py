"""Fixture checks for actual profile transitions, before touching the VM."""
from pathlib import Path
import unittest

from native_activation_cycles import candidate


class TransitionProfiles(unittest.TestCase):
    source = Path('D:/KLTN_M2')

    def test_routed_services_survive_all_profile_changes(self):
        for profile in ('P0', 'P1', 'P2', 'P4'):
            cfg = candidate(self.source, profile)
            for service in ('tcp:18080', 'tcp:18081'):
                matches = [p for p in cfg['policies']
                           if p['enabled'] and p['source_zones'] == ['wan']
                           and p['destination_zones'] == ['dmz']
                           and not p.get('destination_addresses')
                           and service in p['services']]
                self.assertEqual(len(matches), 1, (profile, service))
                self.assertEqual(matches[0]['action'], 'ALLOW')
                if profile == 'P0':
                    self.assertNotIn('security_profile_id', matches[0])

    def test_non_ips_profiles_do_not_keep_an_ips_application_restriction(self):
        for profile in ('P0', 'P1'):
            cfg = candidate(self.source, profile)
            self.assertFalse(any(p.get('applications') for p in cfg['policies']))
        self.assertTrue(any(p.get('applications') for p in candidate(self.source, 'P2')['policies']))

    def test_no_dangling_profiles_and_no_mutation_of_later_builds(self):
        before = candidate(self.source, 'P4')
        for profile in ('P0', 'P1', 'P2'):
            cfg = candidate(self.source, profile)
            ids = {p['id'] for p in cfg['security_profiles']}
            self.assertTrue(all(not p.get('security_profile_id') or p['security_profile_id'] in ids
                                for p in cfg['policies']))
            self.assertFalse(cfg['request_gate']['enabled'])
        self.assertEqual(before, candidate(self.source, 'P4'))


if __name__ == '__main__':
    unittest.main()
