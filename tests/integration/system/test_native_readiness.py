import copy
import unittest
from native_cross_faults import fresh_gate


class ReadinessTests(unittest.TestCase):
    def test_old_heartbeat_does_not_authorize_traffic_after_restart(self):
        healthy = {'updated_at': '2026-12-01T00:00:01Z', 'status': 'healthy',
                   'workers_ready': 2, 'proxy_reachable': True,
                   'http_listener_ready': True, 'https_listener_ready': True}
        boundary = 1796083202 * 10**9
        self.assertFalse(fresh_gate(healthy, boundary))
        healthy['updated_at'] = '2026-12-01T00:00:03Z'
        self.assertTrue(fresh_gate(healthy, boundary))
        for key, value in (('workers_ready', 1), ('https_listener_ready', False),
                           ('proxy_reachable', False), ('updated_at', None)):
            row = copy.deepcopy(healthy)
            row[key] = value
            with self.subTest(key=key):
                self.assertFalse(fresh_gate(row, boundary))


if __name__ == '__main__':
    unittest.main()
