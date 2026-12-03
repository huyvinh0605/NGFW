import unittest
from native_peer import choose_ports


class ExplicitTuples(unittest.TestCase):
    def test_allocation_crosses_the_origin_listeners_without_using_them(self):
        ports, next_port = choose_ports(17998, 4)
        self.assertEqual(ports, [17998, 17999, 19000, 19001])
        self.assertEqual(next_port, 19002)

    def test_resume_old_ledger_inside_service_range_skips_remaining_listeners(self):
        self.assertEqual(choose_ports(18080, 2), ([19000, 19001], 19002))

    def test_exhaustion_never_wraps_to_retained_flow_history(self):
        self.assertEqual(choose_ports(29999, 1), ([29999], 30000))
        with self.assertRaises(RuntimeError):
            choose_ports(29999, 2)
        with self.assertRaises(RuntimeError):
            choose_ports(30000, 1)


if __name__ == '__main__':
    unittest.main()
