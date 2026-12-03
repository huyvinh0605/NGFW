import unittest
from soak_acceptance import required_faults


class SoakFaultScheduleTests(unittest.TestCase):
    def test_excludes_the_end_of_the_arrival_window(self):
        for seconds, expected in ((30, 0), (60, 0), (61, 1), (90, 1), (180, 2), (1800, 3)):
            with self.subTest(seconds=seconds):
                self.assertEqual(required_faults(seconds), expected)


if __name__ == '__main__':
    unittest.main()
