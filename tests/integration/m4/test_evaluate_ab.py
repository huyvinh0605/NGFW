import unittest
from evaluate_ab import paired_ratios


class PairedStatisticsTests(unittest.TestCase):
    def test_matches_pairs_instead_of_dividing_independent_medians(self):
        result = paired_ratios([1, 10, 100, 1000, 10000, 100000], [1, 10, 100, 500, 5000, 50000])
        self.assertEqual(result['ratio_median'], .75)
        self.assertEqual(result['ratio_ci95'], [.5, 1.0])

    def test_uniform_improvement_has_exact_interval(self):
        result = paired_ratios([10] * 6, [8] * 6)
        self.assertEqual(result['ratio_ci95'], [.8, .8])


if __name__ == '__main__':
    unittest.main()
