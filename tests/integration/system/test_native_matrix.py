import gzip
import itertools
import unittest
import zlib

from native_matrix import expected, fixtures, ratio_payload


class MatrixFixturesTests(unittest.TestCase):
    def test_all_mode_action_products_registered_independently(self):
        variants = list(itertools.product(('CLOSE', 'OPEN'), ('BLOCK', 'ALLOW_PARTIAL'), ('BLOCK', 'ALLOW_PARTIAL')))
        cases = fixtures()
        self.assertEqual(len(variants), 8)
        self.assertEqual(len(cases), 23)
        for mode, size_action, coding_action in variants:
            for row in cases:
                value = expected(row, mode, size_action, coding_action)
                if row['classification'] == 'partial':
                    self.assertEqual(value['origin'], int(mode == 'OPEN' and size_action == 'ALLOW_PARTIAL'))
                if row['classification'] == 'unsupported':
                    self.assertEqual(value['origin'], int(mode == 'OPEN' and coding_action == 'ALLOW_PARTIAL'))
                if row['classification'] == 'malformed':
                    self.assertEqual(value['status'], 400)

    def test_exact_ratio_boundaries_are_valid_gzip(self):
        for size in (19999, 20000, 20001):
            plain, raw = ratio_payload(size)
            self.assertEqual(len(raw), 1000)
            self.assertEqual(gzip.decompress(raw), plain)
            self.assertEqual(len(plain), size)

    def test_decoded_cap_never_accidentally_hits_raw_or_ratio_cap(self):
        for row in fixtures():
            if not row['case'].startswith('decoded-'):
                continue
            self.assertLess(len(row['raw']), 65536)
            self.assertLess(len(row['decoded']), 20 * len(row['raw']))
            decode = gzip.decompress if row['encoding'] == 'gzip' else zlib.decompress
            self.assertEqual(decode(row['raw']), row['decoded'])


if __name__ == '__main__':
    unittest.main()
