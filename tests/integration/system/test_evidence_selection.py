from pathlib import Path
import tempfile
import unittest

from evidence_archive import selected_roots


class SelectionTests(unittest.TestCase):
    def test_incremental_export_cannot_select_private_or_nested_state(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            (root / 'performance-pilot-test').mkdir()
            (root / 'previous').mkdir()
            self.assertEqual(selected_roots(root, root, ['performance-pilot-test']), [(root, ['performance-pilot-test'])])
            for selection in ([], ['previous'], ['../performance-pilot-test'], ['performance-pilot-test/private-state'], ['performance-pilot-missing'], ['performance-pilot-test'] * 2):
                with self.subTest(selection=selection), self.assertRaises(ValueError):
                    selected_roots(root, root, selection)


if __name__ == '__main__':
    unittest.main()
