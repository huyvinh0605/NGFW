import os
from pathlib import Path
import tempfile
import unittest
import sys

if sys.platform == 'linux':
    from variant_runtime import complete_line_offset


@unittest.skipUnless(sys.platform == 'linux', 'Variant runtime requires native Linux ownership controls')
class VariantCheckpointTests(unittest.TestCase):
    def test_only_complete_old_rows_are_skipped(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'eve.json'
            path.write_bytes(b'{"one":1}\n{"two":2}\n{"unfinished":')
            stat, offset = complete_line_offset(path)
            self.assertEqual(offset, len(b'{"one":1}\n{"two":2}\n'))
            self.assertEqual(stat.st_ino, os.stat(path).st_ino)
            with path.open('ab') as stream:
                stream.write(b'3}\n')
            with path.open('rb') as stream:
                stream.seek(offset)
                self.assertEqual(stream.read(), b'{"unfinished":3}\n')

    def test_long_and_empty_line_boundaries(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'eve.json'
            path.write_bytes(b'x' * 200000 + b'\npartial')
            self.assertEqual(complete_line_offset(path)[1], 200001)
            path.write_bytes(b'partial')
            self.assertEqual(complete_line_offset(path)[1], 0)
            path.write_bytes(b'')
            self.assertEqual(complete_line_offset(path)[1], 0)


if __name__ == '__main__':
    unittest.main()
