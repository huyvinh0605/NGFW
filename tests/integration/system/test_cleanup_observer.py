import unittest
from unittest.mock import patch

from m4_extended_driver import identity


class CleanupObserverTests(unittest.TestCase):
    def test_both_procfs_exit_races_mean_process_absent(self):
        for error in (FileNotFoundError(2, 'gone'), ProcessLookupError(3, 'exited during read')):
            with self.subTest(error=type(error).__name__), patch('pathlib.Path.read_text', side_effect=error):
                self.assertIsNone(identity(321))

    def test_permission_and_io_errors_do_not_mean_process_absent(self):
        for error in (PermissionError(13, 'denied'), OSError(5, 'io failure')):
            with self.subTest(error=type(error).__name__), patch('pathlib.Path.read_text', side_effect=error):
                with self.assertRaises(OSError):
                    identity(321)


if __name__ == '__main__':
    unittest.main()
