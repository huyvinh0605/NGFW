import hashlib
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest

from evidence_archive import MANIFEST, public_name, sha, unpack


class ArchiveSafety(unittest.TestCase):
    def archive(self, root, name='smoke-test/summary.json', payload=b'{"status":"PASS"}', bad_hash=False, link=False):
        path = root / 'public.tar.gz'
        records = [{'local': name, 'remote': '/var/lib/ngfw-system-lab/' + name,
                    'bytes': len(payload), 'sha256': '0' * 64 if bad_hash else hashlib.sha256(payload).hexdigest()}]
        with tarfile.open(path, 'w:gz') as tar:
            item = tarfile.TarInfo(name)
            item.size = len(payload)
            if link:
                item.type, item.linkname, item.size = tarfile.SYMTYPE, '/etc/passwd', 0
            tar.addfile(item, None if link else io.BytesIO(payload))
            data = json.dumps({'files': records}).encode()
            item = tarfile.TarInfo(MANIFEST)
            item.size = len(data)
            tar.addfile(item, io.BytesIO(data))
        return path

    def test_private_and_traversal_paths_are_rejected(self):
        for name in ('../outside', '/tmp/outside', 'smoke-test/../../escape',
                     'smoke-test/key.key', 'previous/config.json', 'candidate-private-x/info.json',
                     'smoke-test/c:stream', 'smoke-test\\escape', 'smoke-test/state/secret.json'):
            self.assertFalse(public_name(name), name)

    def test_copy_requires_archive_and_every_file_hash(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            archive = self.archive(root)
            with self.assertRaisesRegex(ValueError, 'Archive checksum'):
                unpack(archive, root / 'no', '0' * 64)
            result = unpack(archive, root / 'yes', sha(archive))
            self.assertEqual(result['status'], 'PASS')
            self.assertTrue(result['files'][0]['remote_sha256_verified'])

    def test_corrupt_manifest_never_produces_a_pass_receipt(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            archive = self.archive(root, bad_hash=True)
            with self.assertRaisesRegex(ValueError, 'file checksum'):
                unpack(archive, root / 'out', sha(archive))
            self.assertFalse((root / 'out/copy-verification.json').exists())

    def test_unsafe_members_rejected_before_output_is_created(self):
        for name, link in (('../escape', False), ('smoke-test/link', True)):
            with tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                archive = self.archive(root, name=name, link=link)
                with self.assertRaisesRegex(ValueError, 'Unsafe archive'):
                    unpack(archive, root / 'out', sha(archive))
                self.assertFalse((root / 'out').exists())


if __name__ == '__main__':
    unittest.main()
