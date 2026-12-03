"""Fetch only named public artifact roots with remote and local hash proof."""
import argparse
import json
from pathlib import Path
import shlex
import shutil
import sys

from linux_campaign import connect, command
from evidence_archive import unpack, public_name


def main(args):
    if any(not public_name(name) or len(Path(name).parts) != 1 for name in args.include):
        raise ValueError('Only explicit public artifact roots are allowed')
    root = args.root.resolve()
    label = 'selected-export-' + str(args.attempt)
    archive = root / 'harness' / label
    archive.mkdir(parents=True, exist_ok=False)
    password = sys.stdin.readline().rstrip('\r\n')
    client = connect(root, '192.168.100.253', password)
    remote = json.loads((root / 'linux-stage.json').read_text())['remote_root']
    helper = Path(__file__).with_name('evidence_archive.py')
    script = remote + '/harness/' + label + '.py'
    try:
        shutil.copyfile(helper, archive / helper.name)
        with client.open_sftp() as sftp:
            sftp.put(str(helper), script)
        argv = ['python3', '-B', script, '--remote-root', remote]
        for name in args.include:
            argv += ['--include', name]
        if command(client, password, root, label, shlex.join(argv), timeout=300):
            raise RuntimeError('Export failed')
        receipt = json.loads((root / 'commands' / label / 'stdout.log').read_text().strip().splitlines()[-1])
        download = archive / 'public.tar.gz'
        with client.open_sftp() as sftp:
            sftp.get(receipt['archive'], str(download))
        destination = root / 'system-evidence' / label
        proof = unpack(download, destination, receipt['archive_sha256'])
        assert len(proof['files']) == receipt['files']
        print(json.dumps({'verified_evidence': str(destination), 'files': len(proof['files'])}), flush=True)
    finally:
        client.close()


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--root', type=Path, required=True)
    parser.add_argument('--attempt', type=int, required=True)
    parser.add_argument('--include', action='append', required=True)
    main(parser.parse_args())
