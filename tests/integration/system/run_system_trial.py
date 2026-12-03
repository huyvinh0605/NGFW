"""Pinned-host controller for separately versioned system workload tools."""
import argparse
import getpass
import hashlib
import json
from pathlib import Path
import shlex
import shutil
import sys
import time

from linux_campaign import connect, command
from evidence_archive import unpack


def main(args):
    root = args.root.resolve()
    if root.parent.name != 'attempts' or not root.name.isdigit():
        raise ValueError('Numbered source attempt required')
    password = getpass.getpass('VM password: ') if sys.stdin.isatty() else sys.stdin.readline().rstrip('\r\n')
    if not password:
        raise ValueError('Credential is stdin-only')
    if args.wait_batch:
        deadline = time.monotonic() + 3600
        while True:
            state = json.loads((root / 'batches' / args.wait_batch / 'state.json').read_text())
            if state['status'] == 'PASS':
                break
            if state['status'] != 'RUNNING' or time.monotonic() > deadline:
                raise RuntimeError('Required functional batch not PASS: ' + state['status'])
            print(json.dumps({'waiting_for': args.wait_batch, 'action': state.get('current_action')}), flush=True)
            time.sleep(30)
    remote = json.loads((root / 'linux-stage.json').read_text())['remote_root']
    label = 'system-execution-' + str(args.attempt)
    archive = root / 'harness' / label
    archive.mkdir(parents=True, exist_ok=False)
    client = connect(root, '192.168.100.253', password)
    base = remote + '/harness/' + label
    source = Path(__file__).resolve().parent
    metadata = []
    try:
        with client.open_sftp() as sftp:
            sftp.mkdir(base, mode=0o755)
            sftp.mkdir(base + '/loadgen', mode=0o755)
            selected = [p for p in source.glob('*.py') if not p.name.startswith('test_')]
            selected += list((source / 'loadgen').glob('*.go'))
            selected += [source / 'test_system_oracle.py', source / 'test_native_readiness.py', source / 'test_system_fixture.py']
            selected += [source / 'test_udp_packet_audit.py']
            selected += [source / 'test_variant_runtime.py']
            for path in selected:
                relative = path.relative_to(source).as_posix()
                target = archive / relative
                target.parent.mkdir(exist_ok=True, parents=True)
                shutil.copyfile(path, target)
                sftp.put(str(path), base + '/' + relative)
                metadata.append({'path': relative, 'sha256': hashlib.sha256(path.read_bytes()).hexdigest()})
        (archive / 'files.json').write_text(json.dumps(metadata, indent=2) + '\n')
        env = 'env GOMAXPROCS=2 GOMEMLIMIT=256MiB GOCACHE=/home/huy/.cache/go-build GOMODCACHE=/home/huy/go/pkg/mod TMPDIR=/tmp/ngfw-stest'
        build = ('set -eu; cd ' + shlex.quote(remote + '/B') + '; ' + env + ' go test -race -count=1 -v '
                 + shlex.quote(base + '/loadgen/main.go') + ' ' + shlex.quote(base + '/loadgen/main_test.go')
                 + '; ' + env + ' CGO_ENABLED=0 go build -trimpath -o ' + shlex.quote(base + '/system-loadgen')
                 + ' ' + shlex.quote(base + '/loadgen/main.go')
                 + '; python3 -B -m unittest discover -s ' + shlex.quote(base) + ' -p test_system_oracle.py -v'
                 + '; python3 -B -m unittest discover -s ' + shlex.quote(base) + ' -p test_native_readiness.py -v'
                 + '; python3 -B -m unittest discover -s ' + shlex.quote(base) + ' -p test_system_fixture.py -v'
                 + '; python3 -B -m unittest discover -s ' + shlex.quote(base) + ' -p test_udp_packet_audit.py -v'
                 + '; python3 -B -m unittest discover -s ' + shlex.quote(base) + ' -p test_variant_runtime.py -v'
                 + '; sha256sum ' + shlex.quote(base + '/system-loadgen'))
        if command(client, password, root, label + '-build', build, timeout=600) != 0:
            return 1
        if args.build_only:
            return 0
        argv = ['python3', '-B', base + '/system_trial.py', '--source', remote + '/B', '--remote-root', remote,
                '--rate', str(args.rate), '--seconds', str(args.seconds), '--workload', args.workload,
                '--background', str(args.background), '--tabs', str(args.tabs), '--variant', args.variant]
        code = command(client, password, root, label + '-pilot', shlex.join(argv), timeout=int(args.seconds) + 300)
        log = root / 'commands' / (label + '-pilot') / 'stdout.log'
        records = []
        for line in log.read_text(encoding='utf-8').splitlines():
            try:
                records.append(json.loads(line))
            except ValueError:
                pass
        outputs = [row['output'] for row in records if isinstance(row, dict) and row.get('output', '').startswith('/var/lib/ngfw-system-lab/performance-pilot-')]
        if len(outputs) == 1:
            include = Path(outputs[0]).name
            export_command = shlex.join(['python3', '-B', base + '/evidence_archive.py', '--remote-root', remote, '--include', include])
            exported = command(client, password, root, label + '-export', export_command, timeout=180)
            if exported != 0:
                raise RuntimeError('Trial evidence export failed')
            receipt = json.loads((root / 'commands' / (label + '-export') / 'stdout.log').read_text().strip().splitlines()[-1])
            download = archive / 'public.tar.gz'
            with client.open_sftp() as sftp:
                sftp.get(receipt['archive'], str(download))
            proof = unpack(download, root / 'system-evidence' / label, receipt['archive_sha256'])
            assert len(proof['files']) == receipt['files']
            print(json.dumps({'verified_evidence': str(root / 'system-evidence' / label), 'files': len(proof['files'])}), flush=True)
        return code
    finally:
        client.close()


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--root', type=Path, required=True)
    parser.add_argument('--attempt', type=int, required=True)
    parser.add_argument('--wait-batch')
    parser.add_argument('--build-only', action='store_true')
    parser.add_argument('--rate', type=float, default=20)
    parser.add_argument('--seconds', type=float, default=120)
    parser.add_argument('--workload', choices=('FULL', 'SCALE', 'W1', 'W2', 'W3'), default='FULL')
    parser.add_argument('--background', type=int, choices=(0, 10000), default=10000)
    parser.add_argument('--tabs', type=int, choices=(1, 5), default=1)
    parser.add_argument('--variant', choices=('native-B', 'A', 'B'), default='native-B')
    sys.exit(main(parser.parse_args()))
