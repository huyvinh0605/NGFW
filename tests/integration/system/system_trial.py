"""A real FULL/W1/W2/W3 system pilot on the owned native appliance.

This runner measures and audits actual traffic. It explicitly cannot sign a
primary cell before baseline qualification/capacity/A/A and G0--G3 receipts.
It restores service configuration and only removes its owned peer addresses.
"""
import argparse
from collections import Counter
import copy
import fcntl
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import threading
import time

from native_lab import ROOT, api, require_clone, run, save, wait_for
from native_cross_faults import healthy
from resource_sampler import collect, sample
from sensor_config_update import composite
from system_collector import Collector
from system_oracle import evaluate
from variant_runtime import VariantRuntime
from udp_packet_audit import PacketAudit, audit_udp

ADDRESSES = [*(f'192.0.2.{i}' for i in range(100, 104)),
             *(f'192.0.2.{i}' for i in range(110, 114)),
             *(f'192.0.2.{i}' for i in range(120, 124)),
             *(f'192.0.2.{i}' for i in range(140, 161)), '192.0.2.180']
UDP_RULE = 'drop udp any any -> any 18054 (msg:"NGFW system UDP marker"; content:"NGFW_M3_UDP_TEST_"; sid:9900154; rev:1;)\n'


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def fixture_config(original, policy_count):
    cfg = copy.deepcopy(original)
    cfg['policies'] = [p for p in cfg['policies'] if not p['id'].startswith('unmatched-')]
    udp = copy.deepcopy(next(p for p in cfg['policies'] if p['id'] == 'dmz-ips'))
    udp.update(id='system-udp-ips', name='System UDP IPS', services=['udp:18054'],
               priority=max(p['priority'] for p in cfg['policies']) + 1)
    cfg['policies'].append(udp)
    template = copy.deepcopy(next(p for p in cfg['policies'] if p['id'] == 'dmz-web'))
    for index in range(policy_count - len(cfg['policies'])):
        row = copy.deepcopy(template)
        row.update(id='system-unmatched-' + str(index), name='System unmatched ' + str(index),
                   priority=index + 2, destination_addresses=[f'10.99.{index // 250}.{index % 250 + 1}'])
        cfg['policies'].append(row)
    if len(cfg['policies']) != policy_count:
        raise ValueError('Fixture exceeds registered policy count')
    if len({p['priority'] for p in cfg['policies']}) != len(cfg['policies']):
        raise ValueError('Fixture policy priorities must be unique')
    cfg['request_gate'].update(enabled=True, worker_count=2, max_per_client_requests=32,
                               request_timeout_ms=2000, max_raw_body_bytes=65536,
                               max_decompressed_body_bytes=262144, max_decompression_ratio=20)
    return cfg


def commit(cfg, label):
    api('config/candidate', 'PUT', cfg)
    receipt = api('policies/commit', 'POST', {'expected_version': api('config')['version']['version'], 'comment': label})
    boundary = time.time_ns()
    wait_for(lambda: healthy(boundary) and api('request-gate/health').get('generation') == receipt['version'], 40)
    return receipt


def start_helper(name, executable, args, namespace, output):
    result = subprocess.run(['systemctl', 'show', name, '-p', 'LoadState', '--value'], capture_output=True, text=True)
    if result.stdout.strip() != 'not-found':
        raise RuntimeError('Helper unit collision: ' + name)
    run('systemd-run', '--quiet', '--unit', name, '--property', 'Type=exec',
        '--property', 'KillMode=control-group', '--property', 'LimitNOFILE=65536',
        '--property', 'TimeoutStopSec=10', '--property', 'RuntimeMaxSec=43200',
        '--property', 'NetworkNamespacePath=/run/netns/' + namespace,
        '--property', 'StandardOutput=file:' + str(output / (name + '.stdout.log')),
        '--property', 'StandardError=file:' + str(output / (name + '.stderr.log')),
        str(executable), *map(str, args))


def unit_done(name):
    value = run('systemctl', 'show', name, '-p', 'ActiveState', '-p', 'ExecMainStatus', '-p', 'Result')
    fields = dict(line.split('=', 1) for line in value.splitlines() if '=' in line)
    return fields if fields.get('ActiveState') in ('inactive', 'failed') else None


def tuple_inventory():
    result = json.loads(run('ip', 'netns', 'exec', 'sys1-wan', 'ip', '-j', 'address', 'show', 'p0'))
    return {a['local'] for link in result for a in link.get('addr_info', [])}


def session_background():
    for page in range(1, 150):
        data = api('sessions?connection_type=FORWARD&page_size=100&page=' + str(page))
        entries = data.get('items') or data.get('sessions') or []
        for session in entries:
            # API shapes differ across the old and new variant; choose only an
            # identity that the detail endpoint itself confirms as this fixture.
            if '192.0.2.180' in json.dumps(session, separators=(',', ':')):
                identity = session.get('session_id') or session.get('id')
                if identity:
                    detail = api('sessions/' + identity)
                    if '192.0.2.180' in json.dumps(detail, separators=(',', ':')):
                        return identity
        if not entries:
            break
    return None


def gather_origins(output, offsets):
    expected = {row['nonce'] for row in __import__('system_oracle').lines(output / 'traffic/expected.jsonl')}
    with (output / 'origins.jsonl').open('x') as target:
        for path, offset in offsets.items():
            with path.open() as stream:
                stream.seek(offset)
                for line in stream:
                    if not line.strip():
                        continue
                    row = json.loads(line)
                    if (row.get('path') or row.get('nonce')) in expected:
                        target.write(line if line.endswith('\n') else line + '\n')


def main(args):
    require_clone()
    if args.mode != 'diagnostic':
        raise RuntimeError('Only diagnostic execution registered; primary requires all prerequisite receipts')
    if args.rate <= 0 or not 20 <= args.seconds <= 3600 or args.workload not in ('FULL', 'SCALE', 'W1', 'W2', 'W3'):
        raise ValueError('Invalid diagnostic workload bounds')
    lock = (ROOT / 'system-execution.lock').open('a')
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    current = json.loads((ROOT / 'native-current.json').read_text())
    identity = json.loads((args.remote_root / 'source-identity.json').read_text())
    if current['source_tree_sha256'] != identity['B']['source_tree_sha256'] or Path(current['source']) != args.source:
        raise RuntimeError('Installed candidate identity differs')
    for name, expected in current['binary_hashes'].items():
        if digest(Path('/usr/local/lib/ngfw', name)) != expected:
            raise RuntimeError('Installed binary drift: ' + name)
    output = ROOT / ('performance-pilot-' + str(time.time_ns()))
    output.mkdir(mode=0o700)
    stamp = output.name.removeprefix('performance-pilot-')
    executable = Path(__file__).with_name('system-loadgen')
    if not executable.is_file():
        raise RuntimeError('Build the frozen generator before running traffic')
    if tuple_inventory() & set(ADDRESSES):
        raise RuntimeError('Refuse to reuse an address outside this run ownership ledger')
    available = os.statvfs(ROOT)
    if available.f_bavail / available.f_blocks < .2:
        raise RuntimeError('Insufficient disk headroom')
    variant = None
    if args.variant != 'native-B':
        variant = VariantRuntime(args.remote_root, output, args.variant)
    original = api('config')
    rules_path = Path('/etc/ngfw/inspection/rules/ips-demo.rules')
    manifest_path = Path('/etc/ngfw/inspection/manifest.json')
    old_rules, old_manifest = rules_path.read_bytes(), manifest_path.read_bytes()
    paths = [Path('/etc/ngfw/inspection/ips.yaml'), rules_path.with_name('app-discovery.rules'), rules_path]
    manifest = json.loads(old_manifest)
    definition = next(s for s in manifest['sensors'] if s['id'] == 'ips')
    assert definition['config_hash'] == composite(paths), 'Unexpected IPS config drift'
    assert b'sid:9900154;' not in old_rules, 'Fixture SID already allocated'
    cfg = fixture_config(original['running'], 256 if args.workload == 'SCALE' else 32)
    unit_names, added = [], []
    collector = sampler = packet_audit = None
    stop_sample = threading.Event()
    changed_rules = changed_config = False
    owned_background = args.background or 1
    summary = {'status': 'RUNNING', 'scope': 'system diagnostic; not primary A/B or sign-off',
               'source_tree_sha256': current['source_tree_sha256'] if args.variant != 'A' else identity['A']['git_tree_sha1'],
               'source_tree_hash_algorithm': 'sha256-canonical-file-manifest' if args.variant != 'A' else 'git-tree-sha1',
               'variant': 'A-equivalent' if args.variant == 'A' else 'B',
               'runtime_probes': 'existing functional probes' if args.variant == 'native-B' else 'disabled',
               'driver_sha256': digest(__file__), 'generator_sha256': digest(executable),
               'started_utc_ns': time.time_ns(), 'background_sessions_target': owned_background,
               'background_sessions_requested': args.background,
               'background_fixture_reason': 'one owned flow keeps the session-detail target live' if not args.background else 'registered flow load'}
    save(output / 'summary.json', summary)
    save(output / 'ownership.json', {'namespace': 'sys1-wan', 'inode': Path('/run/netns/sys1-wan').stat().st_ino,
                                    'reserved_addresses': ADDRESSES, 'units': []})
    try:
        if variant:
            variant.__enter__()
            original = api('config')
        run('systemctl', 'stop', 'ngfw-engine', 'ngfw-suricata-ips')
        changed_rules = True
        rules_path.write_bytes(old_rules.rstrip() + b'\n' + UDP_RULE.encode())
        definition['config_hash'] = composite(paths)
        manifest_path.write_text(json.dumps(manifest, indent=2) + '\n')
        run('suricata', '-T', '-c', '/etc/ngfw/inspection/ips.yaml', '-l', output)
        run('systemctl', 'start', 'ngfw-suricata-ips', 'ngfw-engine')
        wait_for(healthy, 40)
        changed_config = True
        committed = commit(cfg, 'Registered full-system diagnostic corpus')
        for address in ADDRESSES:
            run('ip', 'netns', 'exec', 'sys1-wan', 'ip', 'address', 'add', address + '/32', 'dev', 'p0')
            added.append(address)
        udp_out, background_out = output / 'udp-origin', output / 'background'
        udp_out.mkdir(); background_out.mkdir()
        udp = 'ngfw-system-udp-' + stamp
        unit_names.append(udp)
        start_helper(udp, executable, ['-mode', 'udp-origin', '-output', udp_out], 'sys1-dmz', output)
        wait_for(lambda: (udp_out / 'origin.jsonl').exists(), 10)
        background = 'ngfw-system-background-' + stamp
        unit_names.append(background)
        start_helper(background, executable, ['-mode', 'background', '-background-sockets', str(owned_background),
                                              '-output', background_out], 'sys1-wan', output)
        wait_for(lambda: (background_out / 'background.json').exists(), 60)
        stats = json.loads((background_out / 'background.json').read_text())
        assert stats['sockets'] == owned_background and stats['received'] >= owned_background and stats['errors'] == 0, 'Background peer failure'
        ct = run('conntrack', '-L', '-p', 'udp', '-s', '192.0.2.180', '--dport', '18053', '-o', 'extended')
        (output / 'background-conntrack.txt').write_text(ct)
        assert len(ct.splitlines()) == owned_background, 'Wrong observed background conntrack count'
        session_id = wait_for(session_background, 60)
        assert session_id, 'Owned background session not visible through detail endpoint'
        save(output / 'session-detail-target.json', {'session_id': session_id, 'owned_source': '192.0.2.180',
                                                      'background_sessions_observed': len(ct.splitlines())})
        offsets = {ROOT / 'origin-tls/origin.jsonl': (ROOT / 'origin-tls/origin.jsonl').stat().st_size,
                   ROOT / 'origin-dmz.jsonl': (ROOT / 'origin-dmz.jsonl').stat().st_size,
                   udp_out / 'origin.jsonl': 0}
        plan = {'schema_version': 1, 'run_id': 'pilot-' + stamp, 'workload': args.workload,
                'rate': args.rate, 'seconds': args.seconds, 'seed': 20261201,
                'tls_ca': '/var/lib/ngfw/inbound-tls/frontend.ca.crt', 'target': '192.0.2.2:8443',
                'origin': '10.20.0.10', 'timeout_ms': 2000, 'drop_wait_ms': 500, 'max_in_flight': 256,
                'cancel_every': 0, 'cancel_after_ms': 0}
        save(output / 'plan.json', plan)
        save(output / 'effective.json', {'generation': committed['version'], 'config': cfg,
             'm4_rules_sha256': digest('/etc/ngfw/request-gate/rules/request-gate.rules'),
             'ips_rules_sha256': digest(rules_path), 'sensor_manifest': manifest,
             'source_tree_sha256': summary['source_tree_sha256'],
             'binary_hashes': variant.receipt['binaries'] if variant else current['binary_hashes'],
             'topology': 'T2; peers share kernel and vCPUs; no standalone firewall VM CPU claim'})
        save(output / 'health-before.json', {'gate': api('request-gate/health'), 'inspection': api('inspection/health')})
        packet_audit = PacketAudit(output)
        packet_audit.start()
        collector = Collector(output, args.tabs, session_id)
        collector.start()
        sampler = threading.Thread(target=collect, args=(output / 'resources.jsonl', args.seconds + 60, stop_sample))
        sampler.start()
        save(output / 'resources-before.json', sample())
        traffic_out = output / 'traffic'
        traffic_out.mkdir()
        traffic = 'ngfw-system-traffic-' + stamp
        unit_names.append(traffic)
        start_helper(traffic, executable, ['-mode', 'traffic', '-plan', output / 'plan.json', '-output', traffic_out], 'sys1-wan', output)
        completed = wait_for(lambda: unit_done(traffic), args.seconds + 45)
        save(output / 'resources-after.json', sample())
        save(output / 'traffic-unit.json', completed)
        assert completed.get('ExecMainStatus') == '0' and completed.get('Result') == 'success', 'Generator process failed'
        # Fixed evidence-settle window, excluded from resource endpoints.
        time.sleep(10)
        collector.close(); collector = None
        stop_sample.set(); sampler.join(10); sampler = None
        packet_audit.close(); packet_audit = None
        gather_origins(output, offsets)
        audit_udp(output, list(__import__('system_oracle').lines(output / 'traffic/expected.jsonl')))
        save(output / 'health-after.json', {'gate': api('request-gate/health'), 'inspection': api('inspection/health')})
        oracle = evaluate(output)
        summary.update(status=oracle['overall_status'], correctness_status=oracle['status'], oracle='oracle.json', requests=oracle['scheduled'],
                       verified=oracle['correct_client_and_origin'], generator_valid=oracle['generator']['valid'],
                       cpu=oracle.get('cpu'), memory=oracle.get('memory'))
    except BaseException as exc:
        summary.update(status='FAIL', error_type=type(exc).__name__, reason=str(exc))
        raise
    finally:
        if packet_audit:
            try:
                packet_audit.close()
            except BaseException as exc:
                summary.update(status='FAIL', packet_cleanup_error=str(exc))
        if collector:
            try:
                collector.close()
            except BaseException as exc:
                summary.update(status='FAIL', collector_cleanup_error=str(exc))
        stop_sample.set()
        if sampler:
            sampler.join(10)
        try:
            for name in reversed(unit_names):
                if run('systemctl', 'show', name, '-p', 'LoadState', '--value').strip() != 'not-found':
                    run('systemctl', 'stop', name)
            if changed_config:
                commit(original['running'], 'Restore full-system diagnostic fixture')
                api('config/candidate', 'PUT', original['candidate'])
                if original['candidate_validation']['state'] == 'VALID':
                    api('policies/validate', 'POST', {})
            if changed_rules:
                run('systemctl', 'stop', 'ngfw-engine', 'ngfw-suricata-ips')
                rules_path.write_bytes(old_rules); manifest_path.write_bytes(old_manifest)
                run('systemctl', 'start', 'ngfw-suricata-ips', 'ngfw-engine')
                boundary = time.time_ns(); wait_for(lambda: healthy(boundary), 40)
            for address in reversed(added):
                # Exact source-address deletion, never flush a namespace/table.
                result = subprocess.run(['conntrack', '-D', '-s', address], capture_output=True, text=True)
                if result.returncode not in (0, 1):
                    raise RuntimeError('Owned conntrack cleanup failed')
                run('ip', 'netns', 'exec', 'sys1-wan', 'ip', 'address', 'del', address + '/32', 'dev', 'p0')
            assert not (tuple_inventory() & set(added)), 'Owned addresses remain'
            assert api('config')['running'] == original['running'], 'Running configuration not restored'
            assert rules_path.read_bytes() == old_rules and manifest_path.read_bytes() == old_manifest
            summary['restoration'] = 'PASS'
        except BaseException as restore:
            summary.update(status='FAIL', restoration='FAIL', restoration_error=str(restore))
        if variant:
            try:
                variant.restore()
            except BaseException as restore:
                summary.update(status='FAIL', restoration='FAIL', variant_restoration_error=str(restore))
        summary['finished_utc_ns'] = time.time_ns()
        save(output / 'summary.json', summary)
        save(output / 'ownership.json', {'namespace': 'sys1-wan', 'inode': Path('/run/netns/sys1-wan').stat().st_ino,
                                        'reserved_addresses': ADDRESSES, 'added': added, 'units': unit_names,
                                        'restoration': summary.get('restoration')})
        print(json.dumps({'output': str(output), 'status': summary['status'], 'requests': summary.get('requests'),
                          'generator_valid': summary.get('generator_valid'), 'restoration': summary.get('restoration')}), flush=True)
        lock.close()
    if summary['status'] != 'PASS' or summary.get('restoration') != 'PASS':
        raise RuntimeError('System pilot is not fully verified; retain evidence and investigate')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--remote-root', type=Path, required=True)
    parser.add_argument('--mode', choices=('diagnostic',), default='diagnostic')
    parser.add_argument('--workload', default='FULL')
    parser.add_argument('--rate', type=float, default=20)
    parser.add_argument('--seconds', type=float, default=120)
    parser.add_argument('--background', type=int, choices=(0, 10000), default=10000)
    parser.add_argument('--tabs', type=int, choices=(1, 5), default=1)
    parser.add_argument('--variant', choices=('native-B', 'A', 'B'), default='native-B')
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    main(parser.parse_args())
