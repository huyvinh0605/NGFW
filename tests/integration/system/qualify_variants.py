"""Qualification of exact A/B native service binaries with independent state.

This is a small functional prerequisite, not a performance comparison or full
baseline qualification. UI and all other required corpus rows remain separate.
"""
import argparse
import fcntl
import hashlib
import json
from pathlib import Path
import signal
import time

from native_lab import ROOT, api, require_clone, save, wait_for
from native_cases import H2, expect, gate_event
from native_controls import routed
from variant_runtime import VariantRuntime, sha


def main(args):
    require_clone()
    with (ROOT / 'system-execution.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        current = json.loads((ROOT / 'native-current.json').read_text())
        identity = json.loads((args.remote_root / 'source-identity.json').read_text())
        assert current['source_tree_sha256'] == identity['B']['source_tree_sha256']
        assert current['source'] == str(args.remote_root / 'B')
        output = ROOT / ('upgrade-variant-' + args.variant + '-' + str(time.time_ns()))
        output.mkdir(mode=0o700)
        summary = {'status': 'RUNNING', 'variant': args.variant, 'source_identity': identity,
                   'source_tree_sha256': current['source_tree_sha256'],
                   'scope': 'Exact service switch, disjoint state, TLS H2/0B/2KiB/48KiB coverage and routed TCP controls only',
                   'frontend': 'NOT_RUN; no browser or frontend-performance claim',
                   'driver_sha256': sha(__file__)}
        save(output / 'summary.json', summary)
        assets = {}
        for live, relative in [('/etc/ngfw/request-gate/suricata.yaml', 'deploy/request-gate/suricata.yaml'),
                               ('/etc/ngfw/inspection/ips.yaml', 'deploy/inspection/ips.yaml')]:
            path = Path(live)
            assets[live] = {'deployed_sha256': sha(path), 'deployed_text': path.read_text()}
            for variant, source in [('A', 'A-original'), ('B', 'B')]:
                previous = args.remote_root / source / relative
                assets[live][variant + '_source_sha256'] = sha(previous)
                assets[live][variant + '_source_text'] = previous.read_text()
        save(output / 'common-deployment.json', assets)
        runtime = VariantRuntime(args.remote_root, output, args.variant)
        client, results = None, []
        try:
            with runtime:
                cfg = api('config')
                generation = cfg['version']['version']
                rules = sha('/etc/ngfw/request-gate/rules/request-gate.rules')
                save(output / 'effective-config.json', cfg)
                client = H2(args.remote_root / 'harness/h2client', output,
                            ca='/var/lib/ngfw/inbound-tls/frontend.ca.crt', server_name='published.example.test')
                local = None
                for size in (0, 2048, 49152):
                    for marker in (False, True):
                        positions = ('first', 'middle', 'last') if marker and size else ('none',)
                        for position in positions:
                            body = 'x' * size
                            if marker and size:
                                token = 'UNION SELECT'
                                start = {'first': 0, 'middle': size // 2, 'last': size - len(token)}[position]
                                body = body[:start] + token + body[start + len(token):]
                            label = f'{size}-{marker}-{position}' + ('-UNION-and-SELECT' if marker and not size else '')
                            row = client.request(label, body, 'POST' if size else 'GET')
                            expect(row, 403 if marker else 200, 0 if marker else 1)
                            if local is None:
                                local = row['local']
                            assert local == row['local'], 'Qualification lost the established H2 connection'
                            event = wait_for(lambda: gate_event(row['path']))
                            decision, inspected = event['decision'], event['inspection']
                            assert decision['config_generation'] == generation
                            assert decision['coverage'] == inspected['coverage'] == 'COMPLETE'
                            assert inspected['completed'] and inspected['ruleset_hash'] == rules
                            assert decision['verdict'] == ('BLOCK' if marker else 'ALLOW')
                            if marker:
                                sid = '9904003' if size else '9904001'
                                assert sid in {str(a['signature_id']) for a in inspected.get('alerts', [])}
                            if not marker:
                                completed = [json.loads(line) for line in (ROOT / 'origin-tls/origin.jsonl').read_text().splitlines()]
                                completed = [o for o in completed if o.get('path') == row['path'] and o.get('event') == 'complete']
                                assert len(completed) == 1
                                assert completed[0]['body_bytes'] == size
                                assert completed[0]['body_sha256'] == hashlib.sha256(body.encode()).hexdigest()
                            results.append({'size': size, 'marker': marker, 'position': position, 'status': 'PASS', 'client': row, 'evidence': event})
                            save(output / 'subcase-results.json', results)
                client.close(); client = None
                summary['routed'] = routed(args.remote_root / 'B', output, 'variant-' + args.variant)
                summary.update(status='PASS', m4_cases=len(results))
        except BaseException as exc:
            summary.update(status='FAIL', error_type=type(exc).__name__, reason=str(exc), m4_cases=len(results))
            raise
        finally:
            if client:
                client.close()
            summary['restoration'] = getattr(runtime, 'receipt', {}).get('restoration', 'NOT_NEEDED')
            if runtime.changed or summary['restoration'] == 'FAIL':
                summary['status'] = 'FAIL'
            summary['finished_utc_ns'] = time.time_ns()
            save(output / 'summary.json', summary)
            print(json.dumps({'output': str(output), 'status': summary['status'], 'm4_cases': len(results), 'restoration': summary['restoration']}), flush=True)
        if summary['status'] != 'PASS':
            raise RuntimeError('Variant qualification or restoration failed')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--remote-root', type=Path, required=True)
    parser.add_argument('--variant', choices=('A', 'B'), required=True)
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    main(parser.parse_args())
