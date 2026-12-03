"""Native P4 body/encoding Cartesian checks with concurrent routed M3.

Every outcome is fixed before traffic. This covers explicit SYS-39/40
subcases; it does not claim HTTP framing, all protocols, or the entire SYS.
"""
import argparse
import base64
import collections
import copy
import gzip
import hashlib
import itertools
import json
import os
from pathlib import Path
import random
import select
import signal
import struct
import subprocess
import threading
import time
import zlib

from native_cases import gate_event
from native_controls import routed
from native_lab import ROOT, api, require_clone, run, save, wait_for
from resource_sampler import collect


def digest(data):
    return hashlib.sha256(data).hexdigest()


def ratio_payload(decoded_size, raw_size=1000):
    plain = b'A' * decoded_size
    raw = gzip.compress(plain, mtime=0)
    padding = raw_size - len(raw) - 2
    assert 0 <= padding <= 65535
    raw = raw[:3] + bytes([raw[3] | 4]) + raw[4:10] + struct.pack('<H', padding) + bytes(padding) + raw[10:]
    assert len(raw) == raw_size and gzip.decompress(raw) == plain
    return plain, raw


def fixtures():
    result = []
    def add(name, raw, decoded=None, encoding='identity', classification='complete', sid=None):
        result.append({'case': name, 'raw': raw, 'decoded': decoded if decoded is not None else raw,
                       'encoding': encoding, 'classification': classification, 'sid': sid})
    add('clean', b'checkout-clean')
    add('body-sqli', b'checkout UNION SELECT fixture', sid=9904003)
    add('body-xss', b'checkout <script fixture', sid=9904004)
    for delta in (-1, 0, 1):
        add('raw-' + str(delta), b'A' * (65536 + delta), classification='partial' if delta > 0 else 'complete')
    noise = random.Random(20261201).randbytes(32768)
    for encoding, compressor in (('gzip', lambda value: gzip.compress(value, mtime=0)), ('deflate', zlib.compress)):
        for delta in (-1, 0, 1):
            decoded = noise + b'A' * (262144 + delta - len(noise))
            raw = compressor(decoded)
            assert len(raw) < 65536 and len(decoded) < 20 * len(raw)
            add('decoded-' + encoding + '-' + str(delta), raw, decoded, encoding, 'partial' if delta > 0 else 'complete')
        good = compressor(b'checkout-clean')
        add('malformed-' + encoding, b'not-a-compressed-stream', b'', encoding, 'malformed')
        add('truncated-' + encoding, good[:-4], b'', encoding, 'malformed')
        add('signature-' + encoding, compressor(b'UNION SELECT fixture'), b'UNION SELECT fixture', encoding, sid=9904003)
    for delta in (-1, 0, 1):
        decoded, raw = ratio_payload(20000 + delta)
        add('ratio-' + str(delta), raw, decoded, 'gzip', 'partial' if delta > 0 else 'complete')
    for encoding in ('br', 'unknown-test'):
        add('unsupported-' + encoding, b'raw-opaque-encoding', b'', encoding, 'unsupported')
    return result


def expected(fixture, mode, oversize, encoding_action):
    classification = fixture['classification']
    if classification == 'malformed':
        return {'status': 400, 'coverage': 'UNAVAILABLE', 'origin': 0}
    if classification == 'partial':
        allowed = mode == 'OPEN' and oversize == 'ALLOW_PARTIAL'
        return {'status': 200 if allowed else 413, 'coverage': 'PARTIAL', 'origin': int(allowed)}
    if classification == 'unsupported':
        allowed = mode == 'OPEN' and encoding_action == 'ALLOW_PARTIAL'
        return {'status': 200 if allowed else 503, 'coverage': 'UNAVAILABLE', 'origin': int(allowed)}
    return {'status': 403 if fixture['sid'] else 200, 'coverage': 'COMPLETE', 'origin': int(not fixture['sid'])}


class Client:
    def __init__(self, binary, output):
        self.err = (output / 'h2.stderr.log').open('a')
        self.process = subprocess.Popen(['ip', 'netns', 'exec', 'sys1-wan', str(binary),
                                         '-ca', '/var/lib/ngfw/ca/system-generic.crt',
                                         '-server-name', 'origin.example.test'],
                                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self.err, text=True, bufsize=1)
        self.output, self.index = output, 0

    def request(self, path, fixture, expectation):
        self.index += 1
        item = {'id': str(self.index), 'path': path, 'method': 'POST', 'timeout_ms': 2000,
                'headers': {'Content-Type': 'application/octet-stream', 'Content-Encoding': fixture['encoding']},
                'body_base64': base64.b64encode(fixture['raw']).decode()}
        self.process.stdin.write(json.dumps(item) + '\n')
        self.process.stdin.flush()
        if not select.select([self.process.stdout], [], [], 8)[0]:
            raise TimeoutError('Client did not produce an outcome within 8 seconds')
        line = self.process.stdout.readline()
        if not line:
            raise RuntimeError('Client exited before outcome')
        row = json.loads(line)
        with (self.output / 'client.jsonl').open('a') as stream:
            stream.write(json.dumps(row) + '\n')
        assert row['id'] == item['id'] and row['path'] == path
        assert row.get('status') == expectation['status'] and not row.get('error'), 'Client outcome: ' + json.dumps(row)
        assert row.get('verified_tls') and row['protocol'] == 'HTTP/2.0'
        return row

    def close(self):
        if self.process.poll() is None:
            self.process.stdin.close()
            try:
                self.process.wait(8)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()
        self.err.close()


def main(args):
    require_clone()
    identity = json.loads((args.remote_root / 'source-identity.json').read_text())
    current = json.loads((ROOT / 'native-current.json').read_text())
    assert identity['B']['source_tree_sha256'] == current['source_tree_sha256'], 'Installed candidate is not requested source'
    output = ROOT / ('matrix-' + str(time.time_ns()))
    output.mkdir(mode=0o700)
    corpus = fixtures()
    variants = list(itertools.product(('CLOSE', 'OPEN'), ('BLOCK', 'ALLOW_PARTIAL'), ('BLOCK', 'ALLOW_PARTIAL')))
    plan = []
    for mode, oversize, encoding_action in variants:
        label = mode + '-' + oversize + '-' + encoding_action
        for fixture in corpus:
            plan.append({'variant': label, 'case': fixture['case'], 'path': '/matrix/' + output.name + '/' + label + '/' + fixture['case'],
                         'encoding': fixture['encoding'], 'raw_bytes': len(fixture['raw']), 'raw_sha256': digest(fixture['raw']),
                         'decoded_bytes': len(fixture['decoded']), 'decoded_sha256': digest(fixture['decoded']),
                         'sid': fixture['sid'], **expected(fixture, mode, oversize, encoding_action)})
    save(output / 'expected-plan.json', {'source_tree_sha256': current['source_tree_sha256'], 'cases': plan,
                                        'scope': 'SYS-39/40 native H2 generic TLS Cartesian; M3 concurrent',
                                        'caps': {'raw': 65536, 'decoded': 262144, 'ratio': 20}, 'seed': 20261201})
    summary = {'status': 'RUNNING', 'source_tree_sha256': current['source_tree_sha256'], 'required_cases': len(plan),
               'completed_cases': 0, 'driver_sha256': digest(Path(__file__).read_bytes())}
    save(output / 'summary.json', summary)
    original = api('config')
    save(output / 'config-before.json', original)
    env_path = Path('/etc/ngfw/proxy.env')
    original_env = env_path.read_bytes()
    client = None
    stop_sampler, stop_routed = threading.Event(), threading.Event()
    sampler = traffic = None
    traffic_errors, results = [], []
    binary = args.remote_root / 'harness/h2client'
    env = {**os.environ, 'GOMAXPROCS': '2', 'GOMEMLIMIT': '256MiB', 'GOCACHE': '/home/huy/.cache/go-build'}
    run('go', 'build', '-trimpath', '-o', binary, args.remote_root / 'harness/h2client.go', env=env)
    try:
        lines = [line for line in original_env.decode().splitlines() if not line.startswith(('NGFW_PROXY_CA_CERT=', 'NGFW_PROXY_CA_KEY=', 'NGFW_PROXY_UPSTREAM_CA='))]
        env_path.write_text('\n'.join(lines) + '\nNGFW_PROXY_CA_CERT=/var/lib/ngfw/ca/system-generic.crt\n'
                            'NGFW_PROXY_CA_KEY=/var/lib/ngfw/ca/system-generic.key\n'
                            'NGFW_PROXY_UPSTREAM_CA=/var/lib/ngfw/inbound-tls/backend.ca.crt\n')
        run('systemctl', 'restart', 'ngfw-proxy')
        sampler = threading.Thread(target=collect, args=(output / 'resources.jsonl', 1700, stop_sampler))
        sampler.start()
        for mode, oversize, encoding_action in variants:
            label = mode + '-' + oversize + '-' + encoding_action
            cfg = copy.deepcopy(original['running'])
            profile = next(p for p in cfg['security_profiles'] if p['id'] == 'inbound')['request_gate']
            for key in ('inbound_certificate_ref', 'inbound_server_name', 'upstream_server_name', 'upstream_ca_ref'):
                profile.pop(key, None)
            profile.update(fail_mode=mode, oversize_action=oversize, unsupported_encoding_action=encoding_action)
            cfg['request_gate'].update(max_raw_body_bytes=65536, max_decompressed_body_bytes=262144, max_decompression_ratio=20)
            api('config/candidate', 'PUT', cfg)
            commit = api('policies/commit', 'POST', {'expected_version': api('config')['version']['version'], 'comment': 'Registered body encoding Cartesian ' + label})
            generation = commit['version']
            health = wait_for(lambda: h if (h := api('request-gate/health')).get('generation') == generation and h.get('workers_ready') == 2 and h.get('status') == 'healthy' else None)
            rules_hash = digest(Path('/etc/ngfw/request-gate/rules/request-gate.rules').read_bytes())
            phase = output / label
            phase.mkdir()
            save(phase / 'configuration.json', {'config': cfg, 'commit': commit, 'health': health})
            stop_routed = threading.Event()
            def routed_load():
                index = 0
                while not stop_routed.is_set():
                    try:
                        routed(args.source, phase, output.name + '-parallel-' + str(index))
                        index += 1
                    except BaseException as exc:
                        traffic_errors.append(str(exc))
                        stop_routed.set()
            traffic = threading.Thread(target=routed_load)
            traffic.start()
            client = Client(binary, phase)
            for fixture in corpus:
                exp = next(row for row in plan if row['variant'] == label and row['case'] == fixture['case'])
                row = client.request(exp['path'], fixture, exp)
                event = wait_for(lambda: gate_event(exp['path']), 5)
                save(phase / (fixture['case'] + '-evidence.json'), event)
                context, inspection, decision = event['context'], event['inspection'], event['decision']
                assert context['request_id'] == inspection['request_id'] == decision['request_id'], 'Request identity mismatch'
                assert decision['config_generation'] == generation, 'Stale verdict generation'
                assert decision['coverage'] == inspection['coverage'] == exp['coverage'], 'Unexpected coverage classification'
                assert decision['verdict'] == ('ALLOW' if exp['origin'] else 'BLOCK')
                if exp['coverage'] == 'COMPLETE':
                    assert inspection['completed'], 'COMPLETE without terminal inspection'
                    assert inspection['ruleset_hash'] == rules_hash
                if exp['sid']:
                    assert str(exp['sid']) in [str(a.get('signature_id')) for a in inspection.get('alerts', [])], 'Expected SID absent'
                ledger = [json.loads(line) for line in (ROOT / 'origin-tls/origin.jsonl').read_text().splitlines()]
                origin = [o for o in ledger if o['path'] == exp['path']]
                counts = collections.Counter(o['event'] for o in origin)
                assert counts['start'] == counts['complete'] == exp['origin'], 'Forbidden/duplicate origin transaction'
                if exp['origin']:
                    complete = next(o for o in origin if o['event'] == 'complete')
                    assert complete['body_bytes'] == exp['raw_bytes'] and complete['body_sha256'] == exp['raw_sha256'], 'Raw replay body changed'
                    received = json.loads(row['body'])
                    assert received['body_sha256'] == exp['raw_sha256'] and received['path'] == exp['path']
                results.append({'variant': label, 'case': fixture['case'], 'status': 'PASS', 'request_id': context['request_id'],
                                'generation': generation, 'origin_assertions': counts, 'expected': exp})
                save(output / 'subcase-results.json', results)
                summary['completed_cases'] = len(results)
                save(output / 'summary.json', summary)
            client.close()
            client = None
            stop_routed.set()
            traffic.join(15)
            assert not traffic.is_alive() and not traffic_errors, 'Concurrent routed control failed: ' + json.dumps(traffic_errors)
            traffic = None
            print(json.dumps({'matrix_variant': label, 'status': 'PASS', 'cases': len(corpus)}), flush=True)
        assert len(results) == len(plan)
        summary.update(status='PASS', completed_cases=len(results), all_origins_and_raw_digests_verified=True,
                       full_SYS_39_40_status='PARTIAL: framing/protocol/extra limits remain separate')
    except BaseException as exc:
        summary.update(status='FAIL', reason=str(exc), error_type=type(exc).__name__, routed_errors=traffic_errors)
        raise
    finally:
        if client:
            client.close()
        stop_routed.set()
        if traffic:
            traffic.join(20)
        stop_sampler.set()
        if sampler:
            sampler.join(10)
        try:
            env_path.write_bytes(original_env)
            api('config/candidate', 'PUT', original['running'])
            api('policies/commit', 'POST', {'expected_version': api('config')['version']['version'], 'comment': 'Restore native matrix fixture'})
            run('systemctl', 'restart', 'ngfw-proxy')
            wait_for(lambda: api('request-gate/health').get('workers_ready') == 2)
            api('config/candidate', 'PUT', original['candidate'])
            if original['candidate_validation']['state'] == 'VALID':
                api('policies/validate', 'POST', {})
            assert api('config')['running'] == original['running']
            summary['restoration'] = 'PASS'
        except BaseException as exc:
            summary.update(status='FAIL', restoration='FAIL', restoration_error=str(exc))
        summary['finished_utc_ns'] = time.time_ns()
        save(output / 'summary.json', summary)
        print(json.dumps({'matrix': summary['status'], 'output': str(output), 'completed_cases': len(results)}), flush=True)
    if summary['status'] != 'PASS':
        raise RuntimeError('Matrix/restoration failed; see retained evidence')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--source', required=True, type=Path)
    parser.add_argument('--remote-root', required=True, type=Path)
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    main(parser.parse_args())
