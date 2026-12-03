#!/usr/bin/env python3
"""Real B25 TLS-negative, corpus and transient IPC-path acceptance."""
import argparse
import base64
from collections import Counter
import copy
import gzip
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import struct
import time
import zlib

from extended_acceptance import BarrierCell, InteractiveClient, check_response, inspect_origin, wait_ack
from functional_acceptance import health_until, request
from performance_ab import Cell, write_json


def await_forward(cell, path, status, code, requested=None):
    deadline = time.monotonic() + 6
    while time.monotonic() < deadline:
        cell.scrape()
        events = [e for e in cell.evidence.values() if e['context']['path'] == path]
        if len(events) == 1 and events[0].get('forward'):
            event = events[0]
            result = event['forward']
            assert event['decision']['verdict'] == 'ALLOW' and event['decision']['coverage'] == 'COMPLETE'
            assert result['http_status'] == status and result['reason_code'] == code, result
            if requested is not None:
                assert result.get('client_certificate_requested', False) is requested, result
            return event
        time.sleep(.05)
    raise AssertionError('correlated forward result missing: ' + path)


def save_final(cell):
    try:
        cell.scrape()
        write_json(cell.output / 'evidence.json', list(cell.evidence.values()))
        write_json(cell.output / 'health.json', cell.health)
        if (cell.root / 'origin.jsonl').exists():
            shutil.copyfile(cell.root / 'origin.jsonl', cell.output / 'origin.jsonl')
    finally:
        cell.cleanup()


def restart_origin(cell, *, version='1.3', auth='none', certificate='backend.crt'):
    for process in cell.processes:
        if process.pid in [int(p) for p in (cell.groups['origin'] / 'cgroup.procs').read_text().split()]:
            process.terminate()
            process.wait(timeout=10)
    ready = cell.root / 'negative-origin.ready'
    ready.unlink(missing_ok=True)
    origin = cell.start(cell.dmz, 'origin', ['python3', Path(__file__).with_name('tls_negative_origin.py'),
                        cell.root, '--tls', version, '--auth', auth, '--certificate', certificate], os.environ)
    deadline = time.monotonic() + 10
    while not ready.exists() and time.monotonic() < deadline:
        assert origin.poll() is None, 'synthetic TLS origin failed to start'
        time.sleep(.05)
    assert ready.exists()


def commit(cell, candidate):
    previous = cell.api('config')['version']['version']
    cell.api('config/candidate', 'PUT', candidate)
    result = cell.api('policies/commit', 'POST', {'expected_version': previous})
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        health = cell.api('request-gate/health')
        if health['generation'] == result['version'] and health['workers_ready'] == 2 and health['status'] == 'healthy':
            return result['version']
        time.sleep(.1)
    raise AssertionError('new generation did not become healthy')


def run_tls(args):
    args.checks, args.fail_mode, args.gate_overrides = True, 'CLOSE', {}
    cell = Cell(args, 'tls-negative-final-B25', 'B', 'W1', 1)
    report = []
    try:
        cell.setup()
        manifest = json.loads((cell.output / 'manifest.json').read_text())
        candidate = copy.deepcopy(manifest['config'])
        for version in ('1.2', '1.3'):
            for auth in ('none', 'optional', 'required'):
                label = 'tls' + version.replace('.', '') + '-' + auth
                restart_origin(cell, version=version, auth=auth)
                status = 502 if auth == 'required' else 200
                result = request(cell, report, label, status, workload='W2')
                path = result['client'][0]['nonce']
                code = 'TLS_UPSTREAM_MTLS_UNSUPPORTED' if auth == 'required' else 'UPSTREAM_RESPONSE_RECEIVED'
                result['forward_evidence'] = await_forward(cell, path, status, code, auth != 'none')
                rows = [json.loads(s) for s in (cell.root / 'origin.jsonl').read_text().splitlines()]
                arrivals = [r for r in rows if r['path'] == path and r['event'] == 'complete']
                if auth != 'required':
                    assert len(arrivals) == 1 and not arrivals[0]['client_certificate']
                    assert arrivals[0]['tls_version'] == 'TLSv' + version
                else:
                    assert not arrivals
                write_json(cell.output / 'cases.json', report)
            restart_origin(cell, version=version)
            wrong = copy.deepcopy(candidate)
            wrong['security_profiles'][0]['request_gate']['upstream_server_name'] = 'wrong-origin.example.test'
            generation = commit(cell, wrong)
            result = request(cell, report, 'hostname-mismatch-tls' + version.replace('.', ''), 502)
            result['forward_evidence'] = await_forward(cell, result['client'][0]['nonce'], 502, 'TLS_UPSTREAM_VERIFY_FAILED')
            assert result['forward_evidence']['decision']['config_generation'] == generation
            commit(cell, candidate)
            request(cell, report, 'hostname-restored-tls' + version.replace('.', ''))
        subprocess.run([str(args.bin_dir / 'm4-extended-client'), '-cert-root', str(cell.root), '-issue-expired'], check=True)
        shutil.copyfile(cell.root / 'backend-expired.crt', cell.output / 'backend-expired.crt')
        restart_origin(cell, certificate='backend-expired.crt')
        result = request(cell, report, 'expired-origin', 502)
        result['forward_evidence'] = await_forward(cell, result['client'][0]['nonce'], 502, 'TLS_UPSTREAM_VERIFY_FAILED')
        restart_origin(cell)
        request(cell, report, 'after-expired-origin-control')
        write_json(cell.output / 'cases.json', report)
        write_json(cell.output / 'summary.json', {'passed': True, 'cases': len(report),
                  'tls_verified': True, 'versions': ['1.2', '1.3'], 'auth': ['none', 'optional', 'required']})
    except Exception as exc:
        write_json(cell.output / 'failure.json', {'error': str(exc).replace(cell.token, '<redacted>')})
        raise
    finally:
        save_final(cell)


def run_ipc(args):
    for fail_mode in ('OPEN', 'CLOSE'):
        args.checks, args.fail_mode, args.gate_overrides = True, fail_mode, {}
        cell = Cell(args, 'ipc-unavailable-' + fail_mode, 'B', 'W1', 1)
        client = None
        gate, away = cell.root / 'gate.sock', cell.root / 'temporarily-unreachable.sock'
        try:
            cell.setup()
            client = InteractiveClient(cell)
            client.send(op='request', id='warm', path='/m4x/ipc/warm')
            warm = client.wait('warm'); check_response(warm, 200)
            # Start immediately after a fresh heartbeat. Only the isolated IPC
            # pathname is briefly unavailable; restore before the next sync.
            before = cell.api('request-gate/health')
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline:
                current = cell.api('request-gate/health')
                if current['updated_at'] != before['updated_at']:
                    break
                time.sleep(.02)
            else:
                raise AssertionError('no fresh heartbeat before IPC fault')
            gate.rename(away)
            try:
                client.send(op='request', id='ipc', path='/m4x/ipc/fault', method='POST', body='must-not-reach-origin')
                row = client.wait('ipc', timeout=4)
            finally:
                away.rename(gate)
            check_response(row, 503, warm['connection'])
            inspect_origin(cell, {'/m4x/ipc/warm':1, '/m4x/ipc/fault':0})
            client.send(op='request', id='restored', path='/m4x/ipc/restored')
            restored = client.wait('restored'); check_response(restored, 200, warm['connection'])
            client.close(); client = None
            health_until(cell, 2)
            write_json(cell.output / 'summary.json', {'passed':True, 'fail_mode':fail_mode,
                       'client':row, 'restored':restored, 'fault_scope':'isolated production request-gate IPC pathname temporarily unreachable; engine and proxy still running'})
        except Exception as exc:
            write_json(cell.output / 'failure.json', {'error':str(exc).replace(cell.token, '<redacted>')})
            raise
        finally:
            try:
                if away.exists() and not gate.exists():
                    away.rename(gate)
                if client:
                    client.close()
            finally:
                save_final(cell)


def reconstruct_request(data):
    assert data[:4] == b'\xd4\xc3\xb2\xa1'
    offset, streams = 24, {}
    while offset < len(data):
        assert offset + 16 <= len(data)
        length = struct.unpack_from('<I', data, offset+8)[0]
        offset += 16
        frame = data[offset:offset+length]; offset += length
        assert len(frame) == length
        if len(frame) < 54 or frame[12:14] != b'\x08\x00':
            continue
        ip = frame[14:]
        ihl = (ip[0]&15)*4
        if ip[9] != 6:
            continue
        tcp = ip[ihl:]
        total = struct.unpack_from('!H', ip, 2)[0]
        payload = tcp[(tcp[12]>>4)*4:total-ihl]
        if payload:
            key = (ip[12:16], tcp[:2])
            sequence = struct.unpack_from('!I',tcp,4)[0]
            streams.setdefault(key,{})[sequence]=payload
    requests = [b''.join(payload for _,payload in sorted(pieces.items())) for pieces in streams.values()]
    matches = [value for value in requests if value.startswith(b'POST /m4x/corpus/')]
    assert len(matches) == 1
    return matches[0]


def run_corpus(args):
    args.checks, args.fail_mode, args.gate_overrides = True, 'CLOSE', {}
    cell = BarrierCell(args, 'corpus-final-B25', 'B', 'W2', 1)
    client, report, expected = None, [], {}
    try:
        cell.setup()
        restart_origin(cell)
        client = InteractiveClient(cell)
        fixture = b'{"message":"harmless corpus fixture","amount":17}'
        bodies = [('identity', fixture), ('gzip', gzip.compress(fixture, mtime=0)),
                  ('deflate', zlib.compress(fixture))]
        secret = 'synthetic-private-value-not-for-evidence'
        for encoding, body in bodies:
            identifier, path = 'corpus-' + encoding, '/m4x/corpus/' + encoding
            headers = {'X-M4-Order':['first','second','third'], 'Authorization':['Bearer ' + secret],
                       'Cookie':['session=' + secret], 'Content-Type':['application/json']}
            release = cell.barrier.hold(path)
            client.send(op='request', id=identifier, path=path, method='POST', body_base64=base64.b64encode(body).decode(),
                        encoding=encoding, headers=headers)
            ack = wait_ack(cell, path)
            pcap = Path(ack['pcap']).read_bytes()
            request_bytes = reconstruct_request(pcap)
            head, decoded = request_bytes.split(b'\r\n\r\n',1)
            assert decoded == fixture, 'detector did not receive the promised decoded fixture'
            assert secret.encode() not in request_bytes
            ordered = [line.split(b':',1)[1].strip() for line in head.split(b'\r\n')[1:] if line.lower().startswith(b'x-m4-order:')]
            assert ordered == [b'first',b'second',b'third'], ordered
            (cell.output / (identifier+'.pcap')).write_bytes(pcap)
            (cell.output / (identifier+'.pcap')).chmod(0o600)
            release.set()
            row = client.wait(identifier); check_response(row, 200)
            receipt = row['origin_receipt']
            assert receipt['header_digests']['x-m4-order'] == hashlib.sha256(b'first\0second\0third').hexdigest()
            assert receipt['header_digests']['authorization'] == hashlib.sha256(('Bearer '+secret).encode()).hexdigest()
            assert receipt['header_digests']['cookie'] == hashlib.sha256(('session='+secret).encode()).hexdigest()
            expected[path] = 1
            report.append({'encoding':encoding,'client':row,'raw_bytes':len(body),'decoded_sha256':hashlib.sha256(fixture).hexdigest(),'passed':True})
        client.close(); client = None
        inspect_origin(cell, expected)
        cell.scrape()
        exported = json.dumps(list(cell.evidence.values()))
        assert secret not in exported
        write_json(cell.output / 'cases.json',report)
        write_json(cell.output / 'summary.json',{'passed':True,'cases':len(report),'secret_absent_from_evidence':True,
                   'scope':'client raw digest -> decoded PCAP HTTP -> original raw digest at origin; repeated headers and secret filtering also checked'})
    except Exception as exc:
        write_json(cell.output / 'failure.json',{'error':str(exc).replace(cell.token,'<redacted>')})
        raise
    finally:
        try:
            if client:
                client.close()
        finally:
            try:
                if hasattr(cell, 'barrier'):
                    cell.barrier.close()
            finally:
                save_final(cell)


if __name__ == '__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('--bin-dir',type=Path,required=True)
    parser.add_argument('--worker-config',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    args.bin_dir,args.output=args.bin_dir.resolve(),args.output.resolve()
    args.seconds,args.minimum,args.warmup,args.protocol=0,1,0,'h2'
    run_tls(args)
    run_ipc(args)
    run_corpus(args)
