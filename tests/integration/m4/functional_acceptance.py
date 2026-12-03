#!/usr/bin/env python3
"""Fault and body-policy acceptance against isolated production M4 binaries."""
import argparse
import copy
import errno
import json
import os
import re
import struct
from pathlib import Path
import signal
import subprocess
import time

from performance_ab import Cell, write_json


def worker_pids(cell):
    pids = [int(v) for v in (cell.groups['proxy'] / 'cgroup.procs').read_text().split()]
    return [pid for pid in pids if Path(f'/proc/{pid}/comm').read_text().strip() == 'Suricata-Main']


def health_until(cell, ready, timeout=20):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        health = cell.api('request-gate/health')
        cell.health.append(health)
        if health['workers_ready'] == ready and health['proxy_reachable']:
            return health
        time.sleep(.2)
    raise AssertionError(f'workers did not reach {ready}: {health}')


def start_client(cell, label, expected=200, **flags):
    destination = cell.output / label
    destination.mkdir()
    argv = [cell.args.bin_dir / 'm4-bench', '-output', destination, '-cert-root', cell.root,
            '-seconds', '0', '-minimum', '1', '-rate', '1', '-marker-every', '0',
            '-expect-status', str(expected), '-run-id', 'm4' + label.replace('-', '')]
    for key, value in flags.items():
        if isinstance(value, bool):
            argv += ['-' + key.replace('_', '-') + '=' + str(value).lower()]
        else:
            argv += ['-' + key.replace('_', '-'), str(value)]
    out = (destination / 'summary.json').open('wb')
    err = (destination / 'stderr.log').open('wb')
    process = subprocess.Popen(['ip', 'netns', 'exec', cell.wan, *map(str, argv)], stdout=out, stderr=err, start_new_session=True)
    cell.processes.append(process)
    out.close()
    err.close()
    return process, destination


def finish_client(process, destination):
    assert process.wait(timeout=30) == 0
    result = json.loads((destination / 'summary.json').read_text())
    rows = [json.loads(v) for v in (destination / 'client.jsonl').read_text().splitlines()]
    assert result['errors'] == 0, result
    return rows


def origin_assertions(cell, rows):
    log = cell.root / 'origin.jsonl'
    origin = [json.loads(v) for v in log.read_text().splitlines()] if log.exists() else []
    for row in rows:
        complete = [v for v in origin if v['path'] == row['nonce'] and v['event'] == 'complete']
        starts = [v for v in origin if v['path'] == row['nonce'] and v['event'] == 'start']
        expected = 1 if row['expected_status'] == 200 else 0
        assert len(starts) == len(complete) == expected, (row, starts, complete)


def request(cell, report, label, expected=200, **flags):
    rows = finish_client(*start_client(cell, label, expected, **flags))
    origin_assertions(cell, rows)
    # Forward outcomes are reported asynchronously after the client response.
    # Wait for inspected fixtures; parser/admission rejections can lack an ID.
    required = expected not in (400, 413, 414, 421, 431)
    deadline = time.monotonic() + (5 if required else .2)
    while True:
        cell.scrape()
        events = [event for event in cell.evidence.values() if event['context']['path'] == rows[0]['nonce']]
        if events or time.monotonic() >= deadline:
            break
        time.sleep(.05)
    assert not required or len(events) == 1, f'evidence missing or duplicated for {label}'
    item = {'case': label, 'client': rows, 'evidence': events, 'passed': True}
    report.append(item)
    write_json(cell.output / 'cases.json', report)
    return item


def await_arrival_gap(cell, destination):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        lines = (destination / 'client.jsonl').read_text().splitlines()
        if lines:
            latest = json.loads(lines[-1])
            gap = (time.time_ns() - latest['scheduled_ns']) / 1e9
            if .050 < gap < .075 and not list((cell.root / 'jobs').glob('job-*')):
                return latest
        time.sleep(.001)
    raise AssertionError('arrival gap could not be synchronized')


def application_bytes_in_pause(path, start_ns, end_ns):
    data = path.read_bytes()
    assert data[:4] in (b'\xd4\xc3\xb2\xa1', b'\x4d\x3c\xb2\xa1')
    nano = data[:4] == b'\x4d\x3c\xb2\xa1'
    assert struct.unpack_from('<I', data, 20)[0] == 1, 'expected Ethernet capture'
    offset, total = 24, 0
    while offset < len(data):
        seconds, fraction, size, _ = struct.unpack_from('<IIII', data, offset)
        frame = data[offset + 16:offset + 16 + size]
        offset += 16 + size
        timestamp = seconds * 1000000000 + fraction * (1 if nano else 1000)
        if not start_ns <= timestamp < end_ns or len(frame) < 54 or frame[12:14] != b'\x08\x00':
            continue
        ip = frame[14:]
        header = (ip[0] & 15) * 4
        if ip[9] != 6 or ip[16:20] != bytes((10, 20, 0, 10)):
            continue
        tcp = ip[header:]
        if struct.unpack_from('!H', tcp, 2)[0] == 443:
            total += max(0, struct.unpack_from('!H', ip, 2)[0] - header - (tcp[12] >> 4) * 4)
    return total


def held_until_verdict(cell, report, fail_mode):
    label = 'holdengine-' + fail_mode
    process, destination = start_client(cell, label, workload='W2', rate=10, seconds=6, minimum=60)
    time.sleep(1.5)
    await_arrival_gap(cell, destination)
    capture_path = cell.output / 'held-before-verdict.pcap'
    with (cell.output / 'capture.log').open('wb') as log:
        capture = subprocess.Popen(['ip', 'netns', 'exec', cell.dmz, 'tcpdump', '-U', '--immediate-mode', '-Z', 'root', '-i', 'd' + cell.suffix,
                                    '-w', str(capture_path), 'tcp', 'port', '443'], stdout=log, stderr=log, start_new_session=True)
    cell.processes.append(capture)
    time.sleep(.2)
    latest = await_arrival_gap(cell, destination)
    engine_pid = cell.processes[0].pid
    observed = set()
    stopped_at = time.time_ns()
    os.kill(engine_pid, signal.SIGSTOP)
    try:
        until = time.monotonic() + .4
        pattern = re.compile(rb'/m4b/m4holdengine[A-Z]+/[0-9]{7}')
        while time.monotonic() < until:
            for pcap in (cell.root / 'jobs').glob('job-*/request.pcap'):
                try:
                    observed.update(n.decode() for n in pattern.findall(pcap.read_bytes()))
                except FileNotFoundError:
                    pass
            time.sleep(.002)
        origin = [json.loads(v) for v in (cell.root / 'origin.jsonl').read_text().splitlines()]
        future = [n for n in observed if int(n.rsplit('/', 1)[-1]) > latest['index']]
        assert future, 'no decrypted request was observed while the engine was paused'
        assert not any(v['path'] in future for v in origin), 'origin received a held request'
    finally:
        resumed_at = time.time_ns()
        os.kill(engine_pid, signal.SIGCONT)
        capture.send_signal(signal.SIGINT)
        capture.wait(timeout=5)
    rows = finish_client(process, destination)
    origin_assertions(cell, rows)
    assert capture_path.stat().st_size > 200, 'packet capture lacked a positive traffic control'
    payload = application_bytes_in_pause(capture_path, stopped_at, resumed_at)
    assert payload == 0, f'{payload} upstream TLS payload bytes before engine authorization'
    report.append({'case': 'held-until-verdict-' + fail_mode, 'passed': True,
                   'engine_pid': engine_pid, 'stopped_ns': stopped_at, 'resumed_ns': resumed_at,
                   'observed_decrypted_requests': future, 'upstream_payload_bytes_while_paused': payload})
    write_json(cell.output / 'cases.json', report)


def exercise(args, fail_mode):
    args.checks = True
    args.fail_mode = fail_mode
    cell = Cell(args, 'functional-' + fail_mode, args.variant, 'W1', 10, tmpfs=True)
    report = []
    try:
        cell.setup()
        request(cell, report, 'clean-' + fail_mode)
        request(cell, report, 'sqli-uri-' + fail_mode, 403, marker_every=1)
        request(cell, report, 'xss-uri-' + fail_mode, 403, marker_every=1, marker_kind='xss')
        request(cell, report, 'sqli-body-' + fail_mode, 403, workload='W2', marker_every=1)
        request(cell, report, 'xss-body-' + fail_mode, 403, workload='W2', marker_every=1, marker_kind='xss')
        request(cell, report, 'host-mismatch-' + fail_mode, 421, wrong_host=True)
        request(cell, report, 'header-cap-' + fail_mode, 431, header_count=100)
        request(cell, report, 'uri-cap-' + fail_mode, 414, query_bytes=9000)
        request(cell, report, 'raw-below-limit-' + fail_mode, workload='W3', body_bytes=65535)
        request(cell, report, 'raw-at-limit-' + fail_mode, workload='W3', body_bytes=65536)
        partial = 200 if fail_mode == 'OPEN' else 413
        request(cell, report, 'raw-over-limit-' + fail_mode, partial, protocol='plain', workload='W3', body_bytes=65537)
        request(cell, report, 'gzip-safe-' + fail_mode, workload='W3', body_bytes=32768, encoding='gzip-safe')
        request(cell, report, 'gzip-sqli-' + fail_mode, 403, workload='W3', body_bytes=49152, encoding='gzip-safe', marker_every=1)
        ratio = request(cell, report, 'gzip-ratio-' + fail_mode, partial, protocol='plain', workload='W3', body_bytes=49152, encoding='gzip')
        assert ratio['client'][0]['decoded_fixture_bytes'] < 256 << 10
        assert ratio['client'][0]['decoded_fixture_bytes'] > 20 * ratio['client'][0]['raw_bytes']
        decoded = request(cell, report, 'gzip-decoded-cap-' + fail_mode, partial, protocol='plain', workload='W3', body_bytes=300000, encoding='gzip-balanced')
        assert decoded['client'][0]['decoded_fixture_bytes'] > 256 << 10
        assert decoded['client'][0]['raw_bytes'] < 65536
        assert decoded['client'][0]['decoded_fixture_bytes'] < 20 * decoded['client'][0]['raw_bytes']
        request(cell, report, 'bad-gzip-' + fail_mode, 400, protocol='plain', workload='W3', encoding='bad-gzip')
        request(cell, report, 'unsupported-encoding-' + fail_mode, 200 if fail_mode == 'OPEN' else 503, protocol='plain', workload='W3', encoding='br')

        held_until_verdict(cell, report, fail_mode)

        # Keep one connection busy across three heartbeats while its unrelated
        # worker cannot restart. This exercises the production supervisor.
        workers = worker_pids(cell)
        assert len(workers) == 2, workers
        proxy_pid = cell.processes[1].pid
        burst, destination = start_client(cell, 'partial-recovery-' + fail_mode,
                                         rate=10, seconds=8, minimum=80, marker_every=0)
        time.sleep(2)
        disabled = cell.launcher.with_name('suricata-disabled')
        cell.launcher.rename(disabled)
        # Synchronize in the middle of the 100 ms arrival gap after a
        # completed request, rather than racing the next request's build.
        await_arrival_gap(cell, destination)
        os.kill(workers[0], signal.SIGKILL)
        degraded = health_until(cell, 1)
        time.sleep(2.2)
        assert Path(f'/proc/{workers[1]}').exists()
        disabled.rename(cell.launcher)
        rows = finish_client(burst, destination)
        origin_assertions(cell, rows)
        assert sum(not row['reused'] for row in rows) == 1, 'downstream connection was replaced'
        assert cell.processes[1].pid == proxy_pid and cell.processes[1].poll() is None
        restored = health_until(cell, 2)
        report.append({'case': 'idle-worker-isolation-' + fail_mode, 'passed': True, 'degraded': degraded, 'restored': restored, 'connection_reopens': 0})
        write_json(cell.output / 'cases.json', report)

        cell.launcher.rename(disabled)
        for pid in worker_pids(cell):
            os.kill(pid, signal.SIGKILL)
        unavailable = health_until(cell, 0)
        failure_status = 200 if fail_mode == 'OPEN' else 503
        result = request(cell, report, 'all-workers-down-' + fail_mode, failure_status, protocol='plain')
        assert result['evidence'][0]['decision']['coverage'] == 'UNAVAILABLE'
        assert not result['evidence'][0]['inspection']['completed']
        result['health'] = unavailable
        disabled.rename(cell.launcher)
        health_until(cell, 2)
        request(cell, report, 'after-worker-recovery-' + fail_mode)

        # Fill only the disposable job mount. File and inode failures must
        # reach the configured inspection failure policy before the origin.
        fill = cell.root / 'jobs' / 'quota-fixture'
        with fill.open('wb') as file:
            try:
                while True:
                    file.write(bytes(1 << 20))
                    file.flush()
            except OSError as exc:
                assert exc.errno == errno.ENOSPC
        request(cell, report, 'tmpfs-byte-full-' + fail_mode, failure_status, protocol='plain')
        fill.unlink()
        files = []
        try:
            for n in range(2000):
                path = cell.root / 'jobs' / f'inode-fixture-{n}'
                path.touch(exist_ok=False)
                files.append(path)
        except OSError as exc:
            assert exc.errno == errno.ENOSPC
        assert len(files) < 2000
        request(cell, report, 'tmpfs-inode-full-' + fail_mode, failure_status, protocol='plain')
        for path in files:
            path.unlink()
        request(cell, report, 'after-quota-recovery-' + fail_mode)
        assert len(list((cell.root / 'jobs').glob('job-*'))) == 0

        # An insufficient sensor body window must never become Running.
        previous = cell.api('config')['version']['version']
        candidate = copy.deepcopy(json.loads((cell.output / 'manifest.json').read_text())['config'])
        candidate['security_profiles'][0]['name'] += ' coverage-preflight'
        original_sensor = cell.sensor_config.read_text()
        short_sensor = original_sensor.replace('request-body-limit: 4mb', 'request-body-limit: 1kb')
        assert short_sensor != original_sensor
        cell.sensor_config.write_text(short_sensor)
        try:
            cell.api('config/candidate', 'PUT', candidate)
            try:
                cell.api('policies/commit', 'POST', {'expected_version': previous})
            except RuntimeError as exc:
                assert 'GATE_SENSOR_COVERAGE_INSUFFICIENT' in str(exc), str(exc)
            else:
                raise AssertionError('insufficient sensor coverage became Running')
        finally:
            cell.sensor_config.write_text(original_sensor)
        health_until(cell, 2, timeout=40)
        assert cell.api('config')['version']['version'] == previous
        report.append({'case': 'sensor-coverage-preflight-' + fail_mode, 'passed': True, 'running_generation': previous})
        request(cell, report, 'after-coverage-preflight-' + fail_mode)
        write_json(cell.output / 'summary.json', {'passed': True, 'cases': len(report), 'fail_mode': fail_mode})
        print(json.dumps({'fail_mode': fail_mode, 'passed': True, 'cases': len(report)}), flush=True)
    except Exception as exc:
        write_json(cell.output / 'failure.json', {'error': str(exc).replace(cell.token, '<redacted>')})
        raise
    finally:
        try:
            cell.scrape()
            write_json(cell.output / 'evidence.json', list(cell.evidence.values()))
            write_json(cell.output / 'health.json', cell.health)
            if (cell.root / 'origin.jsonl').exists():
                (cell.output / 'origin.jsonl').write_bytes((cell.root / 'origin.jsonl').read_bytes())
        except Exception as exc:
            write_json(cell.output / 'final-scrape-error.json', {'error':str(exc).replace(cell.token,'<redacted>')})
        finally:
            cell.cleanup()


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--bin-dir', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--worker-config', type=Path, required=True)
    parser.add_argument('--variant', choices=['B','D'],default='B')
    args = parser.parse_args()
    args.bin_dir = args.bin_dir.resolve()
    args.output = args.output.resolve()
    args.seconds, args.minimum, args.warmup, args.protocol = 0, 1, 0, 'h2'
    for mode in ('CLOSE', 'OPEN'):
        exercise(args, mode)
