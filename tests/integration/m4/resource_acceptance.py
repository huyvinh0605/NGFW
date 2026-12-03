#!/usr/bin/env python3
"""Verify pre-build rejection and held-byte caps through the actual proxy."""
import argparse
from collections import Counter
import json
import os
from pathlib import Path
import signal
import time

from performance_ab import Cell, write_json
from functional_acceptance import start_client, request, worker_pids


def stable_health(cell):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        h = cell.api('request-gate/health')
        cell.health.append(h)
        if not h.get('active_requests') and not h.get('pcap_bytes') and not h.get('held_http_bytes') and h['workers_ready'] == 2:
            return h
        time.sleep(.1)
    raise AssertionError('reservations failed to drain')


def zero_build(args, fail_mode):
    args.checks, args.fail_mode = True, fail_mode
    args.gate_overrides = {'queue_bytes': 65536}
    cell = Cell(args, 'prebuild-' + fail_mode, args.variant, 'W3', 10)
    try:
        cell.setup()
        before = stable_health(cell)
        cases = []
        item = request(cell, cases, 'prebuild-' + fail_mode, 200 if fail_mode == 'OPEN' else 503,
                       protocol='plain', workload='W3', body_bytes=65536)
        time.sleep(1.2)
        after = stable_health(cell)
        assert item['evidence'][0]['inspection']['error_code'] == 'GATE_QUEUE_FULL'
        builds = after['counters'].get('pcap_builds', 0) - before['counters'].get('pcap_builds', 0)
        assert builds == 0, f'{builds} captures built despite prior byte admission rejection'
        assert not list((cell.root / 'jobs').glob('job-*'))
        write_json(cell.output / 'summary.json', {'passed': True, 'builds': builds, 'before': before, 'after': after})
    finally:
        cell.cleanup()


def held_caps(args):
    args.checks, args.fail_mode = True, 'CLOSE'
    args.gate_overrides = {'max_held_http_bytes': 2 << 20, 'max_held_http_bytes_per_client': 1 << 20, 'request_timeout_ms': 5000}
    cell = Cell(args, 'held-byte-caps', args.variant, 'W3', 10000)
    stopped = []
    try:
        cell.setup()
        before = stable_health(cell)
        for pid in worker_pids(cell):
            os.kill(pid, signal.SIGSTOP)
            stopped.append(pid)
        process, destination = start_client(cell, 'bytecaps', workload='W3', body_bytes=49152, encoding='gzip-safe',
                                             connections=2, streams=32, rate=10000, minimum=64, timeout='8s')
        time.sleep(1.4)
        held = cell.api('request-gate/health')
        resource = cell.collect()
        assert held['peak_held_http_bytes'] <= 2 << 20
        assert held['held_http_bytes'] > 0
        assert not (cell.root / 'origin.jsonl').exists() or not (cell.root / 'origin.jsonl').read_text().strip()
        for pid in stopped:
            os.kill(pid, signal.SIGCONT)
        stopped = []
        assert process.wait(timeout=15) == 0
        rows = [json.loads(line) for line in (destination / 'client.jsonl').read_text().splitlines()]
        assert all(row['status'] in (200, 503) and not row.get('error') and row['transport_attempts'] == 1 for row in rows)
        counts = Counter(row['status'] for row in rows)
        assert counts[503] > 0 and counts[200] > 0, counts
        origin = [json.loads(line) for line in (cell.root / 'origin.jsonl').read_text().splitlines()]
        starts = Counter(row['path'] for row in origin if row['event'] == 'start')
        completes = Counter(row['path'] for row in origin if row['event'] == 'complete')
        for row in rows:
            expected = int(row['status'] == 200)
            assert starts[row['nonce']] == completes[row['nonce']] == expected
            assert row['status'] != 200 or row['body_ok']
        time.sleep(1.2)
        after = stable_health(cell)
        assert after['peak_held_http_bytes'] <= 2 << 20
        rejected = after['counters'].get('capacity_rejected', 0) - before['counters'].get('capacity_rejected', 0)
        built = after['counters'].get('pcap_builds', 0) - before['counters'].get('pcap_builds', 0)
        assert rejected == counts[503] and built == counts[200], (rejected, built, counts)
        assert not list((cell.root / 'jobs').glob('job-*'))
        write_json(cell.output / 'summary.json', {'passed': True, 'requests': len(rows), 'statuses': counts,
                   'capacity_rejected': rejected, 'captures_built': built, 'before': before, 'held': held, 'after': after, 'resource_while_held': resource})
        (cell.output / 'origin.jsonl').write_bytes((cell.root / 'origin.jsonl').read_bytes())
        cell.scrape()
        write_json(cell.output / 'evidence.json', list(cell.evidence.values()))
    finally:
        for pid in stopped:
            try:
                os.kill(pid, signal.SIGCONT)
            except ProcessLookupError:
                pass
        cell.cleanup()


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--bin-dir', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--worker-config', type=Path, required=True)
    parser.add_argument('--variant', choices=['B', 'D'], default='D')
    args = parser.parse_args()
    args.bin_dir, args.output = args.bin_dir.resolve(), args.output.resolve()
    args.seconds, args.minimum, args.warmup, args.protocol = 0, 1, 0, 'h2'
    for mode in ('CLOSE', 'OPEN'):
        zero_build(args, mode)
    held_caps(args)
