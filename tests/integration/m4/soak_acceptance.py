#!/usr/bin/env python3
"""30-minute real M4 soak followed by ten-minute idle retention acceptance."""
import argparse
from collections import Counter
import json
import os
from pathlib import Path
import signal
import threading
import time

from performance_ab import Cell, write_json
from functional_acceptance import worker_pids


def required_faults(seconds):
    # The endpoint itself is outside the arrival window: a 180 s smoke has
    # fault opportunities at 60 and 120 s, while a full soak requires >=3.
    return min(3, max(0, int((seconds - .000001) // 60)))


def start_load(cell, label, workload, rate, seconds):
    destination = cell.output / label
    destination.mkdir()
    argv = [cell.args.bin_dir / 'm4-bench', '-output', destination, '-cert-root', cell.root,
            '-workload', workload, '-protocol', 'h2', '-rate', str(rate), '-seconds', str(seconds),
            '-minimum', '0', '-connections', '1' if workload == 'W1' else '4', '-streams', '32',
            '-run-id', 'm4' + label, '-marker-every', '20', '-cancel-every', '100', '-cancel-after', '3ms']
    if workload == 'W3':
        argv += ['-encoding', 'mixed-gzip']
    with (destination / 'summary.json').open('wb') as out, (destination / 'stderr.log').open('wb') as err:
        process = cell.spawn(cell.wan, 'client', argv, os.environ, out, err)
    return process, destination


def run(args):
    cell = Cell(args, 'soak-' + args.variant, args.variant, 'W3', args.rate)
    phase, faults, thread = 'warmup', [], None
    try:
        cell.setup()
        for workload in ('W1', 'W2', 'W3'):
            cell.workload = workload
            assert not cell.client('warmup-' + workload, 10, 0)['errors']
            cell.scrape()

        def sample():
            while not cell.stop.is_set():
                try:
                    row = cell.collect()
                    row['phase'] = phase
                    cell.scrape()
                except Exception as exc:
                    cell.health.append({'sampler_error': str(exc).replace(cell.token, '<redacted>')})
                cell.stop.wait(1)

        phase = 'warm-idle'
        thread = threading.Thread(target=sample)
        thread.start()
        time.sleep(10)
        baseline = cell.collect()
        baseline['phase'] = phase
        phase, started, next_fault = 'soak', time.monotonic(), time.monotonic() + 60
        loads = [start_load(cell, 'soak' + w, w, args.rate / 3, args.soak_seconds) for w in ('W1', 'W2', 'W3')]
        active_before = baseline
        while any(process.poll() is None for process, _ in loads):
            if time.monotonic() > started + args.soak_seconds + 60:
                raise AssertionError('soak clients failed to drain')
            if time.monotonic() >= next_fault:
                # The 100-cycle ACK-boundary test covers busy-worker faults.
                # Here kill an idle sensor so the long run has repeatable fault
                # placement without arbitrarily destroying a transaction.
                if not list((cell.root / 'jobs').glob('job-*')):
                    workers = worker_pids(cell)
                    if len(workers) == 2:
                        faults.append({'utc_ns': time.time_ns(), 'monotonic_ns': time.monotonic_ns(), 'pid': workers[0]})
                        os.kill(workers[0], signal.SIGKILL)
                        next_fault = time.monotonic() + 60
            time.sleep(.02)
        for process, _ in loads:
            assert process.returncode == 0
        while time.monotonic() - started < args.soak_seconds:
            time.sleep(.01)
        cell.scrape()
        active_after, active_seconds = cell.collect(), time.monotonic() - started
        active_after['phase'] = phase
        phase = 'idle'
        idle_started = time.monotonic()
        while time.monotonic() - idle_started < args.idle_seconds:
            time.sleep(.25)
        cell.stop.set()
        thread.join(timeout=30)
        final = cell.collect()
        final['phase'] = phase
        cell.scrape()
        rows = [json.loads(line) for _, directory in loads for line in (directory / 'client.jsonl').read_text().splitlines()]
        origin = [json.loads(line) for line in (cell.root / 'origin.jsonl').read_text().splitlines()]
        starts = Counter(row['path'] for row in origin if row['event'] == 'start')
        completes = Counter(row['path'] for row in origin if row['event'] == 'complete')
        evidence = {event['context']['path']: event for event in cell.evidence.values()}
        issues, outcomes = [], Counter()
        fault_times = [f['utc_ns'] for f in faults] + [r['sent_ns'] + 3000000 for r in rows if r['cancelled']]
        for row in rows:
            event = evidence.get(row['nonce'])
            verdict = event['decision']['verdict'] if event else None
            outcomes['cancelled' if row['cancelled'] else str(row['status'])] += 1
            if starts[row['nonce']] > 1 or completes[row['nonce']] > 1:
                issues.append({'nonce': row['nonce'], 'reason': 'duplicate origin transaction'})
            if starts[row['nonce']] and verdict != 'ALLOW':
                issues.append({'nonce': row['nonce'], 'reason': 'origin received without an ALLOW'})
            if row['cancelled']:
                continue
            if row['transport_attempts'] > 1 or row.get('error'):
                issues.append({'nonce': row['nonce'], 'reason': 'unexpected transport failure/retry'})
            elif row['status'] == 503:
                during_fault = any(-100000000 <= row['sent_ns'] - stamp <= 12000000000 for stamp in fault_times)
                if not during_fault or not event or event['decision']['coverage'] != 'UNAVAILABLE' or starts[row['nonce']]:
                    issues.append({'nonce': row['nonce'], 'reason': 'invalid fault outcome'})
            elif row['status'] != row['expected_status'] or not event or event['decision']['coverage'] != 'COMPLETE' or not event['inspection']['completed']:
                issues.append({'nonce': row['nonce'], 'reason': 'fixture/coverage mismatch'})
            elif row['status'] == 200 and (not row['body_ok'] or completes[row['nonce']] != 1):
                issues.append({'nonce': row['nonce'], 'reason': 'body mismatch or missing origin completion'})
            elif row['status'] == 403 and starts[row['nonce']]:
                issues.append({'nonce': row['nonce'], 'reason': 'blocked fixture reached origin'})
        health = cell.health[-1]
        drained = all(health.get(k, 0) == 0 for k in ('active_requests', 'queue_depth', 'held_http_bytes', 'pcap_bytes', 'builder_bytes'))
        jobs_after = len(list((cell.root / 'jobs').glob('job-*')))
        baseline_pss, final_pss = baseline['pipeline_pss'], final['pipeline_pss']
        bound = baseline_pss + max(baseline_pss * .10, 16 << 20)
        oom = sum(final['groups'][label]['memory_events'].get('oom_kill', 0) - baseline['groups'][label]['memory_events'].get('oom_kill', 0) for label in ('engine', 'proxy'))
        errors = [h for h in cell.health if 'sampler_error' in h]
        cpu = sum(active_after['groups'][label]['cpu']['usage_usec'] - active_before['groups'][label]['cpu']['usage_usec'] for label in ('engine', 'proxy'))
        summary = {'passed': not issues and not errors and drained and not jobs_after and not oom and final_pss <= bound and health['workers_ready'] == 2,
                   'soak_seconds': active_seconds, 'idle_seconds': time.monotonic() - idle_started,
                   'required_soak_seconds': args.soak_seconds, 'required_idle_seconds': args.idle_seconds,
                   'harness_sha256': __import__('hashlib').sha256(Path(__file__).read_bytes()).hexdigest(),
                   'requests': len(rows), 'outcomes': outcomes, 'injected_idle_worker_faults': faults,
                   'warm_idle_pss': baseline_pss, 'final_idle_pss': final_pss, 'idle_pss_bound': bound,
                   'active_cpu_usec': cpu, 'active_cpu_one_vcpu_percent': cpu / (active_seconds * 10000),
                   'peak_pipeline_pss': max(s['pipeline_pss'] for s in cell.samples),
                   'min_vm_available_fraction': min(s['vm']['MemAvailable'] / s['vm']['MemTotal'] for s in cell.samples),
                   'oom_kills': oom, 'jobs_after': jobs_after, 'drained': drained,
                   'before': baseline, 'after': final, 'final_health': health, 'issues': issues, 'sampler_errors': errors}
        summary['passed'] = summary['passed'] and summary['min_vm_available_fraction'] >= .15
        summary['passed'] = summary['passed'] and len(faults) >= required_faults(args.soak_seconds)
        write_json(cell.output / 'summary.json', summary)
        write_json(cell.output / 'resources.json', cell.samples)
        write_json(cell.output / 'health.json', cell.health)
        write_json(cell.output / 'evidence.json', list(cell.evidence.values()))
        (cell.output / 'origin.jsonl').write_bytes((cell.root / 'origin.jsonl').read_bytes())
        (cell.output / 'stages.json').write_bytes((cell.root / 'stages.json').read_bytes())
        print(json.dumps({k: v for k, v in summary.items() if k not in ('before', 'after', 'final_health')}), flush=True)
        return summary['passed']
    except Exception as exc:
        write_json(cell.output / 'failure.json', {'error': str(exc).replace(cell.token, '<redacted>')})
        raise
    finally:
        cell.stop.set()
        if thread:
            thread.join(timeout=30)
        cell.cleanup()


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--bin-dir', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--worker-config', type=Path, required=True)
    parser.add_argument('--variant', choices=['B', 'D'], default='D')
    parser.add_argument('--rate', type=float, default=13.5)
    parser.add_argument('--soak-seconds', type=float, default=1800)
    parser.add_argument('--idle-seconds', type=float, default=600)
    args = parser.parse_args()
    args.bin_dir, args.output = args.bin_dir.resolve(), args.output.resolve()
    args.seconds, args.minimum, args.warmup, args.protocol = args.soak_seconds, 0, 30, 'h2'
    raise SystemExit(0 if run(args) else 1)
