#!/usr/bin/env python3
"""Evaluate frozen paired cells without discarding failures or tail samples."""
import argparse
import itertools
import json
from pathlib import Path
import random
import statistics

METRICS = {
    'cpu_ms_per_full': ('cpu_ms_per_full', 1.05, 'lower'),
    'p95_ttfb_ms': ('ttfb_ms.0.95', 1.05, 'lower'),
    'p99_ttfb_ms': ('ttfb_ms.0.99', 1.05, 'lower'),
    'goodput': ('goodput', .95, 'higher'),
    'peak_pipeline_pss': ('peak_pipeline_pss', 1.10, 'lower'),
    'peak_proxy_cgroup': ('peak_proxy_cgroup', 1.10, 'lower'),
}


def field(record, path):
    if path.startswith('ttfb_ms.'):
        return record['ttfb_ms'][path[len('ttfb_ms.'):]]
    return record[path]


def quantile(values, q):
    values = sorted(values)
    position = (len(values) - 1) * q
    left = int(position)
    return values[left] + (values[min(left + 1, len(values) - 1)] - values[left]) * (position - left)


def paired_ratios(reference, candidate):
    ratios = [b / a for a, b in zip(reference, candidate)]
    # Exhaust all 6^6 resamples for the required six pairs; use a fixed-seed
    # bootstrap only for larger cohorts. The unit is a whole matched pair.
    if len(ratios) <= 6:
        bootstrap = [statistics.median(sample) for sample in itertools.product(ratios, repeat=len(ratios))]
    else:
        rng = random.Random(20261130)
        bootstrap = [statistics.median(rng.choices(ratios, k=len(ratios))) for _ in range(50000)]
    return {'ratio_median': statistics.median(ratios), 'ratio_ci95': [quantile(bootstrap, .025), quantile(bootstrap, .975)],
            'pair_ratios': ratios, 'reference_median': statistics.median(reference), 'candidate_median': statistics.median(candidate),
            'reference_range': [min(reference), max(reference)], 'candidate_range': [min(candidate), max(candidate)]}


def evaluate(root, workload, reference, candidate, count=6):
    pairs, absent = [], []
    for i in range(1, count + 1):
        paths = [root / f'{workload}-{i:02}-{variant}' / 'summary.json' for variant in (reference, candidate)]
        if not all(path.exists() for path in paths):
            absent.append(i)
            continue
        pairs.append(tuple(json.loads(path.read_text()) for path in paths))
    result = {'workload': workload, 'reference': reference, 'candidate': candidate, 'pairs': len(pairs), 'required_pairs': count,
              'missing_pairs': absent, 'metrics': {}, 'valid': bool(pairs) and not absent,
              'correctness': all(a['passed'] and b['passed'] for a, b in pairs) if pairs else False}
    if not pairs:
        result['status'] = 'NOT_RUN'
        return result
    for name, (path, bound, direction) in METRICS.items():
        values = paired_ratios([field(a, path) for a, _ in pairs], [field(b, path) for _, b in pairs])
        lo, hi = values['ratio_ci95']
        if direction == 'lower':
            status = 'PASS' if hi <= bound else 'FAIL' if lo > bound else 'INCONCLUSIVE'
        else:
            status = 'PASS' if lo >= bound else 'FAIL' if hi < bound else 'INCONCLUSIVE'
        values.update(bound=bound, direction=direction, status=status if result['valid'] else 'INCONCLUSIVE')
        result['metrics'][name] = values
    cells = [cell for pair in pairs for cell in pair]
    result.update(requests=sum(c['requests'] for c in cells), full=sum(c['full'] for c in cells),
                  min_vm_available_fraction=min(c['min_vm_available_fraction'] for c in cells),
                  oom_kills=sum(c['oom_kill_delta'] for c in cells), jobs_after=sum(c['jobs_after'] for c in cells),
                  transport_or_fixture_errors=sum(c['client_errors'] for c in cells),
                  max_client_queue_ms=max(c['client_queue_max_ms'] for c in cells))
    acceptable = result['valid'] and result['correctness'] and result['min_vm_available_fraction'] >= .15 and not result['oom_kills'] and not result['jobs_after']
    statuses = [m['status'] for m in result['metrics'].values()]
    result['status'] = 'PASS' if acceptable and all(s == 'PASS' for s in statuses) else 'FAIL' if not result['correctness'] or 'FAIL' in statuses or result['oom_kills'] else 'INCONCLUSIVE'
    result['optional_improvement'] = any(result['metrics'][m]['ratio_median'] <= .90 and result['metrics'][m]['ratio_ci95'][1] < 1 for m in ('cpu_ms_per_full', 'p99_ttfb_ms'))
    result['select_optional'] = result['status'] == 'PASS' and result['optional_improvement']
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('root', type=Path)
    parser.add_argument('--workload', default='W1')
    parser.add_argument('--reference', default='A')
    parser.add_argument('--candidate', default='D')
    parser.add_argument('--pairs', type=int, default=6)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    result = evaluate(args.root, args.workload, args.reference, args.candidate, args.pairs)
    data = json.dumps(result, indent=2) + '\n'
    if args.output:
        args.output.write_text(data)
    print(data)
