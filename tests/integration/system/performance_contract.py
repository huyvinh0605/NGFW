"""Predeclared system workload budgets, balanced pair order and statistics.

Planning is separate from execution. A draft with unknown capacity has no
offered rate and cannot authorize a primary benchmark. Bootstrap unit is a
whole pair, never individual requests; no metric is chosen after results.
"""
import argparse
import csv
import hashlib
import itertools
import json
import math
from pathlib import Path
import random
import statistics

FULL = {'routed_tcp_ids': 20, 'routed_tcp_ips': 10, 'routed_udp_ips': 10,
        'm4_get': 30, 'm4_json': 20, 'm4_upload': 10}
TARGETS = {'W1': 'm4_get', 'W2': 'm4_json', 'W3': 'm4_upload'}
SCALAR_METRICS = {
    'cpu_ms_per_verified_work_unit': (1.05, 'lower'),
    'verified_units_per_second': (.95, 'higher'),
    'allowed_bytes_per_second': (.95, 'higher'),
    'principal_pss_peak_bytes': (1.10, 'lower'),
    'product_cgroup_sample_peak_bytes': (1.10, 'lower'),
    'product_cgroup_lifetime_peak_bytes': (1.10, 'lower'),
}


def nearest_rank(values, quantile):
    if not values or not 0 < quantile <= 1:
        raise ValueError('Nonempty values and quantile in (0,1] required')
    if any(not math.isfinite(v) for v in values):
        raise ValueError('Nonfinite observation; do not silently remove it')
    ordered = sorted(values)
    return ordered[max(0, math.ceil(len(ordered) * quantile) - 1)]


def vector(workload):
    if workload in ('FULL', 'SCALE'):
        return dict(FULL)
    if workload not in TARGETS:
        raise ValueError('Unknown registered workload')
    return {TARGETS[workload]: 80, 'routed_tcp_ids': 10, 'routed_tcp_ips': 5, 'routed_udp_ips': 5}


def decision_cohorts(workload, rate, tabs):
    if rate is None:
        rate_value = None
    elif not math.isfinite(rate) or rate <= 0:
        raise ValueError('Capacity-derived offered rate must be positive')
    else:
        rate_value = rate
    if tabs not in (1, 5):
        raise ValueError('Primary tabs must be 1 or 5')
    cohorts = []
    for name, weight in vector(workload).items():
        total = None if rate_value is None else rate_value * weight / 100
        for outcome, fraction in (('clean', .95), ('marker', .05)):
            # Intentional routed IPS drops have no response-latency cohort.
            if outcome == 'marker' and name.endswith('_ips'):
                continue
            kind = 'm4' if name.startswith('m4_') else 'routed'
            metrics = ('scheduled_ttfb', 'active_ttfb', 'total') if kind == 'm4' else ('scheduled_rtt', 'active_rtt')
            for metric in metrics:
                cohorts.append({'id': name + '/' + outcome + '/' + metric, 'kind': kind, 'samples_min': 2000,
                                'fixture_class': name + '/' + outcome, 'metric': metric,
                                'rate': None if total is None else total * fraction,
                                'p99_limit_ms': None if metric == 'total' else 250 if kind == 'm4' else 100})
        if name.startswith('routed_'):
            cohorts.append({'id': name + '/alert', 'kind': 'alert', 'samples_min': 2000,
                            'rate': None if total is None else total * .05, 'p95_limit_ms': 2000, 'p99_limit_ms': 5000})
    # The fixed endpoint/query corpus is published separately from data mix.
    # Per-endpoint samples aggregate identical queries across the registered
    # tabs. No API count is included in the data work-unit denominator.
    for endpoint, cadence in (('sessions_page100', .5), ('session_detail', 1), ('gate_health', .5),
                               ('inspection_health', .5), ('security_events', .5), ('request_evidence', .5)):
        cohorts.append({'id': 'api/' + endpoint, 'kind': 'api', 'samples_min': 2000,
                        'rate': cadence * tabs, 'p95_limit_ms': 250, 'p99_limit_ms': 1000})
    return cohorts


def send_duration(workload, offered_rate, tabs, high_w1=False):
    cohorts = decision_cohorts(workload, offered_rate, tabs)
    if offered_rate is None:
        return None, cohorts
    duration = max(300, *(math.ceil(c['samples_min'] / c['rate']) for c in cohorts))
    if high_w1:
        if workload != 'W1':
            raise ValueError('W1-high budget must not apply to another workload')
        duration = max(duration, math.ceil(10000 / (offered_rate * .8)))
    return duration, cohorts


def make_schedule(cells_path, capacities, seed=20261201):
    with Path(cells_path).open(encoding='utf-8-sig', newline='') as stream:
        cells = list(csv.DictReader(stream))
    if [c['cell_id'] for c in cells] != ['PF-' + str(i).zfill(2) for i in range(1, 11)]:
        raise ValueError('Expected the ten registered primary cells')
    rng = random.Random(seed)
    schedule, pairs = [], []
    for cell in cells:
        count = int(cell['required_pairs'])
        required = 12 if cell['cell_id'] == 'PF-05' else 6
        if count != required or int(cell['AB_pairs']) != count // 2 or int(cell['BA_pairs']) != count // 2:
            raise ValueError('Pair budget/order changed from the registered plan')
        capacity = capacities.get(cell['workload'])
        rate = None if capacity is None else capacity * float(cell['offered_fraction'])
        duration, cohorts = send_duration(cell['workload'], rate, int(cell['tabs']), cell['cell_id'] == 'PF-05')
        orders = ['AB'] * (count // 2) + ['BA'] * (count // 2)
        rng.shuffle(orders)
        planned = {**cell, 'required_pairs': count, 'offered_rate_per_second': rate,
                   'computed_send_duration_s': duration, 'decision_cohorts': cohorts,
                   'work_vector': vector(cell['workload']), 'status': 'NOT_RUN'}
        schedule.append(planned)
        for index, order in enumerate(orders, 1):
            pairs.append({'pair_id': cell['cell_id'] + '-' + str(index).zfill(2),
                          'cell_id': cell['cell_id'], 'order': order, 'pair_index': index,
                          'registered_day_block': None, 'status': 'NOT_RUN'})
    assert len(pairs) == 66
    known = all(c['computed_send_duration_s'] is not None for c in schedule)
    active = sum(2 * c['required_pairs'] * (60 + c['computed_send_duration_s']) for c in schedule) if known else None
    return {'schema_version': 1, 'seed': seed, 'purpose': 'primary schedule draft; not authorization to execute',
            'primary_ready': False, 'pending': ['G0-G3 receipts', 'baseline qualification', 'capacity confirmations',
                                               'A/A', 'environment/day blocks', 'artifact/disk budget', 'frozen generator corpus'],
            'cells': schedule, 'pairs': pairs, 'total_pairs': 66,
            'warm_plus_send_seconds_excluding_drain_and_setup': active,
            'statistics': {'resampling_unit': 'whole pair', 'resamples': 100000, 'seed': seed,
                           'latency_quantile': 'nearest-rank', 'primary_cell': 'PF-02',
                           'primary_metric': 'cpu_ms_per_verified_work_unit'}}


def paired_bootstrap(a, b, seed=20261201, resamples=100000, strata=None):
    if len(a) != len(b) or len(a) < 6:
        raise ValueError('At least six whole matched pairs required')
    if resamples < 100000:
        raise ValueError('Registered bootstrap budget is at least 100000')
    if any(not math.isfinite(x) or x <= 0 for x in a) or any(not math.isfinite(x) or x < 0 for x in b):
        raise ValueError('Unavailable, zero reference, or nonfinite metric; no silent exclusion')
    ratios = [y / x for x, y in zip(a, b)]
    groups = {}
    keys = strata if strata is not None else ['all'] * len(a)
    if len(keys) != len(a):
        raise ValueError('Every pair must have its registered stratum')
    for index, key in enumerate(keys):
        groups.setdefault(key, []).append(index)
    if any(len(indices) < 2 for indices in groups.values()):
        raise ValueError('A singleton stratum cannot establish a within-stratum CI')
    rng = random.Random(seed)
    medians = []
    for _ in range(resamples):
        sample = [ratios[rng.choice(indices)] for indices in groups.values() for _ in indices]
        medians.append(statistics.median(sample))
    return {'ratio_median': statistics.median(ratios), 'ratio_ci95': [nearest_rank(medians, .025), nearest_rank(medians, .975)],
            'pair_ratios': ratios, 'paired_delta_median': statistics.median(y-x for x, y in zip(a, b)),
            'reference_median': statistics.median(a), 'candidate_median': statistics.median(b),
            'reference_range': [min(a), max(a)], 'candidate_range': [min(b), max(b)],
            'independent_pairs': len(a), 'resamples': resamples, 'seed': seed, 'stratum_sizes': {str(k): len(v) for k, v in groups.items()}}


def decision(ci, bound, direction):
    lo, hi = ci
    if direction == 'lower':
        return 'PASS' if hi <= bound else 'FAIL' if lo > bound else 'INCONCLUSIVE'
    if direction == 'higher':
        return 'PASS' if lo >= bound else 'FAIL' if hi < bound else 'INCONCLUSIVE'
    raise ValueError('Unknown metric direction')


def evaluate_cell(cell, pairs, expected_source, seed=20261201):
    if not pairs:
        return {'cell': cell['cell_id'], 'status': 'NOT_RUN', 'pairs': 0, 'metrics': {}}
    required = int(cell['required_pairs'])
    result = {'cell': cell['cell_id'], 'pairs': len(pairs), 'required_pairs': required,
              'metrics': {}, 'failures': [], 'missing_evidence': [], 'invalid_pairs': [], 'improvement_proven': False}
    seen = set()
    cohorts = {c['id']: c for c in cell['decision_cohorts']}
    for pair in pairs:
        if pair['pair_id'] in seen:
            raise ValueError('Duplicate pair identity')
        seen.add(pair['pair_id'])
        if pair.get('cell_id') != cell['cell_id']:
            raise ValueError('Pair from another cell')
        if pair['B'].get('source_tree_sha256') != expected_source:
            raise ValueError('Candidate identity changed within cell')
        for variant in ('A', 'B'):
            run = pair[variant]
            if run.get('validity') != 'VALID':
                result['invalid_pairs'].append(pair['pair_id'])
            if run.get('variant') != variant:
                raise ValueError('Variant identity mismatch')
            if run.get('offered_rate_per_second') != cell['offered_rate_per_second']:
                raise ValueError('A/B offered rate differs from the registered cell')
            if run.get('preflight_status') != 'PASS' or not run.get('preflight_receipt_sha256'):
                result['missing_evidence'].append(pair['pair_id'] + '/' + variant + '/preflight')
            if variant == 'A' and run.get('baseline_qualification') != 'PASS':
                result['missing_evidence'].append(pair['pair_id'] + '/baseline_unqualified')
            if run.get('oracle_status') == 'FAIL':
                result['failures'].append(pair['pair_id'] + '/' + variant + '/correctness')
            elif run.get('oracle_status') != 'PASS' or not run.get('oracle_receipt_sha256'):
                result['missing_evidence'].append(pair['pair_id'] + '/' + variant + '/oracle')
            for key in ('unexpected_timeouts', 'unexpected_failopen', 'wrong_identity', 'wrong_origin', 'duplicates', 'oom_delta', 'swap_in_pages', 'swap_out_pages'):
                if key not in run:
                    result['missing_evidence'].append(pair['pair_id'] + '/' + variant + '/' + key)
                elif run[key] != 0:
                    result['failures'].append(pair['pair_id'] + '/' + variant + '/' + key)
            if run.get('min_vm_available_fraction', 0) < .15:
                result['failures'].append(pair['pair_id'] + '/' + variant + '/memory_available')
            for name, planned in cohorts.items():
                actual = run.get('latency', {}).get(name)
                if not actual or actual.get('samples', 0) < planned['samples_min']:
                    result['missing_evidence'].append(pair['pair_id'] + '/' + variant + '/' + name + '/samples')
                    continue
                for percentile in ('p95', 'p99'):
                    value = actual.get(percentile + '_ms')
                    if value is None or not math.isfinite(value):
                        result['missing_evidence'].append(pair['pair_id'] + '/' + variant + '/' + name + '/' + percentile)
                    elif planned.get(percentile + '_limit_ms') is not None and value > planned[percentile + '_limit_ms']:
                        result['failures'].append(pair['pair_id'] + '/' + variant + '/' + name + '/' + percentile + '/SLO')
    if result['failures']:
        result['status'] = 'FAIL'
        return result
    if result['invalid_pairs'] or result['missing_evidence'] or len(pairs) != required:
        result['status'] = 'INCONCLUSIVE'
        return result
    stratum_keys = [p.get('registered_day_block') for p in pairs]
    strata = stratum_keys if any(k is not None for k in stratum_keys) else None
    if strata is not None and any(k is None for k in strata):
        result.update(status='INCONCLUSIVE', missing_evidence=['Incomplete registered day blocks'])
        return result
    measures = [(key, bound, direction, lambda run, key=key: run['metrics'][key]) for key, (bound, direction) in SCALAR_METRICS.items()]
    measures += [(name + '/' + p, 1.05, 'lower', lambda run, name=name, p=p: run['latency'][name][p + '_ms'])
                 for name in cohorts for p in ('p95', 'p99')]
    for name, bound, direction, getter in measures:
        try:
            values = paired_bootstrap([getter(p['A']) for p in pairs], [getter(p['B']) for p in pairs], seed=seed, strata=strata)
            values.update(status=decision(values['ratio_ci95'], bound, direction), bound=bound, direction=direction)
        except (KeyError, ValueError, TypeError) as exc:
            values = {'status': 'INCONCLUSIVE', 'reason': str(exc)}
        result['metrics'][name] = values
    statuses = {m['status'] for m in result['metrics'].values()}
    result['status'] = 'FAIL' if 'FAIL' in statuses else 'INCONCLUSIVE' if 'INCONCLUSIVE' in statuses else 'PASS'
    if cell['cell_id'] == 'PF-02' and result['status'] == 'PASS':
        cpu = result['metrics']['cpu_ms_per_verified_work_unit']
        result['improvement_proven'] = cpu['ratio_median'] <= .90 and cpu['ratio_ci95'][1] < 1.0
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--cells', type=Path, required=True)
    parser.add_argument('--capacities', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    capacities = json.loads(args.capacities.read_text()) if args.capacities else {}
    plan = make_schedule(args.cells, capacities)
    payload = json.dumps(plan, ensure_ascii=False, indent=2) + '\n'
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open('x', encoding='utf-8') as stream:
        stream.write(payload)
    print(json.dumps({'status': 'DRAFT_NOT_RUN', 'pairs': plan['total_pairs'], 'primary_ready': False,
                      'schedule_sha256': hashlib.sha256(payload.encode()).hexdigest()}))
