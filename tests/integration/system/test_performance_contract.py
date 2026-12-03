import copy
from pathlib import Path
import statistics
import unittest

from performance_contract import (SCALAR_METRICS, decision, decision_cohorts, evaluate_cell,
                                  make_schedule, nearest_rank, paired_bootstrap, send_duration, vector)


class PerformanceContractTests(unittest.TestCase):
    def test_quantiles_keep_tail_and_use_nearest_rank(self):
        self.assertEqual(nearest_rank(list(range(1, 101)), .99), 99)
        self.assertEqual(nearest_rank([1, 100], .95), 100)
        with self.assertRaises(ValueError):
            nearest_rank([1, float('nan')], .99)

    def test_budget_includes_api_and_rare_alert_and_block_classes(self):
        duration, cohorts = send_duration('FULL', 100, 1)
        self.assertGreaterEqual(duration, 4000)
        self.assertTrue(all(c['rate'] * duration >= 2000 for c in cohorts))
        targeted, groups = send_duration('W1', 100, 1, high_w1=True)
        self.assertEqual(targeted, 8000)
        self.assertFalse(any(c['kind'] == 'routed' and '/marker/' in c['id'] and '_ips' in c['id'] for c in groups))
        self.assertTrue(any(c['id'] == 'routed_udp_ips/alert' for c in groups))
        self.assertTrue(any(c.get('metric') == 'total' for c in groups))

    def test_missing_capacity_cannot_become_primary_ready(self):
        path = Path('D:/KLTN/docs/m1-m4-system/performance-cells.csv')
        if not path.is_file():
            self.skipTest('Host planning CSV is outside this test environment')
        plan = make_schedule(path, {})
        self.assertEqual(plan['total_pairs'], 66)
        self.assertFalse(plan['primary_ready'])
        self.assertIsNone(plan['warm_plus_send_seconds_excluding_drain_and_setup'])
        for cell in plan['cells']:
            self.assertIsNone(cell['offered_rate_per_second'])
            orders = [p['order'] for p in plan['pairs'] if p['cell_id'] == cell['cell_id']]
            self.assertEqual(orders.count('AB'), orders.count('BA'))
            self.assertEqual(sum(vector(cell['workload']).values()), 100)
        self.assertEqual(plan, make_schedule(path, {}))

    def test_median_of_pair_ratios_is_not_ratio_of_medians(self):
        a = [1, 2, 4, 8, 16, 32]
        b = [.5, 3, 2, 12, 8, 48]
        value = paired_bootstrap(a, b)
        self.assertEqual(value['ratio_median'], 1)
        self.assertNotEqual(value['ratio_median'], statistics.median(b) / statistics.median(a))
        self.assertEqual(value['resamples'], 100000)
        with self.assertRaises(ValueError):
            paired_bootstrap(a, b, resamples=50000)
        with self.assertRaises(ValueError):
            paired_bootstrap([0, *a[1:]], b)

    def test_ci_boundary_has_explicit_inconclusive(self):
        self.assertEqual(decision([1.04, 1.06], 1.05, 'lower'), 'INCONCLUSIVE')
        self.assertEqual(decision([1.06, 1.07], 1.05, 'lower'), 'FAIL')
        self.assertEqual(decision([.93, .96], .95, 'higher'), 'INCONCLUSIVE')
        self.assertEqual(decision([.96, 1.1], .95, 'higher'), 'PASS')

    def dataset(self):
        # A synthetic evaluator challenge, never a real benchmark receipt.
        cell = {'cell_id': 'PF-02', 'required_pairs': 6, 'offered_rate_per_second': 100,
                'decision_cohorts': [{'id': 'm4/clean', 'samples_min': 2000, 'p99_limit_ms': 250}]}
        template = {'validity': 'VALID', 'oracle_status': 'PASS', 'oracle_receipt_sha256': 'test-only',
                    'preflight_status': 'PASS', 'preflight_receipt_sha256': 'test-only', 'baseline_qualification': 'PASS',
                    'offered_rate_per_second': 100, 'source_tree_sha256': 'test-B', 'min_vm_available_fraction': .5,
                    'metrics': {key: 100 for key in SCALAR_METRICS},
                    'latency': {'m4/clean': {'samples': 2000, 'p95_ms': 10, 'p99_ms': 12}},
                    **{key: 0 for key in ('unexpected_timeouts', 'unexpected_failopen', 'wrong_identity', 'wrong_origin', 'duplicates', 'oom_delta', 'swap_in_pages', 'swap_out_pages')}}
        pairs = []
        for i in range(6):
            pair = {'cell_id': 'PF-02', 'pair_id': 'PF-02-' + str(i), 'A': copy.deepcopy(template), 'B': copy.deepcopy(template)}
            pair['A']['variant'], pair['B']['variant'] = 'A', 'B'
            pair['B']['metrics']['cpu_ms_per_verified_work_unit'] = 80
            pairs.append(pair)
        return cell, pairs

    def test_one_absolute_failure_cannot_be_hidden_by_faster_cpu(self):
        cell, pairs = self.dataset()
        pairs[-1]['B']['latency']['m4/clean']['p99_ms'] = 251
        self.assertEqual(evaluate_cell(cell, pairs, 'test-B')['status'], 'FAIL')

    def test_incomplete_coverage_and_samples_cannot_pass(self):
        for field in ('sample', 'oracle', 'invalid', 'pairs', 'baseline'):
            cell, pairs = self.dataset()
            if field == 'sample': pairs[0]['B']['latency']['m4/clean']['samples'] = 1999
            if field == 'oracle': pairs[0]['B'].pop('oracle_receipt_sha256')
            if field == 'invalid': pairs[0]['B']['validity'] = 'INVALID'
            if field == 'pairs': pairs.pop()
            if field == 'baseline': pairs[0]['A']['baseline_qualification'] = 'NOT_RUN'
            with self.subTest(field=field):
                self.assertEqual(evaluate_cell(cell, pairs, 'test-B')['status'], 'INCONCLUSIVE')

    def test_candidate_or_offered_rate_mismatch_rejected(self):
        cell, pairs = self.dataset()
        with self.assertRaises(ValueError):
            evaluate_cell(cell, pairs, 'different-B')
        pairs[0]['B']['offered_rate_per_second'] = 99
        with self.assertRaises(ValueError):
            evaluate_cell(cell, pairs, 'test-B')


if __name__ == '__main__':
    unittest.main()
