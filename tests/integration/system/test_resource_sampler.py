import copy
import unittest

from resource_sampler import PRODUCTS, counters, cpu_delta, proc_stat, quality


class SamplerContractTests(unittest.TestCase):
    def endpoint(self, seconds, total):
        return {'boot_id': 'boot-1', 'monotonic_ns': seconds * 1_000_000_000,
                'groups': {name: {'inode': i + 10, 'cpu.stat': {'value': {'usage_usec': total}}}
                           for i, name in enumerate(PRODUCTS)}}

    def test_disjoint_cgroup_cpu_no_child_double_count(self):
        result = cpu_delta(self.endpoint(1, 100), self.endpoint(3, 100100))
        self.assertEqual(result['product_cpu_usec'], 500000)
        self.assertEqual(result['product_cpu_one_core_pct'], 25)

    def test_resets_and_lifetime_changes_rejected(self):
        before = self.endpoint(1, 100)
        for field in ('boot', 'cgroup', 'counter', 'unavailable', 'time'):
            after = self.endpoint(3, 200)
            if field == 'boot': after['boot_id'] = 'new-boot'
            if field == 'cgroup': after['groups'][PRODUCTS[0]]['inode'] += 1
            if field == 'counter': after['groups'][PRODUCTS[0]]['cpu.stat']['value']['usage_usec'] = 0
            if field == 'unavailable': after['groups'][PRODUCTS[0]]['cpu.stat']['value'] = None
            if field == 'time': after['monotonic_ns'] = before['monotonic_ns']
            with self.subTest(field=field), self.assertRaises(ValueError):
                cpu_delta(before, after)

    def test_proc_stat_with_spaces_and_parentheses_in_comm(self):
        fields = ['S'] + [str(i) for i in range(1, 50)]
        parsed = proc_stat('123 (name ) with spaces) ' + ' '.join(fields))
        self.assertEqual(parsed['pid'], 123)
        self.assertEqual(parsed['start_ticks'], 19)
        self.assertEqual(parsed['user_ticks'], 11)
        self.assertEqual(parsed['rss_pages'], 21)

    def test_clock_jump_and_sampler_loss_not_reported_pass(self):
        rows = [{'monotonic_ns': n * 1_000_000_000, 'utc_ns': (n + 100) * 1_000_000_000} for n in range(100)]
        self.assertEqual(quality(rows, 100)['status'], 'PASS')
        self.assertEqual(quality(rows[:90], 100)['status'], 'INVALID')
        broken = copy.deepcopy(rows)
        broken[-1]['utc_ns'] += 2_000_000_000
        self.assertEqual(quality(broken, 100)['status'], 'INVALID')
        self.assertEqual(quality(rows[:50] + rows[54:], 96)['status'], 'INVALID')

    def test_missing_counter_is_not_synthesized_zero(self):
        self.assertEqual(counters('usage_usec 42\nuser_usec 13\n'), {'usage_usec': 42, 'user_usec': 13})


if __name__ == '__main__':
    unittest.main()
