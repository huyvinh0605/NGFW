import copy
import unittest

from system_oracle import audit, classify_management_errors


class OracleTests(unittest.TestCase):
    def inputs(self):
        fixture = {'nonce': '/case/1', 'index': 1, 'class': 'm4_get', 'class_index': 1,
                   'marker': False, 'source': '192.0.2.70', 'body_bytes': 0,
                   'body_sha256': 'empty-digest', 'expected_origin': 1,
                   'expected_status': 200, 'planned_cancel': False}
        row = {**fixture, 'transport_attempts': 1, 'status': 200, 'body_ok': True,
               'verified_tls': True, 'protocol': 'HTTP/2.0', 'sent_monotonic_ns': 10_000_000,
               'first_byte_ns': 20_000_000, 'finished_monotonic_ns': 30_000_000,
               'scheduler_lateness_ns': 0, 'response_bytes': 1024}
        gate = {'item': {'context': {'path': fixture['nonce'], 'request_id': 'r1'},
                         'inspection': {'request_id': 'r1', 'coverage': 'COMPLETE', 'completed': True, 'ruleset_hash': 'rules'},
                         'decision': {'request_id': 'r1', 'coverage': 'COMPLETE', 'config_generation': 7, 'verdict': 'ALLOW'}}}
        origins = [{'path': fixture['nonce'], 'event': 'start'},
                   {'path': fixture['nonce'], 'event': 'complete', 'body_bytes': 0, 'body_sha256': 'empty-digest'}]
        return [[fixture], [row], [gate], [], origins, 7, 'rules']

    def test_missing_evidence_cannot_be_counted_as_verified(self):
        args = self.inputs()
        self.assertEqual(audit(*args)['status'], 'PASS')
        args[2] = []
        result = audit(*args)
        self.assertEqual(result['status'], 'PARTIAL')
        self.assertEqual(result['correct_client_and_origin'], 0)

    def test_duplicate_origin_and_stale_generation_fail(self):
        args = self.inputs()
        args[4].append(copy.deepcopy(args[4][1]))
        self.assertEqual(audit(*args)['status'], 'FAIL')
        args = self.inputs()
        args[2][0]['item']['decision']['config_generation'] = 6
        self.assertEqual(audit(*args)['status'], 'FAIL')

    def test_late_scheduler_is_invalid_without_discarding_latency(self):
        args = self.inputs()
        args[1][0]['scheduler_lateness_ns'] = 20_000_000
        result = audit(*args)
        self.assertFalse(result['generator']['valid'])
        self.assertEqual(result['latency']['m4_get/clean/scheduled_ttfb']['p99_ms'], 30)

    def test_unstarted_or_retried_work_and_empty_corpus_do_not_pass(self):
        for change in ({'not_started': True}, {'transport_attempts': 2}):
            args = self.inputs()
            args[1][0].update(change)
            self.assertEqual(audit(*args)['status'], 'FAIL')
        result = audit([], [], [], [], [], 7, 'rules')
        self.assertFalse(result['generator']['valid'])
        self.assertEqual(result['status'], 'NOT_RUN')

    def test_product_api_timeout_is_a_failure_not_invalid_measurement(self):
        failure = 'RuntimeError: sessions?page_size=100 HTTP 504: ENGINE_TIMEOUT'
        calls = {'sessions_page100': [{'error': failure, 'elapsed_ms': 2000}]}
        receipt = {'status': 'INVALID', 'errors': [failure]}
        classified = classify_management_errors(calls, receipt)
        self.assertEqual(classified['status'], 'FAIL')
        self.assertEqual(classified['server_errors'], 1)
        self.assertTrue(classified['collector_receipt_matches'])
        self.assertEqual(classify_management_errors(calls, {'status': 'NOT_RECORDED'})['status'], 'FAIL')
        stale = 'RuntimeError: sessions/old HTTP 404: NOT_FOUND'
        self.assertEqual(classify_management_errors({'detail': [{'error': stale}]},
                                                    {'status': 'INVALID', 'errors': [stale]})['status'], 'INVALID')


if __name__ == '__main__':
    unittest.main()
