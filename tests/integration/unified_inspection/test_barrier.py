"""Negative contract checks, not a mock substitute for a live completion proof."""
import unittest
from poc import observe_request


class CompletionBoundary(unittest.TestCase):
    def test_complete_body_and_no_alert_never_authorize(self):
        result=observe_request(complete_body=True,alerts=[],deadline_expired=False)
        self.assertFalse(result['forward_allowed'])
        self.assertEqual(result['verdict'],'UNAVAILABLE')

    def test_http_alert_only_does_not_prove_completion(self):
        result=observe_request(complete_body=True,alerts=[{'alert':{'signature_id':9904993}}],deadline_expired=True)
        self.assertEqual(result['reason'],'NO_REQUEST_COMPLETION_BARRIER')
        self.assertFalse(result['forward_allowed'])

    def test_last_segment_drop_is_negative_evidence(self):
        result=observe_request(complete_body=False,alerts=[{'alert':{'signature_id':9904992}}],deadline_expired=True)
        self.assertEqual(result['verdict'],'BLOCK')
        self.assertFalse(result['forward_allowed'])


if __name__=='__main__': unittest.main()
