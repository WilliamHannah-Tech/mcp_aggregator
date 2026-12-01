"""Tests intentionally do not assert that a local ledger proves any live system exists."""
import copy
import json
import tempfile
import unittest
from pathlib import Path
from scripts.camcp34_defense import template, review, main, CATEGORIES, GATES


class CAMCP34DefenseTests(unittest.TestCase):
    def test_template_all_gates_not_run(self):
        t = template()
        self.assertEqual(set(t['gates']), set(GATES))
        self.assertTrue(all(e['status'] == 'NOT_RUN' for e in t['gates'].values()))
        self.assertFalse(t['live_evidence_verified'])
        self.assertFalse(t['security_signoff'])

    def test_template_review_incomplete(self):
        result = review(template())
        self.assertFalse(result['ledger_complete'])
        self.assertFalse(result['deployment_certified_by_this_script'])
        self.assertEqual(result['gate_counts']['NOT_RUN'], 18)

    def test_score_total(self):
        self.assertEqual(sum(CATEGORIES.values()), 100)

    def test_bad_gate_missing_rejected(self):
        t = template(); del t['gates']['L18']
        with self.assertRaises(ValueError): review(t)

    def test_bad_gate_extra_rejected(self):
        t = template(); t['gates']['L19'] = {}
        with self.assertRaises(ValueError): review(t)

    def test_invalid_status_rejected(self):
        t = template(); t['gates']['L01']['status'] = 'SUCCESS'
        with self.assertRaises(ValueError): review(t)

    def test_pass_requires_evidence_and_notes(self):
        t = template(); t['gates']['L01']['status'] = 'PASS'
        r = review(t)
        self.assertTrue(any('L01' in i for i in r['issues']))

    def test_blocked_requires_notes(self):
        t = template(); t['gates']['L16']['status'] = 'BLOCKED'
        self.assertTrue(any('L16:' in i for i in review(t)['issues']))

    def test_bad_rubric_score_rejected(self):
        t = template(); t['rubric']['iam'] = 16
        with self.assertRaises(ValueError): review(t)

    def test_bool_not_accepted_as_score(self):
        t = template(); t['rubric']['iam'] = True
        with self.assertRaises(ValueError): review(t)

    def test_token_redaction_detection(self):
        t = template(); t['operator_notes'] = 'Bearer aaa.bbb.cccccccccccccccccccc'
        with self.assertRaises(ValueError): review(t)

    def test_secret_redaction_detection(self):
        t = template(); t['operator_notes'] = 'client_secret=superprivate'
        with self.assertRaises(ValueError): review(t)

    def test_all_pass_without_security_signoff_is_not_complete(self):
        t = template()
        for i, entry in enumerate(t['gates'].values()):
            entry.update(status='PASS', evidence_ref=f'evidence/live-case-{i}.json', notes='Reviewer inspected test')
        t['live_evidence_verified'] = True
        r = review(t)
        self.assertFalse(r['ledger_complete'])
        self.assertTrue(any('signoff' in i for i in r['issues']))

    def test_all_pass_with_operator_claim_still_not_certified(self):
        t = template()
        for i, entry in enumerate(t['gates'].values()):
            entry.update(status='PASS', evidence_ref=f'evidence/live-case-{i}.json', notes='Reviewer inspected test')
        t.update(live_evidence_verified=True,security_signoff=True,reviewer_id='reviewer-ref')
        r = review(t)
        self.assertTrue(r['ledger_complete'])
        self.assertFalse(r['deployment_certified_by_this_script'])
        self.assertFalse(r['live_testing_performed_by_this_script'])

    def test_bad_evidence_ref_flagged(self):
        t = template(); t['gates']['L01'].update(status='PASS', evidence_ref='../../\nsecret', notes='observed')
        self.assertTrue(any('L01' in i for i in review(t)['issues']))

    def test_template_cli_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            out=Path(tmp)/'ledger.json'
            self.assertEqual(main(['--mode','template','--out',str(out)]), 0)
            self.assertFalse(json.loads(out.read_text())['live_evidence_verified'])

    def test_review_cli_nonzero_for_missing_live_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            manifest=Path(tmp)/'manifest.json'; out=Path(tmp)/'report.json'
            manifest.write_text(json.dumps(template()))
            self.assertEqual(main(['--mode','review','--manifest',str(manifest),'--out',str(out)]),2)
            self.assertFalse(json.loads(out.read_text())['ledger_complete'])


if __name__ == '__main__':
    unittest.main()
