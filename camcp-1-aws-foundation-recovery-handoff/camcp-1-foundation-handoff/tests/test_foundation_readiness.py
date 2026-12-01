import copy
import hashlib
import unittest
from src.foundation_readiness import GATES, STORIES, initial_ledger, review
class Tests(unittest.TestCase):
    def setUp(self): self.ledger=initial_ledger()
    def test_seven_existing_stories(self): self.assertEqual(len(STORIES),7)
    def test_sixteen_gates(self): self.assertEqual(len(GATES),16)
    def test_original_status(self): self.assertEqual(review(self.ledger)['not_run'],16)
    def test_never_certifies(self): self.assertFalse(review(self.ledger)['release_ready'])
    def test_forged_all_pass_remains_blocked(self):
        for row in self.ledger['gates']:
            row.update(status='PASS',evidence_ref='reviewed-original',reviewer_ref='independent',evidence_sha256='a'*64)
        r=review(self.ledger)
        self.assertEqual(r['claimed_pass'],16)
        self.assertFalse(r['original_cloud_evidence_authenticated'])
        self.assertFalse(r['release_ready'])
    def test_status_and_catalog_forgery(self):
        for field,value in [('status','DONE'),('story','CAMCP-999'),('objective','made up'),('gate','XXX')]:
            d=copy.deepcopy(self.ledger); d['gates'][0][field]=value
            with self.subTest(field=field),self.assertRaises(ValueError):review(d)
    def test_hidden_fields(self):
        for d in [ {'invented':True}, {'gates':[{'secret':'jwt'}]+self.ledger['gates'][1:]} ]:
            x=copy.deepcopy(self.ledger);x.update(d)
            with self.assertRaises(ValueError):review(x)
    def test_production_flags_cannot_be_set(self):
        for flag in ('live_cloud_test_executed','production_certified'):
            x=copy.deepcopy(self.ledger);x[flag]=True
            with self.assertRaises(ValueError):review(x)
    def test_wrong_region(self):
        self.ledger['region']='eu-west-1'
        with self.assertRaises(ValueError):review(self.ledger)
    def test_digest_validation(self):
        self.ledger['gates'][0]['evidence_sha256']='garbage'
        with self.assertRaises(ValueError):review(self.ledger)
    def test_missing_reference_tracking(self): self.assertEqual(review(self.ledger)['missing_references'],16)
if __name__=='__main__': unittest.main()
