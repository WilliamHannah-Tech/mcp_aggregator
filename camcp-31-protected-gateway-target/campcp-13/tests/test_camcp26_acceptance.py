import json
import tempfile
import unittest
from pathlib import Path
from scripts.camcp26_acceptance import scenarios, main

class CAMCP26AcceptanceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls): cls.results=scenarios()
    def test_all_expected_results(self):
        self.assertTrue(self.results)
        self.assertTrue(all(x['status']=='PASS' for x in self.results),self.results)
    def test_forged_token_is_rejected(self):
        self.assertEqual(self.by_name('forged-signature')['observed'],'DENY')
    def test_wrong_tenant_denied(self):
        self.assertEqual(self.by_name('wrong-tenant')['observed'],'DENY')
    def test_wrong_audience_denied(self):
        self.assertEqual(self.by_name('wrong-audience')['observed'],'DENY')
    def test_wrong_client_denied(self):
        self.assertEqual(self.by_name('wrong-client-azp')['observed'],'DENY')
    def test_missing_scope_denied(self):
        self.assertEqual(self.by_name('missing-scope')['observed'],'DENY')
    def test_missing_app_role_denied(self):
        self.assertEqual(self.by_name('missing-app-role')['observed'],'DENY')
    def test_app_identity_denied(self):
        self.assertEqual(self.by_name('app-only-token')['observed'],'DENY')
    def test_stale_token_denied(self):
        self.assertEqual(self.by_name('stale-token-role-removed')['observed'],'DENY')
    def test_emergency_revocation_denied(self):
        self.assertEqual(self.by_name('emergency-revocation')['observed'],'DENY')
    def test_fail_closed_on_revocation_store_outage(self):
        self.assertEqual(self.by_name('revocation-store-unavailable')['observed'],'DENY')
    def test_live_flags_are_false(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'evidence.json'
            self.assertEqual(main(['--out',str(path)]),0)
            evidence=json.loads(path.read_text())
            self.assertFalse(evidence['live_gateway_tested'])
            self.assertFalse(evidence['live_entra_tested'])
            self.assertEqual(evidence['execution_mode'],'OFFLINE_SIMULATED')
    def test_report_has_no_secret_material(self):
        self.assertNotIn('eyJ',json.dumps(self.results))
        self.assertNotIn('private_key',json.dumps(self.results))
    def by_name(self,name):return next(x for x in self.results if x['scenario']==name)

if __name__=='__main__':unittest.main()
