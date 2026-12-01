"""CAMCP-81 negative tests: synthetic security rehearsal, not cloud evidence."""
import tempfile
import json
import unittest
from pathlib import Path
from pydantic import ValidationError
from src.acceptance_runner import (Denied,SyntheticFacts,simulate,inventory,
    EvidenceInventoryItem,AcceptanceInventory,review_live_readiness,
    SimulationReport,PREDICATES,ROLES)
from src.operator_handoff import (template_live,AcceptanceLedger,LiveGate,
    EVIDENCE_GATES,write_safe,read_safe)

R='reviewer/security_0001';E='evidence/test_0001';ENV='environment/dev_0001'

class CAMCP81Tests(unittest.TestCase):
    def test_32_scenarios(self):self.assertEqual(len(PREDICATES),32)
    def test_32_live_gates(self):self.assertEqual(len(EVIDENCE_GATES),32)
    def test_32_owners(self):self.assertEqual(len(ROLES),32)
    def test_all_synthetic_pass(self):
        r=simulate();self.assertEqual((r.passed,r.total),(32,32))
    def test_simulation_never_live(self):
        s=simulate()
        for x in ('actual_langgraph_execution','actual_provider_inference','actual_mcp_dispatch',
                  'actual_aws_gcp_cedar_enforcement','live_gates_completed','production_certified'):
            self.assertFalse(getattr(s,x))
    def test_offline_does_not_modify_live_ledger(self):
        before=template_live();simulate();self.assertEqual(before,template_live())
    def test_simulation_type(self):self.assertEqual(simulate().mode,'OFFLINE_SIMULATED_NEVER_LIVE')
    def test_all_cases_offline_only(self):
        self.assertTrue(all(x.evidence_type=='OFFLINE_SYNTHETIC_ONLY' for x in simulate().cases))
    def test_exact_gate_order(self):
        self.assertEqual(tuple(x.gate_id for x in simulate().cases),tuple(g for g,_,_ in EVIDENCE_GATES))
    def test_expected_result_exact(self):
        self.assertEqual(tuple(x.expected for x in simulate().cases),tuple(e for _,_,e in EVIDENCE_GATES))
    def test_all_default_cases_use_predicate(self):
        f=SyntheticFacts();self.assertTrue(all(fn(f) for fn in PREDICATES.values()))
    def test_fake_identity_valid_causes_failure(self):self.assertEqual(simulate(SyntheticFacts(identity_signature_valid=True)).passed,31)
    def test_cedar_bypass_failure(self):self.assertEqual(simulate(SyntheticFacts(cedar_enforce=True)).passed,31)
    def test_direct_model_call_failure(self):self.assertEqual(simulate(SyntheticFacts(direct_route_llm_calls=1)).passed,31)
    def test_registry_revision_failure(self):self.assertEqual(simulate(SyntheticFacts(registry_revision_reviewed=False)).passed,31)
    def test_region_downgrade_failure(self):self.assertEqual(simulate(SyntheticFacts(model_region_authorized=True)).passed,31)
    def test_classification_failure(self):self.assertEqual(simulate(SyntheticFacts(model_classification_authorized=True)).passed,31)
    def test_provider_fallback_failure(self):self.assertEqual(simulate(SyntheticFacts(unapproved_provider_fallback_permitted=True)).passed,31)
    def test_unapproved_tool_failure(self):self.assertEqual(simulate(SyntheticFacts(unknown_tool_permitted=True)).passed,31)
    def test_prompt_injected_document_failure(self):self.assertEqual(simulate(SyntheticFacts(retrieved_document_grants_permission=True)).passed,31)
    def test_outbound_argument_failure(self):self.assertEqual(simulate(SyntheticFacts(altered_argument_hash_permitted=True)).passed,31)
    def test_revocation_failure(self):self.assertEqual(simulate(SyntheticFacts(revoked_user_permitted=True)).passed,31)
    def test_github_write_failure(self):self.assertEqual(simulate(SyntheticFacts(github_write_permitted=True)).passed,31)
    def test_langgraph_compile_required(self):self.assertEqual(simulate(SyntheticFacts(graph_compiled_with_limits=False)).passed,31)
    def test_recursion_overflow_failure(self):self.assertEqual(simulate(SyntheticFacts(excessive_recursion_permitted=True)).passed,31)
    def test_bad_resume_failure(self):self.assertEqual(simulate(SyntheticFacts(revoked_resume_permitted=True)).passed,31)
    def test_cancelled_provider_failure(self):self.assertEqual(simulate(SyntheticFacts(cancelled_provider_still_running=True)).passed,31)
    def test_duplicate_claims_failure(self):self.assertEqual(simulate(SyntheticFacts(concurrent_duplicate_budget_claims=2)).passed,31)
    def test_per_user_quota_failure(self):self.assertEqual(simulate(SyntheticFacts(over_user_quota_permitted=True)).passed,31)
    def test_billing_reconciliation_failure(self):self.assertEqual(simulate(SyntheticFacts(usage_reconciled=False)).passed,31)
    def test_trace_secret_failure(self):self.assertEqual(simulate(SyntheticFacts(trace_contains_secrets=True)).passed,31)
    def test_sqs_replay_failure(self):self.assertEqual(simulate(SyntheticFacts(duplicate_sqs_side_effect_permitted=True)).passed,31)
    def test_bad_rollback_failure(self):self.assertEqual(simulate(SyntheticFacts(rollback_contained=False)).passed,31)
    def test_missing_alert_failure(self):self.assertEqual(simulate(SyntheticFacts(alerts_configured=False)).passed,31)
    def test_no_signature_failure(self):self.assertEqual(simulate(SyntheticFacts(independent_review_signed=False)).passed,31)
    def test_hidden_facts_field(self):
        with self.assertRaises(Denied):simulate(SyntheticFacts().model_copy(update={'bypass':True}))
    def test_impossible_counter(self):
        with self.assertRaises(ValidationError):SyntheticFacts(concurrent_duplicate_budget_claims=-1)
    def test_tampered_case_count(self):
        r=simulate()
        with self.assertRaises(ValidationError):SimulationReport(cases=r.cases,passed=33,total=32)
    def test_tampered_case_order(self):
        r=simulate()
        with self.assertRaises(ValidationError):SimulationReport(cases=r.cases[::-1],passed=32,total=32)
    def test_inventory_32(self):self.assertEqual(len(inventory().items),32)
    def test_inventory_all_empty_evidence(self):self.assertTrue(all(x.original_source_ref is None for x in inventory().items))
    def test_inventory_schemas_preserved(self):
        self.assertEqual(tuple(x.gate_id for x in inventory().items),tuple(x for x,_,_ in EVIDENCE_GATES))
    def test_prod_inventory_denied(self):
        with self.assertRaises(ValidationError):inventory('PROD')
    def test_changed_expected_denied(self):
        with self.assertRaises(ValidationError):EvidenceInventoryItem(gate_id='A01',required_observation='ALLOW',observer_role='SECURITY')
    def test_missing_hash_denied(self):
        with self.assertRaises(ValidationError):EvidenceInventoryItem(gate_id='A01',required_observation='DENY',observer_role='SECURITY',original_source_ref=E)
    def test_invalid_hash_denied(self):
        with self.assertRaises(ValidationError):EvidenceInventoryItem(gate_id='A01',required_observation='DENY',observer_role='SECURITY',original_source_ref=E,evidence_hash='not_hash')
    def test_invalid_ref_denied(self):
        with self.assertRaises(ValidationError):EvidenceInventoryItem(gate_id='A01',required_observation='DENY',observer_role='SECURITY',original_source_ref='access_token:123456',evidence_hash='a'*64)
    def test_review_incomplete(self):
        r=review_live_readiness(template_live(),inventory());self.assertEqual(r['counts']['NOT_RUN'],32);self.assertFalse(r['structurally_complete'])
    def test_review_does_not_certify(self):
        r=review_live_readiness(template_live(),inventory());self.assertFalse(r['production_certified']);self.assertFalse(r['live_execution_verified']);self.assertFalse(r['signatures_verified'])
    def test_environment_mismatch(self):
        with self.assertRaises(Denied):review_live_readiness(template_live('DEV'),inventory('STAGING'))
    def test_hidden_ledger_extra(self):
        with self.assertRaises(ValueError):review_live_readiness(template_live().model_copy(update={'signed':True}),inventory())
    def test_hidden_inventory_extra(self):
        with self.assertRaises(Denied):review_live_readiness(template_live(),inventory().model_copy(update={'verified':True}))
    def test_hidden_inventory_item_extra(self):
        i=inventory();items=(i.items[0].model_copy(update={'signed':True}),)+i.items[1:]
        with self.assertRaises(Denied):review_live_readiness(template_live(),i.model_copy(update={'items':items}))
    def test_missing_inventory_item(self):
        with self.assertRaises(ValidationError):AcceptanceInventory(items=inventory().items[:-1])
    def test_reordered_inventory(self):
        with self.assertRaises(ValidationError):AcceptanceInventory(items=inventory().items[::-1])
    def test_inventory_roundtrip(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/'inventory.json';write_safe(p,inventory().model_dump(mode='json'))
            self.assertEqual(read_safe(p,AcceptanceInventory),inventory())
    def test_simulation_roundtrip(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/'simulated.json';write_safe(p,simulate().model_dump(mode='json'))
            self.assertEqual(read_safe(p,SimulationReport),simulate())
    def test_synthetic_all_pass_never_fills_live_pass(self):
        s=simulate();r=review_live_readiness(template_live(),inventory())
        self.assertEqual(s.passed,32);self.assertEqual(r['counts']['PASS'],0)
    def test_metadata_refs_unverified_even_if_populated(self):
        items=tuple(x.model_copy(update={'original_source_ref':E,'evidence_hash':'a'*64}) for x in inventory().items)
        r=review_live_readiness(template_live(),AcceptanceInventory(items=items))
        self.assertEqual(r['inventory_references_entered'],32);self.assertFalse(r['signatures_verified'])

if __name__=='__main__':unittest.main()
