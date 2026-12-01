import hashlib
import json
import unittest
from pydantic import ValidationError
from src.agent_ii.audit_egress import (AuditEnvelope, EgressRule, EgressScope, LiveGate,
   LiveLedger, GATE_IDS, assess_ledger, plan_egress, audit_canonical_json, audit_digest, pseudonymize)
from src.agent_ii.contracts import AIRoute, DataClassification, PolicyEffect
H="a"*64

def audit(**changes):
    data=dict(request_id="request-123",policy_version="v1",policy_digest=H,
      classification_lineage_digest=H,tenant_reference_digest=H,principal_reference_digest=H,
      operation_digest=H,effect=PolicyEffect.RESTRICT,reason_code="CHECK_REQUIRED",
      route=AIRoute.COMPANY_ONPREM_LLM,obligations=("AUDIT_DECISION",),timestamp_epoch=123)
    data.update(changes)
    return AuditEnvelope(**data)

def rule(route,scope,**kw):
    return EgressRule(route=route,scope=scope,approved_hosts=("internal.example.org",),
       policy_version="v1", network_control_reference="vpc-control-001",**kw)

class TestCAMCP42(unittest.TestCase):
    def test_valid_audit(self): self.assertEqual(audit().effect,PolicyEffect.RESTRICT)
    def test_sanitized_audit_shape(self):
        v=audit().model_dump()
        for x in ('token','prompt','user_id','raw_document','password','client_secret'):
            self.assertNotIn(x,v)
    def test_unknown_audit_field(self):
        with self.assertRaises(ValidationError): audit(jwt="secret")
    def test_deny_no_route(self): self.assertIsNone(audit(effect=PolicyEffect.DENY,route=None).route)
    def test_deny_with_route(self):
        with self.assertRaises(ValidationError): audit(effect=PolicyEffect.DENY)
    def test_indeterminate_with_route(self):
        with self.assertRaises(ValidationError): audit(effect=PolicyEffect.INDETERMINATE)
    def test_allow_requires_route(self):
        with self.assertRaises(ValidationError): audit(effect=PolicyEffect.ALLOW,route=None)
    def test_duplicate_obligation(self):
        with self.assertRaises(ValidationError): audit(obligations=("AUDIT_DECISION","AUDIT_DECISION"))
    def test_malformed_obligation(self):
        with self.assertRaises(ValidationError): audit(obligations=("send token",))
    def test_bad_digest(self):
        with self.assertRaises(ValidationError): audit(policy_digest="bad")
    def test_audit_stable_sorted_obligations(self):
        a=audit(obligations=("REDACT_SECRETS","AUDIT_DECISION"))
        b=audit(obligations=("AUDIT_DECISION","REDACT_SECRETS"))
        self.assertEqual(audit_digest(a), audit_digest(b))
    def test_canonical_hash(self):
        x=audit();self.assertEqual(audit_digest(x),hashlib.sha256(audit_canonical_json(x).encode()).hexdigest())
    def test_pseudonym_strong_salt(self):
        self.assertEqual(pseudonymize("person",secret_salt=b"k"*32),pseudonymize("person",secret_salt=b"k"*32))
    def test_pseudonym_reject_weak_salt(self):
        with self.assertRaises(ValueError): pseudonymize("person",secret_salt=b"bad")
    def test_pseudonym_separation(self):
        self.assertNotEqual(pseudonymize("person1",secret_salt=b"k"*32),pseudonymize("person2",secret_salt=b"k"*32))
    def test_egress_onprem_e9(self):
        r=rule(AIRoute.COMPANY_ONPREM_LLM,EgressScope.APPROVED_PRIVATE)
        self.assertTrue(plan_egress(classification=DataClassification.E9,route=r.route,rule=r,policy_version="v1").eligible)
    def test_egress_e9_cloud_denied(self):
        r=rule(AIRoute.COMPANY_CLOUD_LLM,EgressScope.APPROVED_COMPANY_CLOUD)
        self.assertFalse(plan_egress(classification=DataClassification.E9,route=r.route,rule=r,policy_version="v1").eligible)
    def test_egress_e8_cloud_denied(self):
        r=rule(AIRoute.COMPANY_CLOUD_LLM,EgressScope.APPROVED_COMPANY_CLOUD)
        self.assertFalse(plan_egress(classification=DataClassification.E8,route=r.route,rule=r,policy_version="v1").eligible)
    def test_egress_e7_external_denied(self):
        r=rule(AIRoute.EXTERNAL_FM,EgressScope.APPROVED_EXTERNAL)
        self.assertFalse(plan_egress(classification=DataClassification.E7,route=r.route,rule=r,policy_version="v1").eligible)
    def test_egress_e7_cloud_permitted_preflight(self):
        r=rule(AIRoute.COMPANY_CLOUD_LLM,EgressScope.APPROVED_COMPANY_CLOUD)
        v=plan_egress(classification=DataClassification.E7,route=r.route,rule=r,policy_version="v1")
        self.assertTrue(v.eligible);self.assertTrue(v.requires_live_network_proof)
    def test_egress_policy_version_mismatch(self):
        r=rule(AIRoute.COMPANY_ONPREM_LLM,EgressScope.APPROVED_PRIVATE)
        self.assertFalse(plan_egress(classification=DataClassification.E9,route=r.route,rule=r,policy_version="v2").eligible)
    def test_egress_route_mismatch(self):
        r=rule(AIRoute.COMPANY_ONPREM_LLM,EgressScope.APPROVED_PRIVATE)
        self.assertFalse(plan_egress(classification=DataClassification.E9,route=AIRoute.COMPANY_CLOUD_LLM,rule=r,policy_version="v1").eligible)
    def test_egress_inconsistent_scope(self):
        with self.assertRaises(ValidationError): rule(AIRoute.EXTERNAL_FM,EgressScope.APPROVED_PRIVATE)
    def test_egress_wildcard_host(self):
        with self.assertRaises(ValidationError):
            EgressRule(route=AIRoute.EXTERNAL_FM,scope=EgressScope.APPROVED_EXTERNAL,approved_hosts=("*.example.com",),policy_version="v1",network_control_reference="control1")
    def test_egress_duplicate_host(self):
        with self.assertRaises(ValidationError):
            EgressRule(route=AIRoute.EXTERNAL_FM,scope=EgressScope.APPROVED_EXTERNAL,approved_hosts=("a.example.org","a.example.org"),policy_version="v1",network_control_reference="control1")
    def test_egress_no_hosts(self):
        with self.assertRaises(ValidationError):
            EgressRule(route=AIRoute.COMPANY_ONPREM_LLM,scope=EgressScope.APPROVED_PRIVATE,approved_hosts=(),policy_version="v1",network_control_reference="control1")
    def test_ledger_defaults(self):
        l=LiveLedger();self.assertEqual(len(l.gates),18);self.assertTrue(all(g.status=="NOT_RUN" for g in l.gates))
    def test_ledger_incomplete(self):
        r=assess_ledger(LiveLedger());self.assertEqual(r['gate_counts']['NOT_RUN'],18);self.assertFalse(r['production_certified'])
    def test_gate_requires_refs(self):
        with self.assertRaises(ValidationError): LiveGate(gate_id="L01",status="PASS")
    def test_gate_rejects_bad_ref(self):
        with self.assertRaises(ValidationError): LiveGate(gate_id="L01",status="PASS",evidence_reference="x y",reviewer_reference="revisor123")
    def test_duplicate_gates(self):
        with self.assertRaises(ValidationError): LiveLedger(gates=tuple(LiveGate(gate_id="L01") for _ in range(18)))
    def test_ledger_valid_structure_never_certifies(self):
        g=tuple(LiveGate(gate_id=x,status="PASS",evidence_reference="cloudtrail-123",reviewer_reference="reviewer-123") for x in GATE_IDS)
        l=LiveLedger(gates=g,independent_security_reviewer="reviewer-123", signed_evidence_manifest_sha256=H,signed_evidence_signature_reference="kms-signature-001")
        r=assess_ledger(l)
        self.assertTrue(r['structural_evidence_complete']);self.assertFalse(r['production_certified']);self.assertFalse(r['signature_verified_by_this_checker'])
    def test_audit_immutable(self):
        with self.assertRaises(ValidationError): audit().reason_code="NEW"
