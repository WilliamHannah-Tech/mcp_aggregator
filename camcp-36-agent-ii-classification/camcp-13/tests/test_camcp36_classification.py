import unittest
from pydantic import ValidationError
from src.agent_ii.classification import (ClassificationRecord, ClassificationResolver,
    ClassificationDenied, classification_for_derived_record)
from src.agent_ii.contract_boundary import ClassificationAuthority, UntrustedToolIntent
from src.agent_ii.contracts import DataClassification, AIRoute

A = ClassificationAuthority.TRUSTED_DATA_CATALOG
B = ClassificationAuthority.GOVERNANCE_REGISTRY

class Store:
    def __init__(self, records, fail=False): self.records = records;self.fail=fail
    def get_record(self, *, tenant_id, resource_id):
        if self.fail: raise RuntimeError('catalog down: secrets must not leak')
        return self.records.get((tenant_id,resource_id))

def record(name, label, parents=(), tenant='tenant-A', authority=A, revision=1):
    return ClassificationRecord(tenant_id=tenant, resource_id=name,
        label=DataClassification(label), parent_ids=tuple(parents), authority=authority,
        revision=revision, authority_record_id='catalog:record:1')

def resolver(*records, limit=128, depth=16, fail=False, authorities=frozenset({A})):
    return ClassificationResolver(Store({(r.tenant_id,r.resource_id):r for r in records},fail),
        allowed_authorities=authorities,max_records=limit,max_depth=depth)

class Classification36Tests(unittest.TestCase):
    def test_simple_e1(self): self.assertEqual(resolver(record('d','E1')).resolve(tenant_id='tenant-A',resource_ids=('d',)).label,DataClassification.E1)
    def test_simple_e9(self): self.assertEqual(resolver(record('d','E9')).resolve(tenant_id='tenant-A',resource_ids=('d',)).label,DataClassification.E9)
    def test_parent_highest(self):
        r=resolver(record('p','E9'),record('c','E9',('p',)))
        self.assertEqual(r.resolve(tenant_id='tenant-A',resource_ids=('c',)).label,DataClassification.E9)
    def test_multi_input_highest(self):
        r=resolver(record('p','E9'),record('q','E2'))
        self.assertEqual(r.resolve(tenant_id='tenant-A',resource_ids=('p','q')).label,DataClassification.E9)
    def test_derived_lower_denied(self):
        with self.assertRaisesRegex(ClassificationDenied,'DOWNGRADE'):
            resolver(record('p','E9'),record('c','E1',('p',))).resolve(tenant_id='tenant-A',resource_ids=('c',))
    def test_same_level_permitted(self):
        r=resolver(record('p','E8'),record('c','E8',('p',)))
        self.assertEqual(r.resolve(tenant_id='tenant-A',resource_ids=('c',)).label,DataClassification.E8)
    def test_higher_child_permitted(self):
        r=resolver(record('p','E7'),record('c','E8',('p',)))
        self.assertEqual(r.resolve(tenant_id='tenant-A',resource_ids=('c',)).label,DataClassification.E8)
    def test_missing_denied(self):
        with self.assertRaises(ClassificationDenied):resolver().resolve(tenant_id='tenant-A',resource_ids=('missing',))
    def test_missing_parent_denied(self):
        with self.assertRaises(ClassificationDenied):resolver(record('c','E9',('missing',))).resolve(tenant_id='tenant-A',resource_ids=('c',))
    def test_wrong_tenant_denied(self):
        with self.assertRaises(ClassificationDenied):resolver(record('d','E8',tenant='tenant-B')).resolve(tenant_id='tenant-A',resource_ids=('d',))
    def test_unapproved_authority_denied(self):
        with self.assertRaises(ClassificationDenied):resolver(record('d','E2',authority=B)).resolve(tenant_id='tenant-A',resource_ids=('d',))
    def test_catalog_outage_denied(self):
        with self.assertRaisesRegex(ClassificationDenied,'CATALOG_UNAVAILABLE'):
            resolver(record('d','E7'),fail=True).resolve(tenant_id='tenant-A',resource_ids=('d',))
    def test_cycle_denied(self):
        with self.assertRaises(ClassificationDenied):resolver(record('a','E9',('b',)),record('b','E9',('a',))).resolve(tenant_id='tenant-A',resource_ids=('a',))
    def test_depth_limit(self):
        with self.assertRaises(ClassificationDenied):resolver(record('a','E9',('b',)),record('b','E9',('c',)),record('c','E9'),depth=1).resolve(tenant_id='tenant-A',resource_ids=('a',))
    def test_size_limit(self):
        with self.assertRaises(ClassificationDenied):resolver(record('a','E9',('b',)),record('b','E9'),limit=1).resolve(tenant_id='tenant-A',resource_ids=('a',))
    def test_stale_revision(self):
        with self.assertRaises(ClassificationDenied):resolver(record('a','E9',revision=1)).resolve(tenant_id='tenant-A',resource_ids=('a',),minimum_revisions={'a':2})
    def test_revision_equal_ok(self):
        self.assertEqual(resolver(record('a','E9',revision=3)).resolve(tenant_id='tenant-A',resource_ids=('a',),minimum_revisions={'a':3}).label,DataClassification.E9)
    def test_deterministic_digest_order(self):
        r=resolver(record('a','E8'),record('b','E9'))
        x=r.resolve(tenant_id='tenant-A',resource_ids=('a','b'))
        y=r.resolve(tenant_id='tenant-A',resource_ids=('b','a'))
        self.assertEqual(x.lineage_digest,y.lineage_digest)
        self.assertEqual(x.resource_ids,y.resource_ids)
    def test_digest_changes_on_revision(self):
        x=resolver(record('a','E9',revision=1)).resolve(tenant_id='tenant-A',resource_ids=('a',))
        y=resolver(record('a','E9',revision=2)).resolve(tenant_id='tenant-A',resource_ids=('a',))
        self.assertNotEqual(x.lineage_digest,y.lineage_digest)
    def test_e7_route_invariant(self):
        x=resolver(record('a','E7')).resolve(tenant_id='tenant-A',resource_ids=('a',))
        self.assertNotIn(AIRoute.EXTERNAL_FM,x.allowed_routes)
        self.assertIn(AIRoute.COMPANY_CLOUD_LLM,x.allowed_routes)
    def test_e8_e9_route_invariant(self):
        for label in ('E8','E9'):
            x=resolver(record('a',label)).resolve(tenant_id='tenant-A',resource_ids=('a',))
            self.assertEqual(x.allowed_routes,frozenset({AIRoute.COMPANY_ONPREM_LLM}))
    def test_derived_inherits_max(self):
        r=resolver(record('a','E3'),record('b','E9'))
        child=classification_for_derived_record(tenant_id='tenant-A',new_resource_id='c',parent_ids=('a','b'),resolver=r,authority_record_id='gov:123')
        self.assertEqual(child.label,DataClassification.E9)
        self.assertEqual(child.parent_ids,('a','b'))
    def test_derived_no_parents(self):
        with self.assertRaises(ClassificationDenied):classification_for_derived_record(tenant_id='tenant-A',new_resource_id='c',parent_ids=(),resolver=resolver(),authority_record_id='gov:1')
    def test_no_label_in_untrusted_intent(self):
        with self.assertRaises(ValidationError):UntrustedToolIntent.model_validate({'request_id':'camcp36_req_01','requested_tool':'demo___whoami','capability':'read','classification':'E1'})
    def test_duplicate_parents_invalid(self):
        with self.assertRaises(ValidationError):record('a','E9',('p','p'))
    def test_self_parent_invalid(self):
        with self.assertRaises(ValidationError):record('a','E9',('a',))
    def test_malformed_label_invalid(self):
        with self.assertRaises(ValueError):record('a','E10')
    def test_empty_scope_denied(self):
        with self.assertRaises(ClassificationDenied):resolver().resolve(tenant_id='tenant-A',resource_ids=())
    def test_duplicate_resources_denied(self):
        with self.assertRaises(ClassificationDenied):resolver(record('a','E1')).resolve(tenant_id='tenant-A',resource_ids=('a','a'))
    def test_lineage_digest_not_body(self):
        x=resolver(record('a','E9')).resolve(tenant_id='tenant-A',resource_ids=('a',))
        self.assertEqual(len(x.lineage_digest),64)
        self.assertNotIn('SECRET_DOCUMENT',repr(x))
    def test_as_trusted_classification(self):
        x=resolver(record('a','E9')).resolve(tenant_id='tenant-A',resource_ids=('a',))
        t=x.to_trusted_classification()
        self.assertEqual(t.label,DataClassification.E9)
        self.assertTrue(t.reference.startswith('lineage:sha256:'))
    def test_invalid_reference_denied(self):
        with self.assertRaises(ValidationError):record('not a valid id','E1')
    def test_invalid_authority_rejected(self):
        with self.assertRaises(ValueError):resolver(record('a','E1'),authorities=frozenset())

if __name__=='__main__':unittest.main()
