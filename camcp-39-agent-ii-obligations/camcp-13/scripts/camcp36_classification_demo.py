"""Demonstration only: synthetic catalog to illustrate inherited labels.
Never substitute the fixture reader for an authenticated production catalog.
"""
import argparse
import json
from pathlib import Path

from src.agent_ii.classification import (ClassificationRecord, ClassificationResolver,
    ClassificationDenied, classification_for_derived_record)
from src.agent_ii.contract_boundary import ClassificationAuthority
from src.agent_ii.contracts import DataClassification

AUTH = ClassificationAuthority.TRUSTED_DATA_CATALOG

class SyntheticCatalog:
    def __init__(self, records): self.records={(r.tenant_id,r.resource_id):r for r in records}
    def get_record(self, *,tenant_id,resource_id):return self.records.get((tenant_id,resource_id))

def example():
    r=[ClassificationRecord(tenant_id='training',resource_id='client-public-note',label=DataClassification.E2,
        authority=AUTH,authority_record_id='fixture:1',revision=1),
       ClassificationRecord(tenant_id='training',resource_id='customer-confidential-report',label=DataClassification.E9,
        authority=AUTH,authority_record_id='fixture:2',revision=1)]
    registry=ClassificationResolver(SyntheticCatalog(r),allowed_authorities=frozenset({AUTH}))
    child=classification_for_derived_record(tenant_id='training',new_resource_id='generated-summary',
         parent_ids=('client-public-note','customer-confidential-report'),
         resolver=registry,authority_record_id='fixture:3')
    merged=ClassificationResolver(SyntheticCatalog(r+[child]),allowed_authorities=frozenset({AUTH}))
    resolved=merged.resolve(tenant_id='training',resource_ids=('generated-summary',))
    attempts=[]
    for scenario, candidate in [('attempted-downgrade',child.model_copy(update={'label':DataClassification.E1})),
                                 ('unknown-source',child.model_copy(update={'parent_ids':('not-found',)}))]:
        try:
            ClassificationResolver(SyntheticCatalog(r+[candidate]),allowed_authorities=frozenset({AUTH})).resolve(
                tenant_id='training',resource_ids=('generated-summary',))
            attempts.append({'name':scenario,'result':'UNEXPECTED_ALLOW'})
        except ClassificationDenied:
            attempts.append({'name':scenario,'result':'DENY'})
    return {'mode':'OFFLINE_SIMULATED','trusted_production_catalog_tested':False,
            'label':resolved.label.value,'allowed_routes':sorted(p.value for p in resolved.allowed_routes),
            'lineage_digest_sha256':resolved.lineage_digest,'source_count':len(resolved.catalog_revision),
            'negative_scenarios':attempts,'note':'Synthetic records; not evidence of live catalog authorization'}

def main():
    p=argparse.ArgumentParser();p.add_argument('--out');args=p.parse_args()
    data=example()
    if args.out:
        out=Path(args.out);out.parent.mkdir(parents=True,exist_ok=True)
        out.write_text(json.dumps(data,indent=2,sort_keys=True)+'\n')
    print(json.dumps(data,indent=2,sort_keys=True))
    if any(x['result']!='DENY' for x in data['negative_scenarios']):raise SystemExit(2)
if __name__=='__main__':main()
