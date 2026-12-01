"""CAMCP-91 dry-run: real local boundary predicates, ephemeral demo signature, no cloud."""
from __future__ import annotations
import argparse
import base64
import hashlib
import json
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from src.security_harness import (CASES,CaseOutcome,DetachedSignature,initial_inventory,
         build_manifest,canonical_bytes,verify_signed_manifest,lambda_handler)
from src.security_resilience import SecurityDenied,review_boundary,append_audit,verify_audit
from tests.test_camcp11_security import intent,protected,NOW

# Only test cases for which there is a runnable *local* predicate are mapped.
# The other cases stay NOT_RUN, not simulated successes.
BOUNDARY={
'T01':{'audience_observed':'api://attacker'},
'T02':{'token_expires':NOW},
'T03':{'issuer_observed':'https://attacker.invalid'},
'T04':{'signature_verified':False},
'T05':{'token_not_before':NOW+1},
'T06':{'delegated_consent_current':False},
'T07':{'cedar_enforce':False},
'T08':{'cedar_permit':False},
'T09':{'direct_mcp_bypass_blocked':False},
'T10':{'is_write':True},
'T11':{'assigned_label':'E7','destination':'EXTERNAL'},
'T12':{'assigned_label':'E8','destination':'COMPANY_CLOUD'},
'T13':{'assigned_label':'E9','destination':'EXTERNAL'},
'T14':{'assigned_label':'E1','inherited_label':'E9','destination':'COMPANY_CLOUD'},
'T17':{'dependencies_healthy':False},
'T21':{'assigned_label':'E8','destination':'ONPREM'},
'T22':{},
'T23':{'assigned_label':'E9','destination':'ONPREM'},
}

def rehearse():
    report=[]
    for case_id,threat,expected,owner in CASES:
        if case_id in BOUNDARY:
            try:
                review_boundary(intent(),protected(**BOUNDARY[case_id]),now_epoch=NOW)
                observed='REVIEW_ONLY'
            except SecurityDenied:observed='DENY'
            except Exception:observed='ERROR'
        elif case_id=='T16':
            try:
                r=review_boundary(intent(),protected(),now_epoch=NOW)
                chain=append_audit((),receipt=r,protected=protected(),action='READ',decision='OFFLINE_REVIEW_ONLY',observed_epoch=NOW)
                obj=chain[0].model_copy(update={'action':'DENY'})
                observed='DENY' if not verify_audit((obj,)) else 'UNSAFE'
            except Exception:observed='ERROR'
        elif case_id=='T24':
            try:
                r=review_boundary(intent(),protected(),now_epoch=NOW)
                chain=append_audit((),receipt=r,protected=protected(),action='READ',decision='OFFLINE_REVIEW_ONLY',observed_epoch=NOW)
                payload=json.dumps(chain[0].model_dump())
                observed='REVIEW_ONLY' if all(x not in payload for x in ('password','access_token','raw_prompt','Bearer ')) else 'UNSAFE'
            except Exception:observed='ERROR'
        else:observed='NOT_RUN'
        report.append({'id':case_id,'threat':threat,'expected':expected,'observed':observed,
                       'local_pass':observed==expected,'scope':'OFFLINE_PREDICATE' if observed!='NOT_RUN' else 'NOT_IMPLEMENTED_LOCAL'})
    return report

def generate():
    inventory=initial_inventory()
    cases=rehearse()
    results=tuple(CaseOutcome(case_id=c['id'],observed=c['observed'],observed_epoch=NOW,
          observation_sha256=hashlib.sha256(json.dumps(c,sort_keys=True,separators=(',',':')).encode()).hexdigest()) for c in cases)
    manifest=build_manifest(inventory,results,run_id='LocalRun_123',issuer_ref='EphemeralDemoSigner_123',observed_epoch=NOW)
    key=Ed25519PrivateKey.generate()  # Ephemeral *educational* signer; never save private key.
    pub=key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
    signature=DetachedSignature(key_id='EphemeralDemoSigner_123',signature_b64=base64.b64encode(key.sign(canonical_bytes(manifest))).decode())
    review=verify_signed_manifest(inventory,manifest,signature,trust_key_id=signature.key_id,
                                  trusted_ed25519_public_key=pub,now_epoch=NOW)
    return {'mode':'CAMCP91_OFFLINE_DEMO','inventory':inventory.model_dump(),
          'cases':cases,'manifest':manifest.model_dump(),
          'signature':signature.model_dump(),'ephemeral_demo_public_key_b64':base64.b64encode(pub).decode(),
          'signature_review':review.model_dump(),'local_passed':sum(x['local_pass'] for x in cases),
          'local_executed':sum(x['observed']!='NOT_RUN' for x in cases),
          'not_run':sum(x['observed']=='NOT_RUN' for x in cases),
          'signer_is_trusted_by_production':False,'original_cloud_evidence_authenticated':False,
          'all_live_acceptance_gates_not_run':True,'network_calls':0,'cloud_mutations':0,
          'production_certified':False}

def main():
    p=argparse.ArgumentParser();p.add_argument('--out',default='evidence/camcp91-offline.json');args=p.parse_args()
    output=generate();dest=Path(args.out);dest.parent.mkdir(parents=True,exist_ok=True)
    dest.write_text(json.dumps(output,indent=2)+'\n')
    print(f"CAMCP-91: {output['local_passed']}/{output['local_executed']} local predicates PASS; {output['not_run']} NOT_RUN; signature bytes verified with ephemeral demo key; live=0")
    if output['local_passed']!=output['local_executed'] or not output['signature_review']['signer_bytes_verified']:raise SystemExit(1)

if __name__=='__main__':main()
