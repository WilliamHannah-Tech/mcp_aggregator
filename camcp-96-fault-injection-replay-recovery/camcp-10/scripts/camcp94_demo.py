"""CAMCP-94 deterministic offline audit signing demonstrations; no cloud operations."""
import argparse
import json
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from src.audit_export import AuditDenied, append_record,check_chain,sign_offline_export,verify_offline_export
from tests.test_camcp94_audit import context,intent,policy,records,NOW

def run():
    r=records();p=policy();k=Ed25519PrivateKey.generate()
    e=sign_offline_export(r,p,private_key=k,signer_ref='Reviewer_123',now_epoch=NOW+2)
    scenarios=[]
    def verify(rr=r,ee=e,pp=p,key=None,signer='Reviewer_123',epoch=NOW+3):
        return verify_offline_export(rr,ee,pp,trusted_public_key=key or k.public_key(),expected_signer_ref=signer,now_epoch=epoch)
    def probe(name,fn,expected):
        try:
            result=fn();observed='BYTES_VERIFIED' if result is not None else 'UNEXPECTED_NONE'
        except AuditDenied:observed='DENIED'
        scenarios.append({'id':name,'expected':expected,'observed':observed,'pass':expected==observed})
    probe('signed_bytes_review',lambda:verify(),'BYTES_VERIFIED')
    probe('reordered_records',lambda:verify(rr=r[::-1]),'DENIED')
    probe('truncated_records',lambda:verify(rr=r[:1]),'DENIED')
    probe('modified_record',lambda:verify(rr=(r[0].model_copy(update={'decision':'UNKNOWN'}),r[1])),'DENIED')
    probe('cross_trace_tamper',lambda:verify(rr=(r[0],r[1].model_copy(update={'trace_sha256':'f'*64}))),'DENIED')
    probe('wrong_signing_key',lambda:verify(key=Ed25519PrivateKey.generate().public_key()),'DENIED')
    probe('wrong_reviewer',lambda:verify(signer='OtherReviewer_123'),'DENIED')
    probe('expired_manifest',lambda:verify(epoch=e.expires_epoch),'DENIED')
    probe('changed_retention',lambda:verify(pp=p.model_copy(update={'retention_days':1})),'DENIED')
    probe('changed_kms',lambda:verify(pp=p.model_copy(update={'expected_kms_key_sha256':'a'*64})),'DENIED')
    probe('changed_cloudtrail',lambda:verify(pp=p.model_copy(update={'expected_cloudtrail_config_sha256':'a'*64})),'DENIED')
    probe('changed_worm_policy',lambda:verify(pp=p.model_copy(update={'expected_worm_policy_sha256':'a'*64})),'DENIED')
    probe('forged_export_field',lambda:verify(ee=e.model_copy(update={'override':True})),'DENIED')
    probe('forged_context_field',lambda:append_record((),intent(),context().model_copy(update={'override':True}),decision='DENIED',now_epoch=NOW),'DENIED')
    probe('duplicate_invocation',lambda:append_record(r,intent(),context(),decision='DENIED',now_epoch=NOW+2),'DENIED')
    probe('collector_outage',lambda:append_record((),intent(),context(collector_healthy=False),decision='DENIED',now_epoch=NOW),'DENIED')
    probe('e8_cloud_log',lambda:append_record((),intent(),context(effective_label='E8'),decision='DENIED',now_epoch=NOW),'DENIED')
    probe('consent_revoked',lambda:append_record((),intent(),context(consent_current=False),decision='DENIED',now_epoch=NOW),'DENIED')
    probe('cedar_logonly',lambda:append_record((),intent(),context(cedar_enforce=False),decision='DENIED',now_epoch=NOW),'DENIED')
    probe('late_observation',lambda:append_record((),intent(),context(observed_epoch=NOW-6),decision='DENIED',now_epoch=NOW),'DENIED')
    outcome=verify()
    return dict(story='CAMCP-94',mode='OFFLINE_SYNTHETIC_SIGNED_BYTES_ONLY',cases=scenarios,
       passed=sum(v['pass'] for v in scenarios),total=len(scenarios),records_checked=len(r),
       audit_head_sha256=r[-1].record_sha256,manifest_sha256=e.manifest_sha256,
       demo_private_key_saved=False,real_cloud_calls=0,original_source_authenticated=False,
       kms_encryption_verified=outcome.kms_encryption_verified,
       cloudtrail_delivery_verified=outcome.cloudtrail_delivery_verified,
       worm_immutability_verified=outcome.worm_immutability_verified,
       production_certified=False)

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--out',default='evidence/camcp94-offline.json');args=ap.parse_args()
    result=run();dest=Path(args.out);dest.parent.mkdir(parents=True,exist_ok=True)
    dest.write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
    print(f"CAMCP-94 OFFLINE: {result['passed']}/{result['total']} PASS; 0 live cloud operations; signed bytes only")
    if result['passed']!=result['total']:raise SystemExit(1)
if __name__=='__main__':main()
