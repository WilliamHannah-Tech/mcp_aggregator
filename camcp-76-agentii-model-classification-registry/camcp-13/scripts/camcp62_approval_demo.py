"""CAMCP-62 OFFLINE_SIMULATED reference: no live human approval or GitHub writes."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
from src.agent_ii.cedar_approvals import (PrivilegedIntent,claim_privileged_approval,PolicyDenied,Role,Action)
from tests.test_camcp62_approvals import Fake,NOW,SHA,op,approval

def run():
    cases=[
        ('approved-claim-once',lambda:Fake(),True),
        ('reader-write-denied',lambda:Fake(o=op(role=Role.READER)),False),
        ('developer-delete-denied',lambda:Fake(o=op(role=Role.DEVELOPER,action=Action.DELETE_FILE)),False),
        ('approval-revoked',lambda:Fake(a=approval(status='REVOKED')),False),
        ('approval-expired',lambda:Fake(a=approval(expires_epoch=NOW)),False),
        ('approval-arguments-swapped',lambda:Fake(a=approval(arguments_sha256='c'*64)),False),
        ('reviewer-self-approved',lambda:Fake(a=approval(approved_by='user_123')),False),
        ('cedar-log-only',lambda:Fake(o=op(cedar_enforce=False)),False),
        ('source-stale',lambda:Fake(o=op(observed_epoch=NOW-31)),False),
        ('missing-mfa',lambda:Fake(a=approval(human_mfa_attested=False)),False),
        ('atomic-replay',lambda:Fake(),False),
    ]
    entries=[]
    for name,factory,expected in cases:
        f=factory()
        if name=='atomic-replay':
            claim_privileged_approval(PrivilegedIntent(operation_ref='op_1234',arguments_sha256=SHA),f,now_epoch=NOW)
        try:
            result=claim_privileged_approval(PrivilegedIntent(operation_ref='op_1234',arguments_sha256=SHA),f,now_epoch=NOW)
            success=result.claimed_once
        except PolicyDenied: success=False
        entries.append({'case':name,'expected':'CLAIM' if expected else 'DENY','observed':'CLAIM' if success else 'DENY','passed':success==expected})
    return {'story':'CAMCP-62','mode':'OFFLINE_SIMULATED','actual_human_approval_verified':False,
            'actual_dynamodb_transaction_tested':False,'cedar_live_enforced':False,'github_write_performed':False,
            'total':len(entries),'passed':sum(c['passed'] for c in entries),'cases':entries}

def main():
    p=argparse.ArgumentParser();p.add_argument('--out',default='evidence/camcp62-offline.json');args=p.parse_args()
    report=run();path=Path(args.out);path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
    print(f"CAMCP-62 {report['passed']}/{report['total']} OFFLINE_SIMULATED cases PASS; no AWS/GitHub mutations")
    raise SystemExit(0 if report['passed']==report['total'] else 1)
if __name__=='__main__':main()
