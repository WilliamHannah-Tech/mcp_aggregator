"""Offline-only failure-injection demo for CAMCP-64. No cloud calls."""
import argparse,json
from pathlib import Path
from src.agent_ii.cedar_execution_guard import DispatchIntent,QueueIntent,GuardDenied,review_sync,review_queue

D='a'*64
class Source:
    def __init__(self):
        from src.agent_ii.cedar_execution_guard import CurrentAuthorization,StoredQueueOperation
        self.auth=CurrentAuthorization(operation_ref='op_123',tenant_id='tenant_123',principal_id='user_123',target_id='github_mcp',gateway_arn='arn:aws:bedrock-agentcore:us-east-1:123456789012:gateway/demo',policy_engine_arn='arn:aws:bedrock-agentcore:us-east-1:123456789012:policy-engine/demo',tool_name='GitHubRemote___get_file_contents',tool_args_sha256=D,role_revision=1,registry_revision=1,catalog_revision=1,approval_revision=0,observed_epoch=100,token_verified=True,role_current=True,emergency_revoked=False,policy_mode='ENFORCE',policy_permit=True,registry_active=True,resource_permit=True,credential_available=True,approval_required=False,approval_claimed_for_operation=False)
        self.job=StoredQueueOperation(job_id='job_123',operation_ref='op_123',tenant_id='tenant_123',principal_id='user_123',tool_args_sha256=D)
        self.down=set();self.reads=0;self.mutate=None;self.claimed=False
    def health(self,name):return name not in self.down
    def current_authorization(self,ref):
        self.reads+=1
        if self.reads>1 and self.mutate:return self.auth.model_copy(update=self.mutate)
        return self.auth
    def read_job(self,job_id):return self.job
    def claim_job_once(self,job_id):
        if self.claimed:return False
        self.claimed=True;return True

def run():
    results=[]
    cases=[('valid_review',None,None,False),('cedar_down','cedar',None,True),('graph_down','graph',None,True),('registry_down','registry',None,True),('approval_down','approval',None,True),('broker_down','credential_broker',None,True),('log_only',None,{'policy_mode':'LOG_ONLY'},True),('revoked_role',None,{'role_current':False},True),('registry_disabled',None,{'registry_active':False},True),('approval_missing',None,{'approval_required':True},True),('change_mid_read',None,{'emergency_revoked':True},True)]
    for name,outage,change,should_deny in cases:
        source=Source()
        if outage:source.down.add(outage)
        if change and name=='change_mid_read':source.mutate=change
        elif change:source.auth=source.auth.model_copy(update=change)
        try:review_sync(DispatchIntent(operation_ref='op_123',tool_args_sha256=D),source,now_epoch=101);denied=False
        except GuardDenied:denied=True
        results.append({'case':name,'passed':denied==should_deny,'mode':'OFFLINE_SIMULATED'})
    source=Source()
    review_queue(QueueIntent(job_id='job_123'),source,now_epoch=101)
    try:review_queue(QueueIntent(job_id='job_123'),source,now_epoch=101);denied=False
    except GuardDenied:denied=True
    results.append({'case':'queue_replay','passed':denied,'mode':'OFFLINE_SIMULATED'})
    return {'schema':'camcp64.offline.v1','offline_simulated':True,'live_tests_run':False,'actual_dispatch_performed':False,'count':len(results),'passed':sum(x['passed'] for x in results),'cases':results}

def main():
    p=argparse.ArgumentParser();p.add_argument('--out',default='evidence/camcp64-offline.json');args=p.parse_args()
    data=run();path=Path(args.out);path.parent.mkdir(parents=True,exist_ok=True);path.write_text(json.dumps(data,indent=2)+'\n');print(f"CAMCP-64 offline: {data['passed']}/{data['count']} passed; no live calls")
    if data['passed']!=data['count']:raise SystemExit(1)
if __name__=='__main__':main()
