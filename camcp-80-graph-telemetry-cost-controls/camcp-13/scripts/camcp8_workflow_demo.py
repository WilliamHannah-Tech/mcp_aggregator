"""CAMCP-8 offline Standard workflow builder. No cloud access."""
import argparse,json
from pathlib import Path
from src.workflows.standard_execution import WorkflowConfig,WorkflowIntent,build_workflow,review_workflow,workflow_checks

def demo():
    prefix='arn:aws:lambda:us-east-1:123456789012:function:'
    return WorkflowConfig(workflow_name='CAMCPStandardDemo',region='us-east-1',account_id='123456789012',
         validate_lambda_arn=prefix+'CAMCPValidate',approval_lambda_arn=prefix+'CAMCPApproval',
         reauthorize_lambda_arn=prefix+'CAMCPReauthorize',checkpoint_lambda_arn=prefix+'CAMCPCheckpoint',
         queue_url='https://sqs.us-east-1.amazonaws.com/123456789012/CAMCPApprovalQueue',catalog_sha256='a'*64,policy_revision=1)
def main():
    a=argparse.ArgumentParser();a.add_argument('--out',default='evidence/camcp8-offline.json');a.add_argument('--asl',default='evidence/camcp8-standard.asl.json');x=a.parse_args()
    cfg=demo(); d=build_workflow(cfg); r=review_workflow(cfg,WorkflowIntent(operation_ref='Example_Operation',tool_args_sha256='b'*64))
    issues=workflow_checks(d)
    report={'story':'CAMCP-8','mode':'OFFLINE_SIMULATED','local_static_checks':'PASS' if not issues else 'FAIL',
      'issues':list(issues),'states':len(d['States']),'callback_pattern_present':True,
      'workflow_write_dispatch_present':False,'actual_aws_validated':False,'production_ready':False,
      'review':r.model_dump(),'live_acceptance':'NOT_RUN'}
    Path(x.out).parent.mkdir(parents=True,exist_ok=True);Path(x.asl).parent.mkdir(parents=True,exist_ok=True)
    Path(x.out).write_text(json.dumps(report,indent=2)+'\n');Path(x.asl).write_text(json.dumps(d,indent=2)+'\n')
    print(json.dumps(report,indent=2));return 0 if not issues else 2
if __name__=='__main__':raise SystemExit(main())
