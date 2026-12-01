"""CAMCP-8: offline Step Functions Standard workflow blueprint; NEVER a live execution permit.

All Lambda and queue integrations must be deployed behind IAM, current Cedar and
independent user authorization. Callback task tokens are credentials: keep them
out of logs, S3, state checkpoints and any student evidence.
"""
from __future__ import annotations
import hashlib
import json
import re
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, model_validator

ARN = re.compile(r"^arn:aws:lambda:([a-z0-9-]+):(\d{12}):function:([A-Za-z0-9_-]{1,64})(?::[A-Za-z0-9_$-]+)?$")
QUEUE = re.compile(r"^https://sqs\.([a-z0-9-]+)\.amazonaws\.com/(\d{12})/([A-Za-z0-9_-]{1,80})$")
ID = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{2,63}$")
SHA = re.compile(r"^[0-9a-f]{64}$")

class WorkflowDenied(PermissionError):
    pass

class Strict(BaseModel):
    model_config = ConfigDict(extra='forbid',frozen=True,strict=True)

class WorkflowConfig(Strict):
    """Trusted deployment config; never construct from an end-user tool payload."""
    workflow_name: str
    region: str
    account_id: str
    validate_lambda_arn: str
    approval_lambda_arn: str
    reauthorize_lambda_arn: str
    checkpoint_lambda_arn: str
    queue_url: str
    catalog_sha256: str
    policy_revision: int = Field(ge=1)
    approval_timeout_seconds: int = Field(default=86400,ge=60,le=604800)
    lambda_timeout_seconds: int = Field(default=30,ge=3,le=300)
    @model_validator(mode='after')
    def validate(self):
        if not ID.fullmatch(self.workflow_name) or not re.fullmatch(r'[a-z]{2}-[a-z]+-\d',self.region):
            raise ValueError('invalid workflow metadata')
        if not re.fullmatch(r'\d{12}',self.account_id) or not SHA.fullmatch(self.catalog_sha256):
            raise ValueError('invalid trust binding')
        arns=(self.validate_lambda_arn,self.approval_lambda_arn,self.reauthorize_lambda_arn,self.checkpoint_lambda_arn)
        for arn in arns:
            match=ARN.fullmatch(arn)
            if not match or match.group(1)!=self.region or match.group(2)!=self.account_id:
                raise ValueError('lambda account or region drift')
        m=QUEUE.fullmatch(self.queue_url)
        if not m or m.group(1)!=self.region or m.group(2)!=self.account_id:
            raise ValueError('queue account or region drift')
        if len(set(arns))!=4:
            raise ValueError('dedicated function identities required')
        return self

class WorkflowIntent(Strict):
    """Client can supply a reference, not actor/role/approval verdict or credentials."""
    operation_ref: str
    tool_args_sha256: str
    @model_validator(mode='after')
    def validate(self):
        if not ID.fullmatch(self.operation_ref) or not SHA.fullmatch(self.tool_args_sha256):
            raise ValueError('invalid operation')
        return self

class WorkflowReview(Strict):
    mode: Literal['OFFLINE_REVIEW_ONLY']='OFFLINE_REVIEW_ONLY'
    source_sha256: str
    workflow_type: Literal['STANDARD']='STANDARD'
    states_count: int
    user_authorized: bool=False
    github_write_executed: bool=False
    callback_token_issued: bool=False
    checkpoint_persisted: bool=False
    real_aws_schema_validated: bool=False
    production_ready: bool=False

def _checked(value, cls):
    if type(value) is not cls or set(vars(value)) != set(cls.model_fields) or getattr(value,'__pydantic_extra__',None):
        raise WorkflowDenied('Access denied')
    try:return cls.model_validate(vars(value))
    except Exception as e:raise WorkflowDenied('Access denied') from e

def build_workflow(config:WorkflowConfig)->dict:
    """Create a *review-only* ASL draft; no deployment or runtime calls."""
    c=_checked(config,WorkflowConfig)
    def task(arn,*,next_state,result_path,timeout=None):
        return {'Type':'Task','Resource':'arn:aws:states:::lambda:invoke',
                'Parameters':{'FunctionName':arn,'Payload':{'OperationRef.$':'$.operation_ref',
                  'ToolArgsSha256.$':'$.tool_args_sha256','PolicyRevision':c.policy_revision,
                  'CatalogSha256':c.catalog_sha256}},
                'ResultSelector':{'value.$':'$.Payload'},'ResultPath':result_path,
                'TimeoutSeconds':timeout or c.lambda_timeout_seconds,
                'Retry':[{'ErrorEquals':['Lambda.ServiceException','Lambda.AWSLambdaException','Lambda.SdkClientException'],
                          'IntervalSeconds':2,'MaxAttempts':2,'BackoffRate':2.0}],
                'Catch':[{'ErrorEquals':['States.ALL'],'ResultPath':'$.error','Next':'Denied'}],
                'Next':next_state}
    states={
      'ValidateRequest':task(c.validate_lambda_arn,next_state='NeedsApproval',result_path='$.validation'),
      'NeedsApproval':{'Type':'Choice','Choices':[{'Variable':'$.validation.value.decision','StringEquals':'APPROVAL_REQUIRED','Next':'WaitForApproval'},
        {'Variable':'$.validation.value.decision','StringEquals':'READ_ELIGIBLE','Next':'Reauthorize'}],'Default':'Denied'},
      'WaitForApproval':{'Type':'Task','Resource':'arn:aws:states:::lambda:invoke.waitForTaskToken',
        'Parameters':{'FunctionName':c.approval_lambda_arn,'Payload':{'TaskToken.$':'$$.Task.Token',
           'OperationRef.$':'$.operation_ref','ToolArgsSha256.$':'$.tool_args_sha256',
           'PolicyRevision':c.policy_revision}},
        'TimeoutSeconds':c.approval_timeout_seconds,'ResultPath':'$.approval',
        'Catch':[{'ErrorEquals':['States.ALL'],'ResultPath':'$.error','Next':'Denied'}],
        'Next':'Reauthorize'},
      'Reauthorize':task(c.reauthorize_lambda_arn,next_state='VerifyCurrentPermit',result_path='$.reauth'),
      'VerifyCurrentPermit':{'Type':'Choice','Choices':[{'Variable':'$.reauth.value.decision','StringEquals':'CURRENTLY_PERMITTED','Next':'Checkpoint'}],'Default':'Denied'},
      'Checkpoint':task(c.checkpoint_lambda_arn,next_state='Succeeded',result_path='$.checkpoint'),
      'Succeeded':{'Type':'Succeed'},'Denied':{'Type':'Fail','Error':'AuthorizationDenied','Cause':'Current authorization or dependency denied'}
    }
    return {'Comment':'CAMCP-8 non-deployable architecture draft. No GitHub dispatch in this state machine.',
            'StartAt':'ValidateRequest','States':states,'TimeoutSeconds':c.approval_timeout_seconds+900}

def review_workflow(config:WorkflowConfig,intent:WorkflowIntent)->WorkflowReview:
    _checked(intent,WorkflowIntent)
    definition=build_workflow(config)
    raw=json.dumps(definition,sort_keys=True,separators=(',',':')).encode('utf-8')
    return WorkflowReview(source_sha256=hashlib.sha256(raw).hexdigest(),states_count=len(definition['States']))

def workflow_checks(definition:dict)->tuple[str,...]:
    """Local structural checks only; NOT AWS ValidateStateMachineDefinition."""
    issues=[]
    if not isinstance(definition,dict) or definition.get('StartAt')!='ValidateRequest':return ('bad start state',)
    states=definition.get('States',{})
    if set(states)!={'ValidateRequest','NeedsApproval','WaitForApproval','Reauthorize','VerifyCurrentPermit','Checkpoint','Succeeded','Denied'}:
        issues.append('unexpected states')
    wait=states.get('WaitForApproval',{})
    if wait.get('Resource')!='arn:aws:states:::lambda:invoke.waitForTaskToken':issues.append('missing approval callback')
    if states.get('VerifyCurrentPermit',{}).get('Default')!='Denied':issues.append('missing default denial')
    if any('github' in str(x).lower() for x in (states.get('Checkpoint'),states.get('Reauthorize'))):issues.append('unexpected github dispatch')
    return tuple(issues)
