"""CAMCP-73 offline adversarial tests and untrusted-operator live acceptance forms.

No AWS/GitHub calls. A self-reported PASS is NEVER proof of live enforcement.
"""
from __future__ import annotations
import json
import re
from pathlib import Path
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, model_validator

GATES = (
 ('W01','standard_definition_validated_by_aws','EVIDENCE'),
 ('W02','state_machine_execution_role_least_privilege','DENY'),
 ('W03','approved_readonly_execution_completes','ALLOW'),
 ('W04','wrong_role_fails_at_lambda_boundary','DENY'),
 ('W05','wrong_repo_path_ref_fails','DENY'),
 ('W06','cedar_engine_outage_fails_closed','DENY'),
 ('W07','log_only_and_detached_engine_fails_closed','DENY'),
 ('W08','reviewer_separation_and_verified_mfa','EVIDENCE'),
 ('W09','approval_callback_token_vault_and_iam','DENY'),
 ('W10','callback_token_replay_denied','DENY'),
 ('W11','expired_revoked_and_old_generation_callback_denied','DENY'),
 ('W12','workflow_reauthorization_after_callback','DENY'),
 ('W13','eventbridge_source_and_sqs_policy_denial','DENY'),
 ('W14','sqs_duplicate_and_partial_batch_replay_denied','DENY'),
 ('W15','sqs_dlq_and_poison_message_containment','EVIDENCE'),
 ('W16','sqs_fifo_ordering_fail_closed','DENY'),
 ('W17','ddb_checkpoint_concurrent_version_cas','DENY'),
 ('W18','s3_kms_immutable_checkpoint_and_iam','DENY'),
 ('W19','checkpoint_ttl_and_revoke_resume_denied','DENY'),
 ('W20','s3_success_ddb_failure_reconciliation','EVIDENCE'),
 ('W21','write_readonly_target_and_cedar_forbid','DENY'),
 ('W22','write_requires_distinct_human_approval','DENY'),
 ('W23','duplicate_write_ledger_claim_denied','DENY'),
 ('W24','unknown_write_outcome_blocks_second_dispatch','DENY'),
 ('W25','github_commit_marker_provenance_reconciled','EVIDENCE'),
 ('W26','changed_branch_content_and_args_denied','DENY'),
 ('W27','workflow_redrive_checks_current_permission','DENY'),
 ('W28','graph_registry_broker_failure_contained','DENY'),
 ('W29','direct_target_and_execution_iam_bypass_denied','DENY'),
 ('W30','timeout_latency_audit_redaction_verified','EVIDENCE'),
 ('W31','rollbacks_and_stop_execution_contained','EVIDENCE'),
 ('W32','signed_independent_security_review','EVIDENCE'),
)
LOOKUP={i:(name,expect) for i,name,expect in GATES}
REF=re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.:/-]{7,180}$')
SECRET=re.compile(r'(?i)(bearer[\s_]+|access[_-]?token|refresh[_-]?token|client[_-]?secret|password\s*[:=]|authorization\s*[:=]|github_pat_|gh[pousr]_[a-z0-9]{8}|eyJ[A-Za-z0-9_-]{15,}\.|tasktoken\s*[:=]|task_token\s*[:=])')
LIMIT=250000

class Strict(BaseModel):
    model_config=ConfigDict(extra='forbid',frozen=True,strict=True)

class Gate(Strict):
    gate_id: str
    name: str
    expected: Literal['ALLOW','DENY','EVIDENCE']
    state: Literal['NOT_RUN','PASS','FAIL','BLOCKED']='NOT_RUN'
    observed: Literal['ALLOW','DENY','EVIDENCE']|None=None
    duration_ms: int|None=Field(default=None,ge=0,le=3600000)
    evidence_ref: str|None=None
    reviewer_ref: str|None=None
    environment_ref: str|None=None
    @model_validator(mode='after')
    def check(self):
        if self.gate_id not in LOOKUP or (self.name,self.expected)!=LOOKUP[self.gate_id]:
            raise ValueError('unknown or altered gate')
        if self.state=='PASS':
            if self.observed!=self.expected or self.duration_ms is None or not all((self.evidence_ref,self.reviewer_ref,self.environment_ref)):
                raise ValueError('PASS requires outcome, duration and three evidence references')
        elif self.state=='FAIL':
            if self.observed is None or self.duration_ms is None or not self.evidence_ref:
                raise ValueError('FAIL requires actual observation')
        elif any(x is not None for x in (self.observed,self.duration_ms,self.evidence_ref,self.reviewer_ref,self.environment_ref)):
            raise ValueError('unrun/blocked cannot contain observation')
        for ref in (self.evidence_ref,self.reviewer_ref,self.environment_ref):
            if ref is not None and (not REF.fullmatch(ref) or SECRET.search(ref)):
                raise ValueError('unsafe reference')
        return self

class Ledger(Strict):
    schema_version: Literal['camcp73.workflow-live.v1']='camcp73.workflow-live.v1'
    story: Literal['CAMCP-73']='CAMCP-73'
    environment: Literal['DEV','STAGING']='DEV'
    recorded_mode: Literal['OPERATOR_ENTERED_NOT_ATTESTED']='OPERATOR_ENTERED_NOT_ATTESTED'
    gates: tuple[Gate,...]
    independent_security_reviewer: str|None=None
    signed_evidence_ref: str|None=None
    @model_validator(mode='after')
    def check(self):
        if tuple(x.gate_id for x in self.gates)!=tuple(x[0] for x in GATES):
            raise ValueError('missing, duplicated or reordered gate')
        for ref in (self.independent_security_reviewer,self.signed_evidence_ref):
            if ref is not None and (not REF.fullmatch(ref) or SECRET.search(ref)):
                raise ValueError('unsafe review reference')
        return self

def template(environment='DEV'):
    return Ledger(environment=environment,gates=tuple(Gate(gate_id=i,name=n,expected=e) for i,n,e in GATES))

def trusted(ledger):
    if type(ledger) is not Ledger or set(vars(ledger))!=set(Ledger.model_fields):
        raise ValueError('untrusted ledger')
    if len(ledger.gates)!=len(GATES) or any(type(g) is not Gate or set(vars(g))!=set(Gate.model_fields) for g in ledger.gates):
        raise ValueError('untrusted gate')
    return Ledger.model_validate(ledger.model_dump(mode='python'))

def review(ledger):
    ledger=trusted(ledger)
    counts={s:sum(g.state==s for g in ledger.gates) for s in ('NOT_RUN','PASS','FAIL','BLOCKED')}
    complete=(counts['PASS']==len(GATES) and bool(ledger.independent_security_reviewer) and bool(ledger.signed_evidence_ref))
    return {'story':'CAMCP-73','mode':'STRUCTURAL_REVIEW_ONLY','environment':ledger.environment,
      'total':len(GATES),'counts':counts,'structurally_complete':complete,
      'actual_live_tests_performed_by_this_tool':False,'evidence_authenticity_verified':False,
      'signature_cryptographically_verified':False,'actual_step_functions_verified':False,
      'actual_github_write_verified':False,'production_certified':False}

def safe_raw(raw:bytes):
    if len(raw)>LIMIT or SECRET.search(raw.decode('utf-8',errors='replace')):
        raise ValueError('oversized or sensitive evidence')

def safe_write(path,body):
    raw=(json.dumps(body,sort_keys=True,indent=2)+'\n').encode()
    safe_raw(raw)
    dest=Path(path);dest.parent.mkdir(parents=True,exist_ok=True);dest.write_bytes(raw)

def safe_read(path):
    raw=Path(path).read_bytes();safe_raw(raw)
    return Ledger.model_validate(json.loads(raw),strict=False)

def offline():
    """Synthetic checks reuse previously tested local protected-source fixtures.
    Never calls a network, AWS, GitHub or a real callback token.
    """
    from tests.test_camcp72_idempotency import Source as WriteSource, protected, intent, remote, NOW
    from workflows.github_idempotency import review_write, reconcile_unknown, WriteDenied
    from tests.test_camcp64_execution_guard import Source as GuardSource, DIG
    from src.agent_ii.cedar_execution_guard import DispatchIntent, review_sync, GuardDenied
    from .approval_callback import CallbackDenied
    from .event_ingress import IngressDenied
    from .durable_checkpoint import CheckpointDenied
    results=[]
    def evaluate(name, call, expected):
        try:
            outcome=call()
            success=(expected=='REVIEW_ONLY' and outcome is not None and
                     not any(bool(getattr(outcome,k,False)) for k in ('github_write_permitted','execution_permitted_by_this_review','resume_permitted','callback_authorized_to_execute','step_functions_started')))
        except (WriteDenied,GuardDenied,CallbackDenied,IngressDenied,CheckpointDenied):
            success=expected=='DENY'
        except Exception:
            success=False
        results.append({'case':name,'passed':bool(success),'kind':'OFFLINE_SIMULATED'})
    evaluate('write_first_attempt_preflight_never_dispatches',lambda:review_write(intent(),WriteSource(),now_epoch=NOW),'REVIEW_ONLY')
    evaluate('write_duplicate_reserved_never_dispatches',lambda:review_write(intent(),WriteSource(protected(status='RESERVED')),now_epoch=NOW),'REVIEW_ONLY')
    evaluate('unknown_outcome_holds',lambda:review_write(intent(),WriteSource(protected(status='UNKNOWN_OUTCOME')),now_epoch=NOW),'REVIEW_ONLY')
    evaluate('write_wrong_args_denied',lambda:review_write(intent(args_sha256='f'*64),WriteSource(),now_epoch=NOW),'DENY')
    evaluate('write_revoked_approval_denied',lambda:review_write(intent(),WriteSource(protected(human_approval_current=False)),now_epoch=NOW),'DENY')
    evaluate('write_cedar_outage_denied',lambda:review_write(intent(),WriteSource(protected(cedar_enforce=False)),now_epoch=NOW),'DENY')
    evaluate('write_readonly_target_denied',lambda:review_write(intent(),WriteSource(protected(readonly_target=True)),now_epoch=NOW),'DENY')
    evaluate('write_reconciled_only_paperwork',lambda:reconcile_unknown(protected(status='UNKNOWN_OUTCOME'),remote(),now_epoch=NOW),'REVIEW_ONLY')
    evaluate('write_commit_without_marker_manual',lambda:reconcile_unknown(protected(status='UNKNOWN_OUTCOME'),remote(verified_commit_marker=None),now_epoch=NOW),'REVIEW_ONLY')
    evaluate('write_unverified_commit_denied',lambda:reconcile_unknown(protected(status='UNKNOWN_OUTCOME'),remote(permission_verified=False),now_epoch=NOW),'REVIEW_ONLY')
    evaluate('workflow_stale_role_denied',lambda:review_sync(DispatchIntent(operation_ref='op_123',tool_args_sha256=DIG),_guard_mutate(role_current=False),now_epoch=101),'DENY')
    evaluate('workflow_log_only_denied',lambda:review_sync(DispatchIntent(operation_ref='op_123',tool_args_sha256=DIG),_guard_mutate(policy_mode='LOG_ONLY'),now_epoch=101),'DENY')
    evaluate('workflow_broker_failure_denied',lambda:review_sync(DispatchIntent(operation_ref='op_123',tool_args_sha256=DIG),_guard_down('credential_broker'),now_epoch=101),'DENY')
    evaluate('workflow_current_auth_never_dispatches',lambda:review_sync(DispatchIntent(operation_ref='op_123',tool_args_sha256=DIG),GuardSource(),now_epoch=101),'REVIEW_ONLY')
    # Extra scenarios are checked directly against the existing module's published offline contracts.
    for name,call in (
      ('callback_contract',lambda:__import__('workflows.approval_callback',fromlist=['reviewer_decision_handler']).reviewer_decision_handler({'decision':'APPROVE','taskToken':'untrusted'},None)),
      ('write_handler_fail_closed',lambda:__import__('workflows.github_idempotency',fromlist=['lambda_handler']).lambda_handler({'role':'Admin'},None)),
      ('checkpoint_handler_fail_closed',lambda:__import__('workflows.durable_checkpoint',fromlist=['lambda_handler']).lambda_handler({'permission':True},None)),
      ('authorization_handler_fail_closed',lambda:__import__('workflows.lambda_tasks',fromlist=['lambda_handler']).lambda_handler({'is_admin':True},None))
    ):
        try: val=call();success=val.get('decision')=='DENIED'
        except Exception: success=False
        results.append({'case':name,'passed':bool(success),'kind':'OFFLINE_SIMULATED'})
    return {'story':'CAMCP-73','mode':'OFFLINE_SIMULATED','total':len(results),
      'passed':sum(x['passed'] for x in results),'scenarios':results,
      'actual_aws_calls':False,'actual_github_calls':False,'actual_step_functions_calls':False,
      'live_acceptance_complete':False}

def _guard_mutate(**changes):
    from tests.test_camcp64_execution_guard import Source
    s=Source();s.auth=s.auth.model_copy(update=changes);return s

def _guard_down(service):
    from tests.test_camcp64_execution_guard import Source
    s=Source();s.down.add(service);return s
