"""CAMCP-68 offline tests. No AWS calls."""
import unittest
from pydantic import ValidationError
from src.workflows.lambda_tasks import (
    TaskEvent, TrustedAuthorization, TaskAssessment, ContractDenied,
    assess_task, lambda_handler,
)
NOW = 1900000000


def event(**changes):
    data = dict(OperationRef='Operation_123', ToolArgsSha256='a'*64,
                CheckpointRef='Checkpoint_123', PolicyRevision=4,
                CatalogSha256='b'*64, WorkflowRevision=2)
    data.update(changes)
    return TaskEvent(**data)


def auth(**changes):
    data = dict(operation_ref='Operation_123', checkpoint_ref='Checkpoint_123',
                tool_args_sha256='a'*64, tenant_id='Tenant_123', subject_id='Subject_123',
                aws_account_id='123456789012',
                gateway_arn='arn:aws:bedrock-agentcore:us-east-1:123456789012:gateway/CAMCPDEV',
                target_tool='GitHubRemote___get_file_contents',
                repository='BalericaAI/SEIR-Foundations', path='module3/README.md',
                git_ref='refs/heads/main', policy_revision=4, catalog_sha256='b'*64,
                workflow_revision=2, observed_at_epoch=NOW, expires_at_epoch=NOW+10,
                identity_verified=True, current_role_permitted=True, cedar_enforce=True,
                cedar_current_permit=True, repository_grant_active=True,
                github_consent_current=True, broker_user_bound=True,
                independent_approval_current=True, approval_required=False,
                write_tool=False, emergency_revoked=False,
                authorization_services_healthy=True, external_write_capable=False)
    data.update(changes)
    return TrustedAuthorization(**data)

class Source:
    def __init__(self, snapshot=None):
        self.snapshot = auth() if snapshot is None else snapshot
        self.calls = 0
    def current(self, operation_ref):
        self.calls += 1
        return self.snapshot

class Outage:
    def current(self, _):
        raise RuntimeError('SECRET TOKEN: unauthorized trace')

class Tests(unittest.TestCase):
    def review(self, **changes):
        return assess_task(event(), Source(auth(**changes)), stage='reauthorize', now_epoch=NOW)
    def deny(self, **changes):
        with self.assertRaisesRegex(ContractDenied, '^Access denied$'):
            self.review(**changes)
    def test_contract_positive_not_execution_permit(self):
        for stage in ('validate','reauthorize','reserve','checkpoint'):
            with self.subTest(stage=stage):
                x=assess_task(event(),Source(),stage=stage,now_epoch=NOW)
                self.assertTrue(x.contract_matched)
                self.assertEqual(x.decision,'DENIED')
                self.assertFalse(x.invocation_permitted or x.github_dispatched or x.checkpoint_written)
    def test_same_fingerprint_repeat(self):
        self.assertEqual(self.review().input_fingerprint,self.review().input_fingerprint)
    def test_stage_fingerprint_separation(self):
        a=assess_task(event(),Source(),stage='validate',now_epoch=NOW)
        b=assess_task(event(),Source(),stage='reauthorize',now_epoch=NOW)
        self.assertNotEqual(a.input_fingerprint,b.input_fingerprint)
    def test_live_requirements_explicit(self):
        self.assertIn('live_cedar_enforce',self.review().required_live_security_checks)
    def test_handler_never_permits(self):
        for value in ({'TaskToken':'secret','access_token':'xyz'}, {'decision':'CURRENTLY_PERMITTED'},None, {}):
            self.assertEqual(lambda_handler(value),{'decision':'DENIED','mode':'OFFLINE_CONTRACT_REVIEW_ONLY'})
    def test_no_extra_caller_field(self):
        with self.assertRaises(ValidationError):event(role='Admin')
    def test_no_caller_approval(self):
        with self.assertRaises(ValidationError):event(approval_required=False)
    def test_no_caller_token(self):
        with self.assertRaises(ValidationError):event(TaskToken='secret')
    def test_bad_event_sha(self):
        with self.assertRaises(ValidationError):event(ToolArgsSha256='NOT_A_HASH')
    def test_bad_operation(self):
        with self.assertRaises(ValidationError):event(OperationRef='../etc')
    def test_bad_checkpoint(self):
        with self.assertRaises(ValidationError):event(CheckpointRef='s3://private')
    def test_forged_event_model_copy(self):
        with self.assertRaises(ContractDenied):assess_task(event().model_copy(update={'role':'Admin'}),Source(),stage='validate',now_epoch=NOW)
    def test_forged_snapshot_model_copy(self):
        with self.assertRaises(ContractDenied):assess_task(event(),Source(auth().model_copy(update={'secret':'abc'})),stage='validate',now_epoch=NOW)
    def test_wrong_source_type(self):
        with self.assertRaises(ContractDenied):assess_task(event(),Source({}),stage='validate',now_epoch=NOW)
    def test_no_stage_injection(self):
        with self.assertRaises(ContractDenied):assess_task(event(),Source(),stage='dispatch',now_epoch=NOW)
    def test_bad_now_bool(self):
        with self.assertRaises(ContractDenied):assess_task(event(),Source(),stage='validate',now_epoch=True)
    def test_bad_now_negative(self):
        with self.assertRaises(ContractDenied):assess_task(event(),Source(),stage='validate',now_epoch=-1)
    def test_source_outage_redacted(self):
        with self.assertRaisesRegex(ContractDenied,'^Access denied$'):
            assess_task(event(),Outage(),stage='validate',now_epoch=NOW)
    def test_replay_older_than_five_seconds(self):self.deny(observed_at_epoch=NOW-6)
    def test_future_observation(self):self.deny(observed_at_epoch=NOW+1)
    def test_expired(self):self.deny(observed_at_epoch=NOW-3, expires_at_epoch=NOW-1)
    def test_wrong_policy_revision(self):self.deny(policy_revision=3)
    def test_wrong_catalog(self):self.deny(catalog_sha256='c'*64)
    def test_wrong_workflow_revision(self):self.deny(workflow_revision=3)
    def test_wrong_operation(self):self.deny(operation_ref='Operation_456')
    def test_wrong_checkpoint(self):self.deny(checkpoint_ref='Checkpoint_456')
    def test_wrong_arguments(self):self.deny(tool_args_sha256='c'*64)
    def test_unverified_identity(self):self.deny(identity_verified=False)
    def test_unpermitted_role(self):self.deny(current_role_permitted=False)
    def test_engine_log_only(self):self.deny(cedar_enforce=False)
    def test_cedar_forbid(self):self.deny(cedar_current_permit=False)
    def test_repo_revoked(self):self.deny(repository_grant_active=False)
    def test_consent_revoked(self):self.deny(github_consent_current=False)
    def test_wrong_broker_identity(self):self.deny(broker_user_bound=False)
    def test_emergency_revoked(self):self.deny(emergency_revoked=True)
    def test_services_down(self):self.deny(authorization_services_healthy=False)
    def test_approval_absent_when_required(self):self.deny(approval_required=True,independent_approval_current=False)
    def test_write_tool_denied_even_if_all_checks_positive(self):self.deny(write_tool=True)
    def test_external_write_target_denied(self):self.deny(external_write_capable=True)
    def test_disallowed_tool(self):
        with self.assertRaises(ValidationError):auth(target_tool='GitHubRemote___push_files')
    def test_cross_account_gateway(self):
        with self.assertRaises(ValidationError):auth(gateway_arn='arn:aws:bedrock-agentcore:us-east-1:000000000000:gateway/OTHER')
    def test_path_traversal(self):
        for path in ('../root','.','a//b','/etc/passwd','a\\b','file%2fprivate','file?token=x'):
            with self.subTest(path=path),self.assertRaises(ValidationError):auth(path=path)
    def test_bad_ref(self):
        with self.assertRaises(ValidationError):auth(git_ref='refs/heads/../admin')
    def test_secret_field_rejected(self):
        with self.assertRaises(ValidationError):auth(access_token='secret')
    def test_source_called_once(self):
        src=Source()
        assess_task(event(),src,stage='validate',now_epoch=NOW)
        self.assertEqual(src.calls,1)
    def test_exact_output_fields(self):
        value=self.review().model_dump()
        self.assertNotIn('subject_id',value)
        self.assertNotIn('repository',value)
        self.assertFalse(any('token' in k for k in value))

if __name__ == '__main__':unittest.main()
