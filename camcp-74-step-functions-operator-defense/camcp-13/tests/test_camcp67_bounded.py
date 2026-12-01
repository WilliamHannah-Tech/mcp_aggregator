"""CAMCP-67 offline execution trust and ASL inventory negative tests."""
import copy
import unittest
from pydantic import ValidationError
from scripts.camcp8_workflow_demo import demo
from src.workflows.standard_execution import WorkflowDenied
from src.workflows.bounded_standard import *

class CAMCP67(unittest.TestCase):
    def setUp(self):
        b=demo()
        self.cfg=BoundedConfig(base=b,
            reserve_lambda_arn=f'arn:aws:lambda:{b.region}:{b.account_id}:function:CAMCPReserve')
        self.intent=TrustedOperation(operation_ref='Operation_123',tool_args_sha256='a'*64,
                                     checkpoint_ref='Checkpoint_123')
    def build(self):return build_bounded_standard(self.cfg)
    def test_state_count(self):self.assertEqual(len(self.build()['States']),13)
    def test_exact_states(self):self.assertEqual(set(self.build()['States']), EXPECTED_STATES)
    def test_static_checks_pass(self):self.assertEqual(inspect_bounded_standard(self.build()),())
    def test_review(self):self.assertEqual(review_bounded_standard(self.cfg,self.intent).mode,'LOCAL_STRUCTURAL_REVIEW_ONLY')
    def test_no_aws(self):self.assertFalse(review_bounded_standard(self.cfg,self.intent).aws_validate_state_machine_called)
    def test_no_github(self):self.assertFalse(review_bounded_standard(self.cfg,self.intent).github_dispatch_present)
    def test_no_checkpoint(self):self.assertFalse(review_bounded_standard(self.cfg,self.intent).checkpoint_written)
    def test_no_approval_token(self):self.assertFalse(review_bounded_standard(self.cfg,self.intent).callback_token_issued)
    def test_no_production(self):self.assertFalse(review_bounded_standard(self.cfg,self.intent).production_approved)
    def test_request_only_refs(self):self.assertEqual(set(TrustedOperation.model_fields),{'operation_ref','tool_args_sha256','checkpoint_ref'})
    def test_no_identity_from_caller(self):
        with self.assertRaises(ValidationError):TrustedOperation(**self.intent.model_dump(),role='Admin')
    def test_forged_intent(self):
        with self.assertRaises(WorkflowDenied):review_bounded_standard(self.cfg,self.intent.model_copy(update={'approved':True}))
    def test_forged_config(self):
        with self.assertRaises(WorkflowDenied):build_bounded_standard(self.cfg.model_copy(update={'bypass':True}))
    def test_forged_nested_config(self):
        with self.assertRaises(WorkflowDenied):build_bounded_standard(self.cfg.model_copy(update={'base':self.cfg.base.model_copy(update={'admin':True})}))
    def test_wrong_reserve_account(self):
        with self.assertRaises(ValidationError):BoundedConfig(base=self.cfg.base,reserve_lambda_arn='arn:aws:lambda:us-east-1:999999999999:function:CAMCPReserve')
    def test_wrong_reserve_region(self):
        with self.assertRaises(ValidationError):BoundedConfig(base=self.cfg.base,reserve_lambda_arn='arn:aws:lambda:eu-west-1:123456789012:function:CAMCPReserve')
    def test_duplicate_reserve(self):
        with self.assertRaises(ValidationError):BoundedConfig(base=self.cfg.base,reserve_lambda_arn=self.cfg.base.validate_lambda_arn)
    def test_timeout_too_short(self):
        with self.assertRaises(ValidationError):BoundedConfig(base=self.cfg.base,reserve_lambda_arn=self.cfg.reserve_lambda_arn,max_workflow_seconds=3600)
    def test_callback_heartbeat_too_long(self):
        with self.assertRaises(ValidationError):BoundedConfig(base=self.cfg.base,reserve_lambda_arn=self.cfg.reserve_lambda_arn,heartbeat_seconds=86400)
    def test_invalid_checkpoint_ref(self):
        with self.assertRaises(ValidationError):TrustedOperation(operation_ref='Operation_123',tool_args_sha256='a'*64,checkpoint_ref='s3://secret')
    def test_invalid_digest(self):
        with self.assertRaises(ValidationError):TrustedOperation(operation_ref='Operation_123',tool_args_sha256='bad',checkpoint_ref='Checkpoint_123')
    def test_approval_flag_from_validator(self):
        d=self.build();self.assertTrue(all(x['Variable']=='$.validation.approval_required' for x in d['States']['NeedsApproval']['Choices']))
    def test_caller_override_approval_flag_blocked(self):
        d=self.build();d['States']['NeedsApproval']['Choices'][0]['Variable']='$.approval_required';self.assertTrue(inspect_bounded_standard(d))
    def test_callback_next(self):self.assertEqual(self.build()['States']['WaitForApproval']['Next'],'VerifyApproval')
    def test_reauth_after_approval(self):self.assertEqual(self.build()['States']['VerifyApproval']['Choices'][0]['Next'],'Reauthorize')
    def test_reservation_after_reauth(self):self.assertEqual(self.build()['States']['VerifyCurrentPermit']['Choices'][0]['Next'],'ReserveOperation')
    def test_no_reservation_retries(self):self.assertNotIn('Retry',self.build()['States']['ReserveOperation'])
    def test_no_checkpoint_retries(self):self.assertNotIn('Retry',self.build()['States']['Checkpoint'])
    def test_bounded_read_retries(self):self.assertLessEqual(self.build()['States']['Reauthorize']['Retry'][0]['MaxAttempts'],3)
    def test_catch_failed_closed(self):
        for name in ('ValidateRequest','Reauthorize','ReserveOperation','Checkpoint'):
            with self.subTest(name=name):self.assertEqual(self.build()['States'][name]['Catch'][0]['Next'],'Denied')
    def test_bad_start(self):
        d=self.build();d['StartAt']='Succeeded';self.assertTrue(inspect_bounded_standard(d))
    def test_bypass_approval(self):
        d=self.build();d['States']['VerifyApproval']['Choices'][0]['Next']='Succeeded';self.assertTrue(inspect_bounded_standard(d))
    def test_missing_default_denial(self):
        d=self.build();d['States']['VerifyReservation']['Default']='Succeeded';self.assertTrue(inspect_bounded_standard(d))
    def test_callback_token_modified(self):
        d=self.build();d['States']['WaitForApproval']['Parameters']['Payload']['TaskToken.$']='$.task_token';self.assertTrue(inspect_bounded_standard(d))
    def test_callback_unbounded(self):
        d=self.build();d['States']['WaitForApproval']['TimeoutSeconds']=999999;self.assertTrue(inspect_bounded_standard(d))
    def test_side_effect_retry_injected(self):
        d=self.build();d['States']['ReserveOperation']['Retry']=[{'MaxAttempts':99}];self.assertTrue(inspect_bounded_standard(d))
    def test_github_dispatch_injected(self):
        d=self.build();d['States']['GitHubDispatch']={'Type':'Succeed'};self.assertTrue(inspect_bounded_standard(d))
    def test_secret_payload_injected(self):
        d=self.build();d['States']['Checkpoint']['Parameters']['Payload']['access_token']='secret';self.assertTrue(inspect_bounded_standard(d))
    def test_non_fail_denial(self):
        d=self.build();d['States']['Denied']['Type']='Succeed';self.assertTrue(inspect_bounded_standard(d))
    def test_non_succeed_terminal(self):
        d=self.build();d['States']['Succeeded']['Type']='Fail';self.assertTrue(inspect_bounded_standard(d))
    def test_missing_states(self):self.assertTrue(inspect_bounded_standard({'StartAt':'ValidateRequest'}))
    def test_invalid_workflow(self):self.assertTrue(inspect_bounded_standard(None))
    def test_no_external_side_effects(self):self.assertNotIn('github',str(self.build()['States']).lower())

if __name__=='__main__':unittest.main()
