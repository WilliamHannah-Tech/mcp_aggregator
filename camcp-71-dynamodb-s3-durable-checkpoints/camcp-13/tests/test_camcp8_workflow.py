import unittest
from pydantic import ValidationError
from src.workflows.standard_execution import *
from scripts.camcp8_workflow_demo import demo

class TestCAMCP8(unittest.TestCase):
    def setUp(self):self.c=demo();self.i=WorkflowIntent(operation_ref='Operation_123',tool_args_sha256='b'*64)
    def test_build(self):self.assertEqual(build_workflow(self.c)['StartAt'],'ValidateRequest')
    def test_all_states(self):self.assertEqual(len(build_workflow(self.c)['States']),8)
    def test_review(self):self.assertEqual(review_workflow(self.c,self.i).mode,'OFFLINE_REVIEW_ONLY')
    def test_no_execution(self):self.assertFalse(review_workflow(self.c,self.i).github_write_executed)
    def test_no_token_issued(self):self.assertFalse(review_workflow(self.c,self.i).callback_token_issued)
    def test_no_real_schema(self):self.assertFalse(review_workflow(self.c,self.i).real_aws_schema_validated)
    def test_no_production(self):self.assertFalse(review_workflow(self.c,self.i).production_ready)
    def test_no_checkpoint(self):self.assertFalse(review_workflow(self.c,self.i).checkpoint_persisted)
    def test_empty_checks(self):self.assertEqual(workflow_checks(build_workflow(self.c)),())
    def test_callback(self):self.assertIn('waitForTaskToken',build_workflow(self.c)['States']['WaitForApproval']['Resource'])
    def test_reauthorize_after_callback(self):self.assertEqual(build_workflow(self.c)['States']['WaitForApproval']['Next'],'Reauthorize')
    def test_default_deny(self):self.assertEqual(build_workflow(self.c)['States']['VerifyCurrentPermit']['Default'],'Denied')
    def test_no_dispatch_state(self):self.assertNotIn('Dispatch',build_workflow(self.c)['States'])
    def test_bounded_callback(self):self.assertLessEqual(build_workflow(self.c)['States']['WaitForApproval']['TimeoutSeconds'],604800)
    def test_bounded_retry(self):self.assertEqual(build_workflow(self.c)['States']['Reauthorize']['Retry'][0]['MaxAttempts'],2)
    def test_no_sensitive_input_fields(self):self.assertEqual(set(WorkflowIntent.model_fields),{'operation_ref','tool_args_sha256'})
    def test_invalid_intent(self):
        with self.assertRaises(ValidationError):WorkflowIntent(operation_ref='../escape',tool_args_sha256='b'*64)
    def test_short_digest(self):
        with self.assertRaises(ValidationError):WorkflowIntent(operation_ref='Operation_123',tool_args_sha256='bad')
    def test_role_forgery(self):
        with self.assertRaises(ValidationError):WorkflowIntent(operation_ref='Operation_123',tool_args_sha256='b'*64,role='Admin')
    def test_model_copy_forgery(self):
        with self.assertRaises(WorkflowDenied):review_workflow(self.c,self.i.model_copy(update={'role':'Admin'}))
    def test_config_forgery(self):
        with self.assertRaises(WorkflowDenied):build_workflow(self.c.model_copy(update={'approval_exempt':True}))
    def test_wrong_account(self):
        with self.assertRaises(ValidationError):WorkflowConfig.model_validate(self.c.model_dump()|{'validate_lambda_arn':'arn:aws:lambda:us-east-1:999999999999:function:CAMCPValidate'})
    def test_wrong_region(self):
        with self.assertRaises(ValidationError):WorkflowConfig.model_validate(self.c.model_dump()|{'region':'eu-west-1'})
    def test_wrong_queue_region(self):
        with self.assertRaises(ValidationError):WorkflowConfig.model_validate(self.c.model_dump()|{'queue_url':'https://sqs.eu-west-1.amazonaws.com/123456789012/CAMCPApprovalQueue'})
    def test_duplicate_functions(self):
        with self.assertRaises(ValidationError):WorkflowConfig.model_validate(self.c.model_dump()|{'approval_lambda_arn':self.c.validate_lambda_arn})
    def test_timeout_over_limit(self):
        with self.assertRaises(ValidationError):WorkflowConfig.model_validate(self.c.model_dump()|{'approval_timeout_seconds':604801})
    def test_invalid_start(self):self.assertTrue(workflow_checks({'StartAt':'Malicious','States':{}}))
    def test_missing_callback(self):
        d=build_workflow(self.c);d['States']['WaitForApproval']['Resource']='arn:aws:states:::lambda:invoke';self.assertTrue(workflow_checks(d))
    def test_missing_default_deny(self):
        d=build_workflow(self.c);d['States']['VerifyCurrentPermit']['Default']='Succeeded';self.assertTrue(workflow_checks(d))
    def test_unexpected_state(self):
        d=build_workflow(self.c);d['States']['Bypass']={'Type':'Succeed'};self.assertTrue(workflow_checks(d))
    def test_never_contains_secrets(self):
        d=build_workflow(self.c);self.assertNotIn('access_token',str(d));self.assertNotIn('client_secret',str(d))
