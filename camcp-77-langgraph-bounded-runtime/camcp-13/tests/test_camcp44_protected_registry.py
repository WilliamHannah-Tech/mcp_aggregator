"""CAMCP-44 registry protection tests, no AWS credentials or network required."""
import copy
import unittest
from src.mcp_trust.protected_registry import (ProtectedRegistryReader,ProtectedRegistryWriter,
                                                RegistryAuthority,iam_permissions)
from src.mcp_trust.registry import GrantMode,TargetRecord,TrustState,TrustDenied
from src.mcp_trust.contract_v1 import build_contract

ARN='arn:aws:bedrock-agentcore:us-east-1:123456789012:token-vault/default/oauth2credentialprovider/github-demo'
TABLE='arn:aws:dynamodb:us-east-1:123456789012:table/camcp-dev-trust'
BASE=dict(tenant_id='tenant_123',target_id='github_mcp',endpoint='https://mcp.example.com/mcp',
          grant=GrantMode.DELEGATED_OAUTH,state=TrustState.ACTIVE,revision=1,issuer_authority='security-team',
          credential_provider_arn=ARN,scopes=('repo:read',),approved_subjects=('subject_123',),
          approved_at_epoch=1000,expires_at_epoch=9000)
def record(**kw): return TargetRecord(**(BASE|kw))
ADMIN=RegistryAuthority('admin_1234',frozenset({'security-team'}),'SEC-1044',True)
class FakeDynamo:
    def __init__(self):self.items={};self.calls=[];self.fail=False
    def transact_write_items(self,**kw):
        from boto3.dynamodb.types import TypeDeserializer
        dec=TypeDeserializer()
        if self.fail:raise RuntimeError('Dynamo unavailable')
        staged=copy.deepcopy(self.items)
        for it in kw['TransactItems']:
            op=it['Put'];item={k:dec.deserialize(v) for k,v in op['Item'].items()}
            key=(item['pk'],item['sk']);prior=staged.get(key)
            condition=op['ConditionExpression']
            if 'attribute_not_exists' in condition and prior is not None:raise RuntimeError('Conditional conflict')
            if '#rev' in condition and (prior is None or prior.get('registry_version')!=int(op['ExpressionAttributeValues'][':expected']['N'])):
                raise RuntimeError('Revision mismatch')
            staged[key]=item
        self.items=staged;self.calls.append(kw)
    def get_item(self,**kw):
        if self.fail:raise RuntimeError('Dynamo unavailable')
        key=(kw['Key']['pk'],kw['Key']['sk']);return {'Item':copy.deepcopy(self.items[key])} if key in self.items else {}

class Tests(unittest.TestCase):
    def setUp(self):
        self.db=FakeDynamo();self.writer=ProtectedRegistryWriter(self.db,table_name='camcp-dev-trust',
                          approved_authorities=frozenset({'security-team'}),clock=lambda:2000)
        self.reader=ProtectedRegistryReader(self.db,approved_authorities=frozenset({'security-team'}),
                          approved_hosts=frozenset({'mcp.example.com'}),clock=lambda:2000)
    def test_create_and_read(self):
        self.writer.create(record(),authority=ADMIN)
        x=self.reader.fetch(tenant_id='tenant_123',target_id='github_mcp')
        self.assertEqual(x.registry_version,1)
        self.assertEqual(len(self.db.items),2)
    def test_exact_key_consistent_read(self):
        self.writer.create(record(),authority=ADMIN)
        self.reader.fetch(tenant_id='tenant_123',target_id='github_mcp')
        self.assertIs(True,self.db.get_item(Key={'pk':'TENANT#tenant_123','sk':'SERVER#github_mcp'},ConsistentRead=True)['Item']['registry_version']==1)
    def test_missing(self):
        with self.assertRaises(TrustDenied):self.reader.fetch(tenant_id='tenant_123',target_id='github_mcp')
    def test_cross_tenant(self):
        self.writer.create(record(),authority=ADMIN)
        with self.assertRaises(TrustDenied):self.reader.fetch(tenant_id='tenant_999',target_id='github_mcp')
    def test_minimum_revision(self):
        self.writer.create(record(),authority=ADMIN)
        with self.assertRaises(TrustDenied):self.reader.fetch(tenant_id='tenant_123',target_id='github_mcp',minimum_revision=2)
    def test_disabled(self):
        c=self.writer.create(record(),authority=ADMIN)
        self.writer.emergency_disable(current=c,authority=ADMIN)
        with self.assertRaises(TrustDenied):self.reader.fetch(tenant_id='tenant_123',target_id='github_mcp')
    def test_disable_is_atomic_audit(self):
        c=self.writer.create(record(),authority=ADMIN)
        d=self.writer.emergency_disable(current=c,authority=ADMIN)
        self.assertEqual(d.registry_version,2)
        self.assertEqual(d.record.state,TrustState.DISABLED)
        self.assertEqual(len(self.db.items),3)
        self.assertEqual(len([v for v in self.db.items.values() if v.get('operation')=='EMERGENCY_DISABLE']),1)
    def test_update_revision(self):
        self.writer.create(record(),authority=ADMIN)
        c=self.writer.update(record(revision=2,scopes=('repo:read','user:read')),expected_revision=1,authority=ADMIN)
        self.assertEqual(c.registry_version,2)
        self.assertEqual(self.reader.fetch(tenant_id='tenant_123',target_id='github_mcp').record.scopes,('repo:read','user:read'))
    def test_conflicting_update(self):
        self.writer.create(record(),authority=ADMIN)
        with self.assertRaises(TrustDenied):self.writer.update(record(revision=2),expected_revision=2,authority=ADMIN)
    def test_cas_stale(self):
        self.writer.create(record(),authority=ADMIN)
        with self.assertRaises(TrustDenied):self.writer.update(record(revision=2),expected_revision=0,authority=ADMIN)
    def test_duplicate_create(self):
        self.writer.create(record(),authority=ADMIN)
        with self.assertRaises(TrustDenied):self.writer.create(record(),authority=ADMIN)
        self.assertEqual(len(self.db.items),2)
    def test_outage(self):
        self.db.fail=True
        with self.assertRaises(TrustDenied):self.writer.create(record(),authority=ADMIN)
        with self.assertRaises(TrustDenied):self.reader.fetch(tenant_id='tenant_123',target_id='github_mcp')
    def test_transaction_audit_collision_rolls_back(self):
        self.writer.create(record(),authority=ADMIN)
        old=copy.deepcopy(self.db.items)
        self.db.items[('TENANT#tenant_123','AUDIT#000000000002#'+('f'*24))]={'pk':'TENANT#tenant_123','sk':'AUDIT#000000000002#'+('f'*24)}
        # fake server supports atomic collision rejection: deliberately precreate exact audit key for revision 2
        from src.mcp_trust.protected_registry import _audit_item
        c=build_contract(record(revision=2),approval_ticket=ADMIN.change_ticket,approval_actor_ref=ADMIN.actor_ref)
        audit=_audit_item(c,operation='UPDATE',issued_at=2000)
        self.db.items[(audit['pk'],audit['sk'])]=audit
        with self.assertRaises(TrustDenied):self.writer.update(record(revision=2),expected_revision=1,authority=ADMIN)
        self.assertEqual(self.db.items[('TENANT#tenant_123','SERVER#github_mcp')]['registry_version'],1)
    def test_no_admin_approval(self):
        a=RegistryAuthority('admin_1234',frozenset({'security-team'}),'SEC-1044',False)
        with self.assertRaises(TrustDenied):self.writer.create(record(),authority=a)
    def test_wrong_authority(self):
        a=RegistryAuthority('admin_1234',frozenset({'different'}),'SEC-1044',True)
        with self.assertRaises(TrustDenied):self.writer.create(record(),authority=a)
    def test_wrong_issuer(self):
        with self.assertRaises(TrustDenied):self.writer.create(record(issuer_authority='other-team'),authority=ADMIN)
    def test_bad_revision(self):
        with self.assertRaises(TrustDenied):self.writer.create(record(revision=2),authority=ADMIN)
    def test_future_approval(self):
        with self.assertRaises(TrustDenied):self.writer.create(record(approved_at_epoch=4000),authority=ADMIN)
    def test_expired(self):
        with self.assertRaises(TrustDenied):self.writer.create(record(expires_at_epoch=1800),authority=ADMIN)
    def test_cannot_create_disabled(self):
        with self.assertRaises(TrustDenied):self.writer.create(record(state=TrustState.DISABLED),authority=ADMIN)
    def test_cannot_update_disabled(self):
        self.writer.create(record(),authority=ADMIN)
        with self.assertRaises(TrustDenied):self.writer.update(record(revision=2,state=TrustState.DISABLED),expected_revision=1,authority=ADMIN)
    def test_no_delete(self):self.assertFalse(hasattr(self.writer,'delete'))
    def test_iam_reader_only(self):
        x=iam_permissions(table_arn=TABLE,tenant_id='tenant_123')
        self.assertEqual(x['runtime_reader']['Action'],['dynamodb:GetItem'])
        self.assertNotIn('dynamodb:PutItem',x['runtime_reader']['Action'])
    def test_iam_write_separate(self):
        x=iam_permissions(table_arn=TABLE,tenant_id='tenant_123')
        self.assertIn('dynamodb:PutItem',x['registry_admin_writer']['Action'])
        self.assertEqual(x['registry_admin_writer']['Condition']['ForAnyValue:StringEquals']['dynamodb:EnclosingOperation'],['TransactWriteItems'])
        self.assertEqual(x['registry_admin_writer']['Condition']['ForAllValues:StringLike']['dynamodb:LeadingKeys'],['TENANT#tenant_123'])
    def test_iam_wrong_table(self):
        with self.assertRaises(ValueError):iam_permissions(table_arn=TABLE.replace('trust','config'),tenant_id='tenant_123')
    def test_iam_bad_tenant(self):
        with self.assertRaises(ValueError):iam_permissions(table_arn=TABLE,tenant_id='bad#tenant')
    def test_no_credentials_in_written_record(self):
        self.writer.create(record(),authority=ADMIN)
        for item in self.db.items.values():
            self.assertNotIn('access_token',item)
            self.assertNotIn('refresh_token',item)
            self.assertNotIn('client_secret',item)
    def test_approval_ticket_in_audit(self):
        self.writer.create(record(),authority=ADMIN)
        audit=[v for v in self.db.items.values() if 'operation' in v][0]
        self.assertEqual(audit['approval_ticket'],'SEC-1044')
    def test_audit_digest_determinism(self):
        from src.mcp_trust.protected_registry import _audit_item
        c=build_contract(record(),approval_ticket='SEC-1044',approval_actor_ref='admin_1234')
        self.assertEqual(_audit_item(c,operation='CREATE',issued_at=2000)['event_digest'],
                         _audit_item(c,operation='CREATE',issued_at=2001)['event_digest'])
    def test_reader_validates_tampering(self):
        self.writer.create(record(),authority=ADMIN)
        key=('TENANT#tenant_123','SERVER#github_mcp')
        self.db.items[key]['record']['endpoint']='https://evil.example.com/mcp'
        with self.assertRaises(TrustDenied):self.reader.fetch(tenant_id='tenant_123',target_id='github_mcp')

if __name__=='__main__':unittest.main()
