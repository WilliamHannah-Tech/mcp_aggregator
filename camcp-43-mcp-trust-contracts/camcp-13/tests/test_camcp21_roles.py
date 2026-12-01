import unittest
import uuid
from unittest.mock import patch, MagicMock
from scripts.manage_entra_roles import ROLE_DEFINITIONS, desired_roles, reconcile_roles, report, run, role_id, validate_principal_id

AID='81c85dc1-0a3c-46a8-8fdb-e9e0f630344b'
TID='b6f92ead-ec65-44c9-a680-c2ec66140061'

class RoleTests(unittest.TestCase):
    def test_exact_roles(self):
        a=desired_roles(AID)
        self.assertEqual({x['value'] for x in a},set(ROLE_DEFINITIONS))
        self.assertTrue(all(x['allowedMemberTypes']==['User'] for x in a))
    def test_id_deterministic(self):
        self.assertEqual(role_id(AID,'MCP_Reader'),role_id(AID,'MCP_Reader'))
        self.assertNotEqual(role_id(AID,'MCP_Reader'),role_id(AID,'MCP_Admin'))
    def test_preserve_external_role(self):
        old=[dict(id=str(uuid.uuid4()),value='Another_App_Role')]
        self.assertEqual(len(reconcile_roles(old,desired_roles(AID))),4)
    def test_idempotent(self):
        roles=desired_roles(AID)
        self.assertEqual(reconcile_roles(roles,roles),roles)
    def test_conflict(self):
        roles=desired_roles(AID)
        roles[0]['id']=str(uuid.uuid4())
        with self.assertRaises(ValueError): reconcile_roles(roles,desired_roles(AID))
    def test_invalid_principal(self):
        with self.assertRaises(ValueError): validate_principal_id('not-a-guid')
    def test_report_fail_closed(self):
        a={'appId':AID,'appRoles':desired_roles(AID)}
        s={'id':str(uuid.uuid4()),'appRoles':desired_roles(AID),'appRoleAssignmentRequired':False}
        self.assertFalse(report(a,s,[])['verified'])
    def test_report_no_default_assignment(self):
        a={'appId':AID,'appRoles':desired_roles(AID)}
        s={'id':str(uuid.uuid4()),'appRoles':desired_roles(AID),'appRoleAssignmentRequired':True}
        self.assertFalse(report(a,s,[{'appRoleId':str(uuid.UUID(int=0))}])['verified'])
    def test_plan_offline(self):
        self.assertEqual(run(['--tenant',TID,'--app-id',AID]),0)
    def test_apply_requires_confirm(self):
        with self.assertRaises(SystemExit): run(['--tenant',TID,'--app-id',AID,'--mode','apply-roles'])
    def test_assign_requires_identity(self):
        with self.assertRaises(SystemExit): run(['--tenant',TID,'--app-id',AID,'--mode','assign','--confirm','CAMCP-21-APPROVE'])

if __name__=='__main__': unittest.main()
