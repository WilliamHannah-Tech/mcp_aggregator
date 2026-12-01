"""Offline CAMCP-32 demo-policy acceptance harness (no AWS calls).

Evidence contains scenario labels and booleans, never JWTs or identities.
"""
import argparse
import json
from pathlib import Path
from unittest.mock import Mock
from src.gateway.identity_interceptor import inspect_request
from src.identity.entitlement_freshness import FreshnessGate
from src.identity.verified_principal import VerifiedPrincipal

T='11111111-1111-4111-8111-111111111111'
U='22222222-2222-4222-8222-222222222222'
C='33333333-3333-4333-8333-333333333333'

def execute():
    p=VerifiedPrincipal(T,U,C,'synthetic',frozenset({'MCP_Reader'}),
          frozenset({'MCP.Access'}),'synthetic','synthetic',9999999999)
    verifier=Mock(); verifier.authenticate.return_value=p
    role=Mock(return_value=frozenset({'MCP_Reader'}))
    deny=Mock(return_value=False)
    gate=FreshnessGate(assignment_reader=role, revocation_reader=deny,ttl_seconds=0)
    cases=[]
    for label,name,args,expected,revoked,roles in [
        ('reader_whoami','CAMCPDemo___whoami',{},'ALLOW',False,{'MCP_Reader'}),
        ('reader_status','CAMCPDemo___gateway_status',{},'ALLOW',False,{'MCP_Reader'}),
        ('unknown_tool','other___whoami',{},'DENY',False,{'MCP_Reader'}),
        ('write_tool','CAMCPDemo___delete',{},'DENY',False,{'MCP_Reader'}),
        ('arguments_not_empty','CAMCPDemo___whoami',{'x':1},'DENY',False,{'MCP_Reader'}),
        ('stale_assignment','CAMCPDemo___whoami',{},'DENY',False,set()),
        ('emergency_revoked','CAMCPDemo___whoami',{},'DENY',True,{'MCP_Reader'}),
    ]:
        role.return_value=frozenset(roles);deny.return_value=revoked
        event={'interceptorInputVersion':'1.0','mcp':{'gatewayRequest':{
          'path':'/mcp','httpMethod':'POST','headers':{'Authorization':'Bearer synthetic'},
          'body':{'jsonrpc':'2.0','id':1,'method':'tools/call',
                  'params':{'name':name,'arguments':args}}}}}
        out=inspect_request(event,verifier,gate,tool_policy_enabled=True)
        observed='DENY' if 'transformedGatewayResponse' in out['mcp'] else 'ALLOW'
        cases.append({'scenario':label,'expected':expected,'observed':observed,
                      'passed':observed==expected})
    return {'stage':'CAMCP-32','mode':'OFFLINE_SIMULATED',
            'cloud_deployed':False,'live_gateway_tested':False,
            'passed':all(x['passed'] for x in cases),'cases':cases}

def main():
    parser=argparse.ArgumentParser(description='Offline CAMCP-32 policy acceptance')
    parser.add_argument('--out',type=Path,default=Path('evidence/camcp32-offline.json'))
    args=parser.parse_args()
    result=execute()
    args.out.parent.mkdir(parents=True,exist_ok=True)
    args.out.write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps({'stage':result['stage'],'mode':result['mode'],
                      'scenarios':len(result['cases']),'passed':result['passed']}))
    if not result['passed']:
        raise SystemExit(1)

if __name__=='__main__':main()
