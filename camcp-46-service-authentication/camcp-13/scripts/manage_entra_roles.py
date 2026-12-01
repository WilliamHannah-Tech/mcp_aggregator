"""CAMCP-21. Govern Entra API app roles and Enterprise Application assignments.

Default: read-only plan, with no Graph calls. Graph mutations require explicit mode
and exact confirmation flags. Credentials are obtained from az CLI and never logged.
"""
import argparse
import json
import sys
import uuid
from pathlib import Path

from scripts.register_gateway_api import GraphClient, NAME, find_existing, get_graph_token, validate_tenant

ROLE_DEFINITIONS = {
    'MCP_Reader': 'Read approved MCP resources and tools',
    'MCP_Developer': 'Execute approved development MCP operations',
    'MCP_Admin': 'Administer approved central MCP capabilities subject to policy approval',
}


def role_id(app_id, name):
    return str(uuid.uuid5(uuid.UUID(app_id), 'camcp-role:' + name))


def desired_roles(app_id):
    return [dict(id=role_id(app_id, name), allowedMemberTypes=['User'],
                 displayName=name.replace('_', ' '), description=description,
                 isEnabled=True, value=name, origin='Application')
            for name, description in ROLE_DEFINITIONS.items()]


def reconcile_roles(existing, wanted):
    """Preserve unrelated roles and refuse changed/conflicting CAMCP roles."""
    result = list(existing)
    for role in wanted:
        matches = [r for r in result if r.get('id') == role['id'] or r.get('value') == role['value']]
        if len(matches) > 1:
            raise ValueError('Role collision: ' + role['value'])
        if matches:
            old = matches[0]
            for attr in ('id', 'value', 'allowedMemberTypes', 'isEnabled'):
                if old.get(attr) != role[attr]:
                    raise ValueError('Conflicting role definition: ' + role['value'])
        else:
            result.append(role)
    return result


def validate_principal_id(value):
    return str(uuid.UUID(value))


def get_app_and_sp(client, app_id):
    apps = find_existing(client)
    if len(apps) != 1 or apps[0]['appId'] != app_id:
        raise RuntimeError('Exactly one matching Gateway API application must exist with supplied app ID')
    app = client.request('GET', '/applications/' + apps[0]['id'] + '?$select=id,appId,displayName,appRoles')
    sps = client.request('GET', "/servicePrincipals?$filter=appId eq '" + app_id + "'&$select=id,appId,displayName,appRoleAssignmentRequired,appRoles")['value']
    if len(sps) != 1:
        raise RuntimeError('Exactly one Gateway API Enterprise Application (service principal) is required; provision it first')
    return app, sps[0]


def get_assignments(client, sp_id):
    v = client.request('GET', '/servicePrincipals/' + sp_id + '/appRoleAssignedTo?$top=999&$select=id,principalId,principalType,resourceId,appRoleId')
    if v.get('@odata.nextLink'):
        raise RuntimeError('More than one Graph assignment page: refusing incomplete assignment check')
    return v.get('value', [])


def report(app, sp, assignments):
    wanted = desired_roles(app['appId'])
    app_roles = app.get('appRoles') or []
    sp_roles = sp.get('appRoles') or []
    checks = {
        'assignment_required': sp.get('appRoleAssignmentRequired') is True,
        'app_roles_present': all(any(r.get('id') == d['id'] and r.get('isEnabled') and r.get('value') == d['value'] for r in app_roles) for d in wanted),
        'sp_roles_present': all(any(r.get('id') == d['id'] and r.get('isEnabled') and r.get('value') == d['value'] for r in sp_roles) for d in wanted),
        'no_default_access_assignments': not any(a.get('appRoleId') == str(uuid.UUID(int=0)) for a in assignments),
    }
    return dict(application_id=app['appId'], service_principal_id=sp['id'], role_ids={r['value']:r['id'] for r in wanted}, checks=checks,
                assignment_count=len(assignments), verified=all(checks.values()))


def write_evidence(path, value):
    p = Path(path)
    if p.exists():
        raise ValueError('Evidence output already exists; choose a new path')
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open('x', encoding='utf-8') as fh:
        json.dump(value, fh, indent=2)
        fh.write('\n')


def run(argv=None):
    p = argparse.ArgumentParser(description='CAMCP-21 Entra application roles and assignments')
    p.add_argument('--tenant', required=True)
    p.add_argument('--app-id', required=True, help='CAMCP-20 Gateway API Application (Client) ID')
    p.add_argument('--mode', choices=('plan','apply-roles','assign','verify'), default='plan')
    p.add_argument('--principal-id', help='Existing Entra user object GUID; used only with assign')
    p.add_argument('--role', choices=tuple(ROLE_DEFINITIONS))
    p.add_argument('--confirm', help='Exact CAMCP-21 confirmation text for mutations')
    p.add_argument('--out', help='Optional nonsecret JSON evidence path')
    args=p.parse_args(argv)
    tenant=validate_tenant(args.tenant)
    app_id=validate_principal_id(args.app_id)
    if args.mode == 'plan':
        print(json.dumps({'mode':'OFFLINE_PLAN','tenant':tenant,'app_id':app_id,
                          'roles':desired_roles(app_id),
                          'enterprise_app_setting':'appRoleAssignmentRequired=true',
                          'note':'Only role definitions and required assignment setting in apply-roles; user assignments are separate.'},indent=2))
        return 0
    if args.mode in ('apply-roles','assign') and args.confirm != 'CAMCP-21-APPROVE':
        p.error('Mutations require --confirm CAMCP-21-APPROVE')
    if args.mode == 'assign' and (not args.principal_id or not args.role):
        p.error('assign requires --principal-id USER-OBJECT-GUID and --role')
    if args.mode != 'assign' and (args.principal_id or args.role):
        p.error('--principal-id/--role are only for assign')
    if args.out and Path(args.out).exists():
        p.error('Evidence output already exists; choose a new path')
    client=GraphClient(get_graph_token(tenant))
    app, sp = get_app_and_sp(client, app_id)
    if args.mode == 'apply-roles':
        desired = reconcile_roles(app.get('appRoles') or [], desired_roles(app_id))
        if desired != (app.get('appRoles') or []):
            client.request('PATCH','/applications/'+app['id'],{'appRoles':desired})
        if not sp.get('appRoleAssignmentRequired'):
            client.request('PATCH','/servicePrincipals/'+sp['id'],{'appRoleAssignmentRequired':True})
    if args.mode == 'assign':
        # Do not assign until role provisioning and assignment-required are verified.
        assignments=get_assignments(client,sp['id'])
        checks=report(app,sp,assignments)['checks']
        if not all(checks.values()):
            raise RuntimeError('Role or assignment prerequisites not verified; apply-roles then verify first')
        principal=validate_principal_id(args.principal_id)
        rid=role_id(app_id,args.role)
        matches=[a for a in assignments if a.get('principalId')==principal]
        if matches:
            if len(matches)==1 and matches[0].get('appRoleId')==rid and matches[0].get('principalType')=='User':
                print('Assignment already exists; no change')
            else:
                raise RuntimeError('Principal already has an assignment; manual review required, refusing privilege changes')
        else:
            client.request('POST','/servicePrincipals/'+sp['id']+'/appRoleAssignedTo',
                           {'principalId':principal,'resourceId':sp['id'],'appRoleId':rid})
    # Fresh reads for verification and evidence.
    app,sp=get_app_and_sp(client,app_id)
    assignments=get_assignments(client,sp['id'])
    result=report(app,sp,assignments)
    if args.mode=='assign':
        result['principal_assignment_verified']=any(a.get('principalId')==str(uuid.UUID(args.principal_id))
                                                     and a.get('appRoleId')==role_id(app_id,args.role) for a in assignments)
    result['mode']=args.mode
    result['tenant_id']=tenant
    if args.out:
        write_evidence(args.out,result)
        print('Wrote sanitized evidence to '+args.out)
    else:
        print(json.dumps(result,indent=2))
    return 0 if result['verified'] and (args.mode!='assign' or result['principal_assignment_verified']) else 2

if __name__=='__main__':
    try:
        sys.exit(run())
    except (ValueError,RuntimeError,KeyError) as exc:
        print('ERROR: '+str(exc),file=sys.stderr)
        sys.exit(1)
