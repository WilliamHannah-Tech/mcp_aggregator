"""CAMCP-30: real read-only adapters for CAMCP-25; credentials never logged."""
import json
import os
import time
from urllib.parse import urlparse
from urllib.request import Request, urlopen
from uuid import UUID

from .entitlement_freshness import GraphAssignmentReader, EntitlementDenied
from .verified_principal import guid


def _https_json(url, *, headers=None, form=None, timeout=4):
    """Only use with hardcoded Microsoft endpoints; don't log request/response."""
    from urllib.parse import urlencode
    data = urlencode(form).encode() if form is not None else None
    req = Request(url, headers=headers or {}, data=data, method='POST' if data else 'GET')
    with urlopen(req, timeout=timeout) as response:
        if response.status != 200:
            raise EntitlementDenied('Access denied')
        if int(response.headers.get('Content-Length', '0')) > 250000:
            raise EntitlementDenied('Access denied')
        raw = response.read(250001)
        if len(raw)>250000:
            raise EntitlementDenied('Access denied')
    return json.loads(raw)


class MicrosoftGraphCredential:
    """Dev service credential from AWS Secrets Manager, Graph-only app permissions.

    Secret format: {"client_id":"GUID", "client_secret":"..."}.
    Never use an incoming user's bearer token to query Graph.
    """
    def __init__(self, *, tenant_id, secret_arn, secrets_client, http=_https_json, clock=time.time):
        self.tenant_id = guid(tenant_id)
        if not isinstance(secret_arn,str) or not secret_arn.startswith('arn:aws:secretsmanager:'):
            raise ValueError('Required approved secret ARN')
        self.secret_arn=secret_arn
        self.secrets=secrets_client
        self.http=http
        self.clock=clock
        self._cached=None

    def token(self):
        now=self.clock()
        if self._cached is not None and now < self._cached[1]-120:
            return self._cached[0]
        body=json.loads(self.secrets.get_secret_value(SecretId=self.secret_arn)['SecretString'])
        client_id=guid(body['client_id'])
        secret=body['client_secret']
        if not isinstance(secret,str) or len(secret)<16:
            raise EntitlementDenied('Access denied')
        reply=self.http(f'https://login.microsoftonline.com/{self.tenant_id}/oauth2/v2.0/token',
                        form={'client_id':client_id, 'client_secret':secret,
                              'scope':'https://graph.microsoft.com/.default',
                              'grant_type':'client_credentials'})
        token=reply['access_token']
        if not isinstance(token,str) or not token or int(reply['expires_in']) < 180:
            raise EntitlementDenied('Access denied')
        self._cached=(token, now+int(reply['expires_in']))
        return token


class LiveGraphAssignments:
    def __init__(self, *, tenant_id, resource_sp_id, role_ids, credential, http=_https_json):
        self.tenant_id=guid(tenant_id)
        self.credential=credential
        self.http=http
        self.reader=GraphAssignmentReader(resource_sp_id=resource_sp_id,
                                           role_ids=role_ids, fetch_page=self._page)

    def _page(self,url):
        # Explicit origin AND path check, prevents Graph nextLink SSRF.
        parts=urlparse(url)
        if parts.scheme!='https' or parts.netloc!='graph.microsoft.com' or not parts.path.startswith('/v1.0/users/'):
            raise EntitlementDenied('Access denied')
        return self.http(url, headers={'Authorization':'Bearer '+self.credential.token(),
                                       'ConsistencyLevel':'eventual', 'Accept':'application/json'})

    def __call__(self, tenant_id, user_oid):
        if guid(tenant_id)!=self.tenant_id:
            raise EntitlementDenied('Access denied')
        return self.reader(tenant_id,user_oid)


class StrongDynamoRevocationReader:
    """Absent record = not revoked, but any DynamoDB error must deny."""
    def __init__(self, *, tenant_id, table):
        self.tenant_id=guid(tenant_id)
        self.table=table

    def __call__(self,tenant_id,user_oid):
        if guid(tenant_id)!=self.tenant_id:
            raise EntitlementDenied('Access denied')
        data=self.table.get_item(Key={'pk':'TENANT#'+self.tenant_id,
                                     'sk':'USER#'+guid(user_oid)}, ConsistentRead=True)
        item=data.get('Item')
        if item is None:
            return False
        if type(item.get('revoked')) is not bool:
            raise EntitlementDenied('Access denied')
        return item['revoked']
