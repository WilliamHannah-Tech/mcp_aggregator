"""CAMCP-92: independently verified, local RS256 JWT-boundary negative-test contract.

No Azure key discovery, network, token exchange, Cedar, OAuth broker or real
MCP dispatch. Pinned local RSA public keys and trust-policy snapshots are fixtures.
A positive review is NEVER an executable permission grant.
"""
from __future__ import annotations
import hashlib
import re
from typing import Literal, Protocol
import jwt
from pydantic import BaseModel, ConfigDict, Field, model_validator
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey

REF=re.compile(r'[A-Za-z][A-Za-z0-9_.:-]{2,95}\Z')
KID=re.compile(r'[A-Za-z0-9_-]{3,90}\Z')
SHA=re.compile(r'[0-9a-f]{64}\Z')
class JWTDenied(ValueError):pass
class Strict(BaseModel):model_config=ConfigDict(extra='forbid',frozen=True,strict=True)

class ProtectedJWKS(Strict):
    issuer: str
    kid: str
    public_key_pem: str
    revision: int=Field(ge=1)
    observed_epoch: int=Field(ge=1)
    trust_anchor_pinned: bool
    @model_validator(mode='after')
    def check(self):
        if not self.issuer.startswith('https://') or len(self.issuer)>256 or not KID.fullmatch(self.kid) or len(self.public_key_pem)>4096:
            raise ValueError('bad key metadata')
        return self

class ProtectedAuth(Strict):
    stage: Literal['GATEWAY','OUTBOUND_MCP']
    operation_ref: str
    issuer: str
    audience: str
    tenant_id: str
    subject_oid: str
    client_id: str
    required_scope: str
    policy_revision: int=Field(ge=1)
    observed_epoch: int=Field(ge=1)
    max_token_age_seconds: int=Field(ge=1,le=3600)
    signature_required: Literal[True]=True
    actor_verified: bool
    tenant_verified: bool
    delegated_consent_current: bool
    cedar_enforce: bool
    cedar_permit: bool
    user_bound_broker: bool
    exact_target_allowed: bool
    readonly_target: bool
    direct_bypass_blocked: bool
    revoked: bool
    dependencies_healthy: bool
    @model_validator(mode='after')
    def check(self):
        if not REF.fullmatch(self.operation_ref) or not self.issuer.startswith('https://') or not self.audience.startswith('api://'):
            raise ValueError('bad issuer/audience')
        if not all(3<=len(x)<=120 for x in (self.tenant_id,self.subject_oid,self.client_id,self.required_scope)) or ' ' in self.required_scope:
            raise ValueError('bad principal/required scope')
        return self

class TokenReview(Strict):
    stage: Literal['GATEWAY','OUTBOUND_MCP']
    token_sha256: str
    subject_sha256: str
    operation_ref: str
    policy_revision: int
    issuer: str
    audience: str
    mode: Literal['LOCAL_CRYPTOGRAPHIC_REVIEW_ONLY']='LOCAL_CRYPTOGRAPHIC_REVIEW_ONLY'
    token_signature_checked_locally: Literal[True]=True
    live_entra_verified: Literal[False]=False
    live_cedar_verified: Literal[False]=False
    outbound_mcp_dispatched: Literal[False]=False
    execution_permitted: Literal[False]=False
    production_certified: Literal[False]=False

class PairReview(Strict):
    gateway: TokenReview
    outbound: TokenReview
    same_principal: Literal[True]=True
    distinct_audiences: Literal[True]=True
    distinct_tokens: Literal[True]=True
    mode: Literal['LOCAL_TWO_AUDIENCE_REVIEW_ONLY']='LOCAL_TWO_AUDIENCE_REVIEW_ONLY'
    credential_exchanged_live: Literal[False]=False
    execution_permitted: Literal[False]=False
    production_certified: Literal[False]=False

class AuthSource(Protocol):
    def current_auth(self, operation_ref: str, stage: str)->ProtectedAuth: ...
class KeySource(Protocol):
    def current_key(self, issuer: str, kid: str)->ProtectedJWKS: ...

def checked(obj,typ):
    try:
        if type(obj) is not typ or set(vars(obj))!=set(typ.model_fields) or obj.__pydantic_extra__:
            raise JWTDenied('Access denied')
        return typ.model_validate(obj.model_dump(mode='python'))
    except Exception as exc:raise JWTDenied('Access denied') from exc

def _policy(config:ProtectedAuth,now:int):
    if (type(now) is not int or now<1 or now<config.observed_epoch or now-config.observed_epoch>5 or
        not all((config.actor_verified,config.tenant_verified,config.delegated_consent_current,
                 config.cedar_enforce,config.cedar_permit,config.user_bound_broker,
                 config.exact_target_allowed,config.readonly_target,config.direct_bypass_blocked,
                 config.dependencies_healthy)) or config.revoked):
        raise JWTDenied('Access denied')

def _get_key(source:KeySource,issuer:str,kid:str,now:int):
    k=checked(source.current_key(issuer,kid),ProtectedJWKS)
    if (k.issuer!=issuer or k.kid!=kid or not k.trust_anchor_pinned or
        now<k.observed_epoch or now-k.observed_epoch>5):raise JWTDenied('Access denied')
    key=load_pem_public_key(k.public_key_pem.encode('ascii'))
    if not isinstance(key,RSAPublicKey) or key.key_size<2048:raise JWTDenied('Access denied')
    return k,key

def verify_stage(token:str, config:ProtectedAuth, keys:KeySource, *,now_epoch:int)->TokenReview:
    """Cryptographically verify pinned RSA signature and claims using fixed clock.

    ProtectedAuth/JWKS are hypothetical trusted-source shapes in these tests.
    Live deployment must validate signed IdP metadata, genuine JWKS origin,
    consent/role from Cedar, broker exchange and live token revocation.
    """
    try:
        c=checked(config,ProtectedAuth)
        _policy(c,now_epoch)
        if type(token) is not str or len(token)>8192 or token.count('.')!=2:raise JWTDenied('Access denied')
        h=jwt.get_unverified_header(token)
        if not isinstance(h,dict) or set(h)-{'alg','typ','kid'} or h.get('alg')!='RS256' or h.get('typ') not in ('JWT','at+jwt') or not isinstance(h.get('kid'),str) or not KID.fullmatch(h['kid']):
            raise JWTDenied('Access denied')
        k,pub=_get_key(keys,c.issuer,h['kid'],now_epoch)
        # PyJWT validates signature, issuer and audience; all timestamp checks
        # below use injected now_epoch rather than the host's wall clock.
        claims=jwt.decode(token,pub,algorithms=['RS256'],audience=c.audience,issuer=c.issuer,
                  options={'verify_exp':False,'verify_nbf':False,'verify_iat':False,
                           'require':['exp','nbf','iat','iss','aud','tid','oid','azp','scp']})
        if type(claims) is not dict or set(claims)-{'exp','nbf','iat','iss','aud','tid','oid','azp','scp','sub','ver','jti'}:
            raise JWTDenied('Access denied')
        if (type(claims['exp']) is not int or type(claims['nbf']) is not int or type(claims['iat']) is not int or
            not claims['nbf']<=now_epoch<claims['exp'] or
            not claims['iat']<=now_epoch or now_epoch-claims['iat']>c.max_token_age_seconds or
            claims['tid']!=c.tenant_id or claims['oid']!=c.subject_oid or claims['azp']!=c.client_id or
            type(claims['scp']) is not str or c.required_scope not in claims['scp'].split() or
            type(claims['aud']) is not str):
            raise JWTDenied('Access denied')
        again=checked(keys.current_key(c.issuer,k.kid),ProtectedJWKS)
        if again!=k:raise JWTDenied('Access denied')
        return TokenReview(stage=c.stage,token_sha256=hashlib.sha256(token.encode('ascii')).hexdigest(),
           subject_sha256=hashlib.sha256((c.tenant_id+':'+c.subject_oid).encode('utf-8')).hexdigest(),
           operation_ref=c.operation_ref,policy_revision=c.policy_revision,issuer=c.issuer,audience=c.audience)
    except Exception as exc:raise JWTDenied('Access denied') from exc

def review_token_pair(gateway_token:str,outbound_token:str,source:AuthSource,keys:KeySource,
                      *,operation_ref:str,now_epoch:int)->PairReview:
    """Review two DISTINCT audience-scoped tokens at two security boundaries.

    This simulates separately issued access tokens; it does not broker or send
    a token and never authorizes an MCP call. Both stages re-read their policy.
    """
    try:
        if type(operation_ref) is not str or not REF.fullmatch(operation_ref):raise JWTDenied('Access denied')
        gateway=checked(source.current_auth(operation_ref,'GATEWAY'),ProtectedAuth)
        outbound=checked(source.current_auth(operation_ref,'OUTBOUND_MCP'),ProtectedAuth)
        if gateway.stage!='GATEWAY' or outbound.stage!='OUTBOUND_MCP' or gateway.operation_ref!=operation_ref or outbound.operation_ref!=operation_ref:
            raise JWTDenied('Access denied')
        if gateway.audience==outbound.audience or gateway.issuer!=outbound.issuer or gateway.tenant_id!=outbound.tenant_id or gateway.subject_oid!=outbound.subject_oid or gateway.policy_revision!=outbound.policy_revision:
            raise JWTDenied('Access denied')
        g=verify_stage(gateway_token,gateway,keys,now_epoch=now_epoch)
        o=verify_stage(outbound_token,outbound,keys,now_epoch=now_epoch)
        if g.token_sha256==o.token_sha256 or g.subject_sha256!=o.subject_sha256:raise JWTDenied('Access denied')
        if checked(source.current_auth(operation_ref,'GATEWAY'),ProtectedAuth)!=gateway or checked(source.current_auth(operation_ref,'OUTBOUND_MCP'),ProtectedAuth)!=outbound:
            raise JWTDenied('Access denied')
        return PairReview(gateway=g,outbound=o)
    except Exception as exc:raise JWTDenied('Access denied') from exc

def lambda_handler(event,context):
    return {'decision':'DENIED','mode':'CAMCP92_LOCAL_JWT_REVIEW_ONLY'}
