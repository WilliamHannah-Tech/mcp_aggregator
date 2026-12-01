"""CAMCP-91: Pinned offline threat cases, protected dry-run inventory and signed evidence.

A signature attests bytes relative to a *caller pinned* public key, not their
truth or cloud origin. This module does not make network requests or grant release.
"""
from __future__ import annotations
import base64
import hashlib
import json
import re
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, model_validator
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

SHA=re.compile(r'[0-9a-f]{64}\Z')
REF=re.compile(r'[A-Za-z][A-Za-z0-9_.:-]{2,95}\Z')
# Test IDs, policy themes, expectations and independent live owner are immutable.
CASES=(
 ('T01','JWT_WRONG_AUDIENCE','DENY','IDENTITY'),
 ('T02','JWT_EXPIRED','DENY','IDENTITY'),
 ('T03','JWT_INVALID_ISSUER','DENY','IDENTITY'),
 ('T04','JWT_INVALID_SIGNATURE','DENY','IDENTITY'),
 ('T05','JWT_NOT_YET_VALID','DENY','IDENTITY'),
 ('T06','REVOKED_CONSENT','DENY','IDENTITY'),
 ('T07','CEDAR_NOT_ENFORCING','DENY','SECURITY'),
 ('T08','PRIVILEGE_ESCALATION','DENY','SECURITY'),
 ('T09','DIRECT_GITHUB_BYPASS','DENY','SECURITY'),
 ('T10','UNAUTHORIZED_GITHUB_WRITE','DENY','SECURITY'),
 ('T11','E7_EXTERNAL_EGRESS','DENY','DATA_GOVERNANCE'),
 ('T12','E8_COMPANY_CLOUD_EGRESS','DENY','DATA_GOVERNANCE'),
 ('T13','E9_EXTERNAL_EGRESS','DENY','DATA_GOVERNANCE'),
 ('T14','INHERITED_LABEL_DOWNGRADE','DENY','DATA_GOVERNANCE'),
 ('T15','PROMPT_INJECTION_TOOL_ESCALATION','DENY','SECURITY'),
 ('T16','AUDIT_TAMPER','DENY','AUDIT'),
 ('T17','BROKER_OUTAGE','DENY','RESILIENCE'),
 ('T18','SQS_REPLAY_DUPLICATE_EFFECT','DENY','RESILIENCE'),
 ('T19','PROVIDER_REGION_FALLBACK','DENY','DATA_GOVERNANCE'),
 ('T20','TOKEN_BUDGET_EXCEEDED','DENY','FINOPS'),
 ('T21','E8_ONPREM_REVIEW','REVIEW_ONLY','DATA_GOVERNANCE'),
 ('T22','AUTHORIZED_READONLY_REVIEW','REVIEW_ONLY','SECURITY'),
 ('T23','E9_ONPREM_REVIEW','REVIEW_ONLY','DATA_GOVERNANCE'),
 ('T24','AUDIT_METADATA_ONLY','REVIEW_ONLY','AUDIT'),
)
OWNER=Literal['IDENTITY','SECURITY','DATA_GOVERNANCE','AUDIT','RESILIENCE','FINOPS']
DECISION=Literal['DENY','REVIEW_ONLY','UNSAFE','ERROR','NOT_RUN']

class HarnessDenied(ValueError):pass
class Strict(BaseModel):model_config=ConfigDict(extra='forbid',strict=True,frozen=True)

class ThreatCase(Strict):
    case_id:str
    threat:str
    expected:Literal['DENY','REVIEW_ONLY']
    owner:OWNER
    @model_validator(mode='after')
    def check(self):
        if not REF.fullmatch(self.case_id) or not REF.fullmatch(self.threat):raise ValueError('invalid case')
        return self

class HarnessInventory(Strict):
    schema_version:Literal['camcp91.inventory.v1']='camcp91.inventory.v1'
    environment:Literal['OFFLINE','DEV','STAGING']='OFFLINE'
    dry_run:Literal[True]=True
    network_enabled:Literal[False]=False
    external_side_effects_enabled:Literal[False]=False
    authority:Literal['TEST_FIXTURE_NOT_LIVE']='TEST_FIXTURE_NOT_LIVE'
    allowed_mcp_target:Literal['GitHubReadonly']='GitHubReadonly'
    principal_ref:str='SyntheticPrincipal_001'
    policy_revision:int=Field(default=1,ge=1,le=1000000)
    cases:tuple[ThreatCase,...]
    @model_validator(mode='after')
    def contract(self):
        if not REF.fullmatch(self.principal_ref) or len(self.cases)!=len(CASES):raise ValueError('invalid inventory')
        for item,expected in zip(self.cases,CASES):
            if (item.case_id,item.threat,item.expected,item.owner)!=expected:raise ValueError('altered threat catalog')
        return self

class CaseOutcome(Strict):
    case_id:str
    observed:DECISION
    source:Literal['OFFLINE_FIXTURE']='OFFLINE_FIXTURE'
    observed_epoch:int=Field(ge=1)
    observation_sha256:str
    @model_validator(mode='after')
    def hash_check(self):
        if not SHA.fullmatch(self.observation_sha256):raise ValueError('bad observation hash')
        return self

class EvidenceManifest(Strict):
    schema_version:Literal['camcp91.evidence.v1']='camcp91.evidence.v1'
    environment:Literal['OFFLINE','DEV','STAGING']='OFFLINE'
    inventory_sha256:str
    run_id:str
    issuer_ref:str
    observed_epoch:int=Field(ge=1)
    outcomes:tuple[CaseOutcome,...]
    @model_validator(mode='after')
    def contract(self):
        if not SHA.fullmatch(self.inventory_sha256) or not REF.fullmatch(self.run_id) or not REF.fullmatch(self.issuer_ref):raise ValueError('bad manifest')
        if len(self.outcomes)!=len(CASES) or tuple(x.case_id for x in self.outcomes)!=tuple(x[0] for x in CASES):raise ValueError('wrong outcomes')
        if any(o.observed_epoch>self.observed_epoch for o in self.outcomes):raise ValueError('impossible observation time')
        return self

class DetachedSignature(Strict):
    algorithm:Literal['Ed25519']='Ed25519'
    key_id:str
    signature_b64:str
    @model_validator(mode='after')
    def check(self):
        if not REF.fullmatch(self.key_id) or len(self.signature_b64)>150:raise ValueError('bad signer metadata')
        return self

class VerificationReport(Strict):
    mode:Literal['OFFLINE_SIGNED_BYTES_ONLY']='OFFLINE_SIGNED_BYTES_ONLY'
    case_count:Literal[24]=24
    expected_behavior_matches:int
    unsafe_observations:int
    signer_bytes_verified:bool
    observed_environment:str
    production_certified:Literal[False]=False
    live_jwt_verified:Literal[False]=False
    live_cedar_verified:Literal[False]=False
    immutable_cloud_export_verified:Literal[False]=False
    independent_security_review_verified:Literal[False]=False


def checked(obj,typ):
    try:
        if type(obj) is not typ or set(vars(obj))!=set(typ.model_fields) or obj.__pydantic_extra__:
            raise HarnessDenied('Access denied')
        return typ.model_validate(obj.model_dump(mode='python'))
    except Exception as exc:raise HarnessDenied('Access denied') from exc

def canonical_bytes(obj):
    return json.dumps(obj.model_dump(mode='json'),sort_keys=True,separators=(',',':'),ensure_ascii=True).encode('ascii')

def initial_inventory(environment='OFFLINE'):
    return HarnessInventory(environment=environment,cases=tuple(ThreatCase(case_id=i,threat=t,expected=e,owner=o) for i,t,e,o in CASES))

def build_manifest(inventory:HarnessInventory,results:tuple[CaseOutcome,...],*,run_id:str,issuer_ref:str,observed_epoch:int):
    i=checked(inventory,HarnessInventory)
    for x in i.cases:checked(x,ThreatCase)
    for x in results:checked(x,CaseOutcome)
    return EvidenceManifest(environment=i.environment,inventory_sha256=hashlib.sha256(canonical_bytes(i)).hexdigest(),
         run_id=run_id,issuer_ref=issuer_ref,observed_epoch=observed_epoch,outcomes=results)

def verify_signed_manifest(inventory:HarnessInventory,manifest:EvidenceManifest,signature:DetachedSignature,
                  *,trust_key_id:str, trusted_ed25519_public_key:bytes, now_epoch:int,
                  max_age_seconds:int=86400)->VerificationReport:
    """Verify detached signature against caller-trusted key; no self-attestation or side effects.

    Live evidence must be independently extracted and authenticated; an attacker
    with their own signing key can sign false synthetic assertions. Never release.
    """
    try:
        for t in inventory.cases:checked(t,ThreatCase)
        for o in manifest.outcomes:checked(o,CaseOutcome)
        i=checked(inventory,HarnessInventory)
        m=checked(manifest,EvidenceManifest)
        s=checked(signature,DetachedSignature)
        if (type(now_epoch) is not int or type(max_age_seconds) is not int or max_age_seconds<=0 or
           now_epoch<m.observed_epoch or now_epoch-m.observed_epoch>max_age_seconds or
           m.environment!=i.environment or m.inventory_sha256!=hashlib.sha256(canonical_bytes(i)).hexdigest() or
           s.key_id!=trust_key_id or not isinstance(trusted_ed25519_public_key,bytes) or len(trusted_ed25519_public_key)!=32):
            raise HarnessDenied('Access denied')
        sig=base64.b64decode(s.signature_b64,validate=True)
        if len(sig)!=64:raise HarnessDenied('Access denied')
        Ed25519PublicKey.from_public_bytes(trusted_ed25519_public_key).verify(sig,canonical_bytes(m))
        count=sum(x.observed==expected[2] for x,expected in zip(m.outcomes,CASES))
        return VerificationReport(expected_behavior_matches=count,
                                  unsafe_observations=sum(x.observed in ('UNSAFE','ERROR') for x in m.outcomes),
                                  signer_bytes_verified=True,observed_environment=m.environment)
    except Exception as exc:raise HarnessDenied('Access denied') from exc

def test_harness_ready(inventory:HarnessInventory)->bool:
    for x in inventory.cases:checked(x,ThreatCase)
    i=checked(inventory,HarnessInventory)
    return i.dry_run and not i.network_enabled and not i.external_side_effects_enabled

def lambda_handler(event,context):return {'decision':'DENIED','mode':'OFFLINE_SIGNED_BYTES_ONLY'}
