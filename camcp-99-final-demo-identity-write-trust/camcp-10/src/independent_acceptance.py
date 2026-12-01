"""CAMCP-97: source-independent DEV/STAGING evidence *structure* and crosswalk.

This does not run cloud tests, trust self-reported PASS, authenticate a reviewer,
validate remote event provenance, or authorize any release.  No network calls.
"""
from __future__ import annotations
import hashlib
import json
import re
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, model_validator
from src.security_acceptance import GATES, SecurityLedger, SecurityGate, initial_ledger, review_ledger

HASH = re.compile(r'[0-9a-f]{64}\Z')
REF = re.compile(r'[A-Za-z][A-Za-z0-9_.:/-]{5,179}\Z')
BLOCK = ('secret','password','bearer','access_token','private_key','credential','authorization','apikey')
# Every case has a required independent owner and origin stage. Source of truth is
# the existing pinned CAMCP-11 catalog; no novel tests can replace its 32 gates.
STAGE = (
 '92','92','92','92','92','92','95','95','95','93','93','93','93','93','93','93',
 '95','95','95','94','94','94','94','94','96','96','96','96','96','96','96','97'
)
assert len(STAGE)==len(GATES)==32

class AcceptanceDenied(ValueError): pass
class Strict(BaseModel):
    model_config=ConfigDict(strict=True, frozen=True, extra='forbid')

class EvidenceRequirements(Strict):
    gate_id:str
    owner:str
    objective:str
    source_story:str
    environment:Literal['DEV','STAGING']='STAGING'
    required_provenance:Literal['ORIGINAL_INDEPENDENT_SERVICE_RECEIPT']='ORIGINAL_INDEPENDENT_SERVICE_RECEIPT'
    required_signoff:Literal['OUT_OF_BAND_REVIEWER']='OUT_OF_BAND_REVIEWER'

class ExternalReceipt(Strict):
    """Evidence reference, never evidence itself; raw logs/tokens prohibited."""
    gate_id:str
    environment:Literal['DEV','STAGING']
    source_story:str
    run_ref:str
    trace_sha256:str
    original_evidence_ref:str
    original_evidence_sha256:str
    producer_ref:str
    reviewer_ref:str
    independent_signer_ref:str
    observed_epoch:int=Field(ge=1)
    content_class:Literal['SANITIZED_METADATA_ONLY']='SANITIZED_METADATA_ONLY'
    @model_validator(mode='after')
    def validate_metadata(self):
        if not (HASH.fullmatch(self.trace_sha256) and HASH.fullmatch(self.original_evidence_sha256)):
            raise ValueError('invalid evidence hash')
        for r in (self.run_ref,self.original_evidence_ref,self.producer_ref,self.reviewer_ref,self.independent_signer_ref):
            if not REF.fullmatch(r) or any(w in r.lower() for w in BLOCK):
                raise ValueError('unsafe external reference')
        if self.producer_ref==self.reviewer_ref or self.producer_ref==self.independent_signer_ref:
            raise ValueError('independent review is required')
        return self

class AcceptanceBundle(Strict):
    schema_version:Literal['camcp97.acceptance.v1']='camcp97.acceptance.v1'
    story:Literal['CAMCP-97']='CAMCP-97'
    environment:Literal['DEV','STAGING']='STAGING'
    catalog:tuple[EvidenceRequirements,...]
    ledger:SecurityLedger
    receipts:tuple[ExternalReceipt,...]=()
    source_tree_sha256:str
    @model_validator(mode='after')
    def exact_catalog(self):
        if not HASH.fullmatch(self.source_tree_sha256):raise ValueError('invalid source digest')
        if self.ledger.environment!=self.environment:raise ValueError('environment drift')
        if len(self.catalog)!=32:raise ValueError('catalog length mismatch')
        for a,(gid,owner,objective),stage in zip(self.catalog,GATES,STAGE):
            if (a.gate_id,a.owner,a.objective,a.source_story,a.environment)!=(gid,owner,objective,'CAMCP-'+stage,self.environment):
                raise ValueError('catalog drift')
        if len({x.gate_id for x in self.receipts})!=len(self.receipts):raise ValueError('duplicate evidence')
        approved={x.gate_id:x for x in self.catalog}
        for r in self.receipts:
            if r.gate_id not in approved or r.source_story!=approved[r.gate_id].source_story or r.environment!=self.environment:
                raise ValueError('evidence source mismatch')
        return self

class Readiness(Strict):
    mode:Literal['CAMCP97_STRUCTURAL_REVIEW_ONLY']='CAMCP97_STRUCTURAL_REVIEW_ONLY'
    total_gates:Literal[32]=32
    passing_self_reports:int
    failing_self_reports:int
    blocked_self_reports:int
    not_run:int
    externally_referenced:int
    evidence_references_matching_pass:int
    missing_original_evidence:int
    unsupported_pass_refs:int
    source_tree_sha256:str
    original_evidence_authenticated:Literal[False]=False
    independent_signatures_verified:Literal[False]=False
    cloud_tests_executed:Literal[False]=False
    enterprise_bypass_verified:Literal[False]=False
    production_certified:Literal[False]=False
    release_ready:Literal[False]=False

def _strict(value, kind):
    if type(value) is not kind or set(vars(value)) != set(kind.model_fields) or value.__pydantic_extra__:
        raise AcceptanceDenied('Access denied')
    try:return kind.model_validate(value.model_dump(mode='python'))
    except Exception as e:raise AcceptanceDenied('Access denied') from e

def initial_bundle(environment='STAGING',source_tree_sha256='0'*64):
    if environment not in ('DEV','STAGING'):raise AcceptanceDenied('Access denied')
    return AcceptanceBundle(environment=environment,ledger=initial_ledger(environment),
       catalog=tuple(EvidenceRequirements(gate_id=gid,owner=owner,objective=objective,source_story='CAMCP-'+stage,environment=environment)
           for (gid,owner,objective),stage in zip(GATES,STAGE)),source_tree_sha256=source_tree_sha256)

def review_bundle(bundle:AcceptanceBundle)->Readiness:
    try:
        for c in bundle.catalog:_strict(c,EvidenceRequirements)
        for r in bundle.receipts:_strict(r,ExternalReceipt)
        # Reject hidden extra fields recursively BEFORE serialization can drop them.
        for g in bundle.ledger.gates:_strict(g,SecurityGate)
        _strict(bundle.ledger,SecurityLedger)
        b=_strict(bundle,AcceptanceBundle)
        s=review_ledger(b.ledger)
        r_by_id={r.gate_id:r for r in b.receipts}
        passing={g.gate_id:g for g in b.ledger.gates if g.status=='PASS'}
        matched=sum(1 for gid,g in passing.items() if gid in r_by_id
           and r_by_id[gid].original_evidence_ref==g.evidence_ref
           and r_by_id[gid].original_evidence_sha256==g.evidence_sha256
           and r_by_id[gid].reviewer_ref==g.reviewer_ref
           and r_by_id[gid].observed_epoch==g.observed_epoch)
        unsupported=sum(1 for gid,g in passing.items() if gid in r_by_id and not (
            r_by_id[gid].original_evidence_ref==g.evidence_ref and
            r_by_id[gid].original_evidence_sha256==g.evidence_sha256 and
            r_by_id[gid].reviewer_ref==g.reviewer_ref and
            r_by_id[gid].observed_epoch==g.observed_epoch))
        return Readiness(passing_self_reports=s.pass_records,failing_self_reports=s.fail_records,
            blocked_self_reports=s.blocked_records,not_run=s.not_run_records,
            externally_referenced=len(b.receipts),evidence_references_matching_pass=matched,
            missing_original_evidence=32-matched,unsupported_pass_refs=unsupported,
            source_tree_sha256=b.source_tree_sha256)
    except AcceptanceDenied:raise
    except Exception as e:raise AcceptanceDenied('Access denied') from e

def canonical_digest(x)->str:
    return hashlib.sha256(json.dumps(x,sort_keys=True,separators=(',',':')).encode('ascii')).hexdigest()

def lambda_handler(event,context):
    return {'decision':'DENIED','mode':'CAMCP97_STRUCTURAL_REVIEW_ONLY'}
