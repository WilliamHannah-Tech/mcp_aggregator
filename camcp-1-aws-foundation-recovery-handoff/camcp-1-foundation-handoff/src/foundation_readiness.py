"""CAMCP-1 source recovery and DEV deploy acceptance; never executes cloud changes."""
from dataclasses import dataclass
from typing import Literal
import hashlib
import json

STORIES = {
    'CAMCP-13': 'CDK bootstrap and deployment identities',
    'CAMCP-14': 'Least-privilege IAM and KMS security stack',
    'CAMCP-15': 'Encrypted DynamoDB and S3 data stack',
    'CAMCP-16': 'CloudWatch, CloudTrail and budgets',
    'CAMCP-17': 'Lambda/EventBridge/SQS/DLQ execution stack',
    'CAMCP-18': 'Optional network and connectivity gates',
    'CAMCP-19': 'Deployment, teardown and verification runbooks',
}
GATES = {
    'F01': ('CAMCP-13', 'Recover original source and verify immutable revision'),
    'F02': ('CAMCP-13', 'Run CDK synth with expected account and us-east-1'),
    'F03': ('CAMCP-13', 'Review GitHub Actions OIDC deploy-role trust'),
    'F04': ('CAMCP-14', 'Check runtime IAM least privilege and deny wildcard grants'),
    'F05': ('CAMCP-14', 'Verify customer-managed KMS and key access boundaries'),
    'F06': ('CAMCP-15', 'Verify DynamoDB partitioning TTL and conditional write semantics'),
    'F07': ('CAMCP-15', 'Verify S3 block-public-access encryption and versioning'),
    'F08': ('CAMCP-16', 'Verify log retention redaction and CloudTrail event scope'),
    'F09': ('CAMCP-16', 'Verify budget and health alarms delivery'),
    'F10': ('CAMCP-17', 'Deploy smoke Lambda under narrowly scoped role'),
    'F11': ('CAMCP-17', 'Exercise SQS redrive, DLQ and duplicate deliveries'),
    'F12': ('CAMCP-18', 'Verify no-baseline-NAT and no-standing-compute assumptions'),
    'F13': ('CAMCP-18', 'Test approved and blocked network paths'),
    'F14': ('CAMCP-19', 'Independent DEV deploy and idempotent repeat'),
    'F15': ('CAMCP-19', 'Teardown only sandbox-owned resources'),
    'F16': ('CAMCP-19', 'Independent evidence and CAMCP-2/3 output handoff'),
}

@dataclass(frozen=True)
class Gate:
    gate: str
    story: str
    objective: str
    status: Literal['NOT_RUN', 'PASS', 'FAIL', 'BLOCKED'] = 'NOT_RUN'
    evidence_sha256: str = ''
    evidence_ref: str = ''
    reviewer_ref: str = ''


def initial_ledger():
    return {'schema': 'camcp1.foundation.acceptance.v1', 'region': 'us-east-1',
            'gates': [vars(Gate(k, *spec)) for k, spec in GATES.items()],
            'live_cloud_test_executed': False, 'production_certified': False}


def review(data):
    if type(data) is not dict or set(data) != {'schema','region','gates','live_cloud_test_executed','production_certified'}:
        raise ValueError('untrusted ledger shape')
    if data['schema'] != 'camcp1.foundation.acceptance.v1' or data['region'] != 'us-east-1':
        raise ValueError('unexpected source contract')
    if data['live_cloud_test_executed'] is not False or data['production_certified'] is not False:
        raise ValueError('self-reported live/prod assurance is prohibited')
    raw = data['gates']
    if type(raw) is not list or len(raw) != len(GATES):
        raise ValueError('gate count invalid')
    out = []
    for row, (gate, (story, objective)) in zip(raw, GATES.items()):
        if type(row) is not dict or set(row) != set(Gate.__dataclass_fields__):
            raise ValueError('gate schema invalid')
        if row['gate'] != gate or row['story'] != story or row['objective'] != objective:
            raise ValueError('pinned gate catalog mismatch')
        if row['status'] not in ('NOT_RUN','PASS','FAIL','BLOCKED'):
            raise ValueError('invalid gate status')
        for f in ('evidence_sha256','evidence_ref','reviewer_ref'):
            if type(row[f]) is not str or len(row[f]) > 160:
                raise ValueError('unsafe evidence metadata')
        if row['evidence_sha256'] and (len(row['evidence_sha256']) != 64 or any(c not in '0123456789abcdef' for c in row['evidence_sha256'])):
            raise ValueError('invalid digest')
        out.append(row)
    return {'schema': 'camcp1.foundation.review.v1',
            'claimed_pass': sum(x['status']=='PASS' for x in out),
            'not_run': sum(x['status']=='NOT_RUN' for x in out),
            'missing_references': sum(not(x['evidence_ref'] and x['evidence_sha256'] and x['reviewer_ref']) for x in out),
            'original_source_recovered': False,
            'original_cloud_evidence_authenticated': False,
            'dev_deployment_verified': False,
            'production_certified': False,
            'release_ready': False,
            'decision': 'BLOCKED'}
