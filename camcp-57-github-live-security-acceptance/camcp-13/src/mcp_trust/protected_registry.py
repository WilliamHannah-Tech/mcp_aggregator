"""CAMCP-44 IAM-isolated DynamoDB registry; metadata only, no tokens.

Requires separately authorized reader and admin writer AWS roles. Transactions
atomically write the trust record and immutable append-only history item.
This source cannot independently attest the AWS caller's identity or IAM policy.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable

from .contract_v1 import RegistryContractV1, build_contract, read_contract
from .registry import TargetRecord, TrustDenied, TrustState

_ID = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_-]{2,63}$')
_AUDIT = re.compile(r'^AUDIT#[0-9]{12}#[0-9a-f]{24}$')


@dataclass(frozen=True)
class RegistryAuthority:
    """Authenticated administration adapter supplies this after IAM/MFA checks.

    Merely constructing this dataclass is NOT identity verification.
    """
    actor_ref: str
    approved_authorities: frozenset[str]
    change_ticket: str
    approved: bool

    def __post_init__(self):
        if not _ID.fullmatch(self.actor_ref) or not isinstance(self.approved_authorities, frozenset):
            raise TrustDenied()
        if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.:/-]{4,119}', self.change_ticket):
            raise TrustDenied()


def _audit_item(contract: RegistryContractV1, *, operation: str, issued_at: int) -> dict:
    r = contract.record
    stable = json.dumps(dict(tenant=r.tenant_id, target=r.target_id, revision=r.revision,
                             digest=contract.record_digest, ticket=contract.approval_ticket,
                             actor=contract.approval_actor_ref, operation=operation),
                        separators=(',', ':'), sort_keys=True).encode('ascii')
    fingerprint = hashlib.sha256(stable).hexdigest()
    return dict(pk=contract.pk, sk=f'AUDIT#{r.revision:012d}#{fingerprint[:24]}',
                schema_version='camcp.mcp-trust.audit.v1', registry_revision=r.revision,
                record_digest=contract.record_digest, operation=operation,
                approval_ticket=contract.approval_ticket, approval_actor_ref=contract.approval_actor_ref,
                event_digest=fingerprint, occurred_at_epoch=issued_at)


class ProtectedRegistryReader:
    """DynamoDB Table resource-like adapter; requires read-only role from infrastructure.

    Must not use existing unversioned DynamoTrustReader for approved targets.
    """
    def __init__(self, table, *, approved_authorities: frozenset[str], approved_hosts: frozenset[str],
                 clock: Callable[[], int] | None = None):
        self._table = table
        self._authorities = approved_authorities
        self._hosts = approved_hosts
        self._clock = clock or (lambda: int(datetime.now(timezone.utc).timestamp()))

    def fetch(self, *, tenant_id: str, target_id: str, minimum_revision: int = 1) -> RegistryContractV1:
        try:
            if not _ID.fullmatch(tenant_id) or not _ID.fullmatch(target_id) or minimum_revision < 1:
                raise ValueError('invalid key')
            result = self._table.get_item(
                Key={'pk': f'TENANT#{tenant_id}', 'sk': f'SERVER#{target_id}'}, ConsistentRead=True)
            item = result['Item']
            return read_contract(item, tenant_id=tenant_id, target_id=target_id,
                                 now_epoch=self._clock(), minimum_revision=minimum_revision,
                                 approved_authorities=self._authorities, approved_hosts=self._hosts)
        except Exception:
            raise TrustDenied() from None


class ProtectedRegistryWriter:
    """Admin-only client adapter. No delete operation; disable creates new revision.

    Uses boto3 low-level TransactWriteItems with conditional record revision
    AND an append-only audit Put. No successful record mutation without audit.
    """
    def __init__(self, dynamodb_client, *, table_name: str, approved_authorities: frozenset[str],
                 clock: Callable[[], int] | None = None):
        if not re.fullmatch(r'[A-Za-z0-9_.-]{3,255}', table_name):
            raise ValueError('Invalid table name')
        self._client = dynamodb_client
        self._table = table_name
        self._authorities = approved_authorities
        self._clock = clock or (lambda: int(datetime.now(timezone.utc).timestamp()))

    def _publish(self, record: TargetRecord, *, expected_revision: int,
                 authority: RegistryAuthority, operation: str) -> RegistryContractV1:
        try:
            if type(expected_revision) is not int or expected_revision < 0:
                raise ValueError('Bad expected revision')
            if type(authority) is not RegistryAuthority or authority.approved is not True:
                raise ValueError('Unapproved administrator')
            if record.issuer_authority not in authority.approved_authorities or record.issuer_authority not in self._authorities:
                raise ValueError('Wrong authority')
            if record.revision != expected_revision + 1:
                raise ValueError('Nonsequential revision')
            now = self._clock()
            if not record.approved_at_epoch <= now < record.expires_at_epoch:
                raise ValueError('Expired or future approval')
            contract = build_contract(record, approval_ticket=authority.change_ticket,
                                      approval_actor_ref=authority.actor_ref)
            item = contract.model_dump(mode='json')
            event = _audit_item(contract, operation=operation, issued_at=now)
            from boto3.dynamodb.types import TypeSerializer
            ser = TypeSerializer()
            def encode(d): return {k: ser.serialize(v) for k, v in d.items()}
            if expected_revision == 0:
                condition = 'attribute_not_exists(#pk) AND attribute_not_exists(#sk)'
                values = None
            else:
                condition = '#rev = :expected'
                values = {':expected': {'N': str(expected_revision)}}
            action = dict(TableName=self._table, Item=encode(item), ConditionExpression=condition,
                          ExpressionAttributeNames=({'#pk':'pk','#sk':'sk'} if expected_revision == 0 else {'#rev':'registry_version'}))
            if values: action['ExpressionAttributeValues'] = values
            self._client.transact_write_items(TransactItems=[
                {'Put': action},
                {'Put': dict(TableName=self._table, Item=encode(event),
                             ConditionExpression='attribute_not_exists(#pk) AND attribute_not_exists(#sk)',
                             ExpressionAttributeNames={'#pk':'pk','#sk':'sk'})}],
                ReturnConsumedCapacity='NONE')
            return contract
        except Exception:
            raise TrustDenied() from None

    def create(self, record: TargetRecord, *, authority: RegistryAuthority) -> RegistryContractV1:
        if record.state != TrustState.ACTIVE:
            raise TrustDenied()
        return self._publish(record, expected_revision=0, authority=authority, operation='CREATE')

    def update(self, record: TargetRecord, *, expected_revision: int,
               authority: RegistryAuthority) -> RegistryContractV1:
        if record.state != TrustState.ACTIVE or expected_revision < 1:
            raise TrustDenied()
        return self._publish(record, expected_revision=expected_revision,
                             authority=authority, operation='UPDATE')

    def emergency_disable(self, *, current: RegistryContractV1, authority: RegistryAuthority) -> RegistryContractV1:
        if not isinstance(current, RegistryContractV1) or current.record.state != TrustState.ACTIVE:
            raise TrustDenied()
        record = current.record.model_copy(update={'revision': current.record.revision + 1,
                                                    'state': TrustState.DISABLED})
        return self._publish(record, expected_revision=current.registry_version,
                             authority=authority, operation='EMERGENCY_DISABLE')


def iam_permissions(*, table_arn: str, tenant_id: str) -> dict:
    """Separate least-privilege policy statements for runtime and admin roles.

    These statements must be installed by an authenticated IAM deployment role;
    a returned JSON dict alone does not enforce AWS IAM.
    """
    if not re.fullmatch(r'arn:aws(?:-us-gov|-cn)?:dynamodb:[a-z0-9-]+:[0-9]{12}:table/camcp-[a-z0-9-]+-trust', table_arn):
        raise ValueError('Incorrect trust table ARN')
    if not _ID.fullmatch(tenant_id):
        raise ValueError('Incorrect tenant')
    boundary = {'ForAllValues:StringLike': {'dynamodb:LeadingKeys': [f'TENANT#{tenant_id}']},
                'Null': {'dynamodb:LeadingKeys': 'false'}}
    def statement(actions, extra=None):
        condition = dict(boundary)
        if extra: condition.update(extra)
        return {'Effect':'Allow','Action':actions,'Resource':[table_arn], 'Condition':condition}
    return {'runtime_reader':statement(['dynamodb:GetItem']),
            'registry_admin_writer':statement(['dynamodb:PutItem'],
                {'ForAnyValue:StringEquals': {'dynamodb:EnclosingOperation': ['TransactWriteItems']}}),
            'separate_principals_required':True, 'direct_table_delete_prohibited':True}
