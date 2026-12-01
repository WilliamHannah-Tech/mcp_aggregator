"""CAMCP-53 guarded GitHub Remote MCP GatewayTarget request compiler.

Every plan is REVIEW_ONLY. An operator's typed approval record is not itself
proof of approval; a protected IAM/admission controller must independently
verify change-control, fresh trust state and live prerequisite evidence before
any AWS SDK call. No credentials, authorization URLs or tokens are handled.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from datetime import datetime, timezone
from typing import Callable
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, model_validator

from .github_registration import GitHubRegistrationReview, review_github_registration
from .gateway_binding import TargetAttachmentIntent, compile_target
from .github_remote import GITHUB_REMOTE_READONLY
from .registry import TrustDenied

_GW = re.compile(r'^arn:aws:bedrock-agentcore:([a-z0-9-]+):([0-9]{12}):gateway/([A-Za-z0-9-]{4,128})$')
_SHA = re.compile(r'^[a-f0-9]{64}$')
_TICKET = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.:/-]{4,119}$')


class Strict(BaseModel):
    model_config = ConfigDict(extra='forbid', frozen=True, strict=True)


class GatewayDeploymentApproval(Strict):
    """Administrative paperwork, NOT a signature or authentication evidence."""
    change_ticket: str
    approval_ref: str
    planned_registration_sha256: str
    approved_return_url: str
    approved_at_epoch: int = Field(gt=0)
    expires_at_epoch: int = Field(gt=0)
    reviewed_catalog_version: str
    security_reviewer_ref: str

    @model_validator(mode='after')
    def validate_approval(self):
        if (not _TICKET.fullmatch(self.change_ticket) or
            not _TICKET.fullmatch(self.approval_ref) or
            not _TICKET.fullmatch(self.security_reviewer_ref) or
            not _TICKET.fullmatch(self.reviewed_catalog_version) or
            not _SHA.fullmatch(self.planned_registration_sha256) or
            self.expires_at_epoch <= self.approved_at_epoch):
            raise ValueError('invalid approval metadata')
        validate_return_url(self.approved_return_url)
        return self


def validate_return_url(value: str) -> str:
    """HTTPS approved public app return, never GitHub/AgentCore provider callback."""
    if not isinstance(value, str) or len(value) > 512 or value != value.strip():
        raise ValueError('invalid application return URL')
    p = urlsplit(value)
    host = p.hostname
    try:
        ipaddress.ip_address(host or '')
    except ValueError:
        pass
    else:
        raise ValueError('IP literal return URL not allowed')
    if (p.scheme != 'https' or not host or p.netloc != host or
        p.port is not None or p.username or p.password or p.query or p.fragment or
        not re.fullmatch(r'[a-z0-9-]+(?:\.[a-z0-9-]+)+', host) or
        host.startswith('localhost') or host.endswith(('.local', '.internal', '.localhost', '.test', '.example')) or
        host in {'api.githubcopilot.com', 'github.com'} or
        host.startswith('bedrock-agentcore.') or
        not re.fullmatch(r'/[A-Za-z0-9_/-]{1,150}', p.path) or
        any(s in {'', '.', '..'} for s in p.path.strip('/').split('/'))):
        raise ValueError('unsafe application return URL')
    return value


class GitHubTargetDeploymentPlan(Strict):
    mode: str = 'REVIEW_ONLY'
    action: str = 'CREATE'
    gateway_arn: str
    target_id: str
    target_name: str
    revision: int
    registration_sha256: str
    approval_ticket: str
    create_request: dict
    request_sha256: str
    live_aws_verified: bool = False
    admin_authority_verified: bool = False
    live_github_consent_verified: bool = False
    target_created: bool = False
    ready_to_apply: bool = False


def prepare_github_target_deployment(*, approval: GatewayDeploymentApproval,
                                     approved_return_hosts: frozenset[str], **registration_inputs) -> GitHubTargetDeploymentPlan:
    """Re-fetch protected source records and compile exact AWS create shape.

    `registration_inputs` MUST come from protected source adapters, never a
    student JSON document or caller-created synthetic fixture in production.
    This module performs no AWS call and cannot establish live prerequisites.
    """
    try:
        now = registration_inputs['now_epoch'] if 'now_epoch' in registration_inputs else int(datetime.now(timezone.utc).timestamp())
        if type(now) is not int or not isinstance(approval, GatewayDeploymentApproval):
            raise ValueError('bad approval')
        # Require revalidation, including model_copy-forgery detection.
        approval = GatewayDeploymentApproval.model_validate(approval.model_dump())
        review = review_github_registration(**registration_inputs)
        binding = registration_inputs['binding']
        if (review.mode != 'REVIEW_ONLY' or review.permitted_to_execute or
            not _SHA.fullmatch(review.plan_sha256) or
            approval.planned_registration_sha256 != review.plan_sha256 or
            approval.change_ticket != binding.change_ticket or
            approval.reviewed_catalog_version != review.catalog_version or
            not approval.approved_at_epoch <= now < approval.expires_at_epoch):
            raise ValueError('approval/registration mismatch')
        p = urlsplit(approval.approved_return_url)
        if validate_return_url(approval.approved_return_url) != approval.approved_return_url or p.hostname not in approved_return_hosts:
            raise ValueError('unapproved application return domain')
        receipt = registration_inputs['provider_receipt']
        if approval.approved_return_url == receipt.callback_url:
            raise ValueError('return URL cannot be provider callback')
        target = compile_target(tenant_id=registration_inputs['tenant_id'],
            intent=TargetAttachmentIntent(target_id=review.target_id),
            registry=registration_inputs['registry'], approved=binding,
            expected_gateway_arn=registration_inputs['expected_gateway_arn'],
            approved_hosts=registration_inputs['approved_hosts'],
            approved_authorities=registration_inputs['approved_authorities'], now_epoch=now)
        gateway = _GW.fullmatch(review.gateway_arn)
        if not gateway or target.name != review.target_name or target.registry_revision != review.registry_revision:
            raise ValueError('GatewayTarget mismatch')
        cred = target.credential_provider_configurations[0]
        if (len(target.credential_provider_configurations) != 1 or
            cred.get('credentialProviderType') != 'OAUTH' or
            cred['credentialProvider']['oauthCredentialProvider'].get('grantType') != 'AUTHORIZATION_CODE' or
            target.target_configuration['mcp']['mcpServer']['endpoint'] != GITHUB_REMOTE_READONLY or
            target.target_configuration['mcp']['mcpServer'].get('listingMode') != 'DEFAULT'):
            raise ValueError('wrong target grant/endpoint')
        cred = json.loads(json.dumps(cred))
        cred['credentialProvider']['oauthCredentialProvider']['defaultReturnUrl'] = approval.approved_return_url
        # The API expects Gateway ID (not ARN). No optional forwarded headers.
        request = {'gatewayIdentifier': gateway.group(3), 'name': target.name,
                   'targetConfiguration': target.target_configuration,
                   'credentialProviderConfigurations': [cred]}
        canonical = json.dumps(request, sort_keys=True, separators=(',', ':'), allow_nan=False)
        digest = hashlib.sha256(canonical.encode()).hexdigest()
        # Stable idempotency token for ONE approved creation request.
        request['clientToken'] = digest
        return GitHubTargetDeploymentPlan(gateway_arn=review.gateway_arn,
            target_id=review.target_id,target_name=target.name,revision=review.registry_revision,
            registration_sha256=review.plan_sha256,approval_ticket=approval.change_ticket,
            create_request=request,request_sha256=digest)
    except Exception:
        raise TrustDenied() from None


def validate_aws_request_shape(plan: GitHubTargetDeploymentPlan) -> None:
    """Validate against locally installed boto3/botocore model; no cloud calls."""
    try:
        import boto3
        from botocore.validate import validate_parameters
        c = boto3.client('bedrock-agentcore-control',region_name='us-east-1',
                         aws_access_key_id='offline',aws_secret_access_key='offline')
        validate_parameters(plan.create_request, c.meta.service_model.operation_model('CreateGatewayTarget').input_shape)
    except Exception:
        raise TrustDenied() from None


def apply_reviewed_create(*, plan: GitHubTargetDeploymentPlan, client, sts_client,
                          expected_account: str, expected_region: str,
                          confirm: str, protected_admission: Callable[[GitHubTargetDeploymentPlan], bool]):
    """Optional LIVE mutation: solely through independently authenticated admin adapter.

    This method must not be used with synthetic approval, test fixtures or
    caller-controlled callbacks. A production adapter MUST validate the current
    registry, live provider, real reviewed catalog, reviewer signature and
    deployment change ticket at apply time. Fails closed and never updates or
    deletes existing targets.
    """
    try:
        if not isinstance(plan, GitHubTargetDeploymentPlan):
            raise ValueError('missing plan')
        plan = GitHubTargetDeploymentPlan.model_validate(plan.model_dump())
        if (confirm != 'CAMCP-53-CREATE-GITHUB-TARGET' or
            not re.fullmatch(r'[0-9]{12}', expected_account) or
            not re.fullmatch(r'[a-z]{2}-[a-z]+-[0-9]', expected_region) or
            not callable(protected_admission) or
            not protected_admission(plan)):
            raise ValueError('administrative admission denied')
        m = _GW.fullmatch(plan.gateway_arn)
        if not m or (m.group(1),m.group(2)) != (expected_region, expected_account):
            raise ValueError('wrong account/region')
        if sts_client.get_caller_identity()['Account'] != expected_account:
            raise ValueError('wrong connected AWS account')
        if getattr(client.meta, 'region_name', None) != expected_region:
            raise ValueError('wrong client Region')
        validate_aws_request_shape(plan)
        # Never print or store the auth URL or authorizationData from the response.
        response = client.create_gateway_target(**plan.create_request)
        return {'action':'CREATE', 'live_aws_request_submitted':True,
                'gateway_arn':plan.gateway_arn,'target_id':str(response.get('targetId','')),
                'status':str(response.get('status','UNKNOWN')),
                'authorization_pending':str(response.get('status','')).endswith('PENDING_AUTH'),
                'user_consent_complete':False,'security_acceptance_complete':False}
    except Exception:
        raise TrustDenied() from None
