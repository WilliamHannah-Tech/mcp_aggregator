"""Canonical Agent II contracts. Pydantic v2, frozen + extra-forbid."""
from enum import Enum
from typing import FrozenSet, Optional, Tuple
from pydantic import BaseModel, ConfigDict, Field, model_validator

class AIRoute(str, Enum):
    EXTERNAL_FM = "EXTERNAL_FM"
    COMPANY_CLOUD_LLM = "COMPANY_CLOUD_LLM"
    COMPANY_ONPREM_LLM = "COMPANY_ONPREM_LLM"

class RoutingStatus(str, Enum):
    SELECTED = "SELECTED"
    BLOCKED = "BLOCKED"
    NO_VIABLE_ROUTE = "NO_VIABLE_ROUTE"
    NULL = "NULL"

class FallbackStrategy(str, Enum):
    NONE = "NONE"
    NEXT_VIABLE = "NEXT_VIABLE"

class PolicyEffect(str, Enum):
    ALLOW = "ALLOW"
    DENY = "DENY"
    RESTRICT = "RESTRICT"
    INDETERMINATE = "INDETERMINATE"

class UserRoutePreference(str, Enum):
    ORGANIZATION_DEFAULT = "ORGANIZATION_DEFAULT"
    COMPANY_ONLY = "COMPANY_ONLY"
    ONPREM_ONLY = "ONPREM_ONLY"

class DataClassification(str, Enum):
    E1="E1"
    E2="E2"
    E3="E3"
    E4="E4"
    E5="E5"
    E6="E6"
    E7="E7"
    E8="E8"
    E9="E9"

class StrictModel(BaseModel):
    model_config=ConfigDict(extra="forbid", frozen=True)

class PolicyRequest(StrictModel):
    request_id: str = Field(min_length=8,max_length=120,pattern=r"^[A-Za-z0-9_-]+$")
    verified_principal_id: str = Field(min_length=8,max_length=128)
    effective_roles: FrozenSet[str] = Field(min_length=1)
    classification: DataClassification
    requested_tool: str = Field(min_length=1,max_length=150)
    capability: str = Field(min_length=1,max_length=100)
    preference: UserRoutePreference=UserRoutePreference.ORGANIZATION_DEFAULT
    fallback: FallbackStrategy=FallbackStrategy.NONE
    preferred_route: Optional[AIRoute]=None
    available_routes: FrozenSet[AIRoute]

    @model_validator(mode="after")
    def check_roles(self):
        if not self.effective_roles.issubset({"MCP_Reader","MCP_Developer","MCP_Admin"}):
            raise ValueError("Unknown role")
        return self

class OrganizationPolicy(StrictModel):
    version: str = Field(min_length=1,max_length=60)
    allowed_routes: FrozenSet[AIRoute]
    allowed_tools: FrozenSet[str]
    allowed_capabilities: FrozenSet[str]
    # Tool capability is explicitly bound server-side. Never trust an agent supplied arbitrary tool/capability relation.
    tool_capabilities: dict[str, FrozenSet[str]]
    role_tools: dict[str, FrozenSet[str]]
    restricted_tools: FrozenSet[str] = frozenset()

    @model_validator(mode="after")
    def check_bindings(self):
        if not set(self.tool_capabilities).issubset(self.allowed_tools):
            raise ValueError("Tool binding outside inventory")
        for role,tools in self.role_tools.items():
            if role not in {"MCP_Reader","MCP_Developer","MCP_Admin"} or not tools.issubset(self.allowed_tools):
                raise ValueError("Invalid role-tool binding")
        if not self.restricted_tools.issubset(self.allowed_tools):
            raise ValueError("Invalid restricted tool")
        return self

class PolicyDecision(StrictModel):
    policy_version: str
    request_id: str
    effect: PolicyEffect
    routing_status: RoutingStatus
    selected_route: Optional[AIRoute]
    reason_code: str
    obligations: Tuple[str,...]=()
    considered_routes: Tuple[AIRoute,...]=()

    @model_validator(mode="after")
    def consistent(self):
        if self.effect in {PolicyEffect.DENY,PolicyEffect.INDETERMINATE} and self.selected_route is not None:
            raise ValueError("Denied route cannot be selected")
        if self.routing_status == RoutingStatus.SELECTED and self.selected_route is None:
            raise ValueError("Selected status needs route")
        if self.selected_route is not None and self.routing_status != RoutingStatus.SELECTED:
            raise ValueError("Route requires selected status")
        return self
