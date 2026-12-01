"""CAMCP-77: LangGraph StateGraph wiring with NO LLM or MCP execution.

This is a local executable *review graph* when LangGraph is installed; a policy
receipt is never an execution grant. Per-step checks are only structural source
checks until an independently authenticated production executor is provided.
"""
from __future__ import annotations

import hashlib
import json
import time
from typing import Literal, Protocol, TypedDict

from pydantic import BaseModel, ConfigDict, Field
from .graph_contract import GraphRequest, GraphSource, GraphDenied, review_graph
from .route_foundation import ProtectedRouteSource, RouteKind


class GraphExecutionDenied(ValueError):
    pass


class RuntimeState(TypedDict):
    operation_ref: str
    route: str
    plan_sha256: str
    step_count: int
    step_index: int
    checks_count: int
    result_sha256: str
    status: str


class GraphOutcome(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)
    mode: Literal["OFFLINE_STATEGRAPH_REVIEW_ONLY"] = "OFFLINE_STATEGRAPH_REVIEW_ONLY"
    route: RouteKind
    operation_fingerprint: str
    plan_sha256: str | None
    reviewed_steps: int = Field(ge=0, le=16)
    authorization_checks: int = Field(ge=0, le=16)
    result_sha256: str | None
    graph_runtime_invoked: bool
    live_authorization_verified: Literal[False] = False
    model_invoked: Literal[False] = False
    mcp_invoked: Literal[False] = False
    tool_executed: Literal[False] = False
    execution_permitted: Literal[False] = False


def _read_plan_digest(steps) -> str:
    normalized = json.dumps([x.model_dump(mode="json") for x in steps], sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(normalized.encode()).hexdigest()


def _reject(message: str = "Access denied") -> None:
    raise GraphExecutionDenied(message)


class BoundedGraphReview:
    """Compile a real LangGraph when present. Nodes NEVER call tools or models.

    `graph_builder_factory` exists solely to independently test graph wiring when
    the package cannot be installed. Do not use a fake factory for production.
    """

    def __init__(self, request: GraphRequest, route_source: ProtectedRouteSource,
                 plan_source: GraphSource, *, now_epoch: int,
                 max_wall_seconds: float = 5.0, graph_builder_factory=None):
        if type(max_wall_seconds) not in (float, int) or not (0 < max_wall_seconds <= 30):
            raise GraphExecutionDenied("Access denied")
        self.request, self.route_source, self.plan_source = request, route_source, plan_source
        self.now_epoch = now_epoch
        self.wall_seconds = max_wall_seconds
        self.builder_factory = graph_builder_factory
        self._start = 0.0
        self._expected = None
        self._graph = None

    def _deadline(self):
        if time.monotonic() - self._start > self.wall_seconds:
            _reject()

    def _fresh(self):
        self._deadline()
        receipt = review_graph(self.request, self.route_source, self.plan_source, now_epoch=self.now_epoch)
        if receipt.route is not RouteKind.GRAPH_PLAN or not receipt.plan_sha256:
            _reject()
        if self._expected is None or receipt.operation_fingerprint != self._expected.operation_fingerprint or receipt.plan_sha256 != self._expected.plan_sha256 or receipt.model_key != self._expected.model_key:
            _reject()
        return receipt

    def _plan(self, state: RuntimeState):
        r = self._fresh()
        return {"step_count": r.step_count, "step_index": 0,
                "plan_sha256": r.plan_sha256, "status": "PLANNED"}

    def _guard_step(self, state: RuntimeState):
        r = self._fresh()  # reread source and verify whole plan before EACH reviewed step
        index = state["step_index"]
        if index < 0 or index >= r.step_count or state["checks_count"] >= r.max_graph_steps:
            _reject()
        # The plan is only held inside the protected source. State never has tools/args.
        return {"step_index": index + 1,
                "checks_count": state["checks_count"] + 1,
                "status": "STEP_REVIEWED"}

    def _route_after_guard(self, state: RuntimeState):
        return "respond" if state["step_index"] >= state["step_count"] else "authorize_step"

    def _respond(self, state: RuntimeState):
        self._fresh()
        fingerprint = hashlib.sha256(json.dumps({
            "op": state["operation_ref"], "plan": state["plan_sha256"],
            "checks": state["checks_count"], "status": "REVIEW_ONLY"
        }, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        return {"status": "REVIEW_ONLY", "result_sha256": fingerprint}

    def compile(self):
        if self.builder_factory is None:
            try:
                from langgraph.graph import StateGraph, START, END
            except ImportError as exc:
                raise GraphExecutionDenied("LangGraph package unavailable; no graph compiled") from exc
            factory, start, end = StateGraph, START, END
        else:
            factory, start, end = self.builder_factory, "__start__", "__end__"
        builder = factory(RuntimeState)
        builder.add_node("plan", self._plan)
        builder.add_node("authorize_step", self._guard_step)
        builder.add_node("respond", self._respond)
        builder.add_edge(start, "plan")
        builder.add_edge("plan", "authorize_step")
        builder.add_conditional_edges("authorize_step", self._route_after_guard,
                                      {"authorize_step": "authorize_step", "respond": "respond"})
        builder.add_edge("respond", end)
        self._graph = builder.compile()
        return self._graph

    def review(self) -> GraphOutcome:
        """Direct MCP bypasses graph compile and all model/plan lookups."""
        try:
            self._start = time.monotonic()
            r = review_graph(self.request, self.route_source, self.plan_source, now_epoch=self.now_epoch)
            if r.route is RouteKind.DIRECT_MCP:
                return GraphOutcome(route=r.route, operation_fingerprint=r.operation_fingerprint,
                                    plan_sha256=None, reviewed_steps=0, authorization_checks=0,
                                    result_sha256=None, graph_runtime_invoked=False)
            if r.step_count > min(r.max_graph_steps, 16) or r.max_llm_calls > 8 or r.max_tokens > 65536:
                _reject()
            self._expected = r
            graph = self.compile()
            initial: RuntimeState = {"operation_ref": self.request.operation_ref,
                      "route": "GRAPH_PLAN", "plan_sha256": r.plan_sha256,
                      "step_count": r.step_count, "step_index": 0,
                      "checks_count": 0, "result_sha256": "", "status": "INITIAL"}
            # 2 + N node activations, plus initial/end supersteps. Never trust defaults.
            result = graph.invoke(initial, config={"recursion_limit": min(2 * r.step_count + 8, 42)})
            self._deadline()
            if (result.get("status") != "REVIEW_ONLY" or
                result.get("checks_count") != r.step_count or
                result.get("step_index") != r.step_count or
                not isinstance(result.get("result_sha256"), str) or
                len(result["result_sha256"]) != 64):
                _reject()
            return GraphOutcome(route=RouteKind.GRAPH_PLAN,
                operation_fingerprint=r.operation_fingerprint, plan_sha256=r.plan_sha256,
                reviewed_steps=r.step_count, authorization_checks=result["checks_count"],
                result_sha256=result["result_sha256"], graph_runtime_invoked=True)
        except GraphExecutionDenied:
            raise
        except Exception as exc:
            raise GraphExecutionDenied("Access denied") from exc


def lambda_handler(event, context):
    """No untrusted event can instantiate or invoke a credentialed graph."""
    return {"decision": "DENIED", "mode": "OFFLINE_STATEGRAPH_REVIEW_ONLY"}
