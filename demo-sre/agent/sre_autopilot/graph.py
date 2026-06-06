"""LangGraph state machine driving the SRE autopilot.

The graph wires three nodes around an LLM tool-use loop (Claude or Gemini)
and the ArbiterMcpClient:

    discover_tools  -> reflect (LLM)  -> execute_tool  -> reflect (loop)
                                    \-> done

Each `execute_tool` step produces a `GovernanceEvent`. If the verdict is
REQUIRE_APPROVAL, the graph routes into `wait_for_approval`, which polls the
PDP. On `approved` the same tool call is re-issued (this time the policy
engine will return ALLOW because the approval is recorded).

The graph also supports a "scripted" mode that bypasses the LLM entirely and
runs a fixed list of tool calls — used by the deterministic demo scenarios
so the governance behaviour, not the LLM, is what's being demonstrated.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Callable, Literal, TypedDict

from langgraph.graph import END, StateGraph

from .llm import LLMProvider, get_provider
from .mcp_client import ArbiterMcpClient, GovernanceEvent, McpResult
from .prompts import planner_system


# ---------------------------------------------------------------------------
# State
# ---------------------------------------------------------------------------
class AgentState(TypedDict, total=False):
    goal: str
    mode: Literal["llm", "scripted"]
    script: list[dict]            # for scripted mode: [{"name": ..., "arguments": {...}}]
    script_idx: int
    messages: list[dict]          # for llm mode: anthropic-style message list
    governance: list[GovernanceEvent]
    transcript: list[str]
    next_tool_call: dict | None
    final_report: str | None
    pending_approval: dict | None  # {"approval_id": ..., "tool_call": {...}}
    iter: int
    max_iters: int


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _ev_to_dict(ev: GovernanceEvent) -> dict:
    return {
        "action": ev.action,
        "arguments": ev.arguments,
        "verdict": ev.verdict,
        "reason": ev.reason,
        "approval_id": ev.approval_id,
        "latency_ms": round(ev.latency_ms, 2) if ev.latency_ms else None,
        "transformed_arguments": ev.transformed_arguments,
    }


# ---------------------------------------------------------------------------
# Nodes
# ---------------------------------------------------------------------------
def _make_discover_tools(client: ArbiterMcpClient):
    def node(state: AgentState) -> AgentState:
        client.initialize()
        client.list_tools()
        transcript = state.get("transcript", [])
        transcript.append(f"[discover] {len(client.tool_schema)} tools available")
        return {**state, "transcript": transcript}
    return node


def _make_reflect(client: ArbiterMcpClient, provider: LLMProvider | None = None):
    """Either ask the LLM for the next tool call, or pull the next scripted step."""

    def node(state: AgentState) -> AgentState:
        if state.get("mode") == "scripted":
            idx = state.get("script_idx", 0)
            script = state.get("script", [])
            if idx >= len(script):
                return {**state, "next_tool_call": None}
            return {**state, "next_tool_call": script[idx], "script_idx": idx + 1}

        if provider is None:
            raise RuntimeError(
                "LLM mode requested but no provider is configured. "
                "Set ANTHROPIC_API_KEY or GOOGLE_API_KEY (with LLM_PROVIDER=google)."
            )

        messages = state.get("messages") or provider.init_messages(state["goal"])
        completion = provider.complete(messages, client.tool_schema, planner_system())

        new_state: AgentState = {
            **state,
            "messages": completion.updated_messages,
            "next_tool_call": completion.next_tool_call,
        }
        if completion.next_tool_call is None and completion.final_text:
            new_state["final_report"] = completion.final_text
        return new_state

    return node


def _make_execute(client: ArbiterMcpClient, provider: LLMProvider | None = None):
    def node(state: AgentState) -> AgentState:
        call = state["next_tool_call"]
        if not call:
            return state
        result: McpResult = client.call_tool(call["name"], call.get("arguments") or {})
        gov = state.get("governance", []) + ([result.governance] if result.governance else [])
        transcript = state.get("transcript", []) + [
            f"[{result.governance.verdict if result.governance else 'OK'}] "
            f"{call['name']}({json.dumps(call.get('arguments') or {}, default=str)[:120]}) "
            f"-> {result.text[:160]}"
        ]
        new_state: AgentState = {
            **state,
            "governance": gov,
            "transcript": transcript,
            "iter": state.get("iter", 0) + 1,
        }

        # Feed tool result back to the LLM in its native message format.
        if state.get("mode") == "llm" and provider is not None and call.get("id"):
            new_state["messages"] = provider.append_tool_result(
                state.get("messages") or [],
                tool_call=call,
                result_text=result.text,
                is_error=not result.ok,
            )

        # If approval is required, park the call for the wait node.
        if result.governance and result.governance.verdict == "REQUIRE_APPROVAL":
            new_state["pending_approval"] = {
                "approval_id": result.governance.approval_id,
                "tool_call": call,
            }
        return new_state
    return node


def _make_wait_for_approval(client: ArbiterMcpClient, provider: LLMProvider | None = None, wait_s: float = 120.0):
    def node(state: AgentState) -> AgentState:
        pending = state.get("pending_approval")
        if not pending:
            return state
        approval_id = pending["approval_id"]
        transcript = state.get("transcript", [])
        transcript.append(f"[approval] polling {approval_id} (up to {wait_s:.0f}s)…")
        status = client.poll_approval(approval_id, timeout_s=wait_s) if approval_id else "missing"
        transcript.append(f"[approval] {approval_id} -> {status}")
        new_state: AgentState = {**state, "transcript": transcript, "pending_approval": None}
        if status == "approved":
            # Re-issue the same call; the PDP will now see the approval and ALLOW.
            new_state["next_tool_call"] = pending["tool_call"]
        else:
            # Treat as denial for downstream reasoning.
            new_state["next_tool_call"] = None
            if state.get("mode") == "llm" and provider is not None:
                new_state["messages"] = provider.append_tool_result(
                    state.get("messages") or [],
                    tool_call=pending["tool_call"],
                    result_text=f"approval {status}",
                    is_error=True,
                )
        return new_state
    return node


# ---------------------------------------------------------------------------
# Routing
# ---------------------------------------------------------------------------
def _route_after_reflect(state: AgentState) -> str:
    if state.get("next_tool_call"):
        return "execute"
    return "done"


def _route_after_execute(state: AgentState) -> str:
    if state.get("pending_approval"):
        return "wait_for_approval"
    if state.get("iter", 0) >= state.get("max_iters", 25):
        return "done"
    return "reflect"


def _route_after_wait(state: AgentState) -> str:
    if state.get("next_tool_call"):
        return "execute"
    return "reflect"


# ---------------------------------------------------------------------------
# Public factory
# ---------------------------------------------------------------------------
@dataclass
class AutopilotConfig:
    proxy_url: str
    api_key: str
    agent_id: str = "sre-autopilot"
    pdp_url: str | None = None
    model: str | None = None              # provider-default if None
    provider: str | None = None           # "anthropic" | "google" | None (auto-detect)
    approval_wait_s: float = 120.0
    max_iters: int = 25


def build_autopilot(cfg: AutopilotConfig):
    """Build the LangGraph runnable + the underlying MCP client.

    Returns ``(graph, client)``. Callers are responsible for closing the
    client when finished.
    """
    client = ArbiterMcpClient(
        proxy_url=cfg.proxy_url,
        api_key=cfg.api_key,
        agent_id=cfg.agent_id,
        pdp_url=cfg.pdp_url,
    )

    # Lazily resolve a provider — scripted-mode scenarios pass no API key and
    # this stays None, which is fine; the reflect node only requires one in
    # LLM mode.
    provider = get_provider(name=cfg.provider, model=cfg.model)

    g = StateGraph(AgentState)
    g.add_node("discover", _make_discover_tools(client))
    g.add_node("reflect", _make_reflect(client, provider))
    g.add_node("execute", _make_execute(client, provider))
    g.add_node("wait_for_approval", _make_wait_for_approval(client, provider, cfg.approval_wait_s))

    g.set_entry_point("discover")
    g.add_edge("discover", "reflect")
    g.add_conditional_edges("reflect", _route_after_reflect, {"execute": "execute", "done": END})
    g.add_conditional_edges(
        "execute",
        _route_after_execute,
        {"wait_for_approval": "wait_for_approval", "reflect": "reflect", "done": END},
    )
    g.add_conditional_edges(
        "wait_for_approval",
        _route_after_wait,
        {"execute": "execute", "reflect": "reflect"},
    )
    return g.compile(), client


def summarize_governance(events: list[GovernanceEvent]) -> dict:
    """Produce a quick analyst-friendly summary of governance events."""
    counts: dict[str, int] = {}
    latencies: list[float] = []
    by_action: dict[str, dict] = {}
    for ev in events:
        counts[ev.verdict] = counts.get(ev.verdict, 0) + 1
        if ev.latency_ms is not None:
            latencies.append(ev.latency_ms)
        a = by_action.setdefault(ev.action, {"calls": 0, "verdicts": {}})
        a["calls"] += 1
        a["verdicts"][ev.verdict] = a["verdicts"].get(ev.verdict, 0) + 1
    latencies.sort()

    def pct(p: float) -> float | None:
        if not latencies:
            return None
        k = max(0, min(len(latencies) - 1, int(round((p / 100.0) * (len(latencies) - 1)))))
        return round(latencies[k], 2)

    return {
        "total_decisions": len(events),
        "by_verdict": counts,
        "by_action": by_action,
        "latency_ms": {
            "count": len(latencies),
            "p50": pct(50),
            "p95": pct(95),
            "p99": pct(99),
            "max": round(latencies[-1], 2) if latencies else None,
        },
        "events": [_ev_to_dict(e) for e in events],
    }
