"""DecisionEngine — the layered decision chain.

Order, each layer able to short-circuit:

    0 freeze    -> emergency stop overrides everything (and ignores mode)
    1 rules     -> first-match policy (hardened, crash-proof, traceable)
    2 limits    -> sliding-window rate / spend caps on the matched rule
    3 content   -> secret / PII detection on params
    4 behavior  -> novel/spiking watched actions escalate to a human

Every layer is timed; timings ride along on the verdict so latency is
attributable per layer. In `monitor` mode the engine computes the real verdict,
records it in `would_decision`, but returns ALLOW — observe first, then enforce.

The engine is pure computation: no I/O, no database, no clock other than
ctx.now. State (counters, baselines, freezes) is injected behind protocols.
"""
from __future__ import annotations

import time
from typing import Any

from arbiter.engine.behavior import BehaviorLayer
from arbiter.engine.conditions import evaluate_condition
from arbiter.engine.content import redact, scan
from arbiter.engine.context import Ctx, Decision, LayerTiming, RuleTrace, Verdict
from arbiter.engine.freeze import FreezeRegistry
from arbiter.engine.limits import LimitLayer
from arbiter.engine.policy import Policy, Rule, apply_transform


class _Timer:
    def __init__(self, name: str, sink: list[LayerTiming]) -> None:
        self.name, self.sink = name, sink

    def __enter__(self) -> "_Timer":
        self._t0 = time.perf_counter()
        return self

    def __exit__(self, *exc: object) -> None:
        self.sink.append(LayerTiming(self.name, (time.perf_counter() - self._t0) * 1_000_000))


class DecisionEngine:
    def __init__(
        self,
        *,
        freeze: FreezeRegistry | None = None,
        limits: LimitLayer | None = None,
        behavior: BehaviorLayer | None = None,
    ) -> None:
        self.freeze = freeze or FreezeRegistry()
        self.limits = limits or LimitLayer()
        self.behavior = behavior or BehaviorLayer()

    # ── request path ──────────────────────────────────────────────────────────

    def decide(self, policy: Policy, ctx: Ctx, *, explain: bool = False) -> Verdict:
        timings: list[LayerTiming] = []
        trace: list[RuleTrace] | None = [] if explain else None

        # Layer 0 — freeze. Ignores mode: an incident is an incident.
        with _Timer("freeze", timings):
            frozen = self.freeze.check(
                tenant_id=ctx.tenant_id, agent_id=ctx.agent_id, api_key_id=ctx.api_key_id
            )
        if frozen is not None:
            return self._finish(
                Verdict(
                    Decision.DENY,
                    f"FROZEN ({frozen.scope.value}): {frozen.reason}",
                    matched_layer="freeze",
                ),
                policy, timings, trace, monitorable=False,
            )

        # Layer 1 — rules (first match wins; no match => DENY).
        with _Timer("rules", timings):
            rule, verdict = self._rules_layer(policy, ctx, trace)
        if verdict.decision in (Decision.DENY, Decision.REQUIRE_APPROVAL):
            return self._finish(verdict, policy, timings, trace)

        # Layer 2 — limits (only when the matched rule declares one).
        with _Timer("limits", timings):
            if rule is not None and rule.limit is not None:
                ok, reason = self.limits.check(ctx, rule.limit)
                if not ok:
                    v = Verdict(Decision.DENY, reason,
                                matched_layer="limits", matched_rule=rule.name)
                    return self._finish(v, policy, timings, trace)

        # Layer 3 — content (secrets / PII in params).
        with _Timer("content", timings):
            if policy.detect.enabled:
                findings = scan(ctx.params, policy.detect.categories)
                if findings:
                    cats = sorted({f.category for f in findings})
                    fields = sorted({f.field_path for f in findings})
                    if policy.detect.on == "DENY":
                        v = Verdict(
                            Decision.DENY,
                            f"blocked: sensitive data in params ({', '.join(cats)})",
                            matched_layer="content",
                            matched_rule=verdict.matched_rule,
                            findings=fields,
                        )
                        return self._finish(v, policy, timings, trace)
                    verdict = Verdict(
                        Decision.TRANSFORM,
                        f"redacted sensitive data ({', '.join(cats)})",
                        matched_layer="content",
                        matched_rule=verdict.matched_rule,
                        transformed_params=redact(
                            verdict.transformed_params or ctx.params, findings
                        ),
                        findings=fields,
                    )

        # Layer 4 — behavior (novel / spiking watched actions).
        with _Timer("behavior", timings):
            escalate, reason = self.behavior.check(ctx, policy.behavior)
            if escalate is not None:
                v = Verdict(Decision(escalate), reason,
                            matched_layer="behavior", matched_rule=verdict.matched_rule)
                return self._finish(v, policy, timings, trace)

        return self._finish(verdict, policy, timings, trace)

    def _rules_layer(
        self, policy: Policy, ctx: Ctx, trace: list[RuleTrace] | None
    ) -> tuple[Rule | None, Verdict]:
        for rule in policy.rules:
            if not rule.matches_action(ctx.action):
                if trace is not None:
                    trace.append(RuleTrace(rule.name, False,
                                           [{"field": "action", "op": "match",
                                             "expected": rule.actions or rule.action_glob,
                                             "actual": ctx.action, "passed": False}]))
                continue
            cond_trace: list[dict[str, Any]] | None = [] if trace is not None else None
            matched = all(evaluate_condition(c, ctx, cond_trace) for c in rule.when)
            if trace is not None:
                trace.append(RuleTrace(rule.name, matched, cond_trace or []))
            if not matched:
                continue
            return rule, self._verdict_from_rule(rule, ctx)
        return None, Verdict(Decision.DENY, "no matching rule (default deny)",
                             matched_layer="rules")

    def _verdict_from_rule(self, rule: Rule, ctx: Ctx) -> Verdict:
        if rule.verdict == "TRANSFORM":
            return Verdict(
                Decision.TRANSFORM,
                rule.reason or f"transformed by '{rule.name}'",
                matched_layer="rules",
                matched_rule=rule.name,
                transformed_params=apply_transform(ctx.params, rule.transform or {}),
            )
        return Verdict(
            Decision(rule.verdict),
            rule.reason or f"matched '{rule.name}'",
            matched_layer="rules",
            matched_rule=rule.name,
        )

    def _finish(
        self,
        verdict: Verdict,
        policy: Policy,
        timings: list[LayerTiming],
        trace: list[RuleTrace] | None,
        *,
        monitorable: bool = True,
    ) -> Verdict:
        verdict.timings = timings
        verdict.trace = trace
        verdict.policy_version = policy.version
        verdict.mode = policy.mode
        verdict.inspect_response = policy.response.enabled

        # Monitor mode: never block — record what would have happened, allow.
        if monitorable and policy.mode == "monitor" and not verdict.allowed:
            verdict.would_decision = verdict.decision.value
            verdict.decision = Decision.ALLOW
            verdict.reason = f"[monitor] would {verdict.would_decision}: {verdict.reason}"
        return verdict

    # ── response path ─────────────────────────────────────────────────────────

    def inspect_response(self, policy: Policy, ctx: Ctx, result: dict[str, Any]) -> Verdict:
        """Evaluate an upstream response before it reaches the model.
        Fields root at result.*; verdicts are ALLOW / TRANSFORM(redacted) / DENY."""
        timings: list[LayerTiming] = []
        rctx = Ctx(
            tenant_id=ctx.tenant_id, agent_id=ctx.agent_id, action=ctx.action,
            params=ctx.params, metadata=ctx.metadata, api_key_id=ctx.api_key_id,
            now=ctx.now, result=result,
        )
        verdict = Verdict(Decision.ALLOW, "response ok", matched_layer="response")

        with _Timer("response_rules", timings):
            for rule in policy.response.rules:
                if not rule.matches_action(ctx.action):
                    continue
                if rule.when and not all(evaluate_condition(c, rctx) for c in rule.when):
                    continue
                if rule.verdict == "DENY":
                    v = Verdict(Decision.DENY,
                                rule.reason or f"response blocked by '{rule.name}'",
                                matched_layer="response_rules", matched_rule=rule.name)
                    v.timings = timings
                    return self._finish(v, policy, timings, None)
                break  # first match wins; ALLOW/TRANSFORM fall through to detect

        with _Timer("response_content", timings):
            if policy.response.detect.enabled:
                findings = scan(result, policy.response.detect.categories, root="result")
                if findings:
                    cats = sorted({f.category for f in findings})
                    fields = sorted({f.field_path for f in findings})
                    if policy.response.detect.on == "DENY":
                        verdict = Verdict(
                            Decision.DENY,
                            f"blocked: sensitive data in response ({', '.join(cats)})",
                            matched_layer="response_content", findings=fields,
                        )
                    else:
                        verdict = Verdict(
                            Decision.TRANSFORM,
                            f"redacted sensitive data in response ({', '.join(cats)})",
                            matched_layer="response_content",
                            transformed_params=redact(result, findings, root="result"),
                            findings=fields,
                        )

        return self._finish(verdict, policy, timings, None)
