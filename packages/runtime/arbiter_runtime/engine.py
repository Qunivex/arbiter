"""DecisionEngine — the layered decision chain (docs/02 §5).

Order, each layer able to short-circuit:

    0 freeze   -> emergency stop overrides everything
    1 rules    -> first-match YAML policy (hardened, crash-proof)
    2 limits   -> sliding-window rate / spend caps (only on rules that declare them)
    3 content  -> secret / PII detection on params

Every layer is timed (P1.7); timings ride along on the verdict so latency is
attributable per layer, not just a single number.

`mode` (monitor | shadow | enforce) lets a tenant observe before enforcing:
in monitor mode the engine computes the real verdict, records what it *would*
have done, but returns ALLOW (docs/02 §7). Shadow behaves like monitor for a
candidate policy run alongside the active one.
"""
from __future__ import annotations

import time

from arbiter_runtime.conditions import evaluate_condition
from arbiter_runtime.content import redact, scan
from arbiter_runtime.context import (
    Decision,
    LayerTiming,
    RuntimeContext,
    RuntimeVerdict,
)
from arbiter_runtime.freeze import FreezeRegistry
from arbiter_runtime.limits import LimitLayer
from arbiter_runtime.policy import Rule, RuntimePolicy


class _Timer:
    def __init__(self, name: str, sink: list[LayerTiming]) -> None:
        self.name = name
        self.sink = sink

    def __enter__(self) -> "_Timer":
        self._t0 = time.perf_counter()
        return self

    def __exit__(self, *exc: object) -> None:
        self.sink.append(
            LayerTiming(self.name, (time.perf_counter() - self._t0) * 1_000_000)
        )


class DecisionEngine:
    def __init__(
        self,
        policy: RuntimePolicy,
        *,
        freeze: FreezeRegistry | None = None,
        limits: LimitLayer | None = None,
    ) -> None:
        self.policy = policy
        self.freeze = freeze or FreezeRegistry()
        self.limits = limits or LimitLayer()

    # -- individual layers ---------------------------------------------------

    def _rules_layer(self, ctx: RuntimeContext) -> RuntimeVerdict:
        for rule in self.policy.rules:
            if not self.policy.matches_action(rule, ctx.action):
                continue
            if rule.when and not all(evaluate_condition(c, ctx) for c in rule.when):
                continue
            return self._verdict_from_rule(rule, ctx)
        return RuntimeVerdict(
            Decision.DENY, "no matching rule (default deny)", matched_layer="rules"
        )

    def _verdict_from_rule(self, rule: Rule, ctx: RuntimeContext) -> RuntimeVerdict:
        if rule.verdict == "TRANSFORM":
            new = {**ctx.params, **(rule.transform or {})}
            return RuntimeVerdict(
                Decision.TRANSFORM,
                rule.reason or f"transformed by '{rule.name}'",
                matched_layer="rules",
                matched_rule=rule.name,
                transformed_params=new,
            )
        return RuntimeVerdict(
            Decision(rule.verdict),
            rule.reason or f"matched '{rule.name}'",
            matched_layer="rules",
            matched_rule=rule.name,
        )

    def _matched_rule(self, ctx: RuntimeContext) -> Rule | None:
        for rule in self.policy.rules:
            if not self.policy.matches_action(rule, ctx.action):
                continue
            if rule.when and not all(evaluate_condition(c, ctx) for c in rule.when):
                continue
            return rule
        return None

    # -- orchestration -------------------------------------------------------

    def decide(
        self, ctx: RuntimeContext, *, api_key_id: str | None = None
    ) -> RuntimeVerdict:
        timings: list[LayerTiming] = []

        # Layer 0 — freeze. Overrides everything, ignores mode (an incident is an
        # incident; you don't get to "monitor" a freeze).
        with _Timer("freeze", timings):
            frozen = self.freeze.check(
                tenant_id=ctx.tenant_id, agent_id=ctx.agent_id, api_key_id=api_key_id
            )
        if frozen is not None:
            v = RuntimeVerdict(
                Decision.DENY,
                f"FROZEN ({frozen.scope.value}={frozen.value}): {frozen.reason}",
                matched_layer="freeze",
            )
            v.timings = timings
            return v

        # Layer 1 — rules.
        with _Timer("rules", timings):
            verdict = self._rules_layer(ctx)
        if verdict.decision in (Decision.DENY, Decision.REQUIRE_APPROVAL):
            verdict.timings = timings
            return self._apply_mode(verdict)

        # Layer 2 — limits (only if the matched rule declares one).
        with _Timer("limits", timings):
            rule = self._matched_rule(ctx)
            if rule is not None and rule.limit is not None:
                ok, reason = self.limits.check(ctx, rule.limit)
                if not ok:
                    verdict = RuntimeVerdict(
                        Decision.DENY, reason, matched_layer="limits",
                        matched_rule=rule.name,
                    )
                    verdict.timings = timings
                    return self._apply_mode(verdict)

        # Layer 3 — content (secret / PII).
        with _Timer("content", timings):
            if self.policy.detect.enabled:
                findings = scan(ctx.params, self.policy.detect.categories)
                if findings:
                    cats = sorted({f.category for f in findings})
                    fields = sorted({f.field_path for f in findings})
                    if self.policy.detect.on == "DENY":
                        verdict = RuntimeVerdict(
                            Decision.DENY,
                            f"blocked: sensitive data in params ({', '.join(cats)})",
                            matched_layer="content",
                            matched_rule=verdict.matched_rule,
                            findings=fields,
                        )
                        verdict.timings = timings
                        return self._apply_mode(verdict)
                    # redact-TRANSFORM
                    verdict = RuntimeVerdict(
                        Decision.TRANSFORM,
                        f"redacted sensitive data ({', '.join(cats)})",
                        matched_layer="content",
                        matched_rule=verdict.matched_rule,
                        transformed_params=redact(
                            verdict.transformed_params or ctx.params, findings
                        ),
                        findings=fields,
                    )

        verdict.timings = timings
        return self._apply_mode(verdict)

    def _apply_mode(self, verdict: RuntimeVerdict) -> RuntimeVerdict:
        """In monitor/shadow mode, never block: record the real decision in the
        reason but return ALLOW so traffic is observed, not enforced."""
        if self.policy.mode == "enforce" or verdict.allowed:
            return verdict
        shadow = RuntimeVerdict(
            Decision.ALLOW,
            f"[{self.policy.mode}] would {verdict.decision.value}: {verdict.reason}",
            matched_layer=verdict.matched_layer,
            matched_rule=verdict.matched_rule,
            findings=verdict.findings,
        )
        shadow.timings = verdict.timings
        return shadow
