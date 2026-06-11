"""Runtime policy model + loader (stdlib + PyYAML only).

This is the *evaluation form* of a policy. It is intentionally compatible with
the production pydantic schema (packages/policy/arbiter_policy/schema.py) for the
fields they share, and adds the MVP2 extensions that the new layers consume:

    rules[].action_glob   : "stripe.read_*" style action matching
    rules[].limit         : { calls_per_min, calls_per_day, sum_per_day:{field,max} }
    detect                : top-level secret/PII detection config

Rules are validated at load time — including regex safety (P1.2) — so activation
fails loudly rather than the hot path failing later.
"""
from __future__ import annotations

import fnmatch
from dataclasses import dataclass, field
from typing import Any

import yaml

from arbiter_runtime.conditions import (
    OPERATORS,
    PolicyValidationError,
    validate_pattern,
)
from arbiter_runtime.context import Decision

VALID_VERDICTS = {d.value for d in Decision}


@dataclass
class Limit:
    calls_per_min: int | None = None
    calls_per_day: int | None = None
    sum_field: str | None = None      # e.g. "params.amount"
    sum_per_day_max: float | None = None


@dataclass
class Rule:
    name: str
    when: list[dict[str, Any]] = field(default_factory=list)
    action_glob: str | None = None
    verdict: str = "DENY"
    reason: str = ""
    transform: dict[str, Any] | None = None
    limit: Limit | None = None


@dataclass
class DetectConfig:
    enabled: bool = False
    on: str = "DENY"             # DENY | TRANSFORM (redact)
    categories: list[str] = field(default_factory=list)  # empty => all


@dataclass
class RuntimePolicy:
    version: str
    rules: list[Rule]
    detect: DetectConfig = field(default_factory=DetectConfig)
    mode: str = "enforce"        # monitor | shadow | enforce (docs 02 §7)

    def matches_action(self, rule: Rule, action: str) -> bool:
        if rule.action_glob is not None:
            return fnmatch.fnmatchcase(action, rule.action_glob)
        return True


def _parse_limit(raw: dict[str, Any], rule_name: str) -> Limit:
    sum_field = None
    sum_max = None
    if "sum_per_day" in raw:
        sp = raw["sum_per_day"]
        if not isinstance(sp, dict) or "field" not in sp or "max" not in sp:
            raise PolicyValidationError(
                f"rule '{rule_name}': sum_per_day requires {{field, max}}"
            )
        sum_field = str(sp["field"])
        sum_max = float(sp["max"])
    return Limit(
        calls_per_min=raw.get("calls_per_min"),
        calls_per_day=raw.get("calls_per_day"),
        sum_field=sum_field,
        sum_per_day_max=sum_max,
    )


def _parse_rule(raw: dict[str, Any]) -> Rule:
    name = raw.get("name")
    if not name:
        raise PolicyValidationError("every rule needs a name")
    verdict = raw.get("verdict", "DENY")
    if verdict not in VALID_VERDICTS:
        raise PolicyValidationError(f"rule '{name}': bad verdict {verdict!r}")

    when = raw.get("when", []) or []
    for cond in when:
        op = cond.get("op")
        if op not in OPERATORS:
            raise PolicyValidationError(f"rule '{name}': unknown op {op!r}")
        if op == "matches":
            validate_pattern(str(cond.get("value", "")))

    if verdict == "TRANSFORM" and not raw.get("transform"):
        raise PolicyValidationError(f"rule '{name}': TRANSFORM needs a transform map")

    limit = None
    if "limit" in raw:
        limit = _parse_limit(raw["limit"], name)

    return Rule(
        name=name,
        when=when,
        action_glob=raw.get("action_glob"),
        verdict=verdict,
        reason=raw.get("reason", ""),
        transform=raw.get("transform"),
        limit=limit,
    )


def load_policy(text: str) -> RuntimePolicy:
    data = yaml.safe_load(text)
    if not isinstance(data, dict):
        raise PolicyValidationError("policy must be a mapping")
    raw_rules = data.get("rules")
    if not raw_rules or not isinstance(raw_rules, list):
        raise PolicyValidationError("policy needs a non-empty 'rules' list")

    rules = [_parse_rule(r) for r in raw_rules]

    det = data.get("detect", {}) or {}
    detect = DetectConfig(
        enabled=bool(det.get("enabled", False)),
        on=det.get("on", "DENY"),
        categories=det.get("categories", []) or [],
    )
    if detect.on not in ("DENY", "TRANSFORM"):
        raise PolicyValidationError("detect.on must be DENY or TRANSFORM")

    mode = data.get("mode", "enforce")
    if mode not in ("monitor", "shadow", "enforce"):
        raise PolicyValidationError("mode must be monitor | shadow | enforce")

    return RuntimePolicy(
        version=str(data.get("version", "v1")),
        rules=rules,
        detect=detect,
        mode=mode,
    )
