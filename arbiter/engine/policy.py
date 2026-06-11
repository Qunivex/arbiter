"""Policy model, loader, and validation.

A policy is YAML (or JSON) with this shape — every block beyond `rules` is
optional, so the five-minute quickstart stays five minutes:

    version: "v1"
    mode: enforce            # enforce | monitor  (monitor never blocks, only records)
    rules:
      - name: allow_reads
        action_glob: "crm.read_*"        # glob on the action name
        verdict: ALLOW

      - name: cap_refunds
        action: payments.refund          # exact action (string or list)
        when:                            # implicit AND; any/all/not groups allowed
          - field: params.amount
            op: gt
            value: 500
        verdict: TRANSFORM
        transform:
          amount: {op: clamp_max, value: 500}   # or a scalar to set outright

      - name: approve_payouts
        action: payments.payout
        verdict: REQUIRE_APPROVAL
        require_approval: {timeout_minutes: 30, grant_ttl_seconds: 600}

      - name: rate_limit_email
        action: email.send
        verdict: ALLOW
        limit: {calls_per_min: 10, sum_per_day: {field: params.amount, max: 5000}}

      - name: default
        verdict: DENY

    detect:                  # content layer — secrets/PII in params
      enabled: true
      on: DENY               # DENY | TRANSFORM (redact)
      categories: [credit_card, aws_secret_key, private_key]

    behavior:                # behavioral layer — novel/spiking destructive actions
      enabled: true
      watch: ["*.delete_*", "*payout*"]
      novel_action: REQUIRE_APPROVAL
      spike: {window_seconds: 300, max_calls: 25, escalate: REQUIRE_APPROVAL}

    response:                # response inspection — fields rooted at result.*
      detect: {enabled: true, on: TRANSFORM}
      rules:
        - name: cap_result_size
          when: [{field: result.size, op: gt, value: 100000}]
          verdict: DENY

Rules evaluate top-to-bottom; first match wins; no match => DENY (fail-closed).
"""
from __future__ import annotations

import fnmatch
import json
from dataclasses import dataclass, field
from typing import Any

from arbiter.engine.conditions import PolicyValidationError, validate_condition
from arbiter.engine.content import ALL_CATEGORIES

VALID_VERDICTS = {"ALLOW", "DENY", "TRANSFORM", "REQUIRE_APPROVAL"}
VALID_MODES = {"enforce", "monitor"}
MAX_POLICY_BYTES = 256 * 1024


@dataclass
class Limit:
    calls_per_min: int | None = None
    calls_per_day: int | None = None
    sum_field: str | None = None       # e.g. "params.amount"
    sum_per_day_max: float | None = None


@dataclass
class RequireApproval:
    timeout_minutes: int = 30
    grant_ttl_seconds: int = 600       # how long an approval grant stays usable


@dataclass
class Rule:
    name: str
    actions: list[str] | None = None   # exact action names, None = any
    action_glob: str | None = None
    when: list[dict[str, Any]] = field(default_factory=list)
    verdict: str = "DENY"
    reason: str = ""
    transform: dict[str, Any] | None = None
    require_approval: RequireApproval | None = None
    limit: Limit | None = None

    def matches_action(self, action: str) -> bool:
        if self.actions is not None and action not in self.actions:
            return False
        if self.action_glob is not None and not fnmatch.fnmatchcase(action, self.action_glob):
            return False
        return True


@dataclass
class DetectConfig:
    enabled: bool = False
    on: str = "DENY"                   # DENY | TRANSFORM (redact)
    categories: list[str] = field(default_factory=list)


@dataclass
class Spike:
    window_seconds: int = 300
    max_calls: int = 25
    escalate: str = "REQUIRE_APPROVAL"  # REQUIRE_APPROVAL | DENY


@dataclass
class BehaviorConfig:
    enabled: bool = False
    watch: list[str] = field(default_factory=list)   # action globs to watch
    novel_action: str | None = None                  # escalation for first-ever-seen watched action
    spike: Spike | None = None


@dataclass
class ResponseConfig:
    detect: DetectConfig = field(default_factory=DetectConfig)
    rules: list[Rule] = field(default_factory=list)

    @property
    def enabled(self) -> bool:
        return self.detect.enabled or bool(self.rules)


@dataclass
class Policy:
    version: str
    rules: list[Rule]
    mode: str = "enforce"
    detect: DetectConfig = field(default_factory=DetectConfig)
    behavior: BehaviorConfig = field(default_factory=BehaviorConfig)
    response: ResponseConfig = field(default_factory=ResponseConfig)


# ── parsing ───────────────────────────────────────────────────────────────────

def _parse_limit(raw: Any, where: str) -> Limit:
    if not isinstance(raw, dict):
        raise PolicyValidationError(f"{where}: limit must be a mapping")
    sum_field = sum_max = None
    if "sum_per_day" in raw:
        sp = raw["sum_per_day"]
        if not isinstance(sp, dict) or "field" not in sp or "max" not in sp:
            raise PolicyValidationError(f"{where}: sum_per_day requires {{field, max}}")
        sum_field, sum_max = str(sp["field"]), float(sp["max"])
    for k in ("calls_per_min", "calls_per_day"):
        if raw.get(k) is not None and (not isinstance(raw[k], int) or raw[k] <= 0):
            raise PolicyValidationError(f"{where}: {k} must be a positive integer")
    return Limit(
        calls_per_min=raw.get("calls_per_min"),
        calls_per_day=raw.get("calls_per_day"),
        sum_field=sum_field,
        sum_per_day_max=sum_max,
    )


def _parse_transform(raw: Any, where: str) -> dict[str, Any]:
    if not isinstance(raw, dict) or not raw:
        raise PolicyValidationError(f"{where}: transform must be a non-empty mapping")
    for key, spec in raw.items():
        if isinstance(spec, dict):
            op = spec.get("op")
            if op not in ("set", "clamp_max", "clamp_min", "remove"):
                raise PolicyValidationError(
                    f"{where}: transform '{key}': op must be set|clamp_max|clamp_min|remove"
                )
            if op != "remove" and "value" not in spec:
                raise PolicyValidationError(f"{where}: transform '{key}': missing value")
    return raw


def _parse_rule(raw: dict[str, Any], idx: int) -> Rule:
    name = raw.get("name")
    if not name or not isinstance(name, str):
        raise PolicyValidationError(f"rules[{idx}]: every rule needs a name")
    where = f"rule '{name}'"

    known = {"name", "action", "action_glob", "when", "verdict", "reason",
             "transform", "require_approval", "limit"}
    unknown = set(raw) - known
    if unknown:
        raise PolicyValidationError(f"{where}: unknown keys {sorted(unknown)}")

    verdict = raw.get("verdict", "DENY")
    if verdict not in VALID_VERDICTS:
        raise PolicyValidationError(f"{where}: bad verdict {verdict!r}")

    actions: list[str] | None = None
    if "action" in raw:
        a = raw["action"]
        actions = [a] if isinstance(a, str) else list(a)
        if not actions or not all(isinstance(x, str) for x in actions):
            raise PolicyValidationError(f"{where}: action must be a string or list of strings")

    when = raw.get("when") or []
    if not isinstance(when, list):
        raise PolicyValidationError(f"{where}: when must be a list")
    for i, cond in enumerate(when):
        validate_condition(cond, f"{where}.when[{i}]")

    transform = None
    if verdict == "TRANSFORM":
        transform = _parse_transform(raw.get("transform"), where)
    elif raw.get("transform") is not None:
        raise PolicyValidationError(f"{where}: transform only allowed with verdict TRANSFORM")

    approval = None
    if verdict == "REQUIRE_APPROVAL":
        ra = raw.get("require_approval") or {}
        approval = RequireApproval(
            timeout_minutes=int(ra.get("timeout_minutes", 30)),
            grant_ttl_seconds=int(ra.get("grant_ttl_seconds", 600)),
        )
        if not (0 < approval.timeout_minutes <= 1440):
            raise PolicyValidationError(f"{where}: timeout_minutes must be 1..1440")

    limit = _parse_limit(raw["limit"], where) if "limit" in raw else None

    return Rule(
        name=name, actions=actions, action_glob=raw.get("action_glob"),
        when=when, verdict=verdict, reason=raw.get("reason", ""),
        transform=transform, require_approval=approval, limit=limit,
    )


def _parse_detect(raw: Any, where: str = "detect") -> DetectConfig:
    raw = raw or {}
    if not isinstance(raw, dict):
        raise PolicyValidationError(f"{where} must be a mapping")
    # YAML 1.1 parses the bare key `on` as boolean True ("the Norway problem").
    raw = {("on" if k is True else k): v for k, v in raw.items()}
    cfg = DetectConfig(
        enabled=bool(raw.get("enabled", False)),
        on=raw.get("on", "DENY"),
        categories=list(raw.get("categories", []) or []),
    )
    if cfg.on not in ("DENY", "TRANSFORM"):
        raise PolicyValidationError(f"{where}.on must be DENY or TRANSFORM")
    bad = [c for c in cfg.categories if c not in ALL_CATEGORIES]
    if bad:
        raise PolicyValidationError(
            f"{where}.categories: unknown {bad}; valid: {ALL_CATEGORIES}"
        )
    return cfg


def _parse_behavior(raw: Any) -> BehaviorConfig:
    raw = raw or {}
    if not isinstance(raw, dict):
        raise PolicyValidationError("behavior must be a mapping")
    spike = None
    if raw.get("spike"):
        sp = raw["spike"]
        spike = Spike(
            window_seconds=int(sp.get("window_seconds", 300)),
            max_calls=int(sp.get("max_calls", 25)),
            escalate=sp.get("escalate", "REQUIRE_APPROVAL"),
        )
        if spike.escalate not in ("REQUIRE_APPROVAL", "DENY"):
            raise PolicyValidationError("behavior.spike.escalate must be REQUIRE_APPROVAL or DENY")
    novel = raw.get("novel_action")
    if novel is not None and novel not in ("REQUIRE_APPROVAL", "DENY"):
        raise PolicyValidationError("behavior.novel_action must be REQUIRE_APPROVAL or DENY")
    return BehaviorConfig(
        enabled=bool(raw.get("enabled", False)),
        watch=list(raw.get("watch", []) or []),
        novel_action=novel,
        spike=spike,
    )


def parse_policy(data: dict[str, Any]) -> Policy:
    if not isinstance(data, dict):
        raise PolicyValidationError("policy must be a mapping")
    known = {"version", "mode", "rules", "detect", "behavior", "response"}
    unknown = set(data) - known
    if unknown:
        raise PolicyValidationError(f"unknown top-level keys {sorted(unknown)}")

    raw_rules = data.get("rules")
    if not raw_rules or not isinstance(raw_rules, list):
        raise PolicyValidationError("policy needs a non-empty 'rules' list")
    rules = [_parse_rule(r, i) for i, r in enumerate(raw_rules)]

    names = [r.name for r in rules]
    dupes = {n for n in names if names.count(n) > 1}
    if dupes:
        raise PolicyValidationError(f"duplicate rule names: {sorted(dupes)}")

    mode = data.get("mode", "enforce")
    if mode not in VALID_MODES:
        raise PolicyValidationError(f"mode must be one of {sorted(VALID_MODES)}")

    resp_raw = data.get("response") or {}
    response = ResponseConfig(
        detect=_parse_detect(resp_raw.get("detect"), "response.detect"),
        rules=[_parse_rule(r, i) for i, r in enumerate(resp_raw.get("rules", []) or [])],
    )

    return Policy(
        version=str(data.get("version", "v1")),
        rules=rules,
        mode=mode,
        detect=_parse_detect(data.get("detect")),
        behavior=_parse_behavior(data.get("behavior")),
        response=response,
    )


def load_policy(source: str) -> Policy:
    """Parse a policy from YAML or JSON text. Raises PolicyValidationError."""
    if len(source.encode()) > MAX_POLICY_BYTES:
        raise PolicyValidationError(f"policy too large (>{MAX_POLICY_BYTES // 1024} KB)")
    data = _load_data(source)
    return parse_policy(data)


def _load_data(source: str) -> dict[str, Any]:
    stripped = source.lstrip()
    if stripped.startswith("{"):
        try:
            return json.loads(source)
        except json.JSONDecodeError as exc:
            raise PolicyValidationError(f"invalid JSON: {exc}") from exc
    try:
        import yaml
    except ImportError as exc:  # pragma: no cover
        raise PolicyValidationError(
            "PyYAML not installed — install it (`pip install pyyaml`) or use JSON policies"
        ) from exc
    try:
        data = yaml.safe_load(source)
    except yaml.YAMLError as exc:
        raise PolicyValidationError(f"invalid YAML: {exc}") from exc
    if not isinstance(data, dict):
        raise PolicyValidationError("policy must be a YAML mapping")
    return data


# ── transforms ────────────────────────────────────────────────────────────────

def apply_transform(params: dict[str, Any], transform: dict[str, Any]) -> dict[str, Any]:
    """Apply a transform map to params. Keys may be dot-paths into nested dicts.
    Values are scalars (set) or {op: set|clamp_max|clamp_min|remove, value}."""
    out = json.loads(json.dumps(params))  # cheap deep copy of JSON-shaped data

    for key, spec in transform.items():
        parts = key.split(".")
        node = out
        for part in parts[:-1]:
            if not isinstance(node.get(part), dict):
                node[part] = {}
            node = node[part]
        leaf = parts[-1]

        if isinstance(spec, dict):
            op, value = spec.get("op"), spec.get("value")
            current = node.get(leaf)
            if op == "remove":
                node.pop(leaf, None)
            elif op == "clamp_max":
                node[leaf] = min(current, value) if _comparable(current, value) else value
            elif op == "clamp_min":
                node[leaf] = max(current, value) if _comparable(current, value) else value
            else:  # set
                node[leaf] = value
        else:
            node[leaf] = spec
    return out


def _comparable(a, b) -> bool:
    try:
        a < b  # noqa: B015
        return True
    except TypeError:
        return False
