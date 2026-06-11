"""Policy linter — static checks at upload time.

Errors block activation; warnings show in the editor. Lints:

  E_PARSE          policy does not parse / validate (everything else needs a parse)
  E_NO_DEFAULT     no catch-all rule — relies on implicit default-deny (warning,
                   explicit is better than implicit for a security artifact)
  E_UNREACHABLE    rule shadowed by an earlier rule that matches a superset
  W_BROAD_ALLOW    ALLOW with no conditions and no action filter (allows everything)
  W_UNGUARDED_TRANSFORM  TRANSFORM with no conditions (rewrites every call)
  W_MONITOR_MODE   policy is in monitor mode (never blocks) — fine, but loud
"""
from __future__ import annotations

from dataclasses import dataclass

from arbiter.engine.conditions import PolicyValidationError
from arbiter.engine.policy import Policy, Rule, load_policy


@dataclass
class LintFinding:
    level: str        # "error" | "warning"
    code: str
    rule: str         # rule name or "" for policy-level findings
    message: str

    def as_dict(self) -> dict[str, str]:
        return {"level": self.level, "code": self.code, "rule": self.rule,
                "message": self.message}


def _is_catch_all(rule: Rule) -> bool:
    return rule.actions is None and rule.action_glob is None and not rule.when


def _shadows(earlier: Rule, later: Rule) -> bool:
    """Conservative reachability: an earlier unconditional rule shadows a later
    rule when its action filter covers the later rule's. We only claim shadowing
    when we are sure — false 'unreachable' errors destroy trust in the linter."""
    if earlier.when:
        return False
    if earlier.actions is None and earlier.action_glob is None:
        return True
    if earlier.actions is not None and later.actions is not None:
        return set(later.actions) <= set(earlier.actions)
    if earlier.action_glob is not None and later.actions is not None:
        import fnmatch
        return all(fnmatch.fnmatchcase(a, earlier.action_glob) for a in later.actions)
    if earlier.action_glob is not None and earlier.action_glob == later.action_glob:
        return True
    return False


def lint_policy(policy: Policy) -> list[LintFinding]:
    findings: list[LintFinding] = []

    if policy.mode == "monitor":
        findings.append(LintFinding(
            "warning", "W_MONITOR_MODE", "",
            "policy is in monitor mode: nothing is blocked, would-be verdicts are recorded",
        ))

    has_default = any(_is_catch_all(r) for r in policy.rules)
    if not has_default:
        findings.append(LintFinding(
            "warning", "E_NO_DEFAULT", "",
            "no catch-all rule; unmatched actions fall to the implicit default DENY "
            "— add an explicit `default: DENY` rule so intent is visible",
        ))

    for i, rule in enumerate(policy.rules):
        if rule.verdict == "ALLOW" and _is_catch_all(rule):
            findings.append(LintFinding(
                "warning", "W_BROAD_ALLOW", rule.name,
                "ALLOW with no conditions and no action filter allows every action",
            ))
        if rule.verdict == "TRANSFORM" and not rule.when and rule.actions is None \
                and rule.action_glob is None:
            findings.append(LintFinding(
                "warning", "W_UNGUARDED_TRANSFORM", rule.name,
                "TRANSFORM with no conditions rewrites every call",
            ))
        for earlier in policy.rules[:i]:
            if _shadows(earlier, rule):
                findings.append(LintFinding(
                    "error", "E_UNREACHABLE", rule.name,
                    f"rule is unreachable: shadowed by earlier rule '{earlier.name}'",
                ))
                break
    return findings


def lint_source(source: str) -> tuple[list[LintFinding], Policy | None]:
    """Lint raw YAML/JSON. Parse failures come back as a single E_PARSE error."""
    try:
        policy = load_policy(source)
    except PolicyValidationError as exc:
        return [LintFinding("error", "E_PARSE", "", str(exc))], None
    return lint_policy(policy), policy
