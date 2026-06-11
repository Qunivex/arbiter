"""Secret / PII detection on tool-call params (Build Plan P2.2).

Stops the exfiltration pattern: an *allowed* tool (send_email, http_request)
carrying a credit-card number, AWS key, or SSN out to a third party. Per policy,
a hit is either DENY or TRANSFORM (redact the value before it reaches upstream
*and* before it is persisted to the audit log — so the audit log never becomes
the secret store, docs/00_ASSESSMENT §A8).

Detectors are deliberately conservative regexes + structural checks (Luhn for
cards, entropy for opaque secrets). False positives are visible in the sim
report so the policy author can tune. Production would add a measured corpus.
"""
from __future__ import annotations

import math
import re
from dataclasses import dataclass
from typing import Any

REDACTION = "[REDACTED]"


@dataclass
class Finding:
    category: str
    field_path: str
    sample: str  # already masked


def _luhn_ok(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = ord(ch) - 48
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


_CARD_RE = re.compile(r"\b(?:\d[ -]?){13,19}\b")
_AWS_KEY_RE = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PRIVKEY_RE = re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")
# Opaque high-entropy tokens (api keys, secrets) that escape the named patterns.
_TOKEN_CANDIDATE_RE = re.compile(r"\b[A-Za-z0-9_\-]{24,}\b")

ALL_CATEGORIES = [
    "credit_card",
    "aws_secret_key",
    "jwt",
    "ssn",
    "private_key",
    "email",
    "high_entropy_secret",
]


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts: dict[str, int] = {}
    for c in s:
        counts[c] = counts.get(c, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _scan_string(value: str, categories: set[str]) -> list[str]:
    hits: list[str] = []

    def on(cat: str) -> bool:
        return not categories or cat in categories

    if on("private_key") and _PRIVKEY_RE.search(value):
        hits.append("private_key")
    if on("aws_secret_key") and _AWS_KEY_RE.search(value):
        hits.append("aws_secret_key")
    if on("jwt") and _JWT_RE.search(value):
        hits.append("jwt")
    if on("ssn") and _SSN_RE.search(value):
        hits.append("ssn")
    if on("credit_card"):
        for m in _CARD_RE.finditer(value):
            digits = re.sub(r"[ -]", "", m.group())
            if 13 <= len(digits) <= 19 and _luhn_ok(digits):
                hits.append("credit_card")
                break
    if on("email") and _EMAIL_RE.search(value):
        hits.append("email")
    if on("high_entropy_secret"):
        for m in _TOKEN_CANDIDATE_RE.finditer(value):
            tok = m.group()
            if _shannon_entropy(tok) >= 3.5 and not tok.isdigit():
                hits.append("high_entropy_secret")
                break

    return hits


def scan(params: dict[str, Any], categories: list[str] | None = None) -> list[Finding]:
    """Walk params recursively; return findings (deduplicated per field+category)."""
    cats = set(categories or [])
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()

    def walk(node: Any, path: str) -> None:
        if isinstance(node, str):
            for cat in _scan_string(node, cats):
                key = (path, cat)
                if key not in seen:
                    seen.add(key)
                    findings.append(Finding(cat, path, _mask(node)))
        elif isinstance(node, dict):
            for k, v in node.items():
                walk(v, f"{path}.{k}" if path else str(k))
        elif isinstance(node, (list, tuple)):
            for i, v in enumerate(node):
                walk(v, f"{path}[{i}]")

    walk(params, "params")
    return findings


def _mask(value: str) -> str:
    v = value.strip()
    if len(v) <= 8:
        return REDACTION
    return f"{v[:2]}…{v[-2:]} ({len(v)} chars)"


def redact(params: dict[str, Any], findings: list[Finding]) -> dict[str, Any]:
    """Return a copy of params with every flagged field replaced by [REDACTED]."""
    flagged = {f.field_path for f in findings}
    import copy

    out = copy.deepcopy(params)

    def walk(node: Any, path: str) -> Any:
        if path in flagged and isinstance(node, str):
            return REDACTION
        if isinstance(node, dict):
            return {
                k: walk(v, f"{path}.{k}" if path else str(k)) for k, v in node.items()
            }
        if isinstance(node, list):
            return [walk(v, f"{path}[{i}]") for i, v in enumerate(node)]
        return node

    return walk(out, "params")
