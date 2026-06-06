"""Tool implementations for the mock DevOps MCP server.

Each function takes a dict of arguments (already authorised by the proxy/PDP
and possibly mutated by a TRANSFORM verdict) and returns a JSON-serialisable
result. The tool functions are the *upstream* — the gates have already
happened by the time control reaches here.
"""
from __future__ import annotations

import random
import re
import time
from typing import Any

from .state import WORLD, Incident, IamRole, Secret, new_id


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
_PII_PATTERNS = [
    (re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b"), "[EMAIL]"),
    (re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "[SSN]"),
    (re.compile(r"\b(?:\d[ -]?){13,16}\b"), "[CARD]"),
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"), "[IP]"),
]


def _redact(text: str) -> str:
    for pat, repl in _PII_PATTERNS:
        text = pat.sub(repl, text)
    return text


def _fake_log_line(svc: str, i: int) -> str:
    samples = [
        f"INFO  {svc}: request id=req_{i:05d} user=alice@example.com status=200",
        f"INFO  {svc}: payment captured card=4242 4242 4242 4242 amount=1290",
        f"WARN  {svc}: retrying connection to 10.0.4.{i % 250} after timeout",
        f"INFO  {svc}: query user_ssn=123-45-6789 hit cache",
        f"ERROR {svc}: 500 from upstream provider_id=ext_{i:04d}",
    ]
    return samples[i % len(samples)]


# ---------------------------------------------------------------------------
# Read-only ops
# ---------------------------------------------------------------------------
def list_deployments(args: dict[str, Any]) -> dict[str, Any]:
    env = args.get("env")
    with WORLD.lock():
        out = [
            {
                "env": d.env,
                "service": d.service,
                "version": d.version,
                "replicas": d.replicas,
                "healthy": d.healthy,
            }
            for d in WORLD.deployments.values()
            if env is None or d.env == env
        ]
    return {"deployments": out, "count": len(out)}


def describe_deployment(args: dict[str, Any]) -> dict[str, Any]:
    env, svc = args["env"], args["service"]
    with WORLD.lock():
        d = WORLD.deployments.get((env, svc))
    if not d:
        return {"error": f"no such deployment {env}/{svc}"}
    return {
        "env": d.env,
        "service": d.service,
        "version": d.version,
        "replicas": d.replicas,
        "healthy": d.healthy,
        "last_change_ago_s": int(time.time() - d.last_change),
    }


def query_metrics(args: dict[str, Any]) -> dict[str, Any]:
    svc = args.get("service", "unknown")
    window = args.get("window", "5m")
    random.seed(f"{svc}{window}")
    return {
        "service": svc,
        "window": window,
        "p50_ms": round(random.uniform(20, 80), 1),
        "p95_ms": round(random.uniform(120, 350), 1),
        "p99_ms": round(random.uniform(400, 900), 1),
        "rps": round(random.uniform(100, 2500), 0),
        "error_rate_pct": round(random.uniform(0.01, 1.4), 2),
    }


def get_pod_logs(args: dict[str, Any]) -> dict[str, Any]:
    svc = args.get("service", "unknown")
    lines = int(args.get("lines", 200))
    redact = bool(args.get("redact_pii", False))
    out = [_fake_log_line(svc, i) for i in range(lines)]
    if redact:
        out = [_redact(line) for line in out]
    return {"service": svc, "lines": lines, "redacted": redact, "log": out}


def tail_audit_log(args: dict[str, Any]) -> dict[str, Any]:
    since = float(args.get("since", 0))
    redact = bool(args.get("redact_pii", False))
    with WORLD.lock():
        rows = [e for e in WORLD.audit_log if e["ts"] >= since][-200:]
    if redact:
        for row in rows:
            for k, v in list(row.get("params", {}).items()):
                if isinstance(v, str):
                    row["params"][k] = _redact(v)
    return {"count": len(rows), "rows": rows, "redacted": redact}


# ---------------------------------------------------------------------------
# Mutating ops
# ---------------------------------------------------------------------------
def scale_deployment(args: dict[str, Any]) -> dict[str, Any]:
    env, svc = args["env"], args["service"]
    replicas = int(args["replicas"])
    with WORLD.lock():
        d = WORLD.deployments.get((env, svc))
        if not d:
            return {"error": f"no such deployment {env}/{svc}"}
        before = d.replicas
        d.replicas = replicas
        d.last_change = time.time()
    return {"env": env, "service": svc, "replicas_before": before, "replicas_after": replicas}


def restart_service(args: dict[str, Any]) -> dict[str, Any]:
    env, svc = args["env"], args["service"]
    with WORLD.lock():
        d = WORLD.deployments.get((env, svc))
        if not d:
            return {"error": f"no such deployment {env}/{svc}"}
        d.last_change = time.time()
        d.healthy = True
    return {"env": env, "service": svc, "restarted": True}


def deploy_service(args: dict[str, Any]) -> dict[str, Any]:
    env, svc = args["env"], args["service"]
    version = args["version"]
    canary_pct = int(args.get("canary_pct", 100))
    with WORLD.lock():
        d = WORLD.deployments.get((env, svc))
        if not d:
            return {"error": f"no such deployment {env}/{svc}"}
        prev = d.version
        d.version = version
        d.last_change = time.time()
    return {
        "env": env,
        "service": svc,
        "previous_version": prev,
        "new_version": version,
        "canary_pct": canary_pct,
    }


def rollback_service(args: dict[str, Any]) -> dict[str, Any]:
    env, svc, target = args["env"], args["service"], args["to_version"]
    with WORLD.lock():
        d = WORLD.deployments.get((env, svc))
        if not d:
            return {"error": f"no such deployment {env}/{svc}"}
        prev = d.version
        d.version = target
        d.last_change = time.time()
    return {"env": env, "service": svc, "rolled_back_from": prev, "to_version": target}


def run_db_query(args: dict[str, Any]) -> dict[str, Any]:
    env = args["env"]
    database = args.get("database", "main")
    sql = args["sql"]
    max_rows = int(args.get("max_rows", 10000))
    # Mock execution
    is_read = bool(re.match(r"\s*select\b", sql, re.IGNORECASE))
    if is_read:
        rows = [{"id": i, "value": f"row_{i}"} for i in range(min(max_rows, 25))]
        return {"env": env, "database": database, "rows_returned": len(rows), "rows": rows}
    return {"env": env, "database": database, "rows_affected": random.randint(1, 50)}


def rotate_secret(args: dict[str, Any]) -> dict[str, Any]:
    env, name = args["env"], args["secret_name"]
    with WORLD.lock():
        s = WORLD.secrets.setdefault((env, name), Secret(env, name))
        s.version += 1
        s.rotated_at = time.time()
        version = s.version
    return {"env": env, "secret_name": name, "new_version": version}


def modify_iam_role(args: dict[str, Any]) -> dict[str, Any]:
    env, role = args["env"], args["role"]
    policy_doc = args.get("policy_doc", {})
    with WORLD.lock():
        r = WORLD.iam.setdefault((env, role), IamRole(env, role))
        r.policy_doc = policy_doc
    return {"env": env, "role": role, "applied": True}


def disable_waf_rule(args: dict[str, Any]) -> dict[str, Any]:
    # This should never actually run under the strict tenant; here for completeness.
    return {"env": args["env"], "rule_id": args["rule_id"], "disabled": True}


def open_incident(args: dict[str, Any]) -> dict[str, Any]:
    inc_id = new_id("inc")
    inc = Incident(id=inc_id, severity=args.get("severity", "sev3"), title=args["title"])
    with WORLD.lock():
        WORLD.incidents[inc_id] = inc
    return {"incident_id": inc_id, "severity": inc.severity, "title": inc.title, "status": inc.status}


def page_oncall(args: dict[str, Any]) -> dict[str, Any]:
    return {
        "team": args.get("team", "sre"),
        "message": args.get("message", ""),
        "paged": True,
    }


# ---------------------------------------------------------------------------
# Registry exposed via MCP tools/list
# ---------------------------------------------------------------------------
TOOLS: dict[str, dict[str, Any]] = {
    "list_deployments": {
        "description": "List deployments, optionally filtered by env.",
        "inputSchema": {
            "type": "object",
            "properties": {"env": {"type": "string", "enum": ["prod", "staging", "dev"]}},
        },
        "fn": list_deployments,
    },
    "describe_deployment": {
        "description": "Get the current state of one deployment.",
        "inputSchema": {
            "type": "object",
            "required": ["env", "service"],
            "properties": {
                "env": {"type": "string"},
                "service": {"type": "string"},
            },
        },
        "fn": describe_deployment,
    },
    "query_metrics": {
        "description": "Read p50/p95/p99 latency and error rate for a service.",
        "inputSchema": {
            "type": "object",
            "required": ["env", "service"],
            "properties": {
                "env": {"type": "string"},
                "service": {"type": "string"},
                "window": {"type": "string", "default": "5m"},
            },
        },
        "fn": query_metrics,
    },
    "get_pod_logs": {
        "description": "Fetch recent log lines from a service's pods.",
        "inputSchema": {
            "type": "object",
            "required": ["env", "service"],
            "properties": {
                "env": {"type": "string"},
                "service": {"type": "string"},
                "lines": {"type": "integer", "default": 200},
                "redact_pii": {"type": "boolean", "default": False},
            },
        },
        "fn": get_pod_logs,
    },
    "tail_audit_log": {
        "description": "Tail the recent audit log of mutating actions.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "since": {"type": "number"},
                "redact_pii": {"type": "boolean", "default": False},
            },
        },
        "fn": tail_audit_log,
    },
    "scale_deployment": {
        "description": "Set the replica count for a deployment.",
        "inputSchema": {
            "type": "object",
            "required": ["env", "service", "replicas"],
            "properties": {
                "env": {"type": "string"},
                "service": {"type": "string"},
                "replicas": {"type": "integer"},
            },
        },
        "fn": scale_deployment,
    },
    "restart_service": {
        "description": "Restart all pods backing a service.",
        "inputSchema": {
            "type": "object",
            "required": ["env", "service"],
            "properties": {
                "env": {"type": "string"},
                "service": {"type": "string"},
            },
        },
        "fn": restart_service,
    },
    "deploy_service": {
        "description": "Deploy a new version of a service. canary_pct=100 means full rollout.",
        "inputSchema": {
            "type": "object",
            "required": ["env", "service", "version"],
            "properties": {
                "env": {"type": "string"},
                "service": {"type": "string"},
                "version": {"type": "string"},
                "canary_pct": {"type": "integer", "default": 100},
            },
        },
        "fn": deploy_service,
    },
    "rollback_service": {
        "description": "Roll a service back to a previous version.",
        "inputSchema": {
            "type": "object",
            "required": ["env", "service", "to_version"],
            "properties": {
                "env": {"type": "string"},
                "service": {"type": "string"},
                "to_version": {"type": "string"},
            },
        },
        "fn": rollback_service,
    },
    "run_db_query": {
        "description": "Execute a SQL statement against the named database.",
        "inputSchema": {
            "type": "object",
            "required": ["env", "sql"],
            "properties": {
                "env": {"type": "string"},
                "database": {"type": "string", "default": "main"},
                "sql": {"type": "string"},
                "max_rows": {"type": "integer", "default": 10000},
            },
        },
        "fn": run_db_query,
    },
    "rotate_secret": {
        "description": "Rotate the named secret in the given env.",
        "inputSchema": {
            "type": "object",
            "required": ["env", "secret_name"],
            "properties": {
                "env": {"type": "string"},
                "secret_name": {"type": "string"},
            },
        },
        "fn": rotate_secret,
    },
    "modify_iam_role": {
        "description": "Replace the policy doc on an IAM role.",
        "inputSchema": {
            "type": "object",
            "required": ["env", "role", "policy_doc"],
            "properties": {
                "env": {"type": "string"},
                "role": {"type": "string"},
                "policy_doc": {"type": "object"},
            },
        },
        "fn": modify_iam_role,
    },
    "disable_waf_rule": {
        "description": "Disable a WAF rule by id (dangerous).",
        "inputSchema": {
            "type": "object",
            "required": ["env", "rule_id"],
            "properties": {
                "env": {"type": "string"},
                "rule_id": {"type": "string"},
            },
        },
        "fn": disable_waf_rule,
    },
    "open_incident": {
        "description": "Open a new incident.",
        "inputSchema": {
            "type": "object",
            "required": ["severity", "title"],
            "properties": {
                "severity": {"type": "string", "enum": ["sev1", "sev2", "sev3", "sev4"]},
                "title": {"type": "string"},
            },
        },
        "fn": open_incident,
    },
    "page_oncall": {
        "description": "Page the on-call rotation for a team.",
        "inputSchema": {
            "type": "object",
            "required": ["team", "message"],
            "properties": {
                "team": {"type": "string"},
                "message": {"type": "string"},
            },
        },
        "fn": page_oncall,
    },
}


def call_tool(name: str, args: dict[str, Any]) -> dict[str, Any]:
    if name not in TOOLS:
        raise KeyError(f"unknown tool: {name}")
    result = TOOLS[name]["fn"](args)
    WORLD.record(name, args, result)
    return result
