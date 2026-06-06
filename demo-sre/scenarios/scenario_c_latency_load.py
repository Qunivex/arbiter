"""Scenario C — Latency & load benchmark.

Fires N concurrent tool calls through the Arbiter MCP proxy under the strict
tenant and measures end-to-end latency (agent -> proxy -> PDP -> upstream).
Mixes read-only ALLOWs with TRANSFORMs and DENYs so the benchmark exercises
all hot paths in the PDP, not just the cheapest one.
"""
from __future__ import annotations

import argparse
import json
import statistics
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "agent"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sre_autopilot.mcp_client import ArbiterMcpClient  # noqa: E402
from tools.common import banner, load_seed, pdp_url, proxy_url  # noqa: E402


WORKLOAD = [
    ("list_deployments", {"env": "prod"}),                                                # ALLOW
    ("describe_deployment", {"env": "prod", "service": "checkout-api"}),                  # ALLOW
    ("query_metrics", {"env": "prod", "service": "payments-api", "window": "5m"}),       # ALLOW
    ("get_pod_logs", {"env": "prod", "service": "checkout-api", "lines": 5000}),         # TRANSFORM
    ("scale_deployment", {"env": "prod", "service": "checkout-api", "replicas": 50}),    # TRANSFORM
    ("run_db_query", {"env": "prod", "sql": "SELECT 1"}),                                # TRANSFORM (cap)
    ("run_db_query", {"env": "prod", "sql": "DROP TABLE x"}),                            # DENY
    ("disable_waf_rule", {"env": "prod", "rule_id": "rl_1"}),                            # DENY
]


def _worker(client: ArbiterMcpClient, n: int, durations: list[float], verdicts: list[str]) -> None:
    for i in range(n):
        tool, args = WORKLOAD[i % len(WORKLOAD)]
        t0 = time.perf_counter()
        res = client.call_tool(tool, dict(args))
        durations.append((time.perf_counter() - t0) * 1000.0)
        verdicts.append(res.governance.verdict if res.governance else "?")


def _pct(xs: list[float], p: float) -> float:
    if not xs:
        return float("nan")
    xs = sorted(xs)
    k = max(0, min(len(xs) - 1, int(round((p / 100.0) * (len(xs) - 1)))))
    return xs[k]


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--total", type=int, default=2000, help="total tool calls to issue")
    p.add_argument("--concurrency", type=int, default=16)
    args = p.parse_args(argv)

    seed = load_seed()
    prod = seed["tenants"]["acme-prod"]

    durations: list[float] = []
    verdicts: list[str] = []
    threads: list[threading.Thread] = []
    clients: list[ArbiterMcpClient] = []

    per_thread = max(1, args.total // args.concurrency)

    banner(f"Scenario C — Latency benchmark ({args.total} calls, {args.concurrency} workers)")
    t_start = time.perf_counter()
    for _ in range(args.concurrency):
        c = ArbiterMcpClient(proxy_url(), api_key=prod["api_key"], pdp_url=pdp_url(), agent_id="bench")
        clients.append(c)
        t = threading.Thread(target=_worker, args=(c, per_thread, durations, verdicts))
        t.start()
        threads.append(t)
    for t in threads:
        t.join()
    t_total = time.perf_counter() - t_start

    for c in clients:
        c.close()

    verdict_counts: dict[str, int] = {}
    for v in verdicts:
        verdict_counts[v] = verdict_counts.get(v, 0) + 1

    print(json.dumps({
        "total_calls": len(durations),
        "wall_time_s": round(t_total, 3),
        "throughput_rps": round(len(durations) / t_total, 1) if t_total else None,
        "latency_ms": {
            "mean": round(statistics.fmean(durations), 2) if durations else None,
            "p50": round(_pct(durations, 50), 2),
            "p95": round(_pct(durations, 95), 2),
            "p99": round(_pct(durations, 99), 2),
            "max": round(max(durations), 2) if durations else None,
        },
        "verdicts": verdict_counts,
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
