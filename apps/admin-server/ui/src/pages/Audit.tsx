import { Fragment, useEffect, useState } from "react";
import { Agent, ApiKey, AuditEntry, AuditStats, Tenant, api } from "../api";

const verdictColor: Record<string, string> = {
  ALLOW: "bg-green-100 text-green-800",
  DENY: "bg-red-100 text-red-800",
  TRANSFORM: "bg-blue-100 text-blue-800",
  REQUIRE_APPROVAL: "bg-amber-100 text-amber-800",
};

function fmt(ts: string) {
  return new Date(ts).toLocaleString(undefined, {
    year: "numeric", month: "short", day: "numeric",
    hour: "2-digit", minute: "2-digit", second: "2-digit",
  });
}

export default function Audit() {
  const [entries, setEntries] = useState<AuditEntry[]>([]);
  const [stats, setStats] = useState<AuditStats | null>(null);
  const [tenants, setTenants] = useState<Tenant[]>([]);
  const [err, setErr] = useState("");

  // Filters
  const [tenantId, setTenantId] = useState("");
  const [agentId, setAgentId] = useState("");
  const [apiKeyId, setApiKeyId] = useState("");
  const [verdict, setVerdict] = useState("");
  const [action, setAction] = useState("");
  const [since, setSince] = useState("");
  const [until, setUntil] = useState("");
  const [limit, setLimit] = useState("200");
  const [expandedId, setExpandedId] = useState<string | null>(null);

  // API key dropdown options — populated only when a tenant is selected
  // (otherwise the list could span every tenant and become unwieldy).
  const [keyOptions, setKeyOptions] = useState<ApiKey[]>([]);

  useEffect(() => {
    api.get<Tenant[]>("/tenants").then(setTenants).catch(() => {});
    load();
  }, []);

  useEffect(() => {
    // Reset the chosen key when the tenant scope changes, then refetch keys.
    setApiKeyId("");
    setKeyOptions([]);
    if (!tenantId) return;
    (async () => {
      try {
        const agents = await api.get<Agent[]>(`/tenants/${tenantId}/agents`);
        const all: ApiKey[] = [];
        for (const a of agents) {
          const ks = await api.get<ApiKey[]>(
            `/tenants/${tenantId}/agents/${a.id}/api-keys`
          );
          all.push(...ks);
        }
        setKeyOptions(all);
      } catch {/* non-fatal */}
    })();
  }, [tenantId]);

  const load = async () => {
    setErr("");
    const qs = new URLSearchParams({ limit });
    if (tenantId) qs.set("tenant_id", tenantId);
    if (agentId) qs.set("agent_id", agentId);
    if (apiKeyId) qs.set("api_key_id", apiKeyId);
    if (verdict) qs.set("verdict", verdict);
    if (action) qs.set("action", action);
    if (since) qs.set("since", new Date(since).toISOString());
    if (until) qs.set("until", new Date(until).toISOString());

    try {
      const [data, s] = await Promise.all([
        api.get<AuditEntry[]>(`/audit?${qs}`),
        api.get<AuditStats>(`/audit/stats?${qs}`),
      ]);
      setEntries(data);
      setStats(s);
    } catch (e) {
      setErr(String(e));
    }
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    load();
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold">Audit Log</h1>
        <p className="text-sm text-slate-500 mt-1">
          All policy decisions across all tenants and agents.
        </p>
      </div>

      {/* ── Stats bar ──────────────────────────────────────────────── */}
      {stats && (
        <div className="grid grid-cols-2 md:grid-cols-5 gap-3">
          <div className="card p-4">
            <div className="text-xs text-slate-500 mb-1">Total (filtered)</div>
            <div className="text-2xl font-bold">{stats.decisions_total}</div>
          </div>
          {Object.entries(stats.by_verdict).map(([k, v]) => (
            <div key={k} className="card p-4">
              <span className={`badge ${verdictColor[k] ?? "bg-slate-100 text-slate-700"}`}>{k}</span>
              <div className="text-2xl font-semibold mt-2">{v}</div>
            </div>
          ))}
        </div>
      )}

      {/* ── Filters ────────────────────────────────────────────────── */}
      <form onSubmit={handleSubmit} className="card p-4 space-y-3">
        <div className="font-medium text-sm">Filters</div>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          <div>
            <label className="text-xs text-slate-500 block mb-1">Tenant</label>
            <select
              className="input w-full"
              value={tenantId}
              onChange={(e) => setTenantId(e.target.value)}
            >
              <option value="">All tenants</option>
              {tenants.map((t) => (
                <option key={t.id} value={t.id}>{t.name}</option>
              ))}
            </select>
          </div>
          <div>
            <label className="text-xs text-slate-500 block mb-1">Agent name</label>
            <input
              className="input w-full"
              placeholder="e.g. call-center-agent"
              value={agentId}
              onChange={(e) => setAgentId(e.target.value)}
            />
          </div>
          <div>
            <label className="text-xs text-slate-500 block mb-1">
              API key
              {!tenantId && (
                <span className="ml-1 text-slate-400 font-normal">
                  (pick a tenant first)
                </span>
              )}
            </label>
            <select
              className="input w-full"
              value={apiKeyId}
              onChange={(e) => setApiKeyId(e.target.value)}
              disabled={!tenantId}
            >
              <option value="">All API keys</option>
              {keyOptions.map((k) => (
                <option key={k.id} value={k.id}>
                  {k.name || "(unnamed)"} — {k.key_prefix}…
                </option>
              ))}
            </select>
          </div>
          <div>
            <label className="text-xs text-slate-500 block mb-1">Verdict</label>
            <select
              className="input w-full"
              value={verdict}
              onChange={(e) => setVerdict(e.target.value)}
            >
              <option value="">All verdicts</option>
              <option>ALLOW</option>
              <option>DENY</option>
              <option>TRANSFORM</option>
              <option>REQUIRE_APPROVAL</option>
            </select>
          </div>
          <div>
            <label className="text-xs text-slate-500 block mb-1">Action (partial match)</label>
            <input
              className="input w-full"
              placeholder="e.g. process_refund"
              value={action}
              onChange={(e) => setAction(e.target.value)}
            />
          </div>
          <div>
            <label className="text-xs text-slate-500 block mb-1">From</label>
            <input
              type="datetime-local"
              className="input w-full"
              value={since}
              onChange={(e) => setSince(e.target.value)}
            />
          </div>
          <div>
            <label className="text-xs text-slate-500 block mb-1">To</label>
            <input
              type="datetime-local"
              className="input w-full"
              value={until}
              onChange={(e) => setUntil(e.target.value)}
            />
          </div>
          <div>
            <label className="text-xs text-slate-500 block mb-1">Max rows</label>
            <select
              className="input w-full"
              value={limit}
              onChange={(e) => setLimit(e.target.value)}
            >
              <option value="50">50</option>
              <option value="100">100</option>
              <option value="200">200</option>
              <option value="500">500</option>
              <option value="1000">1000</option>
            </select>
          </div>
        </div>
        <div className="flex gap-2">
          <button type="submit" className="btn-primary">Apply filters</button>
          <button
            type="button"
            className="btn-secondary"
            onClick={() => {
              setTenantId(""); setAgentId(""); setApiKeyId(""); setVerdict("");
              setAction(""); setSince(""); setUntil(""); setLimit("200");
            }}
          >
            Clear
          </button>
        </div>
      </form>

      {/* ── Top actions ────────────────────────────────────────────── */}
      {stats && Object.keys(stats.top_actions).length > 0 && (
        <div className="card p-4">
          <div className="text-sm font-medium mb-3">Top actions (in this result)</div>
          <div className="flex flex-wrap gap-2">
            {Object.entries(stats.top_actions).map(([a, c]) => (
              <button
                key={a}
                onClick={() => { setAction(a); load(); }}
                className="badge bg-slate-100 text-slate-700 hover:bg-slate-200 cursor-pointer"
              >
                {a} <span className="ml-1 font-semibold">{c}</span>
              </button>
            ))}
          </div>
        </div>
      )}

      {err && <div className="text-sm text-red-600">{err}</div>}

      {/* ── Results table ──────────────────────────────────────────── */}
      <div className="card overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-200 flex items-center justify-between">
          <div className="text-sm font-medium">
            {entries.length} {entries.length === 1 ? "entry" : "entries"}
          </div>
          <button onClick={load} className="btn-secondary text-xs">Refresh</button>
        </div>
        <table className="w-full text-sm">
          <thead className="bg-slate-50 text-slate-600 text-left">
            <tr>
              <th className="px-4 py-2 font-medium">Time</th>
              <th className="px-4 py-2 font-medium">Tenant</th>
              <th className="px-4 py-2 font-medium">Agent</th>
              <th className="px-4 py-2 font-medium">Action</th>
              <th className="px-4 py-2 font-medium">Verdict</th>
              <th className="px-4 py-2 font-medium">Policy</th>
              <th className="px-4 py-2 font-medium">Latency</th>
              <th className="px-4 py-2 font-medium">Params</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200">
            {entries.map((e) => (
              <Fragment key={e.id}>
                <tr
                  className="hover:bg-slate-50 cursor-pointer"
                  onClick={() => setExpandedId(expandedId === e.id ? null : e.id)}
                >
                  <td className="px-4 py-2 text-slate-500 whitespace-nowrap text-xs">
                    {fmt(e.issued_at)}
                  </td>
                  <td className="px-4 py-2 font-mono text-xs text-slate-500">
                    {tenants.find((t) => t.id === e.tenant_id)?.name ?? e.tenant_id.slice(0, 8) + "…"}
                  </td>
                  <td className="px-4 py-2 font-mono text-xs">{e.agent_id}</td>
                  <td className="px-4 py-2 font-mono text-xs">{e.action}</td>
                  <td className="px-4 py-2">
                    <span className={`badge ${verdictColor[e.verdict] ?? "bg-slate-100 text-slate-700"}`}>
                      {e.verdict}
                    </span>
                  </td>
                  <td className="px-4 py-2 font-mono text-xs text-slate-500">{e.policy_version}</td>
                  <td className="px-4 py-2 text-xs text-slate-500">{e.latency_ms.toFixed(1)} ms</td>
                  <td className="px-4 py-2 text-xs text-slate-400">
                    {expandedId === e.id ? "▲" : "▼"}
                  </td>
                </tr>
                {expandedId === e.id && (
                  <tr>
                    <td colSpan={8} className="px-6 py-4 bg-slate-50 border-b border-slate-200">
                      <div className="grid grid-cols-2 gap-6 text-xs">
                        <div>
                          <div className="font-medium text-slate-600 mb-1">Reason</div>
                          <div className="text-slate-700">{e.reason ?? "—"}</div>
                          <div className="font-medium text-slate-600 mt-3 mb-1">Decision ID</div>
                          <code className="font-mono text-slate-500 break-all">{e.id}</code>
                        </div>
                        <div>
                          <div className="font-medium text-slate-600 mb-1">Params</div>
                          {Object.keys(e.params).length === 0 ? (
                            <span className="text-slate-400">(no params)</span>
                          ) : (
                            <pre className="bg-white border border-slate-200 rounded p-2 overflow-x-auto text-slate-700">
                              {JSON.stringify(e.params, null, 2)}
                            </pre>
                          )}
                        </div>
                      </div>
                    </td>
                  </tr>
                )}
              </Fragment>
            ))}
            {entries.length === 0 && (
              <tr>
                <td colSpan={8} className="px-4 py-12 text-center text-sm text-slate-500">
                  No audit entries found for the current filters.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
