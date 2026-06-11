import { useEffect, useState } from "react";
import { api, ManualApprovalAudit } from "../api";

const verdictBadge: Record<string, string> = {
  approved: "bg-green-100 text-green-800",
  denied: "bg-red-100 text-red-800",
};

function fmt(ts: string) {
  return new Date(ts).toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

export default function ApprovalHistory() {
  const [items, setItems] = useState<ManualApprovalAudit[]>([]);
  const [agentInput, setAgentInput] = useState("");
  const [agentFilter, setAgentFilter] = useState("");
  const [verdictFilter, setVerdictFilter] = useState("");
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [err, setErr] = useState("");

  const load = (agentId: string, verdict: string) => {
    setErr("");
    const params = new URLSearchParams();
    if (agentId) params.set("agent_id", agentId);
    if (verdict) params.set("verdict", verdict);
    const qs = params.size > 0 ? `?${params.toString()}` : "";
    api
      .get<ManualApprovalAudit[]>(`/approval-history${qs}`)
      .then(setItems)
      .catch((e) => setErr(String(e)));
  };

  useEffect(() => {
    load(agentFilter, verdictFilter);
  }, [agentFilter, verdictFilter]);

  const applyAgent = () => setAgentFilter(agentInput.trim());
  const clearAgent = () => {
    setAgentInput("");
    setAgentFilter("");
  };

  const approved = items.filter((i) => i.verdict === "approved").length;
  const denied = items.filter((i) => i.verdict === "denied").length;

  return (
    <div className="space-y-5">
      {/* ── Header ────────────────────────────────────────────── */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold">Approval History</h1>
          <p className="text-sm text-slate-500 mt-0.5">
            Complete audit trail of every manual approve&nbsp;/&nbsp;deny decision
          </p>
        </div>
        <button
          onClick={() => load(agentFilter, verdictFilter)}
          className="btn-secondary"
        >
          Refresh
        </button>
      </div>

      {/* ── Filters ───────────────────────────────────────────── */}
      <div className="card p-4 space-y-3">
        <div className="flex flex-wrap gap-3 items-end">
          {/* Agent search */}
          <div className="flex-1 min-w-60">
            <label className="block text-xs font-medium text-slate-600 mb-1">
              Agent ID
            </label>
            <div className="flex gap-2">
              <input
                className="input flex-1"
                placeholder="e.g. my-agent or default"
                value={agentInput}
                onChange={(e) => setAgentInput(e.target.value)}
                onKeyDown={(e) => e.key === "Enter" && applyAgent()}
              />
              <button className="btn-primary" onClick={applyAgent}>
                Search
              </button>
              {agentFilter && (
                <button className="btn-secondary" onClick={clearAgent}>
                  Clear
                </button>
              )}
            </div>
          </div>

          {/* Verdict filter */}
          <div className="w-44">
            <label className="block text-xs font-medium text-slate-600 mb-1">
              Verdict
            </label>
            <select
              className="input w-full"
              value={verdictFilter}
              onChange={(e) => setVerdictFilter(e.target.value)}
            >
              <option value="">all</option>
              <option value="approved">approved</option>
              <option value="denied">denied</option>
            </select>
          </div>
        </div>

        {agentFilter && (
          <div className="text-xs text-slate-500">
            Showing history for agent&nbsp;
            <code className="font-mono bg-slate-100 px-1 rounded">
              {agentFilter}
            </code>
          </div>
        )}
      </div>

      {err && <div className="text-sm text-red-600">{err}</div>}

      {/* ── Summary cards ─────────────────────────────────────── */}
      <div className="grid grid-cols-3 gap-4">
        <div className="card p-4">
          <div className="text-xs font-medium text-slate-500 mb-1">
            Total reviewed
          </div>
          <div className="text-3xl font-bold text-slate-800">{items.length}</div>
        </div>
        <div className="card p-4">
          <div className="text-xs font-medium text-slate-500 mb-1">Approved</div>
          <div className="text-3xl font-bold text-green-700">{approved}</div>
        </div>
        <div className="card p-4">
          <div className="text-xs font-medium text-slate-500 mb-1">Denied</div>
          <div className="text-3xl font-bold text-red-700">{denied}</div>
        </div>
      </div>

      {/* ── Audit table ───────────────────────────────────────── */}
      <div className="card overflow-hidden">
        <table className="w-full text-sm">
          <thead className="bg-slate-50 text-slate-600 text-left">
            <tr>
              <th className="px-4 py-2 font-medium whitespace-nowrap">
                Resolved At
              </th>
              <th className="px-4 py-2 font-medium">Verdict</th>
              <th className="px-4 py-2 font-medium">Agent</th>
              <th className="px-4 py-2 font-medium">Action</th>
              <th className="px-4 py-2 font-medium">Resolved By</th>
              <th className="px-4 py-2 font-medium">Note</th>
              <th className="px-4 py-2 font-medium">Details</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200">
            {items.map((item) => (
              <>
                {/* Main row */}
                <tr
                  key={item.id}
                  className="hover:bg-slate-50 cursor-pointer"
                  onClick={() =>
                    setExpandedId(expandedId === item.id ? null : item.id)
                  }
                >
                  <td className="px-4 py-2 text-slate-500 whitespace-nowrap">
                    {fmt(item.resolved_at)}
                  </td>
                  <td className="px-4 py-2">
                    <span
                      className={`badge ${
                        verdictBadge[item.verdict] ??
                        "bg-slate-100 text-slate-700"
                      }`}
                    >
                      {item.verdict}
                    </span>
                  </td>
                  <td className="px-4 py-2 font-mono text-xs text-slate-700">
                    {item.agent_id}
                  </td>
                  <td className="px-4 py-2 font-mono text-xs text-slate-700">
                    {item.action}
                  </td>
                  <td className="px-4 py-2 text-slate-700">{item.resolved_by}</td>
                  <td className="px-4 py-2 text-slate-600">
                    {item.resolution_note ?? (
                      <span className="text-slate-400">—</span>
                    )}
                  </td>
                  <td className="px-4 py-2">
                    <span className="text-xs text-slate-400 select-none">
                      {expandedId === item.id ? "▲ hide" : "▼ show"}
                    </span>
                  </td>
                </tr>

                {/* Expanded detail row */}
                {expandedId === item.id && (
                  <tr key={`${item.id}-detail`}>
                    <td
                      colSpan={7}
                      className="px-6 py-4 bg-slate-50 border-b border-slate-200"
                    >
                      <div className="grid grid-cols-2 gap-6 text-xs">
                        {/* Left column */}
                        <div className="space-y-3">
                          <div>
                            <div className="font-medium text-slate-600 mb-0.5">
                              Approval Request ID
                            </div>
                            <code className="font-mono text-slate-500 break-all">
                              {item.approval_request_id ?? "—"}
                            </code>
                          </div>
                          <div>
                            <div className="font-medium text-slate-600 mb-0.5">
                              Audit Row ID
                            </div>
                            <code className="font-mono text-slate-500 break-all">
                              {item.id}
                            </code>
                          </div>
                          <div>
                            <div className="font-medium text-slate-600 mb-0.5">
                              Tenant ID
                            </div>
                            <code className="font-mono text-slate-500 break-all">
                              {item.tenant_id}
                            </code>
                          </div>
                          <div>
                            <div className="font-medium text-slate-600 mb-0.5">
                              Row logged at
                            </div>
                            <span className="text-slate-500">
                              {fmt(item.created_at)}
                            </span>
                          </div>
                        </div>

                        {/* Right column — params */}
                        <div>
                          <div className="font-medium text-slate-600 mb-1">
                            Parameters sent by agent
                          </div>
                          {Object.keys(item.params).length === 0 ? (
                            <span className="text-slate-400">(no params)</span>
                          ) : (
                            <pre className="bg-white border border-slate-200 rounded p-2 overflow-x-auto text-slate-700 leading-relaxed">
                              {JSON.stringify(item.params, null, 2)}
                            </pre>
                          )}
                        </div>
                      </div>
                    </td>
                  </tr>
                )}
              </>
            ))}

            {items.length === 0 && (
              <tr>
                <td
                  colSpan={7}
                  className="px-4 py-10 text-center text-sm text-slate-500"
                >
                  {agentFilter
                    ? `No approval history found for agent "${agentFilter}".`
                    : "No manual approval history yet."}
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
