import { useEffect, useState } from "react";
import { api, Approval } from "../api";

const statusBadge: Record<string, string> = {
  pending: "bg-amber-100 text-amber-800",
  approved: "bg-green-100 text-green-800",
  denied: "bg-red-100 text-red-800",
  expired: "bg-slate-200 text-slate-700",
};

export default function Approvals() {
  const [items, setItems] = useState<Approval[]>([]);
  const [filter, setFilter] = useState<string>("pending");
  const [err, setErr] = useState("");

  const load = () => {
    const q = filter ? `?status=${filter}` : "";
    api
      .get<Approval[]>(`/approvals${q}`)
      .then(setItems)
      .catch((e) => setErr(String(e)));
  };

  useEffect(() => {
    load();
  }, [filter]);

  const resolve = async (id: string, approve: boolean) => {
    const note = approve
      ? null
      : prompt("Reason for denial (optional)") || null;
    await api.post(`/approvals/${id}/resolve`, { approve, note });
    load();
  };

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <h1 className="text-2xl font-bold">Approvals</h1>
        <select
          className="input w-48"
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
        >
          <option value="">all</option>
          <option value="pending">pending</option>
          <option value="approved">approved</option>
          <option value="denied">denied</option>
          <option value="expired">expired</option>
        </select>
      </div>
      {err && <div className="text-sm text-red-600">{err}</div>}
      <div className="space-y-3">
        {items.map((a) => (
          <div key={a.id} className="card p-4">
            <div className="flex items-start justify-between">
              <div className="flex-1">
                <div className="flex items-center gap-2">
                  <span
                    className={`badge ${
                      statusBadge[a.status] || "bg-slate-100 text-slate-700"
                    }`}
                  >
                    {a.status}
                  </span>
                  <code className="text-sm font-mono">{a.action}</code>
                  <span className="text-xs text-slate-500">
                    by agent <code>{a.agent_id}</code>
                  </span>
                </div>
                <div className="text-sm mt-2 text-slate-700">{a.reason}</div>
                <pre className="text-xs bg-slate-100 rounded p-2 mt-2 overflow-x-auto">
                  {JSON.stringify(a.params, null, 2)}
                </pre>
                <div className="text-xs text-slate-500 mt-2">
                  Created {new Date(a.created_at).toLocaleString()} · expires{" "}
                  {new Date(a.expires_at).toLocaleString()}
                  {a.resolved_by && (
                    <> · resolved by {a.resolved_by}</>
                  )}
                  {a.resolution_note && <> · {a.resolution_note}</>}
                </div>
              </div>
              {a.status === "pending" && (
                <div className="flex flex-col gap-2 ml-4">
                  <button
                    onClick={() => resolve(a.id, true)}
                    className="btn-primary"
                  >
                    Approve
                  </button>
                  <button
                    onClick={() => resolve(a.id, false)}
                    className="btn-danger"
                  >
                    Deny
                  </button>
                </div>
              )}
            </div>
          </div>
        ))}
        {items.length === 0 && (
          <div className="card p-8 text-center text-sm text-slate-500">
            No approval requests in this view.
          </div>
        )}
      </div>
    </div>
  );
}
