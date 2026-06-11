import { useEffect, useState } from "react";
import { api, Decision } from "../api";

const verdictColor: Record<string, string> = {
  ALLOW: "bg-green-100 text-green-800",
  DENY: "bg-red-100 text-red-800",
  TRANSFORM: "bg-blue-100 text-blue-800",
  REQUIRE_APPROVAL: "bg-amber-100 text-amber-800",
};

export default function Decisions() {
  const [items, setItems] = useState<Decision[]>([]);
  const [verdict, setVerdict] = useState("");
  const [err, setErr] = useState("");

  const load = () => {
    const q = verdict ? `?verdict=${verdict}` : "";
    api
      .get<Decision[]>(`/decisions${q}`)
      .then(setItems)
      .catch((e) => setErr(String(e)));
  };

  useEffect(() => {
    load();
  }, [verdict]);

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <h1 className="text-2xl font-bold">Decisions</h1>
        <div className="flex gap-2">
          <select
            className="input w-48"
            value={verdict}
            onChange={(e) => setVerdict(e.target.value)}
          >
            <option value="">all verdicts</option>
            <option>ALLOW</option>
            <option>DENY</option>
            <option>TRANSFORM</option>
            <option>REQUIRE_APPROVAL</option>
          </select>
          <button onClick={load} className="btn-secondary">
            Refresh
          </button>
        </div>
      </div>
      {err && <div className="text-sm text-red-600">{err}</div>}
      <div className="card overflow-hidden">
        <table className="w-full text-sm">
          <thead className="bg-slate-50 text-slate-600 text-left">
            <tr>
              <th className="px-4 py-2 font-medium">Time</th>
              <th className="px-4 py-2 font-medium">Verdict</th>
              <th className="px-4 py-2 font-medium">Action</th>
              <th className="px-4 py-2 font-medium">Agent</th>
              <th className="px-4 py-2 font-medium">Latency</th>
              <th className="px-4 py-2 font-medium">Reason</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200">
            {items.map((d) => (
              <tr key={d.id} className="hover:bg-slate-50">
                <td className="px-4 py-2 text-slate-500 whitespace-nowrap">
                  {new Date(d.issued_at).toLocaleString()}
                </td>
                <td className="px-4 py-2">
                  <span
                    className={`badge ${
                      verdictColor[d.verdict] || "bg-slate-100 text-slate-700"
                    }`}
                  >
                    {d.verdict}
                  </span>
                </td>
                <td className="px-4 py-2 font-mono text-xs">{d.action}</td>
                <td className="px-4 py-2 font-mono text-xs">{d.agent_id}</td>
                <td className="px-4 py-2 text-slate-500">{d.latency_ms.toFixed(1)} ms</td>
                <td className="px-4 py-2 text-slate-600">{d.reason}</td>
              </tr>
            ))}
            {items.length === 0 && (
              <tr>
                <td colSpan={6} className="px-4 py-8 text-center text-sm text-slate-500">
                  No decisions yet.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
