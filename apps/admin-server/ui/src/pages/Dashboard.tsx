import { useEffect, useState } from "react";
import { api, Stats } from "../api";

const verdictColor: Record<string, string> = {
  ALLOW: "bg-green-100 text-green-800",
  DENY: "bg-red-100 text-red-800",
  TRANSFORM: "bg-blue-100 text-blue-800",
  REQUIRE_APPROVAL: "bg-amber-100 text-amber-800",
};

export default function Dashboard() {
  const [stats, setStats] = useState<Stats | null>(null);
  const [err, setErr] = useState("");

  useEffect(() => {
    api
      .get<Stats>("/stats")
      .then(setStats)
      .catch((e) => setErr(String(e)));
  }, []);

  return (
    <div className="space-y-6">
      <h1 className="text-2xl font-bold">Dashboard</h1>
      {err && <div className="text-red-600 text-sm">{err}</div>}
      {stats && (
        <>
          <div className="card p-6">
            <div className="text-xs uppercase tracking-wide text-slate-500">
              Total decisions
            </div>
            <div className="text-3xl font-bold mt-1">{stats.decisions_total}</div>
          </div>
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
            {Object.entries(stats.by_verdict).map(([k, v]) => (
              <div key={k} className="card p-4">
                <span className={`badge ${verdictColor[k] || "bg-slate-100 text-slate-700"}`}>
                  {k}
                </span>
                <div className="text-2xl font-semibold mt-2">{v}</div>
              </div>
            ))}
            {Object.keys(stats.by_verdict).length === 0 && (
              <div className="text-sm text-slate-500 col-span-full">
                No decisions yet. Create a tenant, upload a policy, and start sending
                requests.
              </div>
            )}
          </div>
        </>
      )}
    </div>
  );
}
