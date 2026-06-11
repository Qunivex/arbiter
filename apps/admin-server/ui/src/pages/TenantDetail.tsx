import { FormEvent, useEffect, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import {
  Agent,
  AuditEntry,
  AuditStats,
  Tenant,
  api,
} from "../api";

const verdictColor: Record<string, string> = {
  ALLOW: "bg-green-100 text-green-800",
  DENY: "bg-red-100 text-red-800",
  TRANSFORM: "bg-blue-100 text-blue-800",
  REQUIRE_APPROVAL: "bg-amber-100 text-amber-800",
};

/* ── Password gate ───────────────────────────────────────────────────────── */

function PasswordModal({
  tenantId,
  tenantName,
  onSuccess,
}: {
  tenantId: string;
  tenantName: string;
  onSuccess: () => void;
}) {
  const [pw, setPw] = useState("");
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setErr("");
    try {
      await api.post(`/tenants/${tenantId}/verify-password`, { password: pw });
      sessionStorage.setItem(`tenant-unlocked-${tenantId}`, "1");
      onSuccess();
    } catch {
      setErr("Incorrect password. Please try again.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="fixed inset-0 bg-black/50 flex items-center justify-center z-50">
      <div className="card w-full max-w-sm p-6 space-y-4">
        <div>
          <h2 className="text-lg font-bold">Password required</h2>
          <p className="text-sm text-slate-500 mt-1">
            Access to <strong>{tenantName}</strong> is password-protected.
          </p>
        </div>
        <form onSubmit={submit} className="space-y-3">
          <input
            type="password"
            className="input w-full"
            placeholder="Enter tenant password"
            value={pw}
            onChange={(e) => setPw(e.target.value)}
            autoFocus
            required
          />
          {err && <div className="text-sm text-red-600">{err}</div>}
          <button type="submit" className="btn-primary w-full" disabled={busy}>
            {busy ? "Verifying…" : "Unlock"}
          </button>
        </form>
      </div>
    </div>
  );
}

/* ── Set/change password modal ───────────────────────────────────────────── */

function SetPasswordModal({
  tenantId,
  hasPassword,
  onClose,
}: {
  tenantId: string;
  hasPassword: boolean;
  onClose: () => void;
}) {
  const [pw, setPw] = useState("");
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setErr("");
    try {
      await api.post(`/tenants/${tenantId}/set-password`, { password: pw || null });
      onClose();
    } catch (e) {
      setErr(String(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div
      className="fixed inset-0 bg-black/40 flex items-center justify-center z-50"
      onClick={onClose}
    >
      <div className="card w-full max-w-sm p-6 space-y-4" onClick={(e) => e.stopPropagation()}>
        <div>
          <h2 className="text-lg font-bold">
            {hasPassword ? "Change password" : "Set password"}
          </h2>
          <p className="text-sm text-slate-500 mt-1">
            Leave blank to remove the password protection.
          </p>
        </div>
        <form onSubmit={submit} className="space-y-3">
          <input
            type="password"
            className="input w-full"
            placeholder="New password (blank = remove)"
            value={pw}
            onChange={(e) => setPw(e.target.value)}
            autoFocus
          />
          {err && <div className="text-sm text-red-600">{err}</div>}
          <div className="flex gap-2">
            <button type="submit" className="btn-primary flex-1" disabled={busy}>
              {busy ? "Saving…" : "Save"}
            </button>
            <button type="button" onClick={onClose} className="btn-secondary flex-1">
              Cancel
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}

/* ── Main component ──────────────────────────────────────────────────────── */

export default function TenantDetail() {
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();

  const [tenant, setTenant] = useState<Tenant | null>(null);
  const [agents, setAgents] = useState<Agent[]>([]);
  const [tab, setTab] = useState<"agents" | "audit">("agents");
  const [err, setErr] = useState("");
  const [unlocked, setUnlocked] = useState(false);
  const [showSetPw, setShowSetPw] = useState(false);

  const reload = async () => {
    if (!id) return;
    try {
      const [t, a] = await Promise.all([
        api.get<Tenant>(`/tenants/${id}`),
        api.get<Agent[]>(`/tenants/${id}/agents`),
      ]);
      setTenant(t);
      setAgents(a);
    } catch (e) {
      setErr(String(e));
    }
  };

  useEffect(() => {
    reload();
  }, [id]);

  // Check if already unlocked in this browser session
  useEffect(() => {
    if (id && sessionStorage.getItem(`tenant-unlocked-${id}`)) {
      setUnlocked(true);
    }
  }, [id]);

  if (!tenant) return <div className="text-slate-500">Loading…</div>;

  // Password gate — show modal if tenant has a password and not yet unlocked
  if (tenant.has_password && !unlocked) {
    return (
      <PasswordModal
        tenantId={tenant.id}
        tenantName={tenant.name}
        onSuccess={() => setUnlocked(true)}
      />
    );
  }

  const setTenantStatus = async (status: string) => {
    await api.patch(`/tenants/${id}`, { status });
    reload();
  };

  const deleteTenant = async () => {
    if (!confirm(`Delete tenant "${tenant.name}"? This cannot be undone.`)) return;
    await api.del(`/tenants/${id}`);
    navigate("/tenants");
  };

  return (
    <div className="space-y-6">
      {showSetPw && (
        <SetPasswordModal
          tenantId={tenant.id}
          hasPassword={tenant.has_password}
          onClose={() => { setShowSetPw(false); reload(); }}
        />
      )}

      {/* ── Header ─────────────────────────────────────────────── */}
      <div>
        <Link to="/tenants" className="text-sm text-slate-500 hover:underline">
          ← All tenants
        </Link>
        <div className="flex items-start justify-between mt-1">
          <div>
            <h1 className="text-2xl font-bold">{tenant.name}</h1>
            <div className="flex items-center gap-2 mt-1">
              <span className="text-xs text-slate-500 font-mono">{tenant.id}</span>
              <span
                className={`badge ${
                  tenant.status === "active"
                    ? "bg-green-100 text-green-800"
                    : "bg-red-100 text-red-800"
                }`}
              >
                {tenant.status}
              </span>
              {tenant.has_password && (
                <span className="badge bg-amber-100 text-amber-800">🔒 password protected</span>
              )}
            </div>
          </div>

          <div className="flex gap-2 mt-1 flex-wrap justify-end">
            <button
              onClick={() => setShowSetPw(true)}
              className="btn-secondary text-xs"
            >
              {tenant.has_password ? "Change password" : "Set password"}
            </button>
            {tenant.status !== "active" && (
              <button onClick={() => setTenantStatus("active")} className="btn-primary">
                Activate
              </button>
            )}
            {tenant.status === "active" && (
              <button onClick={() => setTenantStatus("suspended")} className="btn-secondary">
                Deactivate
              </button>
            )}
            <button onClick={deleteTenant} className="btn-danger">
              Delete
            </button>
          </div>
        </div>
      </div>

      {/* ── Tab nav ────────────────────────────────────────────── */}
      <div className="border-b border-slate-200">
        <nav className="-mb-px flex gap-4">
          {(["agents", "audit"] as const).map((t) => (
            <button
              key={t}
              onClick={() => setTab(t)}
              className={`py-2 px-1 border-b-2 text-sm font-medium ${
                tab === t
                  ? "border-slate-900 text-slate-900"
                  : "border-transparent text-slate-500 hover:text-slate-700"
              }`}
            >
              {t === "agents" ? `Agents (${agents.length})` : "Audit Log"}
            </button>
          ))}
        </nav>
      </div>

      {err && <div className="text-sm text-red-600">{err}</div>}

      {tab === "agents" && (
        <AgentsTab tenantId={id!} agents={agents} onChange={reload} />
      )}
      {tab === "audit" && (
        <TenantAuditTab tenantId={id!} agents={agents} />
      )}
    </div>
  );
}

/* ── Agents tab ──────────────────────────────────────────────────────────── */

function AgentsTab({
  tenantId,
  agents,
  onChange,
}: {
  tenantId: string;
  agents: Agent[];
  onChange: () => void;
}) {
  const [name, setName] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [formErr, setFormErr] = useState("");

  const create = async (e: FormEvent) => {
    e.preventDefault();
    setFormErr("");
    try {
      await api.post(`/tenants/${tenantId}/agents`, {
        name: name.trim(),
        display_name: displayName.trim() || null,
      });
      setName("");
      setDisplayName("");
      onChange();
    } catch (e) {
      setFormErr(String(e));
    }
  };

  const setAgentStatus = async (agentId: string, status: string) => {
    await api.patch(`/tenants/${tenantId}/agents/${agentId}`, { status });
    onChange();
  };

  const deleteAgent = async (agentId: string, agentName: string) => {
    if (
      !confirm(
        `Delete agent "${agentName}"? Their decisions and approvals will be preserved, but policies will become orphaned.`
      )
    )
      return;
    await api.del(`/tenants/${tenantId}/agents/${agentId}`);
    onChange();
  };

  return (
    <div className="space-y-4">
      <form onSubmit={create} className="card p-4 space-y-3">
        <div className="font-medium text-sm">Add a new agent</div>
        <div className="flex gap-2">
          <input
            className="input flex-1"
            placeholder="Agent ID — must match the agent_id used in API calls"
            value={name}
            onChange={(e) => setName(e.target.value)}
            required
          />
          <input
            className="input flex-1"
            placeholder="Display name (optional)"
            value={displayName}
            onChange={(e) => setDisplayName(e.target.value)}
          />
          <button type="submit" className="btn-primary whitespace-nowrap">
            Create agent
          </button>
        </div>
        {formErr && <div className="text-sm text-red-600">{formErr}</div>}
      </form>

      <div className="card overflow-hidden">
        <table className="w-full text-sm">
          <thead className="bg-slate-50 text-slate-600 text-left">
            <tr>
              <th className="px-4 py-2 font-medium">Agent ID</th>
              <th className="px-4 py-2 font-medium">Display name</th>
              <th className="px-4 py-2 font-medium">Status</th>
              <th className="px-4 py-2 font-medium">Created</th>
              <th></th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200">
            {agents.map((a) => (
              <tr key={a.id} className="hover:bg-slate-50">
                <td className="px-4 py-2">
                  <Link
                    to={`/tenants/${tenantId}/agents/${a.id}`}
                    className="font-mono text-xs font-medium text-slate-800 hover:underline"
                  >
                    {a.name}
                  </Link>
                </td>
                <td className="px-4 py-2 text-slate-600">
                  {a.display_name ?? <em className="text-slate-400">—</em>}
                </td>
                <td className="px-4 py-2">
                  <span
                    className={`badge ${
                      a.status === "active"
                        ? "bg-green-100 text-green-800"
                        : "bg-slate-200 text-slate-600"
                    }`}
                  >
                    {a.status}
                  </span>
                </td>
                <td className="px-4 py-2 text-slate-500">
                  {new Date(a.created_at).toLocaleDateString()}
                </td>
                <td className="px-4 py-2 text-right space-x-2">
                  <Link
                    to={`/tenants/${tenantId}/agents/${a.id}`}
                    className="btn-secondary text-xs"
                  >
                    Open →
                  </Link>
                  {a.status === "active" ? (
                    <button
                      onClick={() => setAgentStatus(a.id, "inactive")}
                      className="btn-secondary"
                    >
                      Deactivate
                    </button>
                  ) : (
                    <button
                      onClick={() => setAgentStatus(a.id, "active")}
                      className="btn-primary"
                    >
                      Activate
                    </button>
                  )}
                  <button
                    onClick={() => deleteAgent(a.id, a.name)}
                    className="btn-danger"
                  >
                    Delete
                  </button>
                </td>
              </tr>
            ))}
            {agents.length === 0 && (
              <tr>
                <td colSpan={5} className="px-4 py-8 text-center text-sm text-slate-500">
                  No agents yet. Create one above.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}

/* ── Audit tab ───────────────────────────────────────────────────────────── */

function TenantAuditTab({
  tenantId,
  agents,
}: {
  tenantId: string;
  agents: Agent[];
}) {
  const [entries, setEntries] = useState<AuditEntry[]>([]);
  const [stats, setStats] = useState<AuditStats | null>(null);
  const [agentFilter, setAgentFilter] = useState("");
  const [verdictFilter, setVerdictFilter] = useState("");
  const [actionFilter, setActionFilter] = useState("");
  const [since, setSince] = useState("");
  const [until, setUntil] = useState("");
  const [limit, setLimit] = useState("200");
  const [err, setErr] = useState("");

  const load = async () => {
    setErr("");
    const qs = new URLSearchParams({ limit });
    if (agentFilter) qs.set("agent_id", agentFilter);
    if (verdictFilter) qs.set("verdict", verdictFilter);
    if (actionFilter) qs.set("action", actionFilter);
    if (since) qs.set("since", new Date(since).toISOString());
    if (until) qs.set("until", new Date(until).toISOString());
    try {
      const [data, s] = await Promise.all([
        api.get<AuditEntry[]>(`/tenants/${tenantId}/audit?${qs}`),
        api.get<AuditStats>(`/tenants/${tenantId}/audit/stats?${qs}`),
      ]);
      setEntries(data);
      setStats(s);
    } catch (e) {
      setErr(String(e));
    }
  };

  const clear = () => {
    setAgentFilter(""); setVerdictFilter(""); setActionFilter("");
    setSince(""); setUntil(""); setLimit("200");
  };

  useEffect(() => { load(); }, [tenantId]);

  return (
    <div className="space-y-4">
      {/* ── Stats bar (total across whole tenant + by-verdict breakdown) ── */}
      {stats && (
        <div className="grid grid-cols-2 md:grid-cols-5 gap-3">
          <div className="card p-4">
            <div className="text-xs text-slate-500 mb-1">Total (filtered)</div>
            <div className="text-2xl font-bold">{stats.decisions_total}</div>
          </div>
          {Object.entries(stats.by_verdict).map(([k, v]) => (
            <div key={k} className="card p-4">
              <span className={`badge ${verdictColor[k] ?? "bg-slate-100 text-slate-700"}`}>
                {k}
              </span>
              <div className="text-2xl font-semibold mt-2">{v}</div>
            </div>
          ))}
        </div>
      )}

      {/* ── Filters (mirrors the home-page audit layout) ───────────────── */}
      <form
        onSubmit={(e) => { e.preventDefault(); load(); }}
        className="card p-4 space-y-3"
      >
        <div className="font-medium text-sm">Filters</div>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          <div>
            <label className="text-xs text-slate-500 block mb-1">Agent</label>
            <select
              className="input w-full"
              value={agentFilter}
              onChange={(e) => setAgentFilter(e.target.value)}
            >
              <option value="">All agents</option>
              {agents.map((a) => (
                <option key={a.id} value={a.name}>
                  {a.display_name ? `${a.display_name} (${a.name})` : a.name}
                </option>
              ))}
            </select>
          </div>
          <div>
            <label className="text-xs text-slate-500 block mb-1">Verdict</label>
            <select
              className="input w-full"
              value={verdictFilter}
              onChange={(e) => setVerdictFilter(e.target.value)}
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
              placeholder="e.g. place_order"
              value={actionFilter}
              onChange={(e) => setActionFilter(e.target.value)}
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
          <button type="button" className="btn-secondary" onClick={clear}>
            Clear
          </button>
        </div>
      </form>

      {err && <div className="text-sm text-red-600">{err}</div>}

      <div className="card overflow-hidden">
        <table className="w-full text-sm">
          <thead className="bg-slate-50 text-slate-600 text-left">
            <tr>
              <th className="px-4 py-2 font-medium">Time</th>
              <th className="px-4 py-2 font-medium">Agent</th>
              <th className="px-4 py-2 font-medium">Action</th>
              <th className="px-4 py-2 font-medium">Verdict</th>
              <th className="px-4 py-2 font-medium">Policy</th>
              <th className="px-4 py-2 font-medium">Latency</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200">
            {entries.map((e) => (
              <tr key={e.id} className="hover:bg-slate-50">
                <td className="px-4 py-2 text-slate-500 whitespace-nowrap text-xs">
                  {new Date(e.issued_at).toLocaleString()}
                </td>
                <td className="px-4 py-2 font-mono text-xs">{e.agent_id}</td>
                <td className="px-4 py-2 font-mono text-xs">{e.action}</td>
                <td className="px-4 py-2">
                  <span className={`badge ${verdictColor[e.verdict] ?? "bg-slate-100 text-slate-700"}`}>
                    {e.verdict}
                  </span>
                </td>
                <td className="px-4 py-2 font-mono text-xs text-slate-500">{e.policy_version}</td>
                <td className="px-4 py-2 text-slate-500 text-xs">{e.latency_ms.toFixed(1)} ms</td>
              </tr>
            ))}
            {entries.length === 0 && (
              <tr>
                <td colSpan={6} className="px-4 py-8 text-center text-sm text-slate-500">
                  No audit entries found.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
