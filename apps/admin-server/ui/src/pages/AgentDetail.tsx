import { Fragment, FormEvent, useEffect, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import {
  Agent,
  ApiKey,
  ApiKeyCreated,
  Approval,
  Decision,
  ManualApprovalAudit,
  PolicyBundle,
  PolicyDetail,
  Stats,
  Tenant,
  api,
} from "../api";

/* ── helpers ──────────────────────────────────────────────────────────── */

const verdictColor: Record<string, string> = {
  ALLOW: "bg-green-100 text-green-800",
  DENY: "bg-red-100 text-red-800",
  TRANSFORM: "bg-blue-100 text-blue-800",
  REQUIRE_APPROVAL: "bg-amber-100 text-amber-800",
};

const approvalBadge: Record<string, string> = {
  pending: "bg-amber-100 text-amber-800",
  approved: "bg-green-100 text-green-800",
  denied: "bg-red-100 text-red-800",
  expired: "bg-slate-200 text-slate-700",
};

const historyBadge: Record<string, string> = {
  approved: "bg-green-100 text-green-800",
  denied: "bg-red-100 text-red-800",
};

function fmt(ts: string) {
  return new Date(ts).toLocaleString(undefined, {
    year: "numeric", month: "short", day: "numeric",
    hour: "2-digit", minute: "2-digit", second: "2-digit",
  });
}

const SAMPLE_POLICY = `version: "v1"
rules:
  - name: allow_reads
    when:
      - field: action
        op: in
        value: [list_users, get_user]
    verdict: ALLOW
    reason: read-only

  - name: default_deny
    verdict: DENY
    reason: not explicitly allowed
`;

/* ── main component ───────────────────────────────────────────────────── */

type Tab = "keys" | "decisions" | "approvals" | "history";

export default function AgentDetail() {
  const { id: tenantId, agentId } = useParams<{ id: string; agentId: string }>();
  const navigate = useNavigate();

  const [tenant, setTenant] = useState<Tenant | null>(null);
  const [agent, setAgent] = useState<Agent | null>(null);
  const [stats, setStats] = useState<Stats | null>(null);
  const [tab, setTab] = useState<Tab>("keys");
  const [err, setErr] = useState("");

  const loadMeta = async () => {
    if (!tenantId || !agentId) return;
    try {
      const [t, a] = await Promise.all([
        api.get<Tenant>(`/tenants/${tenantId}`),
        api.get<Agent>(`/tenants/${tenantId}/agents/${agentId}`),
      ]);
      setTenant(t);
      setAgent(a);
      const s = await api.get<Stats>(
        `/stats?tenant_id=${tenantId}&agent_id=${encodeURIComponent(a.name)}`
      );
      setStats(s);
    } catch (e) {
      setErr(String(e));
    }
  };

  useEffect(() => { loadMeta(); }, [tenantId, agentId]);

  if (!agent || !tenant) {
    return <div className="text-slate-500">{err || "Loading…"}</div>;
  }

  const setAgentStatus = async (status: string) => {
    await api.patch(`/tenants/${tenantId}/agents/${agentId}`, { status });
    loadMeta();
  };

  const deleteAgent = async () => {
    if (
      !confirm(
        `Delete agent "${agent.name}"? Decisions and approvals will be preserved but policies will become orphaned.`
      )
    )
      return;
    await api.del(`/tenants/${tenantId}/agents/${agentId}`);
    navigate(`/tenants/${tenantId}`);
  };

  const tabClass = (t: Tab) =>
    `py-2 px-1 border-b-2 text-sm font-medium ${
      tab === t
        ? "border-slate-900 text-slate-900"
        : "border-transparent text-slate-500 hover:text-slate-700"
    }`;

  return (
    <div className="space-y-6">
      {/* ── Breadcrumb + header ──────────────────────────────── */}
      <div>
        <div className="flex items-center gap-1 text-sm text-slate-500">
          <Link to="/tenants" className="hover:underline">Tenants</Link>
          <span>/</span>
          <Link to={`/tenants/${tenantId}`} className="hover:underline">{tenant.name}</Link>
          <span>/</span>
          <span className="text-slate-700 font-medium">
            {agent.display_name || agent.name}
          </span>
        </div>

        <div className="flex items-start justify-between mt-2">
          <div>
            <h1 className="text-2xl font-bold">
              {agent.display_name || agent.name}
            </h1>
            <div className="flex items-center gap-2 mt-1">
              <code className="text-xs text-slate-500 font-mono bg-slate-100 px-1.5 py-0.5 rounded">
                {agent.name}
              </code>
              <span
                className={`badge ${
                  agent.status === "active"
                    ? "bg-green-100 text-green-800"
                    : "bg-slate-200 text-slate-600"
                }`}
              >
                {agent.status}
              </span>
            </div>
          </div>
          <div className="flex gap-2 mt-1">
            {agent.status !== "active" && (
              <button onClick={() => setAgentStatus("active")} className="btn-primary">
                Activate
              </button>
            )}
            {agent.status === "active" && (
              <button onClick={() => setAgentStatus("inactive")} className="btn-secondary">
                Deactivate
              </button>
            )}
            <button onClick={deleteAgent} className="btn-danger">
              Delete
            </button>
          </div>
        </div>
      </div>

      {/* ── Stats summary ────────────────────────────────────── */}
      {stats && (
        <div className="grid grid-cols-2 lg:grid-cols-5 gap-3">
          <div className="card p-4 col-span-1">
            <div className="text-xs text-slate-500 mb-1">Total decisions</div>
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

      {/* ── Tab nav ─────────────────────────────────────────── */}
      <div className="border-b border-slate-200">
        <nav className="-mb-px flex gap-4">
          <button onClick={() => setTab("keys")} className={tabClass("keys")}>API Keys</button>
          <button onClick={() => setTab("decisions")} className={tabClass("decisions")}>Decisions</button>
          <button onClick={() => setTab("approvals")} className={tabClass("approvals")}>Approvals</button>
          <button onClick={() => setTab("history")} className={tabClass("history")}>Approval History</button>
        </nav>
      </div>

      {err && <div className="text-sm text-red-600">{err}</div>}

      {tab === "keys" && (
        <AgentKeysTab tenantId={tenantId!} agentId={agentId!} />
      )}
      {tab === "decisions" && (
        <AgentDecisionsTab agentName={agent.name} tenantId={tenantId!} />
      )}
      {tab === "approvals" && (
        <AgentApprovalsTab agentName={agent.name} tenantId={tenantId!} />
      )}
      {tab === "history" && (
        <AgentHistoryTab agentName={agent.name} />
      )}
    </div>
  );
}

/* ── API Keys tab ─────────────────────────────────────────────────────── */

function AgentKeysTab({
  tenantId,
  agentId,
}: {
  tenantId: string;
  agentId: string;
}) {
  const [keys, setKeys] = useState<ApiKey[]>([]);
  const [newKeyResult, setNewKeyResult] = useState<ApiKeyCreated | null>(null);
  const [name, setName] = useState("");
  const [upstreamUrl, setUpstreamUrl] = useState("");
  const [creating, setCreating] = useState(false);
  const [expandedKeyId, setExpandedKeyId] = useState<string | null>(null);
  const [err, setErr] = useState("");

  const load = async () => {
    try {
      const k = await api.get<ApiKey[]>(`/tenants/${tenantId}/agents/${agentId}/api-keys`);
      setKeys(k);
    } catch (e) {
      setErr(String(e));
    }
  };

  useEffect(() => { load(); }, [tenantId, agentId]);

  const create = async (e: FormEvent) => {
    e.preventDefault();
    setCreating(true);
    setErr("");
    try {
      const result = await api.post<ApiKeyCreated>(
        `/tenants/${tenantId}/agents/${agentId}/api-keys`,
        { name: name.trim() || null, upstream_url: upstreamUrl.trim() || null }
      );
      setNewKeyResult(result);
      setName("");
      setUpstreamUrl("");
      load();
    } catch (e) {
      setErr(String(e));
    } finally {
      setCreating(false);
    }
  };

  const activate = async (keyId: string) => {
    await api.post(`/tenants/${tenantId}/agents/${agentId}/api-keys/${keyId}/activate`);
    load();
  };

  const deactivate = async (keyId: string) => {
    await api.post(`/tenants/${tenantId}/agents/${agentId}/api-keys/${keyId}/deactivate`);
    load();
  };

  const revoke = async (keyId: string) => {
    if (!confirm("Revoke this API key? This cannot be undone. Agents using it will stop working.")) return;
    await api.del(`/tenants/${tenantId}/agents/${agentId}/api-keys/${keyId}`);
    load();
  };

  return (
    <div className="space-y-4">
      <p className="text-sm text-slate-500">
        Each API key can have its own set of policies. Create a key for each environment
        (e.g. <em>test</em>, <em>prod</em>) and attach the appropriate policies.
      </p>

      <form onSubmit={create} className="card p-4 space-y-2">
        <div className="flex gap-2">
          <input
            className="input flex-1"
            placeholder="Key label (e.g. production, staging)"
            value={name}
            onChange={(e) => setName(e.target.value)}
          />
          <input
            className="input flex-1"
            placeholder="Upstream URL (e.g. http://my-agent:8080)"
            value={upstreamUrl}
            onChange={(e) => setUpstreamUrl(e.target.value)}
          />
          <button type="submit" className="btn-primary whitespace-nowrap" disabled={creating}>
            Create API key
          </button>
        </div>
        <p className="text-xs text-slate-500">
          Upstream URL is where the proxy forwards requests for this key — one URL per key lets each tenant route independently.
        </p>
      </form>

      {newKeyResult && (
        <div className="card p-4 bg-amber-50 border-amber-200">
          <div className="text-sm font-medium text-amber-900">
            Save this key now — it will not be shown again.
          </div>
          <div className="mt-2 flex items-center gap-2">
            <code className="flex-1 bg-white border border-amber-200 rounded px-3 py-2 font-mono text-sm break-all">
              {newKeyResult.raw_key}
            </code>
            <button
              onClick={() => navigator.clipboard.writeText(newKeyResult.raw_key)}
              className="btn-secondary"
            >
              Copy
            </button>
            <button onClick={() => setNewKeyResult(null)} className="btn-secondary">
              Dismiss
            </button>
          </div>
        </div>
      )}

      {err && <div className="text-sm text-red-600">{err}</div>}

      <div className="space-y-2">
        {keys.map((k) => (
          <div key={k.id} className="card overflow-hidden">
            <div className="px-4 py-3 flex items-center justify-between">
              <div className="flex items-center gap-3">
                <div>
                  <div className="text-sm font-medium">{k.name || <em className="text-slate-400">unnamed</em>}</div>
                  <div className="text-xs font-mono text-slate-500">{k.key_prefix}…</div>
                  {k.upstream_url && (
                    <div className="text-xs text-slate-400 mt-0.5">{k.upstream_url}</div>
                  )}
                </div>
                <span className={`badge ${
                  k.revoked_at
                    ? "bg-red-100 text-red-700"
                    : k.status === "active"
                    ? "bg-green-100 text-green-800"
                    : "bg-slate-200 text-slate-700"
                }`}>
                  {k.revoked_at ? "revoked" : k.status}
                </span>
                {k.last_used_at && (
                  <span className="text-xs text-slate-400">
                    last used {new Date(k.last_used_at).toLocaleDateString()}
                  </span>
                )}
              </div>
              <div className="flex gap-2">
                {!k.revoked_at && k.status === "active" && (
                  <button onClick={() => deactivate(k.id)} className="btn-secondary text-xs">
                    Deactivate
                  </button>
                )}
                {!k.revoked_at && k.status !== "active" && (
                  <button onClick={() => activate(k.id)} className="btn-primary text-xs">
                    Activate
                  </button>
                )}
                {!k.revoked_at && (
                  <button onClick={() => revoke(k.id)} className="btn-danger text-xs">
                    Revoke
                  </button>
                )}
                <button
                  onClick={() => setExpandedKeyId(expandedKeyId === k.id ? null : k.id)}
                  className="btn-secondary text-xs"
                >
                  {expandedKeyId === k.id ? "Hide policies ▲" : "Policies ▼"}
                </button>
              </div>
            </div>

            {expandedKeyId === k.id && (
              <div className="border-t border-slate-200 bg-slate-50 p-4">
                <KeyPoliciesPanel tenantId={tenantId} apiKeyId={k.id} />
              </div>
            )}
          </div>
        ))}
        {keys.length === 0 && (
          <div className="card p-8 text-center text-sm text-slate-500">
            No API keys yet. Create one above.
          </div>
        )}
      </div>
    </div>
  );
}

/* ── Per-key policies panel ───────────────────────────────────────────── */

function KeyPoliciesPanel({
  tenantId,
  apiKeyId,
}: {
  tenantId: string;
  apiKeyId: string;
}) {
  const [policies, setPolicies] = useState<PolicyBundle[]>([]);
  const [version, setVersion] = useState("v1");
  const [yaml, setYaml] = useState(SAMPLE_POLICY);
  const [busy, setBusy] = useState(false);
  const [uploadErr, setUploadErr] = useState("");
  const [viewing, setViewing] = useState<PolicyDetail | null>(null);
  const [showForm, setShowForm] = useState(false);

  const load = async () => {
    const items = await api.get<PolicyBundle[]>(
      `/tenants/${tenantId}/policies?api_key_id=${apiKeyId}`
    );
    setPolicies(items);
  };

  useEffect(() => { load(); }, [tenantId, apiKeyId]);

  const upload = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setUploadErr("");
    try {
      await api.post(`/tenants/${tenantId}/policies`, {
        version,
        yaml_source: yaml,
        api_key_id: apiKeyId,
      });
      setShowForm(false);
      load();
    } catch (e) {
      setUploadErr(String(e));
    } finally {
      setBusy(false);
    }
  };

  const activate = async (id: string) => {
    await api.post(`/tenants/${tenantId}/policies/${id}/activate`);
    load();
  };

  const deactivate = async (id: string) => {
    await api.post(`/tenants/${tenantId}/policies/${id}/deactivate`);
    load();
  };

  const remove = async (id: string, ver: string) => {
    if (!confirm(`Delete policy "${ver}"?`)) return;
    try {
      await api.del(`/tenants/${tenantId}/policies/${id}`);
      load();
    } catch (e) {
      alert(String(e));
    }
  };

  const view = async (id: string) => {
    const d = await api.get<PolicyDetail>(`/tenants/${tenantId}/policies/${id}`);
    setViewing(d);
  };

  const activePolicy = policies.find((p) => p.is_active);

  return (
    <div className="space-y-3">
      <div className="flex items-center justify-between">
        <div className="text-xs font-medium text-slate-600">
          Policies for this API key
          {activePolicy ? (
            <span className="ml-2 badge bg-green-100 text-green-800">active: {activePolicy.version}</span>
          ) : (
            <span className="ml-2 badge bg-red-100 text-red-700">no active policy — requests will be DENIED</span>
          )}
        </div>
        <button onClick={() => setShowForm(!showForm)} className="btn-secondary text-xs">
          {showForm ? "Cancel" : "+ Upload policy"}
        </button>
      </div>

      {showForm && (
        <form onSubmit={upload} className="space-y-2 bg-white rounded border border-slate-200 p-3">
          <input
            className="input w-full"
            placeholder="Version (e.g. v1)"
            value={version}
            onChange={(e) => setVersion(e.target.value)}
            required
          />
          <textarea
            className="input font-mono text-xs w-full"
            rows={12}
            value={yaml}
            onChange={(e) => setYaml(e.target.value)}
          />
          {uploadErr && <div className="text-xs text-red-600">{uploadErr}</div>}
          <button type="submit" className="btn-primary text-xs" disabled={busy}>
            {busy ? "Uploading…" : "Upload policy"}
          </button>
        </form>
      )}

      {policies.length > 0 ? (
        <table className="w-full text-xs">
          <thead className="text-slate-500 text-left">
            <tr>
              <th className="pb-1 font-medium">Version</th>
              <th className="pb-1 font-medium">Uploaded</th>
              <th className="pb-1 font-medium">Status</th>
              <th></th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {policies.map((p) => (
              <tr key={p.id}>
                <td className="py-1.5 font-mono">{p.version}</td>
                <td className="py-1.5 text-slate-500">{new Date(p.uploaded_at).toLocaleString()}</td>
                <td className="py-1.5">
                  {p.is_active ? (
                    <span className="badge bg-green-100 text-green-800">active</span>
                  ) : (
                    <span className="badge bg-slate-200 text-slate-700">inactive</span>
                  )}
                </td>
                <td className="py-1.5 text-right space-x-1">
                  <button onClick={() => view(p.id)} className="btn-secondary text-xs">View</button>
                  {!p.is_active && (
                    <button onClick={() => activate(p.id)} className="btn-primary text-xs">Activate</button>
                  )}
                  {p.is_active && (
                    <button onClick={() => deactivate(p.id)} className="btn-secondary text-xs">Deactivate</button>
                  )}
                  {!p.is_active && (
                    <button onClick={() => remove(p.id, p.version)} className="btn-danger text-xs">Delete</button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : (
        <div className="text-xs text-slate-400 text-center py-3">
          No policies for this key yet. Upload one to enable decisions.
        </div>
      )}

      {viewing && (
        <div
          className="fixed inset-0 bg-black/40 flex items-center justify-center p-6 z-50"
          onClick={() => setViewing(null)}
        >
          <div
            className="card w-full max-w-3xl max-h-[80vh] overflow-auto p-6"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex justify-between items-start mb-3">
              <div className="text-lg font-bold">Policy {viewing.version}</div>
              <button onClick={() => setViewing(null)} className="btn-secondary">Close</button>
            </div>
            <pre className="bg-slate-900 text-slate-100 p-4 rounded text-xs overflow-auto whitespace-pre-wrap">
              {viewing.yaml_source}
            </pre>
          </div>
        </div>
      )}
    </div>
  );
}

/* ── Decisions tab ────────────────────────────────────────────────────── */

function AgentDecisionsTab({
  agentName,
  tenantId,
}: {
  agentName: string;
  tenantId: string;
}) {
  const [items, setItems] = useState<Decision[]>([]);
  const [verdict, setVerdict] = useState("");
  const [err, setErr] = useState("");

  const load = () => {
    const qs = new URLSearchParams({
      tenant_id: tenantId,
      agent_id: agentName,
      ...(verdict && { verdict }),
    });
    api
      .get<Decision[]>(`/decisions?${qs}`)
      .then(setItems)
      .catch((e) => setErr(String(e)));
  };

  useEffect(() => { load(); }, [agentName, tenantId, verdict]);

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <p className="text-sm text-slate-500">All policy decisions for this agent</p>
        <div className="flex gap-2">
          <select
            className="input w-44"
            value={verdict}
            onChange={(e) => setVerdict(e.target.value)}
          >
            <option value="">all verdicts</option>
            <option>ALLOW</option>
            <option>DENY</option>
            <option>TRANSFORM</option>
            <option>REQUIRE_APPROVAL</option>
          </select>
          <button onClick={load} className="btn-secondary">Refresh</button>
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
              <th className="px-4 py-2 font-medium">Policy</th>
              <th className="px-4 py-2 font-medium">Latency</th>
              <th className="px-4 py-2 font-medium">Reason</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200">
            {items.map((d) => (
              <tr key={d.id} className="hover:bg-slate-50">
                <td className="px-4 py-2 text-slate-500 whitespace-nowrap">{fmt(d.issued_at)}</td>
                <td className="px-4 py-2">
                  <span className={`badge ${verdictColor[d.verdict] ?? "bg-slate-100 text-slate-700"}`}>
                    {d.verdict}
                  </span>
                </td>
                <td className="px-4 py-2 font-mono text-xs">{d.action}</td>
                <td className="px-4 py-2 font-mono text-xs text-slate-500">{d.policy_version}</td>
                <td className="px-4 py-2 text-slate-500">{d.latency_ms.toFixed(1)} ms</td>
                <td className="px-4 py-2 text-slate-600">{d.reason}</td>
              </tr>
            ))}
            {items.length === 0 && (
              <tr>
                <td colSpan={6} className="px-4 py-8 text-center text-sm text-slate-500">
                  No decisions yet for this agent.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}

/* ── Approvals tab ────────────────────────────────────────────────────── */

function AgentApprovalsTab({
  agentName,
  tenantId,
}: {
  agentName: string;
  tenantId: string;
}) {
  const [items, setItems] = useState<Approval[]>([]);
  const [statusFilter, setStatusFilter] = useState("pending");
  const [err, setErr] = useState("");

  const load = () => {
    const qs = new URLSearchParams({
      agent_id: agentName,
      tenant_id: tenantId,
      ...(statusFilter && { status: statusFilter }),
    });
    api
      .get<Approval[]>(`/approvals?${qs}`)
      .then(setItems)
      .catch((e) => setErr(String(e)));
  };

  useEffect(() => { load(); }, [agentName, tenantId, statusFilter]);

  const resolve = async (id: string, approve: boolean) => {
    const note = approve ? null : prompt("Reason for denial (optional)") || null;
    await api.post(`/approvals/${id}/resolve`, { approve, note });
    load();
  };

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <p className="text-sm text-slate-500">Approval requests from this agent</p>
        <select
          className="input w-44"
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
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
                  <span className={`badge ${approvalBadge[a.status] ?? "bg-slate-100 text-slate-700"}`}>
                    {a.status}
                  </span>
                  <code className="text-sm font-mono">{a.action}</code>
                </div>
                <div className="text-sm mt-2 text-slate-700">{a.reason}</div>
                <pre className="text-xs bg-slate-100 rounded p-2 mt-2 overflow-x-auto">
                  {JSON.stringify(a.params, null, 2)}
                </pre>
                <div className="text-xs text-slate-500 mt-2">
                  Created {fmt(a.created_at)} · expires {fmt(a.expires_at)}
                  {a.resolved_by && <> · resolved by <strong>{a.resolved_by}</strong></>}
                  {a.resolved_at && <> · at {fmt(a.resolved_at)}</>}
                  {a.resolution_note && <> · "{a.resolution_note}"</>}
                </div>
              </div>
              {a.status === "pending" && (
                <div className="flex flex-col gap-2 ml-4">
                  <button onClick={() => resolve(a.id, true)} className="btn-primary">
                    Approve
                  </button>
                  <button onClick={() => resolve(a.id, false)} className="btn-danger">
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

/* ── Approval History tab ─────────────────────────────────────────────── */

function AgentHistoryTab({ agentName }: { agentName: string }) {
  const [items, setItems] = useState<ManualApprovalAudit[]>([]);
  const [verdictFilter, setVerdictFilter] = useState("");
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [err, setErr] = useState("");

  const load = () => {
    const qs = new URLSearchParams({ agent_id: agentName });
    if (verdictFilter) qs.set("verdict", verdictFilter);
    api
      .get<ManualApprovalAudit[]>(`/approval-history?${qs}`)
      .then(setItems)
      .catch((e) => setErr(String(e)));
  };

  useEffect(() => { load(); }, [agentName, verdictFilter]);

  const approved = items.filter((i) => i.verdict === "approved").length;
  const denied = items.filter((i) => i.verdict === "denied").length;

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <p className="text-sm text-slate-500">Every manual approve / deny decision for this agent</p>
        <div className="flex gap-2">
          <select
            className="input w-44"
            value={verdictFilter}
            onChange={(e) => setVerdictFilter(e.target.value)}
          >
            <option value="">all</option>
            <option value="approved">approved</option>
            <option value="denied">denied</option>
          </select>
          <button onClick={load} className="btn-secondary">Refresh</button>
        </div>
      </div>

      {err && <div className="text-sm text-red-600">{err}</div>}

      <div className="grid grid-cols-3 gap-4">
        <div className="card p-4">
          <div className="text-xs text-slate-500 mb-1">Total reviewed</div>
          <div className="text-2xl font-bold">{items.length}</div>
        </div>
        <div className="card p-4">
          <div className="text-xs text-slate-500 mb-1">Approved</div>
          <div className="text-2xl font-bold text-green-700">{approved}</div>
        </div>
        <div className="card p-4">
          <div className="text-xs text-slate-500 mb-1">Denied</div>
          <div className="text-2xl font-bold text-red-700">{denied}</div>
        </div>
      </div>

      <div className="card overflow-hidden">
        <table className="w-full text-sm">
          <thead className="bg-slate-50 text-slate-600 text-left">
            <tr>
              <th className="px-4 py-2 font-medium">Resolved At</th>
              <th className="px-4 py-2 font-medium">Verdict</th>
              <th className="px-4 py-2 font-medium">Action</th>
              <th className="px-4 py-2 font-medium">Resolved By</th>
              <th className="px-4 py-2 font-medium">Note</th>
              <th className="px-4 py-2 font-medium">Params</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200">
            {items.map((item) => (
              <Fragment key={item.id}>
                <tr
                  className="hover:bg-slate-50 cursor-pointer"
                  onClick={() => setExpandedId(expandedId === item.id ? null : item.id)}
                >
                  <td className="px-4 py-2 text-slate-500 whitespace-nowrap">{fmt(item.resolved_at)}</td>
                  <td className="px-4 py-2">
                    <span className={`badge ${historyBadge[item.verdict] ?? "bg-slate-100 text-slate-700"}`}>
                      {item.verdict}
                    </span>
                  </td>
                  <td className="px-4 py-2 font-mono text-xs">{item.action}</td>
                  <td className="px-4 py-2 text-slate-700">{item.resolved_by}</td>
                  <td className="px-4 py-2 text-slate-600">
                    {item.resolution_note ?? <span className="text-slate-400">—</span>}
                  </td>
                  <td className="px-4 py-2">
                    <span className="text-xs text-slate-400 select-none">
                      {expandedId === item.id ? "▲" : "▼"}
                    </span>
                  </td>
                </tr>
                {expandedId === item.id && (
                  <tr>
                    <td colSpan={6} className="px-6 py-4 bg-slate-50 border-b border-slate-200">
                      <div className="grid grid-cols-2 gap-6 text-xs">
                        <div className="space-y-2">
                          <div>
                            <div className="font-medium text-slate-600 mb-0.5">Approval Request ID</div>
                            <code className="font-mono text-slate-500 break-all">
                              {item.approval_request_id ?? "—"}
                            </code>
                          </div>
                          <div>
                            <div className="font-medium text-slate-600 mb-0.5">Row logged at</div>
                            <span className="text-slate-500">{fmt(item.created_at)}</span>
                          </div>
                        </div>
                        <div>
                          <div className="font-medium text-slate-600 mb-1">Params</div>
                          {Object.keys(item.params).length === 0 ? (
                            <span className="text-slate-400">(no params)</span>
                          ) : (
                            <pre className="bg-white border border-slate-200 rounded p-2 overflow-x-auto text-slate-700">
                              {JSON.stringify(item.params, null, 2)}
                            </pre>
                          )}
                        </div>
                      </div>
                    </td>
                  </tr>
                )}
              </Fragment>
            ))}
            {items.length === 0 && (
              <tr>
                <td colSpan={6} className="px-4 py-10 text-center text-sm text-slate-500">
                  No manual approval history for this agent yet.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
