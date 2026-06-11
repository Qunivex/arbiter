const BASE = "/admin/v1";

async function rawReq(path: string, init?: RequestInit): Promise<Response> {
  const res = await fetch(`${BASE}${path}`, {
    credentials: "include",
    headers: { "Content-Type": "application/json", ...(init?.headers || {}) },
    ...init,
  });
  if (res.status === 401) {
    if (!path.startsWith("/auth/")) window.location.href = "/login";
    throw new Error("unauthorized");
  }
  if (!res.ok) {
    const detail = await res.text();
    throw new Error(detail || res.statusText);
  }
  return res;
}

async function req<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await rawReq(path, init);
  if (res.status === 204) return undefined as T;
  return res.json() as Promise<T>;
}

/** GET that also returns the X-Total-Count header (when the server sends one). */
async function getWithTotal<T>(path: string): Promise<{ items: T; total: number | null }> {
  const res = await rawReq(path);
  const totalHdr = res.headers.get("X-Total-Count");
  const total = totalHdr == null ? null : Number(totalHdr);
  const items = (await res.json()) as T;
  return { items, total };
}

export const api = {
  get: <T>(p: string) => req<T>(p),
  getWithTotal,
  post: <T>(p: string, body?: unknown) =>
    req<T>(p, { method: "POST", body: body ? JSON.stringify(body) : undefined }),
  patch: <T>(p: string, body?: unknown) =>
    req<T>(p, { method: "PATCH", body: body ? JSON.stringify(body) : undefined }),
  del: <T>(p: string) => req<T>(p, { method: "DELETE" }),
};

export type Tenant = {
  id: string;
  name: string;
  status: string;
  created_at: string;
  has_password: boolean;
};

export type ApiKey = {
  id: string;
  tenant_id: string;
  agent_id: string | null;
  name: string | null;
  key_prefix: string;
  status: string;
  upstream_url: string | null;
  created_at: string;
  last_used_at: string | null;
  revoked_at: string | null;
};

export type ApiKeyCreated = ApiKey & { raw_key: string };

export type Agent = {
  id: string;
  tenant_id: string;
  name: string;
  display_name: string | null;
  status: "active" | "inactive";
  created_at: string;
};

export type PolicyBundle = {
  id: string;
  tenant_id: string;
  api_key_id: string | null;
  version: string;
  is_active: boolean;
  uploaded_at: string;
  uploaded_by: string | null;
};

export type PolicyDetail = PolicyBundle & { yaml_source: string };

export type Approval = {
  id: string;
  tenant_id: string;
  agent_id: string;
  action: string;
  params: Record<string, unknown>;
  reason: string;
  status: "pending" | "approved" | "denied" | "expired";
  created_at: string;
  expires_at: string;
  resolved_at: string | null;
  resolved_by: string | null;
  resolution_note: string | null;
};

export type Decision = {
  id: string;
  tenant_id: string;
  agent_id: string;
  api_key_id: string | null;
  action: string;
  params: Record<string, unknown>;
  verdict: string;
  reason: string | null;
  policy_version: string;
  latency_ms: number;
  issued_at: string;
};

export type AuditEntry = Decision;

export type AuditStats = {
  decisions_total: number;
  by_verdict: Record<string, number>;
  top_actions: Record<string, number>;
};

export type Stats = {
  decisions_total: number;
  by_verdict: Record<string, number>;
};

export type ManualApprovalAudit = {
  id: string;
  approval_request_id: string | null;
  tenant_id: string;
  agent_id: string;
  api_key_id: string | null;
  action: string;
  params: Record<string, unknown>;
  verdict: "approved" | "denied";
  resolved_by: string;
  resolution_note: string | null;
  resolved_at: string;
  created_at: string;
};
