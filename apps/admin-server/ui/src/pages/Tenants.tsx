import { FormEvent, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api, Tenant } from "../api";

export default function Tenants() {
  const [tenants, setTenants] = useState<Tenant[]>([]);
  const [creating, setCreating] = useState(false);
  const [name, setName] = useState("");
  const [password, setPassword] = useState("");
  const [err, setErr] = useState("");

  const load = () =>
    api.get<Tenant[]>("/tenants").then(setTenants).catch((e) => setErr(String(e)));

  useEffect(() => {
    load();
  }, []);

  const create = async (e: FormEvent) => {
    e.preventDefault();
    if (!name.trim()) return;
    setErr("");
    try {
      await api.post<Tenant>("/tenants", {
        name: name.trim(),
        password: password || null,
      });
      setName("");
      setPassword("");
      setCreating(false);
      load();
    } catch (e: any) {
      setErr(String(e));
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <h1 className="text-2xl font-bold">Tenants</h1>
        <button onClick={() => setCreating(true)} className="btn-primary">
          + New tenant
        </button>
      </div>

      {creating && (
        <form onSubmit={create} className="card p-4 space-y-3">
          <div className="flex gap-2">
            <input
              autoFocus
              className="input flex-1"
              placeholder="Tenant name (e.g. Acme Inc.)"
              value={name}
              onChange={(e) => setName(e.target.value)}
              required
            />
            <input
              type="password"
              className="input flex-1"
              placeholder="Password to lock this tenant (optional)"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
            />
          </div>
          {password && (
            <p className="text-xs text-slate-500">
              Opening this tenant will require this password.
            </p>
          )}
          <div className="flex gap-2">
            <button type="submit" className="btn-primary">
              Create
            </button>
            <button
              type="button"
              onClick={() => { setCreating(false); setName(""); setPassword(""); }}
              className="btn-secondary"
            >
              Cancel
            </button>
          </div>
        </form>
      )}

      {err && <div className="text-sm text-red-600">{err}</div>}

      <div className="card overflow-hidden">
        <table className="w-full text-sm">
          <thead className="bg-slate-50 text-slate-600 text-left">
            <tr>
              <th className="px-4 py-2 font-medium">Name</th>
              <th className="px-4 py-2 font-medium">Status</th>
              <th className="px-4 py-2 font-medium">Created</th>
              <th></th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200">
            {tenants.map((t) => (
              <tr key={t.id} className="hover:bg-slate-50">
                <td className="px-4 py-2">
                  <Link to={`/tenants/${t.id}`} className="text-blue-600 hover:underline">
                    {t.name}
                  </Link>
                </td>
                <td className="px-4 py-2">
                  <span
                    className={`badge ${
                      t.status === "active"
                        ? "bg-green-100 text-green-800"
                        : "bg-slate-200 text-slate-700"
                    }`}
                  >
                    {t.status}
                  </span>
                </td>
                <td className="px-4 py-2 text-slate-500">
                  {new Date(t.created_at).toLocaleString()}
                </td>
                <td className="px-4 py-2 text-right">
                  <Link to={`/tenants/${t.id}`} className="text-slate-500 hover:text-slate-900">
                    →
                  </Link>
                </td>
              </tr>
            ))}
            {tenants.length === 0 && (
              <tr>
                <td colSpan={4} className="px-4 py-8 text-center text-sm text-slate-500">
                  No tenants yet. Create your first one above.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
