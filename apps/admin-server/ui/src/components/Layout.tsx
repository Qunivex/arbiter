import { NavLink, Outlet, useNavigate } from "react-router-dom";
import { api } from "../api";

const navClass = ({ isActive }: { isActive: boolean }) =>
  `block px-3 py-2 rounded-md text-sm font-medium ${
    isActive ? "bg-slate-900 text-white" : "text-slate-700 hover:bg-slate-200"
  }`;

export default function Layout({
  email,
  onLogout,
}: {
  email: string;
  onLogout: () => void;
}) {
  const navigate = useNavigate();

  const logout = async () => {
    try {
      await api.post("/auth/logout");
    } catch {}
    onLogout();
    navigate("/login");
  };

  return (
    <div className="min-h-screen flex">
      <aside className="w-56 bg-white border-r border-slate-200 flex flex-col">
        <div className="px-4 py-4 border-b border-slate-200">
          <div className="text-lg font-bold tracking-tight">Arbiter</div>
          <div className="text-xs text-slate-500">Admin Console</div>
        </div>
        <nav className="flex-1 p-2 space-y-1">
          <NavLink to="/" end className={navClass}>
            Dashboard
          </NavLink>
          <NavLink to="/tenants" className={navClass}>
            Tenants
          </NavLink>
          <NavLink to="/audit" className={navClass}>
            Audit Log
          </NavLink>
        </nav>
        <div className="p-3 border-t border-slate-200 text-xs">
          <div className="truncate text-slate-600 mb-2">{email}</div>
          <button onClick={logout} className="btn-secondary w-full justify-center">
            Sign out
          </button>
        </div>
      </aside>
      <main className="flex-1 overflow-auto">
        <div className="max-w-6xl mx-auto p-6">
          <Outlet />
        </div>
      </main>
    </div>
  );
}
