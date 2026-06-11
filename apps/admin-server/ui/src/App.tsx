import { useEffect, useState } from "react";
import { Navigate, Route, Routes } from "react-router-dom";
import Layout from "./components/Layout";
import { api } from "./api";
import Login from "./pages/Login";
import Dashboard from "./pages/Dashboard";
import Tenants from "./pages/Tenants";
import TenantDetail from "./pages/TenantDetail";
import AgentDetail from "./pages/AgentDetail";
import Audit from "./pages/Audit";

type AuthState = "loading" | "anon" | "user";

export default function App() {
  const [auth, setAuth] = useState<AuthState>("loading");
  const [email, setEmail] = useState<string>("");

  useEffect(() => {
    api
      .get<{ email: string }>("/auth/me")
      .then((r) => {
        setEmail(r.email);
        setAuth("user");
      })
      .catch(() => setAuth("anon"));
  }, []);

  if (auth === "loading") return <div className="p-8 text-slate-400">Loading…</div>;

  return (
    <Routes>
      <Route
        path="/login"
        element={
          auth === "user" ? (
            <Navigate to="/" replace />
          ) : (
            <Login
              onSuccess={(e) => {
                setEmail(e);
                setAuth("user");
              }}
            />
          )
        }
      />
      <Route
        path="/"
        element={
          auth === "user" ? (
            <Layout email={email} onLogout={() => setAuth("anon")} />
          ) : (
            <Navigate to="/login" replace />
          )
        }
      >
        <Route index element={<Dashboard />} />
        <Route path="tenants" element={<Tenants />} />
        <Route path="tenants/:id" element={<TenantDetail />} />
        <Route path="tenants/:id/agents/:agentId" element={<AgentDetail />} />
        <Route path="audit" element={<Audit />} />
      </Route>
    </Routes>
  );
}
