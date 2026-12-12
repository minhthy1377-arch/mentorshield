import React from "react";
import { NavLink } from "react-router-dom";
import {
  Activity,
  BarChart3,
  BotMessageSquare,
  SearchCheck,
  ShieldAlert,
  Smartphone,
  Laptop,
} from "lucide-react";

interface LayoutProps {
  children: React.ReactNode;
  apiMode?: "live" | "mock";
}

const NAV_ITEMS = [
  { to: "/threads", label: "Hồ sơ Mentor", icon: Activity },
  { to: "/analyze", label: "Trung tâm Soi", icon: SearchCheck },
  { to: "/sandbox", label: "Demo Sandbox", icon: BotMessageSquare },
  { to: "/dashboard", label: "Dashboard", icon: BarChart3 },
];

export const Layout: React.FC<LayoutProps> = ({ children, apiMode = "mock" }) => {
  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 pb-20 md:pb-8">
      {/* Top Desktop / Mobile Header */}
      <header className="sticky top-0 z-40 border-b border-slate-800 bg-slate-950/90 backdrop-blur">
        <div className="mx-auto flex max-w-6xl items-center justify-between px-4 py-3">
          <NavLink to="/threads" className="flex items-center gap-2.5">
            <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-rose-500/15 ring-1 ring-rose-500/40">
              <ShieldAlert className="h-5 w-5 text-rose-400" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <span className="text-base font-bold tracking-tight text-white">
                  MentorShield
                </span>
                <span className="rounded-full bg-slate-800 px-2 py-0.5 text-[10px] font-semibold text-emerald-400">
                  PC ↔ Mobile
                </span>
              </div>
              <p className="hidden text-[11px] text-slate-400 sm:block">
                Stateful Trust Tracker & Safe Onboarding Scanner
              </p>
            </div>
          </NavLink>

          {/* Desktop Navigation */}
          <nav className="hidden items-center gap-1 md:flex">
            {NAV_ITEMS.map(({ to, label, icon: Icon }) => (
              <NavLink
                key={to}
                to={to}
                className={({ isActive }) =>
                  `flex items-center gap-2 rounded-lg px-3 py-2 text-sm font-medium transition ${
                    isActive
                      ? "bg-slate-800 text-white ring-1 ring-slate-700"
                      : "text-slate-400 hover:bg-slate-900 hover:text-slate-200"
                  }`
                }
              >
                <Icon className="h-4 w-4" />
                {label}
              </NavLink>
            ))}
          </nav>

          {/* Sync & Mode Indicator */}
          <div className="flex items-center gap-2 text-xs">
            <span className="hidden items-center gap-1 rounded-lg bg-slate-900 px-2.5 py-1.5 text-slate-300 ring-1 ring-slate-800 sm:flex">
              <Laptop className="h-3.5 w-3.5 text-sky-400" />
              <Smartphone className="h-3.5 w-3.5 text-emerald-400" />
              <span>Đồng bộ</span>
            </span>
            <span
              className={`rounded-lg px-2.5 py-1.5 font-medium ring-1 ${
                apiMode === "live"
                  ? "bg-emerald-500/10 text-emerald-300 ring-emerald-500/30"
                  : "bg-amber-500/10 text-amber-300 ring-amber-500/30"
              }`}
              title={
                apiMode === "live"
                  ? "Đang kết nối FastAPI Backend"
                  : "Đang chạy chế độ Demo/Mock cục bộ (tự động nối Backend khi bật)"
              }
            >
              {apiMode === "live" ? "Live API" : "Demo Mode"}
            </span>
          </div>
        </div>
      </header>

      {/* Main Content */}
      <main className="mx-auto max-w-6xl px-4 py-5">{children}</main>

      {/* Mobile Bottom Navigation Bar (PWA friendly) */}
      <nav className="fixed bottom-0 left-0 right-0 z-40 grid grid-cols-4 border-t border-slate-800 bg-slate-950/95 backdrop-blur md:hidden">
        {NAV_ITEMS.map(({ to, label, icon: Icon }) => (
          <NavLink
            key={to}
            to={to}
            className={({ isActive }) =>
              `flex flex-col items-center justify-center gap-1 py-2.5 text-[11px] font-medium ${
                isActive ? "text-rose-400" : "text-slate-400"
              }`
            }
          >
            <Icon className="h-4 w-4" />
            <span className="truncate">{label}</span>
          </NavLink>
        ))}
      </nav>
    </div>
  );
};
