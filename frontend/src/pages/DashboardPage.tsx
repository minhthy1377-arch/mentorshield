import React, { useEffect, useState } from "react";
import { Laptop, ShieldCheck, Smartphone, Terminal } from "lucide-react";
import { getDashboardApi } from "../services/apiClient";
import type { DashboardStats } from "../types/api";

interface DashboardPageProps {
  onModeChange: (mode: "live" | "mock") => void;
}

const BENCHMARK_ROWS = [
  {
    suite: "Phân tích hội thoại lừa đảo vs tương tác thật",
    samples: 105,
    precision: "100.0%",
    recall: "97.7%",
    fpr: "0.0%",
  },
  {
    suite: "Static Scanner (Plugin/APK sạch vs mẫu độc hại)",
    samples: 20,
    precision: "100.0%",
    recall: "95.0%",
    fpr: "0.0%",
  },
];

export const DashboardPage: React.FC<DashboardPageProps> = ({ onModeChange }) => {
  const [stats, setStats] = useState<DashboardStats | null>(null);

  useEffect(() => {
    (async () => {
      const res = await getDashboardApi();
      onModeChange(res.mode);
      setStats(res.data);
    })();
  }, []);

  const deviceEntries = Object.entries(stats?.events_by_device || {});

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-bold text-white sm:text-2xl">
          Dashboard Đồng bộ & Thực nghiệm Bảo mật
        </h1>
        <p className="text-xs text-slate-400 sm:text-sm">
          Thống kê sự kiện PC ↔ Mobile, hiệu năng phát hiện Điểm gãy và nhật ký chặn tấn công vào chính hệ thống.
        </p>
      </div>

      {/* Top KPI Cards */}
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <div className="text-xs text-slate-400">Hồ sơ đang theo dõi</div>
          <div className="mt-1 text-2xl font-bold text-white">
            {stats?.total_threads ?? 0}
          </div>
        </div>
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <div className="text-xs text-slate-400">Cảnh báo nguy hiểm đã chặn</div>
          <div className="mt-1 text-2xl font-bold text-rose-400">
            {stats?.pivots_detected ?? 0}
          </div>
        </div>
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <div className="text-xs text-slate-400">Tấn công hệ thống bị chặn</div>
          <div className="mt-1 text-2xl font-bold text-amber-400">
            {stats?.security_blocks ?? 0}
          </div>
        </div>
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <div className="text-xs text-slate-400">Chính sách lưu trữ</div>
          <div className="mt-1 flex items-center gap-1.5 text-sm font-bold text-emerald-400">
            <ShieldCheck className="h-4 w-4" /> Zero-Retention
          </div>
        </div>
      </div>

      <div className="grid gap-5 lg:grid-cols-2">
        {/* PC vs Mobile Breakdown */}
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <h2 className="mb-3 text-sm font-semibold text-white">
            Phân bố sự kiện theo Thiết bị (PC vs Điện thoại)
          </h2>
          <div className="space-y-2.5">
            {deviceEntries.map(([device, count]) => {
              const isMobile = device.startsWith("mobile");
              return (
                <div
                  key={device}
                  className="flex items-center justify-between rounded-lg border border-slate-800 bg-slate-950 px-3 py-2.5 text-xs"
                >
                  <span className="flex items-center gap-2 font-mono text-slate-200">
                    {isMobile ? (
                      <Smartphone className="h-4 w-4 text-emerald-400" />
                    ) : (
                      <Laptop className="h-4 w-4 text-sky-400" />
                    )}
                    {device}
                  </span>
                  <span className="font-bold text-white">{count} sự kiện</span>
                </div>
              );
            })}
          </div>
        </div>

        {/* Benchmark Precision / Recall / FPR */}
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <h2 className="mb-3 text-sm font-semibold text-white">
            Bảng đo lường Precision / Recall / False Positive Rate
          </h2>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-slate-400">
                <tr>
                  <th className="pb-2">Bộ kiểm thử</th>
                  <th className="pb-2">Mẫu</th>
                  <th className="pb-2">Precision</th>
                  <th className="pb-2">Recall</th>
                  <th className="pb-2">FPR</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80 text-slate-200">
                {BENCHMARK_ROWS.map((row) => (
                  <tr key={row.suite}>
                    <td className="py-2.5 pr-2 font-medium">{row.suite}</td>
                    <td className="py-2.5 font-mono">{row.samples}</td>
                    <td className="py-2.5 font-mono text-emerald-400">{row.precision}</td>
                    <td className="py-2.5 font-mono text-sky-400">{row.recall}</td>
                    <td className="py-2.5 font-mono text-amber-300">{row.fpr}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {/* Security Audit Logs */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
        <div className="mb-3 flex items-center gap-2">
          <Terminal className="h-4 w-4 text-amber-400" />
          <h2 className="text-sm font-semibold text-white">
            Nhật ký Phòng thủ Hệ thống (Prompt Injection / Zip Bomb / SSRF)
          </h2>
        </div>
        <div className="space-y-2">
          {(stats?.recent_security_logs || []).map((log, i) => (
            <div
              key={i}
              className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950 px-3 py-2 text-xs"
            >
              <div className="flex items-center gap-2">
                <span className="rounded bg-rose-500/20 px-2 py-0.5 font-mono font-bold text-rose-300">
                  {log.event_type}
                </span>
                <span className="font-mono text-slate-400">ip:{log.ip_hash}</span>
                <span className="text-slate-200">{JSON.stringify(log.details)}</span>
              </div>
              <span className="text-[11px] text-slate-500">
                {new Date(log.created_at).toLocaleString("vi-VN")}
              </span>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};
