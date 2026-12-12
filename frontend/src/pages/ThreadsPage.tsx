import React, { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import {
  AlertTriangle,
  CheckCircle2,
  Laptop,
  Plus,
  ShieldAlert,
  Smartphone,
  ArrowRight,
} from "lucide-react";
import { TrustCurveChart } from "../components/TrustCurveChart";
import {
  createThreadLocalProfile,
  getThreadDetailApi,
  listThreadsApi,
} from "../services/apiClient";
import type { MentorThreadDetail, MentorThreadSummary } from "../types/api";

interface ThreadsPageProps {
  onModeChange: (mode: "live" | "mock") => void;
}

const RISK_BADGE: Record<number, { label: string; cls: string }> = {
  1: { label: "An toàn", cls: "bg-emerald-500/15 text-emerald-300 ring-emerald-500/30" },
  2: { label: "Cần theo dõi", cls: "bg-yellow-500/15 text-yellow-300 ring-yellow-500/30" },
  3: { label: "Cảnh báo", cls: "bg-orange-500/15 text-orange-300 ring-orange-500/30" },
  4: { label: "Nguy hiểm", cls: "bg-rose-500/20 text-rose-300 ring-rose-500/40" },
};

export const ThreadsPage: React.FC<ThreadsPageProps> = ({ onModeChange }) => {
  const navigate = useNavigate();
  const [threads, setThreads] = useState<MentorThreadSummary[]>([]);
  const [selected, setSelected] = useState<MentorThreadDetail | null>(null);
  const [newAlias, setNewAlias] = useState("");
  const [newPlatform, setNewPlatform] = useState("zalo");
  const [showForm, setShowForm] = useState(false);

  const loadAll = async () => {
    const res = await listThreadsApi();
    onModeChange(res.mode);
    setThreads(res.data);
    if (res.data.length > 0) {
      const detail = await getThreadDetailApi(res.data[0].id);
      if (detail.data) setSelected(detail.data);
    }
  };

  useEffect(() => {
    void loadAll();
  }, []);

  const handleSelectThread = async (id: string) => {
    const detail = await getThreadDetailApi(id);
    onModeChange(detail.mode);
    if (detail.data) setSelected(detail.data);
  };

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newAlias.trim()) return;
    const created = await createThreadLocalProfile(newAlias.trim(), newPlatform);
    setThreads((prev) => [created, ...prev]);
    setSelected(created);
    setNewAlias("");
    setShowForm(false);
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold text-white sm:text-2xl">
            Hồ sơ Mentor / Dự án dài ngày
          </h1>
          <p className="text-xs text-slate-400 sm:text-sm">
            Theo dõi xuyên nhiều ngày trên PC & Điện thoại — không báo nhầm người tốt, chỉ cảnh báo khi xuất hiện dấu hiệu lừa đảo.
          </p>
        </div>
        <button
          type="button"
          onClick={() => setShowForm((v) => !v)}
          className="flex items-center gap-1.5 rounded-xl bg-rose-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-rose-500 sm:text-sm"
        >
          <Plus className="h-4 w-4" />
          Tạo hồ sơ mới
        </button>
      </div>

      {showForm && (
        <form
          onSubmit={handleCreate}
          className="grid gap-3 rounded-xl border border-slate-800 bg-slate-900/80 p-4 sm:grid-cols-3"
        >
          <input
            type="text"
            value={newAlias}
            onChange={(e) => setNewAlias(e.target.value)}
            placeholder="VD: Anh Tuấn – Mentor Backend"
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white focus:border-rose-500 focus:outline-none"
          />
          <select
            value={newPlatform}
            onChange={(e) => setNewPlatform(e.target.value)}
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
          >
            <option value="zalo">Zalo (ĐT) + Discord (PC)</option>
            <option value="messenger">Messenger + Gmail</option>
            <option value="telegram">Telegram</option>
          </select>
          <button
            type="submit"
            className="rounded-lg bg-emerald-600 px-4 py-2 text-sm font-semibold text-white hover:bg-emerald-500"
          >
            Lưu hồ sơ
          </button>
        </form>
      )}

      <div className="grid gap-5 lg:grid-cols-12">
        {/* Left: Mentor Threads List */}
        <div className="space-y-3 lg:col-span-5">
          {threads.map((t) => {
            const badge = RISK_BADGE[t.current_phase] || RISK_BADGE[1];
            const isSelected = selected?.id === t.id;
            return (
              <button
                key={t.id}
                type="button"
                onClick={() => handleSelectThread(t.id)}
                className={`w-full rounded-xl border p-4 text-left transition ${
                  isSelected
                    ? "border-rose-500/60 bg-slate-900 shadow-lg shadow-rose-950/20"
                    : "border-slate-800 bg-slate-900/50 hover:border-slate-700"
                }`}
              >
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <h2 className="font-semibold text-white">{t.mentor_alias}</h2>
                    <p className="mt-0.5 text-xs text-slate-400">Kênh: {t.platform}</p>
                  </div>
                  <span className={`rounded-full px-2.5 py-1 text-[11px] font-semibold ring-1 ${badge.cls}`}>
                    {badge.label}
                  </span>
                </div>
                <div className="mt-3 flex items-center justify-between text-xs">
                  <span className="flex items-center gap-1.5 text-slate-300">
                    {t.pivot_detected ? (
                      <>
                        <ShieldAlert className="h-4 w-4 text-rose-400" />
                        <span className="font-semibold text-rose-300">Phát hiện Điểm gãy</span>
                      </>
                    ) : (
                      <>
                        <CheckCircle2 className="h-4 w-4 text-emerald-400" />
                        <span className="text-emerald-300">Chưa có dấu hiệu gài bẫy</span>
                      </>
                    )}
                  </span>
                  <span className="font-mono font-bold text-slate-200">
                    Mức rủi ro: {t.max_risk_score}/100
                  </span>
                </div>
              </button>
            );
          })}
        </div>

        {/* Right: Selected Thread Trust Curve & Event Timeline */}
        <div className="space-y-4 lg:col-span-7">
          {selected ? (
            <>
              <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-800 bg-slate-900/70 p-4">
                <div>
                  <h2 className="text-lg font-bold text-white">{selected.mentor_alias}</h2>
                  <p className="text-xs text-slate-400">
                    Mã hồ sơ: <span className="font-mono">{selected.id}</span>
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => navigate(`/analyze?threadId=${encodeURIComponent(selected.id)}`)}
                  className="flex items-center gap-1.5 rounded-lg bg-sky-600 px-3 py-2 text-xs font-semibold text-white hover:bg-sky-500"
                >
                  Soi sự kiện mới trên hồ sơ này
                  <ArrowRight className="h-3.5 w-3.5" />
                </button>
              </div>

              <TrustCurveChart events={selected.events} />

              <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
                <h3 className="mb-3 text-sm font-semibold text-slate-200">
                  Nhật ký đồng bộ xuyên thiết bị (PC ↔ Điện thoại)
                </h3>
                <div className="space-y-2.5">
                  {selected.events.map((ev, idx) => {
                    const isMobile = ev.source_device.startsWith("mobile");
                    const score = Number(ev.result?.risk_score ?? 0);
                    return (
                      <div
                        key={idx}
                        className="flex items-start justify-between gap-3 rounded-lg border border-slate-800/80 bg-slate-950/70 p-3 text-xs"
                      >
                        <div className="flex items-start gap-2.5">
                          <span
                            className={`mt-0.5 rounded-md p-1.5 ${
                              isMobile
                                ? "bg-emerald-500/15 text-emerald-300"
                                : "bg-sky-500/15 text-sky-300"
                            }`}
                          >
                            {isMobile ? (
                              <Smartphone className="h-3.5 w-3.5" />
                            ) : (
                              <Laptop className="h-3.5 w-3.5" />
                            )}
                          </span>
                          <div>
                            <div className="font-medium text-slate-100">
                              {ev.summary || `Sự kiện ${ev.event_type}`}
                            </div>
                            <div className="mt-0.5 text-[11px] text-slate-400">
                              Thiết bị: <span className="font-mono">{ev.source_device}</span> •{" "}
                              {new Date(ev.created_at).toLocaleString("vi-VN")}
                            </div>
                          </div>
                        </div>
                        <span
                          className={`shrink-0 rounded-full px-2 py-0.5 font-mono font-bold ${
                            score >= 70
                              ? "bg-rose-500/20 text-rose-300"
                              : score >= 35
                                ? "bg-amber-500/20 text-amber-300"
                                : "bg-emerald-500/20 text-emerald-300"
                          }`}
                        >
                          {score}/100
                        </span>
                      </div>
                    );
                  })}
                </div>
              </div>
            </>
          ) : (
            <div className="flex h-60 items-center justify-center rounded-xl border border-dashed border-slate-800 text-sm text-slate-400">
              <AlertTriangle className="mr-2 h-4 w-4" /> Chọn một hồ sơ để xem biểu đồ mức rủi ro theo thời gian.
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
