import React, { useEffect, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Laptop,
  RefreshCw,
  ShieldAlert,
  Smartphone,
} from "lucide-react";
import { TrustCurveChart } from "../components/TrustCurveChart";
import { getThreadDetailApi, listThreadsApi } from "../services/apiClient";
import type { MentorThreadDetail, MentorThreadSummary } from "../types/api";

const RISK_BADGE = (score: number, pivot: boolean) => {
  if (pivot || score >= 70) {
    return { label: "Nguy hiểm", cls: "bg-rose-500/20 text-rose-300 ring-rose-500/40" };
  }
  if (score >= 35) {
    return { label: "Cảnh báo", cls: "bg-amber-500/15 text-amber-300 ring-amber-500/30" };
  }
  return { label: "An toàn", cls: "bg-emerald-500/15 text-emerald-300 ring-emerald-500/30" };
};

const DEVICE_LABEL: Record<string, string> = {
  pc_ext: "Chrome Extension",
  pc_web: "Trình duyệt Web",
  mobile_bot: "Telegram",
  mobile_pwa: "Điện thoại",
};

export const ThreadsPage: React.FC = () => {
  const [threads, setThreads] = useState<MentorThreadSummary[]>([]);
  const [selected, setSelected] = useState<MentorThreadDetail | null>(null);
  const [loading, setLoading] = useState(false);

  const loadAll = async () => {
    setLoading(true);
    try {
      const res = await listThreadsApi();
      setThreads(res.data);
      if (res.data.length > 0) {
        const currentId = selected?.id;
        const nextId =
          currentId && res.data.some((t) => t.id === currentId) ? currentId : res.data[0].id;
        const detail = await getThreadDetailApi(nextId);
        setSelected(detail.data);
      } else {
        setSelected(null);
      }
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadAll();
  }, []);

  const handleSelectThread = async (id: string) => {
    const detail = await getThreadDetailApi(id);
    if (detail.data) setSelected(detail.data);
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold text-white sm:text-2xl">Hồ sơ</h1>
          <p className="text-xs text-slate-400 sm:text-sm">
            Lưu lại lịch sử các cuộc hội thoại bạn đã quét từ Extension và Telegram để xem lại mức rủi ro.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void loadAll()}
          disabled={loading}
          className="flex items-center gap-1.5 rounded-xl border border-slate-700 bg-slate-900 px-3.5 py-2 text-xs font-semibold text-slate-200 hover:bg-slate-800 disabled:opacity-50 sm:text-sm"
        >
          <RefreshCw className={`h-4 w-4 ${loading ? "animate-spin" : ""}`} />
          Làm mới
        </button>
      </div>

      {threads.length === 0 ? (
        <div className="flex h-64 flex-col items-center justify-center rounded-xl border border-dashed border-slate-800 bg-slate-900/30 p-6 text-center">
          <AlertTriangle className="mb-2 h-6 w-6 text-slate-500" />
          <p className="text-sm font-medium text-slate-300">Chưa có hội thoại nào được lưu</p>
          <p className="mt-1 max-w-md text-xs text-slate-400">
            Khi bạn quét một đoạn hội thoại trên Chrome Extension (Zalo, Messenger, Facebook, Gmail) hoặc Telegram, kết quả sẽ tự động được lưu tại đây.
          </p>
        </div>
      ) : (
        <div className="grid gap-5 lg:grid-cols-12">
          {/* Left: Scanned Conversations List */}
          <div className="space-y-3 lg:col-span-5">
            {threads.map((t) => {
              const badge = RISK_BADGE(t.max_risk_score, t.pivot_detected);
              const isSelected = selected?.id === t.id;
              return (
                <button
                  key={t.id}
                  type="button"
                  onClick={() => void handleSelectThread(t.id)}
                  className={`w-full rounded-xl border p-4 text-left transition ${
                    isSelected
                      ? "border-rose-500/60 bg-slate-900 shadow-lg shadow-rose-950/20"
                      : "border-slate-800 bg-slate-900/50 hover:border-slate-700"
                  }`}
                >
                  <div className="flex items-start justify-between gap-2">
                    <div>
                      <h2 className="font-semibold text-white">{t.mentor_alias}</h2>
                      <p className="mt-0.5 text-xs text-slate-400">
                        Kênh: {t.platform} • {new Date(t.updated_at).toLocaleString("vi-VN")}
                      </p>
                    </div>
                    <span
                      className={`rounded-full px-2.5 py-1 text-[11px] font-semibold ring-1 ${badge.cls}`}
                    >
                      {badge.label}
                    </span>
                  </div>
                  <div className="mt-3 flex items-center justify-between text-xs">
                    <span className="flex items-center gap-1.5 text-slate-300">
                      {t.pivot_detected || t.max_risk_score >= 70 ? (
                        <>
                          <ShieldAlert className="h-4 w-4 text-rose-400" />
                          <span className="font-semibold text-rose-300">Phát hiện dấu hiệu nguy hiểm</span>
                        </>
                      ) : t.max_risk_score >= 35 ? (
                        <>
                          <AlertTriangle className="h-4 w-4 text-amber-400" />
                          <span className="text-amber-300">Có dấu hiệu đáng ngờ</span>
                        </>
                      ) : (
                        <>
                          <CheckCircle2 className="h-4 w-4 text-emerald-400" />
                          <span className="text-emerald-300">Chưa có dấu hiệu lừa đảo</span>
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

          {/* Right: Selected Scanned Conversation Detail */}
          <div className="space-y-4 lg:col-span-7">
            {selected ? (
              <>
                <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <h2 className="text-lg font-bold text-white">{selected.mentor_alias}</h2>
                      <p className="text-xs text-slate-400">
                        Kênh: {selected.platform} • Cập nhật:{" "}
                        {new Date(selected.updated_at).toLocaleString("vi-VN")}
                      </p>
                    </div>
                    <span className="rounded-lg bg-slate-950 px-3 py-1.5 font-mono text-xs font-bold text-white ring-1 ring-slate-800">
                      Mức rủi ro cao nhất: {selected.max_risk_score}/100
                    </span>
                  </div>
                </div>

                <TrustCurveChart events={selected.events} />

                <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
                  <h3 className="mb-3 text-sm font-semibold text-slate-200">
                    Các lần đã quét ({selected.events.length})
                  </h3>
                  <div className="space-y-2.5">
                    {selected.events.map((ev, idx) => {
                      const isMobile = ev.source_device.startsWith("mobile");
                      const score = Number(ev.result?.risk_score ?? 0);
                      const summaryText =
                        ev.result?.why_suspicious ||
                        ev.result?.legal_risk_summary ||
                        ev.summary ||
                        "Kết quả kiểm tra hội thoại";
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
                              <div className="font-medium text-slate-100">{summaryText}</div>
                              <div className="mt-1 text-[11px] text-slate-400">
                                Nguồn: {DEVICE_LABEL[ev.source_device] || ev.source_device} •{" "}
                                {new Date(ev.created_at).toLocaleString("vi-VN")}
                              </div>
                            </div>
                          </div>
                          <span
                            className={`shrink-0 rounded-full px-2.5 py-0.5 font-mono font-bold ${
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
                <AlertTriangle className="mr-2 h-4 w-4" /> Chọn một hồ sơ đã quét để xem chi tiết.
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
};
