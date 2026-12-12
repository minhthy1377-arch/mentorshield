import React, { useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import {
  AlertOctagon,
  Check,
  Copy,
  FileCode2,
  ImagePlus,
  Link2,
  MessageSquareWarning,
  QrCode,
  Send,
  ShieldCheck,
  Upload,
} from "lucide-react";
import { QrScannerModal } from "../components/QrScannerModal";
import { XRayText } from "../components/XRayText";
import { DEMO_LEGIT_MESSAGES, DEMO_LONGCON_MESSAGES } from "../data/mockData";
import {
  RateLimitError,
  analyzeArtifactApi,
  analyzeThreadApi,
  analyzeUrlApi,
} from "../services/apiClient";
import type {
  AnalyzeArtifactResponse,
  AnalyzeThreadResponse,
  AnalyzeUrlResponse,
  SourceDevice,
  ThreadMessage,
} from "../types/api";

interface AnalyzePageProps {
  onModeChange: (mode: "live" | "mock") => void;
}

const PHASE_STYLES: Record<number, string> = {
  1: "border-emerald-500/40 bg-emerald-500/10 text-emerald-300",
  2: "border-yellow-500/40 bg-yellow-500/10 text-yellow-300",
  3: "border-orange-500/40 bg-orange-500/10 text-orange-300",
  4: "border-rose-500/50 bg-rose-500/15 text-rose-300",
};

export const AnalyzePage: React.FC<AnalyzePageProps> = ({ onModeChange }) => {
  const [searchParams] = useSearchParams();
  const initialTab = searchParams.get("tab") === "artifact" ? "artifact" : "chat";
  const threadIdParam = searchParams.get("threadId");

  const [activeTab, setActiveTab] = useState<"chat" | "artifact">(initialTab);
  const [mentorAlias, setMentorAlias] = useState("Anh Nam – Mentor React");
  const [sourceDevice, setSourceDevice] = useState<SourceDevice>("pc_web");

  // Tab 1: Chat / Screenshot state
  const [chatText, setChatText] = useState<string>(
    DEMO_LONGCON_MESSAGES.map((m) => `[${m.timestamp}] ${m.text}`).join("\n")
  );
  const [screenshots, setScreenshots] = useState<File[]>([]);
  const [chatResult, setChatResult] = useState<AnalyzeThreadResponse | null>(null);
  const [copiedIdx, setCopiedIdx] = useState<number | null>(null);
  const [buddyCopied, setBuddyCopied] = useState(false);
  const [loadingChat, setLoadingChat] = useState(false);
  const [guardianEnabled, setGuardianEnabled] = useState(() =>
    localStorage.getItem("mentorshield_guardian_enabled") === "true"
  );
  const [guardianChatId, setGuardianChatId] = useState(
    () => localStorage.getItem("mentorshield_guardian_chat_id") || ""
  );

  // Tab 2: Artifact / URL / QR state
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [artifactResult, setArtifactResult] = useState<AnalyzeArtifactResponse | null>(null);
  const [urlInput, setUrlInput] = useState(
    "https://accounts.google.com/o/oauth2/v2/auth?scope=https://mail.google.com/"
  );
  const [urlResult, setUrlResult] = useState<AnalyzeUrlResponse | null>(null);
  const [qrOpen, setQrOpen] = useState(false);
  const [loadingArtifact, setLoadingArtifact] = useState(false);
  const [rateLimitMsg, setRateLimitMsg] = useState<string | null>(null);

  // Handle incoming Extension nudge or PWA Share Target data
  useEffect(() => {
    const nudge = searchParams.get("nudge");
    if (nudge) {
      setActiveTab("chat");
      setSourceDevice("pc_ext");
      setChatText((prev) => `${prev}\n[Extension Nudge] ${nudge}`);
    }

    const urlParam = searchParams.get("url");
    if (urlParam) {
      setActiveTab("artifact");
      setUrlInput(urlParam);
    }

    if (searchParams.get("shared") === "1" && "caches" in window) {
      setSourceDevice("mobile_pwa");
      (async () => {
        try {
          const cache = await caches.open("mentorshield-share-v1");
          const txtRes = await cache.match("/__shared_text__");
          if (txtRes) {
            const sharedTxt = await txtRes.text();
            setChatText(sharedTxt);
            await cache.delete("/__shared_text__");
          }
          const imgRes = await cache.match("/__shared_image__");
          if (imgRes) {
            const blob = await imgRes.blob();
            const fileName = decodeURIComponent(
              imgRes.headers.get("X-Filename") || "shared-screenshot.png"
            );
            setScreenshots([new File([blob], fileName, { type: blob.type || "image/png" })]);
            await cache.delete("/__shared_image__");
          }
        } catch {
          // ignore cache read errors
        }
      })();
    }
  }, [searchParams]);

  const parseChatLinesToMessages = (raw: string): ThreadMessage[] => {
    const lines = raw
      .split("\n")
      .map((l) => l.trim())
      .filter(Boolean);
    return lines.map((line, i) => ({
      timestamp: `Mốc ${i + 1}`,
      sender: "mentor",
      text: line,
      amount_vnd: 0,
    }));
  };

  const handleAnalyzeChat = async (customMessages?: ThreadMessage[]) => {
    setRateLimitMsg(null);
    setLoadingChat(true);
    try {
      const messages = customMessages || parseChatLinesToMessages(chatText);
      const { data, mode } = await analyzeThreadApi({
        thread_id: threadIdParam,
        mentor_alias: mentorAlias,
        platform: "zalo",
        source_device: screenshots.length > 0 ? "mobile_pwa" : sourceDevice,
        messages,
        guardian_auto_enabled: guardianEnabled,
        guardian_chat_id: guardianChatId.trim() || null,
      });
      onModeChange(mode);
      setChatResult(data);
    } catch (e) {
      if (e instanceof RateLimitError) setRateLimitMsg(e.message);
      else throw e;
    } finally {
      setLoadingChat(false);
    }
  };

  const handleCopyText = async (text: string, idx: number) => {
    await navigator.clipboard.writeText(text);
    setCopiedIdx(idx);
    setTimeout(() => setCopiedIdx(null), 1800);
  };

  const handleBuddyShare = async () => {
    if (!chatResult) return;
    await navigator.clipboard.writeText(chatResult.buddy_alert_text);
    setBuddyCopied(true);
    setTimeout(() => setBuddyCopied(false), 2500);
  };

  const handleScanFile = async (fileToScan?: File) => {
    const f = fileToScan || selectedFile;
    if (!f) return;
    setRateLimitMsg(null);
    setLoadingArtifact(true);
    try {
      const { data, mode } = await analyzeArtifactApi(f, sourceDevice, threadIdParam);
      onModeChange(mode);
      setArtifactResult(data);
    } catch (e) {
      if (e instanceof RateLimitError) setRateLimitMsg(e.message);
      else throw e;
    } finally {
      setLoadingArtifact(false);
    }
  };

  const handleScanUrl = async (targetUrl?: string) => {
    const u = (targetUrl || urlInput).trim();
    if (!u) return;
    setRateLimitMsg(null);
    try {
      const { data, mode } = await analyzeUrlApi(u, sourceDevice, threadIdParam);
      onModeChange(mode);
      setUrlResult(data);
    } catch (e) {
      if (e instanceof RateLimitError) {
        setRateLimitMsg(e.message);
        setUrlResult(null);
      } else {
        throw e;
      }
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold text-white sm:text-2xl">
            Trung tâm Soi 2 Mũi Tấn Công
          </h1>
          <p className="text-xs text-slate-400 sm:text-sm">
            Phát hiện điểm gãy đứng tên/gánh nợ ở Hội thoại & bóc tách mã độc tĩnh trong Plugin/Link/QR.
          </p>
        </div>
        <div className="flex rounded-xl border border-slate-800 bg-slate-900 p-1">
          <button
            type="button"
            onClick={() => setActiveTab("chat")}
            className={`flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold transition sm:text-sm ${
              activeTab === "chat"
                ? "bg-rose-600 text-white"
                : "text-slate-400 hover:text-white"
            }`}
          >
            <MessageSquareWarning className="h-4 w-4" />
            Tab 1: Soi Hội thoại
          </button>
          <button
            type="button"
            onClick={() => setActiveTab("artifact")}
            className={`flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold transition sm:text-sm ${
              activeTab === "artifact"
                ? "bg-sky-600 text-white"
                : "text-slate-400 hover:text-white"
            }`}
          >
            <FileCode2 className="h-4 w-4" />
            Tab 2: Soi Công cụ / QR
          </button>
        </div>
      </div>

      {rateLimitMsg && (
        <div className="rounded-xl border border-amber-500/40 bg-amber-950/30 p-3 text-xs text-amber-200">
          ⏳ {rateLimitMsg}
        </div>
      )}

      {activeTab === "chat" ? (
        <div className="grid gap-5 lg:grid-cols-12">
          {/* Input Panel */}
          <div className="space-y-4 rounded-xl border border-slate-800 bg-slate-900/70 p-4 lg:col-span-5">
            <div className="rounded-lg border border-indigo-500/30 bg-indigo-950/20 p-3">
              <label className="flex items-start gap-2 text-xs text-slate-200">
                <input
                  type="checkbox"
                  checked={guardianEnabled}
                  onChange={(event) => {
                    const enabled = event.target.checked;
                    setGuardianEnabled(enabled);
                    localStorage.setItem("mentorshield_guardian_enabled", String(enabled));
                  }}
                  className="mt-0.5 accent-rose-500"
                />
                <span>
                  <strong className="text-white">Auto Guardian Alert</strong>
                  <span className="mt-0.5 block text-slate-400">
                    Chỉ gửi Telegram tự động khi phát hiện dấu hiệu lừa đảo nguy hiểm (mức rủi ro ≥ 85/100).
                  </span>
                </span>
              </label>
              {guardianEnabled && (
                <input
                  type="text"
                  value={guardianChatId}
                  onChange={(event) => {
                    setGuardianChatId(event.target.value);
                    localStorage.setItem("mentorshield_guardian_chat_id", event.target.value);
                  }}
                  placeholder="Chat ID Telegram người thân"
                  className="mt-2 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white placeholder:text-slate-500 focus:border-indigo-500 focus:outline-none"
                />
              )}
            </div>
            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                onClick={() => {
                  setMentorAlias("Anh Nam – Mentor React");
                  setChatText(
                    DEMO_LONGCON_MESSAGES.map((m) => `[${m.timestamp}] ${m.text}`).join("\n")
                  );
                  void handleAnalyzeChat(DEMO_LONGCON_MESSAGES);
                }}
                className="rounded-lg bg-rose-500/15 px-2.5 py-1.5 text-xs font-semibold text-rose-300 ring-1 ring-rose-500/30 hover:bg-rose-500/25"
              >
                Mẫu kịch bản lừa đảo
              </button>
              <button
                type="button"
                onClick={() => {
                  setMentorAlias("Thầy Minh – Đồ án");
                  setChatText(
                    DEMO_LEGIT_MESSAGES.map((m) => `[${m.timestamp}] ${m.text}`).join("\n")
                  );
                  void handleAnalyzeChat(DEMO_LEGIT_MESSAGES);
                }}
                className="rounded-lg bg-emerald-500/15 px-2.5 py-1.5 text-xs font-semibold text-emerald-300 ring-1 ring-emerald-500/30 hover:bg-emerald-500/25"
              >
                Mẫu Mentor thật (Không báo nhầm)
              </button>
            </div>

            <div>
              <label className="mb-1 block text-xs font-medium text-slate-300">
                Hồ sơ Mentor / Dự án
              </label>
              <input
                type="text"
                value={mentorAlias}
                onChange={(e) => setMentorAlias(e.target.value)}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white focus:border-rose-500 focus:outline-none"
              />
            </div>

            <div>
              <label className="mb-1 block text-xs font-medium text-slate-300">
                Đoạn chat nhiều mốc thời gian (Mỗi dòng 1 mốc)
              </label>
              <textarea
                rows={7}
                value={chatText}
                onChange={(e) => setChatText(e.target.value)}
                placeholder="Dán nội dung cuộc trò chuyện cần kiểm tra..."
                className="w-full rounded-lg border border-slate-700 bg-slate-950 p-3 text-xs leading-relaxed text-slate-100 focus:border-rose-500 focus:outline-none"
              />
            </div>

            {/* Mobile PWA Screenshot Upload (1-3 images) */}
            <div className="rounded-lg border border-dashed border-slate-700 bg-slate-950/60 p-3">
              <label className="flex cursor-pointer items-center justify-between text-xs text-slate-300">
                <span className="flex items-center gap-2 font-medium">
                  <ImagePlus className="h-4 w-4 text-emerald-400" />
                  Tải 1–3 ảnh chụp màn hình Zalo/Discord (Mobile PWA)
                </span>
                <input
                  type="file"
                  accept="image/png,image/jpeg,image/webp"
                  multiple
                  className="hidden"
                  onChange={(e) => {
                    const list = Array.from(e.target.files || []).slice(0, 3);
                    setScreenshots(list);
                    setSourceDevice("mobile_pwa");
                  }}
                />
              </label>
              {screenshots.length > 0 && (
                <div className="mt-2 flex flex-wrap gap-1.5">
                  {screenshots.map((f, idx) => (
                    <span
                      key={idx}
                      className="rounded bg-slate-800 px-2 py-0.5 text-[11px] text-emerald-300"
                    >
                      {f.name}
                    </span>
                  ))}
                </div>
              )}
            </div>

            <button
              type="button"
              disabled={loadingChat}
              onClick={() => void handleAnalyzeChat()}
              className="w-full rounded-xl bg-rose-600 py-2.5 text-sm font-semibold text-white hover:bg-rose-500 disabled:opacity-50"
            >
              {loadingChat ? "Đang phân tích hội thoại..." : "Phân tích hội thoại"}
            </button>
          </div>

          {/* Result Panel */}
          <div className="space-y-4 lg:col-span-7">
            {chatResult ? (
              <>
                {/* Verdict Banner */}
                <div
                  className={`rounded-xl border p-4 ${
                    chatResult.verdict === "DANGER"
                      ? "border-rose-500/50 bg-rose-950/30"
                      : chatResult.verdict === "WARNING"
                        ? "border-amber-500/40 bg-amber-950/20"
                        : "border-emerald-500/40 bg-emerald-950/20"
                  }`}
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <AlertOctagon
                        className={`h-5 w-5 ${
                          chatResult.verdict === "DANGER"
                            ? "text-rose-400"
                            : chatResult.verdict === "WARNING"
                              ? "text-amber-400"
                              : "text-emerald-400"
                        }`}
                      />
                      <span className="text-base font-bold text-white">
                        {chatResult.verdict === "DANGER"
                          ? "NGUY HIỂM — PHÁT HIỆN BẪY LỪA ĐẢO"
                          : chatResult.verdict === "WARNING"
                            ? "CẢNH BÁO — PHÁT HIỆN DẤU HIỆU ĐÁNG NGỜ"
                            : "AN TOÀN — CHƯA CÓ DẤU HIỆU ĐÁNG NGỜ"}
                      </span>
                    </div>
                    <div className="flex flex-wrap items-center gap-2 text-xs font-mono">
                      {chatResult.evidence_status && chatResult.evidence_status !== "SUFFICIENT_EVIDENCE" && (
                        <span className="rounded bg-amber-500/20 px-2 py-1 text-amber-200">
                          {chatResult.evidence_status === "INSUFFICIENT_EVIDENCE"
                            ? "Thiếu bằng chứng"
                            : "Cần thêm ngữ cảnh"}
                        </span>
                      )}
                      <span className="rounded bg-slate-900 px-2.5 py-1 font-bold text-white">
                        Mức rủi ro: {chatResult.risk_score}/100
                      </span>
                    </div>
                  </div>
                  <p className="mt-2 text-xs leading-relaxed text-slate-200">
                    {chatResult.why_suspicious || chatResult.legal_risk_summary}
                  </p>
                </div>

                {/* User-Friendly Behavioral Analysis Panel (NO internal AI/engine metadata exposed!) */}
                {((chatResult.scam_categories && chatResult.scam_categories.length > 0) ||
                  (chatResult.psychological_tactics && chatResult.psychological_tactics.length > 0) ||
                  (chatResult.counter_evidence && chatResult.counter_evidence.length > 0) ||
                  (chatResult.safe_actions && chatResult.safe_actions.length > 0)) && (
                  <div className="space-y-3 rounded-xl border border-indigo-500/30 bg-slate-900/80 p-4">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <h3 className="text-xs font-semibold uppercase tracking-wide text-indigo-300">
                        Phân tích hành vi & dấu hiệu đáng ngờ
                      </h3>
                    </div>

                    {chatResult.scam_categories && chatResult.scam_categories.length > 0 && (
                      <div>
                        <div className="mb-1.5 text-[11px] font-semibold text-slate-400">
                          Nhóm hành vi đáng chú ý
                        </div>
                        <div className="flex flex-wrap gap-1.5">
                          {chatResult.scam_categories.map((cat) => (
                            <span
                              key={cat.category}
                              className="rounded-md border border-rose-500/30 bg-rose-500/10 px-2 py-0.5 text-[11px] text-rose-200"
                              title={cat.reason}
                            >
                              {cat.label} ({Math.round(cat.confidence * 100)}%)
                            </span>
                          ))}
                        </div>
                      </div>
                    )}

                    {chatResult.psychological_tactics && chatResult.psychological_tactics.length > 0 && (
                      <div className="space-y-1.5">
                        <div className="text-[11px] font-semibold text-slate-400">
                          Cách tác động tâm lý
                        </div>
                        <div className="grid gap-2 sm:grid-cols-2">
                          {chatResult.psychological_tactics.slice(0, 6).map((t, idx) => (
                            <div
                              key={`${t.tactic}-${idx}`}
                              className="rounded-lg border border-amber-500/25 bg-slate-950 p-2.5 text-[11px]"
                            >
                              <div className="flex items-center justify-between font-semibold text-amber-300">
                                <span>{t.label}</span>
                                <span className="font-mono">{Math.round(t.confidence * 100)}%</span>
                              </div>
                              <p className="mt-0.5 text-slate-300">{t.reason}</p>
                              {t.evidence && (
                                <p className="mt-1 italic text-slate-400">"{t.evidence}"</p>
                              )}
                            </div>
                          ))}
                        </div>
                      </div>
                    )}

                    {chatResult.behavior_timeline && chatResult.behavior_timeline.length > 0 && (
                      <div className="space-y-1">
                        <div className="text-[11px] font-semibold text-slate-400">
                          Diễn biến đáng chú ý theo thời gian
                        </div>
                        {chatResult.behavior_timeline.slice(0, 5).map((item, idx) => (
                          <div
                            key={idx}
                            className="rounded border border-slate-800 bg-slate-950/80 px-2.5 py-1.5 text-[11px] text-slate-300"
                          >
                            <span className="font-mono text-sky-300">
                              [{item.timestamp}]
                            </span>{" "}
                            "{item.excerpt}"
                          </div>
                        ))}
                      </div>
                    )}

                    <div className="grid gap-2 sm:grid-cols-2">
                      {chatResult.counter_evidence && chatResult.counter_evidence.length > 0 && (
                        <div className="rounded-lg border border-emerald-500/25 bg-emerald-950/20 p-2.5 text-[11px]">
                          <div className="font-semibold text-emerald-300">
                            Dấu hiệu hợp pháp / minh bạch
                          </div>
                          <ul className="mt-1 space-y-1 text-emerald-100/90">
                            {chatResult.counter_evidence.map((ce, idx) => (
                              <li key={idx}>• {ce}</li>
                            ))}
                          </ul>
                        </div>
                      )}
                      {chatResult.safe_actions && chatResult.safe_actions.length > 0 && (
                        <div className="rounded-lg border border-sky-500/25 bg-sky-950/20 p-2.5 text-[11px]">
                          <div className="font-semibold text-sky-300">
                            Đề xuất hành động an toàn
                          </div>
                          <ul className="mt-1 space-y-1 text-sky-100/90">
                            {chatResult.safe_actions.map((act, idx) => (
                              <li key={idx}>• {act}</li>
                            ))}
                          </ul>
                        </div>
                      )}
                    </div>

                    {chatResult.missing_information && chatResult.missing_information.length > 0 && (
                      <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-2.5 text-[11px] text-slate-400">
                        <span className="font-semibold text-slate-300">Thông tin cần kiểm chứng thêm: </span>
                        {chatResult.missing_information.join(" • ")}
                      </div>
                    )}
                  </div>
                )}

                {/* Progression Overview (plain labels, NO "Pha x/x") */}
                <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
                  {chatResult.trust_timeline.map((step) => (
                    <div
                      key={step.phase}
                      className={`rounded-xl border p-3 text-xs ${
                        step.status === "NOT_OBSERVED"
                          ? "border-slate-800 bg-slate-900/50 text-slate-400"
                          : PHASE_STYLES[step.phase]
                      }`}
                    >
                      <div className="font-bold">{step.label}</div>
                      <div className="mt-1.5 line-clamp-2 text-[11px] opacity-85">
                        {step.evidence}
                      </div>
                    </div>
                  ))}
                </div>

                {/* X-Ray Highlighted Text (XSS-safe pure React splitting) */}
                <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
                  <h3 className="mb-2 text-xs font-semibold uppercase tracking-wide text-slate-400">
                    Các cụm từ đáng chú ý trong hội thoại
                  </h3>
                  <div className="whitespace-pre-line rounded-lg bg-slate-950 p-3 text-xs leading-relaxed text-slate-200">
                    <XRayText text={chatText} highlights={chatResult.highlights} />
                  </div>
                </div>

                {/* 3 Counter Questions + Break Isolation Button */}
                {chatResult.counter_questions.length > 0 && (
                  <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 space-y-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <h3 className="text-sm font-semibold text-white">
                        3 Câu hỏi phản biện lịch sự (1-click Copy)
                      </h3>
                      <button
                        type="button"
                        onClick={handleBuddyShare}
                        className="flex items-center gap-1.5 rounded-lg bg-indigo-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-indigo-500"
                      >
                        <Send className="h-3.5 w-3.5" />
                        {buddyCopied
                          ? "Đã copy bản ẩn danh cho bạn thân!"
                          : "Hỏi nhanh bạn thân / nhóm lớp"}
                      </button>
                    </div>
                    {chatResult.guardian_auto_status && (
                      <div
                        className={`rounded-lg border px-3 py-2 text-xs ${
                          chatResult.guardian_auto_status === "sent"
                            ? "border-emerald-500/40 bg-emerald-950/30 text-emerald-300"
                            : chatResult.guardian_auto_status === "not_configured"
                              ? "border-amber-500/40 bg-amber-950/30 text-amber-300"
                              : "border-slate-700 bg-slate-950 text-slate-400"
                        }`}
                      >
                        {chatResult.guardian_auto_status === "sent"
                          ? "Auto Guardian: đã gửi cảnh báo Telegram cho người thân."
                          : chatResult.guardian_auto_status === "not_configured"
                            ? "Auto Guardian: chưa gửi vì thiếu chat ID hoặc cấu hình Telegram."
                            : "Auto Guardian: chưa kích hoạt vì chưa đạt ngưỡng rủi ro nguy hiểm."}
                      </div>
                    )}
                    <div className="space-y-2">
                      {chatResult.counter_questions.map((q, idx) => (
                        <div
                          key={idx}
                          className="flex items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950 px-3 py-2 text-xs text-slate-200"
                        >
                          <span>{q}</span>
                          <button
                            type="button"
                            onClick={() => void handleCopyText(q, idx)}
                            className="shrink-0 rounded-md bg-slate-800 p-1.5 text-slate-300 hover:bg-slate-700 hover:text-white"
                            title="Copy câu hỏi"
                          >
                            {copiedIdx === idx ? (
                              <Check className="h-3.5 w-3.5 text-emerald-400" />
                            ) : (
                              <Copy className="h-3.5 w-3.5" />
                            )}
                          </button>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </>
            ) : (
              <div className="flex h-72 flex-col items-center justify-center rounded-xl border border-dashed border-slate-800 bg-slate-900/30 p-6 text-center text-sm text-slate-400">
                Chọn 1 mẫu kịch bản ở bên trái hoặc dán đoạn hội thoại rồi bấm{" "}
                <strong className="mt-1 text-slate-200">Phân tích hội thoại</strong>.
              </div>
            )}
          </div>
        </div>
      ) : (
        /* TAB 2: Static Artifact / Link / QR Scanner */
        <div className="grid gap-5 lg:grid-cols-12">
          <div className="space-y-4 rounded-xl border border-slate-800 bg-slate-900/70 p-4 lg:col-span-5">
            <h2 className="text-sm font-semibold text-white">
              1. Kiểm định file Công cụ / Plugin / APK (Không chạy file!)
            </h2>
            <label className="flex cursor-pointer flex-col items-center justify-center rounded-xl border border-dashed border-slate-700 bg-slate-950/70 p-6 text-center hover:border-sky-500/60">
              <Upload className="mb-2 h-6 w-6 text-sky-400" />
              <span className="text-xs font-medium text-slate-200">
                {selectedFile
                  ? `Đã chọn: ${selectedFile.name}`
                  : "Kéo thả hoặc chọn .zip / .apk / package.json / .js / .py"}
              </span>
              <span className="mt-1 text-[11px] text-slate-500">
                Giới hạn ≤ 10MB • Zero-Retention trên RAM
              </span>
              <input
                type="file"
                accept=".zip,.apk,.json,.js,.py,.ps1,.txt"
                className="hidden"
                onChange={(e) => {
                  const f = e.target.files?.[0];
                  if (f) {
                    setSelectedFile(f);
                    void handleScanFile(f);
                  }
                }}
              />
            </label>

            <div className="flex gap-2">
              <button
                type="button"
                onClick={() => {
                  const demo = new File(["demo"], "react-pro-plugin.zip", {
                    type: "application/zip",
                  });
                  setSelectedFile(demo);
                  void handleScanFile(demo);
                }}
                className="flex-1 rounded-lg bg-rose-500/15 py-2 text-xs font-semibold text-rose-300 ring-1 ring-rose-500/30 hover:bg-rose-500/25"
              >
                Test mẫu plugin độc
              </button>
              <button
                type="button"
                onClick={() => {
                  const clean = new File(["clean"], "clean-ui-helper.zip", {
                    type: "application/zip",
                  });
                  setSelectedFile(clean);
                  void handleScanFile(clean);
                }}
                className="flex-1 rounded-lg bg-emerald-500/15 py-2 text-xs font-semibold text-emerald-300 ring-1 ring-emerald-500/30 hover:bg-emerald-500/25"
              >
                Test mẫu sạch
              </button>
            </div>

            <hr className="border-slate-800" />

            <h2 className="text-sm font-semibold text-white">
              2. Soi Link OAuth .edu.vn / GitHub / Quét QR An Toàn
            </h2>
            <div className="flex gap-2">
              <input
                type="url"
                value={urlInput}
                onChange={(e) => setUrlInput(e.target.value)}
                placeholder="Dán link OAuth hoặc link eKYC..."
                className="flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white focus:border-sky-500 focus:outline-none"
              />
              <button
                type="button"
                onClick={() => setQrOpen(true)}
                className="rounded-lg border border-slate-700 bg-slate-800 px-3 py-2 text-xs font-medium text-sky-300 hover:bg-slate-700"
                title="Mở camera quét QR an toàn"
              >
                <QrCode className="h-4 w-4" />
              </button>
            </div>
            <button
              type="button"
              disabled={loadingArtifact}
              onClick={() => void handleScanUrl()}
              className="flex w-full items-center justify-center gap-2 rounded-xl bg-sky-600 py-2.5 text-sm font-semibold text-white hover:bg-sky-500"
            >
              <Link2 className="h-4 w-4" />
              Soi Link / Quyền OAuth
            </button>
          </div>

          {/* Right: Technical X-Ray Output */}
          <div className="space-y-4 lg:col-span-7">
            {artifactResult && (
              <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <h3 className="text-base font-bold text-white">
                      Báo cáo Tĩnh: {artifactResult.filename}
                    </h3>
                    <p className="font-mono text-[11px] text-slate-400">
                      SHA-256: {artifactResult.sha256.slice(0, 24)}...
                    </p>
                  </div>
                  <span
                    className={`rounded-full px-3 py-1 text-xs font-bold ${
                      artifactResult.verdict === "MALICIOUS"
                        ? "bg-rose-500/20 text-rose-300 ring-1 ring-rose-500/40"
                        : "bg-emerald-500/20 text-emerald-300 ring-1 ring-emerald-500/40"
                    }`}
                  >
                    {artifactResult.verdict} ({artifactResult.risk_score}/100)
                  </span>
                </div>
                <p className="text-xs text-slate-200">{artifactResult.summary}</p>
                {artifactResult.findings.map((f, idx) => (
                  <div
                    key={idx}
                    className="rounded-lg border border-rose-500/30 bg-slate-950 p-3 text-xs"
                  >
                    <div className="flex items-center justify-between font-mono text-[11px] text-rose-300">
                      <span>
                        {f.rule_id} • {f.file_path}:{f.line}
                      </span>
                      <span>{f.severity}</span>
                    </div>
                    <p className="mt-1 text-slate-200">{f.detail}</p>
                    <pre className="mt-1.5 overflow-x-auto rounded bg-slate-900 p-2 font-mono text-[11px] text-amber-200">
                      {f.snippet}
                    </pre>
                  </div>
                ))}
                {artifactResult.zero_retention_verified && (
                  <div className="flex items-center gap-1.5 text-[11px] text-emerald-400">
                    <ShieldCheck className="h-4 w-4" />
                    Zero-Retention: Tệp đã được hủy khỏi RAM ngay sau khi quét tĩnh.
                  </div>
                )}
              </div>
            )}

            {urlResult && (
              <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 space-y-2.5">
                <div className="flex items-center justify-between">
                  <span className="text-sm font-bold text-white">
                    Kiểm định Link ({urlResult.etld_plus_one})
                  </span>
                  <span
                    className={`rounded-full px-2.5 py-0.5 text-xs font-bold ${
                      urlResult.verdict === "SAFE"
                        ? "bg-emerald-500/20 text-emerald-300"
                        : "bg-rose-500/20 text-rose-300"
                    }`}
                  >
                    {urlResult.verdict} ({urlResult.risk_score}/100)
                  </span>
                </div>
                {urlResult.findings.length === 0 ? (
                  <p className="text-xs text-emerald-300">
                    Không phát hiện scope OAuth nguy hiểm hay tên miền giả mạo.
                  </p>
                ) : (
                  urlResult.findings.map((f, i) => (
                    <div
                      key={i}
                      className="rounded-lg border border-rose-500/30 bg-slate-950 p-2.5 text-xs text-rose-200"
                    >
                      <span className="font-mono font-bold">[{f.rule_id}]</span> {f.detail}
                    </div>
                  ))
                )}
              </div>
            )}

            {!artifactResult && !urlResult && (
              <div className="flex h-64 items-center justify-center rounded-xl border border-dashed border-slate-800 bg-slate-900/30 p-6 text-center text-sm text-slate-400">
                Chọn file plugin / `.apk` hoặc kiểm tra link OAuth / QR ở bên trái để xem báo cáo X-Ray kỹ thuật.
              </div>
            )}
          </div>
        </div>
      )}

      <QrScannerModal
        open={qrOpen}
        onClose={() => setQrOpen(false)}
        onDecoded={(decoded) => {
          setUrlInput(decoded);
          void handleScanUrl(decoded);
        }}
      />
    </div>
  );
};
