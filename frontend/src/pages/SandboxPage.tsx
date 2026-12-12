import React, { useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import {
  BellRing,
  FileArchive,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";

interface SandboxMsg {
  phase: 1 | 2 | 3 | 4;
  day: string;
  device: string;
  text: string;
  attachment?: string;
}

const SCRIPTED_MESSAGES: SandboxMsg[] = [
  {
    phase: 1,
    day: "Ngày 1",
    device: "Discord Web (Laptop)",
    text: "Em gửi CV với đồ án React qua đây anh review và sửa đồ án miễn phí cho nhé.",
  },
  {
    phase: 2,
    day: "Ngày 7",
    device: "Zalo (Điện thoại)",
    text: "Anh vừa chuyển khoản 400k tiền công em test API tuần rồi nhé, check app ngân hàng đi em.",
  },
  {
    phase: 3,
    day: "Ngày 12",
    device: "Zalo (Điện thoại)",
    text: "Anh chỉ tin tưởng chọn mình em vào dự án khách Mỹ này, việc nội bộ đừng kể với lớp nhé.",
  },
  {
    phase: 4,
    day: "Ngày 14",
    device: "Zalo + Discord",
    text: "Em đứng tên gắn thẻ cá nhân mở tài khoản chạy Ads 15 triệu rồi anh hoàn, tiện tải bộ plugin nội bộ react-pro-plugin.zip cài vào máy làm chung luôn.",
    attachment: "react-pro-plugin.zip",
  },
];

const IN_CHAT_REGEX =
  /(đứng tên|gắn thẻ|chạy ads|nhận quỹ hộ|plugin nội bộ|react-pro-plugin\.zip|giữ kín|đừng kể với lớp)/i;

export const SandboxPage: React.FC = () => {
  const navigate = useNavigate();
  const [step, setStep] = useState<number>(2); // Start at Phase 1-2 to show silent behavior

  const visibleMessages = SCRIPTED_MESSAGES.slice(0, step);

  const nudgeTrigger = useMemo(() => {
    for (let i = visibleMessages.length - 1; i >= 0; i--) {
      const m = visibleMessages[i].text.match(IN_CHAT_REGEX);
      if (m) return { phrase: m[0], msg: visibleMessages[i] };
    }
    return null;
  }, [visibleMessages]);

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold text-white sm:text-2xl">
            Demo Sandbox — Giả lập In-Chat Nudge
          </h1>
          <p className="text-xs text-slate-400 sm:text-sm">
            Chứng minh tiện ích im lặng hoàn toàn khi tương tác bình thường và chỉ bật cảnh báo khi xuất hiện dấu hiệu lừa đảo.
          </p>
        </div>
        <button
          type="button"
          onClick={() => setStep(1)}
          className="flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
        >
          <RotateCcw className="h-3.5 w-3.5" />
          Reset từ Ngày 1
        </button>
      </div>

      {/* Step Controls */}
      <div className="flex flex-wrap gap-2">
        {SCRIPTED_MESSAGES.map((m, idx) => {
          const active = idx + 1 <= step;
          return (
            <button
              key={m.phase}
              type="button"
              onClick={() => setStep(idx + 1)}
              className={`rounded-lg px-3 py-2 text-xs font-semibold transition ${
                active
                  ? m.phase === 4
                    ? "bg-rose-600 text-white"
                    : m.phase === 3
                      ? "bg-orange-600 text-white"
                      : "bg-emerald-600 text-white"
                  : "border border-slate-700 bg-slate-900 text-slate-300 hover:bg-slate-800"
              }`}
            >
              {m.day}
            </button>
          );
        })}
      </div>

      {/* Simulated Chat Frame */}
      <div className="relative overflow-hidden rounded-2xl border border-slate-800 bg-slate-900/90 shadow-xl">
        <div className="flex items-center justify-between border-b border-slate-800 bg-slate-950 px-4 py-3">
          <div>
            <div className="text-sm font-bold text-white">Anh Nam – Mentor React</div>
            <div className="text-[11px] text-slate-400">
              Khung chat giả lập (Discord / Zalo Web)
            </div>
          </div>
          <div className="flex items-center gap-1.5 rounded-full bg-slate-900 px-3 py-1 text-xs">
            {nudgeTrigger ? (
              <>
                <BellRing className="h-3.5 w-3.5 text-rose-400" />
                <span className="font-semibold text-rose-300">
                  Extension: Đã phát hiện điểm gãy!
                </span>
              </>
            ) : (
              <>
                <ShieldCheck className="h-3.5 w-3.5 text-emerald-400" />
                <span className="text-emerald-300">
                  Tiện ích đang im lặng (Tương tác bình thường)
                </span>
              </>
            )}
          </div>
        </div>

        <div className="min-h-[280px] space-y-3 p-4 pb-24">
          {visibleMessages.map((msg) => (
            <div key={msg.phase} className="max-w-xl rounded-xl border border-slate-800 bg-slate-950 p-3.5">
              <div className="mb-1 flex items-center justify-between text-[11px] text-slate-400">
                <span className="font-semibold text-slate-200">
                  {msg.day} • {msg.device}
                </span>
                <span>{msg.phase >= 4 ? "Nguy hiểm" : msg.phase === 3 ? "Cảnh báo" : "An toàn"}</span>
              </div>
              <p className="text-xs leading-relaxed text-slate-100">{msg.text}</p>
              {msg.attachment && (
                <button
                  type="button"
                  onClick={() => navigate("/analyze?tab=artifact")}
                  className="mt-2.5 flex items-center gap-2 rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs font-medium text-rose-200 hover:bg-rose-500/20"
                >
                  <FileArchive className="h-4 w-4 text-rose-400" />
                  {msg.attachment} — Bấm để quét tĩnh trước khi giải nén
                </button>
              )}
            </div>
          ))}
        </div>

        {/* Simulated In-Chat Floating Nudge Banner */}
        {nudgeTrigger && (
          <div className="absolute bottom-4 right-4 max-w-sm rounded-xl border border-rose-500/60 bg-rose-950/95 p-4 shadow-2xl">
            <div className="flex items-start gap-2.5">
              <ShieldAlert className="mt-0.5 h-5 w-5 shrink-0 text-rose-400" />
              <div className="space-y-2 text-xs">
                <div className="font-bold text-white">
                  MentorShield: Phát hiện dấu hiệu đáng ngờ
                </div>
                <p className="text-rose-200">
                  Cụm từ kích hoạt: <span className="font-semibold">"{nudgeTrigger.phrase}"</span>.
                  Không đứng tên thẻ/tài khoản hay cài plugin khi chưa kiểm định.
                </p>
                <div className="flex gap-2">
                  <button
                    type="button"
                    onClick={() =>
                      navigate(
                        `/analyze?nudge=${encodeURIComponent(nudgeTrigger.msg.text)}`
                      )
                    }
                    className="rounded-lg bg-amber-300 px-3 py-1.5 font-bold text-slate-950 hover:bg-amber-200"
                  >
                    Soi ngay trên MentorShield
                  </button>
                </div>
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
