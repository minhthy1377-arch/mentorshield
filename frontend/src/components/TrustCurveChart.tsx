import React from "react";
import type { ThreadEventItem } from "../types/api";

interface TrustCurveChartProps {
  events: ThreadEventItem[];
}

const PHASE_COLORS: Record<number, string> = {
  1: "#10b981", // emerald
  2: "#facc15", // yellow
  3: "#fb923c", // orange
  4: "#f43f5e", // rose/red
};

export const TrustCurveChart: React.FC<TrustCurveChartProps> = ({ events }) => {
  const points = events.length > 0 ? events : [];
  const width = 560;
  const height = 190;
  const padX = 48;
  const padY = 26;
  const plotW = width - padX * 2;
  const plotH = height - padY * 2;

  const coords = points.map((ev, idx) => {
    const score = Number(ev.result?.risk_score ?? 10);
    const phase = Number(ev.result?.current_phase ?? (score >= 70 ? 4 : 1));
    const x =
      points.length === 1
        ? padX + plotW / 2
        : padX + (idx / (points.length - 1)) * plotW;
    const y = padY + plotH - (Math.min(100, Math.max(0, score)) / 100) * plotH;
    return { x, y, score, phase, device: ev.source_device, idx };
  });

  const pathD = coords
    .map((p, i) => `${i === 0 ? "M" : "L"} ${p.x.toFixed(1)} ${p.y.toFixed(1)}`)
    .join(" ");

  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
      <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
        <h3 className="text-sm font-semibold text-slate-200">
          Đường cong Rủi ro & Điểm gãy 4 Pha theo thời gian
        </h3>
        <div className="flex items-center gap-3 text-[11px] text-slate-400">
          <span className="flex items-center gap-1">
            <span className="h-2 w-2 rounded-full bg-emerald-500" /> Pha 1
          </span>
          <span className="flex items-center gap-1">
            <span className="h-2 w-2 rounded-full bg-yellow-400" /> Pha 2
          </span>
          <span className="flex items-center gap-1">
            <span className="h-2 w-2 rounded-full bg-orange-400" /> Pha 3
          </span>
          <span className="flex items-center gap-1">
            <span className="h-2 w-2 rounded-full bg-rose-500" /> Pha 4 Điểm Gãy
          </span>
        </div>
      </div>

      <svg viewBox={`0 0 ${width} ${height}`} className="w-full overflow-visible">
        {/* Phase threshold bands */}
        <line
          x1={padX}
          y1={padY + plotH * 0.3}
          x2={width - padX}
          y2={padY + plotH * 0.3}
          stroke="#f43f5e"
          strokeDasharray="4 4"
          strokeOpacity="0.45"
        />
        <text x={4} y={padY + plotH * 0.3 + 4} fill="#fb7185" fontSize="10">
          70+ Gãy
        </text>
        <line
          x1={padX}
          y1={padY + plotH}
          x2={width - padX}
          y2={padY + plotH}
          stroke="#334155"
        />

        {coords.length > 1 && (
          <path
            d={pathD}
            fill="none"
            stroke="#94a3b8"
            strokeWidth="2.5"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
        )}

        {coords.map((pt) => (
          <g key={pt.idx}>
            <circle
              cx={pt.x}
              cy={pt.y}
              r={pt.phase === 4 ? 8 : 6}
              fill={PHASE_COLORS[pt.phase] || "#38bdf8"}
              stroke="#0f172a"
              strokeWidth="2"
            />
            <text
              x={pt.x}
              y={pt.y - 12}
              textAnchor="middle"
              fill="#f8fafc"
              fontSize="11"
              fontWeight="600"
            >
              {pt.score}đ
            </text>
            <text
              x={pt.x}
              y={height - 4}
              textAnchor="middle"
              fill="#94a3b8"
              fontSize="10"
            >
              {pt.device.replace("_", " ")}
            </text>
          </g>
        ))}
      </svg>
    </div>
  );
};
