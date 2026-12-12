import React from "react";
import type { HighlightItem } from "../types/api";

interface XRayTextProps {
  text: string;
  highlights: HighlightItem[];
}

function normalizeToken(value: string): string {
  return value
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .replace(/đ/g, "d")
    .replace(/Đ/g, "D")
    .toLowerCase();
}

/**
 * Pure React string-splitting highlighter (XSS-safe: NEVER uses dangerouslySetInnerHTML).
 */
export const XRayText: React.FC<XRayTextProps> = ({ text, highlights }) => {
  if (!text || highlights.length === 0) {
    return <span>{text}</span>;
  }

  const normText = normalizeToken(text);
  const ranges: Array<{ start: number; end: number; item: HighlightItem }> = [];

  for (const hl of highlights) {
    const target = normalizeToken(hl.phrase);
    if (!target) continue;
    let searchFrom = 0;
    while (searchFrom < normText.length) {
      const idx = normText.indexOf(target, searchFrom);
      if (idx === -1) break;
      const end = idx + target.length;
      const overlaps = ranges.some((r) => idx < r.end && end > r.start);
      if (!overlaps) {
        ranges.push({ start: idx, end, item: hl });
      }
      searchFrom = end;
    }
  }

  if (ranges.length === 0) {
    return <span>{text}</span>;
  }

  ranges.sort((a, b) => a.start - b.start);

  const nodes: React.ReactNode[] = [];
  let cursor = 0;

  ranges.forEach((range, idx) => {
    if (range.start > cursor) {
      nodes.push(<span key={`t-${idx}`}>{text.slice(cursor, range.start)}</span>);
    }
    const isPhase4 = range.item.phase >= 4;
    nodes.push(
      <mark
        key={`h-${idx}`}
        title={`Pha ${range.item.phase}: ${range.item.reason}`}
        className={`rounded px-1 py-0.5 font-semibold underline decoration-2 ${
          isPhase4
            ? "bg-rose-500/25 text-rose-200 decoration-rose-400"
            : "bg-amber-500/25 text-amber-200 decoration-amber-400"
        }`}
      >
        {text.slice(range.start, range.end)}
      </mark>
    );
    cursor = range.end;
  });

  if (cursor < text.length) {
    nodes.push(<span key="tail">{text.slice(cursor)}</span>);
  }

  return <>{nodes}</>;
};
