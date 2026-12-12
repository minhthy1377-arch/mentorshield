import {
  INITIAL_MOCK_THREADS,
  MOCK_DASHBOARD_STATS,
  simulateAnalyzeThreadLocal,
  simulateArtifactDemo,
  simulateUrlDemo,
} from "../data/mockData";
import type {
  AnalyzeArtifactResponse,
  AnalyzeThreadRequest,
  AnalyzeThreadResponse,
  AnalyzeUrlResponse,
  DashboardStats,
  MentorThreadDetail,
  MentorThreadSummary,
  SourceDevice,
} from "../types/api";

export class RateLimitError extends Error {
  retryAfter: number;
  constructor(retryAfter: number) {
    super(`Thao tác quá nhanh, vui lòng thử lại sau ${retryAfter} giây.`);
    this.name = "RateLimitError";
    this.retryAfter = retryAfter;
  }
}

function parseRetryAfter(res: Response): number {
  const v = Number(res.headers.get("Retry-After"));
  return Number.isFinite(v) && v > 0 ? v : 60;
}

const LOCAL_THREADS_KEY = "mentorshield_local_threads_v1";

function loadLocalThreads(): MentorThreadDetail[] {
  try {
    const raw = localStorage.getItem(LOCAL_THREADS_KEY);
    if (raw) return JSON.parse(raw) as MentorThreadDetail[];
  } catch {
    // ignore storage errors
  }
  return [...INITIAL_MOCK_THREADS];
}

function saveLocalThreads(threads: MentorThreadDetail[]): void {
  try {
    localStorage.setItem(LOCAL_THREADS_KEY, JSON.stringify(threads));
  } catch {
    // ignore storage errors
  }
}

export async function analyzeThreadApi(
  payload: AnalyzeThreadRequest
): Promise<{ data: AnalyzeThreadResponse; mode: "live" | "mock" }> {
  try {
    const res = await fetch("/api/v1/analyze/thread", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    if (res.status === 429) throw new RateLimitError(parseRetryAfter(res));
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = (await res.json()) as AnalyzeThreadResponse;
    return { data, mode: "live" };
  } catch (e) {
    if (e instanceof RateLimitError) throw e;
    const data = simulateAnalyzeThreadLocal(payload.mentor_alias, payload.messages);
    const threads = loadLocalThreads();
    const tid = payload.thread_id || `thread-${Date.now()}`;
    const existing = threads.find((t) => t.id === tid);
    const now = new Date().toISOString();
    const ev = {
      source_device: payload.source_device,
      event_type: "text" as const,
      created_at: now,
      summary: `Mức rủi ro: ${data.risk_score}/100 (${data.verdict === "DANGER" ? "Nguy hiểm" : data.verdict === "WARNING" ? "Cảnh báo" : "An toàn"})`,
      result: data,
    };
    if (existing) {
      existing.current_phase = Math.max(existing.current_phase, data.current_phase) as 1 | 2 | 3 | 4;
      existing.max_risk_score = Math.max(existing.max_risk_score, data.risk_score);
      existing.pivot_detected = existing.pivot_detected || data.pivot_detected;
      existing.updated_at = now;
      existing.events.push(ev);
    } else {
      threads.unshift({
        id: tid,
        mentor_alias: payload.mentor_alias,
        platform: payload.platform,
        current_phase: data.current_phase,
        max_risk_score: data.risk_score,
        pivot_detected: data.pivot_detected,
        updated_at: now,
        events: [ev],
      });
    }
    saveLocalThreads(threads);
    return { data: { ...data, thread_id: tid }, mode: "mock" };
  }
}

export async function analyzeArtifactApi(
  file: File,
  sourceDevice: SourceDevice = "pc_web",
  threadId?: string | null
): Promise<{ data: AnalyzeArtifactResponse; mode: "live" | "mock" }> {
  const form = new FormData();
  form.append("file", file);
  form.append("source_device", sourceDevice);
  if (threadId) form.append("thread_id", threadId);

  try {
    const res = await fetch("/api/v1/analyze/artifact", {
      method: "POST",
      body: form,
    });
    if (!res.ok) {
      if (res.status === 429) throw new RateLimitError(parseRetryAfter(res));
      const errBody = await res.json().catch(() => ({}));
      throw new Error(errBody.detail || `HTTP ${res.status}`);
    }
    const data = (await res.json()) as AnalyzeArtifactResponse;
    return { data, mode: "live" };
  } catch (e) {
    if (e instanceof RateLimitError) throw e;
    return { data: simulateArtifactDemo(file.name), mode: "mock" };
  }
}

export async function analyzeUrlApi(
  url: string,
  sourceDevice: SourceDevice = "pc_web",
  threadId?: string | null
): Promise<{ data: AnalyzeUrlResponse; mode: "live" | "mock"; error?: string }> {
  try {
    const res = await fetch("/api/v1/analyze/url", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url, source_device: sourceDevice, thread_id: threadId || null }),
    });
    if (!res.ok) {
      if (res.status === 429) throw new RateLimitError(parseRetryAfter(res));
      const errBody = await res.json().catch(() => ({}));
      if (res.status === 400) {
        return {
          data: {
            url,
            etld_plus_one: "blocked",
            verdict: "MALICIOUS",
            risk_score: 95,
            category: "SSRF_BLOCKED",
            findings: [{ severity: "CRITICAL", rule_id: "SSRF_GUARD", detail: errBody.detail || "URL nội bộ bị chặn." }],
          },
          mode: "live",
        };
      }
      throw new Error(`HTTP ${res.status}`);
    }
    const data = (await res.json()) as AnalyzeUrlResponse;
    return { data, mode: "live" };
  } catch (e) {
    if (e instanceof RateLimitError) throw e;
    return { data: simulateUrlDemo(url), mode: "mock" };
  }
}

export async function listThreadsApi(): Promise<{ data: MentorThreadSummary[]; mode: "live" | "mock" }> {
  try {
    const res = await fetch("/api/v1/threads");
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = (await res.json()) as MentorThreadSummary[];
    if (data.length === 0) {
      // Fall back to pre-seeded threads if live backend is freshly started & empty
      return { data: loadLocalThreads(), mode: "live" };
    }
    return { data, mode: "live" };
  } catch {
    return { data: loadLocalThreads(), mode: "mock" };
  }
}

export async function getThreadDetailApi(
  threadId: string
): Promise<{ data: MentorThreadDetail | null; mode: "live" | "mock" }> {
  try {
    const res = await fetch(`/api/v1/threads/${encodeURIComponent(threadId)}`);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = (await res.json()) as MentorThreadDetail;
    return { data, mode: "live" };
  } catch {
    const found = loadLocalThreads().find((t) => t.id === threadId) || null;
    return { data: found, mode: "mock" };
  }
}

export async function createThreadLocalProfile(alias: string, platform: string): Promise<MentorThreadDetail> {
  const threads = loadLocalThreads();
  const created: MentorThreadDetail = {
    id: `thread-${Date.now()}`,
    mentor_alias: alias,
    platform,
    current_phase: 1,
    max_risk_score: 5,
    pivot_detected: false,
    updated_at: new Date().toISOString(),
    events: [
      {
        source_device: "pc_web",
        event_type: "text",
        created_at: new Date().toISOString(),
        summary: "Khởi tạo hồ sơ theo dõi Mentor/Dự án mới",
        result: { current_phase: 1, risk_score: 5, verdict: "SAFE" },
      },
    ],
  };
  threads.unshift(created);
  saveLocalThreads(threads);
  return created;
}

export async function getDashboardApi(): Promise<{ data: DashboardStats; mode: "live" | "mock" }> {
  try {
    const res = await fetch("/api/v1/dashboard");
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const live = (await res.json()) as DashboardStats;
    if (live.total_threads === 0 && live.security_blocks === 0) {
      return { data: MOCK_DASHBOARD_STATS, mode: "live" };
    }
    return { data: live, mode: "live" };
  } catch {
    return { data: MOCK_DASHBOARD_STATS, mode: "mock" };
  }
}