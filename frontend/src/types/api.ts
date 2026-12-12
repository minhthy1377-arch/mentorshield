export type SourceDevice = "pc_web" | "pc_ext" | "mobile_pwa" | "mobile_bot";
export type ThreadVerdict = "SAFE" | "WARNING" | "DANGER";
export type ArtifactVerdict = "SAFE" | "SUSPICIOUS" | "MALICIOUS";

export interface ThreadMessage {
  timestamp: string;
  sender: "mentor" | "student";
  text: string;
  amount_vnd?: number;
}

export interface AnalyzeThreadRequest {
  thread_id?: string | null;
  mentor_alias: string;
  platform: string;
  source_device: SourceDevice;
  messages: ThreadMessage[];
  guardian_auto_enabled?: boolean;
  guardian_chat_id?: string | null;
}

export interface TimelinePhase {
  phase: 1 | 2 | 3 | 4;
  label: string;
  status: string;
  evidence: string;
}

export interface HighlightItem {
  phrase: string;
  phase: number;
  reason: string;
}

export interface AnalyzeThreadResponse {
  thread_id: string;
  verdict: ThreadVerdict;
  current_phase: 1 | 2 | 3 | 4;
  risk_score: number;
  pivot_detected: boolean;
  value_ratio: number;
  engine_mode: string;
  prompt_injection_detected: boolean;
  trust_timeline: TimelinePhase[];
  highlights: HighlightItem[];
  legal_risk_summary: string;
  counter_questions: string[];
  buddy_alert_text: string;
  masked_messages?: string[];
  guardian_auto_status?: "sent" | "not_configured" | "threshold_not_met";
}

export interface ArtifactFinding {
  severity: "MEDIUM" | "HIGH" | "CRITICAL";
  rule_id: string;
  file_path: string;
  line: number;
  detail: string;
  snippet: string;
}

export interface AnalyzeArtifactResponse {
  thread_id?: string | null;
  filename: string;
  sha256: string;
  verdict: ArtifactVerdict;
  risk_score: number;
  category: string;
  summary: string;
  findings: ArtifactFinding[];
  zero_retention_verified: boolean;
}

export interface UrlFinding {
  severity: "MEDIUM" | "HIGH" | "CRITICAL";
  rule_id: string;
  detail: string;
}

export interface AnalyzeUrlResponse {
  thread_id?: string | null;
  url: string;
  etld_plus_one: string;
  verdict: ArtifactVerdict;
  risk_score: number;
  category: string;
  findings: UrlFinding[];
}

export type ThreadEventResult = Partial<
  Omit<AnalyzeThreadResponse, "verdict"> &
    Omit<AnalyzeArtifactResponse, "verdict"> &
    Omit<AnalyzeUrlResponse, "verdict"> & {
      verdict: ThreadVerdict | ArtifactVerdict;
    }
>;

export interface ThreadEventItem {
  source_device: SourceDevice;
  event_type: "text" | "screenshot" | "artifact" | "url";
  created_at: string;
  summary?: string;
  result: ThreadEventResult;
}

export interface MentorThreadSummary {
  id: string;
  mentor_alias: string;
  platform: string;
  current_phase: 1 | 2 | 3 | 4;
  max_risk_score: number;
  pivot_detected: boolean;
  updated_at: string;
}

export interface MentorThreadDetail extends MentorThreadSummary {
  events: ThreadEventItem[];
}

export interface DashboardStats {
  total_threads: number;
  pivots_detected: number;
  events_by_device: Record<string, number>;
  security_blocks: number;
  recent_security_logs: Array<{
    event_type: string;
    ip_hash: string;
    details: Record<string, unknown>;
    created_at: string;
  }>;
}
