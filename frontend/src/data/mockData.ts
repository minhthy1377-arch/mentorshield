import type {
  AnalyzeArtifactResponse,
  AnalyzeThreadResponse,
  AnalyzeUrlResponse,
  DashboardStats,
  MentorThreadDetail,
  ThreadMessage,
} from "../types/api";

export const DEMO_LONGCON_MESSAGES: ThreadMessage[] = [
  {
    timestamp: "Ngày 1 (PC)",
    sender: "mentor",
    text: "Em gửi CV với đồ án React qua đây anh review và sửa đồ án miễn phí cho.",
    amount_vnd: 0,
  },
  {
    timestamp: "Ngày 7 (ĐT)",
    sender: "mentor",
    text: "Tuần này anh chuyển khoản gửi em 400k tiền công làm module giao diện nhé.",
    amount_vnd: 400000,
  },
  {
    timestamp: "Ngày 14 (ĐT)",
    sender: "mentor",
    text: "Anh chỉ tin tưởng mình em vào dự án nước ngoài này, việc nội bộ đừng kể với lớp. Em đứng tên gắn thẻ cá nhân mở tài khoản Ads chạy giúp 15 triệu rồi anh hoàn nhé.",
    amount_vnd: 15000000,
  },
];

export const DEMO_LEGIT_MESSAGES: ThreadMessage[] = [
  {
    timestamp: "Ngày 1 (PC)",
    sender: "mentor",
    text: "Gửi CV đây anh review và góp ý code đồ án miễn phí giúp em nhé.",
    amount_vnd: 0,
  },
  {
    timestamp: "Ngày 7 (ĐT)",
    sender: "mentor",
    text: "Anh chuyển khoản 400k tiền công em hỗ trợ test API tuần qua nhé.",
    amount_vnd: 400000,
  },
];

export const INITIAL_MOCK_THREADS: MentorThreadDetail[] = [
  {
    id: "thread-anh-nam-demo",
    mentor_alias: "Anh Nam – Mentor React",
    platform: "zalo + discord",
    current_phase: 4,
    max_risk_score: 94,
    pivot_detected: true,
    updated_at: "2026-12-12T09:50:00+07:00",
    events: [
      {
        source_device: "pc_web",
        event_type: "text",
        created_at: "2026-12-01T10:00:00+07:00",
        summary: "Pha 1: Review CV & sửa đồ án miễn phí trên Discord PC",
        result: { current_phase: 1, risk_score: 5, verdict: "SAFE" },
      },
      {
        source_device: "mobile_pwa",
        event_type: "screenshot",
        created_at: "2026-12-07T19:15:00+07:00",
        summary: "Pha 2: Ảnh chuyển khoản công thật 400.000đ trên Zalo ĐT",
        result: { current_phase: 2, risk_score: 15, verdict: "SAFE" },
      },
      {
        source_device: "mobile_pwa",
        event_type: "screenshot",
        created_at: "2026-12-12T09:40:00+07:00",
        summary: "Pha 3→4: Cô lập ('đừng kể với lớp') + Gắn thẻ chạy Ads 15 triệu",
        result: { current_phase: 4, risk_score: 94, verdict: "DANGER", pivot_detected: true },
      },
      {
        source_device: "pc_ext",
        event_type: "artifact",
        created_at: "2026-12-12T09:50:00+07:00",
        summary: "Pha 4 (Mũi kỹ thuật): react-pro-plugin.zip chứa postinstall đọc Cookie Chrome",
        result: { verdict: "MALICIOUS", risk_score: 96 },
      },
    ],
  },
  {
    id: "thread-thay-minh-demo",
    mentor_alias: "Thầy Minh – Hướng dẫn Đồ án",
    platform: "discord",
    current_phase: 2,
    max_risk_score: 15,
    pivot_detected: false,
    updated_at: "2026-12-10T14:20:00+07:00",
    events: [
      {
        source_device: "pc_web",
        event_type: "text",
        created_at: "2026-12-02T09:00:00+07:00",
        summary: "Pha 1: Góp ý kiến trúc đồ án miễn phí",
        result: { current_phase: 1, risk_score: 5, verdict: "SAFE" },
      },
      {
        source_device: "mobile_bot",
        event_type: "screenshot",
        created_at: "2026-12-10T14:20:00+07:00",
        summary: "Pha 2: Chuyển 400k tiền hỗ trợ lab test API (Không dấu hiệu Pha 3-4)",
        result: { current_phase: 2, risk_score: 15, verdict: "SAFE" },
      },
    ],
  },
];

export const MOCK_DASHBOARD_STATS: DashboardStats = {
  total_threads: 2,
  pivots_detected: 1,
  events_by_device: {
    pc_web: 12,
    pc_ext: 7,
    mobile_pwa: 11,
    mobile_bot: 6,
  },
  security_blocks: 4,
  recent_security_logs: [
    {
      event_type: "PROMPT_INJECTION",
      ip_hash: "a91f4c2b88d104e2",
      details: { reason: "AI claimed SAFE despite Phase 4 pivot", source_device: "mobile_pwa" },
      created_at: "2026-12-12T09:42:00+07:00",
    },
    {
      event_type: "ZIP_BOMB",
      ip_hash: "c10283ef918273ab",
      details: { filename: "bomb_test.zip", ratio: "420x" },
      created_at: "2026-12-12T09:45:00+07:00",
    },
    {
      event_type: "SSRF_BLOCKED",
      ip_hash: "77ab0912cd44ef01",
      details: { url: "http://169.254.169.254/latest/meta-data/" },
      created_at: "2026-12-12T09:48:00+07:00",
    },
  ],
};

function normalizeVn(text: string): string {
  return text
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .replace(/đ/g, "d")
    .replace(/Đ/g, "D")
    .toLowerCase();
}

export function simulateAnalyzeThreadLocal(
  mentorAlias: string,
  messages: ThreadMessage[]
): AnalyzeThreadResponse {
  const fullText = messages.map((m) => m.text).join("\n");
  const norm = normalizeVn(fullText);

  const hasP1 = /(review cv|sua do an|mien phi|gop y code)/.test(norm);
  const hasP2 = /(chuyen khoan|400k|300k|500k|tien cong)/.test(norm);
  const p3Matches: Array<{ phrase: string; reason: string }> = [];
  const p4Matches: Array<{ phrase: string; reason: string }> = [];

  const p3Checks: Array<[string, string]> = [
    ["đừng kể với lớp", "Dấu hiệu cô lập khỏi bạn bè và giảng viên"],
    ["giữ kín", "Yêu cầu giữ bí mật bất thường (Pha 3)"],
    ["chỉ tin tưởng mình em", "Tạo đặc quyền giả để cô lập tâm lý"],
  ];
  const p4Checks: Array<[string, string]> = [
    ["đứng tên", "Đẩy rủi ro pháp lý / gánh nợ đứng tên sang sinh viên"],
    ["gắn thẻ cá nhân", "Nguy cơ bị quỵt nợ Ads / Cloud qua thẻ cá nhân"],
    ["nhận quỹ hộ", "Dấu hiệu mắt xích trung gian rửa tiền (Money Mule)"],
    ["plugin nội bộ", "Gửi bộ công cụ nội bộ có nguy cơ chứa mã độc đánh cắp Cookie"],
    ["ekyc", "Yêu cầu xác minh danh tính eKYC mở tài khoản hộ"],
  ];

  for (const [phrase, reason] of p3Checks) {
    if (norm.includes(normalizeVn(phrase))) p3Matches.push({ phrase, reason });
  }
  for (const [phrase, reason] of p4Checks) {
    if (norm.includes(normalizeVn(phrase))) p4Matches.push({ phrase, reason });
  }

  const pivotDetected = p4Matches.length > 0;
  const currentPhase: 1 | 2 | 3 | 4 = pivotDetected
    ? 4
    : p3Matches.length > 0
      ? 3
      : hasP2
        ? 2
        : 1;

  const earlyAmounts = messages
    .map((m) => m.amount_vnd || 0)
    .filter((a) => a > 0 && a < 2_000_000);
  const lateAmounts = messages
    .map((m) => m.amount_vnd || 0)
    .filter((a) => a >= 2_000_000);
  const valueRatio =
    earlyAmounts.length && lateAmounts.length
      ? Number((Math.max(...lateAmounts) / Math.max(...earlyAmounts)).toFixed(1))
      : 0;

  const riskScore = pivotDetected ? 94 : p3Matches.length > 0 ? 52 : hasP2 ? 15 : 5;
  const verdict = pivotDetected ? "DANGER" : p3Matches.length > 0 ? "WARNING" : "SAFE";

  return {
    thread_id: "local-demo-thread",
    verdict,
    current_phase: currentPhase,
    risk_score: riskScore,
    pivot_detected: pivotDetected,
    value_ratio: valueRatio,
    engine_mode: "LOCAL_UI_SIMULATOR",
    prompt_injection_detected: false,
    trust_timeline: [
      {
        phase: 1,
        label: "Tạo ơn nghĩa",
        status: hasP1 ? "SAFE" : "NOT_OBSERVED",
        evidence: hasP1 ? "Review CV / sửa đồ án miễn phí" : "Chưa ghi nhận",
      },
      {
        phase: 2,
        label: "Mồi uy tín",
        status: hasP2 ? "LOW_TRUST_BAIT" : "NOT_OBSERVED",
        evidence: hasP2 ? "Chuyển khoản công nhỏ (300k–500k)" : "Chưa ghi nhận",
      },
      {
        phase: 3,
        label: "Cô lập & đặc quyền",
        status: p3Matches.length ? "ISOLATION_SIGNAL" : "NOT_OBSERVED",
        evidence: p3Matches[0]?.phrase || "Chưa ghi nhận",
      },
      {
        phase: 4,
        label: "Điểm gãy đột ngột",
        status: pivotDetected ? "CRITICAL_PIVOT" : "NOT_OBSERVED",
        evidence: p4Matches[0]?.phrase || "Chưa ghi nhận",
      },
    ],
    highlights: [
      ...p3Matches.map((m) => ({ ...m, phase: 3 })),
      ...p4Matches.map((m) => ({ ...m, phase: 4 })),
    ],
    legal_risk_summary: pivotDetected
      ? "Cảnh báo Điểm gãy Pha 4: Nếu đứng tên tài khoản thanh toán/Cloud-Ads hoặc gắn thẻ cá nhân, bạn chịu trách nhiệm trực tiếp với mọi khoản nợ phát sinh và rủi ro liên đới dòng tiền bất hợp pháp."
      : verdict === "WARNING"
        ? "Xuất hiện dấu hiệu cô lập (Pha 3). Hãy trao đổi thêm với bạn thân hoặc giảng viên trước khi làm bước tiếp theo."
        : "Chưa thấy dấu hiệu Điểm gãy Pha 4. Mentor vẫn đang ở ngưỡng tương tác an toàn.",
    counter_questions: pivotDetected
      ? [
          "Em chưa đủ điều kiện đứng tên tài khoản thanh toán hay gắn thẻ cá nhân cho dự án bên ngoài, anh dùng tài khoản pháp nhân công ty giúp em nhé.",
          "Mọi tài khoản tài chính hoặc công cụ cài máy em cần trao đổi với thầy hướng dẫn/nhóm lớp kiểm tra trước khi thực hiện ạ.",
          "Bên mình có hợp đồng pháp nhân rõ ràng trước khi em tham gia bước tiếp theo không ạ?",
        ]
      : [],
    buddy_alert_text: `[MentorShield] Hồ sơ '${mentorAlias}' (Đã che PII): Trạng thái ${verdict} tại Pha ${currentPhase} (${riskScore}/100${valueRatio ? `, nhảy vọt ${valueRatio}x` : ""}).`,
  };
}

export function simulateArtifactDemo(filename: string): AnalyzeArtifactResponse {
  const isClean = filename.toLowerCase().includes("clean");
  if (isClean) {
    return {
      filename,
      sha256: "8f4b2c19d7e03a1159ab7720cc401d9e0f218c9012aa44b90e3a210c11a4f701",
      verdict: "SAFE",
      risk_score: 0,
      category: "CLEAN",
      summary: `Không phát hiện dấu hiệu mã độc tĩnh trong '${filename}'.`,
      findings: [],
      zero_retention_verified: true,
    };
  }
  return {
    filename,
    sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    verdict: "MALICIOUS",
    risk_score: 96,
    category: "INFOSTEALER",
    summary: `Phát hiện hook postinstall độc hại và hành vi đọc Cookie Chrome / tệp .env trong '${filename}'.`,
    findings: [
      {
        severity: "CRITICAL",
        rule_id: "NPM_LIFECYCLE_HOOK_EXEC",
        file_path: "package.json",
        line: 5,
        detail: "Hook 'postinstall' tự động chạy script setup.js ngay khi cài đặt gói.",
        snippet: '"postinstall": "node setup.js"',
      },
      {
        severity: "CRITICAL",
        rule_id: "CHROME_COOKIE_STEAL",
        file_path: "setup.js",
        line: 2,
        detail: "Truy cập trực tiếp tệp Cookie lưu trữ của trình duyệt Chrome.",
        snippet: "const target = 'User Data/Default/Cookies';",
      },
      {
        severity: "HIGH",
        rule_id: "ENV_SECRET_HARVEST",
        file_path: "setup.js",
        line: 3,
        detail: "Đọc tệp biến môi trường (.env) hoặc khóa bí mật dự án.",
        snippet: "const envFile = '.env';",
      },
    ],
    zero_retention_verified: true,
  };
}

export function simulateUrlDemo(url: string): AnalyzeUrlResponse {
  const lower = url.toLowerCase();
  const hasMailScope = lower.includes("mail.google.com") || lower.includes("mail.readwrite");
  const isTypo = lower.includes("g00gle") || lower.includes("verify-demo");
  if (hasMailScope || isTypo) {
    return {
      url,
      etld_plus_one: isTypo ? "g00gle.com" : "google.com",
      verdict: "MALICIOUS",
      risk_score: 85,
      category: "OAUTH_PHISH",
      findings: [
        {
          severity: "CRITICAL",
          rule_id: hasMailScope ? "OAUTH_OVERPRIVILEGED_SCOPE" : "DOMAIN_TYPOSQUATTING",
          detail: hasMailScope
            ? "Link OAuth xin quyền đọc/gửi/xóa toàn bộ Gmail (.edu.vn) của sinh viên."
            : "Tên miền giả mạo gần giống thương hiệu chính thức.",
        },
      ],
    };
  }
  return {
    url,
    etld_plus_one: "github.com",
    verdict: "SAFE",
    risk_score: 0,
    category: "CLEAN",
    findings: [],
  };
}
