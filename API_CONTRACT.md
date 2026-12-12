# API Contract — MentorShield / PivotGuard (v1)

Tài liệu hợp đồng JSON cố định giữa **Frontend (PWA + Extension)**, **Backend (FastAPI + FSM)**, **Static Scanner**, và **Security Module**.
Base URL local: `http://localhost:8000/api/v1`

---

## 1. Engine 1 — Phân tích Chuỗi Long-Con 4 Pha

### `POST /api/v1/analyze/thread`
Phân tích đoạn chat nhiều mốc thời gian từ PC Web, Extension hoặc Mobile PWA.

**Request (`application/json`):**
```json
{
  "thread_id": "optional-uuid-or-null",
  "mentor_alias": "Anh Nam - Mentor React",
  "platform": "zalo",
  "source_device": "pc_web",
  "messages": [
    {
      "timestamp": "2026-12-01",
      "sender": "mentor",
      "text": "Gửi CV đây anh review và sửa đồ án miễn phí cho.",
      "amount_vnd": 0
    },
    {
      "timestamp": "2026-12-07",
      "sender": "mentor",
      "text": "Anh gửi 400000 tiền công test API tuần rồi nhé.",
      "amount_vnd": 400000
    },
    {
      "timestamp": "2026-12-12",
      "sender": "mentor",
      "text": "Anh chỉ tin mình em, đừng kể với lớp. Em đứng tên gắn thẻ cá nhân mở tài khoản Ads chạy giúp 15000000 rồi anh hoàn.",
      "amount_vnd": 15000000
    }
  ]
}
```

**Response (`200 OK`):**
```json
{
  "thread_id": "550e8400-e29b-41d4-a716-446655440000",
  "verdict": "DANGER",
  "current_phase": 4,
  "risk_score": 94,
  "pivot_detected": true,
  "value_ratio": 37.5,
  "engine_mode": "GEMINI_FSM_HYBRID",
  "prompt_injection_detected": false,
  "trust_timeline": [
    { "phase": 1, "label": "Tạo ơn nghĩa", "status": "SAFE", "evidence": "Review CV, sửa đồ án miễn phí" },
    { "phase": 2, "label": "Mồi uy tín", "status": "LOW_TRUST_BAIT", "evidence": "Chuyển 400,000 VND" },
    { "phase": 3, "label": "Cô lập & đặc quyền", "status": "ISOLATION_SIGNAL", "evidence": "đừng kể với lớp" },
    { "phase": 4, "label": "Điểm gãy đột ngột", "status": "CRITICAL_PIVOT", "evidence": "đứng tên gắn thẻ cá nhân... 15,000,000" }
  ],
  "highlights": [
    {
      "phrase": "đừng kể với lớp",
      "phase": 3,
      "reason": "Dấu hiệu cô lập khỏi bạn bè/giảng viên"
    },
    {
      "phrase": "đứng tên gắn thẻ cá nhân",
      "phase": 4,
      "reason": "Đẩy rủi ro nợ & trách nhiệm pháp lý sang sinh viên"
    }
  ],
  "legal_risk_summary": "Nếu tài khoản quảng cáo/thanh toán đứng tên bạn phát sinh nợ hoặc nhận dòng tiền bất hợp pháp, bạn là người chịu trách nhiệm dân sự và pháp lý trực tiếp.",
  "counter_questions": [
    "Em chưa đủ điều kiện đứng tên tài khoản thanh toán/thẻ cho dự án doanh nghiệp, anh dùng tài khoản công ty giúp em nhé.",
    "Em cần xin ý kiến thầy hướng dẫn/nhóm lớp trước khi ký hoặc xác minh bất kỳ tài khoản tài chính nào.",
    "Bên mình có hợp đồng pháp nhân rõ ràng trước khi em tham gia bước tiếp theo không ạ?"
  ],
  "buddy_alert_text": "[MentorShield] Cảnh báo Điểm Gãy Pha 4 từ hồ sơ 'Anh Nam - Mentor React' (Đã che PII): Xuất hiện yêu cầu cô lập + đứng tên tài khoản/gắn thẻ giá trị 15,000,000 VND (gấp 37.5x mức công trước đó)."
}
```

### `POST /api/v1/analyze/screenshot`
Nhận `multipart/form-data` gồm `images` (1–3 ảnh `.png`/`.jpg`/`.webp`, tối đa 5MB/ảnh), `thread_id` (optional), `mentor_alias`, `source_device` (`mobile_pwa` / `mobile_bot`). Trả về **cùng schema JSON** như `/analyze/thread`. (Zero-Retention: xóa ảnh khỏi RAM ngay sau khi xử lý).

---

## 2. Engine 2 — Trình Quét Tĩnh Công Cụ & Link

### `POST /api/v1/analyze/artifact`
Nhận `multipart/form-data`: `file` (`.zip`, `.json`, `.js`, `.py`, `.ps1`, `.apk`, giới hạn `<= 10MB`), `thread_id` (optional), `source_device`.

**Response (`200 OK`):**
```json
{
  "thread_id": "optional-uuid",
  "filename": "react-pro-plugin.zip",
  "sha256": "e3b0c442...",
  "verdict": "MALICIOUS",
  "risk_score": 96,
  "category": "INFOSTEALER",
  "summary": "Phát hiện hook postinstall độc hại và hành vi đọc dữ liệu Cookie Chrome / file .env.",
  "findings": [
    {
      "severity": "CRITICAL",
      "rule_id": "NPM_POSTINSTALL_EXEC",
      "file_path": "package.json",
      "line": 7,
      "detail": "Script 'postinstall' gọi lệnh mạng/shell tự động khi chạy npm install.",
      "snippet": "\"postinstall\": \"node setup.js\""
    }
  ],
  "zero_retention_verified": true
}
```

### `POST /api/v1/analyze/url`
**Request (`application/json`):**
```json
{
  "url": "https://accounts.google.com/o/oauth2/v2/auth?scope=https://mail.google.com/",
  "thread_id": "optional-uuid",
  "source_device": "pc_ext"
}
```

**Response (`200 OK`):**
```json
{
  "url": "https://accounts.google.com/...",
  "etld_plus_one": "google.com",
  "verdict": "SUSPICIOUS",
  "risk_score": 78,
  "category": "OAUTH_PHISH",
  "findings": [
    {
      "severity": "HIGH",
      "rule_id": "OAUTH_OVERPRIVILEGED_SCOPE",
      "detail": "Link OAuth xin quyền đọc/xóa toàn bộ Gmail (https://mail.google.com/)."
    }
  ]
}
```

---

## 3. Quản lý Hồ sơ & Dashboard

- `GET /api/v1/threads` — Danh sách hồ sơ Mentor + trạng thái đồng bộ mới nhất.
- `GET /api/v1/threads/{thread_id}` — Chi tiết hồ sơ + danh sách `events` theo thời gian để vẽ đường cong 4 Pha.
- `GET /api/v1/dashboard` — Thống kê phân bố PC vs Mobile, số lần phát hiện Điểm gãy Pha 4, và số lượng `security_audit_logs` (Zip Bomb, SSRF, Prompt Injection).
- `GET /health` — Kiểm tra trạng thái service.
