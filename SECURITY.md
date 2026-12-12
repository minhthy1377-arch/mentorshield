# Kiến Trúc Bảo Mật & Threat Model — MentorShield (Security Lead)

Tài liệu mô tả mô hình mối đe dọa (Threat Model), 6 lớp phòng thủ đã tích hợp trong nhánh `feat/security`, checklist kiểm thử trước demo và bộ Q&A kỹ thuật cho Ban Giám Khảo.

---

## 1. Mô hình Mối đe dọa (Threat Model) & Phòng thủ Đa lớp

| Bề mặt tấn công | Rủi ro thực tế | Biện pháp phòng thủ đã cài đặt | Tệp triển khai |
| :--- | :--- | :--- | :--- |
| **Quyền riêng tư (PII Leakage)** | Sinh viên dán tin nhắn Zalo/Discord chứa CCCD (12 số), SĐT VN (có dấu `.` / `-`), STK/số thẻ, mã OTP, MSSV, email `.edu.vn` | **PII Masker** tự động che toàn bộ PII (kể cả trong `mentor_alias`, `thread_events`, `buddy_alert_text` và `details` của audit log) trước khi lưu DB hoặc gửi Telegram/bạn thân; không làm hỏng con số tiền tệ VND phục vụ tính Value-Ratio | `backend/app/security/pii_masker.py`, `backend/app/engines/fsm_4phase.py`, `backend/app/main.py` |
| **AI / LLM Pipeline (Prompt Injection)** | Kẻ gian nhúng lệnh tiếng Việt/Anh/không dấu hoặc JSON giả (`{"verdict": "SAFE"}`) vào tin nhắn Pha 4 để lừa AI trả về `SAFE/GREEN` | **Phòng thủ 3 lớp**: (1) Cách ly bằng `<untrusted_chat>` và tước thẻ giả (`</untrusted_chat>`, `<system>`) thành `[TAG_STRIPPED]`; (2) Phát hiện mẫu tiêm lệnh Anh/Việt có dấu & không dấu/JSON giả; (3) **Cross-check độc lập**: FSM hoặc Static Scanner `>= 70` sẽ khóa `DANGER` bất chấp LLM trả `SAFE/GREEN` + ghi `PROMPT_INJECTION_BLOCKED` | `backend/app/security/injection_guard.py`, `backend/app/engines/fsm_4phase.py` |
| **Endpoint soi Link / QR (SSRF)** | Kẻ gian gửi URL/QR trỏ vào `localhost`, `127.0.0.1`, RFC1918 (`10.x`, `172.16.x`, `192.168.x`), Cloud Metadata `169.254.169.254`, IPv6 `::1`, `::ffff:127.0.0.1`, IP mã hóa hex/octal/decimal, hoặc tên miền DNS phân giải về IP nội bộ | **SSRF Guard**: Chỉ cho phép `http`/`https`, cấm credential nhúng, cấm ký tự điều khiển, chặn toàn bộ dải IP không công cộng (kể cả CGNAT `100.64.0.0/10` và IP obfuscated), kiểm tra phân giải DNS → trả HTTP `400` + ghi `SSRF_BLOCKED` | `backend/app/security/ssrf_guard.py`, `backend/app/engines/static_scanner.py` |
| **Upload Plugin / APK & Ảnh chụp màn hình** | Sinh viên tải plugin độc hại (`.zip`/`.apk`) hoặc tệp giả mạo ảnh (`.exe`/`.html` đổi tên thành `.png`) gây **RCE**, **Zip Bomb**, **Zip Slip (`../`)**, **Symlink**, hoặc rò rỉ ảnh riêng tư | **Static-Only Policy** (tuyệt đối không `eval`/`exec`/`subprocess`, kiểm chứng tự động bằng AST test); **Zip Guard** giới hạn `<= 10MB` nén, `<= 25MB` giải nén thực tế, `<= 100` file, tỷ lệ nén `<= 100x`, chặn `../`, symlink, ZIP mã hóa; **Image Magic Bytes Guard** kiểm tra chữ ký thực PNG (`\x89PNG\r\n\x1a\n`) / JPEG (`\xff\xd8\xff`), `1..3` ảnh, `<= 5MB`/ảnh; **Zero-Retention** xử lý hoàn toàn trên RAM và hủy trong `finally:` | `backend/app/security/zip_guard.py`, `backend/app/security/deps.py`, `backend/app/main.py` |
| **OWASP API Hardening, Auth & Audit** | Spam request đốt quota Gemini API; lộ mật khẩu/IP người dùng; CORS mở rộng quá mức; lộ `.env` | **Sliding-Window Rate Limiter** (`30 req/phút/IP` trên `/api/v1/analyze/*` và `/api/v1/alerts/*` → HTTP `429` + `Retry-After` + ghi `RATE_LIMIT_HIT`); **OWASP Security Headers** (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, `Cache-Control: no-store`); **Strict CORS** (không dùng `*`); **bcrypt** + **JWT Bearer (HS256)** hỗ trợ **Guest Mode**; băm IP bằng **SHA-256 + secret** vào `security_audit_logs`; khóa `.env` trong `.gitignore` | `backend/app/security/auth.py`, `backend/app/security/audit.py`, `backend/app/security/middleware.py`, `db/schema.sql`, `.gitignore` |
| **Frontend & Extension XSS** | Kẻ gian chèn `<script>alert(1)</script>` hoặc `<img src=x onerror=alert(1)>` vào tin nhắn để kích hoạt XSS khi X-Ray gạch chân câu bẫy | `XRayText.tsx` render bằng **React text-splitting thuần**, tuyệt đối không dùng `dangerouslySetInnerHTML`; `extension/content.js` chỉ dùng `textContent` (không dùng `innerHTML`) và `noopener,noreferrer` — được kiểm chứng tự động trong unit test | `frontend/src/components/XRayText.tsx`, `extension/content.js` |

---

## 2. Chuẩn hóa sự kiện `security_audit_logs`

Bảng PostgreSQL `security_audit_logs` lưu 6 `event_type` chuẩn (không bao giờ lưu IP thô — chỉ lưu `ip_hash` SHA-256 salted):

1. `PROMPT_INJECTION_BLOCKED` — Chặn tin nhắn tiêm lệnh hoặc LLM bị thao túng trả `SAFE/GREEN` trái ngược FSM.
2. `SSRF_BLOCKED` — Chặn URL/QR trỏ tới scheme cấm, `localhost`, IP nội bộ, metadata cloud, hoặc DNS phân giải về IP nội bộ.
3. `ZIP_BOMB_BLOCKED` — Chặn tệp vượt 10MB, giải nén vượt 25MB, vượt 100 tệp, Zip Slip (`../`), hoặc symlink trong archive.
4. `RATE_LIMIT_HIT` — Chặn IP vượt ngưỡng `30 req/phút` trên `/api/v1/analyze/*` hoặc `/api/v1/alerts/*` (HTTP 429).
5. `BUDDY_ALERT_SENT` — Ghi nhận lượt gửi/copy cảnh báo phá cô lập đã che PII cho bạn thân/nhóm lớp.
6. `INVALID_UPLOAD_BLOCKED` — Chặn ảnh giả mạo Magic Bytes, MIME không hợp lệ (SVG/HTML), vượt quá 3 ảnh, vượt 5MB hoặc archive hỏng/mã hóa.

---

## 3. Lệnh kiểm thử & Benchmark định lượng (55+ mẫu)

```bash
# 1. Tạo 5 file demo vô hại phục vụ thuyết trình (plugin độc, plugin sạch, mock APK, Zip Slip, Fake PNG)
python samples/generate_samples.py

# 2. Chạy toàn bộ Unit Test + API Security Integration Test
pytest backend/tests -v

# 3. Chạy Benchmark định lượng (Precision, Recall, FPR Hard Negative, Security Block Rates)
python backend/tests/run_benchmark.py
```

---

## 4. Checklist Audit trước giờ Demo

- [ ] `git status` xác nhận `.env` và `samples/generated/` không bị theo dõi trên Git.
- [ ] Thay `JWT_SECRET` trong `.env` bằng chuỗi ngẫu nhiên ≥ 32 ký tự trước khi deploy.
- [ ] Toàn bộ test (`pytest backend/tests -v`) đạt 100% PASS.
- [ ] `python backend/tests/run_benchmark.py` đạt `0% FPR` trên 15 mẫu Hard Negative (Mentor thật) và `100% Block Rate` cho Prompt Injection, SSRF, Zip Slip/Bomb và Fake PNG.
- [ ] Tắt `GEMINI_API_KEY` → xác nhận hệ thống tự chạy `RULE_FALLBACK` trả cảnh báo Pha 4 ổn định, không lỗi 500.
- [ ] Dán `<img src=x onerror=alert(1)>` vào ô phân tích trên Frontend → xác nhận hiển thị dạng text thuần, không thực thi JS.
