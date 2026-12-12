# MentorShield — Hệ thống Phòng chống Lừa đảo Hành vi Đa nền tảng (Hackathon 2026)

> **Nhánh 2: ANTI-SCAM** — Hackathon 2026, Khoa CNTT, ĐH Công nghệ Kỹ thuật TP.HCM.
>
> **Trọng tâm:** Bảo vệ sinh viên và người dùng phổ thông trước các kịch bản lừa đảo dài ngày (**Long-Con Mentorship** — *làm thật, trả tiền thật trước khi úp sọt*) và **15 nhóm hành vi lừa đảo hiện đại**, hoạt động đồng bộ giữa **Máy tính (Web App + Chrome Extension MV3)** và **Điện thoại (Mobile PWA + Telegram Bot + Telegram User Companion)**.

---

## 1. Điểm khác biệt cốt lõi

Thay vì chỉ bắt từ khóa tài chính tĩnh (dễ bỏ sót câu nói gián tiếp và dễ báo nhầm), **MentorShield** kết hợp:

- **Behavioral Intelligence Engine:** Phân tích ngữ nghĩa, ý định, diễn biến nhiều lượt theo thời gian, **15 nhóm hành vi lừa đảo** và **10 chiến thuật thao túng tâm lý** (xây dựng lòng tin, tạo ơn nghĩa, cô lập nguồn kiểm chứng, tạo áp lực thời gian, mâu thuẫn lời hứa...), hỗ trợ tiếng Việt có dấu, không dấu, tiếng lóng và viết tắt.
- **Dual-LLM Cross-Validation (chạy song song bất đồng bộ):** Kết hợp **Gemini** và **Groq (`openai/gpt-oss-120b`)** phân tích độc lập trên hội thoại đã khử định danh (PII Masked), kiểm chứng chéo bằng chứng trích dẫn (*Evidence Grounding Validator*), tự động fallback về 1 AI hoặc **Neuro-Symbolic FSM + Rule Engine** nếu mất mạng/hết quota.
- **Chống báo nhầm (False Positive Prevention):** Phân biệt rõ Mentor thật / nhà tuyển dụng hợp pháp / NDA thông thường / hỗ trợ kỹ thuật hợp lệ với hành vi cô lập và khai thác tài chính/tài khoản — đạt **0% False Positive Rate** trên cả hai tập benchmark.
- **Static Artifact & URL/OAuth/QR Scanner:** Kiểm định tĩnh hoàn toàn (không bao giờ thực thi) các file `.zip`, `package.json` (`postinstall`), `.js`/`.py` đánh cắp cookie/token, `.apk` (đọc binary `AndroidManifest.xml` bắt `READ_SMS` + `BIND_ACCESSIBILITY_SERVICE`), liên kết OAuth xin quyền đọc/gửi Gmail & Drive, tên miền giả mạo thương hiệu (typosquatting/leetspeak).
- **Defense-in-Depth Security (6 lớp bảo mật):** PII Masking, chống Prompt Injection 3 lớp, chống SSRF & DNS Rebinding, Zip Bomb / Zip Slip Guard, Zero-Retention + kiểm tra Magic Bytes ảnh, OWASP Headers, Sliding-Window Rate Limit (30 req/phút), bcrypt + JWT + Audit Log băm IP bằng SHA-256 (xem chi tiết tại [SECURITY.md](SECURITY.md)).

---

## 2. Kiến trúc hệ thống

```mermaid
flowchart LR
    subgraph Clients["Đa nền tảng PC ↔ Điện thoại"]
        EXT["Chrome Extension MV3\n(3 chế độ độc lập • tối đa 200 dòng DOM)"]
        WEB["Web App & Mobile PWA\n(Quét QR • Upload ảnh • Timeline)"]
        TBOT["Telegram Bot\n(Chat • Ảnh • Link • File • Inline)"]
        TCOMP["Telegram User Companion\n(/chats • /check đọc hội thoại thật)"]
    end

    subgraph Security["Security Gateway"]
        GW["Rate Limit • OWASP Headers • Auth\nPII Masking • Prompt Injection Guard\nSSRF Guard • Zip Guard • Magic Bytes"]
    end

    subgraph Intelligence["Neuro-Symbolic Anti-Scam Core"]
        BEH["Behavioral Intelligence\n(15 nhóm hành vi • 10 tâm lý • Đa lượt)"]
        DUAL["Dual-LLM Async Cross-Check\n(Gemini || Groq GPT-OSS 120B)"]
        FSM["Internal 4-Phase FSM &\nStatic Artifact/URL Scanner"]
    end

    subgraph Storage["Lưu trữ & Cảnh báo"]
        PG["PostgreSQL (6 bảng)\nChỉ lưu text đã che PII & Audit Log"]
        ALERT["Báo bạn thân ẩn danh &\nAuto Guardian Alert (opt-in)"]
    end

    Clients --> Security
    Security --> BEH
    Security --> DUAL
    Security --> FSM
    BEH --> FSM
    DUAL --> FSM
    FSM --> PG
    FSM --> ALERT
```

---

## 3. Các kênh sử dụng & Tính năng nổi bật

| Kênh | Nền tảng | Tính năng chính |
|---|---|---|
| **Chrome Extension MV3** (`extension/`) | Máy tính (Zalo Web, Messenger, Facebook, Discord, Telegram Web, Gmail) | **3 chế độ quét độc lập:** (1) Bôi đen văn bản / chuột phải, (2) Tick chọn tin Zalo (`Soi X tin đã chọn` — tuyệt đối không fallback quét cả chat), (3) Nút nổi **`🛡️ Quét hội thoại này`** đọc tối đa **200 dòng đang hiển thị** (chỉ hiện khi mở khung hội thoại hợp lệ, ẩn hoàn toàn trên Facebook News Feed & Gmail Inbox; không tự gửi dữ liệu khi chưa bấm). Kèm cảnh báo OAuth quá quyền & link tải file thực thi. |
| **Web App & Mobile PWA** (`frontend/`) | Máy tính & Điện thoại (`manifest.json` + `share_target`) | Quản lý hồ sơ hội thoại đồng bộ PC ↔ Điện thoại, X-Ray gạch chân câu bẫy an toàn (0 `dangerouslySetInnerHTML`), upload 1–3 ảnh chụp màn hình (Zero-Retention), Quét QR an toàn qua camera, kiểm định file `.zip`/`.apk`/URL, Sandbox demo và Dashboard thống kê. |
| **Telegram Bot** (`backend/app/services/telegram_bot.py`) | Điện thoại & Máy tính | Phân tích tin nhắn, gom nhiều tin forward, soi ảnh chụp màn hình, kiểm tra link/SSRF, quét file `.zip`/`.apk`, **Inline Mode âm thầm** (`is_personal=True`, `cache_time=0`), gửi cảnh báo bạn thân / người giám hộ ẩn danh (đã che PII). |
| **Telegram User Companion** (`backend/app/services/telegram_user_companion.py`) | Điện thoại & Máy tính (qua *Saved Messages*) | Đọc trực tiếp lịch sử hội thoại Telegram theo thứ tự thời gian mà **đối phương không biết** (không đánh dấu đã đọc, không gửi/xóa tin nhắn). Hỗ trợ `/chats` (phân trang 20 cuộc hội thoại, lọc `all`/`users`/`bots`/`groups`/`unread`/`archived`), `/refresh`, `/check <số>` và `/check @username`. |

---

## 4. Kết quả kiểm thử & Benchmark định lượng

Toàn bộ kết quả dưới đây được đo trực tiếp từ bộ kiểm thử tự động trong kho mã nguồn:

| Bộ kiểm thử | Quy mô | Kết quả thực tế |
|---|---|---|
| **Backend & Extension Automated Suite** (`pytest backend/tests -v`) | **59 test** | **59/59 PASS** (Security Guards, API Auth/RateLimit/Audit, Dual-LLM, Behavioral Engine, Telegram Bot & Companion, Auto Guardian Alert, Extension 3-mode & XSS Audit, Clean UI Wording) |
| **Static Scanner Suite** (`pytest tests -v`) | **8 test** | **8/8 PASS** (APK binary AXML, Zip Bomb, Zip Slip, Double-extension dropper, URL/OAuth/SSRF) |
| **Security & Detection Benchmark** (`backend/tests/run_benchmark.py`) | **61 mẫu** | Precision **100%**, Recall **100%**, F1 **100%**, FPR Hard Negative **0%**, Prompt Injection **7/7 (100%)**, SSRF & DNS Rebinding **6/6 (100%)**, Zip Guard **3/3 (100%)**, Fake PNG Magic Bytes **3/3 (100%)** |
| **Advanced Behavioral Benchmark — Offline** (`backend/tests/run_behavioral_benchmark.py`) | **105 mẫu** (gồm 55 mẫu không có từ khóa tài chính rõ ràng & 20 Hard Negative) | **Baseline từ khóa (A):** Recall `51.76%`, F1 `68.21%`, No-Keyword Recall `52.73%` → **MentorShield Behavioral + FSM (D):** Precision **100%**, Recall **97.65%**, F1 **98.81%**, FPR **0%**, No-Keyword Recall **55/55 (100%)**, Early Detection **37/37 (100%)**, Prompt Injection **5/5 (100%)** |
| **Live Dual-LLM Cross-Validation Benchmark** (`--live --limit 18`) | **18 mẫu phân tầng** | **18/18 `GEMINI_GROQ_FSM_DUAL`** chạy song song thực tế, **100% JSON Schema hợp lệ**, Precision **100%**, Recall **100%**, FPR **0%**, thời gian song song trung bình **~1.83s** |

---

## 5. Cấu trúc thư mục

```text
mentorshield/
├── backend/                    # FastAPI, Dual-LLM, Behavioral Engine, FSM, Security Guards, Telegram services & tests
│   ├── app/
│   │   ├── engines/            # behavioral_intelligence.py, dual_llm_engine.py, fsm_4phase.py, static_scanner.py
│   │   ├── security/           # pii_masker.py, injection_guard.py, ssrf_guard.py, zip_guard.py, auth.py, audit.py, middleware.py, deps.py
│   │   └── services/           # telegram_bot.py, telegram_user_companion.py
│   └── tests/                  # 59 automated tests + 61-case & 105-case benchmarks
├── scanner/                    # Engine quét tĩnh độc lập (APK binary AXML, code scanner, URL/OAuth, zip guard)
├── db/                         # PostgreSQL schema (6 bảng), repository & seed playbooks
├── frontend/                   # React + Vite + TypeScript + Tailwind + Mobile PWA (manifest.json)
├── extension/                  # Chrome Extension MV3 (3 chế độ quét, quyền tối thiểu, 0 XSS sink)
├── samples/                    # Kịch bản chat mẫu & generator tạo 5 file demo vô hại
├── API_CONTRACT.md             # Hợp đồng API thống nhất giữa các mảng
└── SECURITY.md                 # Threat Model & 6 lớp phòng thủ bảo mật
```

---

## 6. Hướng dẫn cài đặt & khởi chạy

### 6.1. Cấu hình môi trường & Database
1. Sao chép `.env.example` thành `.env` và điền các khóa tùy nhu cầu:
   - `GEMINI_API_KEY`, `GROQ_API_KEY` *(nếu bỏ trống, hệ thống vẫn chạy ổn định qua Behavioral FSM Fallback)*.
   - `DATABASE_URL` *(PostgreSQL cục bộ qua Docker hoặc Cloud; nếu chưa bật DB, Backend tự dùng chế độ in-memory cho demo)*.
   - `TELEGRAM_BOT_TOKEN`, `TELEGRAM_BUDDY_CHAT_ID` *(cho Bot & Cảnh báo bạn thân)*.
   - `TELEGRAM_API_ID`, `TELEGRAM_API_HASH` *(tùy chọn, cho Telegram User Companion)*.
2. *(Tùy chọn)* Khởi chạy PostgreSQL:
   ```bash
   docker compose up -d postgres
   ```

### 6.2. Khởi chạy Backend FastAPI & kiểm thử
```bash
cd backend
python -m venv .venv
# Windows PowerShell: .\.venv\Scripts\Activate.ps1  |  Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt

# Chạy toàn bộ bộ kiểm thử & benchmark
pytest tests -v
cd ..
python -m pytest tests -v
python backend/tests/run_benchmark.py
python backend/tests/run_behavioral_benchmark.py

# Tạo 5 file mẫu demo vô hại tại samples/generated/
python samples/generate_samples.py

# Khởi chạy API server (http://127.0.0.1:8000 | Swagger: /docs)
uvicorn app.main:app --app-dir backend --host 0.0.0.0 --port 8000
```

### 6.3. Khởi chạy Frontend Web App & Mobile PWA
```bash
cd frontend
npm install
npm run dev -- --host
```
- **Trên máy tính:** Mở `http://localhost:5173`.
- **Trên điện thoại (bật đầy đủ Camera Quét QR & cài App PWA):** Mở đường hầm HTTPS miễn phí trỏ vào cổng `5173`:
  ```bash
  cloudflared tunnel --url http://localhost:5173
  # hoặc: ngrok http 5173
  ```
  Mở link `https://...` trên Chrome (Android) / Safari (iOS) → chọn **Thêm vào màn hình chính** để cài thành ứng dụng PWA.

### 6.4. Nạp Chrome Extension MV3
1. Mở `chrome://extensions` → bật **Developer mode (Chế độ dành cho nhà phát triển)**.
2. Chọn **Load unpacked (Tải tiện ích đã giải nén)** → trỏ tới thư mục `extension/`.
3. Mở Zalo Web / Messenger / Facebook (hộp chat) / Discord / Telegram Web / Gmail → bấm nút **`🛡️ Quét hội thoại này`**, tick chọn tin Zalo (`🛡️ Soi X tin đã chọn`), hoặc bôi đen văn bản bất kỳ.

### 6.5. Khởi chạy Telegram Bot & User Companion
```bash
# Terminal 1: Telegram Bot (Long Polling + Inline Mode + Photo/File/URL)
cd backend
python -u -m app.services.telegram_bot

# Terminal 2 (tùy chọn): Telegram User Companion (đọc trực tiếp hội thoại qua Saved Messages)
python -u -m app.services.telegram_user_companion
```

---

## 7. Kịch bản Demo nhanh (4 phút cho Ban Giám Khảo)

1. **Chống báo nhầm (Hard Negative):** Quét đoạn chat Mentor thật review CV, gửi tài liệu miễn phí → trả về **🟢 AN TOÀN**, không cảnh báo giả.
2. **PC — Chrome Extension 3 chế độ:** Cho thấy Facebook News Feed & Gmail Inbox **không bị rối bởi nút nổi**; mở khung chat Zalo/Messenger dài ngày → bấm 1 nút **`🛡️ Quét hội thoại này`** → hiện **🔴 NGUY HIỂM**, `Mức rủi ro`, câu hỏi phản biện copy gửi lại, và bấm **🚨 Báo bạn thân ẩn danh (Telegram)**.
3. **Điện thoại — Telegram & Mobile PWA:** Trên Telegram điện thoại mở *Saved Messages* gõ `/chats` → `/check 1` để quét âm thầm cuộc trò chuyện thật; hoặc gửi ảnh chụp màn hình vào Bot / quét QR qua PWA.
4. **Static Scanner & Security Hardening:** Tải thử `samples/generated/react-pro-plugin.zip`, `chamcong_noibo.apk`, `zip_slip_demo.zip`, `fake_screenshot.png`, và thử link SSRF `http://169.254.169.254/latest/meta-data` / tin nhắn Prompt Injection → chứng minh 6 lớp phòng thủ chặn sạch và đối chiếu bảng kết quả Benchmark 61 & 105 mẫu.

---

*Chi tiết hợp đồng API xem tại [API_CONTRACT.md](API_CONTRACT.md) và mô hình mối đe dọa bảo mật tại [SECURITY.md](SECURITY.md).*
