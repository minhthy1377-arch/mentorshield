# MentorShield (PivotGuard)

Nền tảng theo dõi tiến trình lòng tin dài ngày (**Stateful Trust Tracker**) & kiểm định công cụ dự án (**Safe Onboarding Scanner**) đồng bộ giữa **Laptop (PC)** và **Điện thoại (Mobile PWA / Telegram Bot)**.

## Cấu trúc Monorepo

- `db/` — Schema PostgreSQL 6 bảng (`schema.sql`) và dữ liệu playbook mẫu (`seed_playbooks.sql`).
- `backend/` — FastAPI + Engine 1 (`fsm_4phase.py`), Engine 2 (`static_scanner.py`), và 4 module Security (`pii_masker`, `zip_guard`, `ssrf_guard`, `injection_guard`).
- `frontend/` — Khung React + Vite + TypeScript + Tailwind + Mobile PWA (`manifest.json` với `share_target`).
- `extension/` — Chrome Extension MV3 siêu nhẹ (~150 dòng) cho In-Chat Local Nudge trên web chat.
- `samples/` — Bộ dữ liệu demo 4 pha ("Anh Nam – Mentor React") và script tạo file `.zip` mẫu **vô hại** để demo Static Scanner.
- `API_CONTRACT.md` — Hợp đồng JSON cố định giữa 4 mảng để Frontend/Backend/Scanner/Security code song song.

## Khởi chạy nhanh

1. Copy `.env.example` thành `.env` và điền `GEMINI_API_KEY` (nếu không điền, Backend vẫn chạy được qua **Rule Fallback**).
2. Khởi chạy PostgreSQL:
   ```bash
   docker compose up -d postgres
   ```
3. Cài đặt & chạy Backend + Test:
   ```bash
   cd backend
   python3 -m venv .venv && source .venv/bin/activate
   pip install -r requirements.txt
   pytest -v
   uvicorn app.main:app --reload --port 8000
   ```
4. Tạo file mẫu demo:
   ```bash
   python3 samples/generate_samples.py
   ```
