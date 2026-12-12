-- MentorShield / PivotGuard PostgreSQL Schema (6 Core Tables)
-- Compatible with PostgreSQL 15+

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- Optional: Uncomment below if pgvector is installed on your PostgreSQL instance
-- CREATE EXTENSION IF NOT EXISTS vector;

-- Trigger helper to automatically maintain updated_at
CREATE OR REPLACE FUNCTION set_updated_at()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- 1. Tai khoan sinh vien + lien ket ban than / nhom ho tro pha Pha 3 co lap
CREATE TABLE IF NOT EXISTS users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email VARCHAR(255) NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    full_name VARCHAR(120) NOT NULL,
    major VARCHAR(120) DEFAULT '',
    buddy_telegram_id VARCHAR(64),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 2. Ho so Mentor / Du an theo doi xuyen nhieu ngay (dong bo PC <-> Dien thoai)
CREATE TABLE IF NOT EXISTS mentor_threads (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    mentor_alias VARCHAR(120) NOT NULL,
    platform VARCHAR(40) NOT NULL DEFAULT 'zalo',
    current_phase SMALLINT NOT NULL DEFAULT 1 CHECK (current_phase BETWEEN 1 AND 4),
    max_risk_score SMALLINT NOT NULL DEFAULT 0 CHECK (max_risk_score BETWEEN 0 AND 100),
    pivot_detected BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_mentor_threads_user_updated
    ON mentor_threads (user_id, updated_at DESC);

DROP TRIGGER IF EXISTS trg_mentor_threads_updated_at ON mentor_threads;
CREATE TRIGGER trg_mentor_threads_updated_at
    BEFORE UPDATE ON mentor_threads
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- 3. Tung moc su kien (Ngay 1 -> Ngay 7 -> Ngay 14) tu PC & Dien thoai
CREATE TABLE IF NOT EXISTS thread_events (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    thread_id UUID NOT NULL REFERENCES mentor_threads(id) ON DELETE CASCADE,
    source_device VARCHAR(20) NOT NULL CHECK (
        source_device IN ('pc_web', 'pc_ext', 'mobile_pwa', 'mobile_bot')
    ),
    event_type VARCHAR(20) NOT NULL CHECK (
        event_type IN ('text', 'screenshot', 'artifact', 'url')
    ),
    masked_content TEXT NOT NULL DEFAULT '',
    detected_phase SMALLINT NOT NULL CHECK (detected_phase BETWEEN 1 AND 4),
    amount_vnd BIGINT DEFAULT 0 CHECK (amount_vnd >= 0),
    result_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    engine_mode VARCHAR(30) NOT NULL DEFAULT 'RULE_FALLBACK',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_thread_events_thread_created
    ON thread_events (thread_id, created_at ASC);

CREATE INDEX IF NOT EXISTS idx_thread_events_device
    ON thread_events (source_device, event_type);

-- 4. Kho chia se cong dong sinh vien (SHA-256 file doc, domain gia, OAuth client)
CREATE TABLE IF NOT EXISTS artifact_intel (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    indicator_type VARCHAR(20) NOT NULL CHECK (
        indicator_type IN ('sha256', 'etld_domain', 'oauth_client')
    ),
    indicator_value VARCHAR(255) NOT NULL UNIQUE,
    verdict VARCHAR(20) NOT NULL CHECK (
        verdict IN ('SAFE', 'SUSPICIOUS', 'MALICIOUS')
    ),
    category VARCHAR(40) NOT NULL DEFAULT 'UNKNOWN' CHECK (
        category IN ('CLEAN', 'INFOSTEALER', 'MULE_PORTAL', 'OAUTH_PHISH', 'UNKNOWN')
    ),
    report_count INTEGER NOT NULL DEFAULT 1 CHECK (report_count >= 1),
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_artifact_intel_type_val
    ON artifact_intel (indicator_type, indicator_value);

DROP TRIGGER IF EXISTS trg_artifact_intel_updated_at ON artifact_intel;
CREATE TRIGGER trg_artifact_intel_updated_at
    BEFORE UPDATE ON artifact_intel
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- 5. Kho mau tri thuc Long-Con cho RAG / Rule matching
CREATE TABLE IF NOT EXISTS longcon_playbooks (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    code VARCHAR(64) NOT NULL UNIQUE,
    title VARCHAR(200) NOT NULL,
    phase_patterns JSONB NOT NULL,
    risk_explanation TEXT NOT NULL,
    counter_questions JSONB NOT NULL DEFAULT '[]'::jsonb,
    embedding_json JSONB,
    -- embedding vector(768), -- Uncomment when pgvector is enabled
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 6. Nhat ky phong thu cua chinh he thong (Prompt Injection, Zip Bomb, SSRF, Rate Limit, Upload, Buddy Alert)
CREATE TABLE IF NOT EXISTS security_audit_logs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    event_type VARCHAR(48) NOT NULL CHECK (
        event_type IN (
            'PROMPT_INJECTION_BLOCKED',
            'SSRF_BLOCKED',
            'ZIP_BOMB_BLOCKED',
            'RATE_LIMIT_HIT',
            'BUDDY_ALERT_SENT',
            'INVALID_UPLOAD_BLOCKED',
            'PROMPT_INJECTION',
            'ZIP_BOMB',
            'ZIP_SLIP',
            'RATE_LIMIT'
        )
    ),
    ip_hash VARCHAR(64) NOT NULL,
    details JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_security_audit_logs_type_created
    ON security_audit_logs (event_type, created_at DESC);
