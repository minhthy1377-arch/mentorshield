-- Seed Long-Con Playbooks & Sample Threat Intel for Demo & Rule/RAG Engine

INSERT INTO longcon_playbooks (code, title, phase_patterns, risk_explanation)
VALUES
(
    'LC-CLOUD-ADS-MULE',
    'Mentor gia du dung ten tai khoan Cloud / The chay Ads du an nuoc ngoai',
    '{
        "phase_1": ["review cv", "sua do an", "mien phi", "gop y code", "chi bao"],
        "phase_2": ["chuyen khoan", "cong nho", "300k", "400k", "500k", "ung truoc"],
        "phase_3": ["chi tin tuong minh em", "giu kin", "dung ke voi lop", "du an nuoc ngoai", "noi bo"],
        "phase_4": ["dung ten", "gan the", "mo tai khoan thanh toan", "chay ads", "aws", "cloud", "ekyc", "nhan quy ho"]
    }'::jsonb,
    'Dau hieu dien hinh cua bay Long-Con tai chinh: dung cong nho o Pha 1-2 de tao long tin, co lap o Pha 3, roi day sinh vien dung ten tai khoan ngan hang/the/Cloud-Ads o Pha 4. Neu bi loi dung chay quyt tien quang cao hoac nhan tien bat hop phap, sinh vien la nguoi chiu trach nhiem no va phap ly truc tiep.'
),
(
    'LC-PLUGIN-INFOSTEALER',
    'Gui bo cong cu / plugin noi bo chua script danh cap Cookie, Token, .env',
    '{
        "phase_1": ["ho tro du an", "tai lieu", "mentor"],
        "phase_2": ["test thu", "tra cong"],
        "phase_3": ["bo tool noi bo", "ban quyen rieng", "dung share ra ngoai"],
        "phase_4": ["cai plugin", "npm install", "postinstall", "file .zip", "extension crack", "file .apk", "tat windows defender"]
    }'::jsonb,
    'Ke tan cong gui bo tool/plugin gia danh noi bo de danh cap cookie trinh duyet (Login Data/Local State), token Discord, file .env hoac OTP qua quyen READ_SMS tren Android.'
),
(
    'LC-EDU-OAUTH-PHISH',
    'Link dang nhap OAuth .edu.vn hoac Google Workspace xin quyen doc toan bo Gmail/Drive',
    '{
        "phase_1": ["xac minh sinh vien", "dang ky nhom"],
        "phase_3": ["link rieng", "xac nhan gap"],
        "phase_4": ["oauth", "cap quyen", "mail.google.com", "https://mail.google.com/", "drive", "scope"]
    }'::jsonb,
    'Trang OAuth gia mao xin quyen doc/gui email toan phan nham chiem tai khoan .edu.vn cua sinh vien hoac phat tan link lua dao cho ca lop.'
)
ON CONFLICT (code) DO NOTHING;

INSERT INTO artifact_intel (indicator_type, indicator_value, verdict, category, report_count)
VALUES
('etld_domain', 'mentor-portal-verify-demo.xyz', 'MALICIOUS', 'MULE_PORTAL', 14),
('etld_domain', 'edu-oauth-sync-demo.top', 'MALICIOUS', 'OAUTH_PHISH', 9)
ON CONFLICT (indicator_value) DO NOTHING;
