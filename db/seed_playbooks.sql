-- Seed Long-Con Playbooks & Sample Threat Intel for Demo & Rule/RAG Engine
-- Idempotent: safe to execute repeatedly (ON CONFLICT DO UPDATE / DO NOTHING)

INSERT INTO longcon_playbooks (code, title, phase_patterns, risk_explanation, counter_questions)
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
    'Dau hieu dien hinh cua bay Long-Con tai chinh: dung cong nho o Pha 1-2 de tao long tin, co lap o Pha 3, roi day sinh vien dung ten tai khoan ngan hang/the/Cloud-Ads o Pha 4. Neu bi loi dung chay quyt tien quang cao hoac nhan tien bat hop phap, sinh vien la nguoi chiu trach nhiem no va phap ly truc tiep.',
    '[
        "Dạ dự án công ty mình sao không dùng thẻ doanh nghiệp hoặc Billing Account của công ty để hạch toán chi phí hợp lệ vậy anh?",
        "Ngân hàng em vừa khóa thanh toán quốc tế với hạn mức rất thấp, để em hỏi ý kiến gia đình/cố vấn học tập trước khi liên kết thẻ ạ.",
        "Anh gửi giúp em mã số thuế công ty và hợp đồng ủy quyền chi hộ có dấu đỏ để em lưu hồ sơ bảo vệ quyền lợi hai bên nhé."
    ]'::jsonb
),
(
    'LC-MONEY-MULE-02',
    'Bay Dung ten vi dien tu / Tai khoan nhan quy ho (Money Mule)',
    '{
        "phase_1": ["ho tro hoc bong", "gioi thieu thuc tap", "mentor dan anh"],
        "phase_2": ["thuong nong 300k-500k", "chuyen khoan uy tin", "chat than thiet zalo"],
        "phase_3": ["viec noi bo cong ty", "anh ket han muc", "tin tuong moi nho rieng em"],
        "phase_4": ["mo tai khoan ngan hang moi", "quet qr ekyc", "nhan tien quy du an ho", "chuyen tiep sang tai khoan khac"]
    }'::jsonb,
    'Viec dung ten mo tai khoan/vi dien tu hoac quet eKYC nhan roi chuyen tiep tien ho bien sinh vien thanh mat xich rua tien (Money Mule) cho dong tien lua dao. Sinh vien co the bi phong toa toan bo tai khoan, dua vao danh sach den CIC va lien doi trach nhiem hinh su.',
    '[
        "Dạ theo quy định ngân hàng, tài khoản chính chủ không được nhận và chuyển hộ tiền cho bên thứ ba vì rủi ro pháp lý, anh thông cảm giúp em nhé.",
        "Sao anh không dùng tài khoản thanh toán trực tiếp của công ty hoặc kế toán để nhận quỹ khách hàng cho minh bạch dòng tiền ạ?",
        "Em chưa rõ nguồn tiền chuyển vào nên em xin phép không thực hiện giao dịch hộ này ạ."
    ]'::jsonb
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
    'Ke tan cong gui bo tool/plugin gia danh noi bo de danh cap cookie trinh duyet (Login Data/Local State), token Discord, file .env hoac OTP qua quyen READ_SMS tren Android.',
    '[
        "Anh có thể gửi link package chính thức trên npm/PyPI hoặc để em tự cài từ source công khai kiểm chứng mã nguồn được không ạ?",
        "Máy em đang chạy môi trường sandbox/Docker riêng cho đồ án trường nên không chạy được file nhị phân hoặc script ngoài luồng.",
        "Để em quét qua công cụ kiểm định tĩnh và hỏi nhóm bạn cùng làm xem module này có thư viện chuẩn thay thế không ạ."
    ]'::jsonb
),
(
    'LC-EDU-OAUTH-PHISH',
    'Link dang nhap OAuth .edu.vn hoac Google Workspace xin quyen doc toan bo Gmail/Drive',
    '{
        "phase_1": ["xac minh sinh vien", "dang ky nhom"],
        "phase_3": ["link rieng", "xac nhan gap"],
        "phase_4": ["oauth", "cap quyen", "mail.google.com", "https://mail.google.com/", "drive", "scope"]
    }'::jsonb,
    'Trang OAuth gia mao xin quyen doc/gui email toan phan nham chiem tai khoan .edu.vn cua sinh vien hoac phat tan link lua dao cho ca lop.',
    '[
        "Em thấy màn hình cấp quyền yêu cầu đọc toàn bộ Gmail và Drive cá nhân, không đúng với mục đích chỉ xác minh trạng thái sinh viên ạ.",
        "Anh gửi giúp em thông báo chính thức trên cổng thông tin hoặc email domain chính thức của trường để em đối chiếu nhé."
    ]'::jsonb
)
ON CONFLICT (code) DO UPDATE SET
    title = EXCLUDED.title,
    phase_patterns = EXCLUDED.phase_patterns,
    risk_explanation = EXCLUDED.risk_explanation,
    counter_questions = EXCLUDED.counter_questions;

INSERT INTO artifact_intel (indicator_type, indicator_value, verdict, category, report_count, metadata)
VALUES
(
    'etld_domain',
    'mentor-portal-verify-demo.xyz',
    'MALICIOUS',
    'MULE_PORTAL',
    14,
    '{"note": "Cong eKYC gia mao dung trong demo QR / Money Mule"}'::jsonb
),
(
    'etld_domain',
    'edu-oauth-sync-demo.top',
    'MALICIOUS',
    'OAUTH_PHISH',
    9,
    '{"note": "Lien ket OAuth gia mao dong bo tai khoan .edu.vn"}'::jsonb
),
(
    'etld_domain',
    'vietc0mbank-ekyc.top',
    'MALICIOUS',
    'MULE_PORTAL',
    14,
    '{"note": "Typosquatting trang eKYC ngan hang du quet QR nhan quy ho"}'::jsonb
),
(
    'etld_domain',
    'hcmute-oauth-verify.xyz',
    'MALICIOUS',
    'OAUTH_PHISH',
    9,
    '{"note": "Ten mien gia mao cong xac thuc sinh vien xin quyen Gmail/Drive"}'::jsonb
),
(
    'etld_domain',
    'react.dev',
    'SAFE',
    'CLEAN',
    120,
    '{"note": "Tai lieu chinh thuc React"}'::jsonb
)
ON CONFLICT (indicator_value) DO NOTHING;
