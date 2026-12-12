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
),
(
    'VN-POLICE-VNEID',
    'Mao danh Cong an / Vien kiem sat / VNeID de doa dieu tra, yeu cau cai app hoac chuyen tien',
    '{
        "scam_category": "IMPERSONATION",
        "severity": "CRITICAL",
        "trigger_patterns": ["lien quan duong day rua tien", "lenh bat tam giam", "chung minh trong sach", "cai app dich vu cong", "dichvucong.apk", "cap nhat vneid muc 2 qua link"],
        "context_patterns": ["khong duoc noi voi gia dinh", "bao mat vu an", "can bo dieu tra"]
    }'::jsonb,
    'Co quan Cong an va Vien kiem sat khong bao gio lam viec qua video/chat, khong gui file APK ngoai cua hang ung dung va tuyet doi khong yeu cau chuyen tien chung minh trong sach.',
    '[
        "Nếu có giấy triệu tập chính thức, vui lòng gửi văn bản về công an phường nơi em cư trú để em đến làm việc trực tiếp cùng gia đình.",
        "Em chỉ cập nhật VNeID trực tiếp tại công an xã/phường hoặc ứng dụng chính thức, không cài file từ link lạ."
    ]'::jsonb
),
(
    'VN-FAKE-TASK-CTV',
    'Lua dao viec nhe luong cao / cong tac vien lam nhiem vu dat don ao',
    '{
        "scam_category": "FAKE_RECRUITMENT_JOB",
        "severity": "CRITICAL",
        "trigger_patterns": ["lam nhiem vu nhan hoa hong", "nap tien lam nhiem vu", "don hang loi can nap", "nap them de mo khoa rut tien", "like video nhan tien"],
        "context_patterns": ["hoa hong 20%", "nhom telegram", "rut goc lan lai"]
    }'::jsonb,
    'Bay cong tac vien tra thuong nho ban dau roi yeu cau nap so tien lon hon va lay co loi thao tac de khoa rut tien.',
    '[
        "Công việc hợp pháp không bao giờ yêu cầu người lao động nạp tiền túi để làm nhiệm vụ hoặc mở khóa rút lương, mình xin từ chối nhé."
    ]'::jsonb
),
(
    'VN-CRYPTO-FOREX-VIP',
    'Lua dao dau tu san tai chinh / Crypto / nhom VIP doc lenh lai cao bat thuong',
    '{
        "scam_category": "ABNORMAL_INVESTMENT",
        "severity": "CRITICAL",
        "trigger_patterns": ["chuyen gia doc lenh", "cam ket loi nhuan", "dong thue thu nhap de rut tien", "phi giai ngan rut von", "keo 1-1 bao thang"],
        "context_patterns": ["nhom vip", "khong bao gio lo", "rut thu lan dau"]
    }'::jsonb,
    'San dau tu lua dao dung nhom VIP doc lenh bao thang, cho rut nho ban dau roi khoa rut va ep dong thue/phi giai ngan.',
    '[
        "Không có kênh đầu tư hợp pháp nào cam kết lợi nhuận siêu cao hay bắt nạp thêm tiền bên ngoài để đóng thuế rút tiền."
    ]'::jsonb
),
(
    'VN-SHIPPER-MEMBER-TRAP',
    'Gia danh Shipper giao hang hoac lua bam link huy goi hoi vien tru phi hang thang',
    '{
        "scam_category": "IMPERSONATION",
        "severity": "HIGH",
        "trigger_patterns": ["huy goi hoi vien giao hang", "tru phi hoi vien hang thang", "gui nham so tai khoan hoi vien", "bam link huy dang ky shipper"],
        "context_patterns": ["shipper", "giao hang", "tu dong gia han"]
    }'::jsonb,
    'Ke gian gia danh shipper doa bi tru phi hoi vien hang thang de du bam link gia mao hoac chia se man hinh chiem quyen tai khoan.',
    '[
        "Mình sẽ tự kiểm tra đơn hàng trực tiếp trên ứng dụng mua sắm chính thức, không bấm đường link lạ hay cài app hủy hội viên."
    ]'::jsonb
),
(
    'VN-FAMILY-EMERGENCY-MULE',
    'Mao danh nguoi than / ban be muon tien gap hoac bao tai nan benh vien',
    '{
        "scam_category": "IMPERSONATION",
        "severity": "CRITICAL",
        "trigger_patterns": ["con chi bi tai nan", "chuyen gap vien phi", "tai khoan cu bi khoa", "may dang hu mic khong goi duoc"],
        "context_patterns": ["chuyen gap", "dung goi dien", "phau thuat gap"]
    }'::jsonb,
    'Tai khoan nguoi than/ban be co the bi chiem doat hoac gia mao de ep chuyen tien gap vao tai khoan la trong khi ne goi xac minh truc tiep.',
    '[
        "Cho mình gọi điện thoại thường hoặc gọi video trực tiếp 10 giây để xác nhận đúng người trước khi chuyển tiền nhé."
    ]'::jsonb
),
(
    'VN-ROMANCE-CUSTOMS-GIFT',
    'Lua dao tinh cam / qua tang ket hai quan doi phi thong quan hoac ru dau tu chung',
    '{
        "scam_category": "ROMANCE_SCAM",
        "severity": "HIGH",
        "trigger_patterns": ["gui qua bi ket hai quan", "dong phi thong quan nhan qua", "phi hai quan nhan kien hang", "dau tu cung anh cho tuong lai"],
        "context_patterns": ["anh yeu em", "giu bi mat", "chuyen khoan phi"]
    }'::jsonb,
    'Bay tinh cam dung chuyen qua ket hai quan doi phi thong quan vao tai khoan ca nhan hoac du dau tu chung tren san gia.',
    '[
        "Hải quan không bao giờ yêu cầu chuyển khoản phí thông quan vào tài khoản cá nhân; mình xin từ chối giao dịch này nhé."
    ]'::jsonb
),
(
    'VN-STUDENT-RENTAL-DEPOSIT',
    'Lua dao sinh vien dat coc giu phong tro / ve xe gia re truoc khi xem truc tiep',
    '{
        "scam_category": "TRANSACTION_SCAM",
        "severity": "HIGH",
        "trigger_patterns": ["chuyen coc giu phong truoc", "coc truoc moi cho xem phong", "chu nha di cong tac khong xem duoc", "khong coc la cho nguoi khac thue"],
        "context_patterns": ["phong dep gia re", "nhieu nguoi hoi lam", "chuyen khoan ngay"]
    }'::jsonb,
    'Ke gian dang phong dep gia re bat thuong va tao ap luc chuyen coc giu cho truoc khi xem phong truc tiep roi chan lien lac.',
    '[
        "Mình chỉ đặt cọc sau khi đến xem phòng trực tiếp, gặp đúng chủ nhà và ký biên nhận rõ ràng nhé."
    ]'::jsonb
),
(
    'VN-BANK-SIM-EVN-PHISH',
    'Mao danh ngan hang / nha mang / dien luc doa khoa SIM, khoa tai khoan, cat dien sau 2 gio',
    '{
        "scam_category": "ACCOUNT_TAKEOVER",
        "severity": "CRITICAL",
        "trigger_patterns": ["khoa sim sau 2 gio", "cat dien trong 2 gio", "bam link cap nhat sinh trac hoc", "nhap ma otp xac thuc chong khoa"],
        "context_patterns": ["het han hom nay", "bi khoa vinh vien", "chia se man hinh"]
    }'::jsonb,
    'Ngan hang, nha mang va dien luc khong bao gio gui link la yeu cau nhap OTP hay doa cat dien/khoa SIM trong 2 gio qua tin nhan.',
    '[
        "Mình sẽ tự mở ứng dụng chính thức của ngân hàng/điện lực hoặc gọi số tổng đài in trên thẻ/hóa đơn để kiểm tra."
    ]'::jsonb
),
(
    'VN-RECOVERY-SCAM',
    'Lua dao lay lai tien bi lua gia danh luat su hoac co quan an ninh mang',
    '{
        "scam_category": "IMPERSONATION",
        "severity": "CRITICAL",
        "trigger_patterns": ["ho tro lay lai tien bi lua", "thu hoi tien treo tren mang", "nap phi ho so de thu hoi tien", "phi kich hoat he thong lay lai tien"],
        "context_patterns": ["cam ket lay lai 100%", "dong phi truoc", "giai ngan trong ngay"]
    }'::jsonb,
    'Bay lua chong lua nham vao nan nhan mat tien, hua thu hoi 100% nhung doi dong phi kich hoat/phi ho so truoc.',
    '[
        "Cơ quan chức năng không bao giờ thu phí kích hoạt hệ thống online để thu hồi tiền bị lừa; mình sẽ trình báo trực tiếp tại công an địa phương."
    ]'::jsonb
),
(
    'VN-VOTE-CONTEST-HIJACK',
    'Lua dao binh chon cuoc thi mau nhi / tai nang online de chiem tai khoan mang xa hoi',
    '{
        "scam_category": "ACCOUNT_TAKEOVER",
        "severity": "CRITICAL",
        "trigger_patterns": ["binh chon cho be", "bam link vote cho con", "cuoc thi mau nhi", "nhap ma xac thuc de binh chon", "dang nhap facebook de vote"],
        "context_patterns": ["sap het gio binh chon", "thieu vai phieu nua", "nho ban vote giup"]
    }'::jsonb,
    'Link binh chon gia mao yeu cau dang nhap Facebook/Zalo va nhap ma OTP de chiem tai khoan di vay tien nguoi quen.',
    '[
        "Sao bình chọn cuộc thi lại yêu cầu đăng nhập mật khẩu và nhập mã OTP? Mình không đăng nhập vào trang lạ đâu nhé."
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
