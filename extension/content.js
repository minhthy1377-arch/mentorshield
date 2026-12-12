// MentorShield MV3 In-Chat Local Nudge + OAuth/Executable Browser Guard
(function () {
  const APP_BASE = "http://localhost:5173";
  const PHASE4_REGEX =
    /(đứng tên tài khoản|gắn thẻ|chạy ads|nhận quỹ hộ|cài plugin nội bộ|plugin nội bộ|tắt windows defender|giữ kín|đừng kể với lớp)/i;
  const RISKY_SCOPE_REGEX = /(mail\.google\.com|googleapis\.com\/auth\/drive|mail\.readwrite|files\.readwrite\.all)/i;
  const RISKY_FILE_LINK_REGEX = /\.(exe|apk|scr|bat|ps1|lnk)(\?|$)/i;

  let currentAlertKey = "";

  function renderNudgeBanner({ titleText, descText, targetPath, alertKey }) {
    if (currentAlertKey === alertKey) return;
    const existing = document.getElementById("mentorshield-nudge");
    if (existing) existing.remove();
    currentAlertKey = alertKey;

    const banner = document.createElement("div");
    banner.id = "mentorshield-nudge";
    banner.style.cssText =
      "position:fixed;bottom:20px;right:20px;z-index:2147483647;background:#7f1d1d;color:#fff;" +
      "border:1px solid #f43f5e;padding:14px 16px;border-radius:12px;font-family:system-ui,sans-serif;" +
      "font-size:13px;line-height:1.45;box-shadow:0 10px 30px rgba(0,0,0,0.45);max-width:340px;";

    const header = document.createElement("div");
    header.style.cssText = "display:flex;justify-content:space-between;align-items:center;gap:8px;font-weight:700;";
    header.textContent = titleText;

    const closeBtn = document.createElement("button");
    closeBtn.textContent = "×";
    closeBtn.style.cssText =
      "background:transparent;border:none;color:#fecdd3;font-size:18px;cursor:pointer;line-height:1;";
    closeBtn.onclick = () => banner.remove();
    header.appendChild(closeBtn);

    const desc = document.createElement("div");
    desc.style.cssText = "margin-top:6px;color:#ffe4e6;font-size:12px;";
    desc.textContent = descText;

    const actionBtn = document.createElement("button");
    actionBtn.textContent = "Soi ngay trên MentorShield";
    actionBtn.style.cssText =
      "margin-top:10px;padding:7px 12px;border:none;border-radius:8px;" +
      "background:#fde047;color:#0f172a;font-weight:700;font-size:12px;cursor:pointer;";
    actionBtn.onclick = () => window.open(`${APP_BASE}${targetPath}`, "_blank", "noopener,noreferrer");

    banner.append(header, desc, actionBtn);
    document.body.appendChild(banner);
  }

  // 1. Instant OAuth Over-Privileged Scope Guard
  function checkOAuthPage() {
    const host = window.location.hostname;
    if (host !== "accounts.google.com" && host !== "login.microsoftonline.com") return false;
    const params = new URLSearchParams(window.location.search);
    const scope = params.get("scope") || "";
    if (RISKY_SCOPE_REGEX.test(scope)) {
      renderNudgeBanner({
        titleText: "MentorShield: OAuth xin quyền nguy hiểm!",
        descText: `Trang này xin quyền truy cập nhạy cảm (${scope.slice(0, 60)}). Cẩn thận bẫy chiếm tài khoản .edu.vn.`,
        targetPath: `/analyze?tab=artifact&url=${encodeURIComponent(window.location.href)}`,
        alertKey: "oauth:" + window.location.href,
      });
      return true;
    }
    return false;
  }

  // 2. In-Chat Local Nudge (silent during Phases 1-2)
  function scanChatDom() {
    if (checkOAuthPage()) return;
    const text = document.body ? document.body.innerText : "";
    const match = text.match(PHASE4_REGEX);
    if (match) {
      const idx = Math.max(0, (match.index || 0) - 60);
      const snippet = text.slice(idx, idx + 220).replace(/\s+/g, " ").trim();
      renderNudgeBanner({
        titleText: "Phát hiện Điểm gãy Pha 4 — Soi ngay?",
        descText: `Tín hiệu gài bẫy: "${match[0]}". Đừng vội đứng tên thẻ/tài khoản hoặc cài tool nội bộ.`,
        targetPath: `/analyze?nudge=${encodeURIComponent(snippet)}`,
        alertKey: "chat:" + match[0].toLowerCase(),
      });
    }
  }

  // 3. Warn before downloading .exe / .apk / .ps1 from chat links
  document.addEventListener(
    "click",
    (event) => {
      const anchor = event.target instanceof Element ? event.target.closest("a[href]") : null;
      if (!anchor) return;
      const href = anchor.getAttribute("href") || "";
      if (RISKY_FILE_LINK_REGEX.test(href)) {
        renderNudgeBanner({
          titleText: "Cảnh báo file thực thi từ khung chat!",
          descText: "Bạn sắp tải file cài đặt/thực thi (.exe/.apk/.ps1). Hãy đưa vào Tab Soi Công cụ của MentorShield trước.",
          targetPath: `/analyze?tab=artifact&url=${encodeURIComponent(href)}`,
          alertKey: "dl:" + href,
        });
      }
    },
    true
  );

  scanChatDom();
  const observer = new MutationObserver(() => scanChatDom());
  if (document.body) {
    observer.observe(document.body, { childList: true, subtree: true });
  }
})();
