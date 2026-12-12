// MentorShield MV3 In-Chat Guard:
// 1. 1-Click "Quét hội thoại này" floating dock button (only shown when a valid chat/email thread is open;
//    reads up to 200 currently loaded visible lines in DOM without needing text selection)
// 2. Zalo Web Multi-Select Pill ("Soi X tin đã chọn") — strictly scans ONLY tick-selected bubbles
// 3. Highlight-to-Scan floating pill + Right-click Context Menu — strictly scans ONLY highlighted text
// 4. OAuth Over-Privileged Scope Guard + Executable Download Warning
//
// SECURITY INVARIANT: Pure DOM createElement + textContent ONLY (NEVER innerHTML/eval -> XSS-safe).
// PRIVACY INVARIANT: Chat text is read & sent to Backend ONLY when the user explicitly clicks a Scan button.

(function () {
  // Only mount primary floating UI in top frame (avoid duplicate buttons inside hidden iframes)
  const IS_TOP_FRAME = window === window.top;

  const APP_BASE = "http://localhost:5173";
  const FULL_SCAN_DOCK_ID = "mentorshield-full-scan-dock";
  const ZALO_BAR_PILL_ID = "mentorshield-zalo-select-pill";
  const PILL_ID = "mentorshield-selection-pill";
  const CARD_ID = "mentorshield-result-card";
  const NUDGE_ID = "mentorshield-nudge";
  const MAX_DOM_LINES = 200;

  const PHASE4_REGEX =
    /(đứng tên tài khoản|đứng tên|gắn thẻ|chạy ads|chạy cloud|nhận quỹ hộ|chuyển khoản hộ|2 mặt cccd|quay video khuôn mặt|mã otp kích hoạt|cài plugin nội bộ|plugin nội bộ|tắt windows defender|tool crack|chuyển gấp|viện phí|bị tai nạn|stk cũ|bị khóa rồi|chuyển qua stk|\.apk\b|\.exe\b)/i;
  const PHASE3_REGEX =
    /(chỉ tin tưởng mình em|chỉ chọn mình em|giữ kín|đừng kể với lớp|đừng nói với ai|suất nội bộ|việc nội bộ)/i;
  const RISKY_SCOPE_REGEX =
    /(mail\.google\.com|googleapis\.com\/auth\/drive|mail\.readwrite|files\.readwrite\.all)/i;
  const RISKY_FILE_LINK_REGEX = /\.(exe|apk|scr|bat|ps1|lnk)(\?|$)/i;

  const NOISE_LINE_RE =
    /^(\d{1,2}:\d{2}(\s*(AM|PM))?|hôm nay|hôm qua|đã nhận|đã xem|đã gửi|đã đọc|đang đồng bộ|đang nhập\.{0,3}|trích dẫn|trả lời|trả lời tất cả|chuyển tiếp|sao chép|chia sẻ|thu hồi|xóa|hủy|\d+\s*đã chọn|gửi|like|thích|sent|seen|delivered|reply|forward|typing\.{0,3})$/i;

  const NON_CHAT_DIALOG_LABEL_RE =
    /(tạo bài viết|create post|thông báo|notifications|bình luận|comments|ảnh|photo|video|tìm kiếm|search|menu|tài khoản|account)/i;

  const SUPPORTED_CONVERSATION_HOSTS = [
    "zalo.me",
    "messenger.com",
    "facebook.com",
    "discord.com",
    "web.telegram.org",
    "mail.google.com",
  ];

  let currentAlertKey = "";
  let lastSelectedText = "";

  function isInsideMentorShieldUi(node) {
    let cur = node instanceof Element ? node : node?.parentElement;
    while (cur) {
      if (
        cur.id === FULL_SCAN_DOCK_ID ||
        cur.id === ZALO_BAR_PILL_ID ||
        cur.id === PILL_ID ||
        cur.id === CARD_ID ||
        cur.id === NUDGE_ID
      ) {
        return true;
      }
      cur = cur.parentElement;
    }
    return false;
  }

  function removeElementById(id) {
    const el = document.getElementById(id);
    if (el) el.remove();
  }

  function createStyledButton(label, cssText, onClick) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.textContent = label;
    btn.style.cssText = cssText;
    btn.addEventListener("click", onClick);
    return btn;
  }

  function isVisibleElement(el) {
    if (!el || !(el instanceof Element)) return false;
    const rect = el.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) return false;
    const style = window.getComputedStyle(el);
    return style.visibility !== "hidden" && style.display !== "none" && style.opacity !== "0";
  }

  function hasVisibleElement(root, selector, minWidth = 1, minHeight = 1) {
    if (!root) return false;
    const nodes = root.querySelectorAll(selector);
    for (const el of nodes) {
      if (isInsideMentorShieldUi(el)) continue;
      if (!isVisibleElement(el)) continue;
      const rect = el.getBoundingClientRect();
      if (rect.width >= minWidth && rect.height >= minHeight) {
        return true;
      }
    }
    return false;
  }

  function cleanMessageLines(rawLines, maxLines = MAX_DOM_LINES) {
    const out = [];
    for (const raw of rawLines) {
      const parts = String(raw || "")
        .split(/\r?\n/)
        .map((s) => s.replace(/\s+/g, " ").trim())
        .filter(Boolean);
      for (const line of parts) {
        if (line.length < 2) continue;
        if (NOISE_LINE_RE.test(line)) continue;
        // Skip duplicate consecutive line
        if (out.length > 0 && out[out.length - 1] === line) continue;
        out.push(line);
      }
    }
    return out.slice(-maxLines);
  }

  // ------------------------------------------------------------------
  // Active Conversation Pane Detection (Read-Only Structural Check)
  // NEVER extracts or transmits message text; used to keep the floating
  // dock hidden on Facebook News Feed, Gmail Inbox, login screens, etc.
  // ------------------------------------------------------------------
  function getZaloMessageContainer() {
    const selectors = [
      "#messageViewScroll",
      "#messageViewContainer",
      ".message-view__scroll",
      '[data-id="div_Main_MsgView"]',
    ];
    for (const sel of selectors) {
      const el = document.querySelector(sel);
      if (el && isVisibleElement(el)) {
        const rect = el.getBoundingClientRect();
        if (rect.width >= 200 && rect.height >= 160) {
          return el;
        }
      }
    }
    return null;
  }

  const FB_CHAT_COMPOSER_LABEL_RE = /^(tin nhắn|message|nhập tin nhắn|type a message)/i;
  const FB_NON_CHAT_COMPOSER_RE = /(bình luận|comment|bài viết|post|tìm kiếm|search|trả lời|reply)/i;

  function findActiveFacebookChatDialog() {
    const popupSelector =
      '[role="dialog"], [role="region"], [data-pagelet*="MWChat"], [aria-label^="Đoạn chat"], [aria-label^="Chat with"]';
    const activeDialog =
      document.activeElement instanceof Element
        ? document.activeElement.closest(popupSelector)
        : null;
    const allDialogs = Array.from(document.querySelectorAll(popupSelector)).reverse();
    const candidates = activeDialog
      ? [activeDialog, ...allDialogs.filter((d) => d !== activeDialog)]
      : allDialogs;

    for (const dialog of candidates) {
      if (isInsideMentorShieldUi(dialog)) continue;
      if (!isVisibleElement(dialog)) continue;
      const rect = dialog.getBoundingClientRect();
      if (rect.width < 240 || rect.height < 260) continue;

      const ariaLabel = (dialog.getAttribute("aria-label") || "").trim();
      if (ariaLabel && NON_CHAT_DIALOG_LABEL_RE.test(ariaLabel)) continue;
      if (dialog.querySelector('[role="feed"]')) continue;

      const msgContainer =
        dialog.querySelector('[data-scope="messages_table"]') ||
        dialog.querySelector('[role="grid"]') ||
        dialog.querySelector('[role="log"]');
      if (!msgContainer || !isVisibleElement(msgContainer)) continue;

      const hasComposer = hasVisibleElement(
        dialog,
        '[role="textbox"][contenteditable="true"], [contenteditable="true"][aria-label]',
        60,
        16
      );
      const hasMessagesTable = Boolean(dialog.querySelector('[data-scope="messages_table"]'));
      const hasMessageRows = hasVisibleElement(
        msgContainer,
        '[role="row"] [dir="auto"], [data-scope="messages_table"] [dir="auto"]',
        10,
        10
      );

      if (hasComposer || (hasMessagesTable && hasMessageRows)) {
        return {
          platform: "messenger",
          root: msgContainer,
          partnerRoot: dialog,
          isPopupDialog: true,
        };
      }
    }

    // Strategy B: Facebook Comet mini-chat popup anchored by its "Tin nhắn" / "Message" composer
    // Strictly excludes post comment inputs ("Viết bình luận công khai...") and News Feed.
    const composers = Array.from(
      document.querySelectorAll('[contenteditable="true"][aria-label], [role="textbox"][contenteditable="true"]')
    ).reverse();
    for (const composer of composers) {
      if (isInsideMentorShieldUi(composer) || !isVisibleElement(composer)) continue;
      const cLabel = (composer.getAttribute("aria-label") || composer.getAttribute("aria-placeholder") || "").trim();
      if (!cLabel || FB_NON_CHAT_COMPOSER_RE.test(cLabel)) continue;
      if (!FB_CHAT_COMPOSER_LABEL_RE.test(cLabel) && cLabel !== "Aa") continue;

      let cur = composer.parentElement;
      for (let depth = 0; depth < 12 && cur && cur !== document.body; depth += 1) {
        const r = cur.getBoundingClientRect();
        if (
          r.width >= 260 &&
          r.width <= 580 &&
          r.height >= 260 &&
          r.height <= 760 &&
          !cur.querySelector('[role="feed"]')
        ) {
          const msgRoot =
            cur.querySelector('[data-scope="messages_table"]') ||
            cur.querySelector('[role="grid"]') ||
            cur.querySelector('[role="log"]') ||
            cur;
          if (hasVisibleElement(msgRoot, '[role="row"] [dir="auto"], [dir="auto"]', 10, 10)) {
            return {
              platform: "messenger",
              root: msgRoot,
              partnerRoot: cur,
              isPopupDialog: true,
            };
          }
        }
        cur = cur.parentElement;
      }
    }
    return null;
  }

  function getActiveConversationContext() {
    const host = window.location.hostname.toLowerCase();
    const pathname = window.location.pathname.toLowerCase();

    // 1. Zalo Web: active message scroll pane + composer/header/messages
    if (host.includes("zalo.me")) {
      const container = getZaloMessageContainer();
      if (!container) return null;
      const hasChatUi =
        hasVisibleElement(
          document,
          '#richInput, #input_line_0, [data-id="txt_ChatInput"], #chatInput [contenteditable="true"], .chat-input [contenteditable="true"]',
          60,
          16
        ) ||
        hasVisibleElement(
          document,
          '#header .header-title, [data-id="lbl_ChatHeader_Title"], .header-title',
          20,
          12
        ) ||
        hasVisibleElement(
          container,
          '.card--text, [data-component="message-text-content"], .text-is-message, .bb-msg-content-text, .chat-item, .message-item',
          20,
          12
        );
      return hasChatUi ? { platform: "zalo", root: container, partnerRoot: document } : null;
    }

    // 2. Messenger & Facebook Web:
    //    - On Facebook News Feed / Profile / Groups / Watch / Marketplace: ONLY valid if an actual chat popup dialog is open!
    //    - On /messages (Facebook) or messenger.com: valid if full-page thread pane is open in [role="main"]!
    if (host.includes("messenger.com") || host.includes("facebook.com")) {
      const popupCtx = findActiveFacebookChatDialog();
      if (popupCtx) return popupCtx;

      const isFullPageChatRoute =
        host.includes("messenger.com") || pathname.startsWith("/messages");
      if (!isFullPageChatRoute) {
        // Strictly hidden on Facebook News Feed and non-messaging routes
        return null;
      }

      const main = document.querySelector('[role="main"]');
      if (!main || !isVisibleElement(main)) return null;
      if (main.querySelector('[role="feed"]')) return null;

      const msgContainer =
        main.querySelector('[data-scope="messages_table"]') ||
        main.querySelector('[role="grid"]') ||
        main.querySelector('[role="log"]');
      if (!msgContainer || !isVisibleElement(msgContainer)) return null;

      const hasComposer = hasVisibleElement(
        main,
        '[role="textbox"][contenteditable="true"]',
        60,
        16
      );
      const hasMessageRows = hasVisibleElement(
        msgContainer,
        '[role="row"] [dir="auto"], [data-scope="messages_table"] [dir="auto"]',
        10,
        10
      );
      if (hasComposer || hasMessageRows) {
        return { platform: "messenger", root: msgContainer, partnerRoot: main };
      }
      return null;
    }

    // 3. Discord Web: active DM or server channel (/channels/@me/<id> or /channels/<guild>/<channel>)
    if (host.includes("discord.com")) {
      if (!/^\/channels\/(@me|\d+)\/\d+/.test(pathname)) return null;
      const msgList =
        document.querySelector('[data-list-id="chat-messages"]') ||
        document.querySelector('main [role="log"]') ||
        document.querySelector('ol[class*="scrollerInner"]');
      if (msgList && isVisibleElement(msgList)) {
        return { platform: "discord", root: msgList, partnerRoot: document };
      }
      return null;
    }

    // 4. Telegram Web (Web A & Web K): active opened chat pane
    if (host.includes("web.telegram.org")) {
      const container =
        document.querySelector(".MessageList") ||
        document.querySelector("#MiddleColumn .messages-container") ||
        document.querySelector(".bubbles-inner") ||
        document.querySelector("#column-center .chat.active");
      if (!container || !isVisibleElement(container)) return null;
      const rect = container.getBoundingClientRect();
      if (rect.width < 200 || rect.height < 160) return null;
      const hasChatUi =
        hasVisibleElement(
          container,
          ".message .text-content, .Message .text-content, .translatable-message, .message-content",
          10,
          10
        ) ||
        hasVisibleElement(
          document,
          '.input-message-input, #editable-message-text, [contenteditable="true"]',
          60,
          16
        );
      return hasChatUi ? { platform: "telegram", root: container, partnerRoot: document } : null;
    }

    // 5. Gmail: ONLY when an email thread is actually opened (strictly hidden on Inbox/Sent/Drafts list!)
    if (host.includes("mail.google.com")) {
      const main = document.querySelector('[role="main"]') || document.body;
      const openBodies = main.querySelectorAll(".a3s.aiL, .a3s");
      for (const bodyEl of openBodies) {
        if (isInsideMentorShieldUi(bodyEl)) continue;
        if (!isVisibleElement(bodyEl)) continue;
        const rect = bodyEl.getBoundingClientRect();
        const txt = (bodyEl.textContent || "").trim();
        if (rect.width >= 150 && rect.height >= 16 && txt.length >= 2) {
          return { platform: "gmail", root: main, partnerRoot: main };
        }
      }
      return null;
    }

    return null;
  }

  function hasActiveConversationPane() {
    return getActiveConversationContext() !== null;
  }

  function detectChatPartnerName(ctx = null) {
    const host = window.location.hostname.toLowerCase();
    const scope = ctx?.partnerRoot || document;
    const selectors = [];

    if (host.includes("zalo.me")) {
      selectors.push(
        "#header .header-title",
        "[data-id='lbl_ChatHeader_Title']",
        ".header-title",
        "header .truncate"
      );
    } else if (host.includes("messenger.com") || host.includes("facebook.com")) {
      if (ctx?.isPopupDialog) {
        selectors.push("h2", "h3", 'a[role="link"] span');
      } else {
        selectors.push('[role="main"] h1', '[role="main"] h2', '[role="main"] a[role="link"] span');
      }
    } else if (host.includes("telegram.org")) {
      selectors.push(".ChatInfo .fullName", ".chat-info .peer-title", ".top .user-title");
    } else if (host.includes("discord.com")) {
      selectors.push("main h1", '[class*="title_"] h1');
    } else if (host.includes("mail.google.com")) {
      selectors.push("h2.hP", "span.gD");
    }

    for (const sel of selectors) {
      const el = scope.querySelector(sel);
      if (el && isVisibleElement(el)) {
        const name = (el.textContent || "").trim();
        if (name && name.length >= 2 && name.length <= 80) return name;
      }
    }
    return (document.title || "Web Chat").slice(0, 80);
  }

  function collectTextFromNodes(nodeList, collected, containerMinLeft = 0) {
    const seen = new Set();
    nodeList.forEach((el) => {
      if (!el || seen.has(el)) return;
      seen.add(el);
      if (isInsideMentorShieldUi(el)) return;
      if (!isVisibleElement(el)) return;
      if (el.closest("input, textarea, [contenteditable='true'], nav, aside")) return;
      const rect = el.getBoundingClientRect();
      if (rect.left < containerMinLeft) return;
      const txt = (el.innerText || el.textContent || "").trim();
      if (txt && txt.length >= 2) {
        collected.push(txt);
      }
    });
  }

  /**
   * Mode 2 Extractor (Zalo Multi-Select ONLY):
   * Reads ONLY tick-selected message bubbles. NEVER falls back to scanning the full conversation.
   */
  function extractSelectedMessagesFromDom() {
    const host = window.location.hostname.toLowerCase();
    if (!host.includes("zalo.me")) return [];

    const msgContainer = getZaloMessageContainer();
    if (!msgContainer) return [];

    const collected = [];
    const matchedNodes = new Set();

    // Strategy 1: Explicitly marked selected bubble/item elements inside Zalo message view
    const directSelected = msgContainer.querySelectorAll(
      ".chat-item.selected, .message-item.selected, .card.selected, .msg-selected, " +
        "[class*='msg-item'][class*='selected'], [class*='message-item'][class*='selected'], " +
        "[class*='chat-item'][class*='selected'], [class*='selected'] .card--text, " +
        "[class*='selected'] .text-is-message, [aria-selected='true']"
    );
    directSelected.forEach((el) => {
      if (el !== msgContainer) matchedNodes.add(el);
    });

    // Strategy 2: Checked selection checkboxes inside Zalo message rows -> map to single row text
    if (matchedNodes.size === 0) {
      const checkedControls = msgContainer.querySelectorAll(
        'input[type="checkbox"]:checked, [aria-checked="true"], [data-checked="true"], ' +
          '[class*="checkbox"][class*="checked"], [class*="check-box"][class*="active"]'
      );
      checkedControls.forEach((ctrl) => {
        const row = ctrl.closest(
          '.chat-item, .message-item, [class*="msg-item"], [class*="message-item"], [data-id^="div_msg"], [data-id*="msg"]'
        );
        if (!row || row === msgContainer) return;
        const textNode =
          row.querySelector(
            ".card--text .text, .card--text, [data-component='message-text-content'], .text-is-message, .bb-msg-content-text, .card .text"
          ) || row;
        matchedNodes.add(textNode);
      });
    }

    if (matchedNodes.size === 0) {
      return [];
    }

    collectTextFromNodes(Array.from(matchedNodes), collected, 60);
    return cleanMessageLines(collected, MAX_DOM_LINES);
  }

  /**
   * Mode 3 Extractor (Full Visible Conversation ONLY):
   * Reads up to 200 currently loaded visible lines inside the active conversation pane.
   * NEVER scrapes Facebook News Feed, Gmail Inbox, or non-chat pages.
   */
  function extractVisibleConversationFromDom(activeCtx = null) {
    const ctx = activeCtx || getActiveConversationContext();
    if (!ctx || !ctx.root) return [];

    const collected = [];

    if (ctx.platform === "zalo") {
      const zaloMsgNodes = ctx.root.querySelectorAll(
        ".card--text .text, .card--text, [data-component='message-text-content'], .text-is-message, .bb-msg-content-text, .card .text"
      );
      if (zaloMsgNodes.length > 0) {
        collectTextFromNodes(zaloMsgNodes, collected, 60);
      } else if (ctx.root !== document.body) {
        const raw = (ctx.root.innerText || ctx.root.textContent || "").trim();
        if (raw) collected.push(raw);
      }
    } else if (ctx.platform === "messenger") {
      const nodes = ctx.root.querySelectorAll(
        '[data-scope="messages_table"] [dir="auto"], [role="row"] [dir="auto"], [role="gridcell"] [dir="auto"]'
      );
      if (nodes.length > 0) {
        collectTextFromNodes(nodes, collected, 0);
      } else {
        collectTextFromNodes(ctx.root.querySelectorAll('[dir="auto"]'), collected, 0);
      }
    } else if (ctx.platform === "discord") {
      collectTextFromNodes(ctx.root.querySelectorAll('[id^="message-content-"]'), collected, 120);
    } else if (ctx.platform === "telegram") {
      collectTextFromNodes(
        ctx.root.querySelectorAll(
          ".message .text-content, .Message .text-content, .translatable-message, .message-content"
        ),
        collected,
        120
      );
    } else if (ctx.platform === "gmail") {
      collectTextFromNodes(ctx.root.querySelectorAll(".a3s.aiL, .a3s"), collected, 120);
    }

    return cleanMessageLines(collected, MAX_DOM_LINES);
  }

  function localFallbackAnalyze(text) {
    const p4 = text.match(PHASE4_REGEX);
    const p3 = text.match(PHASE3_REGEX);
    const highlights = [];
    if (p3) {
      highlights.push({
        phrase: p3[0],
        reason: "Dấu hiệu cô lập khỏi bạn bè / giảng viên",
      });
    }
    if (p4) {
      highlights.push({
        phrase: p4[0],
        reason: "Dấu hiệu lừa đảo tài chính / yêu cầu rủi ro cao",
      });
    }
    if (p4) {
      return {
        verdict: "DANGER",
        risk_score: p3 ? 92 : 85,
        highlights,
        legal_risk_summary:
          "Cảnh báo cục bộ (máy chủ phân tích đang tắt): Phát hiện yêu cầu rủi ro cao (chuyển tiền gấp/mượn tiền STK lạ/đứng tên/cài file lạ). Hãy gọi xác minh trực tiếp!",
        counter_questions: [
          "Cho mình gọi video trực tiếp 10 giây để xác nhận đúng là bạn trước khi chuyển tiền nhé.",
          "Mình không chuyển khoản vào số tài khoản lạ hoặc đứng tên tài khoản khi chưa kiểm chứng trực tiếp.",
        ],
        buddy_alert_text:
          "[MentorShield] Phát hiện dấu hiệu lừa đảo nguy hiểm trong hội thoại vừa quét.",
      };
    }
    if (p3) {
      return {
        verdict: "WARNING",
        risk_score: 52,
        highlights,
        legal_risk_summary:
          "Xuất hiện dấu hiệu cô lập thông tin. Hãy hỏi thêm bạn bè hoặc giảng viên trước khi làm bước tiếp theo.",
        counter_questions: [
          "Dự án này em xin phép trao đổi thêm với bạn cùng nhóm để phối hợp tốt hơn nhé anh.",
        ],
        buddy_alert_text: "[MentorShield] Phát hiện dấu hiệu cô lập thông tin trong đoạn chat.",
      };
    }
    return {
      verdict: "SAFE",
      risk_score: 5,
      highlights: [],
      legal_risk_summary:
        "Chưa phát hiện dấu hiệu lừa đảo hay yêu cầu rủi ro tài chính/kỹ thuật bất thường.",
      counter_questions: [],
      buddy_alert_text: "",
    };
  }

  function renderLoadingCard(titleText, subtitleText) {
    removeElementById(CARD_ID);
    const card = document.createElement("div");
    card.id = CARD_ID;
    card.style.cssText =
      "position:fixed;bottom:74px;right:18px;z-index:2147483647;width:360px;max-width:92vw;" +
      "background:#0f172a;color:#f8fafc;border:1px solid #334155;border-radius:14px;" +
      "padding:14px 16px;font-family:system-ui,-apple-system,sans-serif;font-size:13px;" +
      "box-shadow:0 16px 40px rgba(0,0,0,0.55);";

    const row = document.createElement("div");
    row.style.cssText = "display:flex;justify-content:space-between;align-items:center;";
    const title = document.createElement("div");
    title.style.cssText = "font-weight:700;color:#38bdf8;";
    title.textContent = titleText;
    const closeBtn = createStyledButton(
      "×",
      "background:transparent;border:none;color:#94a3b8;font-size:18px;cursor:pointer;",
      () => card.remove()
    );
    row.append(title, closeBtn);

    const sub = document.createElement("div");
    sub.style.cssText = "margin-top:6px;color:#cbd5e1;font-size:12px;";
    sub.textContent =
      subtitleText ||
      "Đang kiểm tra dấu hiệu lừa đảo trong hội thoại... Đối phương hoàn toàn không biết.";
    card.append(row, sub);
    document.body.appendChild(card);
  }

  function formatScopePillLabel(scannedLinesCount, scanMode) {
    if (scanMode === "full_visible") {
      if (scannedLinesCount >= MAX_DOM_LINES) {
        return `Đã đọc ${MAX_DOM_LINES} dòng đang hiển thị (tối đa)`;
      }
      return `Đã đọc ${scannedLinesCount} dòng đang hiển thị`;
    }
    if (scanMode === "selected_messages") {
      return `Đã đọc ${scannedLinesCount} dòng đã chọn`;
    }
    if (scannedLinesCount > 1) {
      return `Đã đọc ${scannedLinesCount} dòng bôi đen`;
    }
    return "Đoạn bôi đen";
  }

  function renderThreadResultCard(data, sourceText, scannedLinesCount, scanOptions = {}) {
    removeElementById(CARD_ID);
    const verdict = data.verdict || "SAFE";
    const scanMode = scanOptions.mode || "selection";
    const activeCtx = scanOptions.context || null;

    const borderColor =
      verdict === "DANGER" ? "#f43f5e" : verdict === "WARNING" ? "#f59e0b" : "#10b981";
    const badgeBg =
      verdict === "DANGER" ? "#881337" : verdict === "WARNING" ? "#78350f" : "#064e3b";
    const verdictTitle =
      verdict === "DANGER"
        ? "🔴 NGUY HIỂM — PHÁT HIỆN BẪY LỪA ĐẢO"
        : verdict === "WARNING"
          ? "🟠 CẢNH BÁO — PHÁT HIỆN DẤU HIỆU ĐÁNG NGỜ"
          : "🟢 AN TOÀN — CHƯA CÓ DẤU HIỆU ĐÁNG NGỜ";

    const card = document.createElement("div");
    card.id = CARD_ID;
    card.style.cssText =
      `position:fixed;bottom:74px;right:18px;z-index:2147483647;width:390px;max-width:92vw;` +
      `max-height:74vh;overflow-y:auto;background:#0f172a;color:#f8fafc;` +
      `border:1.5px solid ${borderColor};border-radius:14px;padding:14px 16px;` +
      `font-family:system-ui,-apple-system,sans-serif;font-size:12.5px;line-height:1.45;` +
      `box-shadow:0 18px 44px rgba(0,0,0,0.62);`;

    const header = document.createElement("div");
    header.style.cssText = "display:flex;justify-content:space-between;align-items:center;gap:8px;";
    const titleEl = document.createElement("div");
    titleEl.style.cssText = `font-weight:700;font-size:12.5px;background:${badgeBg};padding:4px 9px;border-radius:8px;`;
    titleEl.textContent = verdictTitle;
    const closeBtn = createStyledButton(
      "×",
      "background:transparent;border:none;color:#94a3b8;font-size:20px;cursor:pointer;line-height:1;",
      () => card.remove()
    );
    header.append(titleEl, closeBtn);
    card.appendChild(header);

    const meta = document.createElement("div");
    meta.style.cssText =
      "margin-top:8px;display:flex;flex-wrap:wrap;gap:6px;font-size:11px;color:#cbd5e1;";

    const scorePill = document.createElement("span");
    scorePill.style.cssText = "background:#1e293b;padding:2px 8px;border-radius:6px;font-weight:700;";
    scorePill.textContent = `Mức rủi ro: ${data.risk_score ?? 0}/100`;
    meta.appendChild(scorePill);

    if (data.evidence_status && data.evidence_status !== "SUFFICIENT_EVIDENCE") {
      const evPill = document.createElement("span");
      evPill.style.cssText = "background:#78350f;color:#fde68a;padding:2px 8px;border-radius:6px;";
      evPill.textContent =
        data.evidence_status === "INSUFFICIENT_EVIDENCE" ? "Thiếu bằng chứng" : "Cần thêm ngữ cảnh";
      meta.appendChild(evPill);
    }

    if (scannedLinesCount && scannedLinesCount >= 1) {
      const cntPill = document.createElement("span");
      cntPill.style.cssText = "background:#1e293b;color:#7dd3fc;padding:2px 8px;border-radius:6px;";
      cntPill.textContent = formatScopePillLabel(scannedLinesCount, scanMode);
      meta.appendChild(cntPill);
    }

    if (data.prompt_injection_detected) {
      const piPill = document.createElement("span");
      piPill.style.cssText =
        "background:#7c2d12;color:#fed7aa;padding:2px 8px;border-radius:6px;font-weight:700;";
      piPill.textContent = "Đã chặn nội dung đánh lừa hệ thống";
      meta.appendChild(piPill);
    }
    card.appendChild(meta);

    const summary = document.createElement("div");
    summary.style.cssText = "margin-top:10px;color:#e2e8f0;font-size:12px;";
    summary.textContent = data.why_suspicious || data.legal_risk_summary || "";
    card.appendChild(summary);

    const categories = Array.isArray(data.scam_categories) ? data.scam_categories : [];
    const tactics = Array.isArray(data.psychological_tactics) ? data.psychological_tactics : [];
    if (categories.length > 0 || tactics.length > 0) {
      const behBox = document.createElement("div");
      behBox.style.cssText =
        "margin-top:8px;background:#020617;border:1px solid #312e81;border-radius:10px;padding:8px 10px;";
      if (categories.length > 0) {
        const catEl = document.createElement("div");
        catEl.style.cssText = "font-size:11px;color:#fda4af;";
        catEl.textContent = `⚠️ Hành vi: ${categories
          .slice(0, 3)
          .map((c) => c.label || c.category)
          .join(" • ")}`;
        behBox.appendChild(catEl);
      }
      if (tactics.length > 0) {
        const tacEl = document.createElement("div");
        tacEl.style.cssText = "font-size:11px;color:#fcd34d;margin-top:3px;";
        tacEl.textContent = `🧠 Tâm lý: ${tactics
          .slice(0, 3)
          .map((t) => t.label || t.tactic)
          .join(" • ")}`;
        behBox.appendChild(tacEl);
      }
      card.appendChild(behBox);
    }

    const questions = Array.isArray(data.counter_questions) ? data.counter_questions : [];
    if (questions.length > 0) {
      const qBox = document.createElement("div");
      qBox.style.cssText = "margin-top:10px;";
      const qHeader = document.createElement("div");
      qHeader.style.cssText = "font-size:11px;font-weight:700;color:#93c5fd;margin-bottom:5px;";
      qHeader.textContent = "Câu hỏi phản biện lịch sự (bấm để Copy gửi lại):";
      qBox.appendChild(qHeader);

      questions.slice(0, 3).forEach((qText) => {
        const qBtn = createStyledButton(
          `📋 ${qText}`,
          "display:block;width:100%;text-align:left;margin-bottom:5px;padding:7px 9px;" +
            "background:#1e293b;color:#f1f5f9;border:1px solid #334155;border-radius:8px;" +
            "font-size:11.5px;cursor:pointer;line-height:1.35;",
          async () => {
            try {
              await navigator.clipboard.writeText(qText);
              const prev = qBtn.textContent;
              qBtn.textContent = "✅ Đã copy câu phản biện!";
              setTimeout(() => {
                qBtn.textContent = prev;
              }, 1600);
            } catch {
              // ignore clipboard errors
            }
          }
        );
        qBox.appendChild(qBtn);
      });
      card.appendChild(qBox);
    }

    const privacyNote = document.createElement("div");
    privacyNote.style.cssText = "font-size:10.5px;color:#64748b;margin-top:8px;";
    privacyNote.textContent =
      scanMode === "full_visible"
        ? "🔒 Chỉ đọc các dòng đang hiển thị trên màn hình (tin cũ chưa tải không bị đọc) • Đã tự ẩn SĐT/STK/CCCD/OTP • Đối phương không thấy thẻ này."
        : "🔒 Đã tự ẩn thông tin cá nhân nhạy cảm • Đối phương không thấy thẻ này.";
    card.appendChild(privacyNote);
    document.body.appendChild(card);
  }

  function renderUrlResultCard(data) {
    removeElementById(CARD_ID);
    const verdict = data.verdict || "SAFE";
    const borderColor =
      verdict === "MALICIOUS" ? "#f43f5e" : verdict === "SUSPICIOUS" ? "#f59e0b" : "#10b981";
    const verdictLabel =
      verdict === "MALICIOUS"
        ? "NGUY HIỂM"
        : verdict === "SUSPICIOUS"
          ? "ĐÁNG NGỜ"
          : "AN TOÀN";

    const card = document.createElement("div");
    card.id = CARD_ID;
    card.style.cssText =
      `position:fixed;bottom:74px;right:18px;z-index:2147483647;width:360px;max-width:92vw;` +
      `background:#0f172a;color:#f8fafc;border:1.5px solid ${borderColor};border-radius:14px;` +
      `padding:14px 16px;font-family:system-ui,-apple-system,sans-serif;font-size:12.5px;` +
      `box-shadow:0 18px 44px rgba(0,0,0,0.6);`;

    const header = document.createElement("div");
    header.style.cssText = "display:flex;justify-content:space-between;align-items:center;";
    const title = document.createElement("div");
    title.style.cssText = "font-weight:700;";
    title.textContent = `🛡️ Soi liên kết (${data.etld_plus_one || "unknown"}): ${verdictLabel} — Mức rủi ro: ${data.risk_score ?? 0}/100`;
    const closeBtn = createStyledButton(
      "×",
      "background:transparent;border:none;color:#94a3b8;font-size:18px;cursor:pointer;",
      () => card.remove()
    );
    header.append(title, closeBtn);
    card.appendChild(header);

    const findings = Array.isArray(data.findings) ? data.findings : [];
    if (findings.length === 0) {
      const okEl = document.createElement("div");
      okEl.style.cssText = "margin-top:8px;color:#6ee7b7;font-size:12px;";
      okEl.textContent = "Chưa phát hiện yêu cầu cấp quyền nguy hiểm hay tên miền giả mạo.";
      card.appendChild(okEl);
    } else {
      findings.slice(0, 4).forEach((f) => {
        const item = document.createElement("div");
        item.style.cssText =
          "margin-top:6px;padding:6px 8px;background:#020617;border-radius:8px;font-size:11.5px;color:#fecdd3;";
        item.textContent = `• ${f.detail}`;
        card.appendChild(item);
      });
    }
    document.body.appendChild(card);
  }

  function sendRuntimeMessageSafe(payload, onDone, timeoutMs = 12000) {
    let settled = false;
    const finish = (resp, errInfo = null) => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      onDone(resp, errInfo);
    };

    const timer = setTimeout(() => {
      finish(null, { timeout: true });
    }, timeoutMs);

    try {
      if (!chrome?.runtime?.id) {
        finish(null, { invalidated: true });
        return;
      }
      chrome.runtime.sendMessage(payload, (resp) => {
        const lastErr = chrome.runtime?.lastError;
        if (lastErr) {
          const msg = String(lastErr.message || "");
          finish(null, { invalidated: /invalidated/i.test(msg), error: msg });
          return;
        }
        finish(resp || null, null);
      });
    } catch (err) {
      const msg = String(err || "");
      finish(null, { invalidated: /invalidated/i.test(msg), error: msg });
    }
  }

  // ------------------------------------------------------------------
  // 3 Independent Scan Triggers (User-Initiated ONLY)
  // ------------------------------------------------------------------
  function triggerScanText(text, scannedLinesCount = 1, scanOptions = {}) {
    const cleaned = String(text || "").trim();
    const scanMode = scanOptions.mode || "selection";
    let activeCtx = scanOptions.context || null;
    if (!activeCtx && window.location.hostname.toLowerCase().includes("facebook.com")) {
      const selNode = window.getSelection()?.anchorNode;
      const popup = findActiveFacebookChatDialog();
      if (popup && selNode && popup.partnerRoot?.contains(selNode)) {
        activeCtx = popup;
      }
    }

    if (!cleaned) {
      renderLoadingCard(
        "🛡️ Không tìm thấy nội dung chat",
        "Hãy mở một cuộc hội thoại (hoặc bôi đen tin nhắn) rồi bấm Quét lại."
      );
      return;
    }

    removeElementById(PILL_ID);
    const partner = detectChatPartnerName(activeCtx);
    const loadingDetail =
      scanMode === "full_visible"
        ? `Đã đọc ${scannedLinesCount} dòng đang hiển thị trong khung chat (tối đa ${MAX_DOM_LINES} dòng hiện có trên màn hình; tự ẩn SĐT/STK/CCCD trước khi phân tích). Đối phương hoàn toàn không biết.`
        : scanMode === "selected_messages"
          ? `Đang soi riêng ${scannedLinesCount} dòng trong các tin nhắn bạn đã tick chọn (tự ẩn SĐT/STK/CCCD trước khi phân tích). Đối phương hoàn toàn không biết.`
          : `Đang soi đoạn bạn vừa bôi đen (${scannedLinesCount} dòng; tự ẩn SĐT/STK/CCCD trước khi phân tích). Đối phương hoàn toàn không biết.`;

    renderLoadingCard(`🛡️ MentorShield đang kiểm tra (${partner})...`, loadingDetail);

    sendRuntimeMessageSafe(
      {
        type: "ANALYZE_TEXT",
        text: cleaned,
        pageUrl: window.location.href,
        mentorAlias: partner,
      },
      (resp, errInfo) => {
        if (!resp || !resp.ok) {
          const fallback = localFallbackAnalyze(cleaned);
          if (errInfo?.invalidated) {
            fallback.legal_risk_summary =
              `${fallback.legal_risk_summary} (Lưu ý: Tiện ích vừa được tải lại — nhấn F5 tải lại trang để kết nối lại máy chủ phân tích.)`;
          } else if (errInfo?.timeout) {
            fallback.legal_risk_summary =
              `${fallback.legal_risk_summary} (Máy chủ phân tích phản hồi chậm — đang hiển thị kết quả kiểm tra nhanh cục bộ.)`;
          }
          renderThreadResultCard(fallback, cleaned, scannedLinesCount, {
            ...scanOptions,
            context: activeCtx,
          });
          return;
        }
        renderThreadResultCard(resp.data, cleaned, scannedLinesCount, {
          ...scanOptions,
          context: activeCtx,
        });
      },
      18000
    );
  }

  // Mode 2 Trigger: Strictly analyzes ONLY tick-selected bubbles (NEVER falls back to full chat)
  function triggerScanSelectedMessages() {
    const lines = extractSelectedMessagesFromDom();
    if (lines.length === 0) {
      renderLoadingCard(
        "🛡️ Chưa trích xuất được tin đã tick chọn",
        "MentorShield không tự động quét cả hội thoại để tôn trọng phạm vi bạn chọn. Hãy thử bôi đen trực tiếp đoạn tin nhắn hoặc bấm 'Sao chép' rồi dán vào popup Extension."
      );
      return;
    }
    triggerScanText(lines.join("\n"), lines.length, { mode: "selected_messages" });
  }

  // Mode 3 Trigger: Scans currently loaded visible messages in active conversation pane (up to 200 lines)
  function triggerScanFullConversation() {
    const ctx = getActiveConversationContext();
    if (!ctx) {
      renderLoadingCard(
        "🛡️ Chưa phát hiện khung hội thoại đang mở",
        "Hãy mở một cuộc trò chuyện (Zalo, Messenger, khung chat Facebook, Discord, Telegram Web hoặc mở 1 email Gmail) rồi bấm '🛡️ Quét hội thoại này'."
      );
      return;
    }
    const lines = extractVisibleConversationFromDom(ctx);
    if (lines.length === 0) {
      renderLoadingCard(
        "🛡️ Chưa đọc được dòng tin nhắn nào đang hiển thị",
        "Hãy mở một cuộc hội thoại có tin nhắn văn bản đang hiển thị rồi nhấn lại nút '🛡️ Quét hội thoại này'."
      );
      return;
    }
    triggerScanText(lines.join("\n"), lines.length, {
      mode: "full_visible",
      context: ctx,
    });
  }

  function triggerScanUrl(url) {
    removeElementById(PILL_ID);
    renderLoadingCard("🛡️ MentorShield đang kiểm tra liên kết...");
    sendRuntimeMessageSafe(
      { type: "ANALYZE_URL", url },
      (resp) => {
        if (!resp || !resp.ok) {
          renderUrlResultCard({
            etld_plus_one: "offline",
            verdict: "SUSPICIOUS",
            risk_score: 40,
            findings: [
              {
                detail: "Không kết nối được máy chủ phân tích cục bộ http://127.0.0.1:8000.",
              },
            ],
          });
          return;
        }
        renderUrlResultCard(resp.data);
      },
      10000
    );
  }

  // ------------------------------------------------------------------
  // 1. Floating Dock "🛡️ Quét hội thoại này"
  //    Mounts ONLY when a valid active conversation pane is open.
  //    Zero duplicates on SPA chat switch; hidden on Facebook News Feed / Gmail Inbox.
  //    NEVER auto-sends chat text until user explicitly clicks.
  // ------------------------------------------------------------------
  function syncFullConversationDock() {
    if (!IS_TOP_FRAME) return;

    const existingNodes = document.querySelectorAll(`#${FULL_SCAN_DOCK_ID}`);
    if (existingNodes.length > 1) {
      for (let i = 1; i < existingNodes.length; i += 1) {
        existingNodes[i].remove();
      }
    }
    const existing = existingNodes[0] || null;

    if (!hasActiveConversationPane()) {
      if (existing) existing.remove();
      return;
    }

    if (existing) return;

    const dock = createStyledButton(
      "🛡️ Quét hội thoại này",
      "position:fixed;bottom:20px;right:20px;z-index:2147483647;" +
        "background:#0f172a;color:#fff;border:1.5px solid #38bdf8;border-radius:999px;" +
        "padding:10px 16px;font-family:system-ui,-apple-system,sans-serif;font-size:12.5px;font-weight:700;" +
        "cursor:pointer;box-shadow:0 10px 28px rgba(15,23,42,0.55);",
      (event) => {
        event.preventDefault();
        event.stopPropagation();
        triggerScanFullConversation();
      }
    );
    dock.id = FULL_SCAN_DOCK_ID;
    dock.title = `Quét tối đa ${MAX_DOM_LINES} dòng đang hiển thị trong hội thoại này (không cần bôi đen)`;
    dock.addEventListener("mousedown", (e) => {
      e.preventDefault();
      e.stopPropagation();
    });
    document.body.appendChild(dock);
  }

  // ------------------------------------------------------------------
  // 2. Auto-appearing Pill ONLY when Zalo Web multi-select ("X Đã chọn") is active
  //    Clicking it calls triggerScanSelectedMessages() (strictly selected bubbles only!)
  // ------------------------------------------------------------------
  function detectZaloMultiSelectCount() {
    const host = window.location.hostname.toLowerCase();
    if (!host.includes("zalo.me")) return 0;

    // Look for Zalo's bottom multi-select bar ("4 Đã chọn" + "Hủy" / "Sao chép")
    const candidates = document.querySelectorAll("div, span, p, button");
    for (const el of candidates) {
      if (isInsideMentorShieldUi(el)) continue;
      if (el.children.length > 2) continue;
      const txt = (el.textContent || "").replace(/\s+/g, " ").trim();
      const match = txt.match(/^(\d+)\s*đã chọn$/i);
      if (match && isVisibleElement(el)) {
        const count = parseInt(match[1], 10);
        if (count > 0) return count;
      }
      if (/^đã chọn$/i.test(txt) && isVisibleElement(el)) {
        const parentTxt = (el.parentElement?.textContent || "").replace(/\s+/g, " ").trim();
        const pm = parentTxt.match(/(\d+)\s*đã chọn/i);
        if (pm) return parseInt(pm[1], 10);
      }
    }
    return 0;
  }

  function syncZaloMultiSelectPill() {
    if (!IS_TOP_FRAME) return;
    const count = detectZaloMultiSelectCount();
    const existingNodes = document.querySelectorAll(`#${ZALO_BAR_PILL_ID}`);
    if (existingNodes.length > 1) {
      for (let i = 1; i < existingNodes.length; i += 1) {
        existingNodes[i].remove();
      }
    }
    const existing = existingNodes[0] || null;

    if (count <= 0) {
      if (existing) existing.remove();
      return;
    }

    const label = `🛡️ Soi ${count} tin đã chọn (MentorShield)`;
    if (existing) {
      if (existing.textContent !== label) existing.textContent = label;
      return;
    }

    const pill = document.createElement("button");
    pill.id = ZALO_BAR_PILL_ID;
    pill.type = "button";
    pill.textContent = label;
    pill.style.cssText =
      "position:fixed;bottom:118px;right:20px;z-index:2147483647;" +
      "background:#e11d48;color:#fff;border:1.5px solid #fda4af;border-radius:999px;" +
      "padding:9px 15px;font-family:system-ui,-apple-system,sans-serif;font-size:12.5px;font-weight:700;" +
      "cursor:pointer;box-shadow:0 10px 28px rgba(15,23,42,0.55);";

    pill.addEventListener("mousedown", (e) => {
      e.preventDefault();
      e.stopPropagation();
    });
    pill.addEventListener("click", (e) => {
      e.preventDefault();
      e.stopPropagation();
      triggerScanSelectedMessages();
    });
    document.body.appendChild(pill);
  }

  // ------------------------------------------------------------------
  // 3. Highlight-to-Scan Floating Pill (Mode 1: single/partial text selection)
  // ------------------------------------------------------------------
  function showSelectionPill(x, y, selectedText) {
    removeElementById(PILL_ID);
    const pill = document.createElement("button");
    pill.id = PILL_ID;
    pill.type = "button";
    pill.textContent = "🛡️ Soi đoạn bôi đen";
    const clampedX = Math.min(window.innerWidth - 190, Math.max(12, x));
    const clampedY = Math.min(window.innerHeight - 64, Math.max(12, y));
    pill.style.cssText =
      `position:fixed;left:${clampedX}px;top:${clampedY}px;z-index:2147483647;` +
      "background:#e11d48;color:#fff;border:1px solid #fda4af;border-radius:999px;" +
      "padding:6px 12px;font-family:system-ui,sans-serif;font-size:12px;font-weight:700;" +
      "cursor:pointer;box-shadow:0 8px 24px rgba(0,0,0,0.45);";

    pill.addEventListener("mousedown", (e) => {
      e.preventDefault();
      e.stopPropagation();
    });
    pill.addEventListener("click", (e) => {
      e.preventDefault();
      e.stopPropagation();
      const lineCount = selectedText.split(/\r?\n/).filter((l) => l.trim()).length || 1;
      triggerScanText(selectedText, lineCount, { mode: "selection" });
    });
    document.body.appendChild(pill);
  }

  function evaluateCurrentSelection(fallbackX, fallbackY) {
    const sel = window.getSelection();
    const text = sel ? sel.toString().trim() : "";
    if (text.length >= 3) {
      lastSelectedText = text;
      let rect = null;
      try {
        if (sel && sel.rangeCount > 0) {
          const r = sel.getRangeAt(0).getBoundingClientRect();
          if (r && (r.width > 0 || r.height > 0)) rect = r;
        }
      } catch {
        rect = null;
      }
      const px = rect ? rect.left : (fallbackX ?? 24);
      const py = rect
        ? (rect.bottom + 56 < window.innerHeight ? rect.bottom + 10 : Math.max(12, rect.top - 42))
        : (fallbackY ?? 80);
      showSelectionPill(px, py, text);
    } else {
      removeElementById(PILL_ID);
    }
  }

  document.addEventListener(
    "mouseup",
    (event) => {
      if (isInsideMentorShieldUi(event.target)) return;
      setTimeout(() => evaluateCurrentSelection(event.clientX, event.clientY + 14), 30);
    },
    true
  );

  let selTimer = null;
  document.addEventListener("selectionchange", () => {
    if (selTimer) clearTimeout(selTimer);
    selTimer = setTimeout(() => {
      const activeEl = document.activeElement;
      if (isInsideMentorShieldUi(activeEl)) return;
      const sel = window.getSelection();
      if (sel && sel.anchorNode && isInsideMentorShieldUi(sel.anchorNode)) return;
      evaluateCurrentSelection(null, null);
    }, 150);
  });

  document.addEventListener(
    "mousedown",
    (event) => {
      if (!isInsideMentorShieldUi(event.target)) {
        removeElementById(PILL_ID);
      }
    },
    true
  );

  // Listen for right-click context menu & popup "Scan active conversation" triggers
  chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
    if (!msg || !msg.type) return false;
    if (msg.type === "CONTEXT_SCAN_TEXT") {
      const txt = msg.text || lastSelectedText;
      triggerScanText(txt, txt.split(/\r?\n/).filter((l) => l.trim()).length || 1, {
        mode: "selection",
      });
      sendResponse({ ok: true });
      return true;
    }
    if (msg.type === "CONTEXT_SCAN_URL" && msg.url) {
      triggerScanUrl(msg.url);
      sendResponse({ ok: true });
      return true;
    }
    if (msg.type === "SCAN_FULL_CONVERSATION") {
      if (IS_TOP_FRAME) {
        triggerScanFullConversation();
      }
      sendResponse({ ok: true });
      return true;
    }
    return false;
  });

  // ------------------------------------------------------------------
  // 4. OAuth Scope Guard & Executable Download Warning
  // ------------------------------------------------------------------
  function renderNudgeBanner({ titleText, descText, targetPath, alertKey }) {
    if (currentAlertKey === alertKey) return;
    removeElementById(NUDGE_ID);
    currentAlertKey = alertKey;

    const banner = document.createElement("div");
    banner.id = NUDGE_ID;
    banner.style.cssText =
      "position:fixed;bottom:20px;left:20px;z-index:2147483646;background:#7f1d1d;color:#fff;" +
      "border:1px solid #f43f5e;padding:12px 14px;border-radius:12px;font-family:system-ui,sans-serif;" +
      "font-size:12.5px;line-height:1.45;box-shadow:0 10px 30px rgba(0,0,0,0.45);max-width:330px;";

    const header = document.createElement("div");
    header.style.cssText =
      "display:flex;justify-content:space-between;align-items:center;gap:8px;font-weight:700;";
    header.textContent = titleText;

    const closeBtn = createStyledButton(
      "×",
      "background:transparent;border:none;color:#fecdd3;font-size:18px;cursor:pointer;line-height:1;",
      () => banner.remove()
    );
    header.appendChild(closeBtn);

    const desc = document.createElement("div");
    desc.style.cssText = "margin-top:5px;color:#ffe4e6;font-size:11.5px;";
    desc.textContent = descText;

    const actionBtn = createStyledButton(
      "Mở MentorShield Web",
      "margin-top:8px;padding:6px 10px;border:none;border-radius:8px;" +
        "background:#fde047;color:#0f172a;font-weight:700;font-size:11.5px;cursor:pointer;",
      () => window.open(`${APP_BASE}${targetPath}`, "_blank", "noopener,noreferrer")
    );

    banner.append(header, desc, actionBtn);
    document.body.appendChild(banner);
  }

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

  document.addEventListener(
    "click",
    (event) => {
      const anchor = event.target instanceof Element ? event.target.closest("a[href]") : null;
      if (!anchor) return;
      const href = anchor.getAttribute("href") || "";
      if (RISKY_FILE_LINK_REGEX.test(href)) {
        renderNudgeBanner({
          titleText: "Cảnh báo file thực thi từ khung chat!",
          descText:
            "Bạn sắp tải file cài đặt/thực thi (.exe/.apk/.ps1). Hãy quét tĩnh trên MentorShield trước.",
          targetPath: `/analyze?tab=artifact&url=${encodeURIComponent(href)}`,
          alertKey: "dl:" + href,
        });
      }
    },
    true
  );

  checkOAuthPage();

  // ------------------------------------------------------------------
  // 5. Dynamic SPA Conversation Observer (Top Frame Only)
  //    Mounts/removes the floating dock & Zalo multi-select pill cleanly
  //    when opening/closing/switching chats without duplicating or auto-scanning.
  // ------------------------------------------------------------------
  if (IS_TOP_FRAME) {
    const host = window.location.hostname.toLowerCase();
    const isSupportedHost = SUPPORTED_CONVERSATION_HOSTS.some((h) => host.includes(h));
    if (isSupportedHost) {
      let uiSyncTimer = null;
      const runUiSync = () => {
        syncFullConversationDock();
        if (host.includes("zalo.me")) {
          syncZaloMultiSelectPill();
        }
      };
      const scheduleUiSync = () => {
        if (uiSyncTimer) clearTimeout(uiSyncTimer);
        uiSyncTimer = setTimeout(runUiSync, 160);
      };

      runUiSync();

      const observer = new MutationObserver((mutations) => {
        const hasExternalMutation = mutations.some((m) => !isInsideMentorShieldUi(m.target));
        if (hasExternalMutation) {
          scheduleUiSync();
        }
      });
      if (document.documentElement) {
        observer.observe(document.documentElement, { childList: true, subtree: true });
      }
      window.addEventListener("popstate", scheduleUiSync);
      window.addEventListener("hashchange", scheduleUiSync);
      document.addEventListener(
        "click",
        (event) => {
          if (!isInsideMentorShieldUi(event.target)) {
            scheduleUiSync();
          }
        },
        true
      );
    }
  }
})();
