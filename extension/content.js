// MentorShield MV3 In-Chat Guard:
// 1. 1-Click "Quét hội thoại này" floating dock button (reads full visible chat OR Zalo multi-selected bubbles!)
// 2. Highlight-to-Scan floating pill + Right-click Context Menu
// 3. OAuth Over-Privileged Scope Guard + Executable Download Warning
//
// SECURITY INVARIANT: Pure DOM createElement + textContent ONLY (NEVER innerHTML/eval -> XSS-safe).
// PRIVACY INVARIANT: Chat text is sent to Backend ONLY when the user explicitly clicks a Scan button.

(function () {
  // Only mount primary floating UI in top frame (avoid duplicate buttons inside hidden iframes)
  const IS_TOP_FRAME = window === window.top;

  const APP_BASE = "http://localhost:5173";
  const ZALO_BAR_PILL_ID = "mentorshield-zalo-select-pill";
  const PILL_ID = "mentorshield-selection-pill";
  const CARD_ID = "mentorshield-result-card";
  const NUDGE_ID = "mentorshield-nudge";

  const PHASE4_REGEX =
    /(đứng tên tài khoản|đứng tên|gắn thẻ|chạy ads|chạy cloud|nhận quỹ hộ|chuyển khoản hộ|2 mặt cccd|quay video khuôn mặt|mã otp kích hoạt|cài plugin nội bộ|plugin nội bộ|tắt windows defender|tool crack|chuyển gấp|viện phí|bị tai nạn|stk cũ|bị khóa rồi|chuyển qua stk|\.apk\b|\.exe\b)/i;
  const PHASE3_REGEX =
    /(chỉ tin tưởng mình em|chỉ chọn mình em|giữ kín|đừng kể với lớp|đừng nói với ai|suất nội bộ|việc nội bộ)/i;
  const RISKY_SCOPE_REGEX =
    /(mail\.google\.com|googleapis\.com\/auth\/drive|mail\.readwrite|files\.readwrite\.all)/i;
  const RISKY_FILE_LINK_REGEX = /\.(exe|apk|scr|bat|ps1|lnk)(\?|$)/i;

  const NOISE_LINE_RE =
    /^(\d{1,2}:\d{2}(\s*(AM|PM))?|hôm nay|hôm qua|đã nhận|đã xem|đang đồng bộ|trích dẫn|trả lời|chuyển tiếp|sao chép|chia sẻ|thu hồi|xóa|hủy|\d+\s*đã chọn|gửi|like|thích|sent|seen|delivered)$/i;

  let currentAlertKey = "";
  let lastSelectedText = "";

  function isInsideMentorShieldUi(node) {
    let cur = node instanceof Element ? node : node?.parentElement;
    while (cur) {
      if (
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
    return style.visibility !== "hidden" && style.display !== "none";
  }

  function cleanMessageLines(rawLines) {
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
    return out.slice(-45);
  }

  function detectChatPartnerName() {
    const host = window.location.hostname.toLowerCase();
    const selectors = [];
    if (host.includes("zalo.me")) {
      selectors.push(
        "#header .header-title",
        "[data-id='lbl_ChatHeader_Title']",
        ".header-title",
        "header .truncate"
      );
    } else if (host.includes("messenger.com") || host.includes("facebook.com")) {
      selectors.push('[role="main"] h1', '[role="main"] h2', '[role="main"] a[role="link"] span');
    } else if (host.includes("telegram.org")) {
      selectors.push(".ChatInfo .fullName", ".chat-info .peer-title", ".top .user-title");
    } else if (host.includes("discord.com")) {
      selectors.push("main h1", '[class*="title_"] h1');
    }
    for (const sel of selectors) {
      const el = document.querySelector(sel);
      if (el && isVisibleElement(el)) {
        const name = (el.textContent || "").trim();
        if (name && name.length >= 2 && name.length <= 80) return name;
      }
    }
    return (document.title || "Web Chat").slice(0, 80);
  }

  /**
   * Smart full-conversation extractor across Zalo Web, Messenger, Facebook, Discord, Telegram Web & Gmail.
   * On Zalo Web, also detects multi-selected message bubbles ("4 Đã chọn") automatically!
   */
  function extractConversationFromDom() {
    const host = window.location.hostname.toLowerCase();
    const collected = [];

    const collectFromNodes = (nodeList, containerMinLeft = 0) => {
      nodeList.forEach((el) => {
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
    };

    // 1. Zalo Web (supports BOTH multi-selected blue bubbles AND full visible conversation)
    if (host.includes("zalo.me")) {
      const msgContainer =
        document.querySelector("#messageViewScroll") ||
        document.querySelector("#messageViewContainer") ||
        document.querySelector(".message-view__scroll") ||
        document.querySelector('[data-id="div_Main_MsgView"]') ||
        document.body;

      // Priority A: If user multi-selected bubbles on Zalo ("X Đã chọn")
      const selectedBubbles = msgContainer.querySelectorAll(
        ".chat-item.selected, .message-item.selected, .card.selected, [class*='selected'] .text, [class*='selected'] .card--text, [aria-selected='true']"
      );
      if (selectedBubbles.length > 0) {
        collectFromNodes(selectedBubbles, 60);
      }

      // Priority B: Full visible conversation messages inside Zalo chat pane
      if (collected.length === 0) {
        const zaloMsgNodes = msgContainer.querySelectorAll(
          ".card--text .text, .card--text, [data-component='message-text-content'], .text-is-message, .bb-msg-content-text, .card .text"
        );
        if (zaloMsgNodes.length > 0) {
          collectFromNodes(zaloMsgNodes, 60);
        } else if (msgContainer && msgContainer !== document.body) {
          collected.push(msgContainer.innerText || "");
        }
      }
    }
    // 2. Messenger & Facebook Web
    else if (host.includes("messenger.com") || host.includes("facebook.com")) {
      const roots = [
        ...document.querySelectorAll('[role="dialog"] [role="grid"], [role="main"] [role="grid"], [role="main"]'),
      ];
      for (const root of roots) {
        const nodes = root.querySelectorAll('[role="row"] [dir="auto"], [data-scope="messages_table"] [dir="auto"]');
        if (nodes.length > 0) {
          collectFromNodes(nodes, 0);
          break;
        }
      }
      if (collected.length === 0) {
        const main = document.querySelector('[role="main"]');
        if (main) collectFromNodes(main.querySelectorAll('[dir="auto"]'), 160);
      }
    }
    // 3. Discord Web
    else if (host.includes("discord.com")) {
      collectFromNodes(document.querySelectorAll('[id^="message-content-"]'), 120);
    }
    // 4. Telegram Web (K & A versions)
    else if (host.includes("telegram.org")) {
      collectFromNodes(
        document.querySelectorAll(".message .text-content, .Message .text-content, .translatable-message"),
        120
      );
    }
    // 5. Gmail
    else if (host.includes("mail.google.com")) {
      collectFromNodes(document.querySelectorAll(".a3s.aiL, .a3s"), 120);
    }

    // Universal fallback: read visible text blocks in the main/right chat area (excluding narrow left sidebar)
    if (collected.length === 0) {
      const blocks = document.querySelectorAll("div, p, span");
      blocks.forEach((el) => {
        if (el.children.length > 2) return;
        if (isInsideMentorShieldUi(el)) return;
        if (!isVisibleElement(el)) return;
        if (el.closest("input, textarea, [contenteditable='true'], nav, aside, header, button")) return;
        const rect = el.getBoundingClientRect();
        if (rect.left < 70 || rect.top < 70 || rect.bottom > window.innerHeight - 60) return;
        const txt = (el.textContent || "").trim();
        if (txt.length >= 4 && txt.length <= 1500) {
          collected.push(txt);
        }
      });
    }

    return cleanMessageLines(collected);
  }

  function localFallbackAnalyze(text) {
    const p4 = text.match(PHASE4_REGEX);
    const p3 = text.match(PHASE3_REGEX);
    const highlights = [];
    if (p3) {
      highlights.push({
        phrase: p3[0],
        phase: 3,
        reason: "Dấu hiệu cô lập khỏi bạn bè / giảng viên",
      });
    }
    if (p4) {
      highlights.push({
        phrase: p4[0],
        phase: 4,
        reason: "Dấu hiệu lừa đảo tài chính / yêu cầu rủi ro cao",
      });
    }
    if (p4) {
      return {
        verdict: "DANGER",
        current_phase: 4,
        risk_score: p3 ? 92 : 85,
        value_ratio: 0,
        engine_mode: "EXTENSION_LOCAL_FALLBACK",
        highlights,
        legal_risk_summary:
          "Cảnh báo cục bộ (Backend đang tắt): Phát hiện yêu cầu rủi ro cao (chuyển tiền gấp/mượn tiền STK lạ/đứng tên/cài file lạ). Hãy gọi xác minh trực tiếp!",
        counter_questions: [
          "Cho mình gọi video trực tiếp 10 giây để xác nhận đúng là bạn trước khi chuyển tiền nhé.",
          "Mình không chuyển khoản vào số tài khoản lạ hoặc đứng tên tài khoản khi chưa kiểm chứng trực tiếp.",
        ],
        buddy_alert_text: "[MentorShield Local] Phát hiện dấu hiệu lừa đảo nguy hiểm trong hội thoại vừa quét.",
      };
    }
    if (p3) {
      return {
        verdict: "WARNING",
        current_phase: 3,
        risk_score: 52,
        value_ratio: 0,
        engine_mode: "EXTENSION_LOCAL_FALLBACK",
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
      current_phase: 1,
      risk_score: 5,
      value_ratio: 0,
      engine_mode: "EXTENSION_LOCAL_FALLBACK",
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

  function renderThreadResultCard(data, sourceText, scannedLinesCount) {
    removeElementById(CARD_ID);
    const verdict = data.verdict || "SAFE";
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
    meta.style.cssText = "margin-top:8px;display:flex;flex-wrap:wrap;gap:6px;font-size:11px;color:#cbd5e1;";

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

    if (scannedLinesCount && scannedLinesCount > 1) {
      const cntPill = document.createElement("span");
      cntPill.style.cssText = "background:#1e293b;color:#7dd3fc;padding:2px 8px;border-radius:6px;";
      cntPill.textContent = `Đã đọc ${scannedLinesCount} dòng chat`;
      meta.appendChild(cntPill);
    }

    if (data.prompt_injection_detected) {
      const piPill = document.createElement("span");
      piPill.style.cssText = "background:#7c2d12;color:#fed7aa;padding:2px 8px;border-radius:6px;font-weight:700;";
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
          .map((t) => `${t.label || t.tactic} (${Math.round((t.confidence || 0.6) * 100)}%)`)
          .join(" • ")}`;
        behBox.appendChild(tacEl);
      }
      card.appendChild(behBox);
    }

    const highlights = Array.isArray(data.highlights) ? data.highlights : [];
    if (highlights.length > 0) {
      const hlBox = document.createElement("div");
      hlBox.style.cssText = "margin-top:10px;background:#020617;border:1px solid #1e293b;border-radius:10px;padding:8px 10px;";
      const hlTitle = document.createElement("div");
      hlTitle.style.cssText = "font-size:11px;font-weight:700;color:#fda4af;margin-bottom:4px;";
      hlTitle.textContent = "Tín hiệu rủi ro phát hiện trong hội thoại:";
      hlBox.appendChild(hlTitle);

      highlights.slice(0, 6).forEach((hl) => {
        const line = document.createElement("div");
        line.style.cssText = "font-size:11.5px;color:#fde68a;margin-top:2px;";
        line.textContent = `• "${hl.phrase}" — ${hl.reason}`;
        hlBox.appendChild(line);
      });
      card.appendChild(hlBox);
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

    if (verdict !== "SAFE") {
      const footer = document.createElement("div");
      footer.style.cssText = "margin-top:10px;display:flex;gap:8px;";
      const buddyBtn = createStyledButton(
        "🚨 Báo bạn thân ẩn danh (Telegram)",
        "flex:1;padding:7px 10px;border:none;border-radius:8px;background:#4f46e5;" +
          "color:#fff;font-weight:700;font-size:11.5px;cursor:pointer;",
        () => {
          buddyBtn.textContent = "Đang gửi (đã che PII)...";
          chrome.runtime.sendMessage(
            {
              type: "SEND_BUDDY_ALERT",
              mentorAlias: detectChatPartnerName(),
              message: data.buddy_alert_text || sourceText.slice(0, 500),
              threadId: data.thread_id || null,
            },
            (resp) => {
              if (resp && resp.ok && resp.data) {
                buddyBtn.textContent = resp.data.telegram_dispatched
                  ? "✅ Đã gửi Telegram bạn thân (đã che PII)!"
                  : "✅ Đã che PII & copy cảnh báo!";
                if (resp.data.masked_alert_text) {
                  navigator.clipboard.writeText(resp.data.masked_alert_text).catch(() => {});
                }
              } else {
                buddyBtn.textContent = "⚠️ Không gửi được (kiểm tra Backend)";
              }
            }
          );
        }
      );
      footer.appendChild(buddyBtn);
      card.appendChild(footer);
    }

    const privacyNote = document.createElement("div");
    privacyNote.style.cssText = "font-size:10.5px;color:#64748b;margin-top:8px;";
    privacyNote.textContent =
      "🔒 Đã tự ẩn thông tin cá nhân nhạy cảm • Đối phương không thấy thẻ này.";
    card.appendChild(privacyNote);
    document.body.appendChild(card);
  }

  function renderUrlResultCard(data) {
    removeElementById(CARD_ID);
    const verdict = data.verdict || "SAFE";
    const borderColor =
      verdict === "MALICIOUS" ? "#f43f5e" : verdict === "SUSPICIOUS" ? "#f59e0b" : "#10b981";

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
    title.textContent = `🛡️ Soi Link (${data.etld_plus_one || "unknown"}): ${verdict} (${data.risk_score ?? 0}/100)`;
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
      okEl.textContent = "Chưa phát hiện scope OAuth nguy hiểm, giả mạo thương hiệu hay SSRF.";
      card.appendChild(okEl);
    } else {
      findings.slice(0, 4).forEach((f) => {
        const item = document.createElement("div");
        item.style.cssText = "margin-top:6px;padding:6px 8px;background:#020617;border-radius:8px;font-size:11.5px;color:#fecdd3;";
        item.textContent = `[${f.rule_id}] ${f.detail}`;
        card.appendChild(item);
      });
    }
    document.body.appendChild(card);
  }

  function triggerScanText(text, scannedLinesCount = 1) {
    const cleaned = String(text || "").trim();
    if (!cleaned) {
      renderLoadingCard(
        "🛡️ Không tìm thấy nội dung chat",
        "Hãy mở một cuộc hội thoại (hoặc bôi đen tin nhắn) rồi bấm Quét lại."
      );
      return;
    }
    removeElementById(PILL_ID);
    const partner = detectChatPartnerName();
    renderLoadingCard(
      `🛡️ MentorShield đang soi hội thoại (${partner})...`,
      `Đã trích xuất ${scannedLinesCount} dòng chat (tự che STK/SĐT/CCCD trước khi phân tích). Đối phương hoàn toàn không biết.`
    );

    chrome.runtime.sendMessage(
      {
        type: "ANALYZE_TEXT",
        text: cleaned,
        pageUrl: window.location.href,
        mentorAlias: partner,
      },
      (resp) => {
        if (chrome.runtime.lastError || !resp || !resp.ok) {
          renderThreadResultCard(localFallbackAnalyze(cleaned), cleaned, scannedLinesCount);
          return;
        }
        renderThreadResultCard(resp.data, cleaned, scannedLinesCount);
      }
    );
  }

  function triggerScanFullConversation() {
    const lines = extractConversationFromDom();
    if (lines.length === 0) {
      renderLoadingCard(
        "🛡️ Chưa đọc được tin nhắn nào",
        "Hãy bấm vào một khung chat cụ thể rồi nhấn lại nút '🛡️ Quét hội thoại này'."
      );
      return;
    }
    triggerScanText(lines.join("\n"), lines.length);
  }

  function triggerScanUrl(url) {
    removeElementById(PILL_ID);
    renderLoadingCard("🛡️ MentorShield đang soi Link / OAuth...");
    chrome.runtime.sendMessage({ type: "ANALYZE_URL", url }, (resp) => {
      if (chrome.runtime.lastError || !resp || !resp.ok) {
        renderUrlResultCard({
          etld_plus_one: "offline",
          verdict: "SUSPICIOUS",
          risk_score: 40,
          findings: [
            {
              rule_id: "BACKEND_OFFLINE",
              detail: "Không kết nối được Backend http://127.0.0.1:8000.",
            },
          ],
        });
        return;
      }
      renderUrlResultCard(resp.data);
    });
  }

  // ------------------------------------------------------------------
  // 1. Auto-appearing Pill ONLY when Zalo Web multi-select ("X Đã chọn") is active
  //    Zero clutter on Facebook News Feed or idle chat windows!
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
    const existing = document.getElementById(ZALO_BAR_PILL_ID);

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
      triggerScanFullConversation();
    });
    document.body.appendChild(pill);
  }

  // ------------------------------------------------------------------
  // 2. Highlight-to-Scan Floating Pill (for single/partial text selection)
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
      triggerScanText(selectedText, lineCount);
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
      triggerScanText(txt, txt.split(/\r?\n/).filter((l) => l.trim()).length || 1);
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
  // 3. OAuth Scope Guard & Executable Download Warning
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
    header.style.cssText = "display:flex;justify-content:space-between;align-items:center;gap:8px;font-weight:700;";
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
          descText: "Bạn sắp tải file cài đặt/thực thi (.exe/.apk/.ps1). Hãy quét tĩnh trên MentorShield trước.",
          targetPath: `/analyze?tab=artifact&url=${encodeURIComponent(href)}`,
          alertKey: "dl:" + href,
        });
      }
    },
    true
  );

  checkOAuthPage();

  // Watch Zalo Web DOM changes (debounced) so the multi-select pill appears ONLY while bubbles are selected
  if (IS_TOP_FRAME && window.location.hostname.toLowerCase().includes("zalo.me")) {
    let zaloTimer = null;
    const scheduleSync = () => {
      if (zaloTimer) clearTimeout(zaloTimer);
      zaloTimer = setTimeout(syncZaloMultiSelectPill, 120);
    };
    scheduleSync();
    const observer = new MutationObserver(scheduleSync);
    if (document.documentElement) {
      observer.observe(document.documentElement, { childList: true, subtree: true });
    }
  }
})();
