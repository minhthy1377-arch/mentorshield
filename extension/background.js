// Background service worker for MentorShield MV3 Extension
// Handles Context Menus & API calls to Backend (bypasses page CORS cleanly via host_permissions)

const API_BASE = "http://127.0.0.1:8000/api/v1";

chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.removeAll(() => {
    chrome.contextMenus.create({
      id: "mentorshield-scan-selection",
      title: "🛡️ MentorShield: Soi đoạn chat bôi đen",
      contexts: ["selection"],
    });
    chrome.contextMenus.create({
      id: "mentorshield-scan-link",
      title: "🛡️ MentorShield: Soi Link / OAuth / SSRF",
      contexts: ["link"],
    });
  });
  console.log("MentorShield In-Chat Guard v1.2 installed.");
});

function detectPlatform(url) {
  const u = (url || "").toLowerCase();
  if (u.includes("messenger.com") || u.includes("facebook.com")) return "messenger";
  if (u.includes("zalo.me")) return "zalo";
  if (u.includes("discord.com")) return "discord";
  if (u.includes("telegram.org")) return "telegram";
  if (u.includes("mail.google.com")) return "gmail";
  return "web_chat";
}

const MAX_EXTRACTED_LINES = 200;
const MAX_BACKEND_MESSAGES = 80; // Safely within Backend API Contract (max_length=100)

function splitLinesToMessages(rawText) {
  const lines = String(rawText || "")
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length > 0)
    .slice(-MAX_EXTRACTED_LINES);
  if (lines.length === 0) return [];
  if (lines.length <= MAX_BACKEND_MESSAGES) {
    return lines.map((text, idx) => ({
      timestamp: `Mốc ${idx + 1}`,
      sender: "mentor",
      text: text.slice(0, 4000),
      amount_vnd: 0,
    }));
  }
  const chunkSize = Math.ceil(lines.length / MAX_BACKEND_MESSAGES);
  const grouped = [];
  for (let i = 0; i < lines.length; i += chunkSize) {
    grouped.push({
      timestamp: `Mốc ${grouped.length + 1}`,
      sender: "mentor",
      text: lines.slice(i, i + chunkSize).join("\n").slice(0, 4000),
      amount_vnd: 0,
    });
  }
  return grouped;
}

async function fetchWithTimeout(url, options = {}, timeoutMs = 10000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { ...options, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

async function callAnalyzeThread(text, pageUrl, mentorAlias) {
  const messages = splitLinesToMessages(text);
  if (messages.length === 0) {
    return { ok: false, error: "Không có nội dung để phân tích." };
  }
  try {
    const resp = await fetchWithTimeout(
      `${API_BASE}/analyze/thread`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          mentor_alias: mentorAlias || "Đối phương trên Web Chat",
          platform: detectPlatform(pageUrl),
          source_device: "pc_ext",
          messages,
        }),
      },
      16000
    );
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      return { ok: false, status: resp.status, error: data.detail || `HTTP ${resp.status}` };
    }
    return { ok: true, data };
  } catch (err) {
    return { ok: false, offline: true, error: String(err) };
  }
}

async function callAnalyzeUrl(targetUrl) {
  try {
    const resp = await fetchWithTimeout(
      `${API_BASE}/analyze/url`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          url: targetUrl,
          source_device: "pc_ext",
        }),
      },
      8000
    );
    const data = await resp.json().catch(() => ({}));
    if (resp.status === 400) {
      return {
        ok: true,
        data: {
          url: targetUrl,
          etld_plus_one: "blocked",
          verdict: "MALICIOUS",
          risk_score: 95,
          category: "SSRF_BLOCKED",
          findings: [
            {
              severity: "CRITICAL",
              rule_id: "SSRF_GUARD",
              detail: data.detail || "URL nội bộ / scheme nguy hiểm bị chặn bởi SSRF Guard.",
            },
          ],
        },
      };
    }
    if (!resp.ok) {
      return { ok: false, status: resp.status, error: data.detail || `HTTP ${resp.status}` };
    }
    return { ok: true, data };
  } catch (err) {
    return { ok: false, offline: true, error: String(err) };
  }
}

async function callSendBuddyAlert(mentorAlias, message, threadId) {
  try {
    const resp = await fetch(`${API_BASE}/alerts/buddy`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        thread_id: threadId || null,
        mentor_alias: mentorAlias || "Mentor trên Web Chat",
        message,
        buddy_channel: "telegram",
      }),
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      return { ok: false, error: data.detail || `HTTP ${resp.status}` };
    }
    return { ok: true, data };
  } catch (err) {
    return { ok: false, error: String(err) };
  }
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (!msg || !msg.type) return false;

  if (msg.type === "ANALYZE_TEXT") {
    callAnalyzeThread(msg.text, sender.tab?.url || msg.pageUrl || "", msg.mentorAlias)
      .then(sendResponse)
      .catch((err) => sendResponse({ ok: false, error: String(err) }));
    return true;
  }
  if (msg.type === "ANALYZE_URL") {
    callAnalyzeUrl(msg.url)
      .then(sendResponse)
      .catch((err) => sendResponse({ ok: false, error: String(err) }));
    return true;
  }
  if (msg.type === "SEND_BUDDY_ALERT") {
    callSendBuddyAlert(msg.mentorAlias, msg.message, msg.threadId)
      .then(sendResponse)
      .catch((err) => sendResponse({ ok: false, error: String(err) }));
    return true;
  }
  return false;
});

chrome.contextMenus.onClicked.addListener((info, tab) => {
  if (!tab || !tab.id) return;
  if (info.menuItemId === "mentorshield-scan-selection" && info.selectionText) {
    chrome.tabs.sendMessage(tab.id, {
      type: "CONTEXT_SCAN_TEXT",
      text: info.selectionText,
    });
  } else if (info.menuItemId === "mentorshield-scan-link" && info.linkUrl) {
    chrome.tabs.sendMessage(tab.id, {
      type: "CONTEXT_SCAN_URL",
      url: info.linkUrl,
    });
  }
});
