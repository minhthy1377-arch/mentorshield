const BASE_URL = "http://localhost:5173";
const DOCS_URL = "http://127.0.0.1:8000/docs";

const inputEl = document.getElementById("quick-input");
const resultEl = document.getElementById("quick-result");
const scanBtn = document.getElementById("quick-scan");
const scanActiveChatBtn = document.getElementById("scan-active-chat");

scanActiveChatBtn?.addEventListener("click", () => {
  chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
    const tabId = tabs?.[0]?.id;
    if (!tabId) return;
    chrome.tabs.sendMessage(tabId, { type: "SCAN_FULL_CONVERSATION" }, () => {
      if (chrome.runtime.lastError && resultEl) {
        resultEl.style.display = "block";
        resultEl.style.borderColor = "#f59e0b";
        resultEl.textContent =
          "Tab hiện tại chưa phải khung hội thoại được hỗ trợ (Zalo, Messenger, Facebook, Discord, Telegram Web, Gmail). Hãy mở khung chat hoặc dán tin nhắn vào ô bên dưới.";
        return;
      }
      window.close();
    });
  });
});

scanBtn?.addEventListener("click", () => {
  const text = (inputEl?.value || "").trim();
  if (!text || !resultEl) return;
  resultEl.style.display = "block";
  resultEl.style.borderColor = "#38bdf8";
  resultEl.textContent = "Đang phân tích hội thoại...";

  chrome.runtime.sendMessage({ type: "ANALYZE_TEXT", text, pageUrl: "popup" }, (resp) => {
    if (!resp || !resp.ok) {
      resultEl.style.borderColor = "#f59e0b";
      resultEl.textContent = "Không kết nối được máy chủ phân tích cục bộ.";
      return;
    }
    const d = resp.data;
    resultEl.style.borderColor =
      d.verdict === "DANGER" ? "#f43f5e" : d.verdict === "WARNING" ? "#f59e0b" : "#10b981";
    const verdictLabel =
      d.verdict === "DANGER"
        ? "🔴 NGUY HIỂM — PHÁT HIỆN BẪY LỪA ĐẢO"
        : d.verdict === "WARNING"
          ? "🟠 CẢNH BÁO — PHÁT HIỆN DẤU HIỆU ĐÁNG NGỜ"
          : "🟢 AN TOÀN — CHƯA CÓ DẤU HIỆU ĐÁNG NGỜ";
    const lines = [
      verdictLabel,
      `Mức rủi ro: ${d.risk_score ?? 0}/100`,
      d.why_suspicious || d.legal_risk_summary || "",
    ].filter(Boolean);
    resultEl.textContent = lines.join("\n");
  });
});

document.getElementById("open-docs")?.addEventListener("click", () => {
  chrome.tabs.create({ url: DOCS_URL });
});

document.getElementById("open-analyze")?.addEventListener("click", () => {
  chrome.tabs.create({ url: `${BASE_URL}/analyze` });
});
