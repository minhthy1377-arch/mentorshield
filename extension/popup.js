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
      window.close();
    });
  });
});

scanBtn?.addEventListener("click", () => {
  const text = (inputEl?.value || "").trim();
  if (!text || !resultEl) return;
  resultEl.style.display = "block";
  resultEl.style.borderColor = "#38bdf8";
  resultEl.textContent = "Đang phân tích 4 Pha (PII Masked)...";

  chrome.runtime.sendMessage({ type: "ANALYZE_TEXT", text, pageUrl: "popup" }, (resp) => {
    if (!resp || !resp.ok) {
      resultEl.style.borderColor = "#f59e0b";
      resultEl.textContent = "Không kết nối được Backend http://127.0.0.1:8000.";
      return;
    }
    const d = resp.data;
    resultEl.style.borderColor =
      d.verdict === "DANGER" ? "#f43f5e" : d.verdict === "WARNING" ? "#f59e0b" : "#10b981";
    const lines = [
      `Kết quả: ${d.verdict} (${d.risk_score}/100 | Pha ${d.current_phase}/4)`,
      d.value_ratio ? `Nhảy vọt: ${d.value_ratio}x` : "",
      d.legal_risk_summary || "",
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
