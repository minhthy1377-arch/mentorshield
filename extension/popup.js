const BASE_URL = "http://localhost:5173";

document.getElementById("open-analyze")?.addEventListener("click", () => {
  chrome.tabs.create({ url: `${BASE_URL}/analyze` });
});

document.getElementById("open-threads")?.addEventListener("click", () => {
  chrome.tabs.create({ url: `${BASE_URL}/threads` });
});

document.getElementById("open-sandbox")?.addEventListener("click", () => {
  chrome.tabs.create({ url: `${BASE_URL}/sandbox` });
});
