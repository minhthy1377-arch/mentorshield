// MentorShield PWA Service Worker (handles Android Share Target + offline shell)
const SHARE_CACHE = "mentorshield-share-v1";

self.addEventListener("install", (event) => {
  self.skipWaiting();
});

self.addEventListener("activate", (event) => {
  event.waitUntil(self.clients.claim());
});

self.addEventListener("fetch", (event) => {
  const url = new URL(event.request.url);

  // Intercept Android Web Share Target POST /analyze?source=share_target
  if (
    event.request.method === "POST" &&
    url.pathname === "/analyze" &&
    url.searchParams.get("source") === "share_target"
  ) {
    event.respondWith(
      (async () => {
        try {
          const formData = await event.request.formData();
          const text = [
            formData.get("title"),
            formData.get("text"),
            formData.get("url"),
          ]
            .filter(Boolean)
            .join("\n");

          const files = formData.getAll("images");
          const cache = await caches.open(SHARE_CACHE);

          if (text) {
            await cache.put(
              "/__shared_text__",
              new Response(text, { headers: { "Content-Type": "text/plain; charset=utf-8" } })
            );
          }

          if (files.length > 0 && files[0] instanceof File) {
            const firstFile = files[0];
            await cache.put(
              "/__shared_image__",
              new Response(firstFile, {
                headers: {
                  "Content-Type": firstFile.type || "image/png",
                  "X-Filename": encodeURIComponent(firstFile.name || "screenshot.png"),
                },
              })
            );
          }
        } catch (err) {
          console.warn("Share target parse skipped:", err);
        }
        return Response.redirect("/analyze?source=share_target&shared=1", 303);
      })()
    );
  }
});
