// tab's service worker exists to make the app shell load instantly and to keep
// it working when you open it with no signal - the case this app is actually
// used in is standing at a restaurant table splitting a bill.
//
// Only the shell is cached. Anything under /api/ is always fetched from the
// network: a stale balance is worse than no balance, because it looks correct.
const CACHE = "tab-shell-v3";
const SHELL = ["/", "/login", "/manifest.json", "/tab.css", "/dashboard.js", "/analytics.js"];

self.addEventListener("push", (event) => {
  if (!event.data) return;
  let message;
  try { message = event.data.json(); } catch (_) { return; }
  const url = typeof message.url === "string" && /^\/(?:g\/\d+)?$/.test(message.url)
    ? message.url : "/";
  event.waitUntil(self.registration.showNotification(message.title || "tab", {
    body: message.body || "", icon: "/icons/192.png", badge: "/icons/192.png",
    data: { url }, tag: message.title === "Your tab today" ? "tab-daily" : undefined,
  }));
});

self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  const target = new URL(event.notification.data?.url || "/", self.location.origin).href;
  event.waitUntil(self.clients.matchAll({ type: "window", includeUncontrolled: true }).then(
    async (windows) => {
      for (const window of windows) {
        if (window.url === target) return window.focus();
      }
      return self.clients.openWindow(target);
    }));
});

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches.open(CACHE).then((cache) => cache.addAll(SHELL)).then(() => self.skipWaiting())
  );
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener("fetch", (event) => {
  const { request } = event;
  const url = new URL(request.url);
  if (request.method !== "GET" || url.origin !== self.location.origin) return;
  if (url.pathname.startsWith("/api/")) return;

  // Network first, falling back to the cached shell. The shell is tiny, so the
  // usual path stays fresh and the offline path still renders something.
  event.respondWith(
    fetch(request)
      .then((response) => {
        if (response.ok && response.type === "basic") {
          const copy = response.clone();
          caches.open(CACHE).then((cache) => cache.put(request, copy));
        }
        return response;
      })
      .catch(() => caches.match(request).then((hit) => hit || caches.match("/")))
  );
});
