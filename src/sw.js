// Lets the browser show pop-up notifications (also on phones) and open the right place when one is clicked.
// It does nothing else: no caching, no background syncing.
self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (e) => e.waitUntil(self.clients.claim()));
self.addEventListener("notificationclick", (e) => {
  e.notification.close();
  const hash = (e.notification.data && e.notification.data.hash) || "";
  e.waitUntil(
    self.clients.matchAll({ type: "window", includeUncontrolled: true }).then((list) => {
      for (const c of list) {
        if ("focus" in c) { c.postMessage({ type: "open", hash }); return c.focus(); }
      }
      return self.clients.openWindow("/" + hash);
    })
  );
});
