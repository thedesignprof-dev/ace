// The tracker's background helper. It does two things only:
//  1. When the browser's push service wakes it up (even if the tracker is closed), it collects the new alerts
//     from our own server and shows them as pop-ups. The device then plays its normal notification sound.
//  2. When a pop-up is clicked, it opens the tracker at the right place.
// No caching, no background syncing.

self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (e) => e.waitUntil(self.clients.claim()));

const ICON = "/icon-192.png", BADGE = "/badge-72.png";

async function onPush() {
  const wins = await self.clients.matchAll({ type: "window", includeUncontrolled: true });
  // Open pages refresh themselves straight away, so the tracker updates instantly if it's on screen.
  wins.forEach((c) => c.postMessage({ type: "pulse" }));
  const focused = wins.some((c) => c.focused);

  let items = [], signedOut = false;
  try {
    const sub = await self.registration.pushManager.getSubscription();
    if (sub) {
      const r = await fetch("/api/push/pending", {
        method: "POST", credentials: "include", cache: "no-store",
        headers: { "Content-Type": "application/json" }, body: JSON.stringify({ endpoint: sub.endpoint }),
      });
      if (r.ok) items = (await r.json()).items || [];
      else if (r.status === 401) signedOut = true;
    }
  } catch (err) { /* fall through to the generic message */ }

  if (focused) return;               // they're looking at the tracker, which shows it itself
  if (!items.length) {               // browsers require every push to show something
    items = [{
      title: "GCNL Project Tracker",
      body: signedOut ? "You have new activity. Open the tracker and sign in to see it." : "You have new activity in the tracker.",
      hash: "", tag: "gcnl-new", silent: false,
    }];
  }
  if (items.length > 3) {
    const first = items[0];
    items = [{ title: `${items.length} new alerts`, body: `${first.title}${first.body ? ": " + first.body : ""}`, hash: first.hash, tag: "gcnl-many", silent: items.every((i) => i.silent) }];
  }
  await Promise.all(items.map((i) => self.registration.showNotification(i.title || "GCNL Project Tracker", {
    body: i.body || "", tag: i.tag || undefined, renotify: true, silent: !!i.silent,
    icon: ICON, badge: BADGE, vibrate: [200, 100, 200], data: { hash: i.hash || "" },
  })));
}
self.addEventListener("push", (e) => e.waitUntil(onPush()));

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

// If the browser replaces the device's push address, sign up the new one automatically.
self.addEventListener("pushsubscriptionchange", (e) => e.waitUntil((async () => {
  try {
    const key = e.oldSubscription && e.oldSubscription.options && e.oldSubscription.options.applicationServerKey;
    const sub = await self.registration.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: key });
    await fetch("/api/push/subscribe", { method: "POST", credentials: "include", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ endpoint: sub.endpoint, mode: "all", sound: true }) });
  } catch (err) { /* the page re-syncs on its next visit */ }
})()));
