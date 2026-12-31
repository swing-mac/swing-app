// Swing on the phone: the part that shows a notification when the Mac asks for approval.
// It keeps nothing and caches nothing; the notification says only that Swing is asking.
self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", event => event.waitUntil(self.clients.claim()));
self.addEventListener("push", event => {
  let said = { title: "Swing", body: "Swing is asking for your approval" };
  try { const given = event.data.json(); if (typeof given.title === "string" && typeof given.body === "string") said = given; } catch (e) {}
  event.waitUntil(self.registration.showNotification(said.title.slice(0, 60), { body: said.body.slice(0, 160), icon: "icon-180.png", badge: "icon-180.png", tag: "swing-ask" }));
});
self.addEventListener("notificationclick", event => {
  event.notification.close();
  event.waitUntil(self.clients.matchAll({ type: "window", includeUncontrolled: true }).then(all => all.length ? all[0].focus() : self.clients.openWindow("./")));
});
