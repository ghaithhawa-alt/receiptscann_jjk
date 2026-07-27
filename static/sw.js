/* RECEIPTscann – Service Worker
   Zweck: Die App auf dem Handy installierbar machen (Android/Samsung).

   WICHTIG: Dieser Service Worker speichert absichtlich KEINE Seiten zwischen.
   Grund: Sonst würden Kunden nach einem Update noch die alte Version sehen.
   Er reicht Anfragen einfach durch und zeigt nur bei fehlendem Internet
   eine freundliche Hinweisseite. */

const VERSION = "receiptscann-v1";

self.addEventListener("install", (event) => {
  // Neue Version sofort übernehmen
  self.skipWaiting();
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    (async () => {
      // Alte Zwischenspeicher aufräumen (falls je welche angelegt wurden)
      const namen = await caches.keys();
      await Promise.all(namen.map((n) => caches.delete(n)));
      await self.clients.claim();
    })()
  );
});

const OFFLINE_SEITE = `<!DOCTYPE html>
<html lang="de"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Keine Verbindung</title>
<style>
  body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;
       font-family:system-ui,-apple-system,'Segoe UI',sans-serif;background:#f8fafc;color:#14161d;padding:24px}
  .box{text-align:center;max-width:320px}
  .kreis{width:72px;height:72px;border-radius:50%;background:#efecfd;margin:0 auto 20px;
         display:flex;align-items:center;justify-content:center}
  h1{font-size:20px;margin:0 0 10px}
  p{font-size:15px;color:#5a6478;line-height:1.6;margin:0 0 22px}
  button{background:#4934d4;color:#fff;border:none;border-radius:10px;
         padding:13px 26px;font-size:15px;font-weight:600;cursor:pointer}
</style></head><body>
<div class="box">
  <div class="kreis">
    <svg width="34" height="34" viewBox="0 0 24 24" fill="none" stroke="#4934d4" stroke-width="2" stroke-linecap="round">
      <path d="M1 1l22 22M16.7 16.7A6 6 0 0112 19a6 6 0 01-4.7-9.7M5 12.5a9 9 0 013-4.2M12 5a9 9 0 017.6 4.2"/>
    </svg>
  </div>
  <h1>Keine Internetverbindung</h1>
  <p>RECEIPTscann braucht Internet, um Ihre Belege zu laden und zu scannen.
     Bitte prüfen Sie Ihre Verbindung.</p>
  <button onclick="location.reload()">Erneut versuchen</button>
</div></body></html>`;

self.addEventListener("fetch", (event) => {
  const req = event.request;

  // Nur normale Seitenaufrufe behandeln – alles andere direkt durchreichen
  if (req.mode !== "navigate") return;

  event.respondWith(
    fetch(req).catch(
      () =>
        new Response(OFFLINE_SEITE, {
          status: 200,
          headers: { "Content-Type": "text/html; charset=utf-8" },
        })
    )
  );
});
