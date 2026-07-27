/* ────────────────────────────────────────────────────────────────
   ui.js — Gestaltete Dialoge im RECEIPTscann-Design
   Ersetzt die grauen Browser-Boxen (alert / confirm).

   Benutzung:
     uiAlert('Text');                       -> Hinweis mit OK
     await uiConfirm('Wirklich löschen?')   -> true / false
     await uiConfirm('Text', {danger:true, confirmText:'Löschen'})
   ──────────────────────────────────────────────────────────────── */
(function () {
  var STYLE_ID = 'ui-dialog-style';

  function injectStyle() {
    if (document.getElementById(STYLE_ID)) return;
    var css = ''
      + '.uid-ov{position:fixed;inset:0;background:rgba(15,23,41,.45);display:flex;'
      + 'align-items:center;justify-content:center;z-index:99999;padding:20px;'
      + 'opacity:0;transition:opacity .13s ease;}'
      + '.uid-ov.show{opacity:1;}'
      + '.uid-box{background:#fff;border-radius:14px;max-width:400px;width:100%;'
      + 'padding:24px;box-shadow:0 18px 50px rgba(15,23,41,.22);'
      + "font-family:'Inter',system-ui,-apple-system,Arial,sans-serif;"
      + 'transform:translateY(6px) scale(.99);transition:transform .13s ease;}'
      + '.uid-ov.show .uid-box{transform:none;}'
      + '.uid-ttl{font-size:16px;font-weight:700;color:#0f1729;margin:0 0 7px;}'
      + '.uid-msg{font-size:13.5px;color:#5a6478;line-height:1.6;margin:0;}'
      + '.uid-btns{display:flex;gap:9px;justify-content:flex-end;margin-top:20px;}'
      + '.uid-btn{padding:9px 17px;border-radius:8px;font-size:13.5px;font-weight:600;'
      + 'cursor:pointer;border:1px solid #e2e4e9;background:#fff;color:#3a4256;'
      + 'font-family:inherit;transition:background .12s;}'
      + '.uid-btn:hover{background:#f4f5f7;}'
      + '.uid-btn.pri{background:#4934d4;border-color:#4934d4;color:#fff;}'
      + '.uid-btn.pri:hover{background:#3826b8;}'
      + '.uid-btn.dng{background:#d64253;border-color:#d64253;color:#fff;}'
      + '.uid-btn.dng:hover{background:#b8323f;}';
    var s = document.createElement('style');
    s.id = STYLE_ID;
    s.textContent = css;
    document.head.appendChild(s);
  }

  function esc(t) {
    var d = document.createElement('div');
    d.textContent = t == null ? '' : String(t);
    return d.innerHTML;
  }

  function show(o) {
    injectStyle();
    return new Promise(function (resolve) {
      var ov = document.createElement('div');
      ov.className = 'uid-ov';
      var cancelBtn = o.showCancel
        ? '<button class="uid-btn" data-a="0">' + esc(o.cancelText || 'Abbrechen') + '</button>'
        : '';
      ov.innerHTML =
        '<div class="uid-box" role="dialog" aria-modal="true">'
        + '<h3 class="uid-ttl">' + esc(o.title) + '</h3>'
        + '<p class="uid-msg">' + esc(o.message) + '</p>'
        + '<div class="uid-btns">' + cancelBtn
        + '<button class="uid-btn ' + (o.danger ? 'dng' : 'pri') + '" data-a="1">'
        + esc(o.confirmText || 'OK') + '</button>'
        + '</div></div>';
      document.body.appendChild(ov);
      requestAnimationFrame(function () { ov.classList.add('show'); });

      function done(val) {
        document.removeEventListener('keydown', onKey);
        ov.classList.remove('show');
        setTimeout(function () { ov.remove(); }, 130);
        resolve(val);
      }
      function onKey(e) {
        if (e.key === 'Escape') done(o.showCancel ? false : true);
        if (e.key === 'Enter') done(true);
      }
      ov.addEventListener('click', function (e) {
        var b = e.target.closest('[data-a]');
        if (b) { done(b.getAttribute('data-a') === '1'); return; }
        if (e.target === ov && o.showCancel) done(false);
      });
      document.addEventListener('keydown', onKey);
      var f = ov.querySelector('.uid-btn.pri, .uid-btn.dng');
      if (f) f.focus();
    });
  }

  /* Hinweis – ersetzt alert() */
  window.uiAlert = function (message, opts) {
    opts = opts || {};
    return show({
      title: opts.title || 'Hinweis',
      message: message,
      confirmText: opts.confirmText || 'OK',
      showCancel: false,
      danger: false
    });
  };

  /* Rückfrage – ersetzt confirm(), gibt true/false zurück */
  window.uiConfirm = function (message, opts) {
    opts = opts || {};
    return show({
      title: opts.title || 'Bitte bestätigen',
      message: message,
      confirmText: opts.confirmText || 'Ja',
      cancelText: opts.cancelText || 'Abbrechen',
      showCancel: true,
      danger: !!opts.danger
    });
  };

  /* ── Handy: Menü-Schublade ──────────────────────────────────────
     Auf dem Handy ist die Seitenleiste versteckt. Ohne einen Knopf
     käme man nirgends mehr hin. Der Knopf wird hier automatisch
     erzeugt – funktioniert für die App (.side) und das Panel (.sidebar). */
  function initMobileNav() {
    var side = document.querySelector('.side, .sidebar');
    var top  = document.querySelector('.top, .topbar');
    if (!side || !top || document.querySelector('.nav-toggle')) return;

    var btn = document.createElement('button');
    btn.className = 'nav-toggle';
    btn.setAttribute('aria-label', 'Menü öffnen');
    btn.innerHTML = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" '
      + 'stroke-linecap="round"><path d="M4 7h16M4 12h16M4 17h16"/></svg>';
    top.insertBefore(btn, top.firstChild);

    var bd = document.createElement('div');
    bd.className = 'side-backdrop';
    document.body.appendChild(bd);

    function open()  { side.classList.add('open');    bd.classList.add('show');    document.body.style.overflow = 'hidden'; }
    function close() { side.classList.remove('open'); bd.classList.remove('show'); document.body.style.overflow = ''; }

    btn.addEventListener('click', function () {
      side.classList.contains('open') ? close() : open();
    });
    bd.addEventListener('click', close);
    // Nach der Auswahl eines Menüpunkts wieder zumachen
    side.addEventListener('click', function (e) {
      if (e.target.closest('.nav-item, .nav-btn, a')) close();
    });
    // Am PC (breiter Bildschirm) darf sie nie "offen" hängenbleiben
    window.addEventListener('resize', function () {
      if (window.innerWidth > 900) close();
    });
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', initMobileNav);
  } else {
    initMobileNav();
  }
})();
