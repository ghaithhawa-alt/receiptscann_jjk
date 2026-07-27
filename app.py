from flask import Flask, render_template, request, jsonify, session, redirect, url_for, send_file
import anthropic
import base64
import os
import json
from datetime import datetime
from io import BytesIO
import random
import string
import threading
import smtplib
from email.mime.text import MIMEText
from datetime import timedelta

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "receiptscann-secret-2025")

# Sicherheits-Warnung: Ohne eigenen SECRET_KEY sind Sitzungen angreifbar.
if not os.environ.get("SECRET_KEY"):
    print("⚠️  WARNUNG: Kein SECRET_KEY gesetzt! Bitte auf Railway die Variable "
          "SECRET_KEY mit einem langen, zufälligen Wert anlegen. Sonst sind "
          "Anmelde-Sitzungen unsicher.")

# Session-Cookies absichern:
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,    # JavaScript kann das Cookie nicht lesen (Schutz vor XSS-Diebstahl)
    SESSION_COOKIE_SAMESITE="Lax",   # Schutz gegen CSRF (fremde Seiten können keine Aktionen auslösen)
    SESSION_COOKIE_SECURE=bool(os.environ.get("SECRET_KEY")),  # Nur über HTTPS (in Produktion)
    PERMANENT_SESSION_LIFETIME=timedelta(days=30),  # Sitzung bleibt 30 Tage bestehen
)

@app.template_filter("datum")
def _fmt_datum(iso):
    """ISO-Datum -> deutsches Format: '2026-01-14T...' -> '14.01.2026'"""
    if not iso:
        return "—"
    try:
        return datetime.fromisoformat(str(iso)).strftime("%d.%m.%Y")
    except Exception:
        return "—"

@app.template_filter("eur")
def _fmt_eur(value):
    """Deutsches Geldformat: 29750.0 -> '29.750,00' (Punkt als Tausender, Komma als Dezimal)."""
    try:
        n = float(value or 0)
    except (ValueError, TypeError):
        n = 0.0
    s = "{:,.2f}".format(n)                            # -> 29,750.00
    return s.replace(",", "\x00").replace(".", ",").replace("\x00", ".")

@app.before_request
def _sperre_pruefen():
    """Gesperrte Nutzer sofort rauswerfen – nicht erst beim nächsten Anmelden.
    Ohne das arbeitet ein gesperrter Nutzer mit laufender Sitzung einfach weiter."""
    # 1. Gesperrte IP komplett abweisen (erste Hürde gegen Wiederkehr nach Sperre).
    try:
        if request.path.startswith(("/api/", "/dashboard", "/rechnungen", "/finanzen", "/admin")):
            ip = _client_ip()
            if ip and ip in BANNED_IPS:
                session.clear()
                if request.path.startswith("/api/"):
                    return jsonify({"error":"Zugriff von dieser Verbindung ist gesperrt."}), 403
                return "Zugriff von dieser Verbindung ist gesperrt.", 403
    except Exception:
        pass
    # 2. Gesperrtes Konto abweisen
    email = session.get("user")
    if not email:
        return None
    try:
        if not USERS.get(email, {}).get("banned"):
            return None
    except Exception:
        return None          # DB kurz nicht erreichbar -> nicht aussperren
    session.clear()
    if request.path.startswith("/api/"):
        return jsonify({"error": "Ihr Konto wurde gesperrt."}), 403
    return redirect(url_for("login"))

# Bereiche, die ein Mitarbeiter NIE erreichen darf – auch nicht per direkter URL.
# Mitarbeiter dürfen nur Belege scannen (/api/scan, /api/receipts, /api/folders zum Anzeigen).
_EMPLOYEE_BLOCKED = ("/api/invoices", "/api/offers", "/api/customers",
                     "/api/articles", "/api/finance", "/api/company",
                     "/api/reports", "/api/team", "/api/admin")

# Bereiche, die eine gültige Lizenz brauchen. Anmelden, Abmelden und die
# Rechtstexte bleiben immer erreichbar – sonst käme der Kunde nicht mehr rein,
# um zu sehen, dass seine Lizenz abgelaufen ist.
_LIZENZ_GESCHUETZT = ("/dashboard", "/rechnungen", "/finanzen",
                      "/api/receipts", "/api/scan", "/api/invoices",
                      "/api/offers", "/api/customers", "/api/articles",
                      "/api/finance", "/api/reports", "/api/folders",
                      "/api/team", "/api/company")

def _lizenz_status(email):
    """Prüft die Lizenz eines Nutzers.
    Gibt zurück: (ist_abgelaufen, verbleibende_tage)
    verbleibende_tage ist None bei unbegrenzten Lizenzen oder Nicht-Lizenz-Nutzern."""
    u = USERS.get(email, {}) or {}
    if u.get("billing") != "license":
        return (False, None)
    exp = u.get("license_expires")
    if not exp or exp == "unlimited":
        return (False, None)
    try:
        ablauf = datetime.fromisoformat(exp)
    except Exception:
        return (False, None)   # unlesbares Datum sperrt niemanden aus
    rest = (ablauf - datetime.now()).days
    return (datetime.now() > ablauf, rest)

def _abo_ende_pruefen(email):
    """Wenn ein Abo gekündigt wurde (cancel_at_period_end) UND das Enddatum
    erreicht ist, wird der Zugang abgeschaltet – die DATEN bleiben aber
    erhalten (Konto wird NICHT gelöscht). Gibt True zurück, wenn gerade
    abgeschaltet wurde."""
    u = USERS.get(email, {}) or {}
    if u.get("billing") == "license":
        return False
    if not u.get("cancel_at_period_end"):
        return False
    if u.get("subscription_active") is not True:
        return False
    ende = u.get("subscription_period_end", "")
    if not ende:
        return False
    try:
        if datetime.now() >= datetime.fromisoformat(ende):
            u["subscription_active"] = False
            u["cancel_at_period_end"] = False   # erledigt
            USERS[email] = u
            print(f"[ABO] Zugang beendet (Periodenende erreicht): {email}")
            return True
    except Exception:
        return False
    return False

@app.before_request
def _lizenz_sperre():
    """Sperrt Lizenz-Nutzer, deren Lizenz abgelaufen ist."""
    email = session.get("user")
    if not email:
        return None
    try:
        u = USERS.get(email, {}) or {}
        if u.get("billing") != "license":
            return None
        if u.get("role") in ("admin", "superadmin", "support"):
            return None
        abgelaufen, _ = _lizenz_status(email)
        if not abgelaufen:
            return None
    except Exception:
        return None
    path = request.path
    if any(path == b or path.startswith(b + "/") for b in _LIZENZ_GESCHUETZT):
        if path.startswith("/api/"):
            return jsonify({"error": "Ihre Lizenz ist abgelaufen. Bitte wenden Sie sich an den Anbieter."}), 403
        return render_template("no_access.html", area="Lizenz abgelaufen"), 403
    return None

@app.before_request
def _mitarbeiter_sperre():
    """Mitarbeiter dürfen nur die Beleg-Funktionen nutzen. Diese eine Prüfung
    deckt alle Buchhaltungs-Schnittstellen ab – auch wenn jemand die URL
    direkt aufruft, statt über das (bei ihm ausgeblendete) Menü."""
    email = session.get("user")
    if not email:
        return None
    try:
        if (USERS.get(email, {}) or {}).get("role") != "employee":
            return None
    except Exception:
        return None
    path = request.path
    if any(path == b or path.startswith(b + "/") for b in _EMPLOYEE_BLOCKED):
        return jsonify({"error": "Kein Zugriff. Mitarbeiter können nur Belege scannen."}), 403
    return None

def get_api_key():
    key = os.environ.get("ANTHROPIC_API_KEY", "")
    return key.replace("\n","").replace("\r","").replace(" ","").strip()

def get_scan_model(plan="pro"):
    """Welches KI-Modell den Beleg liest – abhängig vom Abo-Plan.

    Standard:
      • Starter            -> Haiku  (günstig & schnell)
      • Pro & Business     -> Sonnet (genauer, als Mehrwert der höheren Pläne)

    Alles über Umgebungsvariablen einstellbar (auf Railway), ohne Code zu ändern:
      • SCAN_MODEL_STARTER   (Standard: claude-haiku-4-5-20251001)
      • SCAN_MODEL_PRO       (Standard: claude-sonnet-5)
      • SCAN_MODEL_BUSINESS  (Standard: claude-sonnet-5)
      • SCAN_MODEL           setzt EINEN festen Wert für ALLE Pläne (übersteuert alles)

    Modell-Namen zur Auswahl:
      • 'claude-haiku-4-5-20251001'  -> am günstigsten & schnellsten
      • 'claude-sonnet-5'            -> ausgewogen, gute Genauigkeit
      • 'claude-opus-4-8'            -> höchste Genauigkeit, teurer

    Wichtig: Das frühere 'claude-opus-4-5' war veraltet – wenn Anthropic ein
    Modell abschaltet, schlägt jeder Scan fehl. Deshalb aktuelle Modelle."""
    # Ein globaler Wert übersteuert alles (Notschalter / einfacher Testbetrieb)
    fest = (os.environ.get("SCAN_MODEL", "") or "").strip()
    if fest:
        return fest
    plan = (plan or "pro").strip().lower()
    if plan == "starter":
        return (os.environ.get("SCAN_MODEL_STARTER", "") or "").strip() or "claude-haiku-4-5-20251001"
    if plan == "business":
        return (os.environ.get("SCAN_MODEL_BUSINESS", "") or "").strip() or "claude-sonnet-5"
    # pro (und alles andere) -> Sonnet
    return (os.environ.get("SCAN_MODEL_PRO", "") or "").strip() or "claude-sonnet-5"

def _client_ip():
    """Die IP des Besuchers. Hinter Railways Proxy steht sie in X-Forwarded-For."""
    fwd = request.headers.get("X-Forwarded-For", "")
    if fwd:
        return fwd.split(",")[0].strip()      # erste = die echte Client-IP
    return request.remote_addr or ""

def _geo_lookup(ip):
    """Grober Standort einer IP (nur Land + Stadt) – ausschließlich für den
    Sicherheitsbereich, zur Missbrauchs-/Betrugsabwehr. Nutzt ip-api.com.
    Gibt bei Fehlern ein leeres Ergebnis zurück (blockiert nie den Login).

    Hinweis: Der externe Dienst muss vom Server erreichbar sein. Falls der
    Standort leer bleibt, aber die IP da ist, wird nur der Dienst geblockt –
    die IP allein reicht für eine Behördenanfrage über den Provider aus."""
    if not ip or ip.startswith(("127.", "192.168.", "10.", "172.16.", "172.17.",
                                "172.18.", "172.19.", "172.2", "172.3", "::1")):
        return {"country": "", "city": "", "note": "lokal/privat"}
    for url in (f"https://ip-api.com/json/{ip}?fields=country,city,status",
                f"http://ip-api.com/json/{ip}?fields=country,city,status"):
        try:
            import urllib.request as _u
            with _u.urlopen(url, timeout=2.5) as resp:
                data = json.loads(resp.read().decode())
            if data.get("status") == "success":
                return {"country": data.get("country",""), "city": data.get("city","")}
        except Exception:
            continue
    return {"country": "", "city": ""}

# ── E-Mail Sicherheitscodes (SMTP, Pro-Plan) ─────────────────────
SECURITY_CODES = {}  # email -> {code, expires}

# ── Passwort-Sicherheit (Hashing) ────────────────────────────────
# Passwörter werden nie im Klartext gespeichert, sondern als nicht
# umkehrbarer "Hash". Selbst bei einem Datenbank-Diebstahl bleiben die
# echten Passwörter geheim.
from werkzeug.security import generate_password_hash, check_password_hash

def _hash_passwort(klartext):
    """Wandelt ein Klartext-Passwort in einen sicheren Hash um."""
    return generate_password_hash(klartext or "")

def _passwort_stimmt(gespeichert, eingegeben):
    """Prüft, ob das eingegebene Passwort zum gespeicherten passt.
    Erkennt automatisch, ob 'gespeichert' schon ein Hash ist oder noch
    ein altes Klartext-Passwort (für einen sanften Übergang)."""
    gespeichert = gespeichert or ""
    eingegeben  = eingegeben or ""
    # Neue Hashes beginnen mit einem Verfahrens-Kürzel wie "pbkdf2:" oder "scrypt:"
    if gespeichert.startswith(("pbkdf2:", "scrypt:", "argon2:")):
        try:
            return check_password_hash(gespeichert, eingegeben)
        except Exception:
            return False
    # Altes Klartext-Passwort: direkter Vergleich (wird beim Login migriert)
    return gespeichert == eingegeben

def _ist_gehasht(gespeichert):
    """True, wenn das Passwort bereits als Hash vorliegt."""
    return (gespeichert or "").startswith(("pbkdf2:", "scrypt:", "argon2:"))

def _sicherer_code(laenge=6):
    """Erzeugt einen sicheren Zahlen-Code für die 2-Faktor-Anmeldung.
    Nutzt 'secrets' (kryptografisch sicher) statt 'random' (vorhersagbar).
    6 Stellen = 1 Million Möglichkeiten, deutlich schwerer zu erraten."""
    import secrets as _sec
    return "".join(_sec.choice("0123456789") for _ in range(laenge))

def _logo_png_bytes():
    """Erzeugt das RECEIPTscann-Logo als PNG (für die E-Mail).
    Wird einmal berechnet und gemerkt, damit es nicht jede Mail neu rendert."""
    global _LOGO_CACHE
    try:
        return _LOGO_CACHE
    except NameError:
        pass
    try:
        from PIL import Image, ImageDraw
        import io as _io
        S = 84                      # Bildgröße
        img = Image.new("RGBA", (S, S), (73, 52, 212, 255))   # violetter Hintergrund
        d = ImageDraw.Draw(img)
        # Beleg-Rechteck (weiß umrandet)
        d.rounded_rectangle([18, 16, 56, 60], radius=8, outline=(255,255,255,255), width=4)
        # zwei Textzeilen
        d.line([26, 30, 50, 30], fill=(255,255,255,255), width=4)
        d.line([26, 40, 44, 40], fill=(255,255,255,255), width=4)
        # Häkchen-Kreis unten rechts
        d.ellipse([48, 46, 68, 66], fill=(165, 180, 252, 255))
        d.line([53, 56, 57, 60], fill=(255,255,255,255), width=3)
        d.line([57, 60, 63, 52], fill=(255,255,255,255), width=3)
        buf = _io.BytesIO()
        img.save(buf, format="PNG")
        _LOGO_CACHE = buf.getvalue()
        return _LOGO_CACHE
    except Exception:
        return None

def _send_email(to_email, subject, heading, intro, code, footer_note,
                content_html=None, from_name="RECEIPTscann"):
    """Sendet eine HTML-E-Mail per SMTP.
    - Für Codes: code füllen (großer Code-Block erscheint).
    - Für Support/Text: content_html füllen (freier Inhalt statt Code-Block)."""
    host = os.environ.get("SMTP_HOST", "smtp.gmail.com").strip()
    port = int(os.environ.get("SMTP_PORT", "587").strip() or "587")
    user = os.environ.get("SMTP_USER", "").strip()
    pw   = os.environ.get("SMTP_PASSWORD", "").replace(" ", "").strip()
    if not user or not pw:
        print(f"[E-MAIL - kein SMTP konfiguriert] {to_email}: {code or heading}")
        return False

    text_body = (
        f"{intro}\n\n"
        + (f"    {code}\n\n" if code else "")
        + f"{footer_note}\n\n"
        f"RECEIPTscann\n"
        f"Support: receiptscann@gmail.com"
    )

    # Mittelteil: entweder Code-Block oder freier Inhalt
    if content_html:
        mitte = content_html
    elif code:
        mitte = f"""<div style="background:#f3f1fd;border:1px solid #e0daf9;border-radius:12px;padding:22px;text-align:center;margin:0 0 24px;">
            <div style="font-size:34px;font-weight:800;letter-spacing:8px;color:#4934d4;font-family:'Courier New',monospace;">{code}</div>
          </div>"""
    else:
        mitte = ""

    html_body = f"""<!DOCTYPE html>
<html lang="de"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1.0"></head>
<body style="margin:0;padding:0;background:#f3f4f7;font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;">
  <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#f3f4f7;padding:32px 0;">
    <tr><td align="center">
      <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:500px;background:#ffffff;border-radius:18px;overflow:hidden;box-shadow:0 4px 24px rgba(20,22,29,0.08);">
        <tr><td style="background:#4934d4;padding:30px 34px 28px;text-align:center;">
          <table role="presentation" cellpadding="0" cellspacing="0" align="center"><tr>
            <td style="vertical-align:middle;padding-right:12px;">
              <img src="cid:rslogo" width="42" height="42" alt="RECEIPTscann" style="display:block;border:0;">
            </td>
            <td style="vertical-align:middle;">
              <span style="color:#ffffff;font-size:22px;font-weight:800;letter-spacing:-0.4px;">RECEIPTscann</span>
            </td>
          </tr></table>
        </td></tr>
        <tr><td style="padding:36px 36px 8px 36px;">
          <h1 style="margin:0 0 12px 0;font-size:21px;color:#14161d;font-weight:800;letter-spacing:-0.02em;">{heading}</h1>
          <p style="margin:0 0 24px 0;font-size:15px;color:#4b5563;line-height:1.65;">{intro}</p>
          {mitte}
          <p style="margin:0 0 8px 0;font-size:13px;color:#9aa1af;line-height:1.6;">{footer_note}</p>
        </td></tr>
        <tr><td style="padding:22px 36px 30px 36px;border-top:1px solid #f0f0f4;">
          <p style="margin:0;font-size:12px;color:#9aa1af;line-height:1.6;">
            Diese E-Mail wurde von RECEIPTscann gesendet.<br>
            Fragen? <a href="mailto:receiptscann@gmail.com" style="color:#4934d4;text-decoration:none;font-weight:600;">receiptscann@gmail.com</a>
          </p>
        </td></tr>
      </table>
      <p style="max-width:500px;margin:18px auto 0;font-size:11px;color:#c2c8d2;text-align:center;">
        &copy; 2026 RECEIPTscann &middot; Belegerfassung mit KI
      </p>
    </td></tr>
  </table>
</body></html>"""

    try:
        from email.mime.multipart import MIMEMultipart
        from email.mime.image import MIMEImage
        from email.utils import formataddr, make_msgid, formatdate
        # Struktur: related( alternative(text, html), logo-bild )
        msg = MIMEMultipart("related")
        msg["Subject"] = subject
        msg["From"]    = formataddr((from_name, user))
        msg["To"]      = to_email
        msg["Date"]    = formatdate(localtime=True)
        msg["Message-ID"] = make_msgid(domain="receiptscann.com")
        msg["Reply-To"] = user

        alt = MIMEMultipart("alternative")
        alt.attach(MIMEText(text_body, "plain", "utf-8"))
        alt.attach(MIMEText(html_body, "html", "utf-8"))
        msg.attach(alt)

        # Das echte Logo als eingebettetes Bild (Gmail zeigt cid-Bilder zuverlässig).
        try:
            logo_png = _logo_png_bytes()
            if logo_png:
                img = MIMEImage(logo_png, _subtype="png")
                img.add_header("Content-ID", "<rslogo>")
                img.add_header("Content-Disposition", "inline", filename="logo.png")
                msg.attach(img)
        except Exception:
            pass

        if port == 465:
            with smtplib.SMTP_SSL(host, 465, timeout=20) as s:
                s.login(user, pw); s.send_message(msg)
        else:
            with smtplib.SMTP(host, port, timeout=20) as s:
                s.ehlo(); s.starttls(); s.ehlo()
                s.login(user, pw); s.send_message(msg)
        print(f"[E-MAIL gesendet] {to_email}")
        return True
    except Exception as e:
        print(f"[SMTP ERROR] {e} | Code fuer {to_email}: {code}")
        return False


def send_code_async(email, code):
    """Login-Sicherheitscode im Hintergrund senden."""
    def _send():
        _send_email(
            email,
            "Ihr RECEIPTscann Anmeldecode",
            "Anmeldung bestätigen",
            "Geben Sie diesen Code ein, um sich anzumelden:",
            code,
            "Der Code ist 10 Minuten gültig. Falls Sie sich nicht angemeldet haben, ignorieren Sie diese E-Mail."
        )
    threading.Thread(target=_send, daemon=True).start()


def send_password_reset_async(email, code):
    """Passwort-Änderungs-Code im Hintergrund senden."""
    def _send():
        _send_email(
            email,
            "RECEIPTscann Passwort ändern",
            "Passwort ändern",
            "Geben Sie diesen Code ein, um Ihr Passwort zu ändern:",
            code,
            "Der Code ist 10 Minuten gültig. Falls Sie das nicht angefordert haben, ignorieren Sie diese E-Mail."
        )
    threading.Thread(target=_send, daemon=True).start()

# ── Datenbank (dauerhaft) ────────────────────────────────────────
# USERS, RECEIPTS, FOLDERS, LICENSES kommen jetzt aus der echten
# Datenbank (PostgreSQL auf Railway, sonst SQLite-Datei).
from db import init_db, USERS, RECEIPTS, FOLDERS, LICENSES, CUSTOMERS, INVOICES, ARTICLES, OFFERS, COUNTERS, FINANCE, SETTINGS, CONFIG, RECEIPT_IMAGES, BANNED_IPS, TICKETS, SECURITY_LOG
init_db()

# ── Sicherheits-Protokoll & Warnungen ────────────────────────────
# Verdächtige Ereignisse werden protokolliert. Bei ernsten Vorfällen
# bekommt der Superadmin eine Warn-E-Mail (höchstens eine pro Vorfallart
# alle 30 Minuten, damit das Postfach nicht überläuft).
_LETZTE_WARNUNG = {}   # vorfallart -> Zeitpunkt der letzten E-Mail
_LOGIN_FEHLER = {}     # email -> {anzahl, seit} für Fehlversuch-Zählung
_ABO_CHECK_ZEIT = {}   # email -> Zeitpunkt der letzten Stripe-Abo-Prüfung (Cooldown)

SICHERHEITS_TEXTE = {
    "login_fehler":    "Mehrfach falsches Passwort",
    "code_fehler":     "Mehrfach falscher Sicherheitscode",
    "ip_gesperrt":     "IP-Adresse automatisch gesperrt",
    "neues_land":      "Anmeldung aus neuem Land",
    "rolle_geaendert": "Nutzerrolle geändert",
    "nutzer_gesperrt": "Nutzer gesperrt",
}

def _sicherheits_ereignis(art, email="", details="", warnen=False):
    """Schreibt ein Sicherheits-Ereignis ins Protokoll.
    warnen=True verschickt zusätzlich eine E-Mail an den Superadmin."""
    try:
        try:
            ip = _client_ip()
        except Exception:
            ip = "-"   # außerhalb einer Anfrage (z.B. Hintergrund-Prozess)
        eintrag = {
            "zeit":    datetime.now().isoformat(),
            "art":     art,
            "titel":   SICHERHEITS_TEXTE.get(art, art),
            "email":   email or "",
            "ip":      ip,
            "details": str(details)[:300],
        }
        # Protokoll speichern (nur die letzten 500 Einträge behalten)
        liste = SECURITY_LOG.get("eintraege", []) or []
        liste.insert(0, eintrag)
        SECURITY_LOG["eintraege"] = liste[:500]

        if not warnen:
            return
        # E-Mail-Bremse: pro Vorfallart höchstens alle 30 Minuten eine Mail
        letzte = _LETZTE_WARNUNG.get(art)
        if letzte and (datetime.now() - letzte).total_seconds() < 1800:
            return
        _LETZTE_WARNUNG[art] = datetime.now()

        ziel = os.environ.get("SUPERADMIN_EMAIL", "").strip().lower()
        if not ziel:
            return
        geo = _geo_lookup(ip)
        ort = ", ".join(x for x in (geo.get("city",""), geo.get("country","")) if x) or "unbekannt"
        betreff = f"Sicherheitswarnung: {eintrag['titel']}"
        inhalt = (f"<p style='margin:0 0 14px'><strong>{eintrag['titel']}</strong></p>"
                  f"<table style='font-size:14px;color:#333'>"
                  f"<tr><td style='padding:4px 12px 4px 0;color:#777'>Betroffen:</td><td>{email or '—'}</td></tr>"
                  f"<tr><td style='padding:4px 12px 4px 0;color:#777'>IP-Adresse:</td><td>{ip}</td></tr>"
                  f"<tr><td style='padding:4px 12px 4px 0;color:#777'>Ort:</td><td>{ort}</td></tr>"
                  f"<tr><td style='padding:4px 12px 4px 0;color:#777'>Zeit:</td><td>{datetime.now().strftime('%d.%m.%Y %H:%M')}</td></tr>"
                  f"<tr><td style='padding:4px 12px 4px 0;color:#777'>Details:</td><td>{details}</td></tr>"
                  f"</table>")
        threading.Thread(
            target=lambda: _send_email(
                ziel, betreff, "Sicherheitswarnung",
                "In Ihrem RECEIPTscann-Konto gab es ein sicherheitsrelevantes Ereignis:",
                None,
                "Alle Ereignisse sehen Sie im Panel unter „Sicherheit“.",
                content_html=inhalt),
            daemon=True).start()
    except Exception as e:
        print(f"[SICHERHEIT] Protokoll-Fehler: {e}")


# Sicherheitscodes bleiben im Arbeitsspeicher – sie sind nur
# 10 Minuten gültig und müssen nicht dauerhaft gespeichert werden.
# (SECURITY_CODES ist bereits oben definiert.)

# Standard-Werte (Vorgabe). Der Superadmin kann sie im Panel überschreiben;
# die Änderungen werden in der Datenbank (CONFIG) gespeichert.
_DEFAULT_LIMITS = {
    "starter":  {"monthly": 500,  "yearly": 6599},
    "pro":      {"monthly": 1500, "yearly": 15000},
    "business": {"monthly": 999999, "yearly": 999999},   # unbegrenzt
}
_DEFAULT_PRICES = {
    "starter":  {"monthly": 699,  "yearly": 7380},
    "pro":      {"monthly": 1299, "yearly": 13716},
    "business": {"monthly": 4899, "yearly": 51732},
}
# Wie viele Mitarbeiter darf ein Firmen-Chef je Plan hinzufügen.
# Der Chef selbst zählt NICHT mit. 0 = Mitarbeiter-Funktion aus.
# Der Superadmin kann das im Panel ändern (gespeichert in CONFIG["team_limits"]).
_DEFAULT_TEAM_LIMITS = {
    "starter":  0,
    "pro":      10,
    "business": 20,
}

def get_team_limit(plan):
    """Wie viele Mitarbeiter der Plan erlaubt (aus Panel oder Vorgabe)."""
    cfg = CONFIG.get("team_limits", {}) or {}
    val = cfg.get(plan, _DEFAULT_TEAM_LIMITS.get(plan, 0))
    try:
        return int(val)
    except (ValueError, TypeError):
        return 0

# Extra-Limits, alle vom Superadmin im Panel einstellbar.
# 0 = "aus" (keine Grenze). So bleibt "unbegrenzt" möglich.
_DEFAULT_EXTRA_LIMITS = {
    # Tages-Limit je Plan (Belege pro Tag, 0 = kein Tageslimit)
    "daily": {"starter": 0, "pro": 0, "business": 0},
    # Wie viele Belege ein einzelner Mitarbeiter pro Tag scannen darf (0 = unbegrenzt)
    "employee_daily": {"starter": 0, "pro": 0, "business": 0},
    # Wie viele Belege das ganze Team eines Chefs pro Tag zusammen darf (0 = unbegrenzt)
    "team_daily": {"starter": 0, "pro": 0, "business": 0},
}

def get_extra_limit(kind, plan):
    """Ein Extra-Limit (daily / employee_daily / team_daily) für einen Plan.
    0 bedeutet: kein Limit."""
    cfg = (CONFIG.get("extra_limits", {}) or {}).get(kind, {})
    val = cfg.get(plan, _DEFAULT_EXTRA_LIMITS.get(kind, {}).get(plan, 0))
    try:
        return max(0, int(val))
    except (ValueError, TypeError):
        return 0

def _today_key():
    from datetime import date as _d
    return _d.today().isoformat()

def _scanned_today(email):
    """Wie viele Belege dieser Nutzer HEUTE gescannt hat."""
    recs = RECEIPTS.get(email, []) or []
    heute = _today_key()
    n = 0
    for r in recs:
        ts = (r.get("scanned_at") or "")[:10]
        if ts == heute:
            n += 1
    return n

def _plan_auswahl():
    """Liste der Pläne mit Preis & Merkmalen – für die Zahlungs-/Upgrade-Seite."""
    limits, prices = get_pricing()
    texts = get_plan_texts()
    out = []
    for plan in ("starter", "pro", "business"):
        m = prices.get(plan, {}).get("monthly", 0)
        lim = limits.get(plan, {}).get("monthly", 0)
        out.append({
            "id":       plan,
            "name":     PLAN_NAMES.get(plan, plan.capitalize()),
            "preis":    round(m/100.0, 2),
            "limit":    limit_label(lim, "Monat"),
            "features": texts.get(plan, []),
            "beliebt":  plan == "pro",
        })
    return out

def get_pricing():
    """Lädt Preise + Limits aus der DB (oder Standard). Immer diese Funktion nutzen."""
    cfg = CONFIG.get("pricing", {})
    limits = cfg.get("limits") or {k: dict(v) for k,v in _DEFAULT_LIMITS.items()}
    prices = cfg.get("prices") or {k: dict(v) for k,v in _DEFAULT_PRICES.items()}
    return limits, prices

# ── Merkmale je Plan (Superadmin kann sie im Panel ändern) ──────────
_DEFAULT_PLAN_TEXTS = {
    "starter": [
        "Automatischer Belegscan: Foto, PDF & Excel",
        "Ordner-System & Sortierung",
        "Excel- & PDF-Export",
        "Original-Belege gespeichert",
    ],
    "pro": [
        "Alles aus Starter",
        "Rechnungen, Angebote & Kunden",
        "Finanzen & Steuer-Rücklage",
        "Auswertungen & Berichte",
    ],
    "business": [
        "Alles aus Pro",
        "Unbegrenzt Belege scannen",
        "Höhere Erkennungsgenauigkeit",
        "Alle Funktionen freigeschaltet",
        "Bevorzugter Support",
    ],
}

# Ab diesem Limit gilt ein Plan als „unbegrenzt“
UNLIMITED_FROM = 999999

def get_plan_texts():
    """Die Merkmale je Plan – aus der DB oder die Vorgabe."""
    cfg = CONFIG.get("plan_texts", {}) or {}
    out = {}
    for plan, standard in _DEFAULT_PLAN_TEXTS.items():
        eigen = cfg.get(plan)
        out[plan] = [str(t) for t in eigen if str(t).strip()] if isinstance(eigen, list) and eigen else list(standard)
    return out

def limit_label(n, zeitraum="Monat"):
    """'5.000 Belege / Monat', 'Unbegrenzt Belege' – oder ohne Zeitraum,
    wenn zeitraum=None (z.B. wenn daneben schon '/Monat' steht)."""
    try:
        n = int(n)
    except (ValueError, TypeError):
        n = 0
    if n >= UNLIMITED_FROM:
        return "Unbegrenzt Belege"
    text = "{:,}".format(n).replace(",", ".") + " Belege"
    return text + " / " + zeitraum if zeitraum else text

# ── Rabatt-Aktion (nur der Superadmin schaltet sie an/aus) ──────────
_DEFAULT_DISCOUNT = {
    "active":        False,   # Rabatt an/aus
    "percent":       0,       # z.B. 20 = 20 % Rabatt
    "until":         "",      # "JJJJ-MM-TT" – leer = ohne Enddatum
    "label":         "",      # Text auf dem Abzeichen, z.B. "Sommer-Aktion"
    "new_users_only": False,  # nur für Kunden ohne aktives Abo
    "billing_scope": "both",  # "monthly" | "yearly" | "both" – gilt der Rabatt nur monatlich/jährlich?
}

def get_discount():
    """Die gespeicherten Rabatt-Einstellungen (roh, ohne Prüfung)."""
    d = dict(_DEFAULT_DISCOUNT)
    d.update(CONFIG.get("discount", {}) or {})
    return d

def discount_now(billing=None):
    """Gibt den Rabatt zurück, wenn er JETZT gilt – sonst None.
    Prüft: eingeschaltet, Prozent > 0, Enddatum nicht überschritten,
    und (falls billing angegeben) ob der Rabatt für diese Abrechnung gilt."""
    d = get_discount()
    if not d.get("active"):
        return None
    try:
        pct = float(d.get("percent") or 0)
    except (ValueError, TypeError):
        return None
    if pct <= 0 or pct >= 100:
        return None
    until = (d.get("until") or "").strip()
    if until:
        try:
            from datetime import date as _date
            if _date.today() > _date.fromisoformat(until):
                return None          # Aktion ist abgelaufen
        except ValueError:
            pass                     # ungültiges Datum -> wie "kein Enddatum"
    # Gilt der Rabatt nur für Monats- oder nur für Jahresabo?
    scope = d.get("billing_scope", "both")
    if billing and scope in ("monthly", "yearly") and billing != scope:
        return None
    d["percent"] = pct
    return d

def _discount_applies_to(email, billing=None):
    """Darf dieser Nutzer den Rabatt bekommen?"""
    d = discount_now(billing)
    if not d:
        return None
    if d.get("new_users_only"):
        u = USERS.get(email or "", {})
        # "Neukunde" = hat noch kein aktives Abo
        if u.get("subscription_active"):
            return None
    return d

def apply_discount(cents, d=None):
    """Rechnet den Rabatt auf einen Preis (in Cent). Gibt den neuen Preis zurück."""
    if d is None:
        d = discount_now()
    if not d:
        return cents
    return int(round(cents * (100.0 - d["percent"]) / 100.0))

# Für Abwärtskompatibilität: PLAN_LIMITS/PLAN_PRICES als Startwerte.
PLAN_LIMITS, PLAN_PRICES = get_pricing()
PLAN_MONTHLY_EQUIV = {
    "starter":  {"yearly": "6,15"},
    "pro":      {"yearly": "11,43"},
    "business": {"yearly": "43,11"},
}
PLAN_NAMES = {"starter": "Starter", "pro": "Pro", "business": "Business"}

# Superadmin – wird beim Start angelegt/aktualisiert, falls noch nicht da
_sa_email = os.environ.get("SUPERADMIN_EMAIL","").strip().lower()
_sa_pw    = os.environ.get("SUPERADMIN_PASSWORD","").strip()

def _ensure_superadmin_record(email):
    """Stellt sicher, dass der Superadmin einen VOLLSTÄNDIGEN Nutzer-Eintrag hat.
    Ohne den kommt er ins Panel (nur Rollen-Prüfung), aber NICHT in die
    App-Funktionen (die brauchen einen echten User im Store). Das war ein Bug:
    Scannen/Rechnungen gingen für den Superadmin nicht."""
    email = (email or "").strip().lower()
    if not email or email != _sa_email:
        return
    u = USERS.get(email)
    if not u:
        u = {"name":"Superadmin", "password":_sa_pw or "", "phone":"",
             "plan":"business", "receipts_used":0, "receipts_limit":999999,
             "subscription_active":True, "role":"superadmin",
             "created":datetime.now().isoformat()}
        USERS[email] = u
        if email not in RECEIPTS: RECEIPTS[email] = []
        if email not in FOLDERS:  FOLDERS[email]  = {}
    else:
        # Eintrag da, aber evtl. unvollständig -> Pflichtfelder sichern
        geaendert = False
        if u.get("role") != "superadmin":
            u["role"] = "superadmin"; geaendert = True
        if not u.get("subscription_active"):
            u["subscription_active"] = True; geaendert = True
        if not u.get("receipts_limit"):
            u["receipts_limit"] = 999999; geaendert = True
        if not u.get("plan"):
            u["plan"] = "business"; geaendert = True
        if geaendert:
            USERS[email] = u
        if email not in RECEIPTS: RECEIPTS[email] = []
        if email not in FOLDERS:  FOLDERS[email]  = {}

if _sa_email:
    _ensure_superadmin_record(_sa_email)

# ── Seiten ───────────────────────────────────────────────────────

@app.route("/")
def landing():
    # Never auto-login from landing page
    limits, prices = get_pricing()
    d_month = discount_now("monthly")     # gilt der Rabatt für Monatsabo?
    d_year  = discount_now("yearly")      # gilt der Rabatt für Jahresabo?
    pricing = {}
    for plan in ("starter","pro","business"):
        m_orig = prices[plan]["monthly"]
        y_orig = prices[plan]["yearly"]
        pricing[plan] = {
            "m_price": apply_discount(m_orig, d_month)/100.0,  # ggf. rabattiert
            "y_price": apply_discount(y_orig, d_year)/100.0,
            "m_old":   m_orig/100.0,                           # Originalpreis (durchgestrichen)
            "y_old":   y_orig/100.0,
            "m_limit": limits[plan]["monthly"],
            "y_limit": limits[plan]["yearly"],
            "m_label": limit_label(limits[plan]["monthly"], "Monat"),
            "y_label": limit_label(limits[plan]["yearly"], "Jahr"),
            "m_discounted": bool(d_month),      # nur dann alten Preis durchstreichen
            "y_discounted": bool(d_year),
        }
    d = d_month or d_year                 # fürs Abzeichen: läuft überhaupt eine Aktion?
    discount = None
    if d:
        discount = {
            "percent": int(d["percent"]) if float(d["percent"]).is_integer() else d["percent"],
            "label":   d.get("label") or "",
            "until":   d.get("until") or "",
        }
    return render_template("landing.html", pricing=pricing, discount=discount,
                           plan_texts=get_plan_texts(),
                           windows_download=_windows_installer_da())

# ── Windows-Installer direkt von der Webseite herunterladen ──────
WINDOWS_EXE_NAME = "RECEIPTscann-Setup-1.0.0.exe"

def _windows_installer_da():
    """Gibt True zurück, wenn der Download-Knopf gezeigt werden soll."""
    lokal = os.path.join(app.root_path, "downloads", WINDOWS_EXE_NAME)
    return os.path.exists(lokal) or bool(os.environ.get("WINDOWS_DOWNLOAD_URL", "").strip())

@app.route("/download/windows")
def download_windows():
    """Klick auf den Knopf -> die .exe wird direkt heruntergeladen."""
    lokal = os.path.join(app.root_path, "downloads", WINDOWS_EXE_NAME)
    if os.path.exists(lokal):
        return send_file(lokal, as_attachment=True, download_name=WINDOWS_EXE_NAME,
                         mimetype="application/octet-stream")
    # Ersatzweg: Datei liegt woanders (z. B. GitHub Releases)
    url = os.environ.get("WINDOWS_DOWNLOAD_URL", "").strip()
    if url:
        return redirect(url)
    return redirect("/#download")

@app.route("/api/check-auth")
def check_auth():
    if "user" in session and session["user"] in USERS:
        return jsonify({"logged_in": True, "role": USERS[session["user"]].get("role","user")})
    return jsonify({"logged_in": False})

# ── Vertraute Geräte (damit man NICHT bei jedem Login einen Code braucht) ──
# Nach der ersten Code-Bestätigung merkt sich die App das Gerät (per Cookie).
# Danach genügt E-Mail + Passwort – ein Code kommt nur noch bei neuem Gerät,
# neuem Land oder auffällig vielen Anmeldungen am selben Tag.
import hashlib as _hashlib
DEVICE_COOKIE   = "rs_device"     # Name des Geräte-Cookies
DEVICE_TAGE     = 60              # so lange bleibt ein Gerät vertraut
LOGIN_TAG_LIMIT = 5              # ab so vielen Logins/Tag wieder ein Code

def _token_hash(t):
    return _hashlib.sha256((t or "").encode()).hexdigest()

def _geraet_gueltig(d, jetzt):
    try:
        return datetime.fromisoformat(d.get("exp","")) > jetzt
    except Exception:
        return False

def _geraet_vertraut(email):
    """True, wenn das aktuelle Gerät (per Cookie) für diesen Nutzer bekannt
    und noch gültig ist."""
    token = request.cookies.get(DEVICE_COOKIE, "")
    if not token:
        return False
    u = USERS.get(email, {}) or {}
    h = _token_hash(token)
    jetzt = datetime.now()
    for d in (u.get("trusted_devices", []) or []):
        if d.get("h") == h and _geraet_gueltig(d, jetzt):
            return True
    return False

def _geraet_merken(resp, email):
    """Merkt das aktuelle Gerät als vertraut und setzt das Cookie.
    Wird nach erfolgreicher Code-Bestätigung aufgerufen."""
    try:
        import secrets as _s
        token = _s.token_urlsafe(32)
        u = USERS.get(email, {}) or {}
        jetzt = datetime.now()
        # abgelaufene Geräte entfernen, höchstens 10 behalten
        devs = [d for d in (u.get("trusted_devices", []) or []) if _geraet_gueltig(d, jetzt)][-9:]
        devs.append({
            "h":       _token_hash(token),
            "added":   jetzt.isoformat(),
            "exp":     (jetzt + timedelta(days=DEVICE_TAGE)).isoformat(),
            "country": u.get("last_country","") or "",
        })
        u["trusted_devices"] = devs
        USERS[email] = u
        resp.set_cookie(DEVICE_COOKIE, token,
                        max_age=DEVICE_TAGE*24*3600,
                        httponly=True, samesite="Lax",
                        secure=bool(os.environ.get("SECRET_KEY")))
    except Exception as e:
        print(f"[GERÄT MERKEN] {e}")
    return resp

def _logins_heute(email):
    """Wie oft sich dieser Nutzer HEUTE schon angemeldet hat."""
    u = USERS.get(email, {}) or {}
    lc = u.get("login_count", {})
    if not isinstance(lc, dict):
        return 0
    return int(lc.get(_today_key(), 0) or 0)

def _login_abschliessen(email):
    """Alles nach erfolgreichem Login: Sitzung setzen, IP/Standort merken,
    bei neuem Land warnen, Login des Tages zählen. Gibt (neues_land?) zurück."""
    session["user"] = email
    session.permanent = True          # Sitzung bleibt bestehen (wie bei normalen Apps)
    _ensure_superadmin_record(email)
    neues_land_erkannt = False
    try:
        ip = _client_ip()
        u = USERS.get(email, {})
        if u is not None:
            vorheriges_land = u.get("last_country", "")
            u["last_ip"] = ip
            u["last_login"] = datetime.now().isoformat()
            geo = _geo_lookup(ip)
            if geo.get("country"): u["last_country"] = geo["country"]
            if geo.get("city"):    u["last_city"] = geo["city"]
            # Login des heutigen Tages zählen (nur heutiger Tag wird behalten)
            tag = _today_key()
            alt = u.get("login_count", {})
            u["login_count"] = {tag: (int(alt.get(tag, 0)) + 1 if isinstance(alt, dict) else 1)}
            USERS[email] = u
            neues_land = geo.get("country", "")
            if vorheriges_land and neues_land and neues_land != vorheriges_land:
                neues_land_erkannt = True
                _sicherheits_ereignis("neues_land", email,
                                      f"Anmeldung aus {neues_land} (vorher {vorheriges_land})",
                                      warnen=True)
    except Exception:
        pass
    return neues_land_erkannt

@app.route("/login", methods=["GET","POST"])
def login():
    if request.method == "POST":
        data  = request.get_json()
        email = data.get("email","").lower().strip()
        pw    = data.get("password","")
        user  = USERS.get(email)
        if not user:
            return jsonify({"success":False,"message":"E-Mail nicht gefunden."})
        if user.get("banned"):
            return jsonify({"success":False,"message":"Konto gesperrt."})
        # Mitarbeiter haben kein Passwort – sie melden sich nur per E-Mail-Code an.
        if user.get("role") == "employee":
            code = _sicherer_code(6)
            SECURITY_CODES[email] = {"code":code, "expires":datetime.now()+timedelta(minutes=10)}
            send_code_async(email, code)
            return jsonify({"success":True,"needs_code":True,"role":"employee"})
        if not _passwort_stimmt(user.get("password"), pw):
            # Fehlversuche zählen – nach 5 in 15 Minuten Warnung an den Superadmin
            jetzt = datetime.now()
            eintrag = _LOGIN_FEHLER.get(email)
            if not eintrag or (jetzt - eintrag["seit"]).total_seconds() > 900:
                eintrag = {"anzahl": 0, "seit": jetzt}
            eintrag["anzahl"] += 1
            _LOGIN_FEHLER[email] = eintrag
            if eintrag["anzahl"] >= 5:
                _sicherheits_ereignis("login_fehler", email,
                                      f"{eintrag['anzahl']} falsche Passwörter in kurzer Zeit",
                                      warnen=True)
                _LOGIN_FEHLER.pop(email, None)
            return jsonify({"success":False,"message":"Passwort falsch."})
        _LOGIN_FEHLER.pop(email, None)   # erfolgreicher Login setzt den Zähler zurück
        # Sanfte Migration: Wenn das Passwort noch im Klartext lag und stimmte,
        # wird es jetzt in einen sicheren Hash umgewandelt (einmalig, unbemerkt).
        if not _ist_gehasht(user.get("password")):
            user["password"] = _hash_passwort(pw)
            USERS[email] = user

        # Braucht dieser Login einen Sicherheitscode? Nur bei:
        #  - neuem Gerät (kein/kein gültiges Geräte-Cookie)
        #  - neuem Land (Standort weicht vom zuletzt bekannten ab)
        #  - auffällig vielen Logins am selben Tag
        # Sonst: direkt anmelden – wie bei jeder normalen App.
        if _geraet_vertraut(email):
            zuviele = _logins_heute(email) >= LOGIN_TAG_LIMIT
            neuer_ort = False
            try:
                geo = _geo_lookup(_client_ip())
                land = geo.get("country", "")
                letztes = user.get("last_country", "")
                neuer_ort = bool(land and letztes and land != letztes)
            except Exception:
                neuer_ort = False
            if not zuviele and not neuer_ort:
                # Alles vertraut -> ohne Code direkt rein
                _login_abschliessen(email)
                return jsonify({"success":True, "needs_code":False,
                                "role":USERS.get(email,{}).get("role","user")})

        # 2FA: Code generieren und per E-Mail senden
        code = _sicherer_code(6)
        SECURITY_CODES[email] = {"code":code, "expires":datetime.now()+timedelta(minutes=10)}
        send_code_async(email, code)
        return jsonify({"success":True,"needs_code":True,"role":user.get("role","user")})
    # Preise für die Registrierung – IMMER frisch aus dem Panel holen,
    # sonst stehen dort ewig die alten Werte.
    limits, prices = get_pricing()
    d = discount_now()
    reg_pricing = {}
    for plan in ("starter","pro","business"):
        m_orig = prices[plan]["monthly"]; y_orig = prices[plan]["yearly"]
        reg_pricing[plan] = {
            "m_price": apply_discount(m_orig, d)/100.0,
            "y_price": apply_discount(y_orig, d)/100.0,
            "m_old":   m_orig/100.0,
            "y_old":   y_orig/100.0,
            "m_label": limit_label(limits[plan]["monthly"], None),
            "y_label": limit_label(limits[plan]["yearly"], None),
        }
    discount = None
    if d:
        discount = {"percent": int(d["percent"]) if float(d["percent"]).is_integer() else d["percent"],
                    "label": d.get("label") or ""}
    return render_template("login.html", pricing=reg_pricing, discount=discount,
                           plan_names=PLAN_NAMES)

@app.route("/api/verify-code", methods=["POST"])
def verify_code():
    data  = request.get_json()
    email = data.get("email","").lower().strip()
    code  = data.get("code","").strip()
    entry = SECURITY_CODES.get(email)
    if not entry:
        return jsonify({"success":False,"message":"Kein Code angefordert. Bitte erneut anmelden."})
    if datetime.now() > entry["expires"]:
        del SECURITY_CODES[email]
        return jsonify({"success":False,"message":"Code abgelaufen. Bitte erneut anmelden."})
    # Brute-Force-Schutz: nach 5 Fehlversuchen wird der Code ungültig.
    if entry.get("versuche", 0) >= 5:
        del SECURITY_CODES[email]
        _sicherheits_ereignis("code_fehler", email,
                              "5 falsche Sicherheitscodes – Code wurde ungültig gemacht",
                              warnen=True)
        return jsonify({"success":False,"message":"Zu viele Fehlversuche. Bitte melden Sie sich erneut an."})
    if entry["code"] != code:
        entry["versuche"] = entry.get("versuche", 0) + 1
        if entry["versuche"] >= 5:
            del SECURITY_CODES[email]
            _sicherheits_ereignis("code_fehler", email,
                                  "5 falsche Sicherheitscodes – Code wurde ungültig gemacht",
                                  warnen=True)
            return jsonify({"success":False,"message":"Zu viele Fehlversuche. Bitte melden Sie sich erneut an."})
        SECURITY_CODES[email] = entry
        verbleibend = 5 - entry["versuche"]
        return jsonify({"success":False,"message":f"Code falsch. Noch {verbleibend} Versuche."})
    del SECURITY_CODES[email]
    # Sitzung setzen + Standort/IP merken + Login zählen
    _login_abschliessen(email)
    # Dieses Gerät ab jetzt als vertraut merken -> künftig kein Code mehr nötig
    resp = jsonify({"success":True,"role":USERS.get(email,{}).get("role","user")})
    return _geraet_merken(resp, email)

@app.route("/api/resend-code", methods=["POST"])
def resend_code():
    data  = request.get_json()
    email = data.get("email","").lower().strip()
    if email not in USERS:
        return jsonify({"success":False,"message":"E-Mail nicht gefunden."})
    code = _sicherer_code(6)
    SECURITY_CODES[email] = {"code":code, "expires":datetime.now()+timedelta(minutes=10)}
    send_code_async(email, code)
    return jsonify({"success":True})

@app.route("/register", methods=["POST"])
def register():
    data  = request.get_json()
    email = data.get("email","").lower().strip()
    pw    = data.get("password","")
    plan  = data.get("plan","")
    name  = data.get("name","").strip()
    billing = data.get("billing","monthly")

    if not email or not pw or not name:
        return jsonify({"success":False,"message":"Bitte alle Felder ausfüllen."})
    # WICHTIG: Limits frisch aus dem Panel holen. PLAN_LIMITS ist der Stand
    # vom App-Start – wer die Preise im Panel ändert, würde sonst ignoriert.
    _limits, _prices = get_pricing()
    if plan not in _limits:
        return jsonify({"success":False,"message":"Bitte einen Abo-Plan wählen."})
    if len(pw) < 8:
        return jsonify({"success":False,"message":"Passwort muss mindestens 8 Zeichen haben."})
    if email in USERS:
        return jsonify({"success":False,"message":"E-Mail bereits registriert. Bitte anmelden."})

    limit = _limits[plan][billing] if isinstance(_limits[plan], dict) else _limits[plan]
    USERS[email] = {
        "name":name,"password":_hash_passwort(pw),"phone":data.get("phone",""),
        "plan":plan,"billing":billing,
        "receipts_used":0,
        "receipts_limit":limit,      # geplantes Limit nach Zahlung
        "pending_limit":limit,       # gemerkt für Aktivierung
        "subscription_active":False, # erst nach erfolgreicher Zahlung aktiv
        "role":"user","created":datetime.now().isoformat()
    }
    RECEIPTS[email] = []
    FOLDERS[email]  = {}
    session["user"] = email
    # Stripe Checkout direkt nach Registrierung
    return jsonify({"success":True,"redirect_checkout":True,"plan":plan,"billing":billing})

@app.route("/dashboard")
def dashboard():
    if "user" not in session:
        # Nicht angemeldet: zur Anmeldung mit sichtbaren Abos (Registrieren-Tab)
        return redirect(url_for("login") + "?tab=register")
    email = session["user"]
    if email not in USERS:
        session.clear()
        return redirect(url_for("login"))
    user = USERS[email]
    # Gekündigtes Abo abgelaufen? -> Zugang abschalten (Daten bleiben erhalten).
    if _abo_ende_pruefen(email):
        user = USERS[email]
    # Admins/Superadmins dürfen die normale App nutzen (Belege scannen usw.).
    # Der Wechsel zum Admin-Panel geht über einen Knopf im Menü.
    # Ensure storage exists
    if email not in RECEIPTS: RECEIPTS[email] = []
    if email not in FOLDERS:  FOLDERS[email]  = {}

    # Alte Belegbilder aufräumen (nur Bilder, Daten bleiben). Höchstens 1x/Tag
    # pro Nutzer, damit es die Seite nicht bremst. Business ist ausgenommen.
    try:
        jetzt_ts = datetime.now().timestamp()
        if (jetzt_ts - _BILD_AUFRAEUM_ZEIT.get(email, 0)) > 86400:
            _BILD_AUFRAEUM_ZEIT[email] = jetzt_ts
            _bilder_aufraeumen(email)
            # Warn-Mail (nur einmal pro Tag/Zyklus), wenn bald etwas gelöscht wird
            warn = _bild_warnung_info(email)
            heute = datetime.now().strftime("%Y-%m-%d")
            if warn and _BILD_WARN_MAIL.get(email) != heute:
                _BILD_WARN_MAIL[email] = heute
                try:
                    _send_email(
                        to_email=email,
                        subject="Ihre Belegbilder werden bald gelöscht – jetzt sichern",
                        heading="Bitte Belege herunterladen",
                        intro=(f"{warn['anzahl']} Ihrer Belegbilder werden ab dem "
                               f"{warn['loesch_datum']} automatisch gelöscht, um Speicher zu sparen. "
                               "Die erfassten Daten (Betrag, Datum) bleiben erhalten – nur die Bilddateien "
                               "werden entfernt. Bitte laden Sie Ihre Belege vorher in der App herunter."),
                        code="",
                        footer_note="Sie finden den Download in der App unter „Belege“.",
                    )
                except Exception:
                    pass
    except Exception as _e:
        print(f"[BILD-AUFRAEUM] {_e}")

        bezahlt = _stripe_zahlung_bestaetigt(session_id, email)
        # Falls das Abo über den (signierten) Stripe-Webhook schon aktiv ist,
        # gilt es ebenfalls als bezahlt – dann brauchen wir keine erneute Prüfung.
        if not bezahlt and user.get("subscription_active") is True:
            bezahlt = True
        # Sicherheitsnetz: Falls die Session-Prüfung nicht griff (z.B. Timing),
        # direkt bei Stripe per E-Mail nach einem aktiven Abo suchen.
        if not bezahlt:
            bezahlt = _stripe_abo_aktiv_fuer(email)
        if bezahlt:
            # Frisch laden – die Stripe-Prüfung hat evtl. schon Kundennummern
            # gespeichert; sonst würden wir sie hier überschreiben.
            user = USERS.get(email, user)
            user["subscription_active"] = True
            if user.get("pending_limit"):
                user["receipts_limit"] = user["pending_limit"]
            # Abo-Daten fürs Panel festhalten (Beginn, letzte Zahlung, Anzahl)
            jetzt_iso = datetime.now().isoformat()
            if not user.get("subscription_started"):
                user["subscription_started"] = jetzt_iso
            if not user.get("welcome_sent"):
                # erste Aktivierung -> als 1. Zahlung zählen
                user["last_payment"] = jetzt_iso
                user["subscription_renewals"] = int(user.get("subscription_renewals", 0)) + 1
            user.pop("cancelled_at", None)
            # Dank-Mail nur beim ersten Aktivieren dieses Abos (nicht bei jedem Reload).
            if not user.get("welcome_sent"):
                user["welcome_sent"] = True
                name = user.get("name","") or email.split("@")[0]
                plan_name = PLAN_NAMES.get(user.get("plan","starter"), user.get("plan","").capitalize())
                try:
                    _send_email(
                        to_email=email,
                        subject="Willkommen bei RECEIPTscann – Ihr Abo ist aktiv",
                        heading=f"Vielen Dank, {name}!",
                        intro=f"Ihr {plan_name}-Abo ist jetzt aktiv. Sie können sofort loslegen und Belege scannen.",
                        code="",
                        footer_note="Bei Fragen erreichen Sie unseren Support jederzeit über die App.",
                        content_html=(
                            '<div style="background:#f3f1fd;border:1px solid #e0daf9;border-radius:12px;padding:20px 22px;margin:0 0 22px;">'
                            f'<p style="margin:0 0 8px;font-size:15px;color:#3826b8;font-weight:600;">Ihr Plan: {plan_name}</p>'
                            '<p style="margin:0;font-size:14px;color:#4b5563;line-height:1.6;">Laden Sie Belege als Foto, PDF oder Excel hoch – die Erkennung liest alles automatisch aus.</p>'
                            '</div>'
                        ),
                    )
                except Exception:
                    pass
            USERS[email] = user   # dauerhaft speichern
        # Konnte nicht bestätigt werden (z. B. Stripe-Prüfung noch nicht durch)?
        # Dann NICHT aktivieren – der Webhook holt es gleich nach. Der Nutzer
        # sieht in dem Fall weiter die Zahlungsseite und kann neu laden.

    # Konto noch nicht bezahlt -> Zugang sperren, zur Zahlung schicken
    # (Lizenz-Nutzer, Admins/Superadmins, Mitarbeiter und Abo-Kunden mit aktivem
    #  Abo dürfen rein. Mitarbeiter haben kein eigenes Abo – es zählt das des Chefs.)
    is_staff = user.get("role") in ("admin","superadmin","support")
    is_employee = user.get("role") == "employee"
    if is_employee:
        # Mitarbeiter bekommen eine eigene, ganz einfache Seite (nur Scan + eigene Belege).
        boss = USERS.get(user.get("boss"), {}) or {}
        if boss.get("subscription_active") is False and boss.get("billing") != "license":
            return render_template("no_access.html", area="Firmen-Konto nicht aktiv"), 403
        boss_folders = FOLDERS.get(user.get("boss"), {}) or {}
        fid = user.get("employee_folder")
        folder_name = boss_folders.get(fid, {}).get("name") if fid else None
        return render_template("employee.html",
            user=user,
            receipts=[_receipt_public(r) for r in RECEIPTS.get(email, [])],
            folder_name=folder_name,
            company_name=(SETTINGS.get(user.get("boss"), {}) or {}).get("company", {}).get("name", ""))
    if user.get("subscription_active") is False and user.get("billing") != "license" and not is_staff:
        # Bevor wir jemanden aussperren: EINMAL bei Stripe prüfen, ob er in
        # Wirklichkeit doch bezahlt hat (Webhook/Redirect können mal verpassen).
        # Kleiner Abstand, damit wir Stripe bei ständigem Neuladen nicht überlasten.
        jetzt = datetime.now().timestamp()
        letzte = _ABO_CHECK_ZEIT.get(email, 0)
        if os.environ.get("STRIPE_SECRET_KEY", "").strip() and (jetzt - letzte) > 20:
            _ABO_CHECK_ZEIT[email] = jetzt
            if _stripe_abo_aktiv_fuer(email):
                user = USERS.get(email, user)   # ist jetzt aktiv -> reinlassen
        if user.get("subscription_active") is False:
            # War der Kunde schon mal aktiv? Dann Abo "beendet" -> Pläne zeigen.
            abo_beendet = bool(user.get("subscription_started") or user.get("cancelled_at")
                               or user.get("subscription_renewals"))
            return render_template("payment_required.html", user=user,
                                   plaene=_plan_auswahl(),
                                   abo_beendet=abo_beendet)

    # Fix missing receipts_limit (license users)
    if not user.get("receipts_limit"):
        plan = user.get("plan","starter")
        lim  = PLAN_LIMITS.get(plan,{})
        user["receipts_limit"] = lim.get("monthly",500) if isinstance(lim,dict) else (lim or 500)
        USERS[email] = user
    # Belege-Bereich gesperrt? -> aber Buchhaltung evtl. noch erlaubt
    if not _feature_on(email, "belege"):
        # Falls Belege aus, aber Rechnungen an -> dorthin leiten
        if _feature_on(email, "rechnungen"):
            return redirect(url_for("rechnungen_page"))
        if _feature_on(email, "finanzen"):
            return redirect(url_for("finanzen_page"))
        return render_template("no_access.html", area="Belege scannen"), 403

    # Belegliste zusammenstellen:
    #  - Chef sieht seine eigenen + die seiner Mitarbeiter (mit Namensvermerk)
    #  - Mitarbeiter sieht NUR seine eigenen
    own = [_receipt_public(r) for r in RECEIPTS.get(email, [])]
    if not is_employee:
        for emp in _employees_of(email):
            emp_name = (USERS.get(emp, {}) or {}).get("name", emp)
            for r in RECEIPTS.get(emp, []):
                pr = _receipt_public(r)
                pr["employee"] = emp_name        # woher der Beleg kommt
                pr["employee_email"] = emp
                own.append(pr)

    team_limit = 0 if is_employee else get_team_limit(user.get("plan","starter"))

    # Willkommens-Einleitung nur beim ALLERERSTEN Mal zeigen.
    # Wir merken sofort serverseitig "gesehen" – so kommt sie garantiert nur
    # einmal, auch wenn der Nutzer (z.B. auf dem Handy) die Seite neu lädt,
    # bevor der Klick auf "Überspringen/Speichern" durchgeht.
    _zeige_einleitung = (not user.get("welcome_seen")
                         and not is_employee
                         and user.get("role") == "user")
    if _zeige_einleitung:
        user["welcome_seen"] = True
        USERS[email] = user

    return render_template("dashboard.html", user=user,
        receipts=own,
        folders=FOLDERS.get(email,{}),
        features=_features_for(email),
        plan_price_text=_plan_price_text(user),
        abo=_abo_info(user),
        bild_warnung=_bild_warnung_info(email),
        show_welcome=_zeige_einleitung,
        is_employee=is_employee,
        team_limit=team_limit,
        must_change_password=user.get("must_change_password", False))

@app.route("/admin")
def admin():
    if "user" not in session:
        return redirect(url_for("login"))
    user = USERS.get(session["user"],{})
    role = user.get("role")
    if _is_creator(session["user"]):
        role = "superadmin"
    # Support darf rein (sieht aber nur den Support-Bereich, s. Template).
    if role not in ("admin","superadmin","support"):
        return redirect(url_for("dashboard"))
    return render_template("admin.html", user=user, all_users=USERS,
                           is_support_only=(role == "support"))

@app.route("/logout")
def logout():
    session.clear()
    # Nach dem Abmelden zur Anmeldung – nicht zur Werbe-Startseite.
    # (Sonst landet man auf dem Handy/in der App auf der Werbeseite.)
    resp = redirect(url_for("login"))
    return resp

@app.route("/sw.js")
def service_worker():
    """Der Service Worker muss vom Hauptverzeichnis kommen (nicht aus /static),
    sonst gilt er nur für einen Teil der Seite und Android bietet die
    Installation nicht an."""
    from flask import send_from_directory
    antwort = send_from_directory("static", "sw.js", mimetype="application/javascript")
    # Nie zwischenspeichern, damit Updates sofort ankommen
    antwort.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
    antwort.headers["Service-Worker-Allowed"] = "/"
    return antwort

@app.route("/manifest.json")
def manifest():
    """Beschreibt die App fürs Handy (Name, Symbol, Farben)."""
    from flask import send_from_directory
    return send_from_directory("static", "manifest.json", mimetype="application/manifest+json")

@app.route("/favicon.ico")
@app.route("/favicon.svg")
def favicon():
    """Das Tab-Icon (Favicon). Google nutzt es auch als Basis für das
    Logo in Suchergebnissen – ob und wann es dort erscheint, entscheidet Google."""
    from flask import send_from_directory
    return send_from_directory("static", "favicon.svg", mimetype="image/svg+xml")

@app.route("/favicon.png")
def favicon_png():
    from flask import send_from_directory
    return send_from_directory("static", "favicon.png", mimetype="image/png")

@app.route("/impressum")
def impressum_page():
    return render_template("legal.html", page="impressum")

@app.route("/datenschutz")
def datenschutz_page():
    return render_template("legal.html", page="datenschutz")

@app.route("/api/cancel-subscription", methods=["POST"])
def cancel_my_subscription():
    """Der Nutzer kündigt sein eigenes Abo. Zugang bleibt bis Zeitraumende,
    danach greift die Zahlungssperre. Es geht eine Bestätigungs-Mail raus."""
    email = _require_login()
    if not email:
        return jsonify({"error":"Nicht eingeloggt"}), 401
    user = USERS.get(email, {}) or {}
    if user.get("role") == "employee":
        return jsonify({"error":"Mitarbeiter haben kein eigenes Abo."}), 403
    if user.get("billing") == "license":
        return jsonify({"error":"Lizenz-Konten können nicht gekündigt werden."}), 400
    # Kündigung vormerken – Zugang bleibt bis zum Periodenende AKTIV.
    # Erst danach (siehe _lizenz_sperre/_abo_abgelaufen) wird gesperrt.
    user["cancelled_at"] = datetime.now().isoformat()
    user["cancel_at_period_end"] = True
    user["welcome_sent"] = False   # bei erneutem Abo wieder Willkommens-Mail
    USERS[email] = user

    aktiv_bis = None
    # Auch das ECHTE Stripe-Abo zum Periodenende kündigen (Stripe bucht dann
    # nicht mehr ab, lässt den Kunden aber bis Periodenende drin).
    stripe_sub = user.get("stripe_subscription")
    stripe_cust = user.get("stripe_customer")
    stripe_key = os.environ.get("STRIPE_SECRET_KEY", "").strip()
    if stripe_key:
        try:
            import stripe
            stripe.api_key = stripe_key
            # Falls die Abo-Nummer nicht gespeichert ist: bei Stripe über die
            # Kundennummer ODER die E-Mail das aktive Abo suchen.
            if not stripe_sub:
                def _finde_abo(cid):
                    for st in ("active", "trialing", "past_due"):
                        subs = stripe.Subscription.list(customer=cid, status=st, limit=1)
                        daten = subs.get("data", []) if isinstance(subs, dict) else subs.data
                        if daten:
                            d0 = daten[0]
                            return d0.get("id") if isinstance(d0, dict) else d0.id
                    return None
                if stripe_cust:
                    stripe_sub = _finde_abo(stripe_cust)
                if not stripe_sub:
                    kunden = stripe.Customer.list(email=email, limit=10)
                    liste = kunden.get("data", []) if isinstance(kunden, dict) else kunden.data
                    for k in liste:
                        cid = k.get("id") if isinstance(k, dict) else k.id
                        stripe_sub = _finde_abo(cid)
                        if stripe_sub: break
            if stripe_sub:
                # Zum Periodenende kündigen – Kunde behält Zugang bis dahin.
                sub = stripe.Subscription.modify(stripe_sub, cancel_at_period_end=True)
                # Enddatum (current_period_end) auslesen und merken
                ende_ts = (sub.get("current_period_end") if isinstance(sub, dict)
                           else getattr(sub, "current_period_end", None))
                if ende_ts:
                    aktiv_bis = datetime.fromtimestamp(int(ende_ts)).isoformat()
                u2 = USERS.get(email, {}) or {}
                u2["stripe_subscription"] = stripe_sub
                if aktiv_bis:
                    u2["subscription_period_end"] = aktiv_bis   # bis hierhin aktiv
                USERS[email] = u2
                print(f"[STRIPE] Abo zum Periodenende gekündigt: {email} (bis {aktiv_bis})")
            else:
                print(f"[STRIPE] Kein aktives Abo bei Stripe gefunden für {email}")
        except Exception as e:
            print(f"[STRIPE] Kündigung fehlgeschlagen ({email}): {e}")

    # Falls Stripe kein Datum lieferte: bleibt das evtl. schon bekannte
    # subscription_period_end bestehen; sonst wird ab jetzt gerechnet.
    if not aktiv_bis:
        aktiv_bis = user.get("subscription_period_end", "")

    # Bestätigungs-Mail
    name = user.get("name","") or email.split("@")[0]
    _send_email(
        to_email=email,
        subject="Ihre Kündigung bei RECEIPTscann",
        heading=f"Schade, dass Sie gehen, {name}.",
        intro="Ihr Abo wurde gekündigt. Ihr Zugang bleibt bis zum Ende des aktuellen Abrechnungszeitraums aktiv.",
        code="",
        footer_note="Sie können jederzeit wieder ein Abo abschließen. Wir würden uns freuen, Sie zurückzusehen.",
        content_html=(
            '<div style="background:#f7f8fa;border-radius:12px;padding:18px 20px;margin:0 0 22px;">'
            '<p style="margin:0;font-size:14px;color:#4b5563;line-height:1.6;">Falls Sie versehentlich gekündigt haben oder Fragen haben, schreiben Sie uns einfach über die App.</p>'
            '</div>'
        ),
    )
    return jsonify({"success":True})

@app.route("/api/stripe-webhook", methods=["POST"])
def stripe_webhook():
    """Empfängt Ereignisse von Stripe (Zahlung erfolgreich, Abo gekündigt,
    Zahlung fehlgeschlagen …) und hält die App damit synchron.

    Einrichtung bei Stripe: Dashboard -> Entwickler -> Webhooks -> Endpoint
    hinzufügen -> URL: https://IHRE-DOMAIN/api/stripe-webhook
    Dann das 'Signing secret' (beginnt mit whsec_) als Umgebungsvariable
    STRIPE_WEBHOOK_SECRET auf Railway hinterlegen."""
    payload = request.get_data()
    sig = request.headers.get("Stripe-Signature", "")
    secret = os.environ.get("STRIPE_WEBHOOK_SECRET", "").strip()

    try:
        import stripe
        if secret:
            # Sicher: Stripe-Signatur prüfen (verhindert gefälschte Anfragen)
            event = stripe.Webhook.construct_event(payload, sig, secret)
        else:
            # Ohne Secret: ungeprüft (nur zum Testen! Bitte Secret setzen.)
            event = json.loads(payload.decode())
    except Exception as e:
        print(f"[STRIPE WEBHOOK] Signatur/Format ungültig: {e}")
        return jsonify({"error": "ungültig"}), 400

    typ = event.get("type", "")
    obj = (event.get("data", {}) or {}).get("object", {}) or {}

    def _finde_email():
        """Den App-Nutzer zum Stripe-Ereignis finden."""
        md = obj.get("metadata", {}) or {}
        if md.get("app_email"):
            return md["app_email"].lower()
        if obj.get("client_reference_id"):
            return obj["client_reference_id"].lower()
        # E-Mail über die Kundennummer suchen (falls wir sie gespeichert haben)
        cust = obj.get("customer")
        if cust:
            for k in USERS.keys():
                if (USERS.get(k, {}) or {}).get("stripe_customer") == cust:
                    return k
        # Notfalls über die E-Mail-Adresse
        em = obj.get("customer_email") or (obj.get("customer_details", {}) or {}).get("email")
        return em.lower() if em else None

    # ── Zahlung abgeschlossen -> Abo aktivieren, Stripe-IDs + Daten merken ──
    if typ == "checkout.session.completed":
        email = _finde_email()
        if email and email in USERS:
            u = USERS[email]
            u["subscription_active"] = True
            jetzt = datetime.now().isoformat()
            if not u.get("subscription_started"):
                u["subscription_started"] = jetzt      # erster Abo-Beginn
            u["last_payment"] = jetzt                   # letzte Zahlung
            u["subscription_renewals"] = int(u.get("subscription_renewals", 0)) + 1
            u.pop("cancelled_at", None)                 # evtl. alte Kündigung entfernen
            u.pop("payment_problem", None)
            if obj.get("customer"):     u["stripe_customer"] = obj["customer"]
            if obj.get("subscription"): u["stripe_subscription"] = obj["subscription"]
            USERS[email] = u
            print(f"[STRIPE] Abo aktiviert: {email}")

    # ── Verlängerung / weitere Zahlung -> zählen + nächstes Ende merken ──
    elif typ in ("invoice.payment_succeeded", "invoice.paid"):
        email = _finde_email()
        if email and email in USERS:
            u = USERS[email]
            u["subscription_active"] = True
            u["last_payment"] = datetime.now().isoformat()
            u["subscription_renewals"] = int(u.get("subscription_renewals", 0)) + 1
            u.pop("payment_problem", None)
            # Nächstes Abrechnungsende (falls Stripe es mitschickt)
            try:
                zeilen = ((obj.get("lines", {}) or {}).get("data", []) or [])
                ende = None
                for z in zeilen:
                    p = (z.get("period", {}) or {})
                    if p.get("end"):
                        ende = p["end"]
                if ende:
                    u["subscription_period_end"] = datetime.fromtimestamp(int(ende)).isoformat()
            except Exception:
                pass
            USERS[email] = u
            print(f"[STRIPE] Verlängerung gezahlt: {email}")

    # ── Abo gekündigt/beendet (auch direkt bei Stripe) -> Zugang sperren ──
    elif typ == "customer.subscription.deleted":
        email = _finde_email()
        if email and email in USERS:
            u = USERS[email]
            u["subscription_active"] = False
            u["cancelled_at"] = datetime.now().isoformat()
            u["welcome_sent"] = False
            USERS[email] = u
            print(f"[STRIPE] Abo beendet: {email}")

    # ── Zahlung fehlgeschlagen (z.B. Karte abgelaufen) ──
    elif typ == "invoice.payment_failed":
        email = _finde_email()
        if email and email in USERS:
            u = USERS[email]
            u["payment_problem"] = True
            USERS[email] = u
            print(f"[STRIPE] Zahlung fehlgeschlagen: {email}")

    # Andere Ereignisse ignorieren wir bewusst.
    return jsonify({"received": True})

@app.route("/api/admin/send-mail", methods=["POST"])
def admin_send_mail():
    """Admin/Superadmin schickt einem Nutzer direkt aus der App eine E-Mail
    (ohne eigenes Postfach). Die Mail kommt im RECEIPTscann-Design an."""
    if not is_admin():
        return jsonify({"error":"Nur Admin/Superadmin dürfen Mails senden."}), 403
    data = request.get_json() or {}
    to_email = (data.get("email") or "").strip().lower()
    betreff  = (data.get("subject") or "").strip()[:150]
    text     = (data.get("message") or "").strip()
    if to_email not in USERS:
        return jsonify({"error":"Empfänger nicht gefunden."}), 404
    if len(text) < 2:
        return jsonify({"error":"Bitte einen Text eingeben."}), 400
    if not betreff:
        betreff = "Nachricht von RECEIPTscann"
    text = text[:6000]

    name = (USERS.get(to_email, {}) or {}).get("name","") or to_email.split("@")[0]
    ok = _send_email(
        to_email=to_email,
        subject=betreff,
        heading=f"Hallo {name},",
        intro="",
        code="",
        footer_note="Diese Nachricht wurde vom RECEIPTscann-Team gesendet.",
        content_html=f'<div style="font-size:14.5px;color:#374151;line-height:1.7;white-space:pre-wrap">{_html_escape(text)}</div>',
    )
    return jsonify({"success":True, "sent": bool(ok)})

# ── Stripe Checkout ──────────────────────────────────────────────

@app.route("/api/plans", methods=["GET"])
def api_plans():
    """Aktuelle Pläne + Preise (aus dem Panel) für das Upgrade-Fenster.
    Zeigt für jeden Plan den Preis und – falls gerade eine Rabatt-Aktion läuft,
    die den Nutzer betrifft – den rabattierten Preis."""
    email = _require_login()
    if not email:
        return jsonify({"error":"Nicht eingeloggt"}), 401
    limits, prices = get_pricing()
    user = USERS.get(email, {}) or {}
    d = _discount_applies_to(email, "monthly")   # Rabatt für Monatsabo?
    out = []
    for plan in ("starter","pro","business"):
        m = prices[plan]["monthly"]
        m_final = apply_discount(m, d) if d else m
        out.append({
            "plan":       plan,
            "name":       PLAN_NAMES.get(plan, plan.capitalize()),
            "limit":      limits[plan]["monthly"],
            "limit_label": limit_label(limits[plan]["monthly"], "Monat"),
            "price":      m/100.0,
            "price_final": m_final/100.0,
            "discounted": bool(d) and m_final != m,
        })
    return jsonify({
        "plans": out,
        "current": user.get("plan", "starter"),
        "discount_percent": int(d["percent"]) if d else 0,
    })

def _stripe_zahlung_bestaetigt(session_id, email):
    """Fragt bei Stripe nach, ob die Checkout-Sitzung wirklich bezahlt wurde
    UND zu diesem Nutzer gehört. Gibt True nur bei bestätigter Zahlung zurück.

    So kann niemand sein Abo durch bloßes Aufrufen von '?payment=success'
    freischalten – die Bestätigung kommt von Stripe, nicht aus der URL."""
    session_id = (session_id or "").strip()
    email = (email or "").strip().lower()
    if not session_id or not email:
        return False
    stripe_key = os.environ.get("STRIPE_SECRET_KEY", "").strip()
    if not stripe_key:
        # Ohne Stripe-Schlüssel können wir nicht prüfen -> nicht aktivieren.
        return False
    try:
        import stripe
        stripe.api_key = stripe_key
        sess = stripe.checkout.Session.retrieve(session_id)
        # Checkout muss ABGESCHLOSSEN und bezahlt sein.
        # Wichtig bei Abos (subscription): der zuverlässige Wert ist status=="complete".
        # payment_status kann bei Abos "paid" ODER "no_payment_required" sein.
        status = (sess.get("status") or "").lower()
        pay    = (sess.get("payment_status") or "").lower()
        bezahlt = (status == "complete") and (pay in ("paid", "no_payment_required", ""))
        # Falls status leer ist (ältere API), notfalls auf payment_status zurückfallen
        if not status and pay == "paid":
            bezahlt = True
        if not bezahlt:
            print(f"[STRIPE VERIFY] noch nicht bezahlt: status={status} payment={pay}")
            return False
        # Gehört die Sitzung zu diesem Nutzer? (Schutz gegen fremde Session-IDs)
        md = sess.get("metadata", {}) or {}
        ref = (sess.get("client_reference_id") or md.get("app_email") or "").lower()
        cust_mail = (sess.get("customer_email")
                     or (sess.get("customer_details", {}) or {}).get("email") or "").lower()
        # Passt, wenn die E-Mail übereinstimmt – oder wenn die Sitzung gar keine
        # E-Mail trägt (die Session-ID selbst ist schon ein starkes Geheimnis).
        gehoert = (email == ref) or (email == cust_mail) or (not ref and not cust_mail)
        if not gehoert:
            print(f"[STRIPE VERIFY] E-Mail passt nicht: app={email} ref={ref} cust={cust_mail}")
            return False
        # Stripe-IDs merken (für spätere Kündigung/Zuordnung)
        u = USERS.get(email)
        if u:
            if sess.get("customer"):     u["stripe_customer"] = sess["customer"]
            if sess.get("subscription"): u["stripe_subscription"] = sess["subscription"]
            USERS[email] = u
        return True
    except Exception as e:
        print(f"[STRIPE VERIFY] {e}")
        return False

def _stripe_abo_aktiv_fuer(email):
    """Zentrale, zuverlässige Prüfung: Hat dieser Nutzer bei Stripe ein AKTIVES
    Abo? Sucht über die gespeicherte Kundennummer ODER über die E-Mail-Adresse.
    Wenn ja: schaltet den Nutzer frei und merkt sich Kunden-/Abo-Nummer.
    Gibt True zurück, wenn ein aktives Abo gefunden und der Nutzer aktiviert wurde."""
    email = (email or "").strip().lower()
    if not email:
        return False
    stripe_key = os.environ.get("STRIPE_SECRET_KEY", "").strip()
    if not stripe_key:
        return False
    try:
        import stripe
        stripe.api_key = stripe_key
        u = USERS.get(email, {}) or {}
        gefunden_cust = u.get("stripe_customer")
        gefunden_sub  = None

        def _erstes_aktives_abo(cid):
            """Gibt die ID des ersten aktiven/im-Test befindlichen Abos zurück."""
            for st in ("active", "trialing", "past_due"):
                subs = stripe.Subscription.list(customer=cid, status=st, limit=1)
                daten = subs.get("data", []) if isinstance(subs, dict) else subs.data
                if daten:
                    d0 = daten[0]
                    return d0.get("id") if isinstance(d0, dict) else d0.id
            return None

        # 1) Über gespeicherte Kundennummer
        if gefunden_cust:
            gefunden_sub = _erstes_aktives_abo(gefunden_cust)
        # 2) Sonst Kunde(n) über die E-Mail suchen
        if not gefunden_sub:
            kunden = stripe.Customer.list(email=email, limit=10)
            liste = kunden.get("data", []) if isinstance(kunden, dict) else kunden.data
            for k in liste:
                cid = k.get("id") if isinstance(k, dict) else k.id
                sub = _erstes_aktives_abo(cid)
                if sub:
                    gefunden_cust = cid; gefunden_sub = sub; break

        if gefunden_sub:
            u = USERS.get(email, u)
            u["subscription_active"] = True
            if gefunden_cust: u["stripe_customer"] = gefunden_cust
            u["stripe_subscription"] = gefunden_sub
            if u.get("pending_limit"):
                u["receipts_limit"] = u["pending_limit"]
            if not u.get("subscription_started"):
                u["subscription_started"] = datetime.now().isoformat()
            u.pop("cancelled_at", None)
            u.pop("payment_problem", None)
            USERS[email] = u
            print(f"[STRIPE] aktives Abo gefunden & freigeschaltet: {email}")
            return True
        return False
    except Exception as e:
        print(f"[STRIPE ABO-CHECK] {e}")
        return False

@app.route("/api/recheck-payment", methods=["POST"])
def recheck_payment():
    """Selbstheilung: Fragt bei Stripe nach, ob der eingeloggte Nutzer ein
    AKTIVES Abo hat – und schaltet ihn dann frei. Damit kommt ein Kunde, der
    bezahlt hat, auch dann rein, wenn die automatische Bestätigung mal hakt."""
    email = _require_login()
    if not email:
        return jsonify({"success":False,"message":"Nicht eingeloggt."}), 401
    u = USERS.get(email)
    if not u:
        return jsonify({"success":False,"message":"Benutzer nicht gefunden."}), 404
    # Schon aktiv? Dann direkt durchlassen.
    if u.get("subscription_active") is True or u.get("billing") == "license":
        return jsonify({"success":True,"active":True})
    stripe_key = os.environ.get("STRIPE_SECRET_KEY","").strip()
    if not stripe_key:
        return jsonify({"success":False,"message":"Zahlung kann gerade nicht geprüft werden. Bitte später erneut versuchen."}), 503
    # Zentrale Prüfung: bei Stripe nach aktivem Abo fragen (über Kundennr. oder E-Mail)
    if _stripe_abo_aktiv_fuer(email):
        return jsonify({"success":True,"active":True})
    return jsonify({"success":True,"active":False,
                    "message":"Wir konnten noch keine abgeschlossene Zahlung finden. Falls Sie gerade bezahlt haben, bitte 1–2 Minuten warten und erneut prüfen."})

@app.route("/api/create-checkout", methods=["POST"])
def create_checkout():
    data    = request.get_json()
    plan    = data.get("plan","starter")
    billing = data.get("billing","monthly")
    email   = data.get("email","") or (session.get("user",""))

    stripe_key = os.environ.get("STRIPE_SECRET_KEY","").strip()
    if not stripe_key:
        return jsonify({"error":"Stripe nicht konfiguriert."}), 500

    try:
        import stripe
        stripe.api_key = stripe_key
        _limits, _prices = get_pricing()
        amount   = _prices.get(plan,{}).get(billing, 699)
        # Rabatt anwenden – abhängig von Monat/Jahr (getrennt steuerbar).
        # Sonst zeigt die Seite einen Rabatt, aber es wird der volle Preis abgebucht.
        _d = _discount_applies_to(email, billing)
        if _d:
            amount = apply_discount(amount, _d)
        interval = "year" if billing == "yearly" else "month"
        base_url = request.host_url.rstrip("/")
        checkout = stripe.checkout.Session.create(
            payment_method_types=["card"],
            line_items=[{
                "price_data":{
                    "currency":"eur",
                    "product_data":{"name":f"RECEIPTscann {PLAN_NAMES.get(plan,'Starter')} ({'Jährlich' if billing=='yearly' else 'Monatlich'})"},
                    "unit_amount":amount,
                    "recurring":{"interval":interval},
                },
                "quantity":1,
            }],
            mode="subscription",
            success_url=base_url+"/dashboard?payment=success&session_id={CHECKOUT_SESSION_ID}",
            cancel_url=base_url+"/dashboard?payment=cancelled",
            customer_email=email or None,
            # Wichtig für Webhooks: so findet Stripe später wieder den richtigen Nutzer.
            client_reference_id=email or None,
            metadata={"app_email": email or "", "plan": plan, "billing": billing},
            subscription_data={"metadata": {"app_email": email or ""}},
        )
        return jsonify({"url":checkout.url})
    except Exception as e:
        return jsonify({"error":str(e)}), 500

def _img_key(email, rid):
    """Schlüssel für das Original-Bild eines Belegs."""
    return f"{email}:{rid}"

# ── Automatische Bild-Löschung (spart Speicher/Kosten) ──────────────
_DEFAULT_BILD_LOESCHUNG = {
    "active":        False,   # An/Aus – nur der Admin schaltet das
    "tage":          30,      # Bilder älter als X Tage werden gelöscht
    "warnung_tage":  5,       # so viele Tage vorher wird gewarnt
}
_BILD_AUFRAEUM_ZEIT = {}      # email -> letzter Aufräum-Zeitpunkt (Cooldown)
_BILD_WARN_MAIL = {}          # email -> Datum der letzten Warn-Mail (nur 1x/Zyklus)

def _bild_loeschung_cfg():
    cfg = CONFIG.get("bild_loeschung", {}) or {}
    out = dict(_DEFAULT_BILD_LOESCHUNG)
    for k in out:
        if k in cfg:
            out[k] = cfg[k]
    return out

def _bild_loeschung_aktiv_fuer(email):
    """Gilt die Bild-Löschung für diesen Nutzer? (aktiv + NICHT Business)"""
    cfg = _bild_loeschung_cfg()
    if not cfg.get("active"):
        return False
    u = USERS.get(email, {}) or {}
    # Business ist ausgenommen. Mitarbeiter folgen dem Plan des Chefs.
    plan = u.get("plan", "starter")
    if _is_employee(email):
        plan = (USERS.get(_boss_of(email), {}) or {}).get("plan", plan)
    if plan == "business":
        return False
    return True

def _bild_alter_tage(r):
    """Alter eines Belegbildes in Tagen (nach scanned_at)."""
    ts = r.get("scanned_at") or ""
    try:
        return (datetime.now() - datetime.fromisoformat(ts)).days
    except Exception:
        return 0

def _bilder_aufraeumen(email):
    """Löscht Bilder, die älter als die eingestellte Frist sind – aber NUR die
    Bilddaten. Die Belegdaten (Betrag, Datum) bleiben erhalten. Business ist
    ausgenommen. Gibt Anzahl gelöschter Bilder zurück."""
    if not _bild_loeschung_aktiv_fuer(email):
        return 0
    cfg = _bild_loeschung_cfg()
    grenze = int(cfg.get("tage", 30))
    recs = RECEIPTS.get(email, [])
    geloescht = 0
    geaendert = False
    for r in recs:
        if not r.get("has_original"):
            continue
        if _bild_alter_tage(r) >= grenze:
            rid = r.get("id")
            del RECEIPT_IMAGES[_img_key(email, rid)]   # nur das Bild
            r["has_original"] = False
            r["bild_geloescht"] = True                 # Vermerk für die Anzeige
            geloescht += 1
            geaendert = True
    if geaendert:
        RECEIPTS[email] = recs
    return geloescht

def _bild_warnung_info(email):
    """Infos für den Warn-Hinweis: wie viele Bilder werden bald gelöscht und
    ab wann. Gibt dict zurück (oder None, wenn nichts ansteht)."""
    if not _bild_loeschung_aktiv_fuer(email):
        return None
    cfg = _bild_loeschung_cfg()
    grenze = int(cfg.get("tage", 30))
    warn = int(cfg.get("warnung_tage", 5))
    recs = RECEIPTS.get(email, [])
    bald = 0
    frühestes_lösch_datum = None
    for r in recs:
        if not r.get("has_original"):
            continue
        alter = _bild_alter_tage(r)
        if alter >= (grenze - warn):
            bald += 1
            try:
                lösch = datetime.fromisoformat(r.get("scanned_at")) + timedelta(days=grenze)
                if frühestes_lösch_datum is None or lösch < frühestes_lösch_datum:
                    frühestes_lösch_datum = lösch
            except Exception:
                pass
    if bald <= 0:
        return None
    return {
        "anzahl": bald,
        "loesch_datum": frühestes_lösch_datum.strftime("%d.%m.%Y") if frühestes_lösch_datum else "",
        "tage": grenze,
    }

def _receipt_public(r):
    """Beleg für die Anzeige – OHNE Bilddaten.
    Bilder liegen in einem eigenen Store und werden nur auf Klick geladen
    (über /api/receipts/<id>/original)."""
    out = {k: v for k, v in r.items() if k != "original"}
    # 'original' kann bei älteren Belegen noch direkt im Beleg stecken
    out["has_original"] = bool(r.get("has_original")) or bool(r.get("original"))
    return out

@app.route("/api/receipts/<int:rid>/original")
def receipt_original(rid):
    """Liefert das Original (Bild oder PDF) eines Belegs zum Ansehen."""
    email = _require_login()
    if not email: return jsonify({"error":"Nicht eingeloggt"}), 401
    if not _feature_on(email, "belege"):
        return jsonify({"error":"Kein Zugriff auf Belege"}), 403

    # Optional: von welchem Mitarbeiter stammt der Beleg? (löst ID-Kollisionen,
    # da Chef und Mitarbeiter unabhängig bei 1 zu zählen beginnen.)
    von_emp = (request.args.get("emp") or "").strip().lower()
    rec = None
    besitzer = email
    if von_emp and not _is_employee(email):
        # Nur erlaubt, wenn es wirklich ein eigener Mitarbeiter ist
        if _boss_of(von_emp) == email:
            rec = next((r for r in RECEIPTS.get(von_emp, []) if r.get("id") == rid), None)
            besitzer = von_emp
    if not rec:
        # Im eigenen Konto suchen
        rec = next((r for r in RECEIPTS.get(email, []) if r.get("id") == rid), None)
        besitzer = email
    if not rec and not _is_employee(email):
        # Als Rückfall in den Mitarbeiter-Konten suchen
        for emp in _employees_of(email):
            treffer = next((r for r in RECEIPTS.get(emp, []) if r.get("id") == rid), None)
            if treffer:
                rec = treffer
                besitzer = emp
                break
    if not rec:
        return jsonify({"error":"Beleg nicht gefunden"}), 404
    # Bild liegt im eigenen Store – unter der E-Mail des BESITZERS (Chef oder Mitarbeiter)
    data_url = RECEIPT_IMAGES.get(_img_key(besitzer, rid))
    if not data_url:
        data_url = rec.get("original")
    if not data_url:
        return jsonify({"error":"Für diesen Beleg wurde kein Original gespeichert."}), 404
    return jsonify({
        "original": data_url,
        "kind":     rec.get("original_kind","image"),
        "filename": rec.get("filename",""),
        "vendor":   rec.get("vendor",""),
        "date":     rec.get("date",""),
    })

# ── API: Scan ────────────────────────────────────────────────────

def _build_original_preview(file_bytes, is_pdf, is_excel):
    """Erzeugt das zu speichernde Original (als Data-URL) für die Beleg-Ansicht.
    Bilder werden verkleinert, damit die Datenbank nicht zu groß wird.
    Gibt (data_url, kind) zurück – kind: 'image' | 'pdf' | None."""
    try:
        if is_excel:
            return None, None          # Excel hat kein sinnvolles Vorschaubild
        if is_pdf:
            # PDF nur speichern, wenn nicht zu groß (sonst wird die DB zu schwer)
            if len(file_bytes) > 4 * 1024 * 1024:
                return None, None
            b64 = base64.standard_b64encode(file_bytes).decode("utf-8")
            return "data:application/pdf;base64," + b64, "pdf"
        # Bild: verkleinern + als JPEG speichern
        from PIL import Image, ImageOps
        import io as _io
        img = Image.open(_io.BytesIO(file_bytes))
        img = ImageOps.exif_transpose(img)      # Handy-Drehung berücksichtigen
        if img.mode in ("RGBA", "P", "LA"):
            img = img.convert("RGB")
        img.thumbnail((1600, 1600))             # max. Kantenlänge 1600 px
        buf = _io.BytesIO()
        img.save(buf, format="JPEG", quality=82, optimize=True)
        b64 = base64.standard_b64encode(buf.getvalue()).decode("utf-8")
        return "data:image/jpeg;base64," + b64, "image"
    except Exception:
        # Vorschau ist ein Extra – schlägt sie fehl, wird der Beleg trotzdem gespeichert
        return None, None

def _json_aus_antwort(raw):
    """Zieht ein JSON-Objekt aus der KI-Antwort – egal ob sauber, in
    ```json-Blöcken oder mit Text drumherum. Gibt dict oder None zurück.
    Kleinere Modelle (Haiku) schreiben manchmal Text um das JSON herum;
    das darf den Scan nicht scheitern lassen."""
    if not raw:
        return None
    raw = raw.strip()
    # 1) Direkt versuchen
    try:
        d = json.loads(raw)
        if isinstance(d, dict):
            return d
    except Exception:
        pass
    # 2) Code-Fences ```json ... ``` auswerten
    if "```" in raw:
        for teil in raw.split("```"):
            t = teil.strip()
            if t.lower().startswith("json"):
                t = t[4:].strip()
            if t.startswith("{"):
                try:
                    d = json.loads(t)
                    if isinstance(d, dict):
                        return d
                except Exception:
                    raw = t  # weiter unten mit Ausschneiden versuchen
                    break
    # 3) Ersten { ... letzten } herausschneiden (Text davor/danach ignorieren)
    start = raw.find("{")
    end   = raw.rfind("}")
    if start != -1 and end != -1 and end > start:
        kern = raw[start:end+1]
        try:
            d = json.loads(kern)
            if isinstance(d, dict):
                return d
        except Exception:
            # 4) Häufige Kleinigkeiten reparieren (Zeilenumbrüche, abschließende Kommas)
            try:
                import re as _re
                kern2 = _re.sub(r",\s*([}\]])", r"\1", kern)   # trailing commas
                d = json.loads(kern2)
                if isinstance(d, dict):
                    return d
            except Exception:
                pass
    return None

@app.route("/api/scan", methods=["POST"])
def scan_receipt():
    if "user" not in session:
        return jsonify({"error":"Nicht eingeloggt"}), 401
    email = session["user"]
    if not _feature_on(email, "belege"):
        return jsonify({"error":"Kein Zugriff auf Belege"}), 403
    user  = USERS.get(email)
    if not user:
        return jsonify({"error":"Benutzer nicht gefunden"}), 401
    # Bei Mitarbeitern zählt das Firmen-Abo des Chefs, nicht das eigene.
    quota_email = _boss_of(email) if _is_employee(email) else email
    quota_user  = USERS.get(quota_email, user)
    quota_plan  = quota_user.get("plan", "starter")
    if quota_user.get("subscription_active") is False and quota_user.get("billing") != "license":
        return jsonify({"error":"payment_required","message":"Das Firmen-Konto ist nicht aktiv. Bitte den Administrator informieren." if _is_employee(email) else "Bitte schließen Sie zuerst Ihre Zahlung ab."}), 403

    # Bei Business zeigen wir "Unbegrenzt", intern gibt es aber ein Limit.
    # Wird es erreicht, KEIN "Limit erreicht", sondern eine neutrale Support-Meldung.
    _ist_business = (quota_plan == "business")
    def _limit_antwort(technischer_grund):
        if _ist_business:
            return jsonify({"error":"contact_support",
                "message":"Es ist ein Fehler aufgetreten. Bitte kontaktieren Sie den Support."}), 403
        return jsonify({"error":"limit_reached",
            "message":"Das Beleg-Limit ist erreicht." if _is_employee(email)
                      else "Ihr Beleg-Limit ist erreicht. Bitte upgraden Sie Ihren Plan um weiter zu scannen."}), 403

    # 1. Monats-/Gesamtlimit (das bestehende)
    if quota_user.get("receipts_used", 0) >= quota_user.get("receipts_limit", 0):
        return _limit_antwort("monat")

    # 2. Tages-Limit fürs Konto (0 = aus)
    daily = get_extra_limit("daily", quota_plan)
    if daily and _scanned_today(quota_email) >= daily:
        return _limit_antwort("tag")

    # 3. Mitarbeiter-Limits (nur wenn ein Mitarbeiter scannt)
    if _is_employee(email):
        # a) pro Mitarbeiter pro Tag
        emp_daily = get_extra_limit("employee_daily", quota_plan)
        if emp_daily and _scanned_today(email) >= emp_daily:
            return jsonify({"error":"limit_reached",
                "message":"Ihr Tageslimit ist erreicht. Bitte morgen weiterscannen oder den Chef informieren."}), 403
        # b) fürs ganze Team pro Tag
        team_daily = get_extra_limit("team_daily", quota_plan)
        if team_daily:
            team_heute = _scanned_today(quota_email) + sum(_scanned_today(e) for e in _employees_of(quota_email))
            if team_heute >= team_daily:
                return jsonify({"error":"limit_reached",
                    "message":"Das Tageslimit Ihres Teams ist erreicht. Bitte morgen weiterscannen."}), 403

    file = request.files.get("file")
    if not file:
        return jsonify({"error":"Keine Datei hochgeladen"}), 400

    fname = (file.filename or "").lower()
    mt    = (file.content_type or "").lower()

    # Sicherheit: Nur erlaubte Dateitypen zulassen (keine .exe, .html, .js, .php usw.)
    erlaubte_endungen = (".jpg",".jpeg",".png",".gif",".webp",".pdf",".xlsx",".xls")
    if not fname.endswith(erlaubte_endungen):
        return jsonify({"error":"Dateityp nicht erlaubt. Nur Bilder (JPG/PNG), PDF oder Excel."}), 400

    api_key = get_api_key()
    if not api_key.startswith("sk-"):
        return jsonify({"error":"API Key fehlt. Bitte in Railway Variables prüfen."}), 500

    # Dateigröße prüfen (max 30 MB, wegen 32 MB API-Limit + base64-Aufblähung)
    file_bytes = file.read()
    size_mb = len(file_bytes) / (1024 * 1024)
    if size_mb > 30:
        return jsonify({"error":f"Datei zu groß ({size_mb:.0f} MB). Maximal 30 MB erlaubt."}), 400

    # Prompt für die KI (einheitlich für alle Dateitypen)
    scan_prompt = (
        'Du bist ein sorgfältiger Beleg-Leser für eine Buchhaltung. '
        'Vor dir ist ein Beleg, eine Rechnung oder ein Kassenzettel (evtl. mehrseitig, '
        'evtl. schräg fotografiert, unscharf, verknittert oder HANDSCHRIFTLICH). '
        'Lies ALLE Angaben so genau wie möglich – auch handgeschriebene Zahlen und Texte. '
        'Nimm dir Zeit, Ziffern nicht zu verwechseln (z.B. 0/6/8, 1/7). '
        'Wenn mehrere Belege enthalten sind, nimm den Gesamtbetrag des ersten/größten. '
        'Erkenne den Gesamtbetrag (Summe/Total/Brutto), den Nettobetrag und die MwSt/USt. '
        'Wenn nur der Brutto-Gesamtbetrag klar ist, trage ihn in "total" ein und schätze '
        'net und vat NICHT wild – setze sie notfalls auf 0. '
        'Antworte AUSSCHLIESSLICH mit einem einzigen JSON-Objekt. '
        'KEIN Fließtext, KEINE Erklärung, KEIN Markdown, KEINE Code-Blöcke davor oder danach. '
        'Genau dieses Format: '
        '{"vendor":"Firmenname","date":"TT.MM.JJJJ","doc_number":"Rechnungs- oder Belegnummer vom Beleg",'
        '"net":0.0,"vat":0.0,"total":0.0,'
        '"category":"Kraftstoff oder KFZ oder Einkauf oder Material oder Gastronomie oder Büro oder Reise oder Sonstiges",'
        '"currency":"EUR"}. '
        'Bei doc_number die Rechnungsnummer/Belegnummer/Quittungsnummer eintragen, die auf dem Beleg steht '
        '(z.B. "RE-2026-0815" oder "12345"). Falls keine erkennbar ist, leeren Text "" setzen. '
        'Bei vendor den Firmen-/Ladennamen; falls unklar, das am besten Lesbare. '
        'Zahlen als Dezimalzahl mit Punkt (z.B. 19.90), ohne Währungssymbol, ohne Tausenderpunkt.'
    )

    try:
        cl = anthropic.Anthropic(api_key=api_key)

        # ── Inhaltsblock je nach Dateityp bestimmen ──────────────
        is_pdf   = fname.endswith(".pdf")  or "pdf" in mt
        is_excel = fname.endswith((".xlsx",".xls")) or "spreadsheet" in mt or "excel" in mt
        is_image = fname.endswith((".jpg",".jpeg",".png",".gif",".webp")) or mt.startswith("image/")

        if is_excel:
            # Excel wird serverseitig ausgelesen und als Text geschickt
            import openpyxl
            wb = openpyxl.load_workbook(BytesIO(file_bytes), data_only=True)
            text_rows = []
            for ws in wb.worksheets:
                text_rows.append(f"--- Tabelle: {ws.title} ---")
                for row in ws.iter_rows(values_only=True):
                    cells = [str(c) for c in row if c is not None]
                    if cells:
                        text_rows.append(" | ".join(cells))
            excel_text = "\n".join(text_rows[:400])  # erste 400 Zeilen reichen
            content = [{"type":"text","text": scan_prompt + "\n\nInhalt der Excel-Datei:\n" + excel_text}]

        elif is_pdf:
            # PDF als Dokument-Block (kann mehrseitig / groß sein)
            b64 = base64.standard_b64encode(file_bytes).decode("utf-8")
            content = [
                {"type":"document","source":{"type":"base64","media_type":"application/pdf","data":b64}},
                {"type":"text","text": scan_prompt}
            ]

        else:
            # Standard: Bild (JPG, PNG, ...). Auch große Fotos/Blätter gehen.
            b64 = base64.standard_b64encode(file_bytes).decode("utf-8")
            media = mt if mt.startswith("image/") else "image/jpeg"
            content = [
                {"type":"image","source":{"type":"base64","media_type":media,"data":b64}},
                {"type":"text","text": scan_prompt}
            ]

        # Beleg lesen: erst mit dem Modell des Plans (z.B. Haiku bei Starter).
        # Klappt das nicht (Modell-Fehler ODER unlesbare Antwort), wird der Beleg
        # AUTOMATISCH nochmal mit einem zuverlässigeren Modell (Sonnet) gelesen.
        # So bekommt auch ein Starter-Kunde sein Ergebnis, wenn Haiku mal patzt.
        primaer_modell  = get_scan_model(quota_plan)
        fallback_modell = "claude-sonnet-5"

        def _einmal_lesen(modell):
            m = cl.messages.create(
                model=modell, max_tokens=1024,
                messages=[{"role":"user","content":content}]
            )
            roh = ""
            for block in (m.content or []):
                t = getattr(block, "text", None)
                if t: roh += t
            return _json_aus_antwort((roh or "").strip()), (roh or "").strip()

        d = None; raw = ""
        try:
            d, raw = _einmal_lesen(primaer_modell)
        except Exception as e_primaer:
            print(f"[SCAN] Primärmodell {primaer_modell} Fehler: {e_primaer}")
            d = None
            letzter_api_fehler = e_primaer
        # Fallback, wenn nötig und ein anderes Modell verfügbar ist
        if d is None and fallback_modell != primaer_modell:
            try:
                d, raw = _einmal_lesen(fallback_modell)
                if d is not None:
                    print(f"[SCAN] Fallback auf {fallback_modell} war erfolgreich")
            except Exception as e_fb:
                print(f"[SCAN] Fallback {fallback_modell} Fehler: {e_fb}")
                # Beide Modelle mit Ausnahme gescheitert -> weiterreichen für klare Meldung
                raise e_fb

        if d is None:
            print(f"[SCAN] Antwort ohne JSON (beide Modelle): {raw[:200]}")
            return jsonify({"error":"Der Beleg konnte nicht sicher gelesen werden. Bitte ein schärferes Foto oder eine klarere Datei versuchen."}), 422
        preview, preview_kind = _build_original_preview(file_bytes, is_pdf, is_excel)
        recs = RECEIPTS.get(email, [])
        # Eindeutige ID: höchste vorhandene + 1.
        # (Vorher: len(recs)+1 – nach dem Löschen eines Belegs konnte dieselbe
        #  ID zweimal vergeben werden und Bilder wären vertauscht worden.)
        new_id = max([r.get("id", 0) for r in recs], default=0) + 1
        # Mitarbeiter-Belege bekommen den zugewiesenen Ordner (falls gesetzt)
        emp_folder = user.get("employee_folder") if _is_employee(email) else None
        receipt = {
            "id": new_id,
            "vendor":   d.get("vendor","Unbekannt"),
            "date":     d.get("date",""),
            "doc_number": (str(d.get("doc_number","")).strip()[:50]),  # Belegnr. vom Beleg
            "net":      d.get("net",0),
            "vat":      d.get("vat",0),
            "total":    d.get("total",0),
            "category": d.get("category","Sonstiges"),
            "currency": d.get("currency","EUR"),
            "source":   ("PDF" if is_pdf else "Excel" if is_excel else "Bild"),
            "scanned_at": datetime.now().isoformat(),
            "folder_id": emp_folder,
            "original_kind": preview_kind,     # 'image' oder 'pdf'
            "filename":      file.filename or "",
            "has_original":  bool(preview),    # Bild liegt im eigenen Store
        }
        # Das Bild BEWUSST getrennt speichern – nicht im Beleg selbst.
        # Der Beleg bleibt beim Mitarbeiter (er sieht nur seine eigenen).
        if preview:
            RECEIPT_IMAGES[_img_key(email, new_id)] = preview
        recs.append(receipt)
        RECEIPTS[email] = recs
        # Das Limit zählt beim Chef (Firmen-Abo), sonst beim Nutzer selbst.
        quota_user["receipts_used"] = quota_user.get("receipts_used", 0) + 1
        USERS[quota_email] = quota_user
        return jsonify({"success":True,"receipt":_receipt_public(receipt)})
    except json.JSONDecodeError:
        return jsonify({"error":"KI konnte den Beleg nicht sicher lesen. Bitte ein schärferes Foto oder eine klarere Datei versuchen."}), 500
    except Exception as e:
        msg = str(e)
        print(f"[SCAN ERROR] {msg}")
        low = msg.lower()
        if "Illegal header" in msg or "LocalProtocol" in msg:
            return jsonify({"error":"API Key ungültig – als eine Zeile in Railway eintragen."}), 500
        # Modell existiert nicht / wurde abgeschaltet -> klare Meldung an den Betreiber
        if "not_found" in low or ("model" in low and ("not found" in low or "does not exist" in low or "404" in low)):
            return jsonify({"error":"Das eingestellte KI-Modell ist nicht verfügbar. Bitte die Variable SCAN_MODEL in Railway prüfen (z. B. claude-sonnet-5)."}), 500
        if "authentication" in low or "invalid x-api-key" in low or "401" in low:
            return jsonify({"error":"API Key ungültig oder abgelaufen. Bitte ANTHROPIC_API_KEY in Railway prüfen."}), 500
        if "overloaded" in low or "529" in low or "rate limit" in low or "429" in low:
            return jsonify({"error":"Der KI-Dienst ist gerade überlastet. Bitte in einem Moment erneut versuchen."}), 503
        if "pdf" in low and "page" in low:
            return jsonify({"error":"PDF hat zu viele Seiten (max. 100). Bitte aufteilen."}), 400
        return jsonify({"error":f"Fehler beim Lesen: {msg}"}), 500

# ── API: Belege ──────────────────────────────────────────────────

@app.route("/api/receipts", methods=["GET"])
def get_receipts():
    if "user" not in session: return jsonify({"error":"Nicht eingeloggt"}), 401
    return jsonify(RECEIPTS.get(session["user"],[]))

@app.route("/api/receipts/<int:rid>", methods=["DELETE"])
def delete_receipt(rid):
    if "user" not in session: return jsonify({"error":"Nicht eingeloggt"}), 401
    email = session["user"]
    # Wem gehört der Beleg? Standard: dem eingeloggten Nutzer selbst.
    # Ein Chef kann auch Belege SEINER Mitarbeiter löschen (?emp=…).
    besitzer = email
    emp = (request.args.get("emp","") or "").strip().lower()
    if emp and emp != email:
        if not _is_employee(email) and emp in _employees_of(email):
            besitzer = emp            # Chef löscht Mitarbeiter-Beleg
        else:
            return jsonify({"error":"Kein Zugriff auf diesen Beleg."}), 403
    RECEIPTS[besitzer] = [r for r in RECEIPTS.get(besitzer,[]) if r.get("id") != rid]
    # Original-Bild mitlöschen, sonst bleibt Datenmüll (und Speicherkosten) übrig.
    # del statt pop: löscht direkt in der DB, ohne das Bild erst zu laden.
    del RECEIPT_IMAGES[_img_key(besitzer, rid)]
    return jsonify({"success":True})

@app.route("/api/receipts/<int:rid>", methods=["PUT"])
def update_receipt(rid):
    if "user" not in session: return jsonify({"error":"Nicht eingeloggt"}), 401
    data  = request.get_json()
    email = session["user"]
    # Wem gehört der Beleg? Chef darf auch Mitarbeiter-Belege bearbeiten (?emp=…)
    besitzer = email
    emp = (request.args.get("emp","") or "").strip().lower()
    if emp and emp != email:
        if not _is_employee(email) and emp in _employees_of(email):
            besitzer = emp
        else:
            return jsonify({"error":"Kein Zugriff auf diesen Beleg."}), 403
    recs  = RECEIPTS.get(besitzer,[])
    for r in recs:
        if r.get("id") == rid:
            # Textfelder
            for k in ("vendor","date","category","currency","doc_number"):
                if k in data: r[k] = data[k]
            # Zahlenfelder sauber übernehmen
            for k in ("net","vat","total"):
                if k in data:
                    try: r[k] = round(float(data[k]), 2)
                    except (ValueError, TypeError): pass
            RECEIPTS[besitzer] = recs
            return jsonify({"success":True,"receipt":_receipt_public(r)})
    return jsonify({"error":"Nicht gefunden"}), 404

# ── API: Ordner ──────────────────────────────────────────────────

@app.route("/api/folders", methods=["GET"])
def get_folders():
    if "user" not in session: return jsonify({"error":"Nicht eingeloggt"}), 401
    return jsonify(FOLDERS.get(session["user"],{}))

@app.route("/api/folders", methods=["POST"])
def create_folder():
    if "user" not in session: return jsonify({"error":"Nicht eingeloggt"}), 401
    email = session["user"]
    data  = request.get_json()
    name  = data.get("name","").strip()
    if not name: return jsonify({"error":"Name erforderlich"}), 400
    fld   = FOLDERS.get(email, {})
    # Neue eindeutige ID (höchste vorhandene + 1, damit keine Kollision)
    existing = [int(k) for k in fld.keys() if str(k).isdigit()]
    fid   = str((max(existing) + 1) if existing else 1)
    fld[fid] = {"name":name, "receipt_ids":[]}
    FOLDERS[email] = fld
    return jsonify({"success":True,"folder_id":fid,"name":name})

@app.route("/api/folders/<fid>", methods=["PUT"])
def rename_folder(fid):
    if "user" not in session: return jsonify({"error":"Nicht eingeloggt"}), 401
    email = session["user"]
    data  = request.get_json()
    name  = data.get("name","").strip()
    fld   = FOLDERS.get(email, {})
    if fid in fld:
        fld[fid]["name"] = name
        FOLDERS[email] = fld
        return jsonify({"success":True})
    return jsonify({"error":"Nicht gefunden"}), 404

@app.route("/api/folders/<fid>", methods=["DELETE"])
def delete_folder(fid):
    if "user" not in session: return jsonify({"error":"Nicht eingeloggt"}), 401
    email = session["user"]
    fld   = FOLDERS.get(email, {})
    if fid in fld:
        # Belege aus dem Ordner lösen (die Belege selbst bleiben erhalten)
        recs = RECEIPTS.get(email,[])
        for r in recs:
            if r.get("folder_id") == fid: r["folder_id"] = None
        RECEIPTS[email] = recs
        fld.pop(fid, None)
        FOLDERS[email] = fld
        return jsonify({"success":True})
    return jsonify({"error":"Nicht gefunden"}), 404

@app.route("/api/folders/<fid>/add-receipt", methods=["POST"])
def add_receipt_to_folder(fid):
    if "user" not in session: return jsonify({"error":"Nicht eingeloggt"}), 401
    email = session["user"]
    data  = request.get_json()
    rid   = data.get("receipt_id")
    # Ordner gehören immer dem Chef; der Beleg kann aber einem Mitarbeiter gehören.
    fld   = FOLDERS.get(email, {})
    if fid not in fld:
        return jsonify({"error":"Ordner nicht gefunden"}), 404
    besitzer = email
    emp = (data.get("emp","") or "").strip().lower()
    if emp and emp != email:
        if not _is_employee(email) and emp in _employees_of(email):
            besitzer = emp
        else:
            return jsonify({"error":"Kein Zugriff auf diesen Beleg."}), 403
    recs = RECEIPTS.get(besitzer,[])
    for r in recs:
        if r.get("id") == rid:
            r["folder_id"] = fid
            if rid not in fld[fid]["receipt_ids"]:
                fld[fid]["receipt_ids"].append(rid)
            RECEIPTS[besitzer] = recs
            FOLDERS[email]  = fld
            return jsonify({"success":True})
    return jsonify({"error":"Beleg nicht gefunden"}), 404

# ── API: Excel Export ────────────────────────────────────────────

@app.route("/api/export/excel")
def export_excel():
    if "user" not in session: return jsonify({"error":"Nicht eingeloggt"}), 401
    return _build_receipt_excel(RECEIPTS.get(session["user"],[]), FOLDERS.get(session["user"],{}), "belege.xlsx")

def _receipt_sort_key(r):
    """Sortiert Belege nach Datum (TT.MM.JJJJ). Ungültige ans Ende."""
    d = (r.get("date") or "").strip()
    parts = d.split(".")
    if len(parts) == 3:
        try:
            return (int(parts[2]), int(parts[1]), int(parts[0]))
        except ValueError:
            pass
    return (9999, 12, 31)

def _build_receipt_excel(receipts, folders, filename, title=None):
    """Baut eine Excel-Datei aus Belegen, nach Datum sortiert (1 bis 30 = alt zu neu)."""
    try:
        import openpyxl
        from openpyxl.styles import Font, PatternFill
        wb = openpyxl.Workbook()
        ws = wb.active
        ws.title = "Belege"
        row = 1
        if title:
            ws.cell(row=1, column=1, value=title).font = Font(size=13, bold=True)
            row = 3
        headers = ["Nr.","Beleg-Nr.","Händler","Datum","Netto (€)","MwSt (€)","MwSt %","Gesamt (€)","Kategorie","Ordner"]
        for col, h in enumerate(headers, 1):
            cell = ws.cell(row=row, column=col, value=h)
            cell.font = Font(bold=True, color="FFFFFF")
            cell.fill = PatternFill("solid", fgColor="4934D4")
        row += 1
        # Nach Datum sortieren – von alt (1) zu neu (30)
        sorted_receipts = sorted(receipts, key=_receipt_sort_key)
        laufnr = 1
        for r in sorted_receipts:
            fname = ""
            if r.get("folder_id") and r["folder_id"] in folders:
                fname = folders[r["folder_id"]]["name"]
            net   = float(r.get("net",0) or 0)
            total = float(r.get("total",0) or 0)
            vat_e = float(r.get("vat",0) or 0)
            vat_p = round(vat_e / net * 100) if net > 0 else 0
            ws.cell(row=row, column=1, value=laufnr)
            ws.cell(row=row, column=2, value=r.get("doc_number","") or "—")
            ws.cell(row=row, column=3, value=r.get("vendor",""))
            ws.cell(row=row, column=4, value=r.get("date",""))
            ws.cell(row=row, column=5, value=net).number_format = '#,##0.00'
            ws.cell(row=row, column=6, value=vat_e).number_format = '#,##0.00'
            ws.cell(row=row, column=7, value=f"{vat_p}%")
            ws.cell(row=row, column=8, value=total).number_format = '#,##0.00'
            ws.cell(row=row, column=9, value=r.get("category",""))
            ws.cell(row=row, column=10, value=fname)
            row += 1
            laufnr += 1
        # Summenzeile
        ws.cell(row=row, column=4, value="Summe:").font = Font(bold=True)
        s_net   = sum(float(r.get("net",0) or 0) for r in sorted_receipts)
        s_vat   = sum(float(r.get("vat",0) or 0) for r in sorted_receipts)
        s_total = sum(float(r.get("total",0) or 0) for r in sorted_receipts)
        ws.cell(row=row, column=5, value=round(s_net,2)).number_format = '#,##0.00'
        ws.cell(row=row, column=6, value=round(s_vat,2)).number_format = '#,##0.00'
        ws.cell(row=row, column=8, value=round(s_total,2)).number_format = '#,##0.00'
        for c in (5,6,8): ws.cell(row=row, column=c).font = Font(bold=True)
        for col, w in zip("ABCDEFGHIJ", [6,16,26,12,12,12,8,12,16,18]):
            ws.column_dimensions[col].width = w
        buf = BytesIO(); wb.save(buf); buf.seek(0)
        return send_file(buf, download_name=filename, as_attachment=True,
            mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
    except ImportError:
        return jsonify({"error":"openpyxl fehlt"}), 500

def _folder_and_children_ids(folders, fid):
    """Nur noch der Ordner selbst – Unterordner gibt es nicht mehr.
    (Bleibt für Abwärtskompatibilität, falls noch irgendwo aufgerufen.)"""
    return {fid}

def _folder_receipts(email, fid):
    """Alle Belege eines Ordners – die eigenen des Chefs UND die seiner
    Mitarbeiter. Gibt Liste von (beleg, besitzer_email) zurück, damit der
    Export das Original-Bild unter der richtigen E-Mail findet."""
    out = []
    for r in RECEIPTS.get(email, []):
        if r.get("folder_id") == fid:
            out.append((r, email))
    # Mitarbeiter: deren Belege können demselben Ordner zugewiesen sein
    if not _is_employee(email):
        for emp in _employees_of(email):
            emp_folder = (USERS.get(emp, {}) or {}).get("employee_folder")
            for r in RECEIPTS.get(emp, []):
                # Beleg zählt zum Ordner, wenn er direkt zugewiesen ist ODER
                # der Mitarbeiter diesem Ordner fest zugewiesen wurde.
                if r.get("folder_id") == fid or (emp_folder == fid and not r.get("folder_id")):
                    out.append((r, emp))
    return out

@app.route("/api/folders/<fid>/export/excel")
def folder_export_excel(fid):
    if "user" not in session: return redirect(url_for("login"))
    email = session["user"]
    folders = FOLDERS.get(email, {})
    if fid not in folders:
        return "Ordner nicht gefunden", 404
    paare = _folder_receipts(email, fid)
    fr = [r for r, _ in paare]
    safe = "".join(ch for ch in folders[fid]["name"] if ch.isalnum() or ch in " -_")[:40].strip() or "ordner"
    return _build_receipt_excel(fr, folders, f"{safe}.xlsx", title=f"Ordner: {folders[fid]['name']}")

@app.route("/api/my-images/download")
def download_all_images():
    """Lädt ALLE Original-Belegbilder des Nutzers als ZIP herunter – zum Sichern,
    bevor alte Bilder automatisch gelöscht werden. Enthält auch Mitarbeiter-Bilder
    (beim Chef). Die Zahlen liegen als Excel-Tabelle mit dabei."""
    if "user" not in session: return redirect(url_for("login"))
    email = session["user"]
    if not _feature_on(email, "belege"):
        return "Kein Zugriff", 403
    # Eigene Belege + (falls Chef) die der Mitarbeiter einsammeln
    paare = [(r, email) for r in RECEIPTS.get(email, [])]
    if not _is_employee(email):
        for emp in _employees_of(email):
            for r in RECEIPTS.get(emp, []):
                paare.append((r, emp))
    import zipfile, io as _io
    buf = _io.BytesIO()
    used = {}
    added = 0
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for r, besitzer in paare:
            rid = r.get("id")
            data_url = RECEIPT_IMAGES.get(_img_key(besitzer, rid)) or r.get("original")
            if not data_url:
                continue
            d = _parse_de_date(r.get("date",""))
            base = d.strftime("%Y%m%d") if d else "ohne-datum"
            n = used.get(base, 0); used[base] = n + 1
            name = base if n == 0 else f"{base}_{n}"
            ext  = ".pdf" if r.get("original_kind") == "pdf" else ".jpg"
            try:
                raw = base64.b64decode(data_url.split(",", 1)[1])
            except (IndexError, ValueError):
                continue
            zf.writestr(name + ext, raw)
            added += 1
        # Tabelle mit allen Zahlen dazu
        try:
            alle = [r for r, _ in paare]
            xls = _build_receipt_excel(alle, FOLDERS.get(email, {}), "tabelle.xlsx",
                                       title="Alle Belege")
            xls.direct_passthrough = False
            zf.writestr("_Tabelle.xlsx", xls.get_data())
        except Exception as e:
            app.logger.warning("Excel im ZIP fehlgeschlagen: %s", e)
    if added == 0:
        return "Es sind keine Belegbilder zum Herunterladen vorhanden.", 404
    buf.seek(0)
    datum = datetime.now().strftime("%Y-%m-%d")
    return send_file(buf, mimetype="application/zip", as_attachment=True,
                     download_name=f"RECEIPTscann-Belege-{datum}.zip")

@app.route("/api/folders/<fid>/export/zip")
def folder_export_zip(fid):
    """Lädt einen Ordner als ZIP herunter: alle Original-Belege als Bilddateien,
    benannt nach Datum (20260101.jpg, bei mehreren am selben Tag 20260101_1.jpg),
    plus die Excel-Tabelle mit den Zahlen. Enthält auch Mitarbeiter-Belege."""
    if "user" not in session: return redirect(url_for("login"))
    email = session["user"]
    if not _feature_on(email, "belege"):
        return "Kein Zugriff", 403
    folders = FOLDERS.get(email, {})
    if fid not in folders:
        return "Ordner nicht gefunden", 404

    paare = sorted(_folder_receipts(email, fid), key=lambda p: _receipt_sort_key(p[0]))
    fr = [r for r, _ in paare]
    import zipfile, io as _io
    buf = _io.BytesIO()
    used = {}
    added = 0
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for r, besitzer in paare:
            rid = r.get("id")
            # Bild unter der E-Mail des BESITZERS suchen (Chef oder Mitarbeiter)
            data_url = RECEIPT_IMAGES.get(_img_key(besitzer, rid)) or r.get("original")
            if not data_url:
                continue
            d = _parse_de_date(r.get("date",""))
            base = d.strftime("%Y%m%d") if d else "ohne-datum"
            n = used.get(base, 0)
            used[base] = n + 1
            name = base if n == 0 else f"{base}_{n}"
            ext  = ".pdf" if r.get("original_kind") == "pdf" else ".jpg"
            try:
                raw = base64.b64decode(data_url.split(",", 1)[1])
            except (IndexError, ValueError):
                continue
            zf.writestr(name + ext, raw)
            added += 1
        try:
            xls = _build_receipt_excel(fr, folders, "tabelle.xlsx",
                                       title=f"Ordner: {folders[fid]['name']}")
            xls.direct_passthrough = False
            zf.writestr("_Tabelle.xlsx", xls.get_data())
        except Exception as e:
            app.logger.warning("Excel im ZIP fehlgeschlagen: %s", e)

    if added == 0 and not fr:
        return "Dieser Ordner ist leer.", 404
    buf.seek(0)
    safe = "".join(ch for ch in folders[fid]["name"] if ch.isalnum() or ch in " -_")[:40].strip() or "ordner"
    return send_file(buf, mimetype="application/zip", as_attachment=True,
                     download_name=f"{safe}.zip")

@app.route("/api/folders/<fid>/export/pdf")
def folder_export_pdf(fid):
    if "user" not in session: return redirect(url_for("login"))
    email = session["user"]
    folders = FOLDERS.get(email, {})
    if fid not in folders:
        return "Ordner nicht gefunden", 404
    paare = sorted(_folder_receipts(email, fid), key=lambda p: _receipt_sort_key(p[0]))
    fr = [r for r, _ in paare]
    rows = []
    for i, r in enumerate(fr, 1):
        net = float(r.get("net",0) or 0); vat = float(r.get("vat",0) or 0)
        rows.append({**r, "nr": i, "vat_p": round(vat/net*100) if net>0 else 0})
    totals = {
        "net":   round(sum(float(r.get("net",0) or 0) for r in fr), 2),
        "vat":   round(sum(float(r.get("vat",0) or 0) for r in fr), 2),
        "total": round(sum(float(r.get("total",0) or 0) for r in fr), 2),
    }
    return render_template("folder_pdf.html", folder=folders[fid], rows=rows, totals=totals,
                           user=USERS[email], today=datetime.now().strftime("%d.%m.%Y"))

# ── API: Admin ───────────────────────────────────────────────────

def _is_creator(email):
    """Der App-Ersteller (SUPERADMIN_EMAIL). Seine Rolle ist unantastbar."""
    creator = os.environ.get("SUPERADMIN_EMAIL","").strip().lower()
    return bool(creator) and email.strip().lower() == creator

def is_admin():
    email = (session.get("user") or "").strip().lower()
    if not email:
        return False
    if _is_creator(email):
        return True
    return USERS.get(email,{}).get("role") in ("admin","superadmin")

def is_superadmin():
    email = (session.get("user") or "").strip().lower()
    if not email:
        return False
    # Der Ersteller ist IMMER Superadmin (auch bei Groß-/Kleinschreibung)
    if _is_creator(email):
        return True
    return USERS.get(email,{}).get("role") == "superadmin"

def _current_role():
    """Rolle des angemeldeten Nutzers ('support' | 'admin' | 'superadmin' | ...)."""
    email = (session.get("user") or "").strip().lower()
    if _is_creator(email):
        return "superadmin"
    return (USERS.get(email, {}) or {}).get("role", "user")

def is_support_staff():
    """Darf ins Support-System (Support, Admin oder Superadmin)."""
    return _current_role() in ("support", "admin", "superadmin")

@app.route("/api/admin/ban/<email>", methods=["POST"])
def ban_user(email):
    if not is_admin(): return jsonify({"error":"Kein Zugriff"}), 403
    # Den Ersteller und andere Superadmins kann niemand sperren
    target = USERS.get(email, {})
    if _is_creator(email) or target.get("role") == "superadmin":
        return jsonify({"error":"Dieser Nutzer kann nicht gesperrt werden."}), 403
    if email in USERS:
        u = USERS[email]
        u["banned"] = True
        u["banned_at"] = datetime.now().isoformat()
        USERS[email] = u
        # Die zuletzt genutzte IP mitsperren (erste Hürde gegen Wiederkehr).
        ip = u.get("last_ip")
        if ip:
            BANNED_IPS[ip] = {"email": email, "at": datetime.now().isoformat(),
                              "country": u.get("last_country",""), "city": u.get("last_city","")}
            _sicherheits_ereignis("ip_gesperrt", email, f"IP {ip} mitgesperrt")
        _sicherheits_ereignis("nutzer_gesperrt", email,
                              f"Gesperrt durch {session.get('user','?')}", warnen=True)
    return jsonify({"success":True})

@app.route("/api/admin/unban/<email>", methods=["POST"])
def unban_user(email):
    if not is_admin(): return jsonify({"error":"Kein Zugriff"}), 403
    if email in USERS:
        u = USERS[email]
        ip = u.get("last_ip")
        u.pop("banned",None); u.pop("banned_at",None); USERS[email] = u
        if ip and ip in BANNED_IPS:
            del BANNED_IPS[ip]
    return jsonify({"success":True})

# ── Superadmin: Abo eines Nutzers stoppen ───────────────────────────
@app.route("/api/admin/cancel-subscription/<email>", methods=["POST"])
def admin_cancel_subscription(email):
    """Stoppt das Abo. Diese Route hat vorher komplett gefehlt – der Knopf
    im Panel lief ins Leere (404), deshalb passierte nichts."""
    if not is_superadmin():
        return jsonify({"error":"Nur der Superadmin darf Abos stoppen."}), 403
    email = (email or "").strip().lower()
    if email not in USERS:
        return jsonify({"error":"Nutzer nicht gefunden"}), 404
    if _is_creator(email):
        return jsonify({"error":"Das Abo des App-Erstellers kann nicht gestoppt werden."}), 403
    u = USERS[email]
    u["subscription_active"] = False
    USERS[email] = u
    return jsonify({"success":True, "subscription_active":False})

@app.route("/api/admin/set-role", methods=["POST"])
def set_role():
    # NUR der Superadmin darf Rollen vergeben
    if not is_superadmin():
        return jsonify({"error":"Nur der Superadmin darf Rollen vergeben."}), 403
    data  = request.get_json()
    email = data.get("email","").lower().strip()
    role  = data.get("role","user")
    # Regel: Dem Ersteller kann NIEMAND die Rolle wegnehmen
    if _is_creator(email):
        return jsonify({"error":"Die Rolle des App-Erstellers kann nicht geändert werden."}), 403
    # Superadmin-Rolle kann nicht vergeben werden (nur der Ersteller ist Superadmin)
    if role == "superadmin":
        return jsonify({"error":"Die Superadmin-Rolle kann nicht vergeben werden."}), 403
    if email in USERS and role in ("user","support","admin"):
        u = USERS[email]; alte_rolle = u.get("role","user"); u["role"] = role; USERS[email] = u
        _sicherheits_ereignis("rolle_geaendert", email,
                              f"{alte_rolle} → {role} (durch {session.get('user','?')})",
                              warnen=(role == "admin"))
        return jsonify({"success":True})
    return jsonify({"error":"Nicht gefunden"}), 404

# ── Sicherheits-Protokoll ansehen (nur Admin/Superadmin) ────────────
@app.route("/api/admin/security-log")
def admin_security_log():
    if not is_admin(): return jsonify({"error":"Kein Zugriff"}), 403
    liste = SECURITY_LOG.get("eintraege", []) or []
    return jsonify({"eintraege": liste[:200]})

@app.route("/api/admin/security-log/clear", methods=["POST"])
def admin_security_log_clear():
    if not is_superadmin(): return jsonify({"error":"Nur der Superadmin"}), 403
    SECURITY_LOG["eintraege"] = []
    return jsonify({"success":True})

# ── Superadmin: alles über einen Nutzer einsehen ────────────────────
def _abo_info(u):
    """Bereitet die Abo-Daten eines Nutzers fürs Panel auf:
    Beginn, Ende/nächste Zahlung, wie oft gezahlt, wie lange schon Kunde."""
    u = u or {}
    billing = u.get("billing", "")
    aktiv   = bool(u.get("subscription_active"))
    info = {
        "aktiv":      aktiv,
        "art":        "Lizenz" if billing == "license" else ("Jahresabo" if billing == "yearly" else ("Monatsabo" if billing == "monthly" else "—")),
        "beginn":     u.get("subscription_started", "") or u.get("created", ""),
        "letzte_zahlung": u.get("last_payment", ""),
        "anzahl_zahlungen": int(u.get("subscription_renewals", 0) or 0),
        "gekuendigt_am":  u.get("cancelled_at", ""),
        "gekuendigt":  bool(u.get("cancel_at_period_end")),
        "zahlungsproblem": bool(u.get("payment_problem")),
        "ende":       "",
        "ende_datum": "",   # schön formatiert TT.MM.JJJJ
        "beginn_datum": "",
        "ende_label": "",
        "resttage":   None,
    }
    def _fmt(iso):
        try:
            return datetime.fromisoformat(str(iso)).strftime("%d.%m.%Y")
        except Exception:
            return ""
    info["beginn_datum"] = _fmt(info["beginn"])
    # Ende / nächste Zahlung bestimmen
    if billing == "license":
        exp = u.get("license_expires", "")
        if exp == "unlimited" or not exp:
            info["ende_label"] = "Unbegrenzt"
        else:
            info["ende"] = exp
            try:
                rest = (datetime.fromisoformat(exp) - datetime.now()).days
                info["resttage"] = rest
                info["ende_label"] = "Abgelaufen" if rest < 0 else f"noch {rest} Tage"
            except Exception:
                info["ende_label"] = ""
    else:
        # Stripe-Abo: nächstes Abrechnungsende, falls bekannt
        pe = u.get("subscription_period_end", "")
        if pe:
            info["ende"] = pe
            try:
                rest = (datetime.fromisoformat(pe) - datetime.now()).days
                info["resttage"] = rest
                info["ende_label"] = ("verlängert sich" if aktiv else "läuft aus") + (f" in {rest} Tagen" if rest >= 0 else "")
            except Exception:
                pass
        elif aktiv:
            info["ende_label"] = "verlängert sich automatisch"
    # Wie lange schon Kunde?
    try:
        seit = u.get("subscription_started") or u.get("created")
        if seit:
            tage = (datetime.now() - datetime.fromisoformat(seit)).days
            info["kunde_seit_tage"] = tage
            if tage >= 365:
                info["kunde_seit_label"] = f"{tage//365} Jahr(e), {(tage%365)//30} Monat(e)"
            elif tage >= 30:
                info["kunde_seit_label"] = f"{tage//30} Monat(e)"
            else:
                info["kunde_seit_label"] = f"{tage} Tag(e)"
    except Exception:
        info["kunde_seit_label"] = ""
    info["ende_datum"] = _fmt(info["ende"])
    return info

@app.route("/api/admin/user/<email>")
def admin_view_user(email):
    if not is_superadmin():
        return jsonify({"error":"Nur der Superadmin darf Nutzerdaten einsehen."}), 403
    if email not in USERS:
        return jsonify({"error":"Nutzer nicht gefunden"}), 404
    u = USERS[email]
    receipts = RECEIPTS.get(email, [])
    invoices = INVOICES.get(email, [])
    finance  = FINANCE.get(email, [])
    customers= CUSTOMERS.get(email, [])
    # Ausgaben (aus Belegen) und Einnahmen (aus bezahlten Rechnungen)
    expenses = sum(float(r.get("total",0) or 0) for r in receipts)
    income   = sum(_gross(i) for i in invoices if i.get("status")=="bezahlt")
    return jsonify({
        "email": email,
        "name": u.get("name",""),
        "role": u.get("role","user"),
        "plan": u.get("plan",""),
        "billing": u.get("billing",""),
        "subscription_active": u.get("subscription_active", False),
        "receipts_used": u.get("receipts_used",0),
        "receipts_limit": u.get("receipts_limit",0),
        "banned": u.get("banned", False),
        "created": u.get("created",""),
        # Abo-Infos fürs Panel (Beginn, Ende/nächste Zahlung, wie oft)
        "abo": _abo_info(u),
        # Sicherheitsdaten – NUR hier, für Missbrauchs-/Betrugsabwehr:
        "security": {
            "last_ip":      u.get("last_ip",""),
            "last_login":   u.get("last_login",""),
            "last_country": u.get("last_country",""),
            "last_city":    u.get("last_city",""),
            "ip_banned":    u.get("last_ip","") in BANNED_IPS,
            "banned_at":    u.get("banned_at",""),
        },
        "stats": {
            "receipts_count": len(receipts),
            "invoices_count": len(invoices),
            "customers_count": len(customers),
            "finance_count": len(finance),
            "total_expenses": round(expenses,2),
            "total_income": round(income,2),
        },
        "receipts": receipts,
        "invoices": invoices,
        "finance": finance,
    })

# ── Superadmin: Abo eines Nutzers ändern / höher geben ──────────────
@app.route("/api/admin/user/<email>/subscription", methods=["PUT"])
def admin_change_subscription(email):
    if not is_superadmin():
        return jsonify({"error":"Nur der Superadmin darf Abos ändern."}), 403
    if email not in USERS:
        return jsonify({"error":"Nutzer nicht gefunden"}), 404
    data = request.get_json()
    u = USERS[email]
    # Plan ändern (starter/pro/business)
    if "plan" in data and data["plan"] in PLAN_LIMITS:
        u["plan"] = data["plan"]
    # Abrechnung (monthly/yearly)
    if "billing" in data and data["billing"] in ("monthly","yearly"):
        u["billing"] = data["billing"]
    # Beleg-Limit direkt setzen (z.B. individuell erhöhen)
    if "receipts_limit" in data:
        try: u["receipts_limit"] = int(data["receipts_limit"])
        except (ValueError, TypeError): pass
    else:
        # Wenn nur Plan gewählt: passendes Limit setzen
        plan = u.get("plan","starter"); billing = u.get("billing","monthly")
        lim = PLAN_LIMITS.get(plan,{})
        if isinstance(lim, dict):
            u["receipts_limit"] = lim.get(billing, lim.get("monthly",500))
    # Abo aktiv/inaktiv setzen
    if "subscription_active" in data:
        u["subscription_active"] = bool(data["subscription_active"])
    USERS[email] = u
    return jsonify({"success":True,
        "plan":u.get("plan"), "billing":u.get("billing"),
        "receipts_limit":u.get("receipts_limit"),
        "subscription_active":u.get("subscription_active")})

# ── Superadmin: Preise & Limits verwalten ───────────────────────────
# ── Superadmin: Rabatt-Aktion steuern ───────────────────────────────
# ── Superadmin: Merkmale je Plan (die Texte auf der Startseite) ─────
@app.route("/api/admin/plan-texts", methods=["GET"])
def admin_get_plan_texts():
    if not is_superadmin():
        return jsonify({"error":"Nur der Superadmin."}), 403
    return jsonify(get_plan_texts())

@app.route("/api/admin/plan-texts", methods=["POST"])
def admin_save_plan_texts():
    if not is_superadmin():
        return jsonify({"error":"Nur der Superadmin darf die Texte ändern."}), 403
    data = request.get_json() or {}
    texte = get_plan_texts()
    for plan in ("starter","pro","business"):
        if plan not in data:
            continue
        wert = data[plan]
        # Kommt als Text mit Zeilenumbrüchen ODER als Liste
        if isinstance(wert, str):
            zeilen = [z.strip() for z in wert.split("\n")]
        elif isinstance(wert, list):
            zeilen = [str(z).strip() for z in wert]
        else:
            continue
        zeilen = [z[:80] for z in zeilen if z][:8]     # max. 8 Zeilen à 80 Zeichen
        if not zeilen:
            return jsonify({"error":f"Bitte mindestens eine Zeile für {PLAN_NAMES.get(plan,plan)} angeben."}), 400
        texte[plan] = zeilen
    CONFIG["plan_texts"] = texte
    return jsonify({"success":True, **texte})

@app.route("/api/admin/discount", methods=["GET"])
def admin_get_discount():
    if not is_superadmin():
        return jsonify({"error":"Nur der Superadmin."}), 403
    d = get_discount()
    d["running_now"] = discount_now() is not None   # gilt der Rabatt gerade?
    return jsonify(d)

@app.route("/api/admin/discount", methods=["POST"])
def admin_save_discount():
    if not is_superadmin():
        return jsonify({"error":"Nur der Superadmin darf Rabatte ändern."}), 403
    data = request.get_json() or {}
    d = get_discount()

    if "active" in data:
        d["active"] = bool(data["active"])
    if "percent" in data:
        try:
            pct = float(data["percent"] or 0)
        except (ValueError, TypeError):
            return jsonify({"error":"Prozent muss eine Zahl sein."}), 400
        if pct < 0 or pct > 90:
            return jsonify({"error":"Rabatt muss zwischen 0 und 90 % liegen."}), 400
        d["percent"] = pct
    if "until" in data:
        u = (data["until"] or "").strip()
        if u:
            try:
                from datetime import date as _date
                _date.fromisoformat(u)      # prüfen, ob das Datum gültig ist
            except ValueError:
                return jsonify({"error":"Ungültiges Datum."}), 400
        d["until"] = u
    if "label" in data:
        d["label"] = (data["label"] or "").strip()[:40]
    if "new_users_only" in data:
        d["new_users_only"] = bool(data["new_users_only"])
    if "billing_scope" in data:
        scope = str(data["billing_scope"]).strip()
        d["billing_scope"] = scope if scope in ("monthly","yearly","both") else "both"

    CONFIG["discount"] = d
    d["running_now"] = discount_now() is not None
    return jsonify({"success":True, **d})

# ── Superadmin: Automatische Bild-Löschung (Speicher sparen) ──────────
@app.route("/api/admin/image-cleanup", methods=["GET"])
def admin_get_image_cleanup():
    if not is_superadmin():
        return jsonify({"error":"Nur der Superadmin."}), 403
    return jsonify(_bild_loeschung_cfg())

@app.route("/api/admin/image-cleanup", methods=["POST"])
def admin_save_image_cleanup():
    if not is_superadmin():
        return jsonify({"error":"Nur der Superadmin darf das ändern."}), 403
    data = request.get_json() or {}
    cfg = _bild_loeschung_cfg()
    if "active" in data:
        cfg["active"] = bool(data["active"])
    if "tage" in data:
        try:
            t = int(data["tage"])
        except (ValueError, TypeError):
            return jsonify({"error":"Tage muss eine Zahl sein."}), 400
        if t < 7 or t > 3650:
            return jsonify({"error":"Tage muss zwischen 7 und 3650 liegen."}), 400
        cfg["tage"] = t
    if "warnung_tage" in data:
        try:
            w = int(data["warnung_tage"])
        except (ValueError, TypeError):
            return jsonify({"error":"Warnungs-Tage muss eine Zahl sein."}), 400
        if w < 0 or w > 60:
            return jsonify({"error":"Warnungs-Tage muss zwischen 0 und 60 liegen."}), 400
        cfg["warnung_tage"] = w
    CONFIG["bild_loeschung"] = cfg
    return jsonify({"success":True, **cfg})

# ── Superadmin: Extra-Limits (Tag, Mitarbeiter pro Tag, Team pro Tag) ──
@app.route("/api/admin/extra-limits", methods=["GET"])
def admin_get_extra_limits():
    if not is_superadmin():
        return jsonify({"error":"Nur der Superadmin."}), 403
    out = {}
    for kind in ("daily", "employee_daily", "team_daily"):
        out[kind] = {plan: get_extra_limit(kind, plan) for plan in ("starter","pro","business")}
    return jsonify(out)

@app.route("/api/admin/extra-limits", methods=["POST"])
def admin_save_extra_limits():
    if not is_superadmin():
        return jsonify({"error":"Nur der Superadmin darf Limits ändern."}), 403
    data = request.get_json() or {}
    cfg = dict(CONFIG.get("extra_limits", {}) or {})
    for kind in ("daily", "employee_daily", "team_daily"):
        if kind not in data:
            continue
        cfg.setdefault(kind, {})
        for plan in ("starter","pro","business"):
            if plan in data[kind]:
                try:
                    v = int(data[kind][plan])
                    if v < 0 or v > 1000000:
                        return jsonify({"error":f"Wert bei {kind}/{plan} ungültig."}), 400
                    cfg[kind][plan] = v
                except (ValueError, TypeError):
                    return jsonify({"error":f"Wert bei {kind}/{plan} muss eine Zahl sein."}), 400
    CONFIG["extra_limits"] = cfg
    return jsonify({"success":True})

@app.route("/api/admin/pricing", methods=["GET"])
def admin_get_pricing():
    if not is_superadmin():
        return jsonify({"error":"Nur der Superadmin."}), 403
    limits, prices = get_pricing()
    # Preise in Euro (statt Cent) für die Anzeige zurückgeben
    out = {}
    for plan in ("starter","pro","business"):
        out[plan] = {
            "name": PLAN_NAMES.get(plan, plan),
            "price_monthly": prices[plan]["monthly"]/100.0,
            "price_yearly":  prices[plan]["yearly"]/100.0,
            "limit_monthly": limits[plan]["monthly"],
            "limit_yearly":  limits[plan]["yearly"],
            "team_limit":    get_team_limit(plan),
        }
    return jsonify(out)

@app.route("/api/admin/pricing", methods=["POST"])
def admin_save_pricing():
    if not is_superadmin():
        return jsonify({"error":"Nur der Superadmin darf Preise ändern."}), 403
    data = request.get_json()
    limits, prices = get_pricing()
    team_limits = dict(CONFIG.get("team_limits", {}) or {})
    for plan in ("starter","pro","business"):
        if plan not in data:
            continue
        p = data[plan]
        try:
            if "price_monthly" in p: prices[plan]["monthly"] = int(round(float(p["price_monthly"])*100))
            if "price_yearly"  in p: prices[plan]["yearly"]  = int(round(float(p["price_yearly"])*100))
            if "limit_monthly" in p: limits[plan]["monthly"] = int(p["limit_monthly"])
            if "limit_yearly"  in p: limits[plan]["yearly"]  = int(p["limit_yearly"])
            if "team_limit" in p:
                tl = int(p["team_limit"])
                if tl < 0 or tl > 500:
                    return jsonify({"error":f"Mitarbeiter-Zahl bei {plan} muss zwischen 0 und 500 liegen."}), 400
                team_limits[plan] = tl
        except (ValueError, TypeError):
            return jsonify({"error":f"Ungültiger Wert bei {plan}."}), 400
    CONFIG["pricing"] = {"limits": limits, "prices": prices}
    CONFIG["team_limits"] = team_limits
    # Laufende Variablen aktualisieren
    global PLAN_LIMITS, PLAN_PRICES
    PLAN_LIMITS, PLAN_PRICES = get_pricing()
    return jsonify({"success":True})

# ── Superadmin: Funktionen (Bereiche) je Nutzer an-/ausschalten ─────
@app.route("/api/admin/user/<email>/features", methods=["GET"])
def admin_get_features(email):
    if not is_superadmin():
        return jsonify({"error":"Nur der Superadmin."}), 403
    if email not in USERS:
        return jsonify({"error":"Nutzer nicht gefunden"}), 404
    return jsonify(_features_for(email))

@app.route("/api/admin/user/<email>/features", methods=["PUT"])
def admin_set_features(email):
    if not is_superadmin():
        return jsonify({"error":"Nur der Superadmin darf Funktionen ändern."}), 403
    if email not in USERS:
        return jsonify({"error":"Nutzer nicht gefunden"}), 404
    data = request.get_json()
    settings = SETTINGS.get(email, {})
    feats = settings.get("features", {})
    # Nur ABWEICHUNGEN vom Plan speichern. Sonst würde der Zustand einfrieren:
    # Steigt der Kunde später auf Pro um, bliebe er sonst ausgesperrt.
    u = USERS.get(email, {}) or {}
    standard = _base_features(email)
    for k in FEATURE_KEYS:
        if k in data:
            gewuenscht = bool(data[k])
            if gewuenscht == standard.get(k):
                feats.pop(k, None)          # entspricht dem Plan -> keine Ausnahme nötig
            else:
                feats[k] = gewuenscht       # bewusste Ausnahme
    settings["features"] = feats
    SETTINGS[email] = settings
    return jsonify({"success":True, "features": _features_for(email)})

@app.route("/api/admin/licenses", methods=["GET"])
def get_licenses():
    if not is_admin(): return jsonify({"error":"Kein Zugriff"}), 403
    aus = {}
    for code, lic in (LICENSES.items() if hasattr(LICENSES, "items") else []):
        eintrag = dict(lic)
        exp = eintrag.get("expires")
        if exp == "unlimited" or not exp:
            eintrag["resttage"] = None
            eintrag["status"] = "unbegrenzt"
        else:
            try:
                rest = (datetime.fromisoformat(exp) - datetime.now()).days
                eintrag["resttage"] = rest
                eintrag["status"] = "abgelaufen" if rest < 0 else ("laeuft_bald" if rest <= 7 else "aktiv")
            except Exception:
                eintrag["resttage"] = None
                eintrag["status"] = "unbekannt"
        # Verbrauch des Kunden mitgeben
        u = USERS.get((eintrag.get("email") or "").lower(), {}) or {}
        eintrag["verbraucht"] = u.get("receipts_used", 0)
        aus[code] = eintrag
    return jsonify(aus)

@app.route("/api/admin/licenses", methods=["POST"])
def create_license():
    if USERS.get(session.get("user",""),{}).get("role") != "superadmin":
        return jsonify({"error":"Nur Superadmin"}), 403
    import secrets as sec, string
    from datetime import timedelta
    data      = request.get_json()
    email     = data.get("email","").lower().strip()
    receipts  = int(data.get("receipts_limit", 500))
    duration  = data.get("duration","monthly")
    cmonths   = int(data.get("custom_months",1))
    plan_name = data.get("plan_name","Partner-Lizenz")
    name      = data.get("name","").strip() or "Lizenz-Nutzer"
    # Welche Bereiche die Lizenz enthält (Vorgabe: alles)
    features  = data.get("features") or {}

    if not email:
        return jsonify({"error":"Bitte E-Mail eingeben"}), 400
    if email in USERS:
        return jsonify({"error":"Diese E-Mail hat bereits ein Konto"}), 400

    # Code wird als Login-Passwort verwendet
    code = "LIC-"+"".join(sec.choice(string.ascii_uppercase+string.digits) for _ in range(10))
    tage = None
    if duration=="monthly":     tage=30
    elif duration=="2months":   tage=60
    elif duration=="3months":   tage=90
    elif duration=="yearly":    tage=365
    elif duration=="unlimited": tage=None
    elif duration=="custom_days":
        tage = max(1, int(data.get("custom_days", 30)))
    else:                       tage = 30*max(1, cmonths)
    exp = "unlimited" if tage is None else (datetime.now()+timedelta(days=tage)).isoformat()

    LICENSES[code]={"email":email,"receipts_limit":receipts,"expires":exp,
        "plan_name":plan_name,"created_by":session["user"],"tage":tage,
        "created":datetime.now().isoformat(),"activated":True}

    # Konto direkt anlegen – Code ist das Start-Passwort (gehasht gespeichert)
    USERS[email] = {
        "name":name, "password":_hash_passwort(code), "phone":"",
        "plan":plan_name, "billing":"license",
        "receipts_used":0, "receipts_limit":receipts,
        "role":"user", "created":datetime.now().isoformat(),
        "license_code":code, "must_change_password":True,
        "license_expires":exp
    }
    RECEIPTS[email] = []
    FOLDERS[email]  = {}
    # Gewählte Bereiche merken (leer = alles offen)
    if features:
        s = SETTINGS.get(email, {}) or {}
        s["features"] = {k: bool(features.get(k, True)) for k in FEATURE_KEYS}
        SETTINGS[email] = s
    return jsonify({"success":True,"code":code,"license":LICENSES[code]})

@app.route("/api/admin/licenses/<code>/verlaengern", methods=["POST"])
def extend_license(code):
    """Eine bestehende Lizenz um X Tage verlängern."""
    if USERS.get(session.get("user",""),{}).get("role") != "superadmin":
        return jsonify({"error":"Nur Superadmin"}), 403
    if code not in LICENSES:
        return jsonify({"error":"Lizenz nicht gefunden"}), 404
    try:
        tage = max(1, int((request.get_json() or {}).get("tage", 30)))
    except Exception:
        return jsonify({"error":"Ungültige Tageszahl"}), 400

    lic = LICENSES[code]
    alt = lic.get("expires")
    # Ab heute rechnen, wenn die Lizenz schon abgelaufen ist – sonst ab dem alten Datum
    if alt == "unlimited":
        return jsonify({"error":"Diese Lizenz ist bereits unbegrenzt"}), 400
    try:
        basis = datetime.fromisoformat(alt)
        if basis < datetime.now(): basis = datetime.now()
    except Exception:
        basis = datetime.now()
    neu = (basis + timedelta(days=tage)).isoformat()
    lic["expires"] = neu
    LICENSES[code] = lic

    email = (lic.get("email") or "").lower()
    if email in USERS:
        u = USERS[email]
        u["license_expires"] = neu
        u["subscription_active"] = True
        USERS[email] = u
    return jsonify({"success":True,"expires":neu})

@app.route("/api/admin/licenses/<code>", methods=["DELETE"])
def delete_license(code):
    if USERS.get(session.get("user",""),{}).get("role") != "superadmin":
        return jsonify({"error":"Nur Superadmin"}), 403
    if code not in LICENSES:
        return jsonify({"error":"Nicht gefunden"}), 404
    lic = LICENSES[code]
    email = (lic.get("email") or "").lower()
    del LICENSES[code]
    # Wichtig: Auch den Zugang sperren – sonst arbeitet der Kunde einfach weiter.
    if email in USERS:
        u = USERS[email]
        if u.get("billing") == "license":
            u["license_expires"] = datetime.now().isoformat()   # ab sofort abgelaufen
            u["subscription_active"] = False
            USERS[email] = u
    return jsonify({"success":True,"gesperrt":email})

@app.route("/api/admin/update-user", methods=["POST"])
def admin_update_user():
    if not is_admin(): return jsonify({"error":"Kein Zugriff"}), 403
    data  = request.get_json()
    email = data.get("email","").lower().strip()
    if email not in USERS:
        return jsonify({"error":"Nutzer nicht gefunden"}), 404
    if "phone" in data:
        u = USERS[email]; u["phone"] = data["phone"]; USERS[email] = u
    if "new_email" in data and data["new_email"]:
        new_e = data["new_email"].lower().strip()
        if new_e != email and new_e in USERS:
            return jsonify({"error":"E-Mail bereits vergeben"}), 400
        if new_e != email:
            USERS[new_e] = USERS.pop(email)
            if email in RECEIPTS: RECEIPTS[new_e] = RECEIPTS.pop(email)
            if email in FOLDERS:  FOLDERS[new_e]  = FOLDERS.pop(email)
    return jsonify({"success":True})

@app.route("/api/request-password-change", methods=["POST"])
def request_password_change():
    """Sendet einen SMTP-Code zum Passwort ändern."""
    if "user" not in session:
        return jsonify({"success":False,"message":"Nicht eingeloggt"}), 401
    email = session["user"]
    if email not in USERS:
        return jsonify({"success":False,"message":"Benutzer nicht gefunden"}), 404
    code = _sicherer_code(6)
    SECURITY_CODES["pwchange_"+email] = {"code":code, "expires":datetime.now()+timedelta(minutes=10)}
    send_password_reset_async(email, code)
    return jsonify({"success":True})

# ── Passwort vergessen (öffentlich, ohne Login) ─────────────────────
@app.route("/api/forgot-password", methods=["POST"])
def forgot_password():
    """Sendet einen Reset-Code an die E-Mail – funktioniert ohne Login."""
    data = request.get_json()
    email = (data.get("email","") or "").lower().strip()
    # Aus Sicherheitsgründen immer 'success' zurückgeben (verrät nicht, ob E-Mail existiert)
    if email in USERS:
        code = _sicherer_code(6)
        SECURITY_CODES["reset_"+email] = {"code":code, "expires":datetime.now()+timedelta(minutes=15)}
        send_password_reset_async(email, code)
    return jsonify({"success":True,"message":"Falls ein Konto existiert, wurde ein Code gesendet."})

@app.route("/api/reset-password", methods=["POST"])
def reset_password():
    """Setzt das Passwort per E-Mail-Code neu – ohne Login."""
    data  = request.get_json()
    email = (data.get("email","") or "").lower().strip()
    code  = (data.get("code","") or "").strip()
    newpw = data.get("new_password","")
    entry = SECURITY_CODES.get("reset_"+email)
    if not entry:
        return jsonify({"success":False,"message":"Kein Code angefordert oder Code abgelaufen."})
    if datetime.now() > entry["expires"]:
        SECURITY_CODES.pop("reset_"+email, None)
        return jsonify({"success":False,"message":"Code abgelaufen. Bitte neuen anfordern."})
    # Brute-Force-Schutz: nach 5 Fehlversuchen wird der Code ungültig.
    if entry.get("versuche", 0) >= 5:
        SECURITY_CODES.pop("reset_"+email, None)
        return jsonify({"success":False,"message":"Zu viele Fehlversuche. Bitte einen neuen Code anfordern."})
    if entry["code"] != code:
        entry["versuche"] = entry.get("versuche", 0) + 1
        if entry["versuche"] >= 5:
            SECURITY_CODES.pop("reset_"+email, None)
            _sicherheits_ereignis("code_fehler", email,
                                  "5 falsche Reset-Codes – Code wurde ungültig gemacht", warnen=True)
            return jsonify({"success":False,"message":"Zu viele Fehlversuche. Bitte einen neuen Code anfordern."})
        SECURITY_CODES["reset_"+email] = entry
        verbleibend = 5 - entry["versuche"]
        return jsonify({"success":False,"message":f"Code falsch. Noch {verbleibend} Versuche."})
    if len(newpw) < 8:
        return jsonify({"success":False,"message":"Passwort muss mindestens 8 Zeichen haben."})
    if email not in USERS:
        return jsonify({"success":False,"message":"Konto nicht gefunden."})
    u = USERS[email]
    u["password"] = _hash_passwort(newpw)
    u["must_change_password"] = False
    USERS[email] = u
    SECURITY_CODES.pop("reset_"+email, None)
    return jsonify({"success":True,"message":"Passwort geändert. Sie können sich jetzt anmelden."})

@app.route("/api/change-password", methods=["POST"])
def change_password():
    """Ändert das Passwort nach Code-Bestätigung."""
    if "user" not in session:
        return jsonify({"success":False,"message":"Nicht eingeloggt"}), 401
    email = session["user"]
    data  = request.get_json()
    code  = data.get("code","").strip()
    newpw = data.get("new_password","")
    entry = SECURITY_CODES.get("pwchange_"+email)

    if not entry:
        return jsonify({"success":False,"message":"Kein Code angefordert."})
    if datetime.now() > entry["expires"]:
        del SECURITY_CODES["pwchange_"+email]
        return jsonify({"success":False,"message":"Code abgelaufen."})
    # Brute-Force-Schutz: nach 5 Fehlversuchen wird der Code ungültig.
    if entry.get("versuche", 0) >= 5:
        del SECURITY_CODES["pwchange_"+email]
        return jsonify({"success":False,"message":"Zu viele Fehlversuche. Bitte erneut anfordern."})
    if entry["code"] != code:
        entry["versuche"] = entry.get("versuche", 0) + 1
        if entry["versuche"] >= 5:
            SECURITY_CODES.pop("pwchange_"+email, None)
            return jsonify({"success":False,"message":"Zu viele Fehlversuche. Bitte erneut anfordern."})
        SECURITY_CODES["pwchange_"+email] = entry
        verbleibend = 5 - entry["versuche"]
        return jsonify({"success":False,"message":f"Code falsch. Noch {verbleibend} Versuche."})
    if len(newpw) < 8:
        return jsonify({"success":False,"message":"Passwort muss mindestens 8 Zeichen haben."})

    u = USERS[email]
    u["password"] = _hash_passwort(newpw)
    u["must_change_password"] = False
    u.pop("license_code", None)
    USERS[email] = u
    del SECURITY_CODES["pwchange_"+email]
    return jsonify({"success":True,"message":"Passwort erfolgreich geändert!"})


# ═══════════════════════════════════════════════════════════════════
# STUFE 1-6: Buchhaltung (Kunden, Artikel, Rechnungen, Angebote)
# ═══════════════════════════════════════════════════════════════════

def _require_login():
    """Gibt die E-Mail zurück oder None, wenn nicht eingeloggt."""
    if "user" not in session or session["user"] not in USERS:
        return None
    return session["user"]

# ── Funktions-Freischaltung pro Nutzer ──────────────────────────────
# Bereiche, die der Superadmin je Nutzer an-/ausschalten kann.
FEATURE_KEYS = ("belege", "rechnungen", "finanzen")

# Welcher Plan schaltet welche Bereiche frei.
# Starter = nur Belege. Rechnungen und Finanzen gibt es ab Pro.
PLAN_FEATURES = {
    "starter":  {"belege": True, "rechnungen": False, "finanzen": False},
    "pro":      {"belege": True, "rechnungen": True,  "finanzen": True},
    "business": {"belege": True, "rechnungen": True,  "finanzen": True},
}

def _plan_features(plan):
    return dict(PLAN_FEATURES.get(plan, PLAN_FEATURES["starter"]))

def _plan_price_text(user):
    """Preis des Plans für die Anzeige – IMMER frisch aus dem Panel.
    Vorher stand der Preis fest im JavaScript und wurde nie aktualisiert."""
    if (user or {}).get("billing") == "license":
        return "Lizenz"
    _limits, _prices = get_pricing()
    billing = (user or {}).get("billing", "monthly")
    cents = (_prices.get((user or {}).get("plan")) or {}).get(billing)
    if cents is None:
        return ""
    return _fmt_eur(cents/100.0) + " €/" + ("Jahr" if billing == "yearly" else "Monat")

def _is_employee(email):
    """Ist dieser Nutzer ein Mitarbeiter (gehört zu einem Firmen-Chef)?"""
    return (USERS.get(email, {}) or {}).get("role") == "employee"

def _boss_of(email):
    """E-Mail des Chefs, zu dem dieser Mitarbeiter gehört – oder None."""
    return (USERS.get(email, {}) or {}).get("boss")

def _employees_of(boss_email):
    """Alle Mitarbeiter eines Chefs (Liste von E-Mails), in Reihenfolge des Hinzufügens."""
    boss_email = (boss_email or "").lower()
    out = []
    for em in USERS.keys():
        u = USERS.get(em, {}) or {}
        if u.get("role") == "employee" and (u.get("boss") or "").lower() == boss_email:
            out.append(em)
    return sorted(out, key=lambda e: (USERS.get(e, {}) or {}).get("created", ""))

def _base_features(email):
    """Die Rechte laut Plan/Rolle – noch OHNE die Ausnahmen des Superadmins."""
    u = USERS.get(email, {}) or {}
    # Mitarbeiter dürfen NUR Belege scannen – nichts anderes.
    if u.get("role") == "employee":
        return {"belege": True, "rechnungen": False, "finanzen": False}
    # Ersteller, Admins und Support: alles offen (die brauchen die App zum Prüfen).
    # Lizenz-Nutzer ebenfalls: deren "Plan" ist ein freier Text (z.B. "Partner-Lizenz"),
    # der nicht in PLAN_FEATURES steht – sie würden sonst auf Starter zurückfallen.
    if (_is_creator(email)
            or u.get("role") in ("admin", "superadmin", "support")
            or u.get("billing") == "license"):
        return {k: True for k in FEATURE_KEYS}
    return _plan_features(u.get("plan", "starter"))

def _features_for(email):
    """Welche Bereiche darf dieser Nutzer sehen?
    Grundlage ist der Abo-Plan. Der Superadmin kann je Nutzer davon abweichen."""
    base = _base_features(email)
    # Ausnahmen, die der Superadmin gesetzt hat (kann freischalten ODER sperren)
    override = (SETTINGS.get(email, {}) or {}).get("features", {})
    for k in FEATURE_KEYS:
        if k in override:
            base[k] = bool(override[k])
    return base

def _feature_on(email, key):
    return _features_for(email).get(key, True)

def _next_number(email, kind):
    """Fortlaufende Nummer je Nutzer und Typ (invoice/offer). Pflicht bei Rechnungen."""
    counters = COUNTERS.get(email, {})
    current  = counters.get(kind, 0) + 1
    counters[kind] = current
    COUNTERS[email] = counters
    year = datetime.now().year
    prefix = {"invoice": "RE", "offer": "AN"}.get(kind, "NR")
    return f"{prefix}-{year}-{current:04d}"

# ── STUFE 1: Kunden / Kontakte ──────────────────────────────────────

@app.route("/api/customers", methods=["GET"])
def get_customers():
    email = _require_login()
    if not email: return jsonify({"error":"Nicht eingeloggt"}), 401
    return jsonify(CUSTOMERS.get(email, []))

@app.route("/api/customers", methods=["POST"])
def create_customer():
    email = _require_login()
    if not email: return jsonify({"error":"Nicht eingeloggt"}), 401
    data = request.get_json()
    name = (data.get("name","") or "").strip()
    if not name:
        return jsonify({"error":"Name/Firma ist erforderlich"}), 400
    customers = CUSTOMERS.get(email, [])
    cid = (max([c["id"] for c in customers], default=0) + 1) if customers else 1
    customer = {
        "id": cid,
        "name":     name,
        "contact":  (data.get("contact","") or "").strip(),
        "email":    (data.get("email","") or "").strip(),
        "phone":    (data.get("phone","") or "").strip(),
        "street":   (data.get("street","") or "").strip(),
        "zip":      (data.get("zip","") or "").strip(),
        "city":     (data.get("city","") or "").strip(),
        "country":  (data.get("country","Deutschland") or "").strip(),
        "tax_id":   (data.get("tax_id","") or "").strip(),
        "notes":    (data.get("notes","") or "").strip(),
        "created":  datetime.now().isoformat(),
    }
    customers.append(customer)
    CUSTOMERS[email] = customers
    return jsonify({"success":True,"customer":customer})

@app.route("/api/customers/<int:cid>", methods=["PUT"])
def update_customer(cid):
    email = _require_login()
    if not email: return jsonify({"error":"Nicht eingeloggt"}), 401
    data = request.get_json()
    customers = CUSTOMERS.get(email, [])
    for c in customers:
        if c["id"] == cid:
            for field in ("name","contact","email","phone","street","zip","city","country","tax_id","notes"):
                if field in data:
                    c[field] = (data.get(field,"") or "").strip()
            CUSTOMERS[email] = customers
            return jsonify({"success":True,"customer":c})
    return jsonify({"error":"Kunde nicht gefunden"}), 404

@app.route("/api/customers/<int:cid>", methods=["DELETE"])
def delete_customer(cid):
    email = _require_login()
    if not email: return jsonify({"error":"Nicht eingeloggt"}), 401
    customers = [c for c in CUSTOMERS.get(email, []) if c["id"] != cid]
    CUSTOMERS[email] = customers
    return jsonify({"success":True})

# ── STUFE 5: Artikel / Leistungen ───────────────────────────────────

@app.route("/api/articles", methods=["GET"])
def get_articles():
    email = _require_login()
    if not email: return jsonify({"error":"Nicht eingeloggt"}), 401
    return jsonify(ARTICLES.get(email, []))

@app.route("/api/articles", methods=["POST"])
def create_article():
    email = _require_login()
    if not email: return jsonify({"error":"Nicht eingeloggt"}), 401
    data = request.get_json()
    name = (data.get("name","") or "").strip()
    if not name:
        return jsonify({"error":"Bezeichnung ist erforderlich"}), 400
    articles = ARTICLES.get(email, [])
    aid = (max([a["id"] for a in articles], default=0) + 1) if articles else 1
    article = {
        "id": aid,
        "name":  name,
        "price": float(data.get("price", 0) or 0),
        "unit":  (data.get("unit","Stück") or "").strip(),
        "vat":   float(data.get("vat", 19) or 19),
        "created": datetime.now().isoformat(),
    }
    articles.append(article)
    ARTICLES[email] = articles
    return jsonify({"success":True,"article":article})

@app.route("/api/articles/<int:aid>", methods=["PUT"])
def update_article(aid):
    email = _require_login()
    if not email: return jsonify({"error":"Nicht eingeloggt"}), 401
    data = request.get_json()
    articles = ARTICLES.get(email, [])
    for a in articles:
        if a["id"] == aid:
            if "name"  in data: a["name"]  = (data.get("name","") or "").strip()
            if "price" in data: a["price"] = float(data.get("price",0) or 0)
            if "unit"  in data: a["unit"]  = (data.get("unit","Stück") or "").strip()
            if "vat"   in data: a["vat"]   = float(data.get("vat",19) or 19)
            ARTICLES[email] = articles
            return jsonify({"success":True,"article":a})
    return jsonify({"error":"Artikel nicht gefunden"}), 404

@app.route("/api/articles/<int:aid>", methods=["DELETE"])
def delete_article(aid):
    email = _require_login()
    if not email: return jsonify({"error":"Nicht eingeloggt"}), 401
    ARTICLES[email] = [a for a in ARTICLES.get(email, []) if a["id"] != aid]
    return jsonify({"success":True})

# ── STUFE 2: Rechnungen ─────────────────────────────────────────────

def _calc_totals(items):
    """Berechnet Netto, MwSt (nach Satz gruppiert) und Brutto."""
    net = 0.0
    vat_groups = {}
    for it in items:
        qty   = float(it.get("qty", 1) or 0)
        price = float(it.get("price", 0) or 0)
        vsatz = float(it.get("vat", 19) or 0)
        line_net = qty * price
        net += line_net
        vat_groups[vsatz] = vat_groups.get(vsatz, 0.0) + line_net * vsatz / 100.0
    vat_total = sum(vat_groups.values())
    gross = net + vat_total
    return {
        "net":   round(net, 2),
        "vat":   round(vat_total, 2),
        "gross": round(gross, 2),
        "vat_groups": {str(k): round(v, 2) for k, v in vat_groups.items()},
    }

def _gross(invoice):
    """Brutto-Summe einer Rechnung – sicher, auch bei alten/kaputten Datensätzen.
    Verhindert einen Absturz, falls eine Rechnung mal keine 'totals' hat."""
    try:
        return float(((invoice or {}).get("totals") or {}).get("gross", 0) or 0)
    except (ValueError, TypeError):
        return 0.0

@app.route("/api/invoices", methods=["GET"])
def get_invoices():
    email = _require_login()
    if not email: return jsonify({"error":"Nicht eingeloggt"}), 401
    return jsonify(INVOICES.get(email, []))

@app.route("/api/invoices", methods=["POST"])
def create_invoice():
    email = _require_login()
    if not email: return jsonify({"error":"Nicht eingeloggt"}), 401
    data = request.get_json()
    customer_id = data.get("customer_id")
    items       = data.get("items", [])
    if not customer_id:
        return jsonify({"error":"Bitte einen Kunden wählen"}), 400
    if not items:
        return jsonify({"error":"Bitte mindestens eine Position hinzufügen"}), 400
    customer = next((c for c in CUSTOMERS.get(email, []) if c["id"] == customer_id), None)
    if not customer:
        return jsonify({"error":"Kunde nicht gefunden"}), 404

    totals = _calc_totals(items)
    invoices = INVOICES.get(email, [])
    iid = (max([i["id"] for i in invoices], default=0) + 1) if invoices else 1
    number = _next_number(email, "invoice")
    today  = datetime.now()
    due    = today + timedelta(days=int(data.get("due_days", 14) or 14))
    invoice = {
        "id": iid,
        "number":   number,
        "customer": dict(customer),
        "items":    items,
        "date":     today.strftime("%d.%m.%Y"),
        "due_date": due.strftime("%d.%m.%Y"),
        "intro":    (data.get("intro","") or "").strip(),
        "outro":    (data.get("outro","") or "").strip(),
        "totals":   totals,
        "status":   "offen",
        "created":  today.isoformat(),
    }
    invoices.append(invoice)
    INVOICES[email] = invoices
    return jsonify({"success":True,"invoice":invoice})

@app.route("/api/invoices/<int:iid>/status", methods=["PUT"])
def update_invoice_status(iid):
    email = _require_login()
    if not email: return jsonify({"error":"Nicht eingeloggt"}), 401
    data   = request.get_json()
    status = data.get("status","offen")
    invoices = INVOICES.get(email, [])
    for inv in invoices:
        if inv["id"] == iid:
            inv["status"] = status
            INVOICES[email] = invoices
            return jsonify({"success":True})
    return jsonify({"error":"Rechnung nicht gefunden"}), 404

@app.route("/api/invoices/<int:iid>", methods=["DELETE"])
def cancel_invoice(iid):
    email = _require_login()
    if not email: return jsonify({"error":"Nicht eingeloggt"}), 401
    invoices = INVOICES.get(email, [])
    for inv in invoices:
        if inv["id"] == iid:
            inv["status"] = "storniert"
            INVOICES[email] = invoices
            return jsonify({"success":True})
    return jsonify({"error":"Rechnung nicht gefunden"}), 404

@app.route("/api/invoices/<int:iid>/pdf")
def invoice_pdf(iid):
    email = _require_login()
    if not email: return redirect(url_for("login"))
    invoice = next((i for i in INVOICES.get(email, []) if i["id"] == iid), None)
    if not invoice:
        return "Rechnung nicht gefunden", 404
    user = USERS[email]
    return render_template("invoice_pdf.html", invoice=invoice, seller=_company_for(email), is_offer=False)

# ── STUFE 3: Angebote / Aufträge ────────────────────────────────────

@app.route("/api/offers", methods=["GET"])
def get_offers():
    email = _require_login()
    if not email: return jsonify({"error":"Nicht eingeloggt"}), 401
    return jsonify(OFFERS.get(email, []))

@app.route("/api/offers", methods=["POST"])
def create_offer():
    email = _require_login()
    if not email: return jsonify({"error":"Nicht eingeloggt"}), 401
    data = request.get_json()
    customer_id = data.get("customer_id")
    items       = data.get("items", [])
    if not customer_id: return jsonify({"error":"Bitte einen Kunden wählen"}), 400
    if not items:       return jsonify({"error":"Bitte mindestens eine Position hinzufügen"}), 400
    customer = next((c for c in CUSTOMERS.get(email, []) if c["id"] == customer_id), None)
    if not customer: return jsonify({"error":"Kunde nicht gefunden"}), 404

    totals = _calc_totals(items)
    offers = OFFERS.get(email, [])
    oid = (max([o["id"] for o in offers], default=0) + 1) if offers else 1
    number = _next_number(email, "offer")
    today  = datetime.now()
    offer = {
        "id": oid,
        "number":   number,
        "customer": dict(customer),
        "items":    items,
        "date":     today.strftime("%d.%m.%Y"),
        "intro":    (data.get("intro","") or "").strip(),
        "outro":    (data.get("outro","") or "").strip(),
        "totals":   totals,
        "status":   "offen",
        "created":  today.isoformat(),
    }
    offers.append(offer)
    OFFERS[email] = offers
    return jsonify({"success":True,"offer":offer})

@app.route("/api/offers/<int:oid>/status", methods=["PUT"])
def update_offer_status(oid):
    email = _require_login()
    if not email: return jsonify({"error":"Nicht eingeloggt"}), 401
    data   = request.get_json()
    status = data.get("status","offen")
    offers = OFFERS.get(email, [])
    for o in offers:
        if o["id"] == oid:
            o["status"] = status
            OFFERS[email] = offers
            return jsonify({"success":True})
    return jsonify({"error":"Angebot nicht gefunden"}), 404

@app.route("/api/offers/<int:oid>/to-invoice", methods=["POST"])
def offer_to_invoice(oid):
    email = _require_login()
    if not email: return jsonify({"error":"Nicht eingeloggt"}), 401
    offer = next((o for o in OFFERS.get(email, []) if o["id"] == oid), None)
    if not offer: return jsonify({"error":"Angebot nicht gefunden"}), 404

    invoices = INVOICES.get(email, [])
    iid = (max([i["id"] for i in invoices], default=0) + 1) if invoices else 1
    number = _next_number(email, "invoice")
    today  = datetime.now()
    due    = today + timedelta(days=14)
    invoice = {
        "id": iid, "number": number,
        "customer": offer["customer"], "items": offer["items"],
        "date": today.strftime("%d.%m.%Y"), "due_date": due.strftime("%d.%m.%Y"),
        "intro": offer.get("intro",""), "outro": offer.get("outro",""),
        "totals": offer["totals"], "status": "offen",
        "from_offer": offer["number"], "created": today.isoformat(),
    }
    invoices.append(invoice)
    INVOICES[email] = invoices
    offers = OFFERS.get(email, [])
    for o in offers:
        if o["id"] == oid: o["status"] = "angenommen"
    OFFERS[email] = offers
    return jsonify({"success":True,"invoice":invoice})

@app.route("/api/offers/<int:oid>/pdf")
def offer_pdf(oid):
    email = _require_login()
    if not email: return redirect(url_for("login"))
    offer = next((o for o in OFFERS.get(email, []) if o["id"] == oid), None)
    if not offer: return "Angebot nicht gefunden", 404
    user = USERS[email]
    return render_template("invoice_pdf.html", invoice=offer, seller=_company_for(email), is_offer=True)

# ── STUFE 6: Auswertungen ───────────────────────────────────────────

@app.route("/api/reports/summary")
def reports_summary():
    email = _require_login()
    if not email: return jsonify({"error":"Nicht eingeloggt"}), 401
    invoices = INVOICES.get(email, [])
    receipts = RECEIPTS.get(email, [])

    income_paid = sum(_gross(i) for i in invoices if i.get("status")=="bezahlt")
    income_open = sum(_gross(i) for i in invoices if i.get("status")=="offen")
    expenses = sum(float(r.get("total",0) or 0) for r in receipts)

    by_month = {}
    for i in invoices:
        if i.get("status") != "bezahlt": continue
        d = i.get("date","")
        parts = d.split(".")
        if len(parts) == 3:
            key = parts[1] + "." + parts[2]
            by_month[key] = by_month.get(key, 0) + _gross(i)

    return jsonify({
        "income_paid":  round(income_paid, 2),
        "income_open":  round(income_open, 2),
        "expenses":     round(expenses, 2),
        "profit":       round(income_paid - expenses, 2),
        "invoice_count": len(invoices),
        "open_count":   len([i for i in invoices if i.get("status")=="offen"]),
        "by_month":     by_month,
    })

# ── Seite für die Buchhaltung ───────────────────────────────────────

@app.route("/rechnungen")
def rechnungen_page():
    email = _require_login()
    if not email: return redirect(url_for("login"))
    user = USERS[email]
    if user.get("subscription_active") is False and user.get("billing") != "license":
        return redirect(url_for("dashboard"))
    if not _feature_on(email, "rechnungen"):
        return render_template("no_access.html", area="Rechnungen & Kunden"), 403
    return render_template("business.html", user=user, email=email, features=_features_for(email))

@app.route("/finanzen")
def finanzen_page():
    email = _require_login()
    if not email: return redirect(url_for("login"))
    user = USERS[email]
    if user.get("subscription_active") is False and user.get("billing") != "license":
        return redirect(url_for("dashboard"))
    if not _feature_on(email, "finanzen"):
        return render_template("no_access.html", area="Finanzen"), 403
    return render_template("finance.html", user=user, email=email, features=_features_for(email))


# ── STUFE 6b: Finanzübersicht / Kassenbuch (Einkommen kontrollieren) ─
# Manuelle Buchungen: Einnahmen und Ausgaben, Bargeld oder Bank.
# Plus eine persönliche Steuer-Rücklage (KEINE offizielle Steuerberechnung!).

@app.route("/api/finance", methods=["GET"])
def get_finance():
    email = _require_login()
    if not email: return jsonify({"error":"Nicht eingeloggt"}), 401
    if not _feature_on(email, "finanzen"):
        return jsonify({"error":"Kein Zugriff auf Finanzen"}), 403
    entries  = FINANCE.get(email, [])
    settings = SETTINGS.get(email, {})
    return jsonify({"entries": entries, "tax_rate": settings.get("tax_rate", 30)})

@app.route("/api/finance", methods=["POST"])
def add_finance_entry():
    email = _require_login()
    if not email: return jsonify({"error":"Nicht eingeloggt"}), 401
    data = request.get_json()
    desc = (data.get("desc","") or "").strip()
    if not desc:
        return jsonify({"error":"Bitte eine Beschreibung eingeben"}), 400
    try:
        amount = float(data.get("amount", 0) or 0)
    except (ValueError, TypeError):
        return jsonify({"error":"Betrag ungültig"}), 400
    if amount <= 0:
        return jsonify({"error":"Betrag muss größer als 0 sein"}), 400

    entries = FINANCE.get(email, [])
    eid = (max([e["id"] for e in entries], default=0) + 1) if entries else 1
    entry = {
        "id": eid,
        "desc":   desc,
        "amount": round(amount, 2),
        "type":   data.get("type","einnahme"),   # einnahme / ausgabe
        "method": data.get("method","bank"),      # bank / bargeld
        "category": (data.get("category","") or "").strip() or "Allgemein",
        "date":   (data.get("date","") or datetime.now().strftime("%d.%m.%Y")),
        "created": datetime.now().isoformat(),
    }
    entries.append(entry)
    FINANCE[email] = entries
    return jsonify({"success":True,"entry":entry})

@app.route("/api/finance/<int:eid>", methods=["DELETE"])
def delete_finance_entry(eid):
    email = _require_login()
    if not email: return jsonify({"error":"Nicht eingeloggt"}), 401
    FINANCE[email] = [e for e in FINANCE.get(email, []) if e["id"] != eid]
    return jsonify({"success":True})

@app.route("/api/finance/tax-rate", methods=["PUT"])
def set_tax_rate():
    email = _require_login()
    if not email: return jsonify({"error":"Nicht eingeloggt"}), 401
    data = request.get_json()
    try:
        rate = float(data.get("tax_rate", 30) or 0)
    except (ValueError, TypeError):
        rate = 30
    rate = max(0, min(rate, 100))
    settings = SETTINGS.get(email, {})
    settings["tax_rate"] = rate
    SETTINGS[email] = settings
    return jsonify({"success":True,"tax_rate":rate})

# ── Firmendaten (für Rechnungen: Name, Adresse, Logo) ───────────────
# ══ TEAM: Mitarbeiter-Verwaltung (für den Firmen-Chef) ═══════════════

def _employee_public(em):
    """Ein Mitarbeiter für die Anzeige beim Chef."""
    u = USERS.get(em, {}) or {}
    fid = u.get("employee_folder")
    return {
        "email":       em,
        "name":        u.get("name", ""),
        "folder_id":   fid,
        "folder_name": (FOLDERS.get(_boss_of(em), {}) or {}).get(fid, {}).get("name") if fid else None,
        "receipts":    len(RECEIPTS.get(em, []) or []),
        "active":      not u.get("banned"),
    }

def _html_escape(t):
    """Nutzer-Text für die Einbettung in HTML-E-Mails absichern."""
    import html as _h
    return _h.escape(str(t or ""))

@app.route("/api/support", methods=["POST"])
def support_message():
    """Nutzer schickt eine Support-Nachricht. Daraus wird ein TICKET im Panel.
    Der Nutzer bekommt sofort eine freundliche Auto-Bestätigung."""
    email = _require_login()
    if not email:
        return jsonify({"error":"Nicht eingeloggt"}), 401
    data = request.get_json() or {}
    betreff  = (data.get("subject") or "").strip()[:150]
    nachricht = (data.get("message") or "").strip()
    if len(nachricht) < 5:
        return jsonify({"error":"Bitte beschreiben Sie Ihr Anliegen etwas genauer."}), 400
    nachricht = nachricht[:4000]

    user = USERS.get(email, {}) or {}
    name = user.get("name", "") or email.split("@")[0]

    # Ticket anlegen (Status: offen)
    counter = COUNTERS.get("_tickets", {}) or {}
    next_id = int(counter.get("next", 1))
    counter["next"] = next_id + 1
    COUNTERS["_tickets"] = counter

    ticket = {
        "id":         next_id,
        "user_email": email,
        "user_name":  name,
        "user_plan":  user.get("plan", "—"),
        "subject":    betreff or "Support-Anfrage",
        "message":    nachricht,
        "status":     "offen",         # offen | bearbeitung | erledigt
        "assigned_to": None,           # E-Mail des Support-Mitarbeiters
        "reply":      None,            # die Antwort an den Kunden
        "created_at": datetime.now().isoformat(),
        "updated_at": datetime.now().isoformat(),
    }
    TICKETS[str(next_id)] = ticket

    # Freundliche Auto-Antwort an den Nutzer
    _send_email(
        to_email=email,
        subject="Wir haben Ihre Nachricht erhalten – RECEIPTscann Support",
        heading=f"Danke für Ihre Nachricht, {name}!",
        intro="Wir haben Ihre Support-Anfrage erhalten und kümmern uns darum.",
        code="",
        footer_note="Bitte antworten Sie nicht auf diese automatische Bestätigung.",
        from_name="RECEIPTscann Support",
        content_html=(
            '<div style="background:#f3f1fd;border:1px solid #e0daf9;border-radius:12px;padding:20px 22px;margin:0 0 22px;">'
            '<p style="margin:0 0 10px;font-size:15px;color:#3826b8;font-weight:600;">Unser Support meldet sich innerhalb von 48 Stunden bei Ihnen.</p>'
            '<p style="margin:0;font-size:14px;color:#4b5563;line-height:1.6;">Ihre Anfrage ist bei uns eingegangen und wird bearbeitet. Sie müssen nichts weiter tun.</p>'
            '</div>'
            '<p style="margin:0 0 6px;font-size:13px;color:#6b7280;">Ihre Nachricht an uns:</p>'
            f'<div style="border-left:3px solid #d9d3f7;padding:4px 0 4px 14px;font-size:13px;color:#6b7280;line-height:1.6;white-space:pre-wrap">{_html_escape(nachricht)}</div>'
        ),
    )
    return jsonify({"success":True})

# ══ SUPPORT-TICKETS (Panel) ══════════════════════════════════════════

def _ticket_public(t):
    """Ticket für die Anzeige im Panel."""
    return {
        "id":          t.get("id"),
        "user_email":  t.get("user_email"),
        "user_name":   t.get("user_name"),
        "user_plan":   t.get("user_plan"),
        "subject":     t.get("subject"),
        "message":     t.get("message"),
        "status":      t.get("status", "offen"),
        "assigned_to": t.get("assigned_to"),
        "reply":       t.get("reply"),
        "created_at":  t.get("created_at", "")[:16].replace("T", " "),
        "replied_at":  (t.get("replied_at") or "")[:16].replace("T", " "),
    }

@app.route("/api/admin/tickets", methods=["GET"])
def admin_tickets():
    """Ticketliste – Sichtbarkeit je nach Rolle:
       - Support: alle OFFENEN + die eigenen (angenommenen).
       - Admin/Superadmin: alle Tickets."""
    if not is_support_staff():
        return jsonify({"error":"Kein Zugriff"}), 403
    me = (session.get("user") or "").strip().lower()
    rolle = _current_role()
    alle = []
    for k in TICKETS.keys():
        t = TICKETS.get(k)
        if not t:
            continue
        if rolle in ("admin", "superadmin"):
            alle.append(_ticket_public(t))
        else:  # Support
            if t.get("status") == "offen" or (t.get("assigned_to") or "").lower() == me:
                alle.append(_ticket_public(t))
    # Neueste zuerst
    alle.sort(key=lambda x: x["id"], reverse=True)
    # Zähler für die Übersicht
    offen = sum(1 for k in TICKETS.keys() if (TICKETS.get(k) or {}).get("status") == "offen")
    return jsonify({"tickets": alle, "offen": offen, "role": rolle, "me": me})

@app.route("/api/admin/tickets/<tid>/assign", methods=["POST"])
def admin_ticket_assign(tid):
    """Support nimmt ein Ticket an -> Status 'in Bearbeitung', wird ihm zugewiesen."""
    if not is_support_staff():
        return jsonify({"error":"Kein Zugriff"}), 403
    t = TICKETS.get(str(tid))
    if not t:
        return jsonify({"error":"Ticket nicht gefunden"}), 404
    if t.get("status") == "erledigt":
        return jsonify({"error":"Dieses Ticket ist bereits erledigt."}), 400
    me = (session.get("user") or "").strip().lower()
    t["assigned_to"] = me
    t["status"] = "bearbeitung"
    t["updated_at"] = datetime.now().isoformat()
    TICKETS[str(tid)] = t
    return jsonify({"success":True, "ticket": _ticket_public(t)})

@app.route("/api/admin/tickets/<tid>/release", methods=["POST"])
def admin_ticket_release(tid):
    """Support gibt ein angenommenes Ticket wieder frei -> zurück auf 'offen'."""
    if not is_support_staff():
        return jsonify({"error":"Kein Zugriff"}), 403
    t = TICKETS.get(str(tid))
    if not t:
        return jsonify({"error":"Ticket nicht gefunden"}), 404
    if t.get("status") == "erledigt":
        return jsonify({"error":"Erledigte Tickets können nicht freigegeben werden."}), 400
    t["assigned_to"] = None
    t["status"] = "offen"
    t["updated_at"] = datetime.now().isoformat()
    TICKETS[str(tid)] = t
    return jsonify({"success":True, "ticket": _ticket_public(t)})

@app.route("/api/admin/tickets/<tid>/reply", methods=["POST"])
def admin_ticket_reply(tid):
    """Antwort an den Kunden senden -> Ticket wird 'erledigt'.
    Die Antwort geht als schöne E-Mail (mit Logo) raus."""
    if not is_support_staff():
        return jsonify({"error":"Kein Zugriff"}), 403
    t = TICKETS.get(str(tid))
    if not t:
        return jsonify({"error":"Ticket nicht gefunden"}), 404
    if t.get("status") == "erledigt":
        return jsonify({"error":"Dieses Ticket wurde bereits beantwortet."}), 400
    data = request.get_json() or {}
    antwort = (data.get("reply") or "").strip()
    if len(antwort) < 2:
        return jsonify({"error":"Bitte eine Antwort eingeben."}), 400
    antwort = antwort[:6000]

    me = (session.get("user") or "").strip().lower()
    # Falls noch nicht angenommen: mit dem Antworten automatisch übernehmen.
    if not t.get("assigned_to"):
        t["assigned_to"] = me

    # Antwort-E-Mail an den Kunden
    kunde_name = t.get("user_name") or t.get("user_email","").split("@")[0]
    _send_email(
        to_email=t.get("user_email"),
        subject=f"Antwort vom RECEIPTscann Support: {t.get('subject','Ihre Anfrage')}",
        heading=f"Hallo {kunde_name},",
        intro="vielen Dank für Ihre Geduld. Hier ist die Antwort unseres Support-Teams:",
        code="",
        footer_note="Bei weiteren Fragen schreiben Sie uns einfach erneut über die App.",
        from_name="RECEIPTscann Support",
        content_html=(
            f'<div style="background:#f3f1fd;border:1px solid #e0daf9;border-radius:12px;padding:20px 22px;margin:0 0 22px;font-size:14.5px;color:#2f2a4a;line-height:1.7;white-space:pre-wrap">{_html_escape(antwort)}</div>'
            '<p style="margin:0 0 6px;font-size:12.5px;color:#9aa1af;">Ihre ursprüngliche Anfrage:</p>'
            f'<div style="border-left:3px solid #e0daf9;padding:2px 0 2px 14px;font-size:12.5px;color:#9aa1af;line-height:1.6;white-space:pre-wrap">{_html_escape(t.get("message",""))}</div>'
        ),
    )

    t["reply"] = antwort
    t["status"] = "erledigt"
    t["replied_by"] = me
    t["replied_at"] = datetime.now().isoformat()
    t["updated_at"] = datetime.now().isoformat()
    TICKETS[str(tid)] = t
    return jsonify({"success":True, "ticket": _ticket_public(t)})

@app.route("/api/admin/team/<boss_email>", methods=["GET"])
def admin_team_of(boss_email):
    """Für Admin/Superadmin: die Mitarbeiter EINES bestimmten Kunden,
    um sie im Panel zu verwalten (dringende Fälle). Support hat hier KEINEN Zugriff."""
    if _current_role() not in ("admin", "superadmin"):
        return jsonify({"error":"Kein Zugriff"}), 403
    boss_email = (boss_email or "").strip().lower()
    boss = USERS.get(boss_email)
    if not boss:
        return jsonify({"error":"Kunde nicht gefunden"}), 404
    if boss.get("role") == "employee":
        return jsonify({"error":"Dieser Nutzer ist selbst ein Mitarbeiter."}), 400
    limit = get_team_limit(boss.get("plan", "starter"))
    emps  = _employees_of(boss_email)
    return jsonify({
        "boss_email": boss_email,
        "boss_name":  boss.get("name",""),
        "boss_plan":  boss.get("plan","starter"),
        "employees":  [_employee_public(e) for e in emps],
        "used":       len(emps),
        "limit":      limit,
        "can_add":    len(emps) < limit,
    })

@app.route("/api/team", methods=["GET"])
def team_list():
    """Alle Mitarbeiter des angemeldeten Chefs + wie viele Plätze frei sind."""
    email = _require_login()
    if not email: return jsonify({"error":"Nicht eingeloggt"}), 401
    if _is_employee(email):
        return jsonify({"error":"Kein Zugriff"}), 403
    user = USERS.get(email, {}) or {}
    limit = get_team_limit(user.get("plan", "starter"))
    emps  = _employees_of(email)
    return jsonify({
        "employees": [_employee_public(e) for e in emps],
        "used":      len(emps),
        "limit":     limit,
        "can_add":   len(emps) < limit,
    })

@app.route("/api/team", methods=["POST"])
def team_add():
    """Chef fügt einen Mitarbeiter hinzu. Admin/Support/Superadmin können das
    auch FÜR einen Kunden tun (Parameter for_boss)."""
    email = _require_login()
    if not email: return jsonify({"error":"Nicht eingeloggt"}), 401
    if _is_employee(email):
        return jsonify({"error":"Mitarbeiter können keine weiteren Mitarbeiter anlegen."}), 403

    data = request.get_json() or {}
    # Nur Admin/Superadmin dürfen für einen Kunden anlegen (Support NICHT).
    ist_staff = _current_role() in ("admin", "superadmin")

    # Für wen wird der Mitarbeiter angelegt? Admin/Superadmin darf einen Kunden angeben.
    ziel_chef = email
    if data.get("for_boss"):
        if not ist_staff:
            return jsonify({"error":"Nur Admin/Superadmin dürfen Mitarbeiter für Kunden anlegen."}), 403
        ziel_chef = (data.get("for_boss") or "").strip().lower()
        if ziel_chef not in USERS:
            return jsonify({"error":"Ziel-Kunde nicht gefunden."}), 404
        if USERS.get(ziel_chef, {}).get("role") == "employee":
            return jsonify({"error":"Der Ziel-Kunde ist selbst ein Mitarbeiter."}), 400

    boss_user = USERS.get(ziel_chef, {}) or {}
    limit = get_team_limit(boss_user.get("plan", "starter"))
    if limit <= 0:
        return jsonify({"error":"Der Tarif dieses Kunden erlaubt keine Mitarbeiter." if ist_staff and ziel_chef != email else "Ihr Tarif erlaubt keine Mitarbeiter. Bitte upgraden."}), 403

    emps = _employees_of(ziel_chef)
    if len(emps) >= limit:
        return jsonify({"error":f"Mitarbeiter-Limit erreicht ({limit})."}), 403

    emp_email = (data.get("email") or "").strip().lower()
    emp_name  = (data.get("name") or "").strip()
    folder_id = data.get("folder_id") or None

    if not emp_email or "@" not in emp_email:
        return jsonify({"error":"Bitte eine gültige E-Mail eingeben."}), 400
    if emp_email == ziel_chef:
        return jsonify({"error":"Der Chef kann nicht sein eigener Mitarbeiter sein."}), 400
    if emp_email in USERS:
        return jsonify({"error":"Diese E-Mail wird bereits verwendet."}), 400
    if folder_id and folder_id not in (FOLDERS.get(ziel_chef, {}) or {}):
        folder_id = None

    USERS[emp_email] = {
        "name":        emp_name or emp_email.split("@")[0],
        "password":    "",
        "role":        "employee",
        "boss":        ziel_chef,
        "employee_folder": folder_id,
        "plan":        "employee",
        "billing":     "employee",
        "subscription_active": True,
        "receipts_used": 0,
        "receipts_limit": 999999,
        "created":     datetime.now().isoformat(),
    }
    RECEIPTS[emp_email] = []
    return jsonify({"success":True, "employee": _employee_public(emp_email)})

@app.route("/api/team/<emp_email>", methods=["PUT"])
def team_update(emp_email):
    """Chef ändert den zugewiesenen Ordner eines Mitarbeiters (auch monatlich)."""
    email = _require_login()
    if not email: return jsonify({"error":"Nicht eingeloggt"}), 401
    emp_email = (emp_email or "").strip().lower()
    if _boss_of(emp_email) != email:
        return jsonify({"error":"Dieser Mitarbeiter gehört nicht zu Ihnen."}), 403

    data = request.get_json() or {}
    folder_id = data.get("folder_id") or None
    if folder_id and folder_id not in (FOLDERS.get(email, {}) or {}):
        return jsonify({"error":"Ordner nicht gefunden."}), 400

    u = USERS[emp_email]
    u["employee_folder"] = folder_id
    if "name" in data:
        u["name"] = (data["name"] or "").strip() or u["name"]
    USERS[emp_email] = u
    return jsonify({"success":True, "employee": _employee_public(emp_email)})

@app.route("/api/team/<emp_email>", methods=["DELETE"])
def team_remove(emp_email):
    """Mitarbeiter entfernen. Dessen Belege bleiben beim Chef.
    Regel: Der Chef kann erst nach 1 Monat entfernen. Admin/Support/Superadmin
    können jederzeit (für dringende Fälle über den Support)."""
    email = _require_login()
    if not email: return jsonify({"error":"Nicht eingeloggt"}), 401
    emp_email = (emp_email or "").strip().lower()

    ist_staff = _current_role() in ("admin", "superadmin")
    # Wer darf diesen Mitarbeiter entfernen? Der eigene Chef ODER Admin/Superadmin.
    if not ist_staff and _boss_of(emp_email) != email:
        return jsonify({"error":"Dieser Mitarbeiter gehört nicht zu Ihnen."}), 403
    if emp_email not in USERS:
        return jsonify({"error":"Mitarbeiter nicht gefunden."}), 404

    # 1-Monats-Sperre – gilt NUR für den Chef, nicht für Staff.
    if not ist_staff:
        erstellt = (USERS.get(emp_email, {}) or {}).get("created", "")
        try:
            erstellt_dt = datetime.fromisoformat(erstellt)
            tage = (datetime.now() - erstellt_dt).days
            if tage < 30:
                rest = 30 - tage
                return jsonify({"error": f"Mitarbeiter können erst nach 1 Monat entfernt werden (noch {rest} Tage). Bei dringendem Bedarf kontaktieren Sie bitte den Support.",
                                "too_early": True}), 403
        except (ValueError, TypeError):
            pass   # ungültiges Datum -> nicht blockieren

    # Der Chef ist bei Staff-Entfernung evtl. ein anderer -> echten Chef ermitteln
    boss = _boss_of(emp_email) or email

    # Die Belege des Mitarbeiters wandern zum Chef (bleiben erhalten).
    emp_recs = RECEIPTS.get(emp_email, []) or []
    if emp_recs:
        boss_recs = RECEIPTS.get(boss, []) or []
        next_id = max([r.get("id", 0) for r in boss_recs], default=0) + 1
        fid = USERS.get(emp_email, {}).get("employee_folder")
        for r in emp_recs:
            old_id = r.get("id")
            r["id"] = next_id
            r["folder_id"] = fid
            r["from_employee"] = emp_email
            img = RECEIPT_IMAGES.get(_img_key(emp_email, old_id))
            if img:
                RECEIPT_IMAGES[_img_key(boss, next_id)] = img
                del RECEIPT_IMAGES[_img_key(emp_email, old_id)]
            boss_recs.append(r)
            next_id += 1
        RECEIPTS[boss] = boss_recs

    # Konto und Reste des Mitarbeiters gründlich löschen (damit Wieder-Hinzufügen klappt)
    RECEIPTS.pop(emp_email, None)
    FOLDERS.pop(emp_email, None)
    SETTINGS.pop(emp_email, None)
    SECURITY_CODES.pop(emp_email, None)   # evtl. offener Login-Code
    USERS.pop(emp_email, None)
    return jsonify({"success":True})

@app.route("/api/account", methods=["GET"])
def get_account():
    """Eigene Kontodaten (Name, Handynummer, E-Mail) fürs Profil."""
    email = _require_login()
    if not email: return jsonify({"error":"Nicht eingeloggt"}), 401
    u = USERS.get(email, {}) or {}
    return jsonify({
        "name":  u.get("name",""),
        "phone": u.get("phone",""),
        "email": email,
        "plan":  u.get("plan",""),
    })

@app.route("/api/account", methods=["POST"])
def save_account():
    """Ändert die eigenen Kontodaten: Name und/oder Handynummer."""
    email = _require_login()
    if not email: return jsonify({"error":"Nicht eingeloggt"}), 401
    data = request.get_json() or {}
    u = USERS.get(email)
    if not u: return jsonify({"error":"Benutzer nicht gefunden"}), 404
    if "name" in data:
        neu = (data.get("name","") or "").strip()
        if not neu:
            return jsonify({"error":"Der Name darf nicht leer sein."}), 400
        if len(neu) > 80:
            return jsonify({"error":"Der Name ist zu lang."}), 400
        u["name"] = neu
    if "phone" in data:
        tel = (data.get("phone","") or "").strip()
        if len(tel) > 40:
            return jsonify({"error":"Die Telefonnummer ist zu lang."}), 400
        u["phone"] = tel
    USERS[email] = u
    return jsonify({"success":True, "name": u.get("name",""), "phone": u.get("phone","")})

@app.route("/api/welcome-seen", methods=["POST"])
def welcome_seen():
    """Merkt sich, dass der Nutzer das Willkommens-Popup gesehen/übersprungen
    hat – damit es nicht bei jedem Login wieder aufpoppt."""
    email = _require_login()
    if not email: return jsonify({"error":"Nicht eingeloggt"}), 401
    u = USERS.get(email)
    if u:
        u["welcome_seen"] = True
        USERS[email] = u
    return jsonify({"success":True})

@app.route("/api/company", methods=["GET"])
def get_company():
    email = _require_login()
    if not email: return jsonify({"error":"Nicht eingeloggt"}), 401
    s = SETTINGS.get(email, {})
    return jsonify(s.get("company", {}))

@app.route("/api/company", methods=["POST"])
def save_company():
    email = _require_login()
    if not email: return jsonify({"error":"Nicht eingeloggt"}), 401
    data = request.get_json()
    settings = SETTINGS.get(email, {})
    company = settings.get("company", {})
    for field in ("name","street","zip","city","phone","email","tax_id","tax_number","iban","bank"):
        if field in data:
            company[field] = (data.get(field,"") or "").strip()
    # Logo als Data-URL (base64). Größe begrenzen (~500 KB).
    if "logo" in data:
        logo = data.get("logo","") or ""
        if logo and len(logo) > 700000:
            return jsonify({"error":"Logo zu groß. Bitte ein kleineres Bild (max ~500 KB) verwenden."}), 400
        company["logo"] = logo
    settings["company"] = company
    SETTINGS[email] = settings
    return jsonify({"success":True,"company":company})

def _company_for(email):
    """Firmendaten eines Nutzers – fällt auf Kontodaten zurück, wenn leer."""
    s = SETTINGS.get(email, {})
    c = dict(s.get("company", {}))
    user = USERS.get(email, {})
    if not c.get("name"):
        c["name"] = user.get("name","")
    if not c.get("email"):
        c["email"] = email
    return c

def _parse_de_date(s):
    """Wandelt 'TT.MM.JJJJ' in ein date-Objekt. Ungültige -> None."""
    from datetime import date
    parts = (s or "").strip().split(".")
    if len(parts) == 3:
        try:
            return date(int(parts[2]), int(parts[1]), int(parts[0]))
        except (ValueError, TypeError):
            return None
    return None

def _filter_entries_by_period(entries, period, year, month, week):
    """Filtert Buchungen nach Zeitraum (all/week/month/year)."""
    if not period or period == "all":
        return entries
    result = []
    for e in entries:
        d = _parse_de_date(e.get("date",""))
        if not d:
            continue
        if period == "year":
            if year and d.year == int(year):
                result.append(e)
        elif period == "month":
            if year and month and d.year == int(year) and d.month == int(month):
                result.append(e)
        elif period == "week":
            try:
                iso = d.isocalendar()
                wy, ww = int(week.split("-")[0]), int(week.split("-W")[1])
                if iso[0] == wy and iso[1] == ww:
                    result.append(e)
            except (ValueError, IndexError, AttributeError):
                pass
    return result

def _finance_summary(email, period=None, year=None, month=None, week=None):
    """Rechnet die Finanzübersicht zusammen. Optional nach Zeitraum gefiltert."""
    all_entries = FINANCE.get(email, [])
    entries  = _filter_entries_by_period(all_entries, period, year, month, week)
    settings = SETTINGS.get(email, {})
    tax_rate = settings.get("tax_rate", 30)

    # Manuelle Buchungen
    cash_in  = sum(e["amount"] for e in entries if e["type"]=="einnahme" and e["method"]=="bargeld")
    cash_out = sum(e["amount"] for e in entries if e["type"]=="ausgabe" and e["method"]=="bargeld")
    bank_in  = sum(e["amount"] for e in entries if e["type"]=="einnahme" and e["method"]=="bank")
    bank_out = sum(e["amount"] for e in entries if e["type"]=="ausgabe" and e["method"]=="bank")

    total_in  = cash_in + bank_in
    total_out = cash_out + bank_out
    net_income = total_in - total_out

    # Steuer-Rücklage (persönliche Schätzung, KEINE offizielle Berechnung)
    tax_reserve = round(max(net_income, 0) * tax_rate / 100.0, 2)
    after_tax   = round(net_income - tax_reserve, 2)

    return {
        "cash_balance": round(cash_in - cash_out, 2),
        "bank_balance": round(bank_in - bank_out, 2),
        "total_in":     round(total_in, 2),
        "total_out":    round(total_out, 2),
        "net_income":   round(net_income, 2),
        "tax_rate":     tax_rate,
        "tax_reserve":  tax_reserve,
        "after_tax":    after_tax,
        "filtered_entries": entries,
        "count":        len(entries),
    }

@app.route("/api/finance/summary")
def finance_summary():
    email = _require_login()
    if not email: return jsonify({"error":"Nicht eingeloggt"}), 401
    period = request.args.get("period","all")
    year   = request.args.get("year")
    month  = request.args.get("month")
    week   = request.args.get("week")
    return jsonify(_finance_summary(email, period, year, month, week))

@app.route("/api/finance/export/excel")
def finance_export_excel():
    email = _require_login()
    if not email: return redirect(url_for("login"))
    import openpyxl
    from openpyxl.styles import Font, PatternFill
    period = request.args.get("period","all")
    year   = request.args.get("year"); month = request.args.get("month"); week = request.args.get("week")
    s = _finance_summary(email, period, year, month, week)
    entries = s["filtered_entries"]
    wb = openpyxl.Workbook()
    ws = wb.active; ws.title = "Finanzübersicht"

    # Kopf
    ws["A1"] = "Finanzübersicht – RECEIPTscann"
    ws["A1"].font = Font(size=14, bold=True)
    ws["A2"] = "Erstellt am " + datetime.now().strftime("%d.%m.%Y %H:%M")

    # Zusammenfassung
    row = 4
    summary = [
        ("Einnahmen gesamt", s["total_in"]),
        ("Ausgaben gesamt", s["total_out"]),
        ("Netto (Einnahmen - Ausgaben)", s["net_income"]),
        ("Kassenbestand (Bargeld)", s["cash_balance"]),
        ("Kontostand (Bank)", s["bank_balance"]),
        (f"Steuer-Rücklage (geschätzt {s['tax_rate']:.0f}%)", s["tax_reserve"]),
        ("Verbleibt nach Rücklage", s["after_tax"]),
    ]
    for lab, val in summary:
        ws[f"A{row}"] = lab; ws[f"A{row}"].font = Font(bold=True)
        ws[f"B{row}"] = val; ws[f"B{row}"].number_format = '#,##0.00 €'
        row += 1

    # Tabelle der Buchungen
    row += 1
    headers = ["Datum","Beschreibung","Kategorie","Art","Zahlungsweg","Betrag (€)"]
    for col, h in enumerate(headers, 1):
        cell = ws.cell(row=row, column=col, value=h)
        cell.font = Font(bold=True, color="FFFFFF")
        cell.fill = PatternFill("solid", fgColor="4934D4")
    row += 1
    for e in entries:
        signed = e["amount"] if e["type"]=="einnahme" else -e["amount"]
        ws.cell(row=row, column=1, value=e.get("date",""))
        ws.cell(row=row, column=2, value=e.get("desc",""))
        ws.cell(row=row, column=3, value=e.get("category",""))
        ws.cell(row=row, column=4, value="Einnahme" if e["type"]=="einnahme" else "Ausgabe")
        ws.cell(row=row, column=5, value="Bargeld" if e["method"]=="bargeld" else "Bank")
        c = ws.cell(row=row, column=6, value=signed); c.number_format = '#,##0.00 €'
        row += 1

    for col, w in zip("ABCDEF", [14,32,18,12,14,14]):
        ws.column_dimensions[col].width = w

    buf = BytesIO(); wb.save(buf); buf.seek(0)
    fname = "Finanzuebersicht_" + datetime.now().strftime("%Y%m%d") + ".xlsx"
    return send_file(buf, as_attachment=True, download_name=fname,
                     mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")

@app.route("/api/finance/export/pdf")
def finance_export_pdf():
    email = _require_login()
    if not email: return redirect(url_for("login"))
    period = request.args.get("period","all")
    year   = request.args.get("year"); month = request.args.get("month"); week = request.args.get("week")
    s = _finance_summary(email, period, year, month, week)
    entries = s["filtered_entries"]
    user = USERS[email]
    return render_template("finance_pdf.html", entries=entries, s=s, user=user,
                           today=datetime.now().strftime("%d.%m.%Y"))

@app.route("/api/debug/licenses")
def debug_licenses():
    # Show how many licenses exist (for debugging)
    return jsonify({"count": len(LICENSES), "codes": list(LICENSES.keys())})

@app.route("/api/debug/key")
def debug_key():
    key = get_api_key()
    raw = os.environ.get("ANTHROPIC_API_KEY","")
    return jsonify({"key_set":bool(key),"starts_with_sk":key.startswith("sk-"),
        "had_newlines":"\n" in raw or "\r" in raw,"length":len(key),"preview":key[:12]+"..." if key else "leer"})

if __name__ == "__main__":
    # Debug-Modus nur lokal (ohne SECRET_KEY = lokale Entwicklung).
    # Auf Railway läuft Gunicorn – dort ist Debug ohnehin aus.
    ist_lokal = not os.environ.get("SECRET_KEY")
    app.run(debug=ist_lokal)
