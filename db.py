"""
db.py — Datenbank-Schicht für RECEIPTscann
────────────────────────────────────────────────────────────────
Speichert alle Daten dauerhaft in einer echten Datenbank.

- Auf Railway: PostgreSQL (über DATABASE_URL Umgebungsvariable)
- Lokal / ohne DATABASE_URL: SQLite-Datei (receiptscann.db)

Die Daten werden als JSON in Tabellen gespeichert (Key-Value).
So bleibt der restliche Code fast gleich – statt Dictionaries
benutzt die App jetzt diese Store-Objekte, die sich wie
Dictionaries verhalten, aber alles dauerhaft speichern.
"""

import os
import json

DATABASE_URL = os.environ.get("DATABASE_URL", "").strip()
USE_POSTGRES = DATABASE_URL.startswith("postgres")

if USE_POSTGRES:
    import psycopg2
    import psycopg2.extras
    # Railway gibt manchmal "postgres://" – psycopg2 braucht "postgresql://"
    if DATABASE_URL.startswith("postgres://"):
        DATABASE_URL = DATABASE_URL.replace("postgres://", "postgresql://", 1)
else:
    import sqlite3
    SQLITE_PATH = os.environ.get("SQLITE_PATH", "receiptscann.db")


# ── Verbindung ───────────────────────────────────────────────────
def _connect():
    if USE_POSTGRES:
        return psycopg2.connect(DATABASE_URL)
    else:
        conn = sqlite3.connect(SQLITE_PATH)
        return conn


def init_db():
    """Erstellt die Tabellen, falls sie noch nicht existieren."""
    conn = _connect()
    cur  = conn.cursor()
    # Eine generische Key-Value-Tabelle pro Datentyp.
    # 'store' = welcher Datentyp (users, receipts, folders, licenses, codes)
    # 'k'     = der Schlüssel (z.B. E-Mail oder Code)
    # 'v'     = die Daten als JSON-Text
    if USE_POSTGRES:
        cur.execute("""
            CREATE TABLE IF NOT EXISTS kv_store (
                store TEXT NOT NULL,
                k     TEXT NOT NULL,
                v     TEXT NOT NULL,
                PRIMARY KEY (store, k)
            )
        """)
    else:
        cur.execute("""
            CREATE TABLE IF NOT EXISTS kv_store (
                store TEXT NOT NULL,
                k     TEXT NOT NULL,
                v     TEXT NOT NULL,
                PRIMARY KEY (store, k)
            )
        """)
    conn.commit()
    cur.close()
    conn.close()


def _ph():
    """Platzhalter-Zeichen: %s für Postgres, ? für SQLite."""
    return "%s" if USE_POSTGRES else "?"


# ── Store: verhält sich wie ein Dictionary, speichert aber in DB ──
class Store:
    """
    Ein Store fühlt sich an wie ein normales dict, aber jeder
    Zugriff geht in die Datenbank. Beispiel:
        USERS["max@test.de"] = {...}   -> speichert dauerhaft
        USERS["max@test.de"]           -> lädt aus der DB
        "max@test.de" in USERS         -> prüft in der DB
        del USERS["max@test.de"]       -> löscht aus der DB
    """
    def __init__(self, store_name):
        self.store = store_name

    def _run(self, sql, params=(), fetch=None):
        conn = _connect()
        cur  = conn.cursor()
        cur.execute(sql, params)
        result = None
        if fetch == "one":
            result = cur.fetchone()
        elif fetch == "all":
            result = cur.fetchall()
        conn.commit()
        cur.close()
        conn.close()
        return result

    def __getitem__(self, key):
        row = self._run(
            f"SELECT v FROM kv_store WHERE store={_ph()} AND k={_ph()}",
            (self.store, str(key)), fetch="one")
        if row is None:
            raise KeyError(key)
        return json.loads(row[0])

    def __setitem__(self, key, value):
        v = json.dumps(value, default=str)
        if USE_POSTGRES:
            self._run(
                f"""INSERT INTO kv_store (store, k, v) VALUES ({_ph()},{_ph()},{_ph()})
                    ON CONFLICT (store, k) DO UPDATE SET v = EXCLUDED.v""",
                (self.store, str(key), v))
        else:
            self._run(
                f"""INSERT INTO kv_store (store, k, v) VALUES ({_ph()},{_ph()},{_ph()})
                    ON CONFLICT (store, k) DO UPDATE SET v = excluded.v""",
                (self.store, str(key), v))

    def __delitem__(self, key):
        self._run(
            f"DELETE FROM kv_store WHERE store={_ph()} AND k={_ph()}",
            (self.store, str(key)))

    def __contains__(self, key):
        row = self._run(
            f"SELECT 1 FROM kv_store WHERE store={_ph()} AND k={_ph()}",
            (self.store, str(key)), fetch="one")
        return row is not None

    def get(self, key, default=None):
        try:
            return self[key]
        except KeyError:
            return default

    def setdefault(self, key, default):
        if key in self:
            return self[key]
        self[key] = default
        return default

    def pop(self, key, *args):
        try:
            val = self[key]
            del self[key]
            return val
        except KeyError:
            if args:
                return args[0]
            raise

    def keys(self):
        rows = self._run(
            f"SELECT k FROM kv_store WHERE store={_ph()}",
            (self.store,), fetch="all") or []
        return [r[0] for r in rows]

    def values(self):
        rows = self._run(
            f"SELECT v FROM kv_store WHERE store={_ph()}",
            (self.store,), fetch="all") or []
        return [json.loads(r[0]) for r in rows]

    def items(self):
        rows = self._run(
            f"SELECT k, v FROM kv_store WHERE store={_ph()}",
            (self.store,), fetch="all") or []
        return [(r[0], json.loads(r[1])) for r in rows]

    def __iter__(self):
        return iter(self.keys())

    def __len__(self):
        row = self._run(
            f"SELECT COUNT(*) FROM kv_store WHERE store={_ph()}",
            (self.store,), fetch="one")
        return row[0] if row else 0

    def save(self, key, value):
        """
        Speichert ein (ggf. geändertes) Objekt zurück in die DB.
        Aufrufen nach jeder Änderung an verschachtelten Daten, z.B.:
            u = USERS[email]
            u['receipts_used'] += 1
            USERS.save(email, u)
        """
        self[key] = value


# Die fertigen Stores – ersetzen die alten Dictionaries
USERS     = Store("users")
RECEIPTS  = Store("receipts")
FOLDERS   = Store("folders")
LICENSES  = Store("licenses")
CUSTOMERS = Store("customers")   # Stufe 1: Kunden/Kontakte (pro Nutzer)
INVOICES  = Store("invoices")    # Stufe 2: Rechnungen (pro Nutzer)
ARTICLES  = Store("articles")    # Stufe 5: Artikel/Leistungen (pro Nutzer)
OFFERS    = Store("offers")      # Stufe 3: Angebote/Aufträge (pro Nutzer)
COUNTERS  = Store("counters")    # Fortlaufende Nummern (Rechnung, Angebot)
FINANCE   = Store("finance")     # Finanzübersicht: manuelle Buchungen (pro Nutzer)
SETTINGS  = Store("settings")    # Nutzer-Einstellungen (Firmendaten, Steuer-% etc.)
CONFIG    = Store("config")       # Globale Einstellungen (Preise, Feature-Schalter)
# Original-Belegbilder liegen BEWUSST in einem eigenen Store, je Bild eine Zeile
# (Schlüssel: "email:beleg-id"). Sonst müsste bei jedem Laden der Belegliste
# die ganze Bildmenge mitgelesen werden -> langsam und teuer im Arbeitsspeicher.
RECEIPT_IMAGES = Store("receipt_images")
BANNED_IPS = Store("banned_ips")   # Zur Missbrauchsabwehr gesperrte IP-Adressen
TICKETS = Store("tickets")         # Support-Anfragen (Ticketsystem im Panel)
SECURITY_LOG = Store("security_log")  # Sicherheits-Ereignisse (Fehlversuche, Sperren, Admin-Aktionen)
