#!/usr/bin/env python3
"""
Cible vulnérable locale pour la démo NetDiscovery.
- Port 9000 : App Flask avec injection SQL (SQLite)
- Port 8021 : Faux FTP avec bannière vsftpd 2.3.4 (CVE-2011-2523)
- Port 8022 : Faux SSH avec bannière OpenSSH 4.7 (CVE-2008-1483)

Les ports 21/22 (root) sont tentés en fallback si disponibles.
"""

import sqlite3, socket, threading, os, sys, hashlib
from flask import Flask, request

DB_PATH = os.path.join(os.path.dirname(__file__), "vuln_db.sqlite")

# ==================== FLASK APP (port 9000) ====================

flask_app = Flask(__name__)

def init_db():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("CREATE TABLE IF NOT EXISTS artists (id INTEGER PRIMARY KEY, name TEXT, genre TEXT)")
    c.execute("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT, password TEXT, role TEXT)")
    for q in [
        "INSERT OR IGNORE INTO artists VALUES (1, 'Van Gogh', 'Post-Impressionism')",
        "INSERT OR IGNORE INTO artists VALUES (2, 'Picasso', 'Cubism')",
        "INSERT OR IGNORE INTO artists VALUES (3, 'Monet', 'Impressionism')",
        "INSERT OR IGNORE INTO users VALUES (1, 'admin', '" + hashlib.sha256(b's3cr3t_p4ss').hexdigest() + "', 'admin')",
        "INSERT OR IGNORE INTO users VALUES (2, 'user', '" + hashlib.sha256(b'password123').hexdigest() + "', 'user')",
    ]:
        c.execute(q)
    conn.commit()
    conn.close()

init_db()

@flask_app.route("/")
def home():
    return "<h1>Galerie d'Art - Demo</h1><p><a href='/artist?id=1'>Artiste</a></p><p><a href='/search?q=Van'>Recherche</a></p><p><a href='/users'>Utilisateurs</a></p>"

@flask_app.route("/artist")
def artist():
    artist_id = request.args.get("id", "1")
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    query = f"SELECT id, name, genre FROM artists WHERE id = {artist_id}"
    try:
        c.execute(query)
        rows = c.fetchall()
        if rows:
            return "<br>".join([f"{r[0]}: {r[1]} ({r[2]})" for r in rows])
        return "Artiste non trouvé"
    except Exception as e:
        return f"Erreur: {e}"
    finally:
        conn.close()

@flask_app.route("/search")
def search():
    q = request.args.get("q", "")
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    query = f"SELECT id, name, genre FROM artists WHERE name LIKE '%{q}%'"
    try:
        c.execute(query)
        rows = c.fetchall()
        if rows:
            return "<br>".join([f"{r[0]}: {r[1]} ({r[2]})" for r in rows])
        return "Aucun résultat"
    except Exception as e:
        return f"Erreur: {e}"
    finally:
        conn.close()

@flask_app.route("/users")
def list_users():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("SELECT id, username, role FROM users")
    rows = c.fetchall()
    conn.close()
    return "<br>".join([f"{r[0]}: {r[1]} ({r[2]})" for r in rows])

@flask_app.route("/profile")
def profile():
    user_id = request.cookies.get("user_id", "1")
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    query = f"SELECT id, username, role FROM users WHERE id = {user_id}"
    try:
        c.execute(query)
        row = c.fetchone()
        if row:
            return f"<h1>{row[1]}</h1><p>Rôle: {row[2]}</p>"
        return "Utilisateur non trouvé"
    except Exception as e:
        return f"Erreur: {e}"
    finally:
        conn.close()


# ==================== FAKE SERVICE BANNERS ====================

BANNERS = {
    8021: b"220 vsftpd 2.3.4 FTP server ready\r\n",
    8022: b"SSH-2.0-OpenSSH 4.7\r\n",
    21:   b"220 vsftpd 2.3.4 FTP server ready\r\n",
    22:   b"SSH-2.0-OpenSSH 4.7\r\n",
}

def fake_service(port):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("0.0.0.0", port))
        s.listen(5)
        s.settimeout(1)
        print(f"  [Banner {port}] OK")
        while True:
            try:
                conn, addr = s.accept()
                conn.send(BANNERS[port])
                conn.close()
            except socket.timeout:
                continue
            except:
                break
    except PermissionError:
        print(f"  [Banner {port}] Permission refusée (pas root) — ignoré")
    except OSError as e:
        print(f"  [Banner {port}] {e} — ignoré")


# ==================== MAIN ====================

if __name__ == "__main__":
    print("=== CIBLE VULNÉRABLE LOCALE ===")
    print()

    for port in sorted(BANNERS.keys()):
        t = threading.Thread(target=fake_service, args=(port,), daemon=True)
        t.start()

    print()
    print("  Flask (SQLi) :")
    print("    GET  : http://localhost:9000/artist?id=1")
    print("    GET  : http://localhost:9000/search?q=Van")
    print("    COOKIE : http://localhost:9000/profile  (cookie: user_id=1)")
    print()
    print("  Commandes SQLMap :")
    print("    niveau 1 : sqlmap -u 'http://localhost:9000/artist?id=1' --batch")
    print("    niveau 2 : sqlmap -u 'http://localhost:9000/profile' --cookie 'user_id=1' --batch --level=2")
    print()
    print("  Ctrl+C pour arrêter")
    print()

    flask_app.run(host="0.0.0.0", port=9000, debug=False, threaded=True)
