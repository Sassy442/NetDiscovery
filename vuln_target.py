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


# ==================== SERVICES RÉELS AVEC AUTH ====================

FAKE_CREDENTIALS = {
    ("admin", "admin"), ("root", "root"), ("user", "password"),
    ("ftp", "ftp"), ("test", "test"), ("admin", "password123"),
    ("admin", "s3cr3t_p4ss"), ("user", "password123"),
    ("demo", "demo"), ("guest", "guest"), ("kali", "kali"),
}

def real_ssh_server(port):
    import paramiko
    try:
        host_key = paramiko.RSAKey.generate(2048)
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("0.0.0.0", port))
        s.listen(5)
        s.settimeout(None)
        print(f"  [SSH {port}] Serveur SSH vulnérable prêt")
        while True:
            try:
                conn, addr = s.accept()
                t = paramiko.Transport(conn)
                t.local_version = "SSH-2.0-OpenSSH_4.7"
                t._local_version = "SSH-2.0-OpenSSH_4.7"
                t.add_server_key(host_key)
                t.banner_timeout = 5
                t.auth_timeout = 10
                class FakeSSHServer(paramiko.ServerInterface):
                    def check_auth_password(self, username, password):
                        if (username, password) in FAKE_CREDENTIALS or username.lower() == password.lower():
                            return paramiko.AUTH_SUCCESSFUL
                        return paramiko.AUTH_FAILED
                    def check_channel_request(self, kind, chanid):
                        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED
                    def get_allowed_auths(self, username):
                        return "password"
                t.start_server(server=FakeSSHServer())
                # Le client s'authentifie et ferme, pas besoin de canal
                t.accept(timeout=0.3)
                t.close()
            except socket.timeout:
                continue
            except EOFError:
                pass
            except Exception:
                pass
    except PermissionError:
        print(f"  [SSH {port}] Permission refusée — ignoré")
    except OSError as e:
        print(f"  [SSH {port}] {e} — ignoré")

def real_ftp_server(port):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("0.0.0.0", port))
        s.listen(5)
        s.settimeout(None)
        print(f"  [FTP {port}] Serveur FTP vulnérable prêt")
        while True:
            try:
                conn, addr = s.accept()
                conn.settimeout(5)
                conn.sendall(b"220 vsftpd 2.3.4 FTP server ready\r\n")
                buf = b""
                user = ""
                done = False
                while not done:
                    try:
                        chunk = conn.recv(1024)
                        if not chunk:
                            break
                        buf += chunk
                        while b"\r\n" in buf:
                            raw, buf = buf.split(b"\r\n", 1)
                            line = raw.decode("utf-8", errors="ignore").strip()
                            if not line:
                                continue
                            parts = line.split()
                            cmd = parts[0].upper() if parts else ""
                            if cmd == "USER":
                                user = parts[-1] if len(parts) > 1 else ""
                                conn.sendall(b"331 Please specify the password.\r\n")
                            elif cmd == "PASS":
                                pwd = parts[-1] if len(parts) > 1 else ""
                                if (user, pwd) in FAKE_CREDENTIALS or (user.lower() == pwd.lower()):
                                    conn.sendall(b"230 Login successful.\r\n")
                                else:
                                    conn.sendall(b"530 Login incorrect.\r\n")
                            elif cmd == "QUIT":
                                conn.sendall(b"221 Goodbye.\r\n")
                                done = True
                            elif cmd in ("SYST",):
                                conn.sendall(b"215 UNIX Type: L8\r\n")
                            elif cmd in ("TYPE", "STRU", "MODE"):
                                conn.sendall(b"200 OK\r\n")
                            elif cmd in ("NOOP",):
                                conn.sendall(b"200 NOOP ok.\r\n")
                            elif cmd in ("PWD", "XPWD"):
                                conn.sendall(b"257 \"/\" is current directory.\r\n")
                            else:
                                conn.sendall(b"500 Unknown command.\r\n")
                    except socket.timeout:
                        break
                conn.close()
            except socket.timeout:
                continue
            except:
                pass
    except PermissionError:
        print(f"  [FTP {port}] Permission refusée — ignoré")
    except OSError as e:
        print(f"  [FTP {port}] {e} — ignoré")


# ==================== MAIN ====================

if __name__ == "__main__":
    print("=== CIBLE VULNÉRABLE LOCALE ===")
    print()

    # Real SSH (8022, fallback 22)
    for p in (8022, 22):
        t = threading.Thread(target=real_ssh_server, args=(p,), daemon=True)
        t.start()

    # Real FTP (8021, fallback 21)
    for p in (8021, 21):
        t = threading.Thread(target=real_ftp_server, args=(p,), daemon=True)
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
    print("  Tests d'auth :")
    print("    SSH 8022 : admin/admin, root/root, user/password...")
    print("    FTP 8021 : admin/admin, root/root, user/password...")
    print()
    print("  Ctrl+C pour arrêter")
    print()

    flask_app.run(host="0.0.0.0", port=9000, debug=False, threaded=True)
