# NetDiscovery — Plateforme d'audit réseau

Application de reconnaissance et d'audit réseau automatisé : scan de ports, banner grabbing, mapping MITRE ATT&CK, injection SQL, tests d'authentification, et génération de rapports.

---

## Prérequis

- **Python 3.10+**
- **Nmap** (installé sur le système)
- **SQLMap** (optionnel, nécessaire pour les tests d'injection SQL)
- **pip** (gestionnaire de paquets Python)

### Installation des dépendances système

```bash
# Linux (Debian/Ubuntu/Kali)
sudo apt-get install nmap sqlmap

# macOS
brew install nmap sqlmap
```

---

## Installation

```bash
# Cloner le projet
git clone https://github.com/Sassy442/NetDiscovery.git
cd NetDiscovery

# Installer les dépendances Python
pip install -r requirements.txt
```

---

## Lancement

### Option 1 : Script automatique (recommandé pour la démo)

```bash
./start_demo.sh
```

Ce script lance :
- **FastAPI** (port 8000) — L'interface web d'audit
- **Cible vulnérable** (ports 9000, 8021, 8022) — Serveur Flask SQLi + faux services SSH/FTP

Ouvrir http://localhost:8000

### Option 2 : Manuellement

Terminal 1 — Cible vulnérable :
```bash
python3 vuln_target.py
```

Terminal 2 — API + Interface :
```bash
uvicorn main:app --host 0.0.0.0 --port 8000
```

### Option 3 : Docker

```bash
docker-compose up --build
```

---

## Guide de test pas à pas

### 1. Scan réseau

**Onglet : Dashboard**

| Champ | Valeur |
|-------|--------|
| Cible | `127.0.0.1` (ou `127.0.0.1/32`) |
| Campagne | Laisser vide ou sélectionner une campagne |

**Résultat attendu :** 1 hôte up, ports détectés : 21, 22, 8000, 8021, 8022, 9000

### 2. Banner grabbing

**Onglet : Dashboard**

| Service | IP | Port | Bannière attendue |
|---------|----|------|--------------------|
| FTP | `127.0.0.1` | `8021` | `220 vsftpd 2.3.4 FTP server ready` |
| SSH | `127.0.0.1` | `8022` | `SSH-2.0-OpenSSH_4.7` |

### 3. Analyse MITRE

**Onglet : Dashboard**

Taper la bannière exacte récupérée dans l'étape précédente :

| Bannière saisie | Résultat attendu |
|-----------------|-------------------|
| `vsftpd 2.3.4` | VULNÉRABLE — CVE-2011-2523 (Critique) — T1059 |
| `OpenSSH 4.7` | VULNÉRABLE — CVE-2008-1483 (Moyenne) — T1068 |

### 4. Rapport par IP

**Onglet : Rapport**

| Champ | Valeur |
|-------|--------|
| IP cible | `127.0.0.1` |

**Résultat :** 4+ services listés avec statuts vulnérable/sécurisé, badges MITRE cliquables.

### 5. Campagnes

**Onglet : Campagnes**

1. Créer une campagne : `Audit serveur 2026`
2. Dans **Dashboard**, sélectionner la campagne avant de lancer un scan
3. Revenir dans **Campagnes** → bouton **Rapport** sur la campagne

### 6. SQLMap — Injection SQL

**Onglet : Exploitation**

#### Scan simple (Niveau 1)

| Champ | Valeur |
|-------|--------|
| URL | `http://localhost:9000/artist?id=1` |
| Niveau | `Scan Rapide (--level 1 --risk 1)` |

#### Scan complet (Niveau 2 — recommandé)

| Champ | Valeur |
|-------|--------|
| URL | `http://localhost:9000/artist?id=1` |
| Niveau | `Scan Standard (--level 2 --risk 2)` |

Ajoute automatiquement les tests sur `/search?q=Van` et `/profile` (cookie `user_id=1`).

**Résultat attendu :** 6+ injections détectées (boolean + UNION sur 3 endpoints).

#### Dump de la base

Après un scan réussi, cliquer sur **"Dump la base"**.

**Résultat attendu :** 2 tables :
- `artists` (3 entrées : Van Gogh, Picasso, Monet)
- `users` (2 entrées : admin, user — mots de passe hashés SHA256)

#### Craquage de mots de passe

Après le dump, cliquer sur **"Cracker les mots de passe"**.

**Résultat attendu :** 2/2 hashs crackés :
- `s3cr3t_p4ss` (admin)
- `password123` (user)

#### Requête SQL personnalisée

Après un scan réussi, cliquer sur **"Exec SQL"**, taper :

```sql
SELECT * FROM users
```

**Résultat :** Tableau avec les 2 utilisateurs (id, username, password, role).

### 7. Tests d'authentification

**Onglet : Authentification**

#### SSH

| Champ | Valeur |
|-------|--------|
| IP cible | `127.0.0.1` |
| Port | `8022` |
| Utilisateur | *(laisser vide pour essayer tous les utilisateurs par défaut)* |

**Résultat attendu :** Identifiants valides trouvés (admin/admin, root/root, etc.)

#### FTP

| Champ | Valeur |
|-------|--------|
| IP cible | `127.0.0.1` |
| Port | `8021` |
| Utilisateur | *(laisser vide)* |

**Résultat attendu :** Identifiants FTP valides trouvés.

### 8. Matrice MITRE ATT&CK

**Onglet : MITRE ATT&CK**

Après avoir effectué les étapes 1 à 7, la matrice affiche les techniques détectées :

| Technique | Nom | Tactique | Source |
|-----------|-----|----------|--------|
| T1059 | Command and Scripting Interpreter | Execution | vsftpd 2.3.4 |
| T1068 | Exploitation for Privilege Escalation | Privilege Escalation | OpenSSH 4.7 |
| T1190 | Exploit Public-Facing Application | Initial Access | SQLMap |
| T1048 | Exfiltration Over Alternative Protocol | Exfiltration | SQLMap (UNION) |
| T1110 | Brute Force | Credential Access | Auth SSH/FTP |
| T1078 | Valid Accounts | Persistence | Auth SSH/FTP |

Cliquer sur un badge MITRE pour voir la description, la remédiation, et le lien vers MITRE ATT&CK.

### 9. Export des rapports

Dans l'onglet **Rapport** :
- Boutons **JSON** / **CSV** pour télécharger le rapport par IP
- Boutons **JSON** / **CSV** pour télécharger le rapport de campagne

---

## Résultats attendus (récapitulatif)

| Test | Résultat |
|------|----------|
| Scan réseau | 1 hôte up, 6 ports (21,22,8000,8021,8022,9000) |
| Banner FTP | `220 vsftpd 2.3.4 FTP server ready` |
| Banner SSH | `SSH-2.0-OpenSSH_4.7` |
| Analyse vsftpd | CVE-2011-2523, Critique, T1059 |
| Analyse OpenSSH | CVE-2008-1483, Moyenne, T1068 |
| Rapport IP | 4+ services, résumé vulnérabilités |
| SQLMap niv.2 | 6+ injections, boolean + UNION |
| Dump SQLMap | 2 tables (artists:3, users:2) |
| Crack hashs | 2/2 trouvés : `s3cr3t_p4ss`, `password123` |
| Auth SSH | Identifiants valides trouvés |
| Auth FTP | Identifiants valides trouvés |
| Matrice MITRE | 6 badges DÉTECTÉ |

---

## Cyber Kill Chain

L'outil couvre les phases de la Cyber Kill Chain de Lockheed Martin de la reconnaissance jusqu'à l'exfiltration :

| Phase Kill Chain | Action dans NetDiscovery | Résultat |
|-----------------|--------------------------|----------|
| **1. Reconnaissance** | Scan Nmap (`127.0.0.1`) | 6 ports ouverts identifiés (21, 22, 8000, 8021, 8022, 9000) |
| **2. Weaponization** | Préparation des payloads SQLMap (--level/--risk) | Requêtes SQL injectées (boolean, UNION, time-based) |
| **3. Delivery** | Test d'injection via HTTP (paramètres GET, cookies) | Payloads envoyés aux endpoints `/artist`, `/search`, `/profile` |
| **4. Exploitation** | SQLMap + Auth brute-force (SSH/FTP) | 6+ injections SQL + identifiants valides trouvés (T1190, T1110) |
| **5. Installation** | Comptes par défaut/faibles validés | Persistance via T1078 (Valid Accounts) |
| **6. Command & Control** | *(Hors scope — démo locale)* | — |
| **7. Actions on Objectives** | Dump base de données + craquage de hashs | 2 tables exfiltrées, 2 mots de passe crackés (T1048) |

### Correspondance MITRE ATT&CK — Cyber Kill Chain

| Kill Chain | Techniques MITRE | Tactiques |
|------------|-----------------|-----------|
| Reconnaissance | T1046 (Network Service Scanning) — Nmap | TA0043 — Discovery |
| Exploitation | T1190 (Exploit Public-Facing Application) — SQLMap | TA0001 — Initial Access |
| Exploitation | T1110 (Brute Force) — Auth SSH/FTP | TA0006 — Credential Access |
| Installation | T1078 (Valid Accounts) — Comptes par défaut | TA0003 — Persistence |
| Exfiltration | T1048 (Exfiltration Over Alternative Protocol) — Dump SQL | TA0010 — Exfiltration |
| Impact | T1499 (Endpoint Denial of Service) — Time-based SQLi | TA0040 — Impact |
| Execution | T1059 (Command and Scripting Interpreter) — vsftpd | TA0002 — Execution |
| Privilege Escalation | T1068 (Exploitation for Privilege Escalation) — OpenSSH | TA0004 — Privilege Escalation |

---

## API — Documentation Swagger

Une fois le serveur lancé, la documentation interactive est disponible à :

```
http://localhost:8000/docs
```

---

## Architecture du projet

```
NetDiscovery/
├── main.py            # Backend FastAPI (API + logique métier)
├── vuln_target.py     # Cible vulnérable (Flask + faux SSH/FTP)
├── templates/
│   └── index.html     # Interface web (Tailwind CSS)
├── requirements.txt   # Dépendances Python
├── start_demo.sh      # Script de lancement
├── README.md          # Documentation
├── Dockerfile         # Build Docker
└── docker-compose.yml # Orchestration Docker
```

---

## Dépannage

**Problème :** Les ports 21/22 ne sont pas détectés
→ Lancer le script en root (`sudo ./start_demo.sh`) pour que les faux services puissent bind les ports privilégiés.

**Problème :** SQLMap retourne "non installé"
→ Installer sqlmap : `sudo apt-get install sqlmap`

**Problème :** La VM rame
→ Les faux services SSH/FTP utilisent des sockets bloquants (sans timeout actif). Si le CPU est toujours élevé, vérifier qu'aucun autre processus n'utilise les ports.
