# NetDiscovery — Aide-mémoire Démo

## Chronologie

```
1. Lancement       → ./start_demo.sh
2. Campagne        → Onglet Campagnes → créer "Audit serveur 2026"
3. Scan réseau     → Dashboard → sélectionner la campagne → 127.0.0.1
4. Banner          → Dashboard → IP 127.0.0.1, Port 21 (puis 22)
5. Analyse MITRE   → Dashboard → "vsftpd 2.3.4" (puis "OpenSSH 4.7")
6. Rapport IP      → Rapport → 127.0.0.1
7. Rapport campagne→ Rapport → sélectionner la campagne
   ↳ Cliquer un code MITRE dans le rapport → onglet MITRE
8. SQLMap          → Exploitation → URL, niveau 2
   ↳ "Dump la base" → bouton orange "Cracker les mots de passe"
   ↳ "Exec SQL" → SELECT * FROM users
9. MITRE ATT&CK    → Cliquer les badges → détails
10. Campagnes      → Bouton "Rapport" → récap
```

## Adresses et liens

| Action | Valeur |
|--------|--------|
| Interface web | http://localhost:8000 |
| Cible vulnérable | http://localhost:9000 |
| SQLMap niveau 1 | `http://localhost:9000/artist?id=1` |
| SQLMap niveau 2 | `http://localhost:9000/artist?id=1` (ajoute /search auto) |
| SQLMap niveau 3 | `http://localhost:9000/artist?id=1` (scan approfondi) |
| Scan réseau | `127.0.0.1` |
| Banner port 21 | IP: 127.0.0.1, Port: 21 |
| Banner port 22 | IP: 127.0.0.1, Port: 22 |
| Analyse MITRE | `vsftpd 2.3.4` ou `OpenSSH 4.7` |
| Rapport IP | `127.0.0.1` |
| Exec SQL | `SELECT * FROM users` |

## Résultats attendus

- **Scan** → 1 hôte up, 3 ports (21, 22, 8000)
- **Banner 21** → `220 vsftpd 2.3.4 FTP server ready`
- **Banner 22** → `SSH-2.0-OpenSSH 4.7`
- **Analyse vsftpd** → CVE-2011-2523, Critique, T1059
- **Analyse OpenSSH** → CVE-2008-1483, Moyenne, T1068
- **Rapport IP** → 3 services (2 vulnérables, 1 sécurisé, 1 critique)
- **SQLMap niv.2** → 4 injections (boolean + UNION × 2 endpoints)
- **Dump** → 2 tables (artists: 3, users: 2 avec hashs SHA256)
- **Crack** → 2/2 trouvés → `s3cr3t_p4ss`, `password123`
- **Matrice MITRE** → 4 badges DÉTECTÉ (T1059, T1068, T1190, T1048)
