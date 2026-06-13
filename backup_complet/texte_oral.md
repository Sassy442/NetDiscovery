# NetDiscovery — Texte pour l'oral

## 1. Lancement
J'ai créé un script `start_demo.sh` qui lance deux serveurs en même temps d'un seul clic : l'outil d'attaque sur le port 8000, et une machine vulnérable sur le port 9000. Plus besoin de lancer chaque serveur à la main. On ouvre `http://localhost:8000` dans le navigateur.

## 2. Machine vulnérable (cible)
J'ai fabriqué une fausse application web avec Flask et SQLite, qui fait semblant d'être une galerie d'art. Elle contient volontairement des failles de sécurité : sur la page `artist`, on peut modifier l'identifiant dans l'URL pour faire une injection SQL. J'ai aussi ajouté deux faux services : un serveur FTP avec la bannière `vsftpd 2.3.4` et un serveur SSH avec `OpenSSH 4.7`. Ce sont deux vieilles versions connues pour être vulnérables. Les mots de passe des utilisateurs sont stockés hashés en SHA256, comme dans la vraie vie. Tout tourne en local.

## 3. Créer une campagne
Avant de lancer les tests, je crée une campagne dans l'onglet Campagnes. Une campagne permet de regrouper tous les scans et résultats d'un même projet. Je la baptise "Audit serveur 2026". C'est le point d'entrée : tout ce que je vais faire ensuite sera lié à cette campagne.

## 4. Scan réseau
Je vais dans l'onglet Dashboard. Dans le menu déroulant, je sélectionne ma campagne "Audit serveur 2026". Je tape `127.0.0.1` dans le champ de scan. Le scan Nmap découvre les ports ouverts : le 21 (FTP), le 22 (SSH) et le 8000 (mon outil d'attaque). Les ports sont listés directement dans le résultat. Le scan est automatiquement rattaché à la campagne.

## 5. Banner grabbing + analyse MITRE
Je fais du banner grabbing : je me connecte au port 21, le serveur me répond `vsftpd 2.3.4` ; au port 22, il répond `SSH-2.0-OpenSSH 4.7`. Je connais exactement les logiciels et leurs versions.

J'ai créé une base de correspondances entre les bannières et le référentiel MITRE ATT&CK. Quand j'analyse la bannière `vsftpd 2.3.4`, l'outil me dit : CVE-2011-2523, criticité Critique, technique T1059 (Execution). C'est automatique.

## 6. Rapport
Je génère un rapport pour l'IP `127.0.0.1`. Il consolide tout : scan, bannières, analyse MITRE. Il m'affiche 3 ports, dont 2 vulnérables et 1 critique.

Ensuite je vais dans l'onglet Rapport, section "Rapport par campagne", je sélectionne ma campagne, et j'obtiens le même bilan mais au niveau du projet. Les codes MITRE dans le rapport sont cliquables : je clique sur T1059, ça m'envoie dans l'onglet MITRE avec le détail complet.

## 7. Exploitation SQLMap
Dans l'onglet Exploitation, j'utilise SQLMap pour automatiser les injections SQL. Je lui donne l'URL `http://localhost:9000/artist?id=1`. Trois niveaux possibles : le niveau 1 teste un seul endpoint, le niveau 2 en teste deux (artist + search), le niveau 3 pousse l'analyse plus loin. Je lance niveau 2. SQLMap détecte 4 injections : du boolean-based blind (l'attaquant pose des questions vrai/faux à la base) et du UNION (il extrait des données d'autres tables). Chaque injection est automatiquement reliée à une technique MITRE : T1190 pour l'accès initial, T1048 pour l'exfiltration.

## 8. Dump et craquage de mots de passe
Deux boutons apparaissent après le scan. "Dump la base" utilise `sqlmap --dump` pour extraire toutes les tables. Ça affiche les données dans des tableaux : la table `artists` et la table `users`. Mais les mots de passe sont hashés en SHA256, pas lisibles directement.

Je clique sur "Cracker les mots de passe". L'outil prend les hashs et teste une liste de mots de passe courants (dictionnaire). En instantané, il retrouve `s3cr3t_p4ss` et `password123` parce qu'ils sont dans la liste. Ça illustre le principe du craquage par dictionnaire : on ne déchiffre pas le hash, on teste des candidats jusqu'à trouver une correspondance. Si le mot de passe n'est pas dans la liste, on ne le trouve pas.

Je peux aussi exécuter des requêtes SQL personnalisées avec le champ "Exec SQL", par exemple `SELECT * FROM users`.

## 9. MITRE ATT&CK
Dans l'onglet MITRE, la matrice affiche 5 catégories (Initial Access, Execution, Privilege Escalation, Exfiltration, Impact) avec 6 techniques. Les badges "DÉTECTÉ" s'allument en temps réel pour les techniques que j'ai rencontrées pendant la démo. Ici, 4 techniques sur 6 sont détectées. Je clique sur une technique, un panneau détaillé s'ouvre avec la description, la remédiation, la source de détection, et un lien direct vers `attack.mitre.org`.

## 10. Campagnes (bilan)
Je retourne dans l'onglet Campagnes. Ma campagne "Audit serveur 2026" contient tous les scans que j'ai lancés. Je peux cliquer sur "Rapport" pour revoir le bilan consolidé à tout moment.

## 11. Bilan technique
J'ai utilisé FastAPI pour le backend (léger, rapide), Tailwind CSS pour l'interface, Nmap pour les scans, SQLMap pour l'exploitation SQL, et Flask pour la machine vulnérable. Tout est en Python, tout tourne sur une seule machine. L'architecture est modulaire : on peut ajouter des fonctionnalités sans tout casser.
