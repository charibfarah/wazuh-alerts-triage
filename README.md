# Triage de 1000 alertes Wazuh — vrais / faux positifs et remédiation

**Auteure :** Farah Charib — Cybersécurité et Audit des Systèmes d'Information, ESTT
**Source :** `DEVOIR__wazuh_alerts_1000.pdf` (1000 alertes JSON, 10 agents, du 21 au 23/11/2026)
**Fichiers :** `triage_wazuh.py` (script reproductible) · `triage_results.csv` (verdict par alerte) · ce rapport

---

## 1. Méthode

1. Extraction des 1000 alertes du PDF (`pdftotext`) puis parsing JSON.
2. Pour chaque alerte : règle Wazuh, agent, IP source (interne `10.x` / `192.168.x` ou externe), utilisateur, commande, fichier touché, code HTTP, type de logon.
3. Verdict à partir du **contexte**, pas du niveau Wazuh seul :
   - **VP (vrai positif)** : activité malveillante ou non autorisée, qu'elle ait réussi ou non.
   - **FP (faux positif / bénin)** : activité légitime ou bruit non actionnable (ex. connexion bloquée par le pare-feu).
   - **À investiguer** : indéterminé sans information externe (ticket de changement, vérification sur la machine).
4. Priorité : **P1** réponse immédiate · **P2** même jour · **P3** sous 72 h · **P4** aucune action.
5. Corrélation : mise à jour `dpkg` sur le même agent à ±30 min (explique une modification de `/bin/ls` ou `sudo`), IP externe vs interne, même IP sur plusieurs familles d'alertes.

> Hypothèse : aucun ticket de changement n'est fourni, donc une modification d'un fichier système critique (`/etc/shadow`, `sudoers`, `authorized_keys`…) sans mise à jour corrélée est traitée comme non autorisée.

## 2. Résultats globaux

| Verdict | Alertes | Part |
|---|---:|---:|
| Vrais positifs | **350** | 35,0 % |
| Faux positifs / bénin | **598** | 59,8 % |
| À investiguer | **52** | 5,2 % |

Parmi les 350 VP : **88 en P1**, 88 en P2, 154 en P3, 20 en P4.

## 3. Vrais positifs (par famille)

| Famille | Nb | Prio | MITRE | Constat |
|---|---:|---|---|---|
| Brute force SSH (5710, 5712) | 145 | P2–P3 | T1110 | Comptes `root`, `admin`, `oracle`, `test`, `ubuntu`… depuis 11 IP externes. Aucune connexion SSH réussie depuis l'extérieur (les 40 succès sont tous par clé publique depuis le réseau interne). |
| Brute force Windows (60104 / 4625) | 19 | P2 | T1110 | `Administrator`, `admin`, `guest`, `test` depuis des IP externes. |
| Logon Windows depuis Internet (60106) | 14 | **P1**–P2 | T1078 | Logons **réussis** de `svc_backup`, `admin`, `Administrator`… depuis des IP publiques, dont du RDP (type 10) : compromission possible de comptes. |
| Exécution malveillante (100210, 100200) | 14 | **P1** | T1059, T1105 | `nc -e /bin/sh … 4444`, `curl …malicious-c2… \| bash`, `python3 -c 'import socket…'`, `wget` vers `/tmp/.x`, `powershell -enc`, `whoami & net user`. Reverse shells/téléchargements sur 5 serveurs Linux et 2 postes Windows. |
| Intégrité de fichiers critiques (550/553/554) | 71 | **P1**–P2 | T1098, T1070, T1505 | `/etc/shadow`, `/etc/sudoers`, `authorized_keys`, `/bin/ls`, `/usr/bin/sudo` modifiés ; `/var/log/secure` supprimé (anti-forensics) ; `/tmp/update.sh` et `index.php` créés/supprimés (dropper / webshell). |
| Escalade de privilèges (5402) | 15 | P1–P2 | T1548, T1003.008 | `cat /etc/shadow`, `vim /etc/passwd`, shells root obtenus par les comptes de service `monitor` et `deploy`. |
| Port d'administration exposé (4100 *allowed*) | 12 | **P1** | T1133 | Connexions **autorisées** depuis Internet vers 3389 / 445 / 22. |
| Attaques web (31101, 31103–31106) | 60 | P2–P4 | T1190, T1595 | sqlmap, Nikto, Nmap, XSS, traversal, injection de commande. **Toutes bloquées (HTTP 403)**. 6 viennent de l'hôte interne `10.0.0.99` : hôte compromis ou scan non autorisé. |

### IP à retenir
- **198.51.100.23** : brute force SSH/Windows, attaques web et **cible du reverse shell `nc … 4444`** → probable C2.
- **185.220.101.45** : brute force le plus actif (21) et source du `wget` de payload.
- **45.33.32.156**, **5.188.86.45**, **91.200.12.87**, **193.32.162.151**, **103.27.202.11** : multi-familles (SSH, web, Windows).
- **10.0.0.99** : hôte interne qui attaque le serveur web.

Remarque : plusieurs IP (`198.51.100.x`, `203.0.113.x`, `1.1.1.1`, `8.8.8.8`) sont des plages de documentation ou des DNS publics, ce qui montre que le jeu de données est synthétique. À vérifier sur AbuseIPDB / VirusTotal en conditions réelles.

## 4. Faux positifs (598)

| Famille | Nb | Pourquoi bénin |
|---|---:|---|
| Événements système routiniers (règles 1004xx, logrotate, NTP, DNS, systemd, spooler, GPO, scan Defender, `backup.sh` cron, paquets dpkg) | 447 | Activité d'exploitation normale ; plusieurs descriptions contiennent déjà « benign » ou « False Positive ». |
| Connexions SSH par clé publique depuis hôtes internes | 40 | Clé + IP interne connue (`10.0.0.50`, `10.0.1.5`…). |
| Pare-feu : connexions bloquées / droppées | 49 | Le contrôle a fonctionné ; bruit non actionnable. |
| Exécution de processus normale (`systemctl status sshd`, `worker.py`, `nginx -s reload`) | 20 | Commandes d'exploitation courantes. |
| `sudo apt update` / `systemctl restart nginx` | 15 | Maintenance légitime. |
| Processus Windows (Word, Chrome, svchost) | 11 | Applications légitimes. |
| Logons Windows depuis IP interne | 6 | Utilisateurs identifiés, source interne. |
| Pare-feu : trafic autorisé web | 9 | HTTP/HTTPS sortant ordinaire. |
| FIM + mise à jour dpkg corrélée | 1 | Modification expliquée par une mise à jour. |

**Tuning :** 37 de ces FP ont un niveau Wazuh ≥ 6 (alors qu'ils sont bénins) et 12 VP ont un niveau ≤ 3. Les niveaux ne sont donc pas fiables : il faut les recalibrer.

## 5. À investiguer (52)

| Famille | Nb | Pourquoi indéterminé | Vérification |
|---|---:|---|---|
| Rootcheck (510) | 15 | Rootcheck génère beaucoup de FP, mais cible `sshd` et `cron` sur 6 machines. | `debsums -c`, `rkhunter --check`, comparer les hashs avec les paquets officiels. **Si échec → VP P1.** |
| Tâches planifiées Windows (60104) | 13 | `AdobeUpdate`, `UpdateCheck`, `Backup`, `Cleanup` pointent toutes vers `C:\Tools\script.bat` : noms « légitimes », même script. | Lire le contenu du `.bat`, vérifier qui l'a créé, hash sur VirusTotal. |
| Shell root `bash` / `su -` (5402) | 10 | Utilisateurs possiblement habilités. | Confirmer la liste des admins autorisés. |
| `/opt/app/config.yml` modifié (FIM) | 8 | Peut être un déploiement. | Ticket de changement, `git diff`. |
| PowerShell / schtasks (61603) | 5 | Usage légitime possible. | Lire la ligne de commande complète. |
| RDP `svc_backup` interne | 1 | Un compte de service ne doit pas ouvrir de session interactive. | Vérifier l'usage prévu. |

> **Écart avec les commentaires du fichier :** 9 alertes 554 portent « FAUX POSITIF possible (backup / update) ». Je les garde en VP / à investiguer car elles concernent `/etc/shadow`, `sudoers`, `authorized_keys`, et aucune mise à jour dpkg corrélée n'est visible.

## 6. Plan de remédiation (par priorité)

### P1 — Immédiat
1. **Isoler** les machines avec reverse shell : `proxy-10`, `fw-gateway`, `app-server-03`, `db-server-02`, `backup-09`, `win-workstation-04`, `dev-laptop-08`. Garder une copie mémoire/disque avant de nettoyer.
2. **Bloquer** au pare-feu les IP listées en §3, ainsi que le domaine `malicious-c2.example.com`.
3. **Réinitialiser** les mots de passe et sessions de `svc_backup`, `admin`, `Administrator`, `jdupont`, `sbernard`, `mmartin`. Désactiver `guest` et les comptes inutiles.
4. **Fermer** 3389, 445 et 22 depuis Internet : VPN ou bastion uniquement.
5. **Restaurer** `/etc/sudoers`, `/etc/shadow`, `authorized_keys`, `/bin/ls`, `/usr/bin/sudo` depuis une source saine (`apt install --reinstall sudo coreutils`) et vérifier avec `debsums`.
6. **Rotation des clés SSH** et audit de `authorized_keys` sur tous les serveurs.

### P2 — Même jour
7. **Fail2ban** sur SSH ; `PermitRootLogin no`, `PasswordAuthentication no`, clés uniquement.
8. **Audit** de l'hôte `10.0.0.99` (scan non autorisé ou compromission).
9. **Retirer** les droits sudo de `monitor` et `deploy` (ou limiter à des commandes précises) ; `sudo` en liste blanche.
10. **Inspecter** `/tmp/update.sh`, `/var/www/html/index.php` ; scanner à la recherche de webshells (`grep -R "eval(\|base64_decode" /var/www`).
11. **Envoyer les logs vers un stockage distant** (le `/var/log/secure` supprimé montre que les logs locaux ne suffisent pas).

### P3 — Sous 72 h
12. **WAF** (ModSecurity / OWASP CRS), requêtes préparées, validation des entrées ; blocage des User-Agents `sqlmap`, `Nikto`.
13. **Windows** : verrouillage de compte après 5 échecs, MFA, désactiver RDP exposé, AppLocker/WDAC interdisant `C:\Users\*\AppData\Local\Temp\*.exe`, journalisation PowerShell (Script Block Logging).
14. **Tâches planifiées** : retirer celles au nom trompeur, créer une liste blanche.

### P4 — Amélioration continue
15. **Réduire le bruit** : désactiver ou regrouper les règles routinières, recalibrer les niveaux incohérents, ajouter une liste d'IP/comptes de confiance (CDB lists).
16. **Règle de corrélation** : « N échecs SSH puis succès depuis la même IP » → P1 ; « alerte FIM suivie d'une activité `dpkg` » → baisse de priorité.
17. **Enrichissement** : AbuseIPDB / VirusTotal / MISP sur les IP et hashs, intégration TheHive ou Shuffle.

## 7. Limites
- Verdicts fondés sur les seuls logs fournis (pas d'accès aux machines).
- Le jeu de données est synthétique : certains champs sont incohérents (ex. `dstport` vs `DPT=` dans `full_log`). J'ai utilisé le champ structuré `data.*`.
- Le classement « À investiguer » doit être tranché par une vérification technique.

## 8. Reproduire
```bash
sudo apt install -y poppler-utils
python3 triage_wazuh.py DEVOIR__wazuh_alerts_1000.pdf
```
