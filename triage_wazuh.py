#!/usr/bin/env python3
"""Triage des 1000 alertes Wazuh (PDF -> JSON -> verdict VP/FP/A investiguer).
Usage : python3 triage_wazuh.py DEVOIR__wazuh_alerts_1000.pdf
Necessite : poppler-utils (pdftotext).  Sortie : 4 fichiers CSV
"""
import sys, re, json, csv, subprocess, collections
from datetime import datetime, timedelta

pdf = sys.argv[1] if len(sys.argv) > 1 else "DEVOIR__wazuh_alerts_1000.pdf"

# ---------- 1. PDF -> liste d'alertes JSON ----------
txt = subprocess.run(["pdftotext", "-layout", pdf, "-"], capture_output=True, text=True, check=True).stdout
txt = txt.replace("\f", "")
txt = re.sub(r"-\n", "-", txt).replace("\n", " ")
dec, i, events = json.JSONDecoder(), 0, []
while i < len(txt):
    while i < len(txt) and txt[i] == " ":
        i += 1
    if i >= len(txt):
        break
    try:
        obj, i = dec.raw_decode(txt, i)
        events.append(obj)
    except ValueError:
        i = txt.find('{"timestamp"', i + 1)
        if i < 0:
            break
print(f"{len(events)} alertes lues")

# ---------- 2. Outils ----------
def internal(ip):
    return bool(ip) and (ip.startswith("10.") or ip.startswith("192.168."))

def ts(e):
    return datetime.strptime(e["timestamp"][:19], "%Y-%m-%dT%H:%M:%S")

def path_of(e):
    m = re.search(r"'([^']+)'", e.get("full_log", ""))
    return m.group(1) if m else ""

CRIT = {"/etc/passwd", "/etc/shadow", "/etc/sudoers", "/usr/bin/sudo", "/bin/ls",
        "/home/deploy/.ssh/authorized_keys", "/var/log/secure", "/etc/crontab"}
WEB = {"/var/www/html/index.php", "/tmp/update.sh"}
ADM = {"monitor", "deploy"}
pkg = collections.defaultdict(list)
for e in events:
    if e["rule"]["id"] == "100302":
        pkg[e["agent"]["name"]].append(ts(e))
def near_pkg(e):
    return any(abs(ts(e) - t) <= timedelta(minutes=30) for t in pkg[e["agent"]["name"]])

# ---------- 3. Regles de triage ----------
# retour : (verdict, priorite, categorie, mitre, justification)
def triage(e):
    r, rid, d = e["rule"], e["rule"]["id"], e["rule"]["description"]
    data, log = e.get("data") or {}, e.get("full_log", "")
    ip = data.get("srcip")
    if rid == "5712":
        return "VP", "P2", "Brute force SSH", "T1110", f"Brute force SSH depuis IP externe {ip}"
    if rid == "5710":
        if internal(ip):
            return "A investiguer", "P3", "Echec SSH interne", "T1110", "Echec depuis IP interne"
        return "VP", "P3", "Brute force SSH", "T1110", f"Echec de mot de passe depuis {ip} (user '{data.get('srcuser')}' = liste de mots de passe/comptes courants)"
    if rid == "5715":
        if "publickey" in log and internal(ip):
            return "FP", "P4", "Connexion SSH legitime", "", "Auth par cle publique depuis hote interne connu"
        return "A investiguer", "P2", "Connexion SSH", "T1078", "Connexion SSH inhabituelle"
    if rid in ("550", "553", "554"):
        p, act = path_of(e), {"550": "modifie", "553": "supprime", "554": "cree"}[rid]
        if p == "/opt/app/config.yml":
            return "A investiguer", "P3", "FIM config applicative", "T1565", f"{p} {act} : verifier ticket de changement / deploiement"
        if p in ("/usr/bin/sudo", "/bin/ls") and rid != "553" and near_pkg(e):
            return "FP", "P4", "FIM + mise a jour", "", f"{p} {act} a +-30 min d'une mise a jour dpkg sur la meme machine"
        if p in ("/var/log/secure",) and rid == "553":
            return "VP", "P1", "Effacement de logs", "T1070", "Suppression du journal d'auth : anti-forensics"
        if p in CRIT:
            sev = "P2" if p in ("/etc/crontab", "/home/deploy/.ssh/authorized_keys") else "P1"
            m = "T1098.004" if "authorized_keys" in p else "T1053.003" if "crontab" in p else "T1036/T1548" if "sudo" in p or p == "/bin/ls" else "T1098/T1003"
            return "VP", sev, "Integrite fichier critique (FIM)", m, f"{p} {act} sans mise a jour/ticket correle : fichier systeme critique"
        if p in WEB:
            return "VP", "P2", "Webshell / dropper", "T1505.003/T1105", f"{p} {act} : script suspect ou page web alteree"
        return "A investiguer", "P3", "FIM", "", f"{p} {act}"
    if rid == "5402":
        c, u = data.get("command", ""), data.get("srcuser")
        if "shadow" in c:
            return "VP", "P1", "Vol de hashes", "T1003.008", f"{u} lit /etc/shadow via sudo"
        if "passwd" in c:
            return "VP", "P2", "Modif /etc/passwd", "T1136/T1098", f"{u} edite /etc/passwd via sudo"
        if u in ADM:
            return "VP", "P2", "Escalade de privileges", "T1548.003", f"Shell root ({c}) obtenu par le compte de service '{u}'"
        return "A investiguer", "P2", "Escalade de privileges", "T1548.003", f"Shell root par '{u}' : verifier si c'est un admin habilite"
    if rid == "5401":
        return "FP", "P4", "Admin legitime", "", f"sudo {data.get('command')} : maintenance normale"
    if rid == "31101":
        if internal(ip):
            return "VP", "P2", "Scan web interne", "T1595", f"Scanner ({data.get('user_agent')}) depuis hote interne {ip}"
        return "VP", "P4", "Reconnaissance web", "T1595", f"Scanner {data.get('user_agent')} depuis {ip} (HTTP 403)"
    if rid in ("31103", "31104", "31105", "31106"):
        k = {"31103": "Injection SQL", "31104": "XSS", "31105": "Path traversal", "31106": "Injection de commande"}[rid]
        pr = "P2" if internal(ip) else "P3"
        return "VP", pr, k, "T1190", f"{k} depuis {ip}, bloquee (HTTP {data.get('status')}) : tentative sans succes" + (" - source INTERNE" if internal(ip) else "")
    if rid == "60104" and "failed" in d:
        return "VP", "P2", "Brute force Windows", "T1110", f"4625 sur compte '{data['win']['eventdata']['targetUserName']}' depuis {data['win']['eventdata']['ipAddress']}"
    if rid == "60104":
        ed = data["win"]["eventdata"]
        return "A investiguer", "P3", "Tache planifiee (persistance)", "T1053.005", f"Tache '{ed['commandLine'].split(chr(34))[1]}' -> C:\\Tools\\script.bat par {ed['user']} : meme script sous plusieurs noms 'legitimes'"
    if rid == "60106":
        ed = data["win"]["eventdata"]; u, lt, ip = ed["targetUserName"], ed["logonType"], ed["ipAddress"]
        if not internal(ip):
            return "VP", "P1" if lt == "10" or u.lower() in ("admin", "administrator", "svc_backup", "system") else "P2", "Connexion Windows depuis Internet", "T1078", f"Logon reussi de '{u}' (type {lt}) depuis IP externe {ip}"
        if u == "svc_backup" and lt == "10":
            return "A investiguer", "P3", "Compte de service en RDP", "T1078", "Compte de service en session interactive RDP"
        return "FP", "P4", "Logon legitime", "", f"Logon '{u}' depuis IP interne {ip}"
    if rid == "510":
        return "A investiguer", "P2", "Rootcheck", "T1014", f"Rootkit suspect sur {data.get('file')} : rootcheck genere des FP, confirmer avec rkhunter/chkrootkit/debsums"
    if rid == "100210":
        return "VP", "P1", "Reverse shell / telechargement malveillant", "T1059/T1105", f"{data.get('command','')[:60]} (user {data.get('srcuser')}) -> {data.get('dstip')}"
    if rid == "100200":
        return "VP", "P1", "Execution malveillante Windows", "T1059.001", "Commande suspecte : " + data["win"]["eventdata"]["commandLine"][:60]
    if rid == "100211":
        return "FP", "P4", "Execution de processus normale", "", f"{data.get('command')} : commande d'exploitation courante"
    if rid == "61603":
        img = data["win"]["eventdata"]["image"].split("\\")[-1].lower()
        cmd = data["win"]["eventdata"]["commandLine"].lower()
        if img in ("powershell.exe", "schtasks.exe") or "-enc" in cmd or "http" in cmd:
            return "A investiguer", "P3", "Processus a surveiller", "T1059", f"{img} : verifier la ligne de commande"
        return "FP", "P4", "Processus legitime", "", f"{img} lance normalement"
    if rid == "4100":
        dp, act = data.get("dstport"), d.split(":")[1].strip(" .")
        if "allowed" in act and not internal(ip) and dp in ("3389", "445", "22"):
            return "VP", "P1", "Port d'administration expose", "T1133", f"Connexion AUTORISEE depuis {ip} vers le port {dp}"
        if "allowed" in act:
            return "FP", "P4", "Trafic autorise normal", "", f"Trafic {act} vers {dp}"
        return "FP", "P4", "Bruit pare-feu (bloque)", "", f"Connexion {act} par le pare-feu : controle efficace, non actionnable"
    return "FP", "P4", "Evenement systeme routinier", "", f"{d}"

# ---------- 4. Application + export ----------
rows, stats = [], collections.Counter()
for e in events:
    v, p, cat, mitre, why = triage(e)
    c = e.get("comment", "")
    rows.append({
        "timestamp": e["timestamp"], "agent": e["agent"]["name"], "rule_id": e["rule"]["id"],
        "description": e["rule"]["description"], "level_wazuh": e["rule"]["level"],
        "verdict": v, "priorite": p, "categorie": cat, "mitre": mitre, "justification": why,
        "commentaire_origine": c,
        "ecart_commentaire": "OUI" if (("FAUX POSITIF" in c and v != "FP") or (c and "FAUX" not in c and v == "FP" and "brute" in c.lower())) else "",
    })
    stats[v] += 1
with open("triage_results.csv", "w", newline="", encoding="utf-8-sig") as f:
    w = csv.DictWriter(f, fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows)
print(dict(stats))

# ---------- 5. Un fichier CSV par verdict ----------
for verdict, name in (("VP", "vrais_positifs.csv"), ("FP", "faux_positifs.csv"), ("A investiguer", "a_investiguer.csv")):
    sub = [r for r in rows if r["verdict"] == verdict]
    with open(name, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0])); w.writeheader(); w.writerows(sub)
    print(f"{name}: {len(sub)} alertes")
