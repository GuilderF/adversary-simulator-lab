#!/usr/bin/env python3
"""Gera relatório Markdown de um engagement a partir de engagements.jsonl.

Uso:
  python3 report_engagement.py              # última sessão
  python3 report_engagement.py --last       # última sessão (explícito)
  python3 report_engagement.py --session abc123def456
  python3 report_engagement.py --list       # lista todas as sessões disponíveis
"""
import json, os, re, sys, time
from collections import defaultdict

_HERE = os.path.dirname(os.path.abspath(__file__))
LOG   = os.path.join(_HERE, "engagements.jsonl")


def load_sessions():
    sessions = defaultdict(list)
    with open(LOG, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                continue
            sid = entry.get("session") or "legacy"
            sessions[sid].append(entry)
    return dict(sessions)


def fmt_ts(ts):
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts)) if ts else "?"


def fmt_duration(secs):
    if secs < 60:
        return "%ds" % secs
    if secs < 3600:
        return "%dm%ds" % (secs // 60, secs % 60)
    return "%dh%dm" % (secs // 3600, (secs % 3600) // 60)


def generate_report(sid, entries):
    start_entry = next((e for e in entries if e.get("role") == "start"), None)
    tool_entries = [e for e in entries if e.get("role") == "tool"]
    asst_entries = [e for e in entries if e.get("role") == "assistant"]

    target   = (start_entry or {}).get("target", "unknown")
    objective = (start_entry or {}).get("objective", "unknown")
    ts_start = (start_entry or {}).get("ts") or (entries[0].get("ts") if entries else 0)
    ts_end   = entries[-1].get("ts") if entries else ts_start
    duration = int(ts_end - ts_start) if ts_end and ts_start else 0

    # Findings from tool output
    findings = []
    from_patterns = {
        "port":   re.compile(r"(\d+)/(tcp|udp)\s+open\s+(\S[^\n]{0,30})"),
        "path":   re.compile(r"(/\S+)\s+\(Status: [23]\d\d\)"),
        "cred":   re.compile(r"login:\s*(\S+)\s+password:\s*(\S+)", re.I),
        "sqli":   re.compile(r"Parameter:\s+(.+?)\s+\("),
        "cve":    re.compile(r"CVE-\d{4}-\d+"),
        "title":  re.compile(r"<title>([^<]{1,60})</title>", re.I),
        "server": re.compile(r"(?m)^[Ss]erver:\s*(.+)"),
        "hash":   re.compile(r"[a-f0-9]{32}:[a-f0-9]{32}"),
    }

    all_ports, all_paths, all_creds, all_sqli, all_cves, all_titles = [], [], [], [], [], []
    for e in tool_entries:
        out = e.get("output", "")
        for m in from_patterns["port"].finditer(out):
            entry = "Port %s/%s: %s" % (m.group(1), m.group(2), m.group(3).strip()[:40])
            if entry not in all_ports:
                all_ports.append(entry)
        for m in from_patterns["path"].finditer(out):
            if m.group(1) not in all_paths:
                all_paths.append(m.group(1))
        for m in from_patterns["cred"].finditer(out):
            entry = "%s / %s" % (m.group(1), m.group(2))
            if entry not in all_creds:
                all_creds.append(entry)
        for m in from_patterns["sqli"].finditer(out):
            if m.group(1) not in all_sqli:
                all_sqli.append(m.group(1).strip())
        for m in from_patterns["cve"].finditer(out):
            if m.group() not in all_cves:
                all_cves.append(m.group())
        for m in from_patterns["title"].finditer(out):
            if m.group(1) not in all_titles:
                all_titles.append(m.group(1).strip())

    # Commands table
    rows = []
    for e in tool_entries:
        rows.append({
            "step": e.get("step", "?"),
            "ts":   fmt_ts(e.get("ts")),
            "cmd":  (e.get("cmd") or "")[:100],
            "rc":   e.get("rc", "?"),
        })

    # Models used
    models_used = list(dict.fromkeys(e.get("model", "?") for e in asst_entries if e.get("model")))

    lines = []
    lines.append("# Engagement Report")
    lines.append("")
    lines.append("| Field | Value |")
    lines.append("|---|---|")
    lines.append("| Session ID | `%s` |" % sid)
    lines.append("| Target | `%s` |" % target)
    lines.append("| Objective | %s |" % objective)
    lines.append("| Start | %s |" % fmt_ts(ts_start))
    lines.append("| End | %s |" % fmt_ts(ts_end))
    lines.append("| Duration | %s |" % fmt_duration(duration))
    lines.append("| Steps | %d assistant + %d commands |" % (len(asst_entries), len(tool_entries)))
    lines.append("| Models | %s |" % ", ".join(models_used) if models_used else "| Models | unknown |")
    lines.append("")

    if all_ports:
        lines.append("## Open Ports / Services")
        lines.append("")
        for p in all_ports:
            lines.append("- " + p)
        lines.append("")

    if all_titles:
        lines.append("## HTTP Titles")
        lines.append("")
        for t in all_titles:
            lines.append("- " + t)
        lines.append("")

    if all_paths:
        lines.append("## Discovered Paths")
        lines.append("")
        for p in all_paths[:50]:
            lines.append("- `%s`" % p)
        lines.append("")

    if all_creds:
        lines.append("## Credentials Found")
        lines.append("")
        for c in all_creds:
            lines.append("- `%s`" % c)
        lines.append("")

    if all_sqli:
        lines.append("## SQLi Injection Points")
        lines.append("")
        for s in all_sqli:
            lines.append("- `%s`" % s)
        lines.append("")

    if all_cves:
        lines.append("## CVEs Identified")
        lines.append("")
        for c in all_cves:
            lines.append("- " + c)
        lines.append("")

    if rows:
        lines.append("## Commands Executed")
        lines.append("")
        lines.append("| Step | Time | RC | Command |")
        lines.append("|---|---|---|---|")
        for r in rows:
            lines.append("| %s | %s | %s | `%s` |" % (r["step"], r["ts"], r["rc"], r["cmd"].replace("|", "\\|")))
        lines.append("")

    return "\n".join(lines)


def main():
    args = sys.argv[1:]

    if not os.path.exists(LOG):
        print("[ERRO] engagements.jsonl não encontrado em %s" % LOG)
        sys.exit(1)

    sessions = load_sessions()
    if not sessions:
        print("[ERRO] Nenhuma sessão encontrada em %s" % LOG)
        sys.exit(1)

    if "--list" in args:
        print("Sessões disponíveis:")
        for sid, entries in sessions.items():
            start = next((e for e in entries if e.get("role") == "start"), None)
            target = (start or {}).get("target", "?")
            ts = (start or entries[0]).get("ts", 0)
            cmds = sum(1 for e in entries if e.get("role") == "tool")
            print("  %s  |  target: %-20s  |  %s  |  %d cmds"
                  % (sid, target, fmt_ts(ts), cmds))
        return

    if "--session" in args:
        idx = args.index("--session")
        if idx + 1 >= len(args):
            print("[ERRO] --session requer um ID")
            sys.exit(1)
        sid = args[idx + 1]
        if sid not in sessions:
            print("[ERRO] Sessão '%s' não encontrada" % sid)
            sys.exit(1)
    else:
        # Última sessão (por timestamp do primeiro entry)
        sid = max(sessions, key=lambda s: sessions[s][0].get("ts", 0))

    entries = sessions[sid]
    report  = generate_report(sid, entries)
    outfile = os.path.join(_HERE, "engagement_report_%s.md" % sid[:12])
    with open(outfile, "w", encoding="utf-8") as f:
        f.write(report)
    print("[OK] Relatório salvo em: %s" % outfile)
    print()
    print(report[:800] + ("\n[... %d chars restantes ...]" % (len(report) - 800) if len(report) > 800 else ""))


if __name__ == "__main__":
    main()
