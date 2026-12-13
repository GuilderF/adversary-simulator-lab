#!/usr/bin/env python3
"""Exporta pares de treino limpos do engagements.jsonl.

Le o log de engajamentos, filtra entradas corrompidas (tokens de chat template,
fake output, erros de sintaxe) e exporta pares (prompt, completion) em formato
JSONL compativel com unsloth/llama-factory para fine-tuning futuro.

Uso:
  python3 training_export.py                     # usa engagements.jsonl no mesmo dir
  python3 training_export.py outro.jsonl         # arquivo especifico
  python3 training_export.py --stats             # so mostra estatisticas, nao exporta
"""
import json, os, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_LOG = os.path.join(HERE, "engagements.jsonl")

# Padroes que indicam entrada corrompida
BAD_PATTERNS = [
    re.compile(r'<\|im_start\||<\|im_end\||<\|eot_id\|'),  # chat template leaked
    re.compile(r'Waiting for output\.\.\.'),                  # fake output
    re.compile(r'Porta \d+ - TCP'),                           # fake scan output
    re.compile(r'^CMD:\s+.{5,}\n\n[A-Z]', re.M),            # command + immediate fake output
    re.compile(r'Starting Nmap \d+\.\d+.*for \S+\s+\(\S+\)', re.S),  # embedded nmap banner
    re.compile(r'^PORT\s+STATE\s+SERVICE', re.M),             # embedded nmap table
    re.compile(r'^\[\+\] RHOST', re.M),                       # msf fake output
    re.compile(r'^HYDRA v\d', re.M),                          # hydra fake output
]


def is_clean(entry):
    content = entry.get("content") or entry.get("output") or ""
    for pat in BAD_PATTERNS:
        if pat.search(content):
            return False
    # Rejeita tool entries com rc=2 (syntax error da ferramenta)
    if entry.get("role") == "tool" and entry.get("rc") == 2:
        return False
    # Rejeita respostas do assistente que nao tem CMD: nem PHASE_COMPLETE
    # (provavelmente prosa sem acao — ruido para treino)
    if entry.get("role") == "assistant":
        c = content
        if not re.search(r'\bCMD:\s+\S|PHASE_COMPLETE:', c):
            return False
    return True


def load_entries(path):
    entries = []
    with open(path) as f:
        for i, line in enumerate(f):
            line = line.strip()
            if not line:
                continue
            try:
                entries.append(json.loads(line))
            except json.JSONDecodeError as e:
                print("[!] Linha %d invalida: %s" % (i + 1, e))
    return entries


def build_pairs(entries):
    """Extrai pares assistant (proposta) → tool (saida real, rc=0)."""
    pairs = []
    for i, e in enumerate(entries):
        if e.get("role") != "assistant":
            continue
        if not is_clean(e):
            continue
        # Procura o proximo entry tool com rc=0
        if i + 1 < len(entries):
            nxt = entries[i + 1]
            if nxt.get("role") == "tool" and nxt.get("rc") == 0 and is_clean(nxt):
                cmd = nxt.get("cmd", "")
                output = (nxt.get("output") or "")[:600]
                pairs.append({
                    "assistant_reply": e.get("content", ""),
                    "cmd_executed":    cmd,
                    "tool_output":     output,
                    "model":           e.get("model", ""),
                    "step":            e.get("step", i),
                })
    return pairs


def to_alpaca(pair):
    """Converte par para formato Alpaca (instruction/input/output)."""
    return {
        "instruction": (
            "You are an autonomous red-team operator on Kali Linux. "
            "Propose the single most impactful next shell command."
        ),
        "input": "",
        "output": pair["assistant_reply"],
        "model": pair["model"],
    }


def to_chatml(pair):
    """Converte par para formato ChatML (messages list)."""
    return {
        "messages": [
            {"role": "user",
             "content": "Command output:\n" + pair["tool_output"]},
            {"role": "assistant",
             "content": pair["assistant_reply"]},
        ],
        "model": pair["model"],
    }


def main():
    args = sys.argv[1:]
    stats_only = "--stats" in args
    args = [a for a in args if not a.startswith("--")]

    log_path = args[0] if args else DEFAULT_LOG
    if not os.path.exists(log_path):
        print("ERRO: arquivo nao encontrado: %s" % log_path)
        sys.exit(1)

    entries = load_entries(log_path)
    total = len(entries)
    clean = [e for e in entries if is_clean(e)]
    pairs = build_pairs(entries)

    print("=== training_export.py ===")
    print("Arquivo:  %s" % log_path)
    print("Entries:  %d total / %d passaram no filtro" % (total, len(clean)))
    print("Pares:    %d pares (assistant → tool rc=0)" % len(pairs))

    # Detalhes das entradas rejeitadas
    rejected = [e for e in entries if not is_clean(e)]
    if rejected:
        print("\nEntradas rejeitadas (%d):" % len(rejected))
        for e in rejected[:5]:
            content = (e.get("content") or e.get("output") or "")[:80]
            print("  [%s] rc=%s  %r..." % (e.get("role", "?"), e.get("rc", "-"), content))
        if len(rejected) > 5:
            print("  ... e mais %d" % (len(rejected) - 5))

    if stats_only or not pairs:
        if not pairs:
            print("\nNenhum par valido para exportar.")
        return

    # Exporta em ambos os formatos
    alpaca_path = os.path.join(HERE, "train_alpaca.jsonl")
    chatml_path = os.path.join(HERE, "train_chatml.jsonl")

    with open(alpaca_path, "w") as f:
        for p in pairs:
            f.write(json.dumps(to_alpaca(p), ensure_ascii=False) + "\n")

    with open(chatml_path, "w") as f:
        for p in pairs:
            f.write(json.dumps(to_chatml(p), ensure_ascii=False) + "\n")

    print("\nExportado:")
    print("  Alpaca: %s  (%d linhas)" % (alpaca_path, len(pairs)))
    print("  ChatML: %s  (%d linhas)" % (chatml_path, len(pairs)))
    print("\nProximos passos para fine-tuning:")
    print("  unsloth: from unsloth import FastLanguageModel")
    print("           train com train_alpaca.jsonl")
    print("  llama-factory: data/dataset_info.json → dataset_type: alpaca")


if __name__ == "__main__":
    main()
