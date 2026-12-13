#!/usr/bin/env bash
# Sobe o orquestrador (API Ollama-compativel em :11434) e a GUI web (:8000).
# Uso:
#   ./start.sh                      # escolhe sozinho: armazenamento de rede (NFS) se disponivel, senao disco local
#   ./start.sh --nfs                 # forca o armazenamento de rede (NFS; host de EXEMPLO ficticio 192.168.56.50)
#   ./start.sh --local               # forca o disco local
#   MODEL_DIR=/caminho ./start.sh   # caminho explicito (nao mexe em montagem)
# Ctrl+C derruba tudo. Logs: orq.log e gui.log (no proprio diretorio do projeto)
set -u
cd "$(dirname "$0")"

NFS_HOST="${NFS_HOST:-192.168.56.50}"
NFS_EXPORT="/srv/models/gguf"
NFS_MNT="${NFS_MNT:-/mnt/models}"
LOCAL_CANDIDATOS=("/run/media/$USER/MODELS" "/media/$USER/MODELS")

log() { echo "[start] $*"; }

disco_local_montado() {
    for d in "${LOCAL_CANDIDATOS[@]}"; do
        if ls "$d"/*.gguf >/dev/null 2>&1; then echo "$d"; return 0; fi
    done
    return 1
}

montar_nfs() {
    # ja montado e servindo arquivos?
    if ls "$NFS_MNT"/*.gguf >/dev/null 2>&1; then return 0; fi
    ping -c1 -W1 "$NFS_HOST" >/dev/null 2>&1 || return 1
    sudo -n mkdir -p "$NFS_MNT" 2>/dev/null || return 1
    sudo -n mount -t nfs -o vers=4,rsize=524288,wsize=524288,hard,timeo=600,retrans=2 \
        "$NFS_HOST:$NFS_EXPORT" "$NFS_MNT" 2>/dev/null || return 1
    ls "$NFS_MNT"/*.gguf >/dev/null 2>&1
}

ESCOLHA="${1:-auto}"
case "$ESCOLHA" in
    --nfs)   MODE=nfs ;;
    --local) MODE=local ;;
    *)      MODE=auto ;;
esac

# MODEL_DIR explicito vence tudo
if [ -n "${MODEL_DIR:-}" ]; then
    log "MODEL_DIR explicito: $MODEL_DIR"
elif [ "$MODE" != "local" ] && montar_nfs; then
    MODEL_DIR="$NFS_MNT"
    log "modelos no armazenamento de rede via NFS ($NFS_HOST:$NFS_EXPORT)"
elif P=$(disco_local_montado); then
    MODEL_DIR="$P"
    [ "$MODE" = "nfs" ] && log "AVISO: pedido --nfs mas NFS indisponivel; usando o disco local"
    log "modelos no disco local ($P)"
else
    echo "ERRO: nenhum .gguf encontrado."
    echo "  disco local: montado?  lsblk  ->  sudo mount /dev/sda1 /media/\$USER/MODELS"
    echo "  NFS:      servidor ligado e na LAN?  ping $NFS_HOST  /  sudo mount $NFS_HOST:$NFS_EXPORT $NFS_MNT"
    exit 1
fi

export MODEL_DIR
TOTAL=$(du -shc "$MODEL_DIR"/*.gguf 2>/dev/null | tail -1 | cut -f1)

pkill -f "orchestrator\.py" 2>/dev/null
pkill -f "gui\.py" 2>/dev/null
pkill -f "llama-server" 2>/dev/null   # orfao do run anterior segura VRAM (SIGTERM nao roda atexit)
# espera as portas e a VRAM realmente liberarem (senao o proximo modelo sobe com
# ngl parcial e gera a 1-3 t/s: o sintoma de "pensando para sempre")
for _ in $(seq 1 20); do
    ss -ltn 2>/dev/null | grep -qE ':(8000|11434|8081)[[:space:]]' || break
    sleep 1
done
sleep 1

# Garante que os logs sejam gravaveis pelo usuario atual (podem estar owned por root de um sudo anterior)
for f in orq.log gui.log; do
    if [ -f "$f" ] && [ ! -w "$f" ]; then
        rm -f "$f" 2>/dev/null || { echo "ERRO: nao consegue remover $f (owned root). Use: sudo rm $f"; exit 1; }
    fi
done

# Remove arquivos de output vazios deixados por runs anteriores (nmap*.txt, dig*.txt, etc.)
# Esses surgem quando o modelo usa -oN basename.txt sem path absoluto, gerando root-owned files no CWD
HERE="$(pwd)"
find "$HERE" -maxdepth 1 \( -name 'nmap*.txt' -o -name 'dig*.txt' -o -name 'ffuf*.txt' \
    -o -name 'whatweb*.txt' -o -name 'ping*.txt' -o -name 'masscan*.txt' \
    -o -name 'gobuster*.txt' -o -name 'nikto*.txt' -o -name 'hydra*.txt' \
    -o -name 'arp-scan*.txt' \) -empty -delete 2>/dev/null || true

python3 orchestrator.py > orq.log 2>&1 &
ORQ=$!
sleep 1
python3 gui.py > gui.log 2>&1 &
GUI=$!
cleanup() {
    kill $ORQ $GUI 2>/dev/null
    pkill -f llama-server 2>/dev/null
    echo; echo "parado."
}
trap cleanup INT TERM

echo "---------------------------------------------------------"
echo " Orquestrador:  http://localhost:11434   (voce nao abre isso)"
echo " INTERFACE:     http://localhost:8000    <- abra este"
echo " Modelos em:    $MODEL_DIR   ($TOTAL)"
echo " VRAM livre:    $(nvidia-smi --query-gpu=memory.free --format=csv,noheader)"
echo " 1o carregamento: ~90 s (NFS) / ~5 min (disco local USB 2.0)"
echo "---------------------------------------------------------"

# Monitora os dois filhos: encerra tudo se qualquer um crashar
while true; do
    if ! kill -0 $ORQ 2>/dev/null; then
        echo "[start] ERRO: orchestrator.py encerrou inesperadamente (veja $PWD/orq.log)"
        kill $GUI 2>/dev/null
        pkill -f llama-server 2>/dev/null
        exit 1
    fi
    if ! kill -0 $GUI 2>/dev/null; then
        echo "[start] ERRO: gui.py encerrou inesperadamente (veja $PWD/gui.log)"
        kill $ORQ 2>/dev/null
        pkill -f llama-server 2>/dev/null
        exit 1
    fi
    sleep 5
done
