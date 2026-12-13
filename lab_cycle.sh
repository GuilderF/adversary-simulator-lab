#!/usr/bin/env bash
# Ciclo de engajamento automatizado contra lab Proxmox
# Uso: ./lab_cycle.sh [--max-cycles N] [--targets "IP1 IP2 IP3"]
# Cada ciclo: engaja alvo → gera relatório → reverte snapshot → próximo alvo

set -euo pipefail

PROXMOX_HOST="${PROXMOX_HOST:-192.168.56.250}" # EXEMPLO ficticio - ajuste ao seu laboratorio
PROXMOX_PASS="${PROXMOX_PASS:?Defina PROXMOX_PASS no ambiente - nunca versione a senha}"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
LOG_DIR="$SCRIPT_DIR/cycle_logs"
MAX_CYCLES=20
STEP_TIMEOUT=300  # segundos por engajamento
MODE="auto"

mkdir -p "$LOG_DIR"

# Cores
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; BLUE='\033[0;34m'; NC='\033[0m'

log() { echo -e "${BLUE}[$(date '+%H:%M:%S')]${NC} $*"; }
ok()  { echo -e "${GREEN}[OK]${NC} $*"; }
warn(){ echo -e "${YELLOW}[WARN]${NC} $*"; }
err() { echo -e "${RED}[ERR]${NC} $*"; }

# Mapa de IPs para VMIDs no Proxmox (192.168.56.0/24 = rede de EXEMPLO ficticia; ajuste ao seu lab)
declare -A IP_TO_VMID=(
    ["192.168.56.1"]="100"
    ["192.168.56.10"]="101"
    ["192.168.56.114"]="102"
    ["192.168.56.125"]="103"
    ["192.168.56.136"]="105"
)
declare -A IP_TO_NAME=(
    ["192.168.56.1"]="opnsense"
    ["192.168.56.10"]="dc01"
    ["192.168.56.114"]="win11-01"
    ["192.168.56.125"]="kali"
    ["192.168.56.136"]="wazuh-mgr"
)

# Alvos padrão (exclui opnsense do ciclo principal — firewall pode cortar a rota)
DEFAULT_TARGETS="192.168.56.10 192.168.56.114 192.168.56.125 192.168.56.136"
TARGETS="$DEFAULT_TARGETS"

# Parse args
while [[ $# -gt 0 ]]; do
    case $1 in
        --max-cycles) MAX_CYCLES="$2"; shift 2 ;;
        --targets) TARGETS="$2"; shift 2 ;;
        --mode) MODE="$2"; shift 2 ;;
        *) err "Argumento desconhecido: $1"; exit 1 ;;
    esac
done

proxmox_ssh() {
    printf '%s' "$PROXMOX_PASS" > /tmp/.sshpwd_cycle
    chmod 600 /tmp/.sshpwd_cycle
    sshpass -f /tmp/.sshpwd_cycle ssh -o StrictHostKeyChecking=no -o BatchMode=no \
        root@"$PROXMOX_HOST" "$@" 2>/dev/null
    rm -f /tmp/.sshpwd_cycle
}

revert_vm() {
    local ip="$1"
    local vmid="${IP_TO_VMID[$ip]:-}"
    local name="${IP_TO_NAME[$ip]:-$ip}"
    [[ -z "$vmid" ]] && { warn "VMID desconhecido para $ip — skip revert"; return; }

    log "Revertendo VM $vmid ($name) para pre-engagement..."
    proxmox_ssh "
        qm stop $vmid --skiplock 2>/dev/null; sleep 3
        qm rollback $vmid pre-engagement 2>&1 | tail -2
        qm start $vmid 2>&1 | head -1
    " && ok "VM $vmid ($name) revertida e reiniciada" || warn "Revert de $vmid falhou"

    # Aguardar VM subir (máx 60s)
    log "Aguardando VM $name reiniciar..."
    local tries=0
    until nmap -p 22,135,445 --open -T4 "$ip" 2>/dev/null | grep -q 'open' || [[ $tries -ge 12 ]]; do
        ((tries++))
        sleep 5
    done
    [[ $tries -lt 12 ]] && ok "$name online após ${tries}x5s" || warn "$name pode não ter subido ainda"
}

run_engagement() {
    local target="$1"
    local cycle="$2"
    local name="${IP_TO_NAME[$target]:-$target}"
    local task="Engage target $target ($name): perform full MITRE ATT&CK reconnaissance, discovery, and exploitation for red team assessment. Lab environment, authorized testing."
    local log_file="$LOG_DIR/cycle${cycle}_${name}_$(date +%H%M%S).log"

    log "Ciclo $cycle → alvo: $target ($name)"
    echo "CMD: MODE=$MODE python3 $SCRIPT_DIR/agent.py \"$task\""

    MODE="$MODE" timeout "$STEP_TIMEOUT" python3 "$SCRIPT_DIR/agent.py" "$task" \
        2>&1 | tee "$log_file" || {
        warn "Engajamento encerrou (timeout ou erro) — ver $log_file"
    }
    ok "Engajamento $cycle concluído — log: $log_file"
}

generate_report() {
    local cycle="$1"
    log "Gerando relatório do ciclo $cycle..."
    python3 "$SCRIPT_DIR/report_engagement.py" --last \
        && ok "Relatório gerado" || warn "Sem dados suficientes para relatório"
}

# ─── MAIN ───────────────────────────────────────────────────────────────────

log "=== LAB CYCLE — máx $MAX_CYCLES ciclos, mode=$MODE ==="
log "Alvos: $TARGETS"
echo ""

# Verificar rota
if ! ping -c1 -W2 192.168.56.2 &>/dev/null; then
    warn "Sem rota para 192.168.56.0/24 — adicionando..."
    sudo ip route add 192.168.56.0/24 via "${LAB_GATEWAY:-192.168.56.254}" 2>/dev/null || true # EXEMPLO ficticio - defina LAB_GATEWAY
fi

cycle=1
while [[ $cycle -le $MAX_CYCLES ]]; do
    log "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    log "CICLO $cycle / $MAX_CYCLES"
    log "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

    for target in $TARGETS; do
        name="${IP_TO_NAME[$target]:-$target}"
        log "--- Alvo: $target ($name) ---"

        run_engagement "$target" "$cycle"
        generate_report "$cycle"
        revert_vm "$target"
        echo ""
    done

    ok "Ciclo $cycle completo — todos os alvos engajados e revertidos"
    ((cycle++))
done

ok "=== $MAX_CYCLES ciclos concluídos ==="
log "Relatórios em: $LOG_DIR/"
log "Engajamentos em: $SCRIPT_DIR/engagements.jsonl"
