#!/usr/bin/env bash
# Reinicia APENAS a GUI (gui.py) sem derrubar orquestrador nem llama-server.
# Economiza ~120s de reload do modelo em comparacao com ./start.sh completo.
#
# Pre-requisito: start.sh ja iniciou o stack (orq + llama-server no ar).
# Uso: sudo ./restart_gui.sh
#
# O que este script faz:
#   1. Mata start.sh (o watchdog — so monitora os PIDs antigos, nao serve mais)
#   2. Mata a gui.py antiga
#   3. Sobe nova gui.py (orquestrador e llama-server continuam intactos)
#   4. Se tudo subir, fine. Se der problema: sudo ./start.sh para reinicio completo.

set -u
cd "$(dirname "$0")"

GUI_PID=$(pgrep -f "python3 gui\.py" | head -1)
START_PIDS=$(pgrep -f "bash.*start\.sh")

if [ -z "$GUI_PID" ]; then
    echo "[restart_gui] gui.py nao encontrada. Use sudo ./start.sh para iniciar o stack."
    exit 1
fi

# Verifica que o orquestrador esta rodando antes de prosseguir
if ! curl -sf http://127.0.0.1:11434/api/ps >/dev/null 2>&1; then
    echo "[restart_gui] Orquestrador nao responde em :11434. Use sudo ./start.sh."
    exit 1
fi

echo "[restart_gui] Encerrando watchdog (start.sh) e gui.py antiga..."
# Mata start.sh primeiro para que ele nao tente derrubar o orquestrador ao detectar
# que gui.py morreu
[ -n "$START_PIDS" ] && kill $START_PIDS 2>/dev/null
kill "$GUI_PID" 2>/dev/null
sleep 1

# Confirma que a porta :8000 liberou
for i in $(seq 1 8); do
    ss -ltn 2>/dev/null | grep -q ':8000[[:space:]]' || break
    sleep 1
done

echo "[restart_gui] Iniciando nova gui.py..."
python3 gui.py >> gui.log 2>&1 &
NEW_GUI=$!
sleep 2

if curl -sf http://127.0.0.1:8000/api/models >/dev/null 2>&1; then
    echo "[restart_gui] OK — GUI no ar (pid=$NEW_GUI) em http://localhost:8000"
    echo "[restart_gui] Atualize o navegador com Ctrl+Shift+R."
    echo ""
    echo "NOTA: start.sh foi encerrado. Se gui.py ou orquestrador travarem,"
    echo "      use sudo ./start.sh para reinicio completo."
else
    echo "[restart_gui] ERRO: GUI nao respondeu. Veja gui.log. Use sudo ./start.sh para reinicio completo."
    exit 1
fi
