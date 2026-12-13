![Adversary Simulator](assets/banner.webp)

# Adversary Simulator

![Python](https://img.shields.io/badge/Python-3-3776AB?logo=python&logoColor=white)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK-red)
![LLM local](https://img.shields.io/badge/LLM-100%25%20local-blueviolet)
![Red Team](https://img.shields.io/badge/Red%20Team-adversary%20emulation-darkred)
![Uso](https://img.shields.io/badge/uso-laborat%C3%B3rio%20autorizado-orange)

> Simulador de **red team** orientado por modelos de linguagem **locais**, que planeja e executa ciclos de emulação de adversário mapeados ao **MITRE ATT&CK** contra um laboratório virtualizado isolado.

## O que é

O **Adversary Simulator** é um laboratório de emulação de adversário (*adversary emulation*) em que modelos de IA rodando **100% localmente** — via [Ollama](https://ollama.com/) e/ou [llama.cpp](https://github.com/ggml-org/llama.cpp) (`llama-server`) — atuam como operador ofensivo contra máquinas virtuais de um laboratório próprio (por exemplo, em Proxmox VE). Não há dependência de APIs externas de IA: a inferência acontece na própria máquina, offline.

O projeto reúne um **agente de terminal**, uma **interface gráfica web** que roteia pedidos entre modelos locais, um **orquestrador** que gerencia o carregamento dos modelos e scripts de **ciclo de laboratório** que executam engajamentos repetidos contra os alvos, com registro em log e geração de relatórios.

## Destaques

- 🎯 **MITRE ATT&CK** — o agente planeja as ações em termos de táticas e técnicas do framework e adapta o plano conforme a saída das ferramentas.
- 🧠 **LLM 100% local** — modelos locais via Ollama / llama.cpp, sem custo por execução e sem enviar dados do laboratório para serviços externos.
- 🤖 **Agente de terminal** (`agent.py`) — operador no circuito (*human-in-the-loop*), com modos de autonomia `safe`, `ask` e `auto`.
- 🖥️ **GUI web** (`gui.py`) — interface no navegador que une os modelos configurados, roteia cada pedido para o modelo adequado e permite comparar respostas.
- 🔁 **Ciclos de laboratório** (`lab_cycle.sh`, `lab_cycle_multi.sh`) — engajamentos repetidos contra um ou vários alvos do laboratório, com logs por ciclo.
- 📄 **Relatórios** (`report.py`, `report_engagement.py`, `templates/`) — geração de relatórios de engajamento a partir dos registros de execução.
- 🗂️ **Exportação para treino** (`training_export.py`) — converte os registros de engajamento em pares de treino para ajuste fino de modelos.

## Tecnologias

| Área | Tecnologias |
| --- | --- |
| Linguagens | Python 3, Bash |
| Inferência local | Ollama, llama.cpp (`llama-server`), modelos GGUF |
| Framework ofensivo | MITRE ATT&CK |
| Laboratório | Proxmox VE (VMs e snapshots), Kali Linux como estação do agente |
| Interface | GUI web servida localmente (porta 8000) |

## Estrutura do projeto

| Arquivo | Descrição |
| --- | --- |
| `agent.py` | Agente de terminal: planeja em MITRE ATT&CK, executa comandos e adapta o plano |
| `gui.py` | Interface gráfica web com roteamento entre modelos locais |
| `orchestrator.py` | Orquestrador que carrega e serve os modelos locais |
| `start.sh` | Sobe orquestrador + GUI, localizando os modelos (rede NFS ou disco local) |
| `restart_gui.sh` | Reinicia apenas a GUI |
| `lab_cycle.sh` | Ciclo de engajamento contra um alvo do laboratório |
| `lab_cycle_multi.sh` | Ciclos de engajamento contra vários alvos |
| `targets.json` | Inventário de alvos do laboratório (**valores de exemplo fictícios**) |
| `report.py` / `report_engagement.py` | Geração de relatórios de engajamento |
| `training_export.py` | Exportação dos registros para dados de treino |
| `templates/` | Modelos de documentos do engajamento (ROE, regras, checklist) |

## Como executar

### Pré-requisitos

- Python 3 e Bash (ambiente Linux; o agente foi pensado para uma estação Kali Linux).
- [Ollama](https://ollama.com/) e/ou `llama-server` (llama.cpp) com os modelos locais já baixados/configurados.
- Um laboratório **próprio e isolado** (por exemplo, VMs em Proxmox VE) para servir de alvo.

### 1. Clone e configure os alvos

```bash
git clone https://github.com/GuilderF/adversary-simulator-lab.git
cd adversary-simulator-lab
```

Edite `targets.json` com os endereços **do seu** laboratório. Os valores versionados (`192.168.56.0/24`, `exemplo.lab`) são **exemplos fictícios** e devem ser substituídos.

### 2. Interface gráfica (recomendado)

```bash
./start.sh            # localiza os modelos e sobe orquestrador + GUI
# ou, com os modelos já disponíveis:
python3 gui.py
```

Abra <http://localhost:8000> no navegador e escolha o modo: chat (só responde) ou agente (`safe` / `ask` / `auto`).

### 3. Agente de terminal

```bash
python3 agent.py "Enumere os serviços do alvo do laboratório e identifique versões"

MODE=ask  python3 agent.py "sua tarefa"   # confirma cada comando
MODE=auto python3 agent.py "sua tarefa"   # autônomo, sem confirmação
```

Modos do agente:

- `safe` (padrão): executa ações de leitura sozinho e **para para perguntar** antes de comandos de impacto.
- `ask`: confirma **todo** comando antes de executar.
- `auto`: executa de forma autônoma, sem confirmação — use apenas em laboratório descartável.

### 4. Ciclos contra o laboratório (Proxmox)

As credenciais são lidas de variáveis de ambiente — **nunca** versione senhas:

```bash
export PROXMOX_HOST="192.168.56.250"   # exemplo fictício: ajuste ao seu laboratório
export PROXMOX_PASS="<sua-senha>"       # somente no ambiente, fora do repositório

./lab_cycle.sh          # um alvo
./lab_cycle_multi.sh    # vários alvos definidos no script
```

## Configuração e segredos

- Senhas e hosts reais ficam **fora** do repositório, em variáveis de ambiente (`PROXMOX_HOST`, `PROXMOX_PASS`, `MODEL_DIR`, `NFS_HOST` etc.).
- Arquivos locais/pessoais (`scope.txt`, `MANUAL-LOCAL.md`, `LEIA-ME.txt`, `.env`) estão no `.gitignore` e não devem ser versionados.
- Todos os IPs, domínios e nomes de empresa presentes no código são **exemplos fictícios** de laboratório.

## ⚠️ Aviso de uso autorizado

> **Este projeto destina-se exclusivamente a laboratório próprio ou a ambientes em que você tenha autorização explícita e documentada para testar.**
>
> O agente executa comandos reais nas máquinas-alvo. Usar esta ferramenta contra sistemas de terceiros sem autorização pode ser ilegal. O autor não se responsabiliza pelo uso indevido. Em caso de dúvida, não execute.

## Autor

**Victor Sansalone**

- LinkedIn: <https://www.linkedin.com/in/victor-sansalone-5137b0140>
- GitHub: [@GuilderF](https://github.com/GuilderF)
