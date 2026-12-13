#!/usr/bin/env python3
"""Orquestrador llama.cpp — expõe uma API COMPATÍVEL COM OLLAMA em :11434,
servindo os 3 GGUF via llama-server (Vulkan/CUDA) com carregamento sob demanda.

Motivo: o disco interno do Kali nao tem espaco para o Ollama copiar 13,6 GiB de
blobs. Aqui nenhum byte e copiado — o llama-server le o GGUF direto de MODEL_DIR
(pendrive hoje, NFS do Raspberry Pi amanha) e mantem os pesos na VRAM.

Uso:
  python3 orchestrator.py                 # MODEL_DIR padrao = pendrive
  MODEL_DIR=/mnt/pi/gguf python3 orchestrator.py
  python3 orchestrator.py --status

API (o que o gui.py e o agent.py usam):
  POST /api/chat      {model, messages, options:{temperature}}
  GET  /api/tags      lista de modelos
  GET  /api/ps        modelo residente / estado
Stdlib pura. Um modelo por vez na VRAM (6 GB nao comporta os tres).
"""
import json, multiprocessing, os, subprocess, sys, threading, time, urllib.request, urllib.error, atexit

HERE = os.path.dirname(os.path.abspath(__file__))
LLAMA = os.path.join(HERE, "llama", "llama-b12018")
SERVER_BIN = os.path.join(LLAMA, "llama-server")

MODEL_DIR = os.environ.get("MODEL_DIR", "/run/media/valhalascorp/PEND")
VULKAN_DEVICE = os.environ.get("VULKAN_DEVICE", "Vulkan1")   # Vulkan1 = RTX 3050; Vulkan0 = iGPU Intel
LISTEN = int(os.environ.get("LISTEN_PORT", "11434"))
UPSTREAM_PORT = int(os.environ.get("UPSTREAM_PORT", "8081"))
THREADS = os.environ.get("THREADS", "6")

MODELS = {
    "wrn-adversary": {"file": "WhiteRabbitNeo_WhiteRabbitNeo-V3-7B-Q4_K_M.gguf",
                      "ctx": 8192, "temp": 0.6, "max_tokens": 2048,
                      "label": "WhiteRabbitNeo-V3-7B", "role": "ofensivo (exploits, AD, red team)"},
    "darkidol":      {"file": "DarkIdol-8B-Uncensored-1048k.Q4_K_S.gguf",
                      "ctx": 8192, "temp": 0.8, "max_tokens": 2048,
                      # GGUF deste modelo NAO traz chat_template (Llama3 sem jinja) —
                      # sem isso o server cai num ChatML errado: o modelo vaza
                      # "<|im_start|>assistant" e entra em loop ate estourar o ctx (500).
                      "chat_template_file": "templates/llama3.jinja",
                      "stop": ["<|eot_id|>", "<|end_header_id|>"],
                      "label": "DarkIdol-8B-Uncensored", "role": "geral sem recusa"},
    "qwen-cyber":    {"file": "Qwen3.5-9B-Uncensored-cyber-v3.IQ4_XS.gguf",
                      "ctx": 4096, "temp": 0.6, "thinking": True, "max_tokens": 1024,
                      "extra_args": ["-b", "128", "-ub", "128"],  # sem isso o 9B nao cabe 100% na VRAM
                      "vram_reserve": 350,                       # buffers menores => reserva menor
                      "label": "Qwen3.5-9B-Cyber", "role": "CVE recente / raciocinio cyber"},
}

STATE = {"model": None, "proc": None, "ready": False, "loading": False, "error": None, "compute": None,
         "ngl": None, "n_threads_batch": None}
LOCK = threading.Lock()


def log(*a):
    print("[orq]", *a, flush=True)


def vram_free_mib():
    try:
        out = subprocess.check_output(
            ["nvidia-smi", "--query-gpu=memory.free", "--format=csv,noheader,nounits"],
            text=True, stderr=subprocess.DEVNULL).strip().splitlines()[0]
        return int(float(out))
    except Exception:
        return 0


def gguf_block_count(path):
    """Le n_layer (block_count) do cabecalho GGUF — sem dependencia externa."""
    import struct
    try:
        with open(path, "rb") as f:
            if f.read(4) != b"GGUF":
                return 0
            ver = struct.unpack("<I", f.read(4))[0]
            if ver < 2:
                return 0
            f.read(8)  # tensor_count
            n_kv = struct.unpack("<Q", f.read(8))[0]
            for _ in range(n_kv):
                klen = struct.unpack("<Q", f.read(8))[0]
                key = f.read(klen).decode("utf-8", "replace")
                typ = struct.unpack("<I", f.read(4))[0]
                if typ == 8:  # string
                    ln = struct.unpack("<Q", f.read(8))[0]
                    f.read(ln)
                elif typ == 9:  # array: elem_type u32 + count U64 (GGUF v2/v3)
                    et, cnt = struct.unpack("<IQ", f.read(12))
                    if et == 8:
                        for _ in range(cnt):
                            ln = struct.unpack("<Q", f.read(8))[0]
                            f.seek(ln, 1)
                    else:
                        f.seek(cnt * {0: 1, 1: 1, 2: 2, 3: 2, 4: 4, 5: 4, 6: 4,
                                      7: 1, 10: 8, 11: 8, 12: 8}.get(et, 0), 1)
                else:
                    size = {0: 1, 1: 1, 2: 2, 3: 2, 4: 4, 5: 4, 6: 4,
                            7: 1, 10: 8, 11: 8, 12: 8}.get(typ, 0)
                    raw = f.read(size)
                    if key.endswith(".block_count"):
                        return struct.unpack("<I", raw if size >= 4 else raw + b"\0" * (4 - size))[0]
    except Exception:
        return 0
    return 0


def plan_ngl(path, ctx, reserve=900):
    """Quantas CAMADAS (nao 99) cabem na VRAM. 99 = todas."""
    size_mib = os.path.getsize(path) / 2**20 if os.path.exists(path) else 4800
    n_layer = gguf_block_count(path) or 40
    free = vram_free_mib()
    kv = max(ctx, 512) * 0.00016 * n_layer * 2 * 0.6  # q8_0: metade do fp16
    budget = free - reserve - kv                      # buffers de computacao
    if budget <= 0:
        return 0
    if budget >= size_mib:
        return 99
    return max(0, int(n_layer * budget / size_mib))


def reap_stale_servers():
    """Mata llama-server orfao antes de carregar.

    Um llama-server que sobrou de um run anterior segura ~4,6 GiB de VRAM; o
    proximo modelo entao sobe com ngl parcial (ex.: 24/33), cai na CPU e gera a
    1-3 t/s. O usuario ve isso como "ficou pensando para sempre".
    """
    livre = vram_free_mib()
    if livre >= 3300:
        return
    log("VRAM ocupada (%d MiB livres) — matando llama-server orfao" % livre)
    subprocess.call(["pkill", "-f", "llama-server"])
    for _ in range(25):
        time.sleep(1)
        if vram_free_mib() >= 3300:
            log("VRAM liberada (%d MiB livres)" % vram_free_mib())
            return
    # Nao era o llama-server: outro processo esta usando a GPU (hashcat e o
    # suspeito de sempre). Dizer QUAL processo evita diagnostico as cegas.
    try:
        ocupantes = subprocess.check_output(
            ["nvidia-smi", "--query-compute-apps=pid,process_name,used_memory",
             "--format=csv,noheader"], text=True, stderr=subprocess.DEVNULL).strip()
    except Exception:
        ocupantes = ""
    log("AVISO: VRAM segue baixa (%d MiB livres). Quem esta na GPU: %s"
        % (vram_free_mib(), ocupantes.replace("\n", " | ") or "nenhum processo visivel"))


def stop_server():
    p = STATE["proc"]
    if p and p.poll() is None:
        p.terminate()
        try:
            p.wait(timeout=20)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait(timeout=10)
    STATE.update({"model": None, "proc": None, "ready": False, "compute": None})


def start_server(name):
    m = MODELS[name]
    path = os.path.join(MODEL_DIR, m["file"])
    if not os.path.exists(path):
        raise RuntimeError("GGUF ausente em %s" % path)
    stop_server()
    reap_stale_servers()
    ngl = plan_ngl(path, m["ctx"], m.get("vram_reserve", 900))
    if ngl == 0:
        compute_mode = "cpu"
        log("AVISO: VRAM insuficiente — rodando %s inteiro na CPU (geracao muito lenta)" % name)
    elif ngl < 99:
        compute_mode = "hybrid"
        log("AVISO: ngl=%d camadas na GPU — modo hibrido GPU+CPU" % ngl)
    else:
        compute_mode = "gpu"
    tb = str(max(4, multiprocessing.cpu_count() - 2))
    cmd = [SERVER_BIN, "-m", path, "-ngl", str(ngl), "-c", str(m["ctx"]),
           "-t", THREADS, "--threads-batch", tb,
           "--host", "127.0.0.1", "--port", str(UPSTREAM_PORT)]
    if ngl > 0:
        cmd += ["--device", VULKAN_DEVICE]
    cmd += ["--flash-attn", "on",
            "--cache-type-k", "q8_0", "--cache-type-v", "q8_0",
            "--no-warmup"] + list(m.get("extra_args", []))
    if m.get("chat_template_file"):
        cmd += ["--chat-template-file", os.path.join(HERE, m["chat_template_file"])]
    elif m.get("chat_template"):
        cmd += ["--chat-template", m["chat_template"]]
    log("carregando %s (ngl=%d, ctx=%d)" % (m["file"], ngl, m["ctx"]))
    STATE.update({"loading": True, "error": None})
    p = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    STATE["proc"] = p
    t0 = time.time()
    while time.time() - t0 < 900:
        if p.poll() is not None:
            STATE["loading"] = False
            raise RuntimeError("llama-server morreu ao carregar (rc=%s)" % p.returncode)
        try:
            with urllib.request.urlopen("http://127.0.0.1:%d/health" % UPSTREAM_PORT, timeout=3) as r:
                if r.status == 200:
                    STATE.update({"model": name, "ready": True, "loading": False, "compute": compute_mode,
                                  "ngl": ngl, "n_threads_batch": int(tb)})
                    log("pronto em %.0fs (ngl=%d, compute=%s, threads_batch=%s)" % (time.time() - t0, ngl, compute_mode, tb))
                    return
        except Exception:
            pass
        time.sleep(2)
    STATE["loading"] = False
    raise RuntimeError("timeout carregando o modelo (900s)")


def ensure_model(name):
    if name not in MODELS:
        raise KeyError(name)
    with LOCK:
        if STATE["model"] != name or not STATE["ready"]:
            start_server(name)


def chat(body):
    name = body.get("model", "darkidol")
    if name not in MODELS:
        for k in MODELS:                       # nomes antigos/tolerancia
            if k in name or MODELS[k]["label"].lower() in name.lower():
                name = k
                break
        else:
            raise KeyError(name)
    ensure_model(name)
    opts = body.get("options") or {}
    payload = {"messages": body.get("messages", []), "stream": False,
               "temperature": float(opts.get("temperature", MODELS[name]["temp"])),
               "max_tokens": int(opts.get("max_tokens", MODELS[name].get("max_tokens", 1024)))}
    if MODELS[name].get("stop"):
        payload["stop"] = MODELS[name]["stop"]
    if MODELS[name].get("thinking"):
        # Qwen3.5 devolve tudo em reasoning_content e deixa content vazio;
        # desligar o thinking e o que faz a resposta chegar no content.
        payload["chat_template_kwargs"] = {"enable_thinking": False}
    req = urllib.request.Request(
        "http://127.0.0.1:%d/v1/chat/completions" % UPSTREAM_PORT,
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=1200) as r:
            j = json.loads(r.read())
    except urllib.error.HTTPError as e:
        detail = e.read().decode("utf-8", "replace")[:400]
        if "context" in detail.lower() and "exceed" in detail.lower():
            # Rede de seguranca: conversa maior que o ctx. Mantem o system e as
            # ultimas 4 mensagens, corta a geracao pela metade e tenta de novo.
            msgs = payload["messages"]
            payload["messages"] = ([msgs[0]] if msgs and msgs[0].get("role") == "system" else []) + msgs[-4:]
            payload["max_tokens"] = max(256, payload["max_tokens"] // 2)
            log("contexto estourado; repetindo com %d mensagens e max_tokens=%d"
                % (len(payload["messages"]), payload["max_tokens"]))
            req = urllib.request.Request(
                "http://127.0.0.1:%d/v1/chat/completions" % UPSTREAM_PORT,
                data=json.dumps(payload).encode(),
                headers={"Content-Type": "application/json"})
            try:
                with urllib.request.urlopen(req, timeout=1200) as r:
                    j = json.loads(r.read())
            except urllib.error.HTTPError as e2:
                raise RuntimeError("llama-server respondeu %s: %s"
                                   % (e2.code, e2.read().decode("utf-8", "replace")[:400]))
        else:
            raise RuntimeError("llama-server respondeu %s: %s" % (e.code, detail))
    msg = j["choices"][0]["message"]
    txt = msg.get("content") or msg.get("reasoning_content") or ""
    usage = j.get("usage", {})
    return {"model": name, "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "message": {"role": "assistant", "content": txt}, "done": True,
            "eval_count": usage.get("completion_tokens", 0),
            "prompt_eval_count": usage.get("prompt_tokens", 0)}


def tags():
    return {"models": [{"name": k, "model": k,
                        "details": {"family": "llama", "parameter_size": MODELS[k]["label"]},
                        "size": os.path.getsize(os.path.join(MODEL_DIR, v["file"]))
                        if os.path.exists(os.path.join(MODEL_DIR, v["file"])) else 0}
                       for k, v in MODELS.items()]}


def ps():
    return {"models": [] if not STATE["ready"] else
            [{"name": STATE["model"], "size_vram": vram_free_mib() * -1 + 6144}]}


from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _j(self, code, obj):
        data = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path.startswith("/api/tags"):
            return self._j(200, tags())
        if self.path.startswith("/api/ps"):
            return self._j(200, {"models": [], "state": {k: STATE[k] for k in ("model", "ready", "loading", "compute", "ngl", "n_threads_batch")},
                                 "vram_free_mib": vram_free_mib()})
        if self.path.startswith("/api/version"):
            return self._j(200, {"version": "llama.cpp-b12018+orq"})
        return self._j(404, {"error": "not found"})

    def do_POST(self):
        try:
            n = int(self.headers.get("Content-Length", 0))
            body = json.loads(self.rfile.read(n) or b"{}")
        except Exception as e:
            return self._j(400, {"error": "json invalido: %s" % e})
        try:
            if self.path.startswith("/api/chat"):
                return self._j(200, chat(body))
            if self.path.startswith("/api/generate"):
                msgs = [{"role": "user", "content": body.get("prompt", "")}]
                return self._j(200, chat({"model": body.get("model"), "messages": msgs,
                                          "options": body.get("options")}))
            return self._j(404, {"error": "not found"})
        except KeyError as e:
            return self._j(400, {"error": "modelo desconhecido: %s" % e})
        except Exception as e:
            STATE.update({"ready": False, "loading": False, "error": str(e)})
            return self._j(500, {"error": str(e)})

    def log_message(self, fmt, *a):
        sys.stderr.write("[http] " + fmt % a + "\n")


def main():
    if "--status" in sys.argv:
        print(json.dumps({"model_dir": MODEL_DIR,
                          "ggufs_presentes": [f for f in os.listdir(MODEL_DIR) if f.endswith(".gguf")]
                          if os.path.isdir(MODEL_DIR) else [],
                          "vram_free_mib": vram_free_mib(),
                          "planos": {k: plan_ngl(os.path.join(MODEL_DIR, v["file"]), v["ctx"], v.get("vram_reserve", 900))
                                     for k, v in MODELS.items()}}, indent=2))
        return
    atexit.register(stop_server)
    reap_stale_servers()
    import signal
    for _sig in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(_sig, lambda *_: (stop_server(), sys.exit(0)))
    log("API Ollama-compativel em http://127.0.0.1:%d (modelos em %s)" % (LISTEN, MODEL_DIR))
    ThreadingHTTPServer(("127.0.0.1", LISTEN), H).serve_forever()


if __name__ == "__main__":
    main()
