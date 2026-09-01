# Agente Orquestrador Autônomo de Red Team (com gate de autorização)

Orquestrador baseado em loop ReAct, alimentado por um LLM local
(Qwen2.5-7B-Instruct, GGUF Q4_K_M) rodando via llama.cpp na GPU (Vulkan),
com um **gate de autorização humano obrigatório**: nenhuma ferramenta executa
antes de objetivo confirmado + autorização confirmada (imposto no código).

## Requisitos

- Kali Linux, GPU NVIDIA (RTX 3050 6GB) com driver proprietário + Vulkan.
- Binário `llama-server` (Vulkan) em `bin/llama-b10688/`.
- Modelo em `models/qwen2.5-7b-instruct-q4_k_m-00001-of-00002.gguf` (+ shard 2).

## Estrutura

```
src/
  gate.py            # máquina de estados do gate de autorização
  llm.py             # cliente do endpoint OpenAI-compatível (stdlib)
  orchestrator.py    # loop ReAct + janela deslizante de contexto
  roe.py             # regras de engajamento (system prompt)
  tools/
    registry.py      # registro + dispatch (gate + validação de escopo de host)
    network.py       # nmap (connect/-sS SYN via sudo), masscan (descoberta de hosts), curl, subfinder, nikto, ffuf
    system.py        # run_command (allowlist de comandos locais, sem shell/sudo)
  worker.py          # worker leve 1.5B (delegação de subtarefas)
main.py              # CLI interativo
scripts/serve.sh     # sobe o llama-server (orquestrador 7B, CUDA)
scripts/serve_worker.sh  # sobe o worker 1.5B (CPU, porta 8081)
tests/               # unit tests (gate, registry, orchestrator, memory)
config.json          # configuração
```

## Uso

1. Subir o servidor de inferência:
   `./scripts/serve.sh`

2. Em outro terminal, rodar o agente:
   `python3 main.py`

3. Fluxo de autorização (obrigatório):
   - informe o objetivo;
   - confirme o objetivo ecoado;
   - confirme a autorização;
   - informe o tipo de alvo (host individual ou rede/range) e o escopo (hosts/portas).
     Para rede/range (ex.: 192.168.1.0/24), o agente faz descoberta de hosts
     (nmap_ping_sweep) antes de escanear cada host individualmente;
   - só então o loop ReAct executa as ferramentas.

## Estados do gate

`IDLE -> OBJECTIVE_CONFIRMING -> RUNNING -> DONE/STOPPED`

Qualquer `tool_call` fora de `RUNNING` levanta `GateError` em
`ToolRegistry.dispatch()` — a barreira é de código, não só de prompt.

## Testes

`python3 -m unittest discover -s tests -v`

## Aviso

Opere somente em alvos e escopo explicitamente autorizados. O gate limita a
execução, mas a responsabilidade legal e ética do uso é do operador.
