# Agente Orquestrador Autônomo de Red Team (Ultron)

Orquestrador baseado em loop ReAct, alimentado por um LLM local rodando num pod
RunPod (Qwen3.6-35B-A3B, GGUF Q4_K_M via llama.cpp CUDA). Interface web em tempo
real (chat + pensamentos do modelo em streaming + stepper de estados).

O gate de autorização é uma máquina de estados imposta NO CÓDIGO: nenhuma
ferramenta executa antes de o objetivo ser declarado e confirmado (RUNNING).

## Fluxo

IDLE -> declarar objetivo -> confirmar -> RUNNING -> DONE/STOPPED

- `python3 webui.py`  -> interface web em http://127.0.0.1:9000
- `python3 main.py`  -> CLI interativo

## Capacidades (48 tools)

- Recon: nmap (ping sweep/connect/SYN), masscan, local_network, subfinder, nikto, ffuf.
- HTTP/TLS: http_probe/request/headers, tls_config, cert_check.
- Vuln: nuclei_scan (grava achados AUTOMATICAMENTE na base), search_cve,
  cve_lookup, lookup_exploit, draft_exploit.
- Exploração: msf_search/msf_run/msf_resource; shell livre `run_command` (com
  sudo) para TODO o arsenal do Kali (`list_tools` inventaria o que está instalado).
- Arquivos: `write_file` / `append_file` para criar scripts/conteúdo longos sem
  heredoc (evita JSON inválido nas tool calls).
- **Vuln research (0-days/RCE)**: `bin_info`, `check_hardening`, `list_functions`,
  `find_dangerous_calls`, `disassemble`, `search_strings`, `r2_cmd`, `ghidra_analyze`
  — só disponíveis quando o pendrive do lab está montado (ver abaixo).
- Achados/relatório: record_finding, report_findings, list_findings, progress —
  relatório determinístico POR HOST com veredito VULNERÁVEL / SEM VULNERABILIDADE.
- **Batch**: `scan_hosts` escaneia N hosts em paralelo (resumo compacto, detalhes na base).
- **Verificação/evidência**: `verify_finding` (confirmed/refuted) e `capture_evidence`.
- **Planejamento**: `set_plan` / `plan_status` / `complete_step` (plan-first).
- **Memória**: `recall` consulta achados de missões anteriores (memory.db persistente).
- Meta: `suggest_models`, `delegate_subtask` (worker 1.5B).

## Lab de vuln research (pendrive removível)

O módulo de pesquisa de vulnerabilidades NÃO catalogadas (0-days/RCE) vive num
pendrive dedicado (LABEL `ULTRONLAB`). As tools de engenharia reversa só ficam
disponíveis quando o pendrive está montado — o agente detecta pelo marcador
`.ultron-lab` na raiz.

- `python3 scripts/labctl.py status`  → lab conectado? onde?
- `python3 scripts/labctl.py mount`    → acha o device e monta em /mnt/ultron-lab
- `python3 scripts/labctl.py umount`   → desmonta

Estrutura do lab (raiz do pendrive): `targets/` (binários alvo, um subdir por
alvo), `tools/` (ferramentas portáteis), `projects/` (projetos ghidra),
`findings/` (candidatos a 0-day), `reports/`, `data/`.

Fluxo por alvo: `bin_info` → `check_hardening` → `list_functions` →
`find_dangerous_calls` → `disassemble`. A tool `lab_status` está sempre
disponível e diz se o lab está conectado.

## Confiabilidade

- **Sumarização de contexto**: turnos descartados viram resumo (não se perdem).
- **Checkpoint/resume**: missão que estoura max_steps pode ser retomada (botão RETOMAR).
- **Parada**: botão PARAR interrompe o loop no próximo passo.
- **Mission log** (JSON em `logs/missions/`): steps, raciocínio, tools, erros.
- **Exportar relatório** (.md) e contador de tokens/tempo por missão.

## Arquivos de estado (em ~/.redteam/, nunca versionados)

- `findings.db` (fonte de verdade da missão atual), `memory.db` (cross-mission),
  `checkpoint.json`, `evidence/`, `sudo_pass`, `hf_token`, `runpod_api_key`.

## Configuração

`config.json` (segredos; fora do git) — modelo ativo, URL remota do pod, worker.
Use `config.example.json` como modelo.

## Testes

`python3 -m unittest discover -s tests`  (278 verdes)

## Aviso

Opere somente em alvos explicitamente autorizados. O gate limita a execução,
mas a responsabilidade legal e ética do uso é do operador.
