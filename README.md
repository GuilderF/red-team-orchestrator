# Agente Orquestrador Autônomo de Red Team (Ultron)

![Banner do Red Team Orchestrator](assets/banner.webp)

![Python](https://img.shields.io/badge/Python-3.x-3776AB?logo=python&logoColor=white) ![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK-red) ![Licença MIT](https://img.shields.io/badge/Licen%C3%A7a-MIT-green) ![Status](https://img.shields.io/badge/Status-Ativo-success)



Orquestrador baseado em loop ReAct, alimentado por um LLM local rodando num pod
RunPod (Qwen3.6-35B-A3B, GGUF Q4_K_M via llama.cpp CUDA). Interface web em tempo
real (chat + pensamentos do modelo em streaming + stepper de estados).


O gate de autorização é uma máquina de estados imposta NO CÓDIGO: nenhuma
ferramenta executa antes de o objetivo ser declarado e confirmado (RUNNING).


## Fluxo


IDLE -> declarar objetivo -> confirmar -> RUNNING -> DONE/STOPPED


- `python3 webui.py`  -> interface web em http://127.0.0.1:9000
- `python3 main.py`  -> CLI interativo


## Capacidades (52 tools)


- Recon: nmap (ping sweep/connect/SYN), masscan, local_network, subfinder, nikto, ffuf.
- HTTP/TLS: http_probe/request/headers, tls_config, cert_check.
- Vuln: nuclei_scan (grava achados AUTOMATICAMENTE na base), search_cve,
  cve_lookup, lookup_exploit, draft_exploit.
- Exploração: msf_search/msf_run/msf_resource; shell livre `run_command` (com
  sudo) para TODO o arsenal do Kali (`list_tools` inventaria o que está instalado).
- Arquivos: `write_file` / `append_file` para criar scripts/conteúdo longos sem
  heredoc (evita JSON inválido nas tool calls).
- **Vuln research (0-days/RCE)**: `bin_info`, `check_hardening`, `list_functions`,
  `find_dangerous_calls`, `disassemble`, `search_strings`, `r2_cmd`, `ghidra_analyze`,
  `ghidra_decompile` (decompila função específica em C) — disponíveis quando o lab
  `~/ultron-lab` existe (ver abaixo).
- **Fuzzing (0-days)**: `fuzz_build` (compila harness com libFuzzer/AFL++),
  `fuzz_run` (roda o fuzzer e reporta crashes), `fuzz_triage` (reproduz crash com
  ASAN report) — caça bugs de memória (overflow, UAF, OOB).
- Achados/relatório: record_finding, report_findings, list_findings, progress —
  relatório determinístico POR HOST com veredito VULNERÁVEL / SEM VULNERABILIDADE.
- **Batch**: `scan_hosts` escaneia N hosts em paralelo (resumo compacto, detalhes na base).
- **Verificação/evidência**: `verify_finding` (confirmed/refuted) e `capture_evidence`.
- **Planejamento**: `set_plan` / `plan_status` / `complete_step` (plan-first).
- **Memória**: `recall` consulta achados de missões anteriores (memory.db persistente).
- Meta: `suggest_models`, `delegate_subtask` (worker 1.5B).


## Lab de vuln research (local ~/ultron-lab)


O módulo de pesquisa de vulnerabilidades NÃO catalogadas (0-days/RCE) vive no
diretório local `~/ultron-lab`. As tools de engenharia reversa ficam disponíveis
quando o marcador `.ultron-lab` existe na raiz do lab (detectado em `~/ultron-lab`
por padrão, configurável via `lab.mount_point`).


Estrutura do lab: `targets/` (binários alvo, um subdir por alvo), `tools/`
(ferramentas portáteis — ex.: ghidra), `projects/` (projetos ghidra),
`findings/` (candidatos a 0-day), `reports/`, `data/`.


Fluxo por alvo: `bin_info` → `check_hardening` → `list_functions` →
