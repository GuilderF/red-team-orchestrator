#!/usr/bin/env bash
# Faz o download do Qwen2.5-7B-Instruct Q4_K_M (2 shards) direto do HF.
set -euo pipefail
cd "$(dirname "$0")/../models"

BASE="https://huggingface.co/Qwen/Qwen2.5-7B-Instruct-GGUF/resolve/main"
F1="qwen2.5-7b-instruct-q4_k_m-00001-of-00002.gguf"
F2="qwen2.5-7b-instruct-q4_k_m-00002-of-00002.gguf"

wget -c --progress=dot:giga "$BASE/$F1" -O "$F1"
wget -c --progress=dot:giga "$BASE/$F2" -O "$F2"
echo "Download concluído."
ls -la
