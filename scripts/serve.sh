#!/usr/bin/env bash
set -euo pipefail
# Sobe o llama-server (Vulkan) com o Qwen2.5-7B-Instruct Q4_K_M.
# Requer: modelo já baixado em models/ e o binário em bin/llama-b10688/.
cd "$(dirname "$0")/.."
export LD_LIBRARY_PATH="$(pwd)/bin/cuda${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"

BIN="bin/cuda/llama-server"
MODEL="models/qwen2.5-7b-instruct-q4_k_m-00001-of-00002.gguf"

if [ ! -x "$BIN" ]; then
  echo "Binário não encontrado: $BIN" >&2
  exit 1
fi
if [ ! -f "$MODEL" ]; then
  echo "Modelo não encontrado: $MODEL" >&2
  exit 1
fi

echo "Subindo llama-server (Vulkan, ngl=99, ctx=16384) em http://127.0.0.1:8080"
exec "$BIN" \
  -m "$MODEL" \
  --host 127.0.0.1 \
  --port 8080 \
  -c 16384 \
  -ngl 99 \
  -t 8
