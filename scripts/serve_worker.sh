#!/usr/bin/env bash
set -euo pipefail
# Sobe o llama-server do WORKER (Qwen2.5-1.5B) na CPU (porta 8081).
# O worker não compete pela VRAM do orquestrador 7B.
cd "$(dirname "$0")/.."
export LD_LIBRARY_PATH="$(pwd)/bin/cuda${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"

BIN="bin/cuda/llama-server"
MODEL="models/qwen2.5-1.5b-instruct-q4_k_m.gguf"

if [ ! -x "$BIN" ]; then
  echo "Binário não encontrado: $BIN" >&2
  exit 1
fi
if [ ! -f "$MODEL" ]; then
  echo "Modelo não encontrado: $MODEL" >&2
  exit 1
fi

echo "Subindo llama-server do worker (CPU, ctx=4096) em http://127.0.0.1:8081"
exec "$BIN" \
  -m "$MODEL" \
  --host 127.0.0.1 \
  --port 8081 \
  -c 4096 \
  -ngl 0 \
  -t 4
