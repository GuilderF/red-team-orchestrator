"""Cliente do endpoint OpenAI-compatível do llama-server (stdlib, zero deps).

Suporta chamada normal (não-streaming) e streaming (delta a delta) com
reconstrução de content/reasoning_content/tool_calls. Também captura o
`reasoning_content` do Qwen3 (os "pensamentos" do modelo em modo thinking).
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any, Callable


class LLMError(Exception):
    """Falha de comunicação com o llama-server."""


# Callback de streaming: (kind, text), kind in {"reasoning", "content"}.
DeltaFn = Callable[[str, str], None]


class LLMClient:
    def __init__(
        self,
        base_url: str = "http://127.0.0.1:8080",
        timeout: int = 600,
        api_key: str | None = None,
    ):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.api_key = api_key
        self.usage_total = {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}

    def _headers(self) -> dict[str, str]:
        h = {
            "Content-Type": "application/json",
            # O proxy do RunPod fica atrás do Cloudflare, que bloqueia o UA
            # padrão do urllib ("Python-urllib/x"). Um UA de cliente normal resolve.
            "User-Agent": "curl/8.0",
        }
        if self.api_key:
            h["Authorization"] = f"Bearer {self.api_key}"
        return h

    def _accumulate(self, result: dict[str, Any]) -> dict[str, Any]:
        u = result.get("usage") or {}
        pt = int(u.get("prompt_tokens") or 0)
        ct = int(u.get("completion_tokens") or 0)
        self.usage_total["prompt_tokens"] += pt
        self.usage_total["completion_tokens"] += ct
        self.usage_total["total_tokens"] += pt + ct
        return result

    def get_usage(self) -> dict[str, int]:
        return dict(self.usage_total)

    def chat_completion(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        temperature: float = 0.2,
        max_tokens: int = 2048,
        on_delta: DeltaFn | None = None,
    ) -> dict[str, Any]:
        """Envia chat completion e retorna {"content", "reasoning_content", "tool_calls"}.

        Se `on_delta` for fornecido, faz streaming e chama
        on_delta("reasoning"|"content", texto) para cada delta de texto,
        reconstruindo e retornando a mensagem completa no final.
        tool_calls segue o formato OpenAI: [{"id", "type", "function": {name, arguments}}].
        """
        payload: dict[str, Any] = {
            "messages": messages,
            "temperature": temperature,
            "max_tokens": max_tokens,
            "stream": on_delta is not None,
        }
        if tools:
            payload["tools"] = tools
            payload["tool_choice"] = "auto"
        if on_delta is not None:
            payload["stream_options"] = {"include_usage": True}

        body = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            self.base_url + "/v1/chat/completions",
            data=body,
            headers=self._headers(),
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                if on_delta is None:
                    data = json.loads(resp.read().decode("utf-8"))
                    return self._accumulate(self._parse(data))
                return self._accumulate(self._parse_stream(resp, on_delta))
        except urllib.error.HTTPError as e:
            detail = e.read().decode("utf-8", "replace")[:500]
            raise LLMError(f"HTTP {e.code}: {detail}") from e
        except urllib.error.URLError as e:
            raise LLMError(f"Erro de conexão: {e.reason}") from e

    @staticmethod
    def _parse(data: dict[str, Any]) -> dict[str, Any]:
        try:
            message = data["choices"][0]["message"]
        except (KeyError, IndexError) as e:
            raise LLMError(f"Resposta inesperada do servidor: {data}") from e
        return {
            "content": message.get("content") or "",
            "reasoning_content": message.get("reasoning_content") or "",
            "tool_calls": message.get("tool_calls") or [],
            "usage": data.get("usage") or {},
        }

    def _parse_stream(self, resp, on_delta: DeltaFn) -> dict[str, Any]:
        content_parts: list[str] = []
        reasoning_parts: list[str] = []
        tc_acc: dict[int, dict[str, str]] = {}
        usage: dict[str, Any] = {}
        for raw in resp:
            line = raw.decode("utf-8", "replace").strip()
            if not line.startswith("data:"):
                continue
            payload = line[5:].strip()
            if payload == "[DONE]":
                break
            try:
                chunk = json.loads(payload)
            except json.JSONDecodeError:
                continue
            try:
                delta = chunk["choices"][0].get("delta", {})
            except (KeyError, IndexError):
                continue
            if chunk.get("usage"):
                usage = chunk["usage"]
            rc = delta.get("reasoning_content") or ""
            ct = delta.get("content") or ""
            if rc:
                reasoning_parts.append(rc)
                on_delta("reasoning", rc)
            if ct:
                content_parts.append(ct)
                on_delta("content", ct)
            for tc in delta.get("tool_calls") or []:
                idx = tc.get("index", 0)
                acc = tc_acc.setdefault(
                    idx, {"id": "", "type": "function", "name": "", "arguments": ""}
                )
                if tc.get("id"):
                    acc["id"] = tc["id"]
                fn = tc.get("function") or {}
                if fn.get("name"):
                    acc["name"] = fn["name"]
                if fn.get("arguments"):
                    acc["arguments"] += fn["arguments"]

        tool_calls = [
            {
                "id": a["id"],
                "type": a["type"],
                "function": {"name": a["name"], "arguments": a["arguments"]},
            }
            for a in tc_acc.values()
        ]
        return {
            "content": "".join(content_parts),
            "reasoning_content": "".join(reasoning_parts),
            "tool_calls": tool_calls,
            "usage": usage,
        }
