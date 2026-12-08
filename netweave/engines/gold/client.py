"""Minimal Ollama HTTP client (``/api/version``, ``/api/tags``, ``/api/chat``).

The client never follows proxy settings from the environment: Ollama runs on
this machine and scan data should not be sent anywhere else.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from typing import Any

import httpx

from netweave.core.exceptions import AIResponseError, DependencyUnavailable, TransientError

#: Status calls (version, model list) must not block a page load for long.
STATUS_TIMEOUT = httpx.Timeout(5.0, connect=2.0)

FAMILY_PREFIXES = (
    ("qwen", "Qwen"),
    ("llama", "Llama"),
    ("mistral", "Mistral"),
    ("mixtral", "Mistral"),
    ("ministral", "Mistral"),
)


def model_family(name: str, reported: str = "") -> str:
    lowered = name.lower()
    for prefix, family in FAMILY_PREFIXES:
        if lowered.startswith(prefix):
            return family
    reported = reported.lower()
    for prefix, family in FAMILY_PREFIXES:
        if reported.startswith(prefix):
            return family
    return reported.capitalize() if reported else "Other"


@dataclass(frozen=True)
class ModelInfo:
    name: str
    family: str
    parameter_size: str = ""
    quantization: str = ""
    digest: str = ""
    size_bytes: int = 0


@dataclass
class ChatResult:
    content: str
    model: str
    latency_ms: int
    request: dict[str, Any]
    response: dict[str, Any] = field(default_factory=dict)


class OllamaClient:
    def __init__(
        self,
        base_url: str,
        *,
        timeout_seconds: float,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = httpx.Timeout(timeout_seconds, connect=min(5.0, timeout_seconds))
        self._transport = transport

    def _client(self) -> httpx.Client:
        return httpx.Client(
            base_url=self.base_url,
            timeout=self.timeout,
            transport=self._transport,
            trust_env=False,
            follow_redirects=False,
        )

    def _request(self, method: str, path: str, **kwargs: Any) -> httpx.Response:
        try:
            with self._client() as client:
                return client.request(method, path, **kwargs)
        except httpx.ConnectError as exc:
            raise DependencyUnavailable(
                f"Ollama is not reachable at {self.base_url}",
                hint="Start it with 'ollama serve' or check ai.ollama_url",
            ) from exc
        except httpx.TimeoutException as exc:
            raise TransientError(f"Ollama did not answer within {self.timeout.read}s") from exc
        except httpx.HTTPError as exc:
            raise DependencyUnavailable(f"Ollama request failed: {exc}") from exc

    def version(self) -> str:
        response = self._request("GET", "/api/version", timeout=STATUS_TIMEOUT)
        if response.status_code != 200:
            raise DependencyUnavailable(f"Ollama answered HTTP {response.status_code}")
        try:
            return str(response.json().get("version", ""))
        except ValueError as exc:
            raise DependencyUnavailable("Ollama returned an unreadable version") from exc

    def list_models(self) -> list[ModelInfo]:
        response = self._request("GET", "/api/tags", timeout=STATUS_TIMEOUT)
        if response.status_code != 200:
            raise DependencyUnavailable(
                f"Ollama answered HTTP {response.status_code} for /api/tags"
            )
        try:
            payload = response.json()
        except ValueError as exc:
            raise DependencyUnavailable("Ollama returned an unreadable model list") from exc
        models = []
        for item in payload.get("models", []) or []:
            if not isinstance(item, dict) or not item.get("name"):
                continue
            details = item.get("details") or {}
            models.append(
                ModelInfo(
                    name=str(item["name"]),
                    family=model_family(str(item["name"]), str(details.get("family", ""))),
                    parameter_size=str(details.get("parameter_size", "")),
                    quantization=str(details.get("quantization_level", "")),
                    digest=str(item.get("digest", ""))[:12],
                    size_bytes=int(item.get("size", 0) or 0),
                )
            )
        return sorted(models, key=lambda m: m.name)

    def chat(
        self,
        model: str,
        messages: list[dict[str, str]],
        *,
        response_format: dict[str, Any] | str,
        options: dict[str, Any],
    ) -> ChatResult:
        request = {
            "model": model,
            "messages": messages,
            "stream": False,
            "format": response_format,
            "options": options,
        }
        start = time.monotonic()
        response = self._request("POST", "/api/chat", json=request)
        latency = int((time.monotonic() - start) * 1000)
        if response.status_code == 404:
            raise DependencyUnavailable(
                f"Model '{model}' is not installed in Ollama", hint=f"Run 'ollama pull {model}'"
            )
        if response.status_code >= 500:
            raise TransientError(
                f"Ollama answered HTTP {response.status_code}: {response.text[:200]}"
            )
        if response.status_code != 200:
            raise AIResponseError(
                f"Ollama rejected the request (HTTP {response.status_code}): {response.text[:200]}"
            )
        try:
            payload = response.json()
        except json.JSONDecodeError as exc:
            raise AIResponseError("Ollama returned a response that is not JSON") from exc
        message = payload.get("message") or {}
        content = message.get("content") if isinstance(message, dict) else None
        if not isinstance(content, str):
            raise AIResponseError("Ollama response has no message content")
        return ChatResult(
            content=content,
            model=str(payload.get("model", model)),
            latency_ms=latency,
            request=request,
            response=payload,
        )
