"""AI council with a mocked Ollama API."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest

from netweave.core.config import AISettings, GeneralSettings, Settings
from netweave.core.exceptions import (
    AIResponseError,
    DependencyUnavailable,
    TransientError,
    ValidationError,
)
from netweave.core.models import JobStatus, ReviewStatus
from netweave.engines.gold import OllamaClient
from netweave.services.app import NetWeaveApp
from tests.conftest import MockOllama, agreeing_review, run_now


def client(mock: MockOllama) -> OllamaClient:
    return OllamaClient(
        "http://127.0.0.1:11434", timeout_seconds=5, transport=httpx.MockTransport(mock.handler)
    )


class TestClient:
    def test_version_and_models(self, ollama: MockOllama) -> None:
        c = client(ollama)
        assert c.version() == "0.6.2"
        families = {m.name: m.family for m in c.list_models()}
        assert families == {
            "llama3.2:latest": "Llama",
            "mistral:latest": "Mistral",
            "qwen2.5-coder:7b": "Qwen",
        }

    def test_chat_sends_schema_and_no_streaming(self, ollama: MockOllama) -> None:
        ollama.responses["llama3.2:latest"] = [{"summary": "x"}]
        result = client(ollama).chat(
            "llama3.2:latest",
            [{"role": "user", "content": "hi"}],
            response_format={"type": "object"},
            options={"temperature": 0},
        )
        assert json.loads(result.content) == {"summary": "x"}
        assert ollama.requests[0]["stream"] is False
        assert ollama.requests[0]["format"] == {"type": "object"}

    def test_unreachable(self, ollama: MockOllama) -> None:
        ollama.reachable = False
        with pytest.raises(DependencyUnavailable, match="not reachable"):
            client(ollama).version()

    def test_missing_model(self, ollama: MockOllama) -> None:
        with pytest.raises(DependencyUnavailable, match="ollama pull"):
            client(ollama).chat("nope", [], response_format={}, options={})

    def test_server_error_is_transient(self, ollama: MockOllama) -> None:
        ollama.responses["m"] = [500]
        with pytest.raises(TransientError):
            client(ollama).chat("m", [], response_format={}, options={})

    def test_timeout_is_transient(self, ollama: MockOllama) -> None:
        ollama.responses["m"] = [httpx.ReadTimeout("slow")]
        with pytest.raises(TransientError):
            client(ollama).chat("m", [], response_format={}, options={})

    def test_bad_request_is_a_response_error(self, ollama: MockOllama) -> None:
        ollama.responses["m"] = [400]
        with pytest.raises(AIResponseError):
            client(ollama).chat("m", [], response_format={}, options={})

    def test_client_ignores_proxy_environment(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("HTTP_PROXY", "http://proxy.invalid:3128")
        with OllamaClient("http://127.0.0.1:11434", timeout_seconds=1)._client() as c:
            assert c._trust_env is False


def test_full_council_review(service: NetWeaveApp, populated, ollama: MockOllama) -> None:  # type: ignore[no-untyped-def]
    ollama.default = agreeing_review
    job = run_now(service, service.start_ai_review(populated.id, run=False))
    assert job.status is JobStatus.SUCCEEDED, job.error
    assert job.result["valid"] == 3
    reviews = service.latest_reviews(populated.id)
    assert {r.model for r in reviews} == {"qwen2.5-coder:7b", "llama3.2:latest", "mistral:latest"}
    by_model = {r.model: r for r in reviews}
    assert (
        by_model["qwen2.5-coder:7b"].role == "Battle Mage"
        and by_model["qwen2.5-coder:7b"].weight == 3
    )
    assert by_model["llama3.2:latest"].role == "Scout"
    for r in reviews:
        assert r.status is ReviewStatus.VALID
        assert r.model_digest and r.prompt_sha256 and r.evidence_id
        evidence = service.db.get_evidence(r.evidence_id)
        assert service.evidence.verify(evidence)
        exchange = json.loads(service.evidence.read_bytes(evidence))
        assert exchange["model"] == r.model and exchange["exchanges"][0]["response"]


def test_prompt_is_redacted_and_forbids_actions(
    service: NetWeaveApp, populated, ollama: MockOllama
) -> None:  # type: ignore[no-untyped-def]
    ollama.default = agreeing_review
    run_now(service, service.start_ai_review(populated.id, ["llama3.2"], run=False))
    body = json.dumps(ollama.requests[0])
    assert "hunter2" not in body  # from http-robots.txt in the fixture
    system = ollama.requests[0]["messages"][0]["content"]
    assert "Never propose exploitation" in system and "do not run commands" in system


def test_fabricated_evidence_is_rejected_after_retry(
    service: NetWeaveApp, populated, ollama: MockOllama
) -> None:  # type: ignore[no-untyped-def]
    fabricated = {
        "summary": "Critical RCE found.",
        "finding_opinions": [
            {
                "finding_id": "fnd_000000000000",
                "agrees": True,
                "suggested_severity": "critical",
                "commentary": "x",
            }
        ],
        "hypotheses": [],
    }
    ollama.responses["llama3.2:latest"] = [fabricated]
    job = run_now(service, service.start_ai_review(populated.id, ["llama3.2"], run=False))
    assert job.status is JobStatus.FAILED
    (review,) = service.latest_reviews(populated.id)
    assert review.status is ReviewStatus.INVALID
    assert review.output is None
    assert "does not exist" in review.error
    assert len(ollama.requests) == 2  # one retry with a correction message
    assert "rejected" in ollama.requests[1]["messages"][-1]["content"]


def test_retry_can_recover_a_bad_answer(
    service: NetWeaveApp, populated, ollama: MockOllama
) -> None:  # type: ignore[no-untyped-def]
    good = agreeing_review
    calls = {"n": 0}

    def flaky(body):  # type: ignore[no-untyped-def]
        calls["n"] += 1
        return "not json at all" if calls["n"] == 1 else good(body)

    ollama.default = flaky
    job = run_now(service, service.start_ai_review(populated.id, ["mistral"], run=False))
    assert job.status is JobStatus.SUCCEEDED
    assert service.latest_reviews(populated.id)[0].status is ReviewStatus.VALID


def test_mixed_results_are_partial(service: NetWeaveApp, populated, ollama: MockOllama) -> None:  # type: ignore[no-untyped-def]
    ollama.default = agreeing_review
    ollama.responses["mistral:latest"] = ["I refuse to answer in JSON"]
    job = run_now(service, service.start_ai_review(populated.id, run=False))
    assert job.status is JobStatus.PARTIAL
    assert job.result == {
        "models": ["qwen2.5-coder:7b", "llama3.2:latest", "mistral:latest"],
        "valid": 2,
        "invalid": 1,
        "errors": 0,
    }


def test_timeouts_are_retried_then_reported(
    service: NetWeaveApp, populated, ollama: MockOllama
) -> None:  # type: ignore[no-untyped-def]
    ollama.responses["llama3.2:latest"] = [httpx.ReadTimeout("slow")]
    job = run_now(service, service.start_ai_review(populated.id, ["llama3.2"], run=False))
    assert job.status is JobStatus.FAILED
    (review,) = service.latest_reviews(populated.id)
    assert review.status is ReviewStatus.ERROR and "did not answer" in review.error
    assert len(ollama.requests) == 2


def test_ollama_down_keeps_everything_else_working(
    service: NetWeaveApp, populated, ollama: MockOllama
) -> None:  # type: ignore[no-untyped-def]
    ollama.reachable = False
    job = run_now(service, service.start_ai_review(populated.id, run=False))
    assert job.status is JobStatus.FAILED and "not reachable" in job.error
    report = run_now(service, service.start_report(populated.id, "json", run=False))
    assert report.status is JobStatus.SUCCEEDED
    assert next(c for c in service.health() if c.name == "Ollama").status.value == "unavailable"


def test_model_selection(service: NetWeaveApp, populated, ollama: MockOllama) -> None:  # type: ignore[no-untyped-def]
    status = service.gold.status()
    with pytest.raises(ValidationError, match="not installed"):
        service.gold.select_models(status, ["gemma:2b"])
    chosen = service.gold.select_models(status, ["mistral"])
    assert chosen[0].name == "mistral:latest" and chosen[0].role == "Duelist"
    ollama.models = ollama.models[:1]
    status = service.gold.status()
    assert [m.model for m in status.available_members] == ["qwen2.5-coder:7b"]
    ollama.models = []
    with pytest.raises(DependencyUnavailable, match="None of the configured council models"):
        service.gold.select_models(service.gold.status(), None)


def test_nothing_to_review(service: NetWeaveApp, assessment, ollama: MockOllama) -> None:  # type: ignore[no-untyped-def]
    job = run_now(service, service.start_ai_review(assessment.id, run=False))
    assert job.status is JobStatus.FAILED and "nothing to review" in job.error


def test_disabled_council(tmp_path: Path, ollama: MockOllama) -> None:
    settings = Settings(
        general=GeneralSettings(data_dir=tmp_path / "d"), ai=AISettings(enabled=False)
    )
    app = NetWeaveApp(settings, client_factory=ollama.factory())
    try:
        a = app.create_assessment("x", ["10.10.11.0/24"])
        with pytest.raises(ValidationError, match="disabled"):
            app.start_ai_review(a.id)
        assert app.gold.status().enabled is False
    finally:
        app.close()


def test_too_many_models(service: NetWeaveApp, populated) -> None:  # type: ignore[no-untyped-def]
    status = service.gold.status()
    with pytest.raises(ValidationError, match="At most"):
        service.gold.select_models(status, [f"m{i}" for i in range(6)])
