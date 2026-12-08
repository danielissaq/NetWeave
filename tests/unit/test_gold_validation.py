from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

import pytest

from netweave.core.exceptions import AIResponseError
from netweave.core.models import AIReview, ReviewStatus
from netweave.engines.gold import compute_consensus, model_family, validate_output

FINDINGS = ["fnd_a", "fnd_b"]
REFS = ["svc_1", "hst_1"]


def answer(**overrides: Any) -> str:
    base: dict[str, Any] = {
        "summary": "Two services deserve manual review.",
        "finding_opinions": [
            {
                "finding_id": "fnd_a",
                "agrees": True,
                "suggested_severity": "high",
                "commentary": "ok",
            },
        ],
        "hypotheses": [
            {
                "title": "Check FTP uploads",
                "rationale": "Writable directory.",
                "references": ["svc_1"],
                "verification": "List it.",
            },
        ],
    }
    base.update(overrides)
    return json.dumps(base)


def test_valid_answer() -> None:
    out = validate_output(answer(), finding_ids=FINDINGS, reference_ids=REFS)
    assert out.finding_opinions[0].finding_id == "fnd_a"


def test_code_fenced_answer_is_accepted() -> None:
    out = validate_output(
        "```json\n" + answer() + "\n```", finding_ids=FINDINGS, reference_ids=REFS
    )
    assert out.summary


def test_hypothesis_may_cite_a_finding() -> None:
    hyp = [{"title": "Relay", "rationale": "r", "references": ["fnd_b"], "verification": "v"}]
    validate_output(answer(hypotheses=hyp), finding_ids=FINDINGS, reference_ids=REFS)


@pytest.mark.parametrize(
    ("content", "message"),
    [
        ("I think port 22 is open.", "JSON object"),
        ("{not json}", "invalid JSON"),
        ("[1, 2]", "JSON object"),
        (
            answer(
                finding_opinions=[
                    {
                        "finding_id": "fnd_fake",
                        "agrees": True,
                        "suggested_severity": "low",
                        "commentary": "x",
                    }
                ]
            ),
            "unknown finding",
        ),
        (
            answer(
                finding_opinions=[
                    {
                        "finding_id": "fnd_a",
                        "agrees": True,
                        "suggested_severity": "low",
                        "commentary": "x",
                    },
                    {
                        "finding_id": "fnd_a",
                        "agrees": False,
                        "suggested_severity": "low",
                        "commentary": "y",
                    },
                ]
            ),
            "two opinions",
        ),
        (
            answer(
                hypotheses=[
                    {
                        "title": "CVE-2099-0001 RCE",
                        "rationale": "made up",
                        "references": ["svc_999"],
                        "verification": "x",
                    }
                ]
            ),
            "unknown evidence",
        ),
        (
            answer(
                hypotheses=[
                    {"title": "No refs", "rationale": "r", "references": [], "verification": "v"}
                ]
            ),
            "structure",
        ),
        (
            answer(
                finding_opinions=[
                    {
                        "finding_id": "fnd_a",
                        "agrees": True,
                        "suggested_severity": "apocalyptic",
                        "commentary": "x",
                    }
                ]
            ),
            "structure",
        ),
        (answer(command="rm -rf /"), "structure"),
        (answer(summary=""), "structure"),
    ],
)
def test_rejections(content: str, message: str) -> None:
    with pytest.raises(AIResponseError, match=message):
        validate_output(content, finding_ids=FINDINGS, reference_ids=REFS)


def review(
    model: str,
    weight: int,
    opinions: list[dict[str, Any]],
    status: ReviewStatus = ReviewStatus.VALID,
) -> AIReview:
    return AIReview(
        id=f"air_{model}",
        assessment_id="a",
        job_id="j",
        model=model,
        weight=weight,
        status=status,
        output={"summary": "s", "finding_opinions": opinions, "hypotheses": []},
        created_at=datetime.now(UTC),
    )


def test_weighted_consensus() -> None:
    reviews = [
        review(
            "qwen",
            3,
            [
                {
                    "finding_id": "fnd_a",
                    "agrees": True,
                    "suggested_severity": "high",
                    "commentary": "",
                }
            ],
        ),
        review(
            "llama",
            2,
            [
                {
                    "finding_id": "fnd_a",
                    "agrees": False,
                    "suggested_severity": "low",
                    "commentary": "",
                }
            ],
        ),
        review(
            "broken",
            9,
            [
                {
                    "finding_id": "fnd_a",
                    "agrees": False,
                    "suggested_severity": "low",
                    "commentary": "",
                }
            ],
            ReviewStatus.INVALID,
        ),
    ]
    row = compute_consensus(reviews)["fnd_a"]
    assert row.reviewers == 2
    assert row.agreement == 0.6
    assert row.suggested_severity is not None and row.suggested_severity.value == "high"
    assert row.models_agree == ("qwen",) and row.models_disagree == ("llama",)


@pytest.mark.parametrize(
    ("name", "reported", "family"),
    [
        ("qwen2.5-coder:7b", "qwen2", "Qwen"),
        ("llama3.2:latest", "llama", "Llama"),
        ("mistral:latest", "llama", "Mistral"),
        ("mixtral:8x7b", "", "Mistral"),
        ("custom-model", "llama", "Llama"),
        ("phi3", "phi3", "Phi3"),
        ("x", "", "Other"),
    ],
)
def test_model_family(name: str, reported: str, family: str) -> None:
    assert model_family(name, reported) == family
