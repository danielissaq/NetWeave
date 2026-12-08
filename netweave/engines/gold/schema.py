"""The structured output every council member must return, and its validation."""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from typing import Any

from pydantic import BaseModel, ConfigDict, Field
from pydantic import ValidationError as PydanticValidationError

from netweave.core.exceptions import AIResponseError
from netweave.core.models import Severity


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class FindingOpinion(_Strict):
    finding_id: str = Field(max_length=40)
    agrees: bool
    suggested_severity: Severity
    commentary: str = Field(max_length=800)


class Hypothesis(_Strict):
    title: str = Field(min_length=3, max_length=160)
    rationale: str = Field(min_length=1, max_length=800)
    references: list[str] = Field(min_length=1, max_length=10)
    verification: str = Field(min_length=1, max_length=800)


class CouncilOutput(_Strict):
    summary: str = Field(min_length=1, max_length=2000)
    finding_opinions: list[FindingOpinion] = Field(default_factory=list, max_length=300)
    hypotheses: list[Hypothesis] = Field(default_factory=list, max_length=5)


def output_json_schema() -> dict[str, Any]:
    return CouncilOutput.model_json_schema()


_FENCE = re.compile(r"^```(?:json)?\s*|\s*```$", re.S)


def extract_json(content: str) -> dict[str, Any]:
    text = _FENCE.sub("", content.strip())
    start, end = text.find("{"), text.rfind("}")
    if start == -1 or end <= start:
        raise AIResponseError("The model did not return a JSON object")
    try:
        data = json.loads(text[start : end + 1])
    except json.JSONDecodeError as exc:
        raise AIResponseError(f"The model returned invalid JSON: {exc.msg}") from exc
    if not isinstance(data, dict):
        raise AIResponseError("The model did not return a JSON object")
    return data


def validate_output(
    content: str, *, finding_ids: Iterable[str], reference_ids: Iterable[str]
) -> CouncilOutput:
    """Parse and validate a model answer against the schema and the evidence.

    An answer is rejected as a whole if it refers to a finding, service or
    host that does not exist, gives two opinions on one finding, or offers a
    hypothesis without evidence references. Rejecting rather than repairing
    keeps fabricated content out of the database.
    """
    data = extract_json(content)
    try:
        output = CouncilOutput.model_validate(data)
    except PydanticValidationError as exc:
        detail = "; ".join(
            f"{'.'.join(str(p) for p in e['loc']) or 'root'}: {e['msg']}" for e in exc.errors()[:5]
        )
        raise AIResponseError(
            f"The answer does not match the required structure: {detail}"
        ) from exc

    known_findings = set(finding_ids)
    known_refs = set(reference_ids) | known_findings
    problems: list[str] = []
    seen: set[str] = set()
    for opinion in output.finding_opinions:
        if opinion.finding_id not in known_findings:
            problems.append(f"opinion on unknown finding '{opinion.finding_id}'")
        if opinion.finding_id in seen:
            problems.append(f"two opinions on finding '{opinion.finding_id}'")
        seen.add(opinion.finding_id)
    for hypothesis in output.hypotheses:
        unknown = [r for r in hypothesis.references if r not in known_refs]
        if unknown:
            problems.append(
                f"hypothesis '{hypothesis.title[:40]}' cites unknown evidence "
                f"{', '.join(unknown[:3])}"
            )
    if problems:
        raise AIResponseError(
            "The answer refers to evidence that does not exist: " + "; ".join(problems[:5])
        )
    return output
