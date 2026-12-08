"""Gold engine: the local AI council (Ollama)."""

from netweave.engines.gold.client import ModelInfo, OllamaClient, model_family
from netweave.engines.gold.engine import (
    SYSTEM_PROMPT,
    ConsensusRow,
    GoldEngine,
    GoldStatus,
    build_facts,
    compute_consensus,
)
from netweave.engines.gold.schema import CouncilOutput, validate_output

__all__ = [
    "SYSTEM_PROMPT",
    "ConsensusRow",
    "CouncilOutput",
    "GoldEngine",
    "GoldStatus",
    "ModelInfo",
    "OllamaClient",
    "build_facts",
    "compute_consensus",
    "model_family",
    "validate_output",
]
