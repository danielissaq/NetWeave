"""Evidence storage.

Evidence is stored byte for byte as collected, with its SHA 256 hash, under
``<data_dir>/evidence/<assessment_id>/`` with mode 0600. Findings, AI reviews
and reports refer to evidence by id, so every conclusion can be traced back to
the raw data it came from.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

from netweave.core.database import Database
from netweave.core.exceptions import ValidationError
from netweave.core.models import Evidence, EvidenceKind, new_id, utcnow
from netweave.core.security import ensure_private_dir, safe_child, write_private_file

_ALLOWED_EXTENSIONS = {".xml", ".json", ".txt"}


class EvidenceStore:
    def __init__(self, root: Path, db: Database) -> None:
        self.root = ensure_private_dir(root)
        self.db = db

    def store(
        self,
        *,
        assessment_id: str,
        kind: EvidenceKind,
        data: bytes,
        media_type: str,
        extension: str,
        description: str = "",
        job_id: str | None = None,
    ) -> Evidence:
        if extension not in _ALLOWED_EXTENSIONS:
            raise ValidationError(f"Unsupported evidence extension {extension!r}")
        evidence_id = new_id("ev")
        relative = f"{assessment_id}/{evidence_id}{extension}"
        write_private_file(safe_child(self.root, relative), data)
        evidence = Evidence(
            id=evidence_id,
            assessment_id=assessment_id,
            job_id=job_id,
            kind=kind,
            filename=relative,
            media_type=media_type,
            sha256=hashlib.sha256(data).hexdigest(),
            size=len(data),
            description=description[:500],
            created_at=utcnow(),
        )
        self.db.insert_evidence(evidence)
        return evidence

    def path_for(self, evidence: Evidence) -> Path:
        return safe_child(self.root, evidence.filename)

    def read_bytes(self, evidence: Evidence, *, limit: int | None = None) -> bytes:
        with self.path_for(evidence).open("rb") as handle:
            return handle.read(limit) if limit is not None else handle.read()

    def verify(self, evidence: Evidence) -> bool:
        """True if the file still matches the hash recorded at collection time."""
        path = self.path_for(evidence)
        if not path.exists():
            return False
        digest = hashlib.sha256()
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(65536), b""):
                digest.update(chunk)
        return digest.hexdigest() == evidence.sha256
