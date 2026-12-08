"""Exception hierarchy.

Every error NetWeave raises on purpose derives from :class:`NetWeaveError`.
Each class carries a short, user facing ``message`` and an optional ``hint``
that tells a first time user what to do next. The CLI and the dashboard show
both, so messages must be written for people, not for developers.
"""

from __future__ import annotations


class NetWeaveError(Exception):
    """Base class for expected, user facing errors."""

    exit_code = 1

    def __init__(self, message: str, *, hint: str | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.hint = hint

    def __str__(self) -> str:
        if self.hint:
            return f"{self.message} ({self.hint})"
        return self.message


class ConfigError(NetWeaveError):
    """The configuration file or an environment override is invalid."""

    exit_code = 2


class ValidationError(NetWeaveError):
    """User input failed validation."""

    exit_code = 2


class ScopeViolation(NetWeaveError):
    """A target is outside the authorized scope of an assessment."""

    exit_code = 4


class NotFoundError(NetWeaveError):
    """A requested record does not exist."""

    exit_code = 1


class DependencyUnavailable(NetWeaveError):
    """An optional external dependency (Nmap, Ollama) is not available."""

    exit_code = 3


class ResourceLimitExceeded(NetWeaveError):
    """A configured resource limit would be exceeded."""

    exit_code = 1


class ScanError(NetWeaveError):
    """Nmap ran but did not produce usable output."""


class MalformedScanError(ScanError):
    """Nmap XML could not be parsed or is not Nmap XML at all."""

    exit_code = 2


class JobCancelled(NetWeaveError):
    """Raised inside a job handler when the job was cancelled."""


class TransientError(NetWeaveError):
    """A failure that may succeed if retried (for example a locked database)."""


class AIResponseError(NetWeaveError):
    """A model answered, but the answer failed structural or evidence validation."""


class DatabaseError(NetWeaveError):
    """The database could not be opened, migrated or written."""
