"""NetWeave: local first CTF reconnaissance, evidence and reporting platform."""

from __future__ import annotations

__all__ = ["REPORT_SCHEMA_VERSION", "__version__"]

__version__ = "10.0.0"

#: Version of the JSON report contract. Bump the minor part for additive
#: changes and the major part for breaking changes.
REPORT_SCHEMA_VERSION = "1.0"
