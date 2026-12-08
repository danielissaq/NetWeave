# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [10.0.0] - 2026-12-08

A complete rebuild. See [docs/legacy-migration.md](docs/legacy-migration.md) for the audit that led to it.

### Added

* Installable `netweave` package and command (`pip install .`, `python -m netweave`).
* Shared core: TOML configuration with environment overrides, typed models, SQLite persistence with versioned migrations, structured JSON logging with redaction, user facing error hierarchy.
* Assessments with an explicit authorized scope, enforced when a scan is queued and when it runs.
* Cyan engine: three scan profiles, optional port lists, privilege aware OS detection, progress reporting, cancellation, timeouts, partial result recovery, offline XML import with a hardened parser.
* Green engine: job orchestration with a bounded worker pool, retry policies, cancellation across processes, execution history and recovery after a restart.
* Purple engine: 17 assessment rules with severity, confidence, basis (observed, inferred, hypothesis), MITRE ATT&CK references, remediation, manual verification and false positive notes.
* Gold engine: Ollama council with model discovery, availability checks, structured output, schema and evidence validation, retries, weighted model comparison and full provenance.
* Evidence store with SHA 256 hashes and integrity checks.
* JSON and HTML reports from one validated model, with a published JSON Schema (`netweave.report` 1.0).
* Local dashboard with ten views and a JSON API (`/api/v1`).
* CLI commands: `init`, `doctor`, `assessment`, `scan`, `import`, `analyze`, `targets`, `findings`, `models`, `council`, `report`, `jobs`, `cancel`, `evidence`, `schema`, `dashboard`.
* Test suite (unit, integration, security), GitHub Actions CI, threat model, contribution and security policies, MIT license.

### Changed

* The AI Council now reviews evidence and findings instead of proposing a command to run.
* Recommendations are deterministic findings with verification guidance instead of tool command lines (no more default `hydra` brute force suggestion).
* OS information is normalized to a family plus the raw Nmap match, and records whether it was fingerprinted or estimated.

### Fixed

* OS detection made Nmap quit for non root users, so every unprivileged scan silently fell back to a 24 port probe. OS detection is now only requested when it can work.
* Predictable temporary file in `/tmp` replaced by private per job directories.
* Partial results are no longer thrown away when a scan times out.
* Errors are no longer swallowed by bare `except` blocks.
* `--no-ai` style behaviour (`ai.enabled = false`) no longer contacts Ollama.

### Removed

* `netweave.py` single file script (replaced by the package).
* TCP connect fallback scanner (a second scanner implementation that hid Nmap failures).
* Documentation of Sectumsempra (payloads and reverse shell listener) and Morsmordre (post exploitation and credential looting). Neither tool was ever part of this repository; their capabilities are out of scope.

## [9.2] - 2026-10-01

Last version of the single file `netweave.py`.
