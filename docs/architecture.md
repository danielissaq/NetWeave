# Architecture

This document explains how NetWeave 10.0 is put together and why. It is written for contributors; users should start with the [README](../README.md).

## Design decisions

| Decision | Why |
|:---|:---|
| One Python package with four engines and a shared core | The old project was one file; the engines (Cyan, Green, Purple, Gold) give each responsibility a clear home while the core keeps one representation of every concept. |
| One application service layer (`netweave/services/app.py`) used by both CLI and dashboard | No business logic is duplicated between interfaces. A scan started from the CLI and from the dashboard runs exactly the same code. |
| SQLite with versioned migrations, one connection per operation | Local first, zero setup, safe across the worker threads. `PRAGMA user_version` stores the schema version. |
| Pydantic models as the shared contract | Typed, validated, serializable; the same model produces the report JSON Schema. |
| Server rendered dashboard (FastAPI and Jinja2), JavaScript optional | Works without a build step or a CDN, is easy to test, and allows a strict Content Security Policy without inline script. |
| Integrations live inside the engine that owns them | Nmap belongs to Cyan, Ollama to Gold. There is no separate `integrations` package because each integration has exactly one user. |
| Deterministic rules (Purple) separate from AI (Gold) | Findings never depend on a model. The AI can comment, compare and suggest hypotheses, but it cannot create findings. |
| No offensive post exploitation features | The project focuses on authorized reconnaissance, evidence and reporting; see the threat model. |

## Package layout

```text
netweave/
  __init__.py            version, report schema version
  __main__.py            python -m netweave
  cli.py                 argparse CLI (rich output)
  core/
    config.py            Settings: TOML file + environment, validated, safe defaults
    models.py            Assessment, Host, Service, Finding, Evidence, Job, AIReview, ...
    database.py          SQLite repository and migrations (all SQL lives here)
    security.py          Scope, redaction, private files, path safety
    logging.py           JSON lines logging with redaction
    exceptions.py        NetWeaveError hierarchy with user facing hints
    jobs.py              JobContext: the contract between Green and the work it runs
  engines/
    cyan/                runner.py (Nmap process), parser.py (XML), engine.py (scan, import, ingest)
    green/               orchestrator.py (jobs, retries, cancellation, recovery)
    purple/              rules.py (17 rules), engine.py (evaluation, scoring)
    gold/                client.py (Ollama HTTP), schema.py (answer schema, validation), engine.py (council)
  services/
    app.py               NetWeaveApp: wires everything, exposes the use cases, job handlers, health
    evidence.py          EvidenceStore: hashed, private, append only files
    reporting.py         Report model, JSON and HTML rendering, JSON Schema
    templates/report.html
  web/
    app.py               FastAPI factory, error handlers
    security.py          Host allow list, CSRF, API header, security headers
    api.py               /api/v1 JSON endpoints
    views.py             Dashboard routes
    templates/, static/
  schemas/report-1.0.schema.json
```

## Data model

```mermaid
erDiagram
    ASSESSMENT ||--o{ HOST : contains
    ASSESSMENT ||--o{ JOB : runs
    ASSESSMENT ||--o{ EVIDENCE : collects
    ASSESSMENT ||--o{ FINDING : has
    ASSESSMENT ||--o{ AI_REVIEW : has
    ASSESSMENT ||--o{ REPORT : produces
    HOST ||--o{ SERVICE : exposes
    HOST ||--o{ FINDING : about
    SERVICE ||--o{ FINDING : about
    EVIDENCE ||--o{ SERVICE : "observed in"
    JOB ||--o{ JOB_EVENT : records
    JOB ||--o{ AI_REVIEW : produced
    EVIDENCE ||--o{ AI_REVIEW : "raw exchange"
```

* **Assessment**: name, description and an explicit scope (normalized CIDR list).
* **Host** is unique per assessment and address; **Service** is unique per host, port and protocol. Re scans update rows and `last_seen` instead of duplicating them. OS data from an Nmap fingerprint is never overwritten by a weaker heuristic.
* **Finding** carries `rule_id`, `fingerprint` (stable across runs), `severity`, `confidence` (0 to 100), `basis` (`observed`, `inferred`, `hypothesis`), texts, MITRE references and evidence ids. An analysis run upserts by fingerprint, so finding ids are stable, and removes findings the rules no longer produce.
* **Evidence** stores kind, relative file name, media type, SHA 256 and size. Files are never modified after collection.
* **Job** has a kind, status, params, result, attempt counters, progress text, a `cancel_requested` flag and timestamps; **JobEvent** rows form the execution history.
* **AIReview** stores model, family, digest, role, weight, status (`valid`, `invalid`, `error`), the validated output, the error, the prompt hash, the raw exchange evidence id and latency.

## Job lifecycle (Green)

```mermaid
stateDiagram-v2
    [*] --> queued
    queued --> running: worker picks it up
    queued --> cancelled: cancel before start
    running --> succeeded
    running --> partial: timed out or incomplete output, results kept
    running --> failed: error (message and hint recorded)
    running --> cancelled: cancel flag or event, partial results kept
    running --> interrupted: process stopped; marked on next start
    queued --> interrupted
```

* Jobs run on a `ThreadPoolExecutor` with `jobs.max_concurrent` workers; `jobs.max_queued` bounds the backlog.
* Retry policies are per job kind. Network scans are never retried automatically; analysis and report jobs retry `TransientError` (for example a locked database) with backoff. The AI council retries per model inside the Gold engine.
* Cancellation has two paths: an in process event (worker pool, CLI Ctrl+C) and the `cancel_requested` column, so the dashboard can cancel a scan the CLI started. The Nmap runner polls both and terminates the whole process group.
* Unexpected exceptions are logged with a stack trace and stored on the job; nothing is swallowed.
* On startup, jobs left `queued` or `running` by a previous process are marked `interrupted`.

## Scan flow (Cyan)

1. `NetWeaveApp.start_scan` validates the profile, port list and target against the scope, then queues the job.
2. The handler checks the scope again (the job record could have changed) and locates Nmap.
3. A private `0700` directory is created under `<data_dir>/tmp`. The command is an argument list: fixed profile options, validated ports, resolved addresses and the XML path.
4. Nmap runs in its own session. Progress lines (`About 42% done`) are forwarded to the job. Cancellation and timeouts terminate the process group.
5. Whatever XML exists, complete or partial, is stored as evidence and parsed. Truncated documents are recovered host by host.
6. Hosts and services are upserted in one transaction, then Purple re evaluates the assessment.

## Assessment (Purple)

`evaluate()` is a pure function: hosts and services in, findings out. Rules are either service rules or host rules (for conclusions that need several services, such as "Kerberos plus LDAP means a domain controller", or host scripts such as SMB signing). Every rule defines rationale, remediation, manual verification, false positive notes and optional MITRE ATT&CK techniques. A rule match can adjust severity, confidence and basis (for example anonymous FTP with a writable directory becomes critical). `risk_score` combines severity and confidence for ordering only; it is not CVSS.

## AI council (Gold)

1. `status()` asks Ollama for its version and model list (short timeouts) and maps council members to installed models.
2. `build_facts()` produces the evidence for the prompt: hosts, services (redacted script output, size limited) and findings, each with its id.
3. Each selected model gets the system prompt, the facts and the JSON Schema of the answer, with Ollama's structured output `format`.
4. `validate_output()` parses the answer, validates the schema and checks every cited id. Any problem rejects the whole answer; one retry includes the rejection reason.
5. Every exchange is stored as evidence. `compute_consensus()` gives a weighted agreement and suggested severity per finding.

## Reporting

`build_report()` assembles a `Report` Pydantic model from the database, redacts every string, and validates it. `render_json()` serializes it deterministically; `render_html()` renders the autoescaped template from the same data. `report_json_schema()` is published as `netweave/schemas/report-1.0.schema.json`, and a test fails if the file and the code drift apart. Bump `REPORT_SCHEMA_VERSION` for format changes.

## Adding things

* **A new rule**: add a matcher and a `Rule` in `engines/purple/rules.py` with a new `NW-SVC-xxx` or `NW-HOST-xxx` id, then tests in `tests/unit/test_purple_rules.py`.
* **A new migration**: append `(version, sql)` to `MIGRATIONS` in `core/database.py`. Never edit an existing migration once released.
* **A new job kind**: add it to `JobKind`, a retry policy in `DEFAULT_POLICIES`, a handler in `NetWeaveApp`, and an entry point in the CLI and the dashboard.
