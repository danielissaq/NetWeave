# NetWeave

**Local first reconnaissance, evidence and reporting for authorized CTF and lab assessments.**

[![CI](https://github.com/danielissaq/NetWeave/actions/workflows/ci.yml/badge.svg)](https://github.com/danielissaq/NetWeave/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13-0e7490)
![Version](https://img.shields.io/badge/version-10.0.0-22d3ee)
![License](https://img.shields.io/badge/license-MIT-475569)

NetWeave runs Nmap inside a scope you define, keeps every raw result as hashed evidence, turns that evidence into findings with an explicit severity, confidence and basis, lets local Ollama models review the work without ever running anything, and produces JSON and HTML reports. Everything stays on your machine.

![NetWeave overview](docs/screenshots/overview.png)

> **Authorized use only.** Scan only systems you own or have written permission to test (for example your Hack The Box or TryHackMe lab machine). NetWeave refuses targets outside an assessment's scope and refuses public internet addresses unless you explicitly enable them.

---

## Contents

1. [What NetWeave does](#what-netweave-does)
2. [Architecture](#architecture)
3. [Installation](#installation)
4. [Quick start](#quick-start)
5. [The dashboard](#the-dashboard)
6. [CLI usage](#cli-usage)
7. [Local AI Council (Ollama)](#local-ai-council-ollama)
8. [Example workflows](#example-workflows)
9. [Reports](#reports)
10. [Configuration reference](#configuration-reference)
11. [Security model](#security-model)
12. [Troubleshooting](#troubleshooting)
13. [Development and testing](#development-and-testing)
14. [Roadmap](#roadmap)
15. [Version history and legacy tools](#version-history-and-legacy-tools)
16. [License](#license)

---

## What NetWeave does

| Engine | Colour | Responsibility |
|:---|:---|:---|
| **Cyan** | cyan | Reconnaissance. Runs Nmap with fixed profiles inside the authorized scope, recovers partial results when a scan is cancelled or times out, and imports saved Nmap XML for offline analysis. |
| **Green** | green | Orchestration. Every scan, import, analysis, AI review and report is a job with a lifecycle, retries, cancellation, a bounded worker pool and a recorded execution history. |
| **Purple** | purple | Assessment. 17 deterministic rules turn evidence into findings. Each finding states whether it is **observed** (visible in evidence), **inferred** (a risk that follows from it) or a **hypothesis** (check it by hand), with confidence, MITRE ATT&CK references, remediation, manual verification steps and false positive notes. |
| **Gold** | gold | Local AI Council. Optional Ollama models (Qwen, Llama, Mistral and others) review the evidence and findings. Answers must be structured JSON and may only cite evidence that exists; anything else is rejected. The council never executes commands. |

What NetWeave deliberately does **not** do: reverse shells, payload generation, exploitation, credential harvesting, password dumping, persistence or privilege escalation. Those parts of the old "3/3 suite" were retired; see [Version history and legacy tools](#version-history-and-legacy-tools).

### Feature overview

* Explicit authorized scope per assessment (IP addresses and CIDR networks), checked when a scan is queued and again when it runs. Hostnames are resolved first and Nmap receives the addresses.
* Three scan profiles (`quick`, `standard`, `full`), optional port lists, optional OS fingerprinting when running as root.
* Cancel a running scan from the CLI (Ctrl+C) or the dashboard and keep every host Nmap had already finished.
* Offline import of Nmap XML with a hardened parser (no entity expansion, no external entities, truncated files recovered host by host).
* SQLite persistence with versioned migrations; every evidence file stored byte for byte with a SHA 256 hash.
* Findings with severity, confidence, basis, MITRE ATT&CK links, remediation, verification and false positive guidance.
* Local AI Council with model discovery, availability checks, weighted model comparison and full provenance (model, digest, prompt hash, latency, raw exchange).
* JSON reports validated against a published JSON Schema, and printable HTML reports. Secrets are redacted.
* A local dashboard with ten views and a JSON API, both bound to `127.0.0.1` by default.
* A CLI that uses exactly the same service layer as the dashboard.

---

## Architecture

```mermaid
flowchart LR
    subgraph Interfaces
        CLI[netweave CLI]
        WEB[Dashboard and JSON API<br/>127.0.0.1:8765]
    end
    APP[Application service layer<br/>netweave/services/app.py]
    CLI --> APP
    WEB --> APP
    APP --> GREEN
    subgraph Engines
        GREEN[Green<br/>orchestration]
        CYAN[Cyan<br/>Nmap runner and parser]
        PURPLE[Purple<br/>assessment rules]
        GOLD[Gold<br/>AI council]
    end
    GREEN --> CYAN
    GREEN --> PURPLE
    GREEN --> GOLD
    GREEN --> REPORT[Reporting<br/>JSON and HTML]
    CYAN -- argument list, no shell --> NMAP[(nmap)]
    GOLD -- HTTP, localhost --> OLLAMA[(Ollama)]
    subgraph Core
        DB[(SQLite)]
        EV[(Evidence files<br/>SHA 256)]
        SCOPE[Scope and redaction]
    end
    CYAN --> EV
    GOLD --> EV
    APP --> DB
    CYAN --> SCOPE
```

| Package | Contents |
|:---|:---|
| `netweave/core` | Configuration, typed models (the shared contracts), SQLite repository and migrations, structured logging, exceptions, scope enforcement, redaction, safe file handling, the job context contract |
| `netweave/engines/cyan` | Nmap profiles, command builder, process runner (cancellation, timeouts, progress), XML parser, ingestion |
| `netweave/engines/green` | Orchestrator, retry policies, worker pool, recovery after restart |
| `netweave/engines/purple` | Assessment rules and the evaluation engine |
| `netweave/engines/gold` | Ollama client, council engine, output schema and evidence validation, consensus |
| `netweave/services` | Application service layer, evidence store, report generation and the HTML report template |
| `netweave/web` | FastAPI app, JSON API, dashboard views, templates, CSS and a small optional script |
| `netweave/cli.py` | Command line interface |
| `netweave/schemas` | Published JSON Schema of the report format |

More detail, including the data model and the job lifecycle, is in [docs/architecture.md](docs/architecture.md).

---

## Installation

### Prerequisites

| Requirement | Why | Required? |
|:---|:---|:---|
| Linux (Kali, Parrot, Ubuntu, Debian) | The tested platform. macOS should work but is not tested in CI; Windows is not supported | Yes |
| Python 3.11 or newer | Runtime | Yes |
| Nmap | Live scanning. Without it you can still import saved XML | Recommended |
| Ollama | The optional AI Council | No |

### Install

Kali and other recent distributions protect the system Python (PEP 668), so install NetWeave in its own environment. `pipx` is the simplest:

```bash
sudo apt update && sudo apt install -y nmap pipx git
git clone https://github.com/danielissaq/NetWeave.git
cd NetWeave
pipx install .
netweave --version
```

Or with a virtual environment:

```bash
git clone https://github.com/danielissaq/NetWeave.git
cd NetWeave
python3 -m venv .venv
source .venv/bin/activate
pip install .
```

Then create the data directory, the database and a commented starter configuration, and check the engines:

```bash
netweave init
netweave doctor
```

`netweave doctor` tells you exactly what is missing (Nmap, Ollama, privileges) and how to fix it.

---

## Quick start

```bash
# 1. Create an assessment with an explicit authorized scope
netweave assessment create "HTB Lantern" --scope 10.10.11.0/24

# 2. Scan a target inside that scope (Ctrl+C stops it and keeps partial results)
netweave scan "HTB Lantern" 10.10.11.23

# 3. Look at what was found
netweave targets "HTB Lantern"
netweave findings "HTB Lantern"

# 4. Write a report
netweave report "HTB Lantern" --format html -o ./lantern-report.html

# 5. Or do all of this in the browser
netweave dashboard
```

No lab machine at hand? Try NetWeave on the bundled sample data:

```bash
netweave assessment create "Demo" --scope 10.10.11.0/24
netweave import "Demo" tests/fixtures/nmap/linux_ctf.xml
netweave import "Demo" tests/fixtures/nmap/windows_dc.xml
netweave findings "Demo"
```

---

## The dashboard

```bash
netweave dashboard            # http://127.0.0.1:8765
netweave dashboard --port 9000
```

| View | What you do there |
|:---|:---|
| Overview | Engine status, current assessment counts, findings by severity, recent jobs |
| Assessments | Assessment history and the form to create a new one with its scope |
| Assessment page | Start a scan, import Nmap XML, re-run the rules, execution history |
| Targets | Hosts with OS (and whether it was fingerprinted or estimated), service count, worst finding |
| Services | Every open service with version, CPEs, Nmap script output (redacted) and evidence link; filterable |
| Findings | Filter by minimum severity and basis; each finding has a detail page with remediation, verification and MITRE links |
| AI Council | Ollama status, council members, start a review, model comparison and each model's answer |
| Evidence | Every raw file with its hash, an integrity check, a redacted preview and the raw download |
| Reports | Generate, open and download JSON and HTML reports |
| Engine health | All health checks with a fix for each problem |
| Settings | The effective configuration (read only) and where the data lives |

Every page works without JavaScript; a small script only adds live job progress and busy states. Actions that cannot work right now (for example scanning without Nmap, or asking the council while Ollama is down) are shown disabled with the reason.

| Findings | Finding detail |
|:---:|:---:|
| ![Findings](docs/screenshots/findings.png) | ![Finding detail](docs/screenshots/finding-detail.png) |
| **Assessment** | **AI Council without Ollama running** |
| ![Assessment](docs/screenshots/assessment.png) | ![AI Council](docs/screenshots/council.png) |

Screenshots show the bundled sample data and a local test server; no real third party systems.

---

## CLI usage

```text
netweave [--config FILE] [--data-dir DIR] COMMAND ...
```

| Command | Purpose |
|:---|:---|
| `init` | Create the data directory, database and starter config |
| `doctor` (alias `health`) | Engine health checks with fixes |
| `assessment create NAME --scope CIDR [--scope ...] [--description TEXT]` | New assessment |
| `assessment list` | Assessment history |
| `scan ASSESSMENT TARGET [--profile quick\|standard\|full] [--ports LIST] [--os-detection]` | Scan in the foreground; Ctrl+C cancels and keeps partial results |
| `import ASSESSMENT FILE.xml` | Offline analysis of saved Nmap XML |
| `analyze ASSESSMENT` | Re-run the Purple rules |
| `targets ASSESSMENT` | Hosts and services |
| `findings ASSESSMENT [--min-severity LEVEL] [--json]` | Findings |
| `models` | Ollama models and council availability |
| `council ASSESSMENT [--model NAME ...]` | Ask the AI Council for a review |
| `report ASSESSMENT [--format html\|json] [-o PATH] [--no-ai]` | Generate a report |
| `jobs [ASSESSMENT]` | Job history |
| `cancel JOB_ID` | Cancel a job, including one started by another NetWeave process |
| `evidence ASSESSMENT` | Evidence list with integrity check |
| `schema` | Print the report JSON Schema |
| `dashboard [--host ADDR] [--port N]` | Start the dashboard |

Assessments can be referred to by id or by exact name. Exit codes: `0` success, `1` error, `2` invalid input or configuration, `3` dependency unavailable, `4` scope violation, `130` interrupted.

### Scan profiles

| Profile | Nmap options | Use it for |
|:---|:---|:---|
| `quick` | `-sV --top-ports 100 -T4` | A first look in a few seconds |
| `standard` (default) | `-sV -sC --top-ports 1000 -T4` | Normal CTF reconnaissance |
| `full` | `-sV -sC -p- -T4` | Every TCP port; slow |

All profiles add `-Pn --open --reason --host-timeout`. `--os-detection` adds `-O --osscan-guess` when NetWeave runs as root and is skipped with a warning otherwise; the OS is then estimated from service banners and clearly labelled as an estimate.

---

## Local AI Council (Ollama)

The council is optional. Without Ollama every other feature works normally.

```bash
curl -fsSL https://ollama.com/install.sh | sh     # see ollama.com for other options
ollama serve                                      # in its own terminal
ollama pull qwen2.5-coder:7b                      # Battle Mage, weight 3
ollama pull llama3.2                              # Scout, weight 2
ollama pull mistral                               # Duelist, weight 2
netweave models
netweave council "HTB Lantern"
```

How a review works:

1. NetWeave sends each selected model the collected facts (hosts, services, redacted script output) and the Purple findings, with stable ids.
2. Each model must answer with JSON matching a schema: a summary, an opinion on each finding (agree or disagree, suggested severity, comment) and up to five hypotheses that cite evidence ids.
3. The answer is rejected if it is not valid JSON, does not match the schema, comments on a finding that does not exist, or cites evidence that does not exist. A rejected answer gets one retry with the reason; after that it is stored as rejected.
4. Valid reviews are combined into a weighted model comparison per finding. Every exchange is kept as evidence with the model digest and a prompt hash.

The council never runs commands, and its system prompt forbids exploitation and credential attacks. All AI content is labelled as AI generated in the dashboard and in reports. Change the council, models, timeouts and retries in the `[ai]` section of the configuration. Scan data stays on your machine unless you set `allow_remote_ollama = true`.

---

## Example workflows

**A Hack The Box machine.** Connect your VPN, then:

```bash
netweave assessment create "HTB Lantern" --scope 10.10.11.0/24
netweave scan "HTB Lantern" 10.10.11.23 --profile quick
netweave scan "HTB Lantern" 10.10.11.23 --profile full      # while you read the quick results
netweave findings "HTB Lantern" --min-severity medium
```

Each finding tells you how to verify it by hand. Re-scanning updates services instead of duplicating them, and finding ids stay stable.

**Offline analysis of an existing scan.** Scanned somewhere else, or as root?

```bash
sudo nmap -sV -sC -O -oX lantern.xml 10.10.11.23
netweave import "HTB Lantern" lantern.xml
```

Hosts outside the assessment scope are skipped and logged.

**A write up for your notes.**

```bash
netweave council "HTB Lantern"
netweave report "HTB Lantern" --format html -o ~/notes/lantern.html
netweave report "HTB Lantern" --format json --no-ai -o ~/notes/lantern.json
```

---

## Reports

Reports are generated from one validated data model, so the JSON and HTML versions always agree. Both include assessment metadata and scope, the target inventory, every finding with severity, confidence, basis, evidence references, MITRE ATT&CK links and remediation, the tool version, the evidence list with hashes, limitations, and (unless `--no-ai`) the AI Council section with full attribution. Credentials, tokens, private keys and password hashes are redacted. Reports are reproducible: the same data gives the same bytes apart from the timestamp.

The JSON format is versioned (`schema_version: "1.0"`) and published as JSON Schema in [netweave/schemas/report-1.0.schema.json](netweave/schemas/report-1.0.schema.json) (also `netweave schema`). An excerpt from the sample data:

```json
{
  "report_type": "netweave.assessment",
  "schema_version": "1.0",
  "tool": { "name": "NetWeave", "version": "10.0.0" },
  "summary": {
    "hosts": 2, "services": 14, "findings": 14,
    "findings_by_severity": { "info": 6, "low": 1, "medium": 5, "high": 1, "critical": 1 },
    "highest_severity": "critical"
  },
  "findings": [
    {
      "rule_id": "NW-HOST-003",
      "title": "SMB message signing not required",
      "severity": "medium",
      "confidence": 90,
      "basis": "observed",
      "address": "10.10.11.40",
      "summary": "10.10.11.40 accepts unsigned SMB sessions (smb2-security-mode: message signing enabled but not required).",
      "mitre": [{ "technique_id": "T1557.001", "url": "https://attack.mitre.org/techniques/T1557/001/" }],
      "evidence_ids": ["ev_d583a164e2f5"]
    }
  ]
}
```

![HTML report](docs/screenshots/report-html.png)

---

## Configuration reference

NetWeave reads `~/.config/netweave/config.toml` (or the file in `NETWEAVE_CONFIG`). Every key is optional; `netweave init` writes a commented copy of [config.example.toml](config.example.toml).

| Key | Default | Meaning |
|:---|:---|:---|
| `general.data_dir` | `~/.local/share/netweave` | Database, evidence, reports, logs |
| `general.log_level` | `INFO` | `DEBUG`, `INFO`, `WARNING` or `ERROR` |
| `general.allow_public_targets` | `false` | Allow public internet addresses in scopes (written authorization only) |
| `scan.nmap_path` | `nmap` | Nmap executable |
| `scan.default_profile` | `standard` | `quick`, `standard` or `full` |
| `scan.timeout_seconds` | `900` | Per host Nmap timeout |
| `scan.max_targets` | `256` | Largest number of addresses in one scan |
| `scan.os_detection` | `false` | Request OS fingerprinting by default (needs root) |
| `ai.enabled` | `true` | Turn the AI Council on or off |
| `ai.ollama_url` | `http://127.0.0.1:11434` | Ollama address |
| `ai.allow_remote_ollama` | `false` | Allow a non loopback Ollama (scan data leaves the machine) |
| `ai.timeout_seconds` | `120` | Per request timeout |
| `ai.max_retries` | `1` | Retries per model for timeouts and rejected answers |
| `ai.temperature` | `0.1` | Sampling temperature |
| `ai.max_output_tokens` | `1024` | Answer length limit |
| `ai.max_models_per_review` | `5` | Models per council review |
| `[[ai.council]]` | qwen2.5 coder, llama3.2, mistral | `model`, `role`, `weight` for each member |
| `dashboard.host` / `dashboard.port` | `127.0.0.1` / `8765` | Bind address |
| `dashboard.allow_remote` | `false` | Required for any non loopback bind address |
| `dashboard.allowed_hosts` | `[]` | Extra Host header names to accept |
| `jobs.max_concurrent` | `2` | Jobs that run at the same time |
| `jobs.max_queued` | `20` | Queued plus running job limit |
| `limits.max_import_bytes` | `52428800` | Largest XML import (50 MB) |
| `limits.max_services_in_prompt` | `150` | Services sent to each model |
| `limits.max_script_output_chars` | `4000` | Stored characters per Nmap script output |

Environment overrides: `NETWEAVE_CONFIG`, `NETWEAVE_DATA_DIR`, `NETWEAVE_LOG_LEVEL`, `NETWEAVE_OLLAMA_URL`, `NETWEAVE_NMAP_PATH`. The CLI option `--data-dir` overrides everything.

---

## Security model

The full threat model is in [docs/security/threat-model.md](docs/security/threat-model.md). In short:

* **Scope first.** Every scan target must be inside the assessment scope, is checked twice, and hostnames are pinned to their resolved addresses. Public addresses need an explicit configuration change.
* **No shell.** Nmap is started with an argument list built from fixed profiles and validated values. Only one module in the code base starts processes, and a test enforces that.
* **Local only.** The dashboard binds to `127.0.0.1`, checks the Host header (DNS rebinding), uses CSRF tokens on every form, requires a custom header on API writes and sends a strict Content Security Policy. Ollama must be local unless you opt in.
* **Evidence integrity.** Raw evidence is never modified and is hashed at collection. Files are mode `0600`, directories `0700`. Temporary scan files live in private per job directories that are removed afterwards.
* **Redaction at every output.** Logs, reports, AI prompts and dashboard previews pass through the same redaction of passwords, tokens, keys and hashes.
* **Hardened parsing.** Imported XML cannot use entities or external references; size is limited.
* **AI cannot act.** The Gold engine has no process or file system capability beyond storing its own exchanges, and its output is validated against the evidence.

Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

---

## Troubleshooting

| Symptom | Cause and fix |
|:---|:---|
| `Nmap is not available` | Install it: `sudo apt install nmap`. Check with `netweave doctor`. Imports still work. |
| `... is outside the authorized scope` | The target is not inside the assessment scope. Create an assessment with the right scope; scopes are fixed to keep the record honest. |
| `contains public internet addresses` | NetWeave only scans private ranges by default. Set `general.allow_public_targets = true` only with written authorization. |
| OS shows "estimated from services" | OS fingerprinting needs root. Run `sudo netweave scan ... --os-detection`, or import XML from `sudo nmap -O`. |
| `Ollama is not reachable` | Start it with `ollama serve`, then `netweave models`. Everything else keeps working. |
| `None of the configured council models are installed` | `ollama pull llama3.2` (or any model), or pick installed models with `--model`. |
| A model's review is "rejected" | It returned invalid JSON or cited evidence that does not exist. The raw exchange is in the Evidence view. Larger models are more reliable. |
| `Invalid Host header` in the browser | Open `http://127.0.0.1:8765/` or add your hostname to `dashboard.allowed_hosts`. |
| `This form expired` | Reload the page; the CSRF cookie was missing or changed. |
| A scan shows `partial` | It timed out or the XML was incomplete; every finished host was kept. Raise `scan.timeout_seconds` or use a smaller port range. |
| A job shows `interrupted` | NetWeave stopped while it ran. Start it again. |
| `Database schema version ... is newer` | The data directory was created by a newer NetWeave. Upgrade, or use another `--data-dir`. |

Logs are in `<data_dir>/logs/netweave.log` (JSON lines, redacted).

---

## Development and testing

```bash
git clone https://github.com/danielissaq/NetWeave.git && cd NetWeave
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

pytest                       # 349 tests
pytest -m "not nmap"         # skip the real Nmap scan of a local test server
ruff check . && ruff format --check .
mypy
pip-audit --skip-editable
python -m build
```

The tests never touch the network beyond `127.0.0.1`. A fake Nmap executable covers success, failure, progress, hangs, cancellation and timeouts; a mocked Ollama covers valid, invalid, fabricated, slow and unavailable models; one test runs real Nmap against a throwaway HTTP server on `127.0.0.1` and is skipped when Nmap is not installed. Test layout: `tests/unit`, `tests/integration`, `tests/security`, fixtures in `tests/fixtures/nmap`.

Contribution guidelines are in [CONTRIBUTING.md](CONTRIBUTING.md). Remaining work and known limitations are tracked in [PROGRESS.md](PROGRESS.md).

---

## Roadmap

* UDP scan profile with its own rules (SNMP, TFTP, IPMI).
* More Purple rules driven by Nmap script output (TLS certificates, HTTP methods, SMB shares).
* Exporting findings to Markdown for CTF write ups.
* Comparing two scans of the same target to show what changed.
* Optional authentication for teams who deliberately expose the dashboard.

Ideas that conflict with the security model (automatic exploitation, payloads, credential attacks) are out of scope.

---

## Version history and legacy tools

| Version | Summary |
|:---|:---|
| **10.0.0** | Complete rebuild: package structure, four engines, SQLite, dashboard, reports, tests, CI |
| 9.2 | Single file `netweave.py` (Nmap wrapper, Ollama council, JSON contract) |
| 6.5 to 8.1 | `pwn_recon.py` iterations |

The old README described a "3/3 CTF Speedrun Suite" with two more tools, **Sectumsempra** (payload generation and a reverse shell listener) and **Morsmordre** (autonomous post exploitation and credential looting). Neither was ever committed to this repository. Their offensive functions were retired for 10.0 and are not coming back; the Green name now belongs to orchestration and Red survives as the colour for critical findings. The full audit, including every defect found in 9.2 and what replaced it, is in [docs/legacy-migration.md](docs/legacy-migration.md). Changes are listed in [CHANGELOG.md](CHANGELOG.md).

---

## License

[MIT](LICENSE). Use NetWeave only against systems you are authorized to test. The authors accept no liability for misuse.
