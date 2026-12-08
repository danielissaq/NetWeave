# Contributing to NetWeave

Thanks for helping. NetWeave is a defensive and educational tool for authorized assessments, and every contribution has to keep it that way.

## Ground rules

* **No offensive capabilities.** Pull requests that add exploitation, payloads, reverse shells, credential harvesting, password dumping, persistence or privilege escalation will be closed. See [docs/security/threat-model.md](docs/security/threat-model.md).
* **No fake functionality.** Every button, command and documented feature must work and be tested, or be clearly marked as unavailable.
* **Evidence before claims.** Findings must come from collected evidence and state their basis (`observed`, `inferred`, `hypothesis`).
* **Tests are part of the change.** New behaviour needs tests; bug fixes need a regression test.

## Development setup

```bash
git clone https://github.com/danielissaq/NetWeave.git && cd NetWeave
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
sudo apt install nmap        # optional; enables the real Nmap test
```

## Before you open a pull request

```bash
ruff format .
ruff check .
mypy
pytest
pip-audit --skip-editable
```

CI runs the same commands on Python 3.11, 3.12 and 3.13 and builds the package.

## Where things go

* Shared models and infrastructure: `netweave/core`. Do not invent a second representation of hosts, services or findings inside an engine.
* SQL only in `netweave/core/database.py`. Schema changes are new migrations appended to `MIGRATIONS`.
* Processes are started only in `netweave/engines/cyan/runner.py` (a test enforces this).
* New assessment rules: `netweave/engines/purple/rules.py`, with rationale, remediation, manual verification and false positive notes, plus tests.
* User facing actions go through `NetWeaveApp` in `netweave/services/app.py` so the CLI and the dashboard stay identical.
* Report format changes: update the models in `netweave/services/reporting.py`, bump `REPORT_SCHEMA_VERSION` if the change is breaking, and regenerate the schema file:

  ```bash
  netweave schema > netweave/schemas/report-1.0.schema.json
  ```

## Tests

* Never scan anything other than `127.0.0.1` in tests. Use the `fake_nmap` fixture for scan workflows and the `ollama` fixture (a mocked Ollama API) for the AI council.
* Tests that need real Nmap carry the `nmap` marker.
* Fixtures in `tests/fixtures/nmap` use private lab addresses only.

## Commit messages and pull requests

Use short imperative subject lines ("Add NFS export rule"). Fill in the pull request template, including how you tested the change.
