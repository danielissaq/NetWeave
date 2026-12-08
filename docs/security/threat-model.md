# Threat model

NetWeave runs network scans and stores sensitive results, so its own security matters. This document lists what it protects, who it protects against, and how each control is implemented and tested.

## Scope and assumptions

* NetWeave runs on a single user's machine (typically a Kali or Parrot VM) and is used for authorized CTF and lab assessments.
* The operator is trusted. Scan targets, imported files, model answers, web pages the operator visits and other local users are **not** trusted.
* NetWeave is not a multi user server. Exposing the dashboard to a network is possible only by explicit configuration and is not recommended.

## Assets

| Asset | Why it matters |
|:---|:---|
| Authorization boundary (scope) | Scanning outside authorization can be illegal and harms third parties |
| Scan results and evidence | Reveal vulnerable systems; may contain credentials from banners and scripts |
| Reports | Shared with others; must not leak secrets |
| The operator's machine | NetWeave starts processes and writes files |

## Threats and controls

| # | Threat | Control | Where | Test |
|:---|:---|:---|:---|:---|
| T1 | Scanning a system outside the authorization (typo, wrong network) | Every assessment has an explicit scope; targets are checked on submission and again when the job runs; public ranges need `allow_public_targets`; `0.0.0.0/0`, multicast, reserved and unspecified ranges are always refused; network size is limited by `scan.max_targets` | `core/security.py`, `engines/cyan/engine.py` | `tests/unit/test_scope_and_redaction.py`, `tests/integration/test_scan_pipeline.py::test_scope_is_enforced_before_and_during_the_job` |
| T2 | DNS answer changes between the scope check and the scan | Hostnames are resolved once; Nmap receives the resolved addresses | `Scope.resolve` | `test_hostname_resolved_and_checked` |
| T3 | Command or option injection into Nmap | No shell; argument list from fixed profiles; targets validated as addresses or networks and never start with `-`; ports matched against a strict pattern; only `engines/cyan/runner.py` may start processes | `engines/cyan/runner.py` | `tests/unit/test_cyan_runner.py`, `tests/security/test_safety_boundaries.py` |
| T4 | Symlink or race on temporary files (the 9.x `/tmp/netweave_<ip>.xml` pattern) | Private `0700` directory per job created with `mkdtemp` inside the data directory, removed afterwards | `core/security.py::private_temp_dir` | `test_temporary_scan_files_are_removed` |
| T5 | Hostile Nmap XML (entity expansion, external entities, huge files) | `defusedxml` with entities forbidden, explicit `<!ENTITY` refusal, size limit, root element check | `engines/cyan/parser.py`, `services/app.py::import_scan` | `test_bad_input_is_rejected`, `test_external_entity_is_rejected`, `test_oversized_upload_is_refused` |
| T6 | Malicious web page attacks the local dashboard (CSRF) | CSRF token (double submit cookie, `SameSite=Strict`, `HttpOnly`) on every form; API writes require `X-NetWeave-Request: 1`, which cross origin pages cannot send without a CORS preflight that is never approved | `web/security.py`, `web/views.py` | `tests/security/test_web_security.py` |
| T7 | DNS rebinding against `127.0.0.1` | Host header allow list (loopback names plus explicit `allowed_hosts`) | `web/security.py` | `test_dns_rebinding_hosts_are_refused` |
| T8 | Cross site scripting through scan data (titles, banners, script output, model answers) | Jinja2 autoescaping everywhere, no inline script, Content Security Policy `script-src 'self'`, HTML reports served with `sandbox` CSP | templates, `web/security.py`, `web/views.py::report_view` | `test_hostile_scan_content_is_escaped`, `test_html_escapes_hostile_scan_content`, `test_report_view_is_sandboxed` |
| T9 | Accidental network exposure of the dashboard or Ollama traffic | Defaults bind to `127.0.0.1`; non loopback dashboard and Ollama addresses require `allow_remote` and `allow_remote_ollama`; the Ollama client ignores proxy environment variables | `core/config.py`, `engines/gold/client.py` | `tests/unit/test_config.py`, `test_client_ignores_proxy_environment`, `test_dashboard_refuses_public_bind` |
| T10 | Other local users read scan data | Data directories `0700`, files `0600`, written atomically | `core/security.py`, `services/evidence.py` | `test_data_is_stored_privately`, `test_initialize_creates_private_database` |
| T11 | Secrets leak into logs, reports, prompts or the UI | One redaction function (passwords, tokens, bearer and basic credentials, private keys, AWS keys, JWTs, crypt hashes, credentials in URLs) applied at every output boundary; raw evidence stays untouched so its hash stays valid | `core/security.py::redact` | `test_redaction_removes_secrets`, `test_secrets_are_redacted_in_every_format`, `test_prompt_is_redacted_and_forbids_actions` |
| T12 | A language model invents vulnerabilities or tries to make the tool act | The council has no execution capability; answers must match a schema and may only cite existing ids, otherwise they are rejected; AI content is always labelled; findings come only from deterministic rules | `engines/gold` | `tests/unit/test_gold_validation.py`, `test_fabricated_evidence_is_rejected_after_retry`, `test_gold_engine_cannot_execute_anything` |
| T13 | Path traversal through stored file names | All evidence and report paths are resolved under their root and refused otherwise | `core/security.py::safe_child` | `test_evidence_path_traversal_is_blocked` |
| T14 | Resource exhaustion | Bounded worker pool and queue, scan and AI timeouts, import size limit, script output and prompt size limits, model count limit | config `jobs`, `limits`, `ai` | `test_queue_limit`, `test_too_many_models` |
| T15 | Tampered evidence | SHA 256 at collection, integrity check in the CLI and dashboard | `services/evidence.py` | `test_evidence_views` |
| T16 | Vulnerable dependencies | `pip-audit` in CI; minimal dependency set | `.github/workflows/ci.yml` | CI |

## Retired capabilities

NetWeave 9.x documented a payload generator with a reverse shell listener (Sectumsempra) and autonomous post exploitation with credential harvesting (Morsmordre). They were never present in this repository and are explicitly out of scope for 10.0: no reverse shells, no payloads, no exploitation, no credential harvesting or password dumping, no persistence, no privilege escalation, no remote command execution. `tests/security/test_safety_boundaries.py` fails if code for these capabilities appears.

## Residual risks

* **Nmap itself.** NetWeave trusts the Nmap binary on `PATH` (or `scan.nmap_path`). Running NetWeave as root runs Nmap as root.
* **Nmap default scripts.** The `standard` and `full` profiles use `-sC`. Nmap's default scripts are meant to be safe, but they do send probes such as anonymous logins. Use `quick` for the lightest footprint.
* **Redaction is pattern based.** It removes common secret formats, not every possible secret. Review reports before sharing them.
* **Exposed dashboards are unauthenticated.** With `dashboard.allow_remote = true` anyone who can reach the port can use NetWeave. Use an SSH tunnel instead.
* **Model output is advisory.** Validation proves structure and evidence references, not truth.
