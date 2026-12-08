# Legacy audit and migration record

This document records what the repository contained before NetWeave 10.0, what was wrong with it, and what happened to every component. It is the result of the Phase 1 repository audit and is kept as a permanent record so nothing disappears without explanation.

## 1. What the repository actually contained

At commit `33d4de0` (default branch `main`, 74 commits) the repository held two files:

| File | Size | Content |
|:---|:---|:---|
| `netweave.py` | 437 lines | NetWeave v9.2 "Cyan Engine": Nmap wrapper, TCP connect fallback, Ollama "Council of Wizards", JSON contract writer |
| `README.md` | 304 lines | Documentation for a three tool "3/3 CTF Speedrun Suite" |

History also contains `pwn_recon.py` (the earlier name of `netweave.py`, v6.5 to v8.1), `file-y9k.py` (a v8.0 variant, added and deleted on 2026-09-30) and `NetWeave-main.zip` (an upload of `pwn_recon.py` and an older README, deleted the same day).

There were no tests, no dependency manifest, no license, no CI configuration and no `.gitignore`.

## 2. Documentation versus source code

The most important finding: **the README described software that never existed in this repository.**

| Documented component | Exists in source or history? |
|:---|:---|
| `netweave.py` (Cyan, v9.2) | Yes |
| `sectumsempra.py` (Green, v1.2) | **No.** Never committed in any of the 74 commits |
| `morsmordre.py` (Red, v1.0) | **No.** Never committed in any of the 74 commits |
| `OLLAMA_URL` environment override | **No.** The URL was hard coded in `Config` |
| `MORSMORDRE_*` environment variables | **No.** No code reads them |
| "Async port scanning (top 22 CTF ports)" | Partly. The list had 24 ports and was only used as a fallback |

Following the old Quick Start therefore failed at "Terminal 3" with a missing file.

## 3. Defects found in `netweave.py` v9.2

Each item was checked against the code; items marked *reproduced* were run in a clean environment with Nmap 7.94.

| # | Defect | Impact |
|:---|:---|:---|
| D1 | `-O` (OS detection) is always passed to Nmap, but it needs root. *Reproduced:* as a normal user Nmap prints "TCP/IP fingerprinting (for OS scan) requires root privileges. QUITTING!" and writes no XML | Unprivileged runs silently fell back to a 24 port connect probe and discarded every real Nmap result |
| D2 | Predictable temporary file `/tmp/netweave_<ip>.xml` that is deleted and recreated | Classic insecure temp file pattern (CWE 377); another local user can pre create a symlink |
| D3 | Four bare `except:` blocks (`fallback_scan`, `query_ollama`, `council_deliberation`, the cleanup block) | Errors, including programming errors and Ctrl+C inside probes, were silently swallowed |
| D4 | On timeout Nmap was killed and the partial XML ignored, then the fallback probe ran | Partial results were always lost |
| D5 | `--no-ai` emptied the council but the code still contacted Ollama's `/api/tags` | The flag did not mean "no AI traffic" |
| D6 | The AI was asked for a single shell command (`[CMD]...[CMD]`) and the answer was saved as the "primary" command for the documented payload generator | Unvalidated model output was designed to flow toward execution |
| D7 | Pattern fallback recommended `hydra -l root -P rockyou.txt ssh://...` | Noisy credential brute forcing as a default recommendation |
| D8 | `recommended_vector.vector_name` was the first word of the command and `target_port` was simply the first service found | The contract looked structured but its fields were not meaningful |
| D9 | `operating_system` was sometimes a raw Nmap match ("Linux 4.15 - 5.8") and sometimes "Linux"/"Windows" | Inconsistent data structure for any consumer |
| D10 | Public targets triggered an interactive `input()` prompt | Not usable from scripts; authorization was one keypress with no recorded scope |
| D11 | Votes were keyed by `hash(cmd) % 10000` | Different commands could collide and merge their votes |
| D12 | `Config.MAX_RETRIES` and `Config.CONCURRENT_SCANS` (partly) were defined but not used as documented | Dead configuration |
| D13 | Output contract written to the current directory with default permissions | Scan data readable by other local users |

## 4. Fate of every component

| Component | Useful functionality | Broken or unsafe functionality | Decision | Replacement |
|:---|:---|:---|:---|:---|
| **NetWeave v9.2 Cyan** (`netweave.py`) | Nmap XML parsing, service and OS extraction, OS heuristic, CTF focused workflow, local Ollama council concept, cyan identity and banner | D1 to D13 | **Migrated and rebuilt.** File removed; functionality lives in the `netweave` package | `netweave/engines/cyan` (scanning and parsing), `netweave/engines/gold` (council), `netweave/engines/purple` (recommendations replaced by evidence based findings) |
| TCP connect fallback probe | Worked without Nmap | Competed with the Nmap path, produced guessed service names, hid D1 | **Retired.** Two scanners for one job violated the "no duplicate implementation" rule | When Nmap is missing NetWeave says so clearly; saved Nmap XML can still be imported offline |
| Council of Wizards (qwen2.5 coder "Battle Mage", llama3.2 "Scout", mistral "Duelist") | Multi model comparison and weighted voting, fully local | Asked for commands to run (D6), no validation, vote collisions (D11) | **Migrated.** Roles and weights preserved | Gold engine: structured JSON reviews validated against the collected evidence; never produces commands to execute |
| **Sectumsempra v1.2 Green** (documented only) | Concept of a second stage that coordinates work | Payload generation, reverse shell listener on port 4444, socket bridging. Never implemented here | **Retired as designed.** The Green name now belongs to the orchestration engine | `netweave/engines/green`: jobs, scheduling, cancellation, retries, execution history |
| **Morsmordre v1.0 Red** (documented only) | Concept of structured, timestamped evidence | Autonomous post exploitation, `/etc/shadow` collection, credential harvesting, persistence enumeration. Never implemented here | **Retired.** These capabilities are explicitly out of scope for 10.0 | Purple engine (assessment of collected evidence) plus the evidence store. Red survives only as the colour for critical severity |
| JSON "contract" (`netweave_<ip>.json`) | Machine readable output | Inconsistent fields (D8, D9) | **Replaced** | Versioned report schema `netweave.report/1.0` validated by Pydantic and published as JSON Schema |
| README "3/3 suite" | Branding, engine colours | Documented non existent tools, payload instructions, credential looting | **Rewritten from scratch** against the verified implementation | `README.md` |
| `pwn_recon.py`, `file-y9k.py`, `NetWeave-main.zip` (history only) | Session file idea, web enumeration hints | Same patterns as v9.2 plus payload script generation | **Left in history.** Nothing to migrate beyond what v9.2 already had | None |

## 5. Migration plan that was executed

1. Create `feature/netweave-10.0` from `main` without touching `main`.
2. Build the shared core (configuration, typed models, SQLite with migrations, structured logging, scope enforcement, redaction, evidence store).
3. Rebuild Cyan on top of the core with privilege aware OS detection, private temp files, cancellation, timeouts and partial result recovery.
4. Build Green (orchestration), Purple (assessment rules) and Gold (validated AI council) on the same contracts.
5. Add JSON and HTML reporting with a published schema.
6. Add the CLI and the local dashboard on the same service layer so both use identical business logic.
7. Write tests for every engine and every failure scenario, run Ruff, MyPy, pip audit and a package build.
8. Rewrite all documentation, add CI, open a pull request.

Progress against this plan is tracked in [`PROGRESS.md`](../PROGRESS.md).
