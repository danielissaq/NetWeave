# Security policy

## Supported versions

| Version | Supported |
|:---|:---|
| 10.x | Yes |
| 9.x and older | No. These versions have known defects (see docs/legacy-migration.md); upgrade to 10.x |

## Reporting a vulnerability

Please do **not** open a public issue for security problems.

Use GitHub's private vulnerability reporting: open the repository's **Security** tab and choose **Report a vulnerability**. Include:

* the NetWeave version (`netweave --version`) and your operating system,
* what an attacker can do and under which conditions,
* steps to reproduce, ideally with a minimal Nmap XML file or request.

You can expect an acknowledgement within seven days. Fixes are released as a new patch version and credited in the changelog unless you prefer otherwise.

## In scope

* Scope enforcement bypasses (scanning outside an assessment's scope).
* Command or option injection into Nmap.
* Cross site scripting, CSRF, DNS rebinding or authentication issues in the dashboard and API.
* Unsafe XML parsing, path traversal, insecure file permissions.
* Secrets that survive redaction in logs, reports, prompts or the dashboard.
* AI Council output that bypasses validation or causes any action.

## Out of scope

* Findings produced by Nmap or by NetWeave's rules about third party systems.
* Running NetWeave with `dashboard.allow_remote = true` on an untrusted network (documented as unsupported).
* Vulnerabilities in Nmap, Ollama or the models themselves (report those upstream).

The threat model is in [docs/security/threat-model.md](docs/security/threat-model.md).
