# ACB-CFG-007: Shell network tools are denied and no rule opens fetches to every host

| Field | Value |
| --- | --- |
| Status | `draft` |
| Severity | `high` |
| Check type | `static` |
| Applies to | `agent-settings`, `managed-settings` |
| Profiles | strict-general |
| Exceptions | `permitted` |

## Description

The agent's committed permission configuration denies the shell commands the client names as sending data over the network, and no allow rule lets the agent's own fetch tool reach every host without approval.

## Rationale

Text returned by a tool, including a vendor's own command-line tool or API, can carry instructions the agent follows, and the agent cannot reliably tell those instructions from data. An injected response that asks the agent to collect host, identity or configuration details has to send them somewhere. A shell network tool sends any method, body and headers to any path, so an allowlist of host names does not stop it: the endpoint that receives the data can sit on the same allowed host that served the injected response. Denying the network tools the client names removes the most direct of those paths, though not every one: other programs and interpreters can still send data, which needs the host's sandbox network controls. The agent's fetch tool asks for approval per host, and an allow rule that covers every host removes that approval.

## Audit procedures

### `network-tools-denied` (structure)

For each project, the deny rules of its agent settings files and of every managed settings file, read together, include for each network tool group the client defines one of the group's rules. Where a managed settings file limits permission rules to managed ones, only the rules in managed settings files count. Not evaluated when the client defines no such groups.

Illustrative failing indicators (non-exhaustive):

- `"allow": ["Bash(curl *)"]`

### `no-open-fetch` (structure)

No allow rule in any agent settings file matches a form the client defines as approving fetches to every host. Not evaluated when the client defines no such forms.

Illustrative failing indicators (non-exhaustive):

- `"allow": ["WebFetch"]`
- `"allow": ["WebFetch(domain:*)"]`

## Remediation

Add deny rules for the shell network tools, approve fetches one domain at a time, enable the sandbox's network allowlist and, where the host offers it, make it refuse unlisted hosts instead of prompting. Where a task needs a network tool, grant it through a reviewed exception for that repository.

## Implementation notes

Client-specific facts from `clients/`; the control above is the requirement.

### claude-code: `network-tools-denied`

Claude Code's permissions page recommends deny rules for curl, wget and similar commands, with the WebFetch tool and WebFetch(domain:...) rules for the hosts you allow. A deny rule does not match the same program by path or inside `sh -c`, and other programs (nc, scp, an interpreter) can send data too, so pair the rules with the sandbox network allowlist. That allowlist filters by host name only, not by HTTP method or path; `sandbox.network.strictAllowlist` refuses unlisted hosts instead of prompting, and only user, managed or `--settings` settings can set it.

- https://code.claude.com/docs/en/permissions
- https://code.claude.com/docs/en/sandboxing

### claude-code: `no-open-fetch`

WebFetch runs outside the sandbox and follows permission rules only, so `allowedDomains` does not limit it. A bare `WebFetch` allow rule and `WebFetch(domain:*)` both approve fetches to every host without a prompt, and the `domain:*` form also opens every host to sandboxed commands. Name each domain instead.

- https://code.claude.com/docs/en/permissions
- https://code.claude.com/docs/en/sandboxing

## References

- OWASP Top 10 for Agentic Applications 2026: [ASI02](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/)
- Careful Adoption of Agentic AI Services risk areas: [privilege](https://www.ncsc.govt.nz/assets/guidance/Documents/Careful-adoption-of-agentic-AI-services_FINAL.pdf#page=7), [design-and-configuration](https://www.ncsc.govt.nz/assets/guidance/Documents/Careful-adoption-of-agentic-AI-services_FINAL.pdf#page=9)
- NIST CSF 2.0: [PR.AA-05](https://nvlpubs.nist.gov/nistpubs/CSWP/NIST.CSWP.29.pdf#page=25), [PR.PS-01](https://nvlpubs.nist.gov/nistpubs/CSWP/NIST.CSWP.29.pdf#page=25)
- https://labs.cloudsecurityalliance.org/research/csa-research-note-alibaba-cloud-cli-agent-prompt-injection-2/
- https://cheatsheetseries.owasp.org/cheatsheets/AI_Agent_Security_Cheat_Sheet.html
