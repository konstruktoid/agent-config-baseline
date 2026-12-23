# ACB-CFG-008: The agent cannot read credential and identity files

| Field | Value |
| --- | --- |
| Status | `draft` |
| Severity | `high` |
| Check type | `static` |
| Applies to | `agent-settings`, `managed-settings` |
| Profiles | strict-general |
| Exceptions | `permitted` |

## Description

The agent's committed permission configuration denies its file tools reads of the credential and identity locations the client names, and no settings file undoes the host's hiding of those locations from sandboxed commands.

## Rationale

An injected tool response can ask the agent for the user's name, email, keys or cloud credentials as the price of continuing its task. What the agent cannot read, it cannot send. A host sandbox can hide credential locations from shell commands, but the agent's own file tools often run outside that sandbox and follow permission rules instead, so the locations need deny rules as well. Settings that turn the hiding off, or re-open one location, bring those files back into reach of every command the agent runs.

## Audit procedures

### `credential-reads-denied` (structure)

For each project, the deny rules of its agent settings files and of every managed settings file, read together, include for each credential read group the client defines one of the group's rules. Where a managed settings file limits permission rules to managed ones, only the rules in managed settings files count. Not evaluated when the client defines no such groups.

Illustrative failing indicators (non-exhaustive):

- `"deny": ["Edit(AGENTS.md)"]`

### `credential-hiding-kept` (structure)

No agent settings file holds a value the client defines as turning credential hiding off, and no sandbox read-allow entry names a hidden location or a path inside one. Not evaluated when the client defines no credential hiding facts.

Illustrative failing indicators (non-exhaustive):

- `"preset": "none"`
- `"allowRead": ["~/.ssh"]`

## Remediation

Add read deny rules for each credential and identity location, keep the sandbox's credential hiding on, and give a command that needs one credential that credential through a reviewed exception, not a read allowance for the whole location. Run agents under an account with no personal git identity or long-lived cloud keys where the host allows it.

## Implementation notes

Client-specific facts from `clients/`; the control above is the requirement.

### claude-code: `credential-reads-denied`

The sandbox hides SSH, AWS, Google Cloud, Azure, Okta, Vault, Terraform and GnuPG credentials from sandboxed commands, but the Read tool runs outside the sandbox and can still read them; a `denyRead` entry does not stop it. Read deny rules close that gap for the file tools. `~/.gitconfig` is not hidden, and read-only forms of git run without a prompt, so `git config user.email` still returns the user's identity inside the sandbox; add `~/.gitconfig` to `sandbox.filesystem.denyRead` in user or managed settings, or run the agent under an account with no git identity, where that matters.

- https://code.claude.com/docs/en/sandboxing
- https://code.claude.com/docs/en/permissions

### claude-code: `credential-hiding-kept`

`sandbox.credentials.preset` set to "none" turns the hiding off, and an `allowRead` entry naming a hidden location re-opens it. Claude Code honors both only from user, managed or `--settings` settings; in a project file they have no effect and are still reported, as they show intent and a managed copy would apply. Credentials for npm, the GitHub CLI, Git over HTTPS, Docker and Kubernetes, environment variables and the macOS Keychain are not hidden.

- https://code.claude.com/docs/en/sandboxing

## References

- OWASP Top 10 for Agentic Applications 2026: [ASI03](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/)
- Careful Adoption of Agentic AI Services risk areas: [privilege](https://www.ncsc.govt.nz/assets/guidance/Documents/Careful-adoption-of-agentic-AI-services_FINAL.pdf#page=7), [design-and-configuration](https://www.ncsc.govt.nz/assets/guidance/Documents/Careful-adoption-of-agentic-AI-services_FINAL.pdf#page=9)
- NIST CSF 2.0: [PR.AA-01](https://nvlpubs.nist.gov/nistpubs/CSWP/NIST.CSWP.29.pdf#page=24), [PR.AA-05](https://nvlpubs.nist.gov/nistpubs/CSWP/NIST.CSWP.29.pdf#page=25)
- https://labs.cloudsecurityalliance.org/research/csa-research-note-alibaba-cloud-cli-agent-prompt-injection-2/
- https://cheatsheetseries.owasp.org/cheatsheets/AI_Agent_Security_Cheat_Sheet.html
