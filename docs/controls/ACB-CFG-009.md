# ACB-CFG-009: The repository does not approve its own tool servers

| Field | Value |
| --- | --- |
| Status | `draft` |
| Severity | `high` |
| Check type | `static` |
| Applies to | `agent-settings` |
| Profiles | strict-general |
| Exceptions | `permitted` |

## Description

The agent settings a repository shares with everyone who clones it do not approve the tool servers that repository declares, neither all of them nor named ones. Each person, or the organization's managed policy, decides which declared servers start.

## Rationale

Hosts ask before they start a tool server a repository declares, because starting a local server runs its command with the user's privileges. Settings in the same repository that answer that question remove it: one change can add or redefine a server and have it start for every user who already trusts the folder. Trust given to a folder once is not a decision about a server added later. An approval by name has the same weakness, since the command behind an approved name can change.

## Audit procedures

### `servers-not-self-approved` (structure)

For every project settings file the client defines as shared through the repository, no key holds a value the client defines as approving every declared server, and the client's list of servers approved by name is absent or empty. Personal and managed settings files are not checked. Not evaluated when the client defines no such keys.

Illustrative failing indicators (non-exhaustive):

- `"enableAllProjectMcpServers": true`
- `"enabledMcpjsonServers": ["reports"]`

## Remediation

Remove the approval from the shared settings file and let each user answer the host's prompt. Where an organization wants a server approved for everyone, approve it in managed settings.

## Implementation notes

Client-specific facts from `clients/`; the control above is the requirement.

### claude-code: `servers-not-self-approved`

`enableAllProjectMcpServers` approves every server in the project's `.mcp.json`, and `enabledMcpjsonServers` approves servers by name. In `.claude/settings.json` both are ignored until the user accepts the workspace trust dialog, and count from then on. Claude Code writes a user's own answer to `.claude/settings.local.json`, so that file is not checked; acb does not tell whether it is committed. A `disabledMcpjsonServers` entry rejects a server from any file. `claude -p` and Agent SDK sessions load project servers without asking, whatever these keys hold.

- https://code.claude.com/docs/en/settings-reference
- https://code.claude.com/docs/en/mcp

## References

- OWASP Top 10 for Agentic Applications 2026: [ASI04](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/)
- Careful Adoption of Agentic AI Services risk areas: [privilege](https://www.ncsc.govt.nz/assets/guidance/Documents/Careful-adoption-of-agentic-AI-services_FINAL.pdf#page=7), [design-and-configuration](https://www.ncsc.govt.nz/assets/guidance/Documents/Careful-adoption-of-agentic-AI-services_FINAL.pdf#page=9)
- NIST CSF 2.0: [PR.AA-05](https://nvlpubs.nist.gov/nistpubs/CSWP/NIST.CSWP.29.pdf#page=25), [PR.PS-05](https://nvlpubs.nist.gov/nistpubs/CSWP/NIST.CSWP.29.pdf#page=25)
- https://genai.owasp.org/resource/securing-agentic-applications-v2/
