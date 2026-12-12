# ACB-CFG-006: Git commands are not pre-approved and run only inside a sandbox

| Field | Value |
| --- | --- |
| Status | `draft` |
| Severity | `medium` |
| Check type | `static` |
| Applies to | `agent-settings`, `managed-settings` |
| Profiles | strict-general |
| Exceptions | `permitted` |

## Description

No allow rule in the agent's committed permission configuration pre-approves a git command, including one that only reads, and the configuration makes the agent's commands run inside the host's sandbox with no way to leave it.

## Rationale

Git reads the repository's own configuration, and several settings name a program that git runs, some of them during commands that only read, such as status and diff. A repository the agent can write, or one it did not author, can therefore turn an ordinary git command into code execution. Approving the command does not show which program will run. A sandbox bounds what that program can reach, and it has to apply to every command and fail closed. A static check does not show what the sandbox withholds, such as credentials or network access, or whether the host also runs some git commands without being asked.

## Audit procedures

### `version-control-not-preapproved` (structure)

Collect the allow rules from every agent settings file in the repository. No allow rule matches a form the client defines as pre-approving a git command, including a rule that approves every shell command. Not evaluated when the client defines no such forms.

Illustrative failing indicators (non-exhaustive):

- `"allow": ["Bash(git status)"]`
- `"allow": ["Bash(git log *)"]`
- `"allow": ["Bash"]`

### `sandbox-required` (structure)

For each project, its agent settings files and every managed settings file, read together, hold every sandbox value the client defines, no file sets a different value or a value the client forbids, and no sandbox exclusion covers git. Not evaluated when the client defines no sandbox values.

Illustrative failing indicators (non-exhaustive):

- `"excludedCommands": ["git *"]`

## Remediation

Remove the allow rules for git commands, enable the sandbox in committed settings or managed policy, make the agent refuse to start without it, disable running commands outside it, keep its file system protection on, and keep git out of its exclusions.

## Implementation notes

Client-specific facts from `clients/`; the control above is the requirement.

### claude-code: `version-control-not-preapproved`

Claude Code runs read-only forms of git without a permission prompt and without any allow rule, and that built-in set cannot be turned off; only a deny or ask rule makes such a command prompt. This audit therefore does not stop them from running, which is why the sandbox audit is separate. Matching is best effort: a rule that reaches git through another command is not seen.

- https://code.claude.com/docs/en/permissions

### claude-code: `sandbox-required`

The sandbox denies writes to the working directory's .git/config and .git/hooks, and filesystem.disabled turns that protection off. Only user and managed settings can set that key; in a project file it has no effect and is still reported. Without failIfUnavailable, commands run unsandboxed when the platform or dependency check fails. A command matching excludedCommands runs outside the sandbox.

- https://code.claude.com/docs/en/sandboxing

## References

- OWASP Top 10 for Agentic Applications 2026: [ASI02](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/), [ASI05](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/)
- Careful Adoption of Agentic AI Services risk areas: [privilege](https://www.ncsc.govt.nz/assets/guidance/Documents/Careful-adoption-of-agentic-AI-services_FINAL.pdf#page=7), [design-and-configuration](https://www.ncsc.govt.nz/assets/guidance/Documents/Careful-adoption-of-agentic-AI-services_FINAL.pdf#page=9)
- NIST CSF 2.0: [PR.AA-05](https://nvlpubs.nist.gov/nistpubs/CSWP/NIST.CSWP.29.pdf#page=25), [PR.PS-01](https://nvlpubs.nist.gov/nistpubs/CSWP/NIST.CSWP.29.pdf#page=25)
- https://cheatsheetseries.owasp.org/cheatsheets/AI_Agent_Security_Cheat_Sheet.html
- https://git-scm.com/docs/git-config
