# ACB-CFG-010: Commands that publish the agent's work wait for a person

| Field | Value |
| --- | --- |
| Status | `draft` |
| Severity | `medium` |
| Check type | `static` |
| Applies to | `agent-settings`, `managed-settings` |
| Profiles | strict-general |
| Exceptions | `permitted` |

## Description

The agent's committed permission configuration holds an ask or deny rule for each command the client names as publishing work from the local repository, such as pushing commits or opening a change request. The rule names the command, so the host asks a person or refuses.

## Rationale

Publishing is the step that turns a local mistake into one other people and pipelines act on, and a push can start automation that holds credentials the agent does not. Hosts no longer always ask before a command runs: some let a model decide which commands are safe, and treat a push to the working repository as routine. A configuration with no allow rule for the command, or with an unrelated ask or deny rule, does not change that decision. A rule that names the command is applied before it.

## Audit procedures

### `publish-commands-gated` (structure)

For each project, the ask and deny rules of its agent settings files and of every managed settings file, read together, include for each publishing command group the client defines one of the group's rules, in a list where the client applies it. Where a managed settings file limits permission rules to managed ones, only the rules in managed settings files count. Not evaluated when the client defines no such groups.

Illustrative failing indicators (non-exhaustive):

- `"allow": ["Bash(git push *)"]`
- `"ask": ["Bash"]`

## Remediation

Add an ask rule for each publishing command to the committed settings or to managed policy, or a deny rule where the agent should never publish. Rules match the command as written, so protect the default branch on the hosting platform as well.

## Implementation notes

Client-specific facts from `clients/`; the control above is the requirement.

### claude-code: `publish-commands-gated`

Interactive terminal and VS Code sessions start in auto mode, where a classifier decides which commands run. By default it lets Claude push to any branch of the working repository, the default branch included, and open a pull request there, without a prompt. Ask and deny rules are evaluated before the classifier, so `"ask": ["Bash(git push *)", "Bash(gh pr create *)"]` restores the prompt. A rule does not match another spelling, such as `git -C <dir> push`, `gh api` or a tool server that opens pull requests; a PreToolUse hook can inspect the full command. A project settings file cannot turn auto mode on, and the classifier ignores an `autoMode` block in one.

- https://code.claude.com/docs/en/permission-modes
- https://code.claude.com/docs/en/auto-mode-config
- https://code.claude.com/docs/en/permissions

## References

- OWASP Top 10 for Agentic Applications 2026: [ASI02](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/)
- Careful Adoption of Agentic AI Services risk areas: [design-and-configuration](https://www.ncsc.govt.nz/assets/guidance/Documents/Careful-adoption-of-agentic-AI-services_FINAL.pdf#page=9), [accountability](https://www.ncsc.govt.nz/assets/guidance/Documents/Careful-adoption-of-agentic-AI-services_FINAL.pdf#page=12)
- NIST CSF 2.0: [PR.AA-05](https://nvlpubs.nist.gov/nistpubs/CSWP/NIST.CSWP.29.pdf#page=25)
- https://www.ncsc.govt.nz/assets/guidance/Documents/Careful-adoption-of-agentic-AI-services_FINAL.pdf
