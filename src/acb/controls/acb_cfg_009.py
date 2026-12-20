"""ACB-CFG-009: The repository does not approve its own tool servers."""

from __future__ import annotations

from typing import TYPE_CHECKING

from acb.extensions import get_key, requirement_failures, settings_by_client
from acb.model import Finding, Outcome

if TYPE_CHECKING:
    from acb.controls import CheckContext
    from acb.extensions import SettingsFile

CONTROL_ID = "ACB-CFG-009"
_AUDIT = "servers-not-self-approved"


def _is_shared(settings: SettingsFile, shared_files: list[str]) -> bool:
    """Report whether the settings file is one the client shares through the repository."""
    return any(settings.path.parts[-len(parts) :] == parts for parts in (tuple(f.split("/")) for f in shared_files))


def _approvals(settings: SettingsFile, facts: dict) -> list[str]:
    """Describe every approval of declared servers the settings file holds."""
    failures = requirement_failures(settings, facts["approve_all_requirements"])
    key = facts.get("approved_names_key")
    value = get_key(settings.data, key) if key else None
    names = [name for name in value if isinstance(name, str)] if isinstance(value, list) else []
    if key and names:
        failures.append(f"`{'.'.join(key)}` approves declared tool servers by name: {', '.join(names)}")
    return failures


def _check_servers_not_self_approved(ctx: CheckContext) -> list[Finding]:
    findings: list[Finding] = []
    for client, files in settings_by_client(ctx.inventory.agent_settings).items():
        project_files = [s for s in files if s.scope == "project"]
        if not project_files:
            continue
        facts = ctx.clients.profile(client).get("tool_server_approvals")
        if not facts:
            message = f"client {client} defines no tool server approval keys"
            anchor = ctx.relative(project_files[0].path)
            findings.append(Finding(CONTROL_ID, _AUDIT, Outcome.NOT_EVALUATED, message, anchor))
            continue
        findings.extend(
            Finding(CONTROL_ID, _AUDIT, Outcome.FAIL, failure, ctx.relative(settings.path))
            for settings in project_files
            if _is_shared(settings, facts["shared_files"])
            for failure in _approvals(settings, facts)
        )
    return findings


AUDITS = {
    _AUDIT: _check_servers_not_self_approved,
}
