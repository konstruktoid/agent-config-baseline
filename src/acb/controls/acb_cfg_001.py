"""ACB-CFG-001: The agent cannot modify its own configuration, extensions or instructions."""

from __future__ import annotations

from typing import TYPE_CHECKING

from acb.extensions import missing_rule_groups, rule_files_by_project, settings_by_client
from acb.model import Finding, Outcome

if TYPE_CHECKING:
    from acb.controls import CheckContext
    from acb.extensions import SettingsFile

CONTROL_ID = "ACB-CFG-001"
_AUDIT = "self-protection-rules"


def _anchor(ctx: CheckContext, files: list[SettingsFile]) -> str:
    return ctx.relative(min(files, key=lambda s: s.scope != "project").path)


def _check_self_protection_rules(ctx: CheckContext) -> list[Finding]:
    findings: list[Finding] = []
    for client, files in settings_by_client(ctx.inventory.agent_settings).items():
        profile = ctx.clients.profile(client)
        if not profile.get("self_protection_rules"):
            findings.append(
                Finding(
                    CONTROL_ID,
                    _AUDIT,
                    Outcome.NOT_EVALUATED,
                    f"client {client} defines no self-protection rules",
                    _anchor(ctx, files),
                )
            )
            continue
        # Deny lists combine within one project and with managed settings, never across projects.
        for project in rule_files_by_project(files, profile):
            findings.extend(
                Finding(
                    CONTROL_ID,
                    _AUDIT,
                    Outcome.FAIL,
                    f"no deny rule protects the {group['target']}; add one of: {', '.join(group['any_of'])}",
                    _anchor(ctx, project),
                )
                for group in missing_rule_groups(project, profile, "self_protection_rules") or []
            )
    return findings


AUDITS = {
    _AUDIT: _check_self_protection_rules,
}
