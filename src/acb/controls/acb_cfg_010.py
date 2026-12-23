"""ACB-CFG-010: Commands that publish the agent's work wait for a person."""

from __future__ import annotations

from typing import TYPE_CHECKING

from acb.extensions import rule_files_by_project, rule_list, settings_by_client
from acb.model import Finding, Outcome

if TYPE_CHECKING:
    from acb.controls import CheckContext
    from acb.extensions import SettingsFile

CONTROL_ID = "ACB-CFG-010"
_AUDIT = "publish-commands-gated"


def _anchor(ctx: CheckContext, files: list[SettingsFile]) -> str:
    return ctx.relative(min(files, key=lambda s: s.scope != "project").path)


def _ungated_groups(files: list[SettingsFile], profile: dict) -> list[dict]:
    """Return the publishing command groups that no ask or deny rule covers."""
    ask, deny = (
        {rule.strip() for settings in files for rule in rule_list(settings, profile, key)}
        for key in ("ask_rules_key", "deny_rules_key")
    )
    return [
        group
        for group in profile["publish_command_rules"]
        if not (ask | deny) & set(group["any_of"]) and not deny & set(group.get("deny_any_of", []))
    ]


def _check_publish_commands_gated(ctx: CheckContext) -> list[Finding]:
    findings: list[Finding] = []
    for client, files in settings_by_client(ctx.inventory.agent_settings).items():
        profile = ctx.clients.profile(client)
        if not profile.get("publish_command_rules"):
            message = f"client {client} defines no publishing commands"
            findings.append(Finding(CONTROL_ID, _AUDIT, Outcome.NOT_EVALUATED, message, _anchor(ctx, files)))
            continue
        # Rules combine within one project and with managed settings, never across projects.
        for project in rule_files_by_project(files, profile):
            findings.extend(
                Finding(
                    CONTROL_ID,
                    _AUDIT,
                    Outcome.FAIL,
                    f"no ask or deny rule covers {group['target']}; add one of: {', '.join(group['any_of'])}",
                    _anchor(ctx, project),
                )
                for group in _ungated_groups(project, profile)
            )
    return findings


AUDITS = {_AUDIT: _check_publish_commands_gated}
