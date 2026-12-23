"""ACB-CFG-007: Shell network tools are denied and no rule opens fetches to every host."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

from acb.extensions import missing_rule_groups, rule_files_by_project, rule_list, settings_by_client
from acb.model import Finding, Outcome

if TYPE_CHECKING:
    from acb.controls import CheckContext
    from acb.extensions import SettingsFile

CONTROL_ID = "ACB-CFG-007"
_DENIED_AUDIT = "network-tools-denied"
_OPEN_FETCH_AUDIT = "no-open-fetch"


def _anchor(ctx: CheckContext, files: list[SettingsFile]) -> str:
    return ctx.relative(min(files, key=lambda s: s.scope != "project").path)


def _check_network_tools_denied(ctx: CheckContext) -> list[Finding]:
    findings: list[Finding] = []
    for client, files in settings_by_client(ctx.inventory.agent_settings).items():
        profile = ctx.clients.profile(client)
        if not profile.get("network_tool_rules"):
            message = f"client {client} defines no network tool rules"
            findings.append(Finding(CONTROL_ID, _DENIED_AUDIT, Outcome.NOT_EVALUATED, message, _anchor(ctx, files)))
            continue
        # Deny lists combine within one project and with managed settings, never across projects.
        for project in rule_files_by_project(files, profile):
            findings.extend(
                Finding(
                    CONTROL_ID,
                    _DENIED_AUDIT,
                    Outcome.FAIL,
                    f"no deny rule covers {group['target']}; add one of: {', '.join(group['any_of'])}",
                    _anchor(ctx, project),
                )
                for group in missing_rule_groups(project, profile, "network_tool_rules") or []
            )
    return findings


def _check_no_open_fetch(ctx: CheckContext) -> list[Finding]:
    findings: list[Finding] = []
    for client, files in settings_by_client(ctx.inventory.agent_settings).items():
        profile = ctx.clients.profile(client)
        patterns = [re.compile(p) for p in profile.get("open_fetch_allow_patterns", {}).get("patterns", [])]
        if not patterns or "allow_rules_key" not in profile.get("agent_settings", {}):
            message = f"client {client} defines no allow rule forms that open fetches to every host"
            findings.append(Finding(CONTROL_ID, _OPEN_FETCH_AUDIT, Outcome.NOT_EVALUATED, message, _anchor(ctx, files)))
            continue
        for settings in files:
            findings.extend(
                Finding(
                    CONTROL_ID,
                    _OPEN_FETCH_AUDIT,
                    Outcome.FAIL,
                    f"allow rule {rule.strip()!r} approves fetches to every host; name each domain",
                    ctx.relative(settings.path),
                )
                for rule in rule_list(settings, profile, "allow_rules_key")
                if any(p.search(rule.strip()) for p in patterns)
            )
    return findings


AUDITS = {
    _DENIED_AUDIT: _check_network_tools_denied,
    _OPEN_FETCH_AUDIT: _check_no_open_fetch,
}
