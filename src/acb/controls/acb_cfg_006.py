"""ACB-CFG-006: Git commands are not pre-approved and run only inside a sandbox."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

from acb.extensions import combined_requirement_failures, get_key, rule_list, settings_by_client, settings_by_project
from acb.model import Finding, Outcome

if TYPE_CHECKING:
    from acb.controls import CheckContext
    from acb.extensions import SettingsFile

CONTROL_ID = "ACB-CFG-006"
_ALLOW_AUDIT = "version-control-not-preapproved"
_SANDBOX_AUDIT = "sandbox-required"


def _anchor(ctx: CheckContext, files: list[SettingsFile]) -> str:
    return ctx.relative(min(files, key=lambda s: s.scope != "project").path)


def _not_evaluated(ctx: CheckContext, audit: str, client: str, files: list[SettingsFile]) -> Finding:
    message = f"client {client} defines no version control command facts"
    return Finding(CONTROL_ID, audit, Outcome.NOT_EVALUATED, message, _anchor(ctx, files))


def _covers_git(command: str, facts: dict) -> bool:
    """Whether a command pattern matches some git invocation."""
    alias = facts.get("trailing_wildcard_alias")
    wildcard = facts["wildcard"]
    command = command.strip()
    if alias and command.endswith(alias):
        command = f"{command.removesuffix(alias)} {wildcard}"
    literal, found, _ = command.partition(wildcard)
    program = literal.split(" ", 1)[0]
    directory = program[: program.rfind("/") + 1]
    # A path counts when it names git or points into a program directory.
    if directory and (directory.endswith("bin/") or program[len(directory) :] == "git"):
        literal = literal[len(directory) :]
    if literal == "git" or literal.startswith("git "):
        return True
    return bool(found) and "git ".startswith(literal)


def _check_not_preapproved(ctx: CheckContext) -> list[Finding]:
    findings: list[Finding] = []
    for client, files in settings_by_client(ctx.inventory.agent_settings).items():
        profile = ctx.clients.profile(client)
        facts = profile.get("version_control_commands")
        if not facts or "allow_rules_key" not in profile.get("agent_settings", {}):
            findings.append(_not_evaluated(ctx, _ALLOW_AUDIT, client, files))
            continue
        shell_rule = re.compile(facts["allow_rule_pattern"])
        for settings in files:
            findings.extend(
                Finding(
                    CONTROL_ID,
                    _ALLOW_AUDIT,
                    Outcome.FAIL,
                    f"allow rule {rule.strip()!r} pre-approves git commands",
                    ctx.relative(settings.path),
                )
                for rule in rule_list(settings, profile, "allow_rules_key")
                if (match := shell_rule.match(rule.strip()))
                and (match["command"] is None or _covers_git(match["command"], facts))
            )
    return findings


def _excluded_commands(settings: SettingsFile, facts: dict) -> list[str]:
    key = facts.get("sandbox_exclusions_key")
    if not key:
        return []
    value = get_key(settings.data, key)
    entries = value if isinstance(value, list) else []
    return [e for e in entries if isinstance(e, str) and _covers_git(e, facts)]


def _check_sandbox_required(ctx: CheckContext) -> list[Finding]:
    findings: list[Finding] = []
    for client, files in settings_by_client(ctx.inventory.agent_settings).items():
        profile = ctx.clients.profile(client)
        facts = profile.get("version_control_commands")
        if not facts:
            findings.append(_not_evaluated(ctx, _SANDBOX_AUDIT, client, files))
            continue
        # Settings combine within one project and with managed settings, never across projects.
        for project in settings_by_project(files, profile):
            findings.extend(
                Finding(CONTROL_ID, _SANDBOX_AUDIT, Outcome.FAIL, failure, _anchor(ctx, project))
                for failure in combined_requirement_failures(project, facts["sandbox_requirements"])
            )
        for settings in files:
            findings.extend(
                Finding(
                    CONTROL_ID,
                    _SANDBOX_AUDIT,
                    Outcome.FAIL,
                    f"excluded command {entry!r} runs git outside the sandbox",
                    ctx.relative(settings.path),
                )
                for entry in _excluded_commands(settings, facts)
            )
    return findings


AUDITS = {
    _ALLOW_AUDIT: _check_not_preapproved,
    _SANDBOX_AUDIT: _check_sandbox_required,
}
