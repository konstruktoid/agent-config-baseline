"""ACB-CFG-006: Git commands are not pre-approved and run only inside a sandbox."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

from acb.extensions import combined_requirement_failures, get_key, rule_list, settings_by_client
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


def _check_not_preapproved(ctx: CheckContext) -> list[Finding]:
    findings: list[Finding] = []
    for client, files in settings_by_client(ctx.inventory.agent_settings).items():
        profile = ctx.clients.profile(client)
        patterns = [re.compile(p) for p in profile.get("version_control_commands", {}).get("allow_patterns", [])]
        if not patterns or "allow_rules_key" not in profile.get("agent_settings", {}):
            findings.append(_not_evaluated(ctx, _ALLOW_AUDIT, client, files))
            continue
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
                if any(p.search(rule.strip()) for p in patterns)
            )
    return findings


def _excluded_commands(settings: SettingsFile, facts: dict) -> list[str]:
    key = facts.get("sandbox_exclusions_key")
    pattern = facts.get("sandbox_exclusion_pattern")
    if not key or not pattern:
        return []
    value = get_key(settings.data, key)
    entries = value if isinstance(value, list) else []
    return [e for e in entries if isinstance(e, str) and re.search(pattern, e)]


def _check_sandbox_required(ctx: CheckContext) -> list[Finding]:
    findings: list[Finding] = []
    for client, files in settings_by_client(ctx.inventory.agent_settings).items():
        facts = ctx.clients.profile(client).get("version_control_commands")
        if not facts:
            findings.append(_not_evaluated(ctx, _SANDBOX_AUDIT, client, files))
            continue
        findings.extend(
            Finding(CONTROL_ID, _SANDBOX_AUDIT, Outcome.FAIL, failure, _anchor(ctx, files))
            for failure in combined_requirement_failures(files, facts["sandbox_requirements"])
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
