"""ACB-CFG-008: The agent cannot read credential and identity files."""

from __future__ import annotations

from typing import TYPE_CHECKING

from acb.extensions import get_key, missing_rule_groups, requirement_failures, rule_files_by_project, settings_by_client
from acb.model import Finding, Outcome

if TYPE_CHECKING:
    from acb.controls import CheckContext
    from acb.extensions import SettingsFile

CONTROL_ID = "ACB-CFG-008"
_READS_AUDIT = "credential-reads-denied"
_HIDING_AUDIT = "credential-hiding-kept"


def _anchor(ctx: CheckContext, files: list[SettingsFile]) -> str:
    return ctx.relative(min(files, key=lambda s: s.scope != "project").path)


def _check_credential_reads_denied(ctx: CheckContext) -> list[Finding]:
    findings: list[Finding] = []
    for client, files in settings_by_client(ctx.inventory.agent_settings).items():
        profile = ctx.clients.profile(client)
        if not profile.get("credential_read_rules"):
            message = f"client {client} defines no credential read rules"
            findings.append(Finding(CONTROL_ID, _READS_AUDIT, Outcome.NOT_EVALUATED, message, _anchor(ctx, files)))
            continue
        # Deny lists combine within one project and with managed settings, never across projects.
        for project in rule_files_by_project(files, profile):
            findings.extend(
                Finding(
                    CONTROL_ID,
                    _READS_AUDIT,
                    Outcome.FAIL,
                    f"no deny rule stops reads of {group['target']}; add one of: {', '.join(group['any_of'])}",
                    _anchor(ctx, project),
                )
                for group in missing_rule_groups(project, profile, "credential_read_rules") or []
            )
    return findings


def _normalize(path: str) -> str:
    path = path.strip()
    for suffix in ("/**", "/*", "/"):
        if path.endswith(suffix) and len(path) > len(suffix):
            path = path.removesuffix(suffix)
            break
    return path


def _reopened(entry: str, locations: list[str]) -> str | None:
    """Return the hidden location an allow-read entry names or reaches into, if any."""
    normalized = _normalize(entry)
    for location in locations:
        if normalized == location or normalized.startswith(f"{location}/"):
            return location
    return None


def _check_credential_hiding_kept(ctx: CheckContext) -> list[Finding]:
    findings: list[Finding] = []
    for client, files in settings_by_client(ctx.inventory.agent_settings).items():
        facts = ctx.clients.profile(client).get("credential_hiding")
        if not facts:
            message = f"client {client} defines no credential hiding facts"
            findings.append(Finding(CONTROL_ID, _HIDING_AUDIT, Outcome.NOT_EVALUATED, message, _anchor(ctx, files)))
            continue
        locations = [_normalize(loc) for loc in facts["hidden_locations"]]
        key = facts.get("allow_read_key")
        for settings in files:
            rel = ctx.relative(settings.path)
            findings.extend(
                Finding(CONTROL_ID, _HIDING_AUDIT, Outcome.FAIL, failure, rel)
                for failure in requirement_failures(settings, facts["requirements"])
            )
            value = get_key(settings.data, key) if key else None
            entries = value if isinstance(value, list) else []
            findings.extend(
                Finding(
                    CONTROL_ID,
                    _HIDING_AUDIT,
                    Outcome.FAIL,
                    f"read-allow entry {entry!r} re-opens the hidden credential location {location}",
                    rel,
                )
                for entry in entries
                if isinstance(entry, str) and (location := _reopened(entry, locations))
            )
    return findings


AUDITS = {
    _READS_AUDIT: _check_credential_reads_denied,
    _HIDING_AUDIT: _check_credential_hiding_kept,
}
