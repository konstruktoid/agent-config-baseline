"""Rules a managed settings file switches off must not satisfy a control that looks for a rule."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

import pytest

from acb.controls import REGISTRY
from acb.model import Finding, Outcome
from tests._harness import context_for
from tests.test_controls._bundled import BUNDLED

if TYPE_CHECKING:
    from pathlib import Path

LOCK = "allowManagedPermissionRulesOnly"
PROFILE = BUNDLED.profile("claude-code")
CASES = [
    ("ACB-CFG-001", "self-protection-rules", "self_protection_rules"),
    ("ACB-CFG-002", "install-commands-denied", "extension_install_rules"),
    ("ACB-CFG-007", "network-tools-denied", "network_tool_rules"),
    ("ACB-CFG-008", "credential-reads-denied", "credential_read_rules"),
    ("ACB-CFG-010", "publish-commands-gated", "publish_command_rules"),
]
pytestmark = pytest.mark.parametrize(("control", "audit", "groups_key"), CASES)


def _rules(groups_key: str) -> dict:
    return {"permissions": {"deny": [group["any_of"][0] for group in PROFILE[groups_key]]}}


def _findings(root: Path, control: str, audit: str, *, managed: dict | None, project: dict) -> list[Finding]:
    if managed is not None:
        (root / "managed-settings.json").write_text(json.dumps(managed))
    for name in ("project-a", "project-b"):
        path = root / name / ".claude" / "settings.json"
        path.parent.mkdir(parents=True)
        path.write_text(json.dumps(project))
    return REGISTRY[control][audit](context_for(root, BUNDLED))


def test_project_rules_do_not_count_under_the_lock(tmp_path: Path, control: str, audit: str, groups_key: str) -> None:
    findings = _findings(tmp_path, control, audit, managed={LOCK: True}, project=_rules(groups_key))
    # Reported once, against the only file where adding a rule helps, not once per project.
    assert len(findings) == len(PROFILE[groups_key])
    assert {(f.outcome, f.path) for f in findings} == {(Outcome.FAIL, "managed-settings.json")}


def test_managed_rules_count_under_the_lock(tmp_path: Path, control: str, audit: str, groups_key: str) -> None:
    managed = {LOCK: True, **_rules(groups_key)}
    assert _findings(tmp_path, control, audit, managed=managed, project={}) == []


@pytest.mark.parametrize("managed", [None, {}, {LOCK: False}, {LOCK: "true"}])
def test_project_rules_count_without_the_lock(
    tmp_path: Path, control: str, audit: str, groups_key: str, managed: dict | None
) -> None:
    assert _findings(tmp_path, control, audit, managed=managed, project=_rules(groups_key)) == []


def test_the_lock_has_no_effect_in_a_project_file(tmp_path: Path, control: str, audit: str, groups_key: str) -> None:
    project = {LOCK: True, **_rules(groups_key)}
    assert _findings(tmp_path, control, audit, managed={}, project=project) == []
