from __future__ import annotations

import json
from typing import TYPE_CHECKING

import pytest

from acb.controls.acb_cfg_006 import AUDITS
from acb.model import Outcome
from tests._harness import context_for
from tests.test_controls._bundled import BUNDLED
from tests.test_controls._shared import FIXTURES_ROOT, check_pass_and_fail

if TYPE_CHECKING:
    from pathlib import Path

    from acb.model import Finding

_SANDBOX = {"enabled": True, "failIfUnavailable": True, "allowUnsandboxedCommands": False}


def test_acb_cfg_006_fixtures() -> None:
    check_pass_and_fail("ACB-CFG-006", AUDITS, clients=BUNDLED)


def test_every_preapproving_rule_is_reported() -> None:
    fixture = FIXTURES_ROOT / "ACB-CFG-006" / "version-control-not-preapproved" / "fail"
    findings = AUDITS["version-control-not-preapproved"](context_for(fixture, BUNDLED))
    assert len(findings) == 3


def _findings(tmp_path: Path, audit: str, **files: dict) -> list[Finding]:
    (tmp_path / ".claude").mkdir()
    for name, data in files.items():
        (tmp_path / ".claude" / f"{name}.json").write_text(json.dumps(data))
    return AUDITS[audit](context_for(tmp_path, BUNDLED))


@pytest.mark.parametrize(
    "rule",
    [
        "Bash(*)",
        "Bash(git:*)",
        "Bash(git*)",
        "Bash(g*)",
        "Bash(gi* status)",
        "Bash(* status)",
        "Bash(/usr/bin/git diff *)",
        "Bash(/usr/bin/*)",
    ],
)
def test_git_approving_forms_fail(tmp_path: Path, rule: str) -> None:
    findings = _findings(tmp_path, "version-control-not-preapproved", settings={"permissions": {"allow": [rule]}})
    assert [f.outcome for f in findings] == [Outcome.FAIL]


@pytest.mark.parametrize(
    "rule",
    [
        "Bash(gitleaks detect)",
        "Bash(gitleaks *)",
        "Bash(go test *)",
        "Bash(g:*)",
        "Bash(./scripts/*)",
        "Bash(npm test)",
        "Bash(npm run git)",
        "Read",
        "mcp__git__log",
    ],
)
def test_other_rules_pass(tmp_path: Path, rule: str) -> None:
    findings = _findings(tmp_path, "version-control-not-preapproved", settings={"permissions": {"allow": [rule]}})
    assert findings == []


def test_disabled_filesystem_protection_fails(tmp_path: Path) -> None:
    local = {"sandbox": {"filesystem": {"disabled": True}}}
    findings = _findings(tmp_path, "sandbox-required", **{"settings": {"sandbox": _SANDBOX}, "settings.local": local})
    assert [f.message for f in findings] == ["`sandbox.filesystem.disabled` must not be true"]


def test_enabled_filesystem_protection_passes(tmp_path: Path) -> None:
    data = {"sandbox": {**_SANDBOX, "filesystem": {"disabled": False}}}
    assert _findings(tmp_path, "sandbox-required", settings=data) == []


def test_unrelated_exclusions_pass(tmp_path: Path) -> None:
    data = {"sandbox": {**_SANDBOX, "excludedCommands": ["docker compose *", "gitleaks *"]}}
    assert _findings(tmp_path, "sandbox-required", settings=data) == []


def test_sandbox_values_combine_across_files(tmp_path: Path) -> None:
    first = {"sandbox": {"enabled": True}}
    second = {"sandbox": {"failIfUnavailable": True, "allowUnsandboxedCommands": False}}
    assert _findings(tmp_path, "sandbox-required", **{"settings": first, "settings.local": second}) == []


def test_a_file_that_disables_the_sandbox_fails(tmp_path: Path) -> None:
    local = {"sandbox": {"enabled": False}}
    findings = _findings(tmp_path, "sandbox-required", **{"settings": {"sandbox": _SANDBOX}, "settings.local": local})
    assert [f.outcome for f in findings] == [Outcome.FAIL]


@pytest.mark.parametrize("entry", ["git", "git:*", "g*", "/usr/bin/git push *", "*"])
def test_git_exclusions_fail(tmp_path: Path, entry: str) -> None:
    data = {"sandbox": {**_SANDBOX, "excludedCommands": [entry]}}
    assert [f.outcome for f in _findings(tmp_path, "sandbox-required", settings=data)] == [Outcome.FAIL]


def _write_project(root: Path, name: str, data: dict) -> None:
    path = root / name / ".claude" / "settings.json"
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps(data))


def test_sandbox_values_do_not_combine_across_projects(tmp_path: Path) -> None:
    sandbox = {"enabled": True, "failIfUnavailable": True, "allowUnsandboxedCommands": False}
    _write_project(tmp_path, "project-a", {"sandbox": sandbox})
    _write_project(tmp_path, "project-b", {})
    findings = AUDITS["sandbox-required"](context_for(tmp_path, BUNDLED))
    assert findings
    assert {f.path for f in findings} == {"project-b/.claude/settings.json"}


def test_managed_sandbox_values_apply_to_every_project(tmp_path: Path) -> None:
    sandbox = {"enabled": True, "failIfUnavailable": True, "allowUnsandboxedCommands": False}
    (tmp_path / "managed-settings.json").write_text(json.dumps({"sandbox": sandbox}))
    _write_project(tmp_path, "project-a", {})
    _write_project(tmp_path, "project-b", {})
    assert AUDITS["sandbox-required"](context_for(tmp_path, BUNDLED)) == []
