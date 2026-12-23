from __future__ import annotations

import json
from dataclasses import replace
from typing import TYPE_CHECKING

import pytest

from acb.controls.acb_cfg_010 import AUDITS
from acb.model import Outcome
from tests._harness import context_for
from tests.test_controls._bundled import BUNDLED
from tests.test_controls._shared import FIXTURES_ROOT, check_pass_and_fail

if TYPE_CHECKING:
    from pathlib import Path

    from acb.clients import ClientData
    from acb.model import Finding

AUDIT = "publish-commands-gated"
GATED = ["Bash(git push *)", "Bash(gh pr create *)"]


def _write(path: Path, permissions: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"permissions": permissions}))


def _findings(tmp_path: Path, permissions: dict, clients: ClientData = BUNDLED) -> list[Finding]:
    _write(tmp_path / ".claude" / "settings.json", permissions)
    return AUDITS[AUDIT](context_for(tmp_path, clients))


def test_acb_cfg_010_fixtures() -> None:
    check_pass_and_fail("ACB-CFG-010", AUDITS, clients=BUNDLED)


def test_every_ungated_command_is_reported() -> None:
    findings = AUDITS[AUDIT](context_for(FIXTURES_ROOT / "ACB-CFG-010" / AUDIT / "fail", BUNDLED))
    assert [f.outcome for f in findings] == [Outcome.FAIL, Outcome.FAIL]
    assert "git push" in findings[0].message
    assert "gh pr create" in findings[1].message


@pytest.mark.parametrize(
    "permissions",
    [
        {"ask": GATED},
        {"deny": GATED},
        {"ask": GATED[:1], "deny": GATED[1:]},
        {"ask": ["Bash(git:*)", "Bash(gh *)"]},
        {"deny": ["Bash"]},
        {"deny": ["Bash(*)"]},
        # The host evaluates ask rules before allow rules, so the allow rule does not undo the gate.
        {"ask": GATED, "allow": ["Bash(git push *)"]},
    ],
)
def test_a_rule_that_covers_the_command_passes(tmp_path: Path, permissions: dict) -> None:
    assert _findings(tmp_path, permissions) == []


@pytest.mark.parametrize(
    "permissions",
    [
        {"ask": ["Bash"]},
        {"ask": ["Bash(*)"]},
        {"ask": ["Bash(git push)", "Bash(gh pr create)"]},
        {"deny": ["Bash(rm *)"]},
        {"allow": GATED},
        {},
    ],
)
def test_a_rule_that_does_not_cover_the_command_fails(tmp_path: Path, permissions: dict) -> None:
    assert [f.outcome for f in _findings(tmp_path, permissions)] == [Outcome.FAIL, Outcome.FAIL]


def test_rules_do_not_combine_across_projects(tmp_path: Path) -> None:
    _write(tmp_path / "project-a" / ".claude" / "settings.json", {"ask": GATED[:1]})
    _write(tmp_path / "project-b" / ".claude" / "settings.json", {"ask": GATED[1:]})
    findings = AUDITS[AUDIT](context_for(tmp_path, BUNDLED))
    assert [f.path for f in findings] == ["project-a/.claude/settings.json", "project-b/.claude/settings.json"]


def test_managed_rules_apply_to_every_project(tmp_path: Path) -> None:
    _write(tmp_path / "managed-settings.json", {"ask": GATED})
    _write(tmp_path / "project-a" / ".claude" / "settings.json", {"deny": ["Bash(rm *)"]})
    assert AUDITS[AUDIT](context_for(tmp_path, BUNDLED)) == []


def test_without_client_facts_the_audit_is_not_evaluated(tmp_path: Path) -> None:
    profile = {k: v for k, v in BUNDLED.profile("claude-code").items() if k != "publish_command_rules"}
    clients = replace(BUNDLED, profiles=(("claude-code", profile),))
    assert [f.outcome for f in _findings(tmp_path, {"ask": GATED}, clients)] == [Outcome.NOT_EVALUATED]
