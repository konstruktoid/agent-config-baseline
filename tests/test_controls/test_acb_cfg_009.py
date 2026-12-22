from __future__ import annotations

import json
from dataclasses import replace
from typing import TYPE_CHECKING

import pytest

from acb.controls.acb_cfg_009 import AUDITS
from acb.model import Outcome
from tests._harness import context_for
from tests.test_controls._bundled import BUNDLED
from tests.test_controls._shared import FIXTURES_ROOT, check_pass_and_fail

if TYPE_CHECKING:
    from pathlib import Path

    from acb.clients import ClientData
    from acb.model import Finding

_AUDIT = "servers-not-self-approved"


def test_acb_cfg_009_fixtures() -> None:
    check_pass_and_fail("ACB-CFG-009", AUDITS, clients=BUNDLED)


def test_both_approval_forms_are_reported() -> None:
    findings = AUDITS[_AUDIT](context_for(FIXTURES_ROOT / "ACB-CFG-009" / _AUDIT / "fail", BUNDLED))
    assert [(f.outcome, f.path) for f in findings] == [(Outcome.FAIL, ".claude/settings.json")] * 2
    assert "enableAllProjectMcpServers" in findings[0].message
    assert "reports" in findings[1].message


def _findings(root: Path, rel: str, data: dict, clients: ClientData = BUNDLED) -> list[Finding]:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data))
    return AUDITS[_AUDIT](context_for(root, clients))


def test_nested_project_is_checked(tmp_path: Path) -> None:
    rel = "packages/app/.claude/settings.json"
    findings = _findings(tmp_path, rel, {"enableAllProjectMcpServers": True})
    assert [(f.outcome, f.path) for f in findings] == [(Outcome.FAIL, rel)]


@pytest.mark.parametrize("rel", [".claude/settings.local.json", "managed-settings.json"])
def test_personal_and_managed_approvals_pass(tmp_path: Path, rel: str) -> None:
    assert _findings(tmp_path, rel, {"enableAllProjectMcpServers": True, "enabledMcpjsonServers": ["reports"]}) == []


@pytest.mark.parametrize("data", [{}, {"enableAllProjectMcpServers": "true"}, {"enabledMcpjsonServers": "reports"}])
def test_absent_and_mistyped_values_pass(tmp_path: Path, data: dict) -> None:
    assert _findings(tmp_path, ".claude/settings.json", data) == []


def test_client_without_approval_keys_is_not_evaluated(tmp_path: Path) -> None:
    profiles = tuple(
        (name, {k: v for k, v in data.items() if k != "tool_server_approvals"}) for name, data in BUNDLED.profiles
    )
    findings = _findings(tmp_path, ".claude/settings.json", {}, replace(BUNDLED, profiles=profiles))
    assert [f.outcome for f in findings] == [Outcome.NOT_EVALUATED]
