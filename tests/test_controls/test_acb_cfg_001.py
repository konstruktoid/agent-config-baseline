from __future__ import annotations

import json
from typing import TYPE_CHECKING

from acb.controls.acb_cfg_001 import AUDITS
from acb.model import Outcome
from tests._harness import context_for
from tests.test_controls._bundled import BUNDLED
from tests.test_controls._shared import FIXTURES_ROOT, check_pass_and_fail

if TYPE_CHECKING:
    from pathlib import Path


def test_acb_cfg_001_fixtures() -> None:
    check_pass_and_fail("ACB-CFG-001", AUDITS, clients=BUNDLED)


def test_every_unprotected_target_is_reported() -> None:
    fixture = FIXTURES_ROOT / "ACB-CFG-001" / "self-protection-rules" / "fail"
    findings = AUDITS["self-protection-rules"](context_for(fixture, BUNDLED))
    assert len(findings) == len(BUNDLED.profile("claude-code")["self_protection_rules"])
    assert all(f.outcome == Outcome.FAIL and f.path == ".claude/settings.json" for f in findings)


def test_bare_tool_deny_covers_every_target(tmp_path: Path) -> None:
    (tmp_path / ".claude").mkdir()
    (tmp_path / ".claude" / "settings.json").write_text(json.dumps({"permissions": {"deny": ["Edit"]}}))
    assert AUDITS["self-protection-rules"](context_for(tmp_path, BUNDLED)) == []


def test_write_rules_and_allow_rules_do_not_count(tmp_path: Path) -> None:
    (tmp_path / ".claude").mkdir()
    rules = {"deny": ["Write(.claude/**)"], "ask": ["Edit(.claude/**)"]}
    (tmp_path / ".claude" / "settings.json").write_text(json.dumps({"permissions": rules}))
    findings = AUDITS["self-protection-rules"](context_for(tmp_path, BUNDLED))
    assert len(findings) == len(BUNDLED.profile("claude-code")["self_protection_rules"])


def test_unparseable_settings_file_is_unscanned(tmp_path: Path) -> None:
    (tmp_path / ".claude").mkdir()
    (tmp_path / ".claude" / "settings.json").write_text('{"permissions": {"deny": [],}}')
    ctx = context_for(tmp_path, BUNDLED)
    assert ctx.inventory.unscanned
    assert not ctx.inventory.agent_settings


def _write_project(root: Path, name: str, data: dict) -> None:
    path = root / name / ".claude" / "settings.json"
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps(data))


def test_deny_rules_do_not_combine_across_projects(tmp_path: Path) -> None:
    groups = BUNDLED.profile("claude-code")["self_protection_rules"]
    first = [g["any_of"][-1] for g in groups[:1]]
    rest = [g["any_of"][-1] for g in groups[1:]]
    _write_project(tmp_path, "project-a", {"permissions": {"deny": first}})
    _write_project(tmp_path, "project-b", {"permissions": {"deny": rest}})
    findings = AUDITS["self-protection-rules"](context_for(tmp_path, BUNDLED))
    assert {f.path for f in findings} == {"project-a/.claude/settings.json", "project-b/.claude/settings.json"}
    assert len(findings) == len(groups)


def test_managed_deny_rules_apply_to_every_project(tmp_path: Path) -> None:
    deny = [g["any_of"][-1] for g in BUNDLED.profile("claude-code")["self_protection_rules"]]
    (tmp_path / "managed-settings.json").write_text(json.dumps({"permissions": {"deny": deny}}))
    _write_project(tmp_path, "project-a", {})
    _write_project(tmp_path, "project-b", {})
    assert AUDITS["self-protection-rules"](context_for(tmp_path, BUNDLED)) == []
