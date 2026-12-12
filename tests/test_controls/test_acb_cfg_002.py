from __future__ import annotations

import json
from typing import TYPE_CHECKING

from acb.controls.acb_cfg_002 import AUDITS
from acb.model import Outcome
from tests._harness import context_for
from tests.test_controls._bundled import BUNDLED
from tests.test_controls._shared import FIXTURES_ROOT, check_pass_and_fail


def test_acb_cfg_002_fixtures() -> None:
    check_pass_and_fail("ACB-CFG-002", AUDITS, skip=frozenset({"managed-sideload-disabled"}), clients=BUNDLED)


def test_managed_sideload_disabled() -> None:
    fixtures = FIXTURES_ROOT / "ACB-CFG-002" / "managed-sideload-disabled"
    check = AUDITS["managed-sideload-disabled"]
    assert check(context_for(fixtures / "pass", BUNDLED)) == []
    assert [f.outcome for f in check(context_for(fixtures / "fail", BUNDLED))] == [Outcome.FAIL]


def test_managed_sideload_not_applicable_without_managed_settings() -> None:
    fixture = FIXTURES_ROOT / "ACB-CFG-002" / "install-commands-denied" / "pass"
    findings = AUDITS["managed-sideload-disabled"](context_for(fixture, BUNDLED))
    assert [f.outcome for f in findings] == [Outcome.NOT_APPLICABLE]


if TYPE_CHECKING:
    from pathlib import Path


def test_deny_rules_do_not_combine_across_projects(tmp_path: Path) -> None:
    deny = [g["any_of"][-1] for g in BUNDLED.profile("claude-code")["extension_install_rules"]]
    for name, data in (("project-a", {"permissions": {"deny": deny}}), ("project-b", {})):
        path = tmp_path / name / ".claude" / "settings.json"
        path.parent.mkdir(parents=True)
        path.write_text(json.dumps(data))
    findings = AUDITS["install-commands-denied"](context_for(tmp_path, BUNDLED))
    assert findings
    assert {f.path for f in findings} == {"project-b/.claude/settings.json"}
