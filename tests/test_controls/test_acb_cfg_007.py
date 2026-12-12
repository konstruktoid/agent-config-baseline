from __future__ import annotations

import json
from dataclasses import replace
from typing import TYPE_CHECKING

import pytest

from acb.controls.acb_cfg_007 import AUDITS
from acb.model import Outcome
from tests._harness import context_for
from tests.test_controls._bundled import BUNDLED
from tests.test_controls._shared import FIXTURES_ROOT, check_pass_and_fail

if TYPE_CHECKING:
    from pathlib import Path

    from acb.clients import ClientData
    from acb.model import Finding


def test_acb_cfg_007_fixtures() -> None:
    check_pass_and_fail("ACB-CFG-007", AUDITS, clients=BUNDLED)


def _findings(tmp_path: Path, audit: str, clients: ClientData = BUNDLED, **files: dict) -> list[Finding]:
    (tmp_path / ".claude").mkdir()
    for name, data in files.items():
        (tmp_path / ".claude" / f"{name}.json").write_text(json.dumps(data))
    return AUDITS[audit](context_for(tmp_path, clients))


def test_only_the_undenied_tool_is_reported() -> None:
    fixture = FIXTURES_ROOT / "ACB-CFG-007" / "network-tools-denied" / "fail"
    findings = AUDITS["network-tools-denied"](context_for(fixture, BUNDLED))
    assert [f.outcome for f in findings] == [Outcome.FAIL]
    assert "curl" in findings[0].message


def test_every_open_fetch_rule_is_reported() -> None:
    fixture = FIXTURES_ROOT / "ACB-CFG-007" / "no-open-fetch" / "fail"
    findings = AUDITS["no-open-fetch"](context_for(fixture, BUNDLED))
    assert len(findings) == 2
    assert {f.path for f in findings} == {".claude/settings.json", ".claude/settings.local.json"}


@pytest.mark.parametrize("deny", [["Bash"], ["Bash(*)"], ["Bash(curl:*)", "Bash(wget:*)"]])
def test_broader_deny_forms_pass(tmp_path: Path, deny: list[str]) -> None:
    assert _findings(tmp_path, "network-tools-denied", settings={"permissions": {"deny": deny}}) == []


def test_deny_rules_combine_across_files(tmp_path: Path) -> None:
    first = {"permissions": {"deny": ["Bash(curl *)"]}}
    second = {"permissions": {"deny": ["Bash(wget *)"]}}
    assert _findings(tmp_path, "network-tools-denied", **{"settings": first, "settings.local": second}) == []


@pytest.mark.parametrize("rules", [{"ask": ["Bash(curl *)", "Bash(wget *)"]}, {"allow": ["Bash(curl *)"]}])
def test_ask_and_allow_rules_do_not_count(tmp_path: Path, rules: dict) -> None:
    findings = _findings(tmp_path, "network-tools-denied", settings={"permissions": rules})
    assert len(findings) == 2


@pytest.mark.parametrize(
    "rule",
    ["WebFetch(domain:example.com)", "WebFetch(domain:*.example.com)", "WebFetch(domain:example.*)", "WebSearch"],
)
def test_named_domains_pass(tmp_path: Path, rule: str) -> None:
    assert _findings(tmp_path, "no-open-fetch", settings={"permissions": {"allow": [rule]}}) == []


@pytest.mark.parametrize(
    ("audit", "key"), [("network-tools-denied", "network_tool_rules"), ("no-open-fetch", "open_fetch_allow_patterns")]
)
def test_without_client_facts_the_audit_is_not_evaluated(tmp_path: Path, audit: str, key: str) -> None:
    profile = {k: v for k, v in BUNDLED.profile("claude-code").items() if k != key}
    clients = replace(BUNDLED, profiles=(("claude-code", profile),))
    findings = _findings(tmp_path, audit, clients, settings={"permissions": {"allow": ["WebFetch"]}})
    assert [f.outcome for f in findings] == [Outcome.NOT_EVALUATED]


def _write(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data))


def test_deny_rules_do_not_combine_across_projects(tmp_path: Path) -> None:
    _write(tmp_path / "project-a" / ".claude" / "settings.json", {"permissions": {"deny": ["Bash(curl *)"]}})
    _write(tmp_path / "project-b" / ".claude" / "settings.json", {"permissions": {"deny": ["Bash(wget *)"]}})
    findings = AUDITS["network-tools-denied"](context_for(tmp_path, BUNDLED))
    assert sorted((f.path, "curl" in f.message) for f in findings) == [
        ("project-a/.claude/settings.json", False),
        ("project-b/.claude/settings.json", True),
    ]


def test_managed_deny_rules_apply_to_every_project(tmp_path: Path) -> None:
    _write(tmp_path / "managed-settings.json", {"permissions": {"deny": ["Bash(wget *)"]}})
    _write(tmp_path / "project-a" / ".claude" / "settings.json", {"permissions": {"deny": ["Bash(curl *)"]}})
    _write(tmp_path / "project-b" / ".claude" / "settings.json", {"permissions": {"deny": ["Bash(curl:*)"]}})
    assert AUDITS["network-tools-denied"](context_for(tmp_path, BUNDLED)) == []
