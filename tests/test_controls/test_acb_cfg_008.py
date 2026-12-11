from __future__ import annotations

import json
from dataclasses import replace
from typing import TYPE_CHECKING

import pytest

from acb.controls.acb_cfg_008 import AUDITS
from acb.model import Outcome
from tests._harness import context_for
from tests.test_controls._bundled import BUNDLED
from tests.test_controls._shared import FIXTURES_ROOT, check_pass_and_fail

if TYPE_CHECKING:
    from pathlib import Path

    from acb.clients import ClientData
    from acb.model import Finding


def test_acb_cfg_008_fixtures() -> None:
    check_pass_and_fail("ACB-CFG-008", AUDITS, clients=BUNDLED)


def _findings(tmp_path: Path, audit: str, clients: ClientData = BUNDLED, **files: dict) -> list[Finding]:
    (tmp_path / ".claude").mkdir()
    for name, data in files.items():
        (tmp_path / ".claude" / f"{name}.json").write_text(json.dumps(data))
    return AUDITS[audit](context_for(tmp_path, clients))


def test_every_unprotected_location_is_reported() -> None:
    fixture = FIXTURES_ROOT / "ACB-CFG-008" / "credential-reads-denied" / "fail"
    findings = AUDITS["credential-reads-denied"](context_for(fixture, BUNDLED))
    assert len(findings) == len(BUNDLED.profile("claude-code")["credential_read_rules"])
    assert all(f.outcome == Outcome.FAIL for f in findings)


def test_both_hiding_failures_are_reported() -> None:
    fixture = FIXTURES_ROOT / "ACB-CFG-008" / "credential-hiding-kept" / "fail"
    messages = [f.message for f in AUDITS["credential-hiding-kept"](context_for(fixture, BUNDLED))]
    assert len(messages) == 2
    assert any("preset" in m for m in messages)
    assert any("~/.ssh" in m for m in messages)


@pytest.mark.parametrize("deny", [["Read"], ["Read(~/**)"]])
def test_broad_read_denies_cover_every_location(tmp_path: Path, deny: list[str]) -> None:
    assert _findings(tmp_path, "credential-reads-denied", settings={"permissions": {"deny": deny}}) == []


def test_ask_rules_and_edit_denies_do_not_count(tmp_path: Path) -> None:
    rules = {"ask": ["Read(~/.ssh/**)"], "deny": ["Edit(~/.ssh/**)"]}
    findings = _findings(tmp_path, "credential-reads-denied", settings={"permissions": rules})
    assert len(findings) == len(BUNDLED.profile("claude-code")["credential_read_rules"])


@pytest.mark.parametrize(
    "entry",
    ["~/.ssh", "~/.ssh/", "~/.ssh/**", "~/.ssh/id_ed25519", "~/.aws/credentials", "~/.config/gcloud", "~/.vault-token"],
)
def test_reopening_entries_fail(tmp_path: Path, entry: str) -> None:
    data = {"sandbox": {"filesystem": {"allowRead": [entry]}}}
    findings = _findings(tmp_path, "credential-hiding-kept", settings=data)
    assert [f.outcome for f in findings] == [Outcome.FAIL]


@pytest.mark.parametrize("entry", [".", "~/projects", "~/.sshx", "~/.config", "~/.aws-notes/readme.md"])
def test_other_entries_pass(tmp_path: Path, entry: str) -> None:
    data = {"sandbox": {"filesystem": {"allowRead": [entry]}}}
    assert _findings(tmp_path, "credential-hiding-kept", settings=data) == []


def test_another_preset_passes(tmp_path: Path) -> None:
    data = {"sandbox": {"credentials": {"preset": "default"}}}
    assert _findings(tmp_path, "credential-hiding-kept", settings=data) == []


@pytest.mark.parametrize(
    ("audit", "key"),
    [("credential-reads-denied", "credential_read_rules"), ("credential-hiding-kept", "credential_hiding")],
)
def test_without_client_facts_the_audit_is_not_evaluated(tmp_path: Path, audit: str, key: str) -> None:
    profile = {k: v for k, v in BUNDLED.profile("claude-code").items() if k != key}
    clients = replace(BUNDLED, profiles=(("claude-code", profile),))
    findings = _findings(tmp_path, audit, clients, settings={"permissions": {"deny": []}})
    assert [f.outcome for f in findings] == [Outcome.NOT_EVALUATED]


def test_deny_rules_do_not_combine_across_projects(tmp_path: Path) -> None:
    for name in ("project-a", "project-b"):
        path = tmp_path / name / ".claude" / "settings.json"
        path.parent.mkdir(parents=True)
        path.write_text(json.dumps({"permissions": {"deny": ["Read(~/.ssh/**)"] if name == "project-a" else ["Read"]}}))
    findings = AUDITS["credential-reads-denied"](context_for(tmp_path, BUNDLED))
    assert {f.path for f in findings} == {"project-a/.claude/settings.json"}
    assert len(findings) == len(BUNDLED.profile("claude-code")["credential_read_rules"]) - 1
