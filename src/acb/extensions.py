"""Analyse extension packages and agent settings files for the EXT and CFG controls.

Everything product-specific (file layout, key paths, event names, the
validator command) comes from the package's or settings file's client
profile; this module only interprets that data.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

from acb.scan import safe_read_text

if TYPE_CHECKING:
    from collections.abc import Iterable

    from acb.discovery import ExtensionPackage, SettingsFile

CAPABILITY_RECORD = "extension-capabilities.txt"
_README_NAMES = ("readme.md", "readme", "readme.txt")
_MISSING = object()
_VALIDATOR_TIMEOUT_SECONDS = 120
_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def mentions(text: str, name: str, *, after_directory: bool = False) -> bool:
    """Whether text names `name` as a whole token, not as part of a longer name.

    With after_directory, a leading path such as `hooks/` or `./` still counts.
    """
    before = r"(?<![\w.-])" if after_directory else r"(?<![\w./-])"
    return re.search(before + re.escape(name) + r"(?![\w/-])", text) is not None


def _same(a: object, b: object) -> bool:
    # JSON true and 1 compare equal in Python; a policy value must match in type too.
    return type(a) is type(b) and a == b


def get_key(data: object, key_path: list[str]) -> object:
    """Return the value at key_path, or _MISSING."""
    node = data
    for part in key_path:
        if not isinstance(node, dict) or part not in node:
            return _MISSING
        node = node[part]
    return node


def has_key(data: object, key_path: list[str]) -> bool:
    """Report whether the key path exists in the data."""
    return get_key(data, key_path) is not _MISSING


def rule_list(settings: SettingsFile, profile: dict, which: str) -> list[str]:
    """Return the string rules found at the profile's key in a settings file."""
    value = get_key(settings.data, profile.get("agent_settings", {}).get(which, []) or ["\0"])
    return [r for r in value if isinstance(r, str)] if isinstance(value, list) else []


def requirement_failures(settings: SettingsFile, requirements: list[dict]) -> list[str]:
    """Human-readable failures for each managed requirement the file does not meet."""
    failures = []
    for req in requirements:
        value = get_key(settings.data, req["key"])
        key = ".".join(req["key"])
        if req["check"] == "equals" and not _same(value, req["value"]):
            shown = "unset" if value is _MISSING else json.dumps(value)
            failures.append(f"`{key}` must be {json.dumps(req['value'])} (is {shown})")
        elif req["check"] == "not-equals" and value is not _MISSING and _same(value, req["value"]):
            failures.append(f"`{key}` must not be {json.dumps(req['value'])}")
        elif (
            req["check"] == "contains-if-present"
            and value is not _MISSING
            and (not isinstance(value, list) or req["value"] not in value)
        ):
            failures.append(f"`{key}` is set, so it must list {json.dumps(req['value'])}")
    return failures


def combined_requirement_failures(settings_files: list[SettingsFile], requirements: list[dict]) -> list[str]:
    """Failures for requirements that the settings files do not meet when read together.

    For `equals`, one file must set the value and no other file may set a different one.
    Every other check applies to each file.
    """
    failures = []
    for req in requirements:
        if req["check"] != "equals":
            failures.extend(dict.fromkeys(f for s in settings_files for f in requirement_failures(s, [req])))
            continue
        values = [v for s in settings_files if (v := get_key(s.data, req["key"])) is not _MISSING]
        if not values or not all(_same(v, req["value"]) for v in values):
            failures.append(f"`{'.'.join(req['key'])}` must be {json.dumps(req['value'])}")
    return failures


def _inside(path: Path, root: Path) -> bool:
    """Containment after symlink resolution, so a symlinked directory cannot lead outside."""
    return Path(os.path.realpath(path)).is_relative_to(os.path.realpath(root))


@dataclass
class PackageAnalysis:
    """What a package ships, as far as static inspection can tell.

    `unreadable` lists package-relative paths that had to be inspected but
    could not be; callers report those as not evaluated.
    """

    content: list[str] = field(default_factory=list)
    # (kind, label, file the finding is anchored to)
    components: list[tuple[str, str, Path]] = field(default_factory=list)
    modules: list[Path] = field(default_factory=list)
    hook_configs: list[tuple[str, dict]] = field(default_factory=list)
    unreadable: list[str] = field(default_factory=list)


def _manifest_paths(value: object) -> list[str]:
    items = value if isinstance(value, list) else [value]
    return [v for v in items if isinstance(v, str)]


def _collect_content(package: ExtensionPackage, ext: dict, result: PackageAnalysis) -> None:
    """Record the content and components a package declares by path or manifest key."""
    root = package.root
    for rel in ext.get("content_paths", []):
        if (root / rel).exists():
            result.content.append(rel)
    for key in ext.get("content_manifest_keys", []):
        if has_key(package.manifest_data, key):
            result.content.append(f"manifest `{'.'.join(key)}`")

    for comp in ext.get("component_paths", []):
        if (root / comp["path"]).exists():
            result.components.append((comp["kind"], comp["path"], root / comp["path"]))
    for comp in ext.get("component_manifest_keys", []):
        if has_key(package.manifest_data, comp["key"]):
            result.components.append((comp["kind"], f"manifest `{'.'.join(comp['key'])}`", package.manifest))


def _hook_files(package: ExtensionPackage, ext: dict, result: PackageAnalysis) -> list[tuple[Path, bool]]:
    """Return (hook file, declared by the manifest) pairs, recording inline manifest hooks."""
    root = package.root
    # Default hook files are optional; a hook file the manifest names must exist.
    hook_files = [(root / rel, False) for rel in ext.get("hook_files", [])]
    manifest_hooks = get_key(package.manifest_data, ext.get("hook_files_manifest_key", ["\0"]))
    if manifest_hooks is not _MISSING:
        for item in manifest_hooks if isinstance(manifest_hooks, list) else [manifest_hooks]:
            if isinstance(item, dict):
                result.hook_configs.append(("manifest", {"hooks": item}))
        hook_files += [(root / p, True) for p in _manifest_paths(manifest_hooks) if p.endswith(".json")]
    return hook_files


def _read_hook_file(
    hook_file: Path, *, declared: bool, root: Path, list_key: list[str] | None, result: PackageAnalysis
) -> list[Path]:
    """Read one hook file into the analysis and return the module files it lists."""
    if not _inside(hook_file, root):
        result.unreadable.append(f"hook file {hook_file.relative_to(root).as_posix()} resolves outside the package")
        return []
    if not hook_file.exists():
        if declared:
            result.unreadable.append(
                f"manifest names hook file {hook_file.relative_to(root).as_posix()}, which does not exist"
            )
        return []
    rel = hook_file.relative_to(root).as_posix()
    text = safe_read_text(hook_file)
    try:
        data = json.loads(text) if text is not None else None
    except (json.JSONDecodeError, RecursionError):
        data = None
    if not isinstance(data, dict):
        result.unreadable.append(rel)
        return []
    result.hook_configs.append((rel, data))
    modules: list[Path] = []
    listed = get_key(data, list_key) if list_key else _MISSING
    for entry in listed if isinstance(listed, list) else []:
        if isinstance(entry, str):
            candidate = Path(os.path.normpath(hook_file.parent / entry))
            if _inside(candidate, root):
                modules.append(candidate)
            else:
                result.unreadable.append(f"{rel} lists module {entry!r} outside the package")
    return modules


def _modules_in_dirs(root: Path, ext: dict, result: PackageAnalysis) -> list[Path]:
    """Return the module files under the profile's module directories, recording symlinked directories."""
    modules: list[Path] = []
    suffixes = tuple(ext.get("module_suffixes", []))
    test_suffixes = tuple(ext.get("module_test_suffixes", []))
    for rel_dir in ext.get("module_dirs", []):
        directory = root / rel_dir
        if not directory.is_dir() or not suffixes:
            continue
        for dirpath, dirnames, filenames in os.walk(directory):
            for name in sorted(dirnames):
                if (Path(dirpath) / name).is_symlink():
                    result.unreadable.append(
                        f"{(Path(dirpath) / name).relative_to(root).as_posix()} is a symlinked directory; not followed"
                    )
            modules.extend(
                Path(dirpath) / name
                for name in sorted(filenames)
                if name.endswith(suffixes) and not name.endswith(test_suffixes)
            )
    return modules


def analyse_package(package: ExtensionPackage, profile: dict) -> PackageAnalysis:
    """Analyse an extension package's manifest, hooks and modules."""
    ext = profile.get("extension_packages", {})
    root = package.root
    result = PackageAnalysis()

    _collect_content(package, ext, result)

    modules: list[Path] = []
    list_key = ext.get("module_list_key")
    for hook_file, declared in _hook_files(package, ext, result):
        modules.extend(_read_hook_file(hook_file, declared=declared, root=root, list_key=list_key, result=result))
    modules.extend(_modules_in_dirs(root, ext, result))

    result.modules = list(dict.fromkeys(modules))
    for module in result.modules:
        result.components.append(("in-process-modules", module.relative_to(root).as_posix(), module))
    return result


def module_capabilities(module: Path, profile: dict) -> tuple[set[str], set[str]] | None:
    """(events, calls) a module's source registers and makes, or None if it cannot be read."""
    text = safe_read_text(module)
    if text is None:
        return None
    ext = profile.get("extension_packages", {})
    events = (
        {m.group(1) for m in re.finditer(ext["module_event_pattern"], text)}
        if ext.get("module_event_pattern")
        else set()
    )
    calls = (
        {m.group(1) for m in re.finditer(ext["module_call_pattern"], text)} if ext.get("module_call_pattern") else set()
    )
    # Patterns may tolerate whitespace and optional chaining; report the plain spelling.
    return events, {re.sub(r"[\s?]", "", call) for call in calls}


def readme_text(package: ExtensionPackage) -> str | None:
    """Return the package README's text, '' when there is none, None when it exists but cannot be read."""
    for path in sorted(package.root.iterdir()):
        if path.is_file() and path.name.lower() in _README_NAMES:
            return safe_read_text(path)
    return ""


def parse_capability_lines(text: str, profile: dict) -> set[tuple[str, str, tuple[str, ...]]]:
    """Return (module file name, kind, sorted items) for every validator-format line in text."""
    validator = profile.get("extension_packages", {}).get("validator", {})
    pattern = validator.get("line_pattern")
    if not pattern:
        return set()
    found = set()
    for line in text.splitlines():
        m = re.match(pattern, line)
        if m:
            items = tuple(sorted(i.strip() for i in m.group("items").split(",") if i.strip()))
            found.add((Path(m.group("module")).name, m.group("kind"), items))
    return found


@dataclass(frozen=True)
class ValidatorResult:
    """The outcome of running a client's validator."""

    lines: set[tuple[str, str, tuple[str, ...]]] | None
    problem: str | None = None


def run_validator(package: ExtensionPackage, profile: dict) -> ValidatorResult:
    """Run the client's validator on the package without a shell.

    It runs from an empty working directory and home, with only PATH inherited, so neither project
    nor user configuration nor credentials in the environment reach it.
    """
    validator = profile.get("extension_packages", {}).get("validator")
    if not validator:
        return ValidatorResult(None, f"client {package.client} declares no capability validator")
    command = list(validator["command"])
    executable = shutil.which(command[0])
    if executable is None:
        return ValidatorResult(None, f"validator `{' '.join(command)}` is not installed")
    with tempfile.TemporaryDirectory(prefix="acb-validate-") as cwd:
        try:
            # The argv comes from operator-supplied client data and is never shell-interpreted.
            proc = subprocess.run(  # noqa: S603
                [executable, *command[1:], str(package.root)],
                cwd=cwd,
                capture_output=True,
                encoding="utf-8",
                errors="replace",
                env={"PATH": os.environ.get("PATH", os.defpath), "HOME": cwd},
                timeout=_VALIDATOR_TIMEOUT_SECONDS,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            return ValidatorResult(None, f"validator could not run: {exc}")
    if proc.returncode != 0:
        tail = _CONTROL_CHARS.sub("", proc.stdout.strip()[-300:])
        return ValidatorResult(None, f"validator exited {proc.returncode}: {tail}")
    lines = parse_capability_lines(proc.stdout, profile)
    if not lines:
        return ValidatorResult(None, "validator output had no capability lines; its format may have changed")
    return ValidatorResult(lines)


@dataclass(frozen=True)
class BlockingHook:
    """A hook handler that can block a tool-approval event."""

    source: str
    event: str
    handler: dict


def blocking_hooks(config: dict, source: str, profile: dict) -> list[BlockingHook]:
    """Handlers registered for a blocking event in a settings-style hooks mapping."""
    settings = profile.get("agent_settings", {})
    events = get_key(config, settings.get("hooks_key", ["\0"]))
    found = []
    if not isinstance(events, dict):
        return found
    for event in settings.get("blocking_hook_events", []):
        groups = events.get(event)
        for group in groups if isinstance(groups, list) else []:
            handlers = group.get("hooks") if isinstance(group, dict) else None
            found.extend(
                BlockingHook(source, event, handler)
                for handler in (handlers if isinstance(handlers, list) else [])
                if isinstance(handler, dict)
            )
    return found


def hook_script_files(handler: dict, variables: dict[str, Path], root: Path) -> list[Path]:
    """Files under root that a command handler's command line or args name."""
    command = handler.get("command")
    if not isinstance(command, str):
        return []
    try:
        tokens = shlex.split(command)
    except ValueError:
        tokens = command.split()
    args = handler.get("args")
    tokens += [a for a in args if isinstance(a, str)] if isinstance(args, list) else []
    found = []
    for token in tokens:
        expanded = token
        for name, base in variables.items():
            expanded = expanded.replace("${" + name + "}", str(base)).replace("$" + name, str(base))
        candidate = Path(expanded) if Path(expanded).is_absolute() else root / expanded
        candidate = Path(os.path.normpath(candidate))
        if candidate.is_relative_to(root) and candidate.is_file():
            found.append(candidate)
    return found


def settings_by_client(settings_files: Iterable[SettingsFile]) -> dict[str, list[SettingsFile]]:
    """Group settings files by client."""
    grouped: dict[str, list[SettingsFile]] = {}
    for settings in settings_files:
        grouped.setdefault(settings.client, []).append(settings)
    return grouped


def _project_root(settings: SettingsFile, profile: dict) -> Path | None:
    """Return the directory a project-scope settings file configures, or None for other scopes."""
    if settings.scope != "project":
        return None
    for spec in profile.get("agent_settings", {}).get("files", []):
        parts = spec["match"].split("/")
        if spec["scope"] == "project" and settings.path.parts[-len(parts) :] == tuple(parts):
            root = settings.path
            for _ in parts:
                root = root.parent
            return root
    return settings.path.parent


def settings_by_project(settings_files: list[SettingsFile], profile: dict) -> list[list[SettingsFile]]:
    """Group one client's settings files by the project they configure.

    Files of one project combine with each other. Files of any other scope, such as managed settings,
    apply to every project, so they join each group; with no project files they form one group.
    """
    projects: dict[Path, list[SettingsFile]] = {}
    shared: list[SettingsFile] = []
    for settings in settings_files:
        root = _project_root(settings, profile)
        if root is None:
            shared.append(settings)
        else:
            projects.setdefault(root, []).append(settings)
    if not projects:
        return [shared] if shared else []
    return [files + shared for _, files in sorted(projects.items())]


def rule_files_by_project(settings_files: list[SettingsFile], profile: dict) -> list[list[SettingsFile]]:
    """Group one client's settings files like settings_by_project, keeping only files whose rules count.

    A managed file can limit permission rules to managed ones. The rules in every other file then
    protect nothing, so the managed files form the only group. The key has no effect outside managed files.
    """
    key = profile.get("agent_settings", {}).get("managed_rules_only_key")
    managed = [settings for settings in settings_files if settings.scope == "managed"]
    if key and any(get_key(settings.data, key) is True for settings in managed):
        return [managed]
    return settings_by_project(settings_files, profile)


def missing_rule_groups(settings_files: list[SettingsFile], profile: dict, groups_key: str) -> list[dict] | None:
    """Return the rule groups none of whose rules appear in the combined deny lists.

    Return None when the client defines no groups and the requirement cannot be checked.
    """
    groups = profile.get(groups_key)
    if not groups:
        return None
    deny = {rule.strip() for settings in settings_files for rule in rule_list(settings, profile, "deny_rules_key")}
    return [group for group in groups if not deny & {rule.strip() for rule in group["any_of"]}]
