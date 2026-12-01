#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Check production Python and complete Python programs embedded in installers."""

from __future__ import annotations

import argparse
import ast
from collections.abc import Iterator
import ipaddress
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from typing import Protocol, cast


ROOT = Path(__file__).resolve().parents[1]
HEREDOC = re.compile(r"<<(-?)[ \t]*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\2")
COMMAND = re.compile(r"\bpython(?:[0-9.]+)?[^\n]*?\s-c\s+'([^']*)'")
LITERAL_PROGRAMS = {
    "deploy/agent_features.py": ("TOKEN_DENIAL_PROBE",),
    "deploy/local_web.py": ("PANEL_HEALTH",),
    "deploy/public_web.py": (
        "PUBLIC_HEALTH_SCRIPT", "PUBLIC_PANEL_HEALTH_SCRIPT", "PUBLIC_SSH_HEALTH_SCRIPT", "LOCAL_HEALTH_SCRIPT",
    ),
    "deploy/managed_security_state.py": ("READ_HELPER",),
    "vendor/connect/sovagrid_connect/agent_rpc.py": (
        "_REMOTE_COMMON", "_PREFLIGHT", "_CALL_SCRIPT", "_STAGE_SCRIPT", "_STAGE_CONTROL",
    ),
    "vendor/connect/sovagrid_connect/host_backup_remote.py": ("SCRIPT",),
    "vendor/connect/sovagrid_connect/host_backup_transfer.py": ("STREAM_SCRIPT",),
    "vendor/connect/sovagrid_connect/hub_backup.py": ("BACKUP_ENTRY", "RESTORE_ENTRY"),
    "vendor/connect/sovagrid_connect/hub_backup_remote.py": ("SCRIPT",),
    "vendor/connect/sovagrid_connect/local_operations.py": ("_SOURCE_PROBE",),
    "vendor/connect/sovagrid_connect/promotion_remote.py": ("STAGE_SCRIPT", "ACTION_SCRIPT"),
    "vendor/connect/sovagrid_connect/release_feed_remote.py": ("SCRIPT", "MUTATION_SCRIPT"),
    "vendor/connect/sovagrid_connect/remote_update.py": ("REMOTE_SCRIPT",),
    "vendor/connect/sovagrid_connect/server_status.py": ("STATUS_SCRIPT",),
}
FRAGMENTS = {
    ("deploy/managed_security_state.py", "SQL_PROBE"),
    ("deploy/portable_restore_queue.py", "_HELPER"),
    ("vendor/connect/sovagrid_connect/release_feed_remote.py", "SOURCE_PROOF"),
    ("vendor/connect/sovagrid_connect/release_feed_remote.py", "FEED_PROOF"),
    ("vendor/connect/sovagrid_connect/server_status.py", "_MANAGED_VPN_SOURCE_CHECK"),
}


class AmneziaScript(Protocol):
    def __call__(self, action: str, *, listen_port: int | None = None,
                 subnet: str | None = None, route_mode: str | None = None,
                 expected_state: str | None = None) -> str: ...


def literal_string(node: ast.expr, values: dict[str, str]) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name):
        return values.get(node.id)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = literal_string(node.left, values), literal_string(node.right, values)
        if left is not None and right is not None:
            return left + right
    return None


def string_constants(path: Path, visiting: frozenset[Path] = frozenset()) -> dict[str, str]:
    """Resolve literal concatenations without importing deployment modules."""
    values: dict[str, str] = {}
    if path in visiting:
        return values
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    for node in tree.body:
        if isinstance(node, ast.ImportFrom) and node.level == 1 and node.module is not None:
            imports = [name for name in node.names if name.name.upper() == name.name]
            if imports:
                imported = string_constants(path.parent / (node.module + ".py"), visiting | {path})
                values.update((name.asname or name.name, imported[name.name])
                              for name in imports if name.name in imported)
            continue
        if isinstance(node, ast.Assign):
            names = [target.id for target in node.targets if isinstance(target, ast.Name)]
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
            names = [node.target.id]
        else:
            continue
        assert node.value is not None
        value = literal_string(node.value, values)
        if value is not None:
            values.update((name, value) for name in names)
    return values


def import_probe(tree: ast.Module) -> bool:
    """Recognize programs whose sole purpose is verifying import availability."""
    return bool(tree.body) and all(
        isinstance(node, (ast.Import, ast.ImportFrom)) or
        isinstance(node, ast.Expr) and isinstance(node.value, ast.Call) and
        ast.unparse(node.value.func) == "sys.path.insert" for node in tree.body)


def shell_programs(path: Path) -> Iterator[tuple[str, str]]:
    """Read quoted Python heredocs; neither the shell nor its payload is run."""
    lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
    index = 0
    number = 0
    while index < len(lines):
        command = lines[index]
        previous = index - 1
        while previous >= 0 and lines[previous].endswith("\\\n"):
            command = lines[previous] + command
            previous -= 1
        match = HEREDOC.search(command)
        if match is None:
            index += 1
            continue
        strip_tabs, _, delimiter = match.groups()
        start = index + 1
        index = start
        while index < len(lines) and lines[index].strip("\n").lstrip("\t" if strip_tabs else "") != delimiter:
            index += 1
        if index == len(lines):
            raise ValueError(f"{path.relative_to(ROOT)}:{start}: unterminated heredoc")
        body = "".join(line.lstrip("\t") if strip_tabs else line for line in lines[start:index])
        if "python" in command or delimiter.startswith("PY") or body.startswith("#!/usr/bin/env python"):
            if match.group(2) != "'":
                raise ValueError(f"{path.relative_to(ROOT)}:{start}: Python heredoc must disable shell expansion")
            number += 1
            yield f"{path.relative_to(ROOT).as_posix().replace('/', '_').replace('.', '_')}_{number}", body
        index += 1
    for number, match in enumerate(COMMAND.finditer(path.read_text(encoding="utf-8")), 1):
        source = match.group(1)
        # A standalone import is an intentional dependency capability probe.
        # It is type-checked too; F401 does not apply to this program's purpose.
        tree = ast.parse(source)
        kind = "capability" if import_probe(tree) else "command"
        yield f"{kind}_{path.relative_to(ROOT).as_posix().replace('/', '_').replace('.', '_')}_{number}", source


def amnezia_programs() -> Iterator[tuple[str, str]]:
    """Evaluate only audited pure declarations to render the command strings.

    The bridge module is never imported. Its subprocess, SSH and filesystem
    operations occur in other functions or in the returned strings, which are
    only compiled and type-checked.
    """
    path = ROOT / "deploy/web_amnezia_provision.py"
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    names = {"CLI", "MODULE", "SHA", "_NETWORKS", "_PREVIEW_REASONS", "_CLI_ERRORS", "_ERRORS"}
    declarations: list[ast.stmt] = []
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(isinstance(target, ast.Name) and target.id in names for target in node.targets):
            declarations.append(node)
        elif isinstance(node, (ast.ClassDef, ast.FunctionDef)) and node.name in ("AmneziaProvisionError", "_target", "_script"):
            declarations.append(node)
    # Deferred annotations keep this declaration-only namespace independent of
    # runtime imports used by the full bridge module.
    future = ast.ImportFrom(module="__future__", names=[ast.alias(name="annotations")], level=0)
    module = ast.fix_missing_locations(ast.Module(body=[future, *declarations], type_ignores=[]))
    scope: dict[str, object] = {"ipaddress": ipaddress, "json": json, "re": re}
    exec(compile(module, str(path), "exec"), scope)
    render = cast(AmneziaScript, scope["_script"])
    for action in ("preview", "apply", "recover"):
        if action == "recover":
            source = render(action)
        else:
            source = render(action, listen_port=51820, subnet="10.77.0.0/24", route_mode="full",
                            expected_state="0" * 64 if action == "apply" else None)
        yield "web_amnezia_" + action, source


def check_annotations(source: str, origin: str) -> None:
    tree = ast.parse(source, filename=origin)
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        arguments = node.args.posonlyargs + node.args.args + node.args.kwonlyargs
        arguments += [item for item in (node.args.vararg, node.args.kwarg) if item is not None]
        missing = [item.arg for item in arguments if item.arg not in ("self", "cls") and item.annotation is None]
        if node.returns is None or missing:
            raise ValueError(f"{origin}:{node.lineno}: untyped embedded function {node.name}")


def remaining_literal_programs() -> Iterator[tuple[str, str]]:
    """Find complete nested and one-line programs outside composed helpers."""
    paths = [*(ROOT / "deploy").rglob("*.py"), *(ROOT / "tools").rglob("*.py"),
             *(ROOT / "vendor/connect/sovagrid_connect").rglob("*.py"), ROOT / "package_server.py"]
    for path in sorted(paths):
        relative = path.relative_to(ROOT).as_posix()
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        covered: set[int] = set()
        for node in tree.body:
            if isinstance(node, ast.Assign):
                names = [target.id for target in node.targets if isinstance(target, ast.Name)]
                if any(name in LITERAL_PROGRAMS.get(relative, ()) or (relative, name) in FRAGMENTS for name in names):
                    covered.update(id(item) for item in ast.walk(node.value))
            elif relative == "deploy/web_amnezia_provision.py" and isinstance(node, ast.FunctionDef) and node.name == "_script":
                covered.update(id(item) for item in ast.walk(node))
        for definition in ast.walk(tree):
            if isinstance(definition, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and definition.body:
                first = definition.body[0]
                if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant):
                    covered.add(id(first.value))
        for literal in ast.walk(tree):
            if id(literal) in covered or not isinstance(literal, ast.Constant) or not isinstance(literal.value, str):
                continue
            try:
                program = ast.parse(literal.value)
            except SyntaxError:
                continue
            if not any(isinstance(item, (ast.Import, ast.ImportFrom, ast.FunctionDef, ast.ClassDef)) for item in program.body):
                continue
            kind = "capability" if import_probe(program) else "literal"
            origin = relative.replace("/", "__").replace(".", "_")
            yield f"{kind}_{origin}_line_{literal.lineno}", literal.value


def extract_payloads(directory: Path) -> list[Path]:
    directory.mkdir(parents=True, exist_ok=True)
    shell_paths = [*ROOT.glob("*.sh"), *(ROOT / "bootstrap").rglob("*.sh"),
                   *(ROOT / "deploy").rglob("*.sh"), *(ROOT / "tools").rglob("*.sh")]
    programs = [item for path in sorted(shell_paths) for item in shell_programs(path)]
    constants = {relative: string_constants(ROOT / relative) for relative in LITERAL_PROGRAMS}
    for relative, names in LITERAL_PROGRAMS.items():
        for name in names:
            origin = relative.replace("/", "__").replace(".", "_")
            programs.append((origin + "__" + name.lower(), constants[relative][name]))
    security_probe = constants["deploy/managed_security_state.py"]["SQL_PROBE"]
    restore_helper = string_constants(ROOT / "deploy/portable_restore_queue.py")["_HELPER"]
    programs.append(("portable_restore_security", security_probe + restore_helper))
    programs.extend(amnezia_programs())
    programs.extend(remaining_literal_programs())
    # A new literal Python program must join the registry, so it cannot silently
    # bypass the complete-program type check as another deployment helper grows.
    for path in sorted([*(ROOT / "deploy").rglob("*.py"),
                        *(ROOT / "vendor/connect/sovagrid_connect").rglob("*.py")]):
        relative = path.relative_to(ROOT).as_posix()
        # Imported string declarations are checked at their definition site.
        tree = ast.parse(path.read_text(encoding="utf-8"))
        assigned = {target.id for node in tree.body if isinstance(node, ast.Assign)
                    for target in node.targets if isinstance(target, ast.Name)}
        for name, source in string_constants(path).items():
            if name not in assigned:
                continue
            try:
                tree = ast.parse(source)
            except SyntaxError:
                continue
            if not any(isinstance(node, (ast.Import, ast.ImportFrom, ast.FunctionDef, ast.ClassDef)) for node in tree.body):
                continue
            if name not in LITERAL_PROGRAMS.get(relative, ()) and (relative, name) not in FRAGMENTS:
                raise ValueError(f"{relative}:{name}: unregistered embedded Python program")
    paths: list[Path] = []
    for name, source in programs:
        path = directory / ("embedded_" + name + ".py")
        if path in paths:
            raise ValueError(f"duplicate embedded program name: {name}")
        check_annotations(source, name)
        path.write_text(source, encoding="utf-8")
        paths.append(path)
    return paths


def check(directory: Path, *, mypy: str | None, ruff: str | None) -> int:
    paths = extract_payloads(directory)
    print(f"Checking production Python and {len(paths)} installer/SSH programs", flush=True)
    mypy_command = [mypy] if mypy is not None else [sys.executable, "-m", "mypy"]
    ruff_command = [ruff] if ruff is not None else [sys.executable, "-m", "ruff"]
    sources = ["deploy", "tools", "package_server.py", "vendor/connect"]
    payloads = [str(path) for path in paths]
    capability_probes = [str(path) for path in paths if path.name.startswith("embedded_capability_")]
    programs = [str(path) for path in paths if not path.name.startswith("embedded_capability_")]
    commands = [mypy_command + ["--config-file", "pyproject.toml", *sources, *payloads],
                ruff_command + ["check", "--config", "pyproject.toml", *sources],
                ruff_command + ["check", "--config", "pyproject.toml", "--select", "E9,F", *programs]]
    if capability_probes:
        commands.append(ruff_command + ["check", "--config", "pyproject.toml", "--select", "E9,F", "--ignore", "F401", *capability_probes])
    for command in commands:
        result = subprocess.run(command, cwd=ROOT, check=False)
        if result.returncode:
            return result.returncode
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mypy", help="Use this mypy executable instead of python -m mypy")
    parser.add_argument("--ruff", help="Use this Ruff executable instead of python -m ruff")
    parser.add_argument("--extract-only", type=Path, help="Write the programs here for inspection")
    args = parser.parse_args()
    if args.extract_only is not None:
        paths = extract_payloads(args.extract_only)
        print(f"Extracted {len(paths)} installer/SSH programs")
        return 0
    with tempfile.TemporaryDirectory(prefix="sovagrid-blueprint-python-quality-") as temporary:
        return check(Path(temporary), mypy=args.mypy, ruff=args.ruff)


if __name__ == "__main__":
    raise SystemExit(main())
