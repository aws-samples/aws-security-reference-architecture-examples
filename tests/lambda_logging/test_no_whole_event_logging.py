"""No Lambda logs its whole invocation event, in source files or inline ZipFile code."""

from __future__ import annotations

import ast
import sys
import textwrap
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from cfn_yaml import child_block  # noqa: E402

ROOT = Path(__file__).resolve().parents[2] / "aws_sra_examples"
LOG_METHODS = {"debug", "info", "warning", "error", "exception", "critical"}


def _sources():
    for path in sorted(ROOT.rglob("*.py")):
        yield str(path.relative_to(ROOT)), path.read_text(encoding="utf-8")
    for path in sorted([*ROOT.rglob("*.yaml"), *ROOT.rglob("*.yml")]):
        lines = path.read_text(encoding="utf-8").splitlines()
        for index, line in enumerate(lines):
            if line.strip() in ("ZipFile: |", "ZipFile: |-"):
                yield f"{path.relative_to(ROOT)}:{index + 1}", textwrap.dedent("\n".join(child_block(lines, index)))


def _whole_event_logs(source: str) -> list:
    tree = ast.parse(source)
    parents = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
    found = []
    for call in ast.walk(tree):
        if not isinstance(call, ast.Call):
            continue
        func = call.func
        is_log = isinstance(func, ast.Attribute) and func.attr in LOG_METHODS
        if not (is_log or (isinstance(func, ast.Name) and func.id == "print")):
            continue
        for arg in [*call.args, *(keyword.value for keyword in call.keywords)]:
            for name in ast.walk(arg):
                if isinstance(name, ast.Name) and name.id == "event":
                    parent = parents.get(name)
                    if not (isinstance(parent, (ast.Subscript, ast.Attribute)) and parent.value is name):
                        found.append(call.lineno)
    return found


def test_the_scan_reads_both_kinds_of_lambda():
    """Guard against the scan silently finding nothing."""
    names = [name for name, _ in _sources()]
    assert sum(name.endswith(".py") for name in names) > 50
    assert sum(".yaml:" in name for name in names) > 10


def test_no_lambda_logs_its_whole_event():
    """Fail on any log or print call that passes the whole event."""
    offenders = [f"{name} line {line}" for name, source in _sources() for line in _whole_event_logs(source)]
    assert offenders == []
