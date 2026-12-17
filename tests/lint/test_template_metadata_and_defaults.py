"""Static checks for template details cfn-lint reports as errors but CloudFormation tolerates (E4001, E2015).

- E4001: in AWS::CloudFormation::Interface, a ParameterGroups Label and a ParameterLabels entry take `default:`.
  With `Description:` the console shows the group or parameter without its label.
- E2015: a boolean-looking Default must be quoted when AllowedValues are the strings 'true'/'false'.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from cfn_yaml import template_parameters  # noqa: E402

ROOT = Path(__file__).resolve().parents[2] / "aws_sra_examples"
TEMPLATES = sorted(path for path in ROOT.rglob("templates/*.yaml") if "AWSTemplateFormatVersion" in path.read_text())


def test_templates_found() -> None:
    assert len(TEMPLATES) > 100


@pytest.mark.parametrize("template", TEMPLATES, ids=lambda path: str(path.relative_to(ROOT)))
def test_interface_labels_use_default(template: Path) -> None:
    lines = template.read_text().splitlines()
    wrong = [
        index + 2
        for index, line in enumerate(lines[:-1])
        if (re.match(r"^\s+- Label:\s*$", line) or re.match(r"^\s{6}p\w+:\s*$", line)) and re.match(r"^\s+Description:", lines[index + 1])
    ]
    assert not wrong, f"{template.name}: Interface labels must use 'default:', not 'Description:' (lines {wrong})"


@pytest.mark.parametrize("template", TEMPLATES, ids=lambda path: str(path.relative_to(ROOT)))
def test_boolean_defaults_are_quoted(template: Path) -> None:
    if "Parameters:" not in template.read_text().splitlines():
        return
    unquoted = [
        name
        for name, lines in template_parameters(template).items()
        if any(re.match(r"^\s+AllowedValues:.*'true'", line) for line in lines) and any(re.match(r"^\s+Default:\s*(true|false)\s*$", line) for line in lines)
    ]
    assert not unquoted, f"{template.name}: quote the Default of {unquoted}"
