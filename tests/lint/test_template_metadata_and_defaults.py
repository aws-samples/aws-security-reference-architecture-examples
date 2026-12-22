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
# 'true' or "true" in a flow-style AllowedValues, or as a block-list item under it.
STRING_TRUE = re.compile(r"""^\s+(?:AllowedValues:.*|- )(['"])true\1""")
BARE_BOOLEAN_DEFAULT = re.compile(r"^\s+Default:\s*(?i:true|false)\s*$")
# Every CloudFormation template, wherever it sits: templates/, the AMI Bakery copies under lambda/src/,
# and terraform/common/sra_execution_role/.
TEMPLATES = sorted(path for path in ROOT.rglob("*.yaml") if "AWSTemplateFormatVersion" in path.read_text())


def test_templates_found() -> None:
    assert len(TEMPLATES) >= 114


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
        if any(STRING_TRUE.match(line) for line in lines) and any(BARE_BOOLEAN_DEFAULT.match(line) for line in lines)
    ]
    assert not unquoted, f"{template.name}: quote the Default of {unquoted}"
