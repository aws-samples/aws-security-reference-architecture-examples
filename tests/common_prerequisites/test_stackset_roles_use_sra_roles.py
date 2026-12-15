"""Self-managed StackSets use the SRA roles from the common prerequisites, not Control Tower's.

The common prerequisites solution creates `sra-stackset` and `sra-execution` in every
environment, with or without AWS Control Tower. `AWSControlTowerStackSetRole` and
`AWSControlTowerExecution` exist only in Control Tower landing zones, so a StackSet that
names them fails to create in an AWS Organizations environment without Control Tower.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from cfn_yaml import child_block, template_parameters, values  # noqa: E402

REPO = Path(__file__).resolve().parents[2]
SOLUTIONS = REPO / "aws_sra_examples" / "solutions"
ADMIN_ROLE = "!Sub arn:${AWS::Partition}:iam::${AWS::AccountId}:role/${pStackSetAdminRole}"
EXECUTION_ROLE = "!Ref pStackExecutionRole"


def self_managed_stacksets() -> list:
    """Every AWS::CloudFormation::StackSet with PermissionModel SELF_MANAGED, as (template, resource, admin role, execution role)."""
    found = []
    for path in sorted(SOLUTIONS.glob("**/templates/*.yaml")):
        lines = path.read_text().splitlines()
        for index, line in enumerate(lines):
            if line.strip() != "Type: AWS::CloudFormation::StackSet":
                continue
            header = index - 1
            resource = child_block(lines, header)
            if values(resource, "PermissionModel") != ["SELF_MANAGED"]:
                continue
            found.append(
                (
                    str(path.relative_to(REPO)),
                    lines[header].strip().rstrip(":"),
                    values(resource, "AdministrationRoleARN"),
                    values(resource, "ExecutionRoleName"),
                )
            )
    return found


STACKSETS = self_managed_stacksets()


def test_stacksets_found() -> None:
    """Positive control: the parser finds the self-managed StackSets."""
    assert len(STACKSETS) >= 21
    # The parser only reads the unquoted Type line, so any other spelling of it must fail here rather than be skipped.
    for path in SOLUTIONS.glob("**/templates/*.yaml"):
        text = path.read_text()
        assert len(re.findall(r"Type:\s*\S*AWS::CloudFormation::StackSet\S*", text)) == text.count("Type: AWS::CloudFormation::StackSet\n"), path


@pytest.mark.parametrize(("template", "resource", "admin_role", "execution_role"), STACKSETS, ids=[f"{s[0]}:{s[1]}" for s in STACKSETS])
def test_stackset_uses_sra_roles(template: str, resource: str, admin_role: list, execution_role: list) -> None:
    """The StackSet names the SRA administration and execution roles through the shared parameters."""
    assert admin_role == [ADMIN_ROLE], f"{template}:{resource} AdministrationRoleARN is {admin_role}"
    assert execution_role == [EXECUTION_ROLE], f"{template}:{resource} ExecutionRoleName is {execution_role}"


@pytest.mark.parametrize("template", sorted({s[0] for s in STACKSETS}), ids=lambda t: t)
def test_role_parameters_pin_the_sra_role_names(template: str) -> None:
    """The referenced parameters resolve to the SRA role names: AllowedValues pins each to exactly one value.

    Without this, a template could keep the parameter references but point them at the Control
    Tower role names, and the reference checks above would still pass.
    """
    parameters = template_parameters(REPO / template)
    assert values(parameters["pStackSetAdminRole"], "AllowedValues") == ["[sra-stackset]"]
    assert values(parameters["pStackSetAdminRole"], "Default") == ["sra-stackset"]
    assert values(parameters["pStackExecutionRole"], "AllowedValues") == ["[sra-execution]"]
    assert values(parameters["pStackExecutionRole"], "Default") == ["sra-execution"]
