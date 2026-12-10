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
from cfn_yaml import child_block, values  # noqa: E402

REPO = Path(__file__).resolve().parents[2]
SOLUTIONS = REPO / "aws_sra_examples" / "solutions"
ADMIN_ROLE = "!Sub arn:${AWS::Partition}:iam::${AWS::AccountId}:role/${pStackSetAdminRole}"
EXECUTION_ROLE = "!Ref pStackExecutionRole"
# Documented as requiring AWS Control Tower (see the solution README), so it targets the Control Tower roles on purpose.
CONTROL_TOWER_ONLY = {"aws_sra_examples/solutions/config/config_aggregator_org/templates/sra-config-aggregator-org-main-ssm.yaml"}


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
CHECKED = [stackset for stackset in STACKSETS if stackset[0] not in CONTROL_TOWER_ONLY]


def test_stacksets_found() -> None:
    """Positive control: the parser finds the self-managed StackSets, including the exempt one."""
    assert len(CHECKED) >= 20
    assert {stackset[0] for stackset in STACKSETS} >= CONTROL_TOWER_ONLY
    # The parser only reads the unquoted Type line, so any other spelling of it must fail here rather than be skipped.
    for path in SOLUTIONS.glob("**/templates/*.yaml"):
        text = path.read_text()
        assert len(re.findall(r"Type:\s*\S*AWS::CloudFormation::StackSet\S*", text)) == text.count("Type: AWS::CloudFormation::StackSet\n"), path


@pytest.mark.parametrize(("template", "resource", "admin_role", "execution_role"), CHECKED, ids=[f"{s[0]}:{s[1]}" for s in CHECKED])
def test_stackset_uses_sra_roles(template: str, resource: str, admin_role: list, execution_role: list) -> None:
    """The StackSet names the SRA administration and execution roles through the shared parameters."""
    assert admin_role == [ADMIN_ROLE], f"{template}:{resource} AdministrationRoleARN is {admin_role}"
    assert execution_role == [EXECUTION_ROLE], f"{template}:{resource} ExecutionRoleName is {execution_role}"
