"""Static checks for the Inspector service-linked role permissions (issue #308).

Inspector creates its service-linked roles on behalf of the caller of Enable and EnableDelegatedAdminAccount: the base role,
AWSServiceRoleForAmazonInspector2Agentless (agentless/hybrid EC2 scanning) and AWSServiceRoleForAmazonInspector2Ami (machine image
scanning). EnableDelegatedAdminAccount now attempts all three and fails with AccessDenied if any one is not allowed, even when only
ECR scanning is selected. This checks CloudFormation and Terraform grant the same three roles, and that the StackSet that deploys the
configuration role passes pTemplateRevision so existing deployments receive policy changes.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import tf_hcl  # noqa: E402
from cfn_yaml import file_block  # noqa: E402

ROOT = Path(__file__).resolve().parents[2] / "aws_sra_examples"
CFN_DIR = ROOT / "solutions/inspector/inspector_org/templates"
TF_DIR = ROOT / "terraform/solutions/inspector"
ROLE_TEMPLATE = CFN_DIR / "sra-inspector-org-configuration-role.yaml"
MAIN_TEMPLATE = CFN_DIR / "sra-inspector-org-main-ssm.yaml"
SLR_ACTIONS = ("iam:CreateServiceLinkedRole", "iam:PutRolePolicy", "iam:DeleteServiceLinkedRole")
EXPECTED_ROLES = {
    "inspector2.amazonaws.com/AWSServiceRoleForAmazonInspector2",
    "agentless.inspector2.amazonaws.com/AWSServiceRoleForAmazonInspector2Agentless",
    "ami.inspector2.amazonaws.com/AWSServiceRoleForAmazonInspector2Ami",
}
EXPECTED_SERVICE_NAMES = {"inspector2.amazonaws.com", "agentless.inspector2.amazonaws.com", "ami.inspector2.amazonaws.com"}
PAIRS = [
    ("sra-inspector-org-configuration.yaml", "  rInspectorOrgLambdaRole:", "configuration"),
    ("sra-inspector-org-configuration-role.yaml", "  rConfigurationRole:", "configuration_role"),
]


def cfn_statements(template: str, header: str) -> list:
    """Return the text of each policy statement (from '- Sid:' or '- Effect:') of one role resource."""
    text = "\n".join(file_block(CFN_DIR / template, header))
    return re.split(r"\n\s+- (?=Sid:|Effect:)", text)[1:]


def roles(text: str) -> set:
    return set(re.findall(r"aws-service-role/([\w.]+/\w+)", text))


def cfn_service_names(statement: str) -> set:
    """Service names listed under the iam:AWSServiceName condition (bare list items, not the !Sub role ARNs)."""
    condition = statement.split("iam:AWSServiceName:", 1)[1].split("Resource:", 1)[0]
    return set(re.findall(r"^\s+- ([\w.-]+\.amazonaws\.com)\s*$", condition, re.M))


@pytest.mark.parametrize(("template", "header", "module"), PAIRS, ids=[pair[2] for pair in PAIRS])
@pytest.mark.parametrize("action", SLR_ACTIONS)
def test_service_linked_role_resources_match(template: str, header: str, module: str, action: str) -> None:
    cfn = [statement for statement in cfn_statements(template, header) if re.search(rf"Action:\s*{re.escape(action)}\s*$", statement, re.M)]
    assert len(cfn) == 1, f"{template}: expected one statement for {action}"
    assert roles(cfn[0]) == EXPECTED_ROLES, f"{template}: {action} resources"
    tf = [
        statement
        for document in tf_hcl.policy_documents(TF_DIR / module / "main.tf")
        for statement in tf_hcl.statements(document)
        if tf_hcl.list_values(statement, "actions") == [action]
    ]
    assert len(tf) == 1, f"terraform {module}: expected one statement for {action}"
    assert roles("\n".join(tf_hcl.list_values(tf[0], "resources"))) == EXPECTED_ROLES, f"terraform {module}: {action} resources"
    if action == "iam:CreateServiceLinkedRole":
        assert cfn_service_names(cfn[0]) == EXPECTED_SERVICE_NAMES, f"{template}: iam:AWSServiceName"
        assert set(tf_hcl.list_values(tf[0], "values")) == EXPECTED_SERVICE_NAMES, f"terraform {module}: iam:AWSServiceName"


def test_configuration_role_stackset_passes_template_revision() -> None:
    stackset = "\n".join(file_block(MAIN_TEMPLATE, "  rInspectorConfigurationIAMRoleStackSet:"))
    assert re.search(r"ParameterKey: pTemplateRevision\n\s+ParameterValue: '?([2-9]|\d{2,})'?", stackset), (
        "main-ssm must pass pTemplateRevision >= 2 to the configuration role StackSet"
    )
    role = ROLE_TEMPLATE.read_text()
    assert re.search(r"^  pTemplateRevision:\n(?:    .*\n)*?    Default: '?\d+'?", role, re.M), "the role template must declare pTemplateRevision"
    assert "Value: !Ref pTemplateRevision" in "\n".join(file_block(ROLE_TEMPLATE, "  rConfigurationRole:")), "the role must use pTemplateRevision"
