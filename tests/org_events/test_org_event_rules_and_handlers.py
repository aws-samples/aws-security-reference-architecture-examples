"""AWS Organizations event rules and handlers.

CloudTrail sends Organizations events to EventBridge with two detail-types. API calls such
as TagResource and AcceptHandshake arrive as "AWS API Call via CloudTrail". CreateAccountResult
arrives as "AWS Service Event via CloudTrail". A rule that lists eventNames of both kinds must
list both detail-types, or it silently drops some of them. The handlers read
`responseElements` from `event["detail"]`, which is where EventBridge puts it.
"""

from __future__ import annotations

import sys
from pathlib import Path
from types import ModuleType, SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from cfn_yaml import child_block, template_parameters, values  # noqa: E402
from lambda_module import REPO, load_lambda_module  # noqa: E402

API_CALL = "AWS API Call via CloudTrail"
SERVICE_EVENT = "AWS Service Event via CloudTrail"
SERVICE_EVENT_NAMES = {"CreateAccountResult"}

TEMPLATES = sorted((REPO / "aws_sra_examples" / "solutions").glob("**/templates/*.yaml"))


def organizations_patterns() -> list:
    """Every EventPattern whose source includes aws.organizations, as (template, detail-types, eventNames)."""
    found = []
    for path in TEMPLATES:
        lines = path.read_text().splitlines()
        for index, line in enumerate(lines):
            if line.strip() != "EventPattern:":
                continue
            pattern = child_block(lines, index)
            if "aws.organizations" in values(pattern, "source"):
                found.append((path.relative_to(REPO), values(pattern, "detail-type"), values(pattern, "eventName")))
    return found


PATTERNS = organizations_patterns()


def test_every_organizations_rule_is_checked() -> None:
    """Every mention of aws.organizations in a template must be a rule this test parsed, so a rule the parser can't read fails here instead of being skipped."""
    mentions = sum(path.read_text().count("aws.organizations") for path in TEMPLATES)
    assert len(PATTERNS) == mentions >= 14
    assert all(detail_types and names for _, detail_types, names in PATTERNS)


@pytest.mark.parametrize(("template", "detail_types", "event_names"), PATTERNS, ids=[str(p[0]) for p in PATTERNS])
def test_rule_lists_detail_type_for_every_event_name(template: Path, detail_types: list, event_names: list) -> None:
    """A rule must list the detail-type of every eventName it matches."""
    required = {SERVICE_EVENT if name in SERVICE_EVENT_NAMES else API_CALL for name in event_names}
    assert required <= set(detail_types), f"{template}: eventNames {event_names} need detail-types {sorted(required)}, rule has {detail_types}"


def test_forwarder_stacksets_pass_the_template_revision() -> None:
    """Each main stack passes a changed pTemplateRevision to its forwarder StackSet.

    The forwarder StackSets' TemplateURL and parameters do not otherwise change in this fix, and a
    StackSet is not updated when only the template file in the staging bucket changes, so existing
    deployments outside us-east-1 would keep the old rule without the parameter change.
    """
    pairs = 0
    for main_ssm in sorted(TEMPLATES):
        if not main_ssm.name.endswith("main-ssm.yaml") or "global-events.yaml" not in main_ssm.read_text():
            continue
        child = next(main_ssm.parent.glob("*global-events.yaml"))
        declared = template_parameters(child)
        if "pTemplateRevision" not in declared:
            continue  # the patch_mgmt_org forwarder is unchanged here
        pairs += 1
        assert values(declared["pTemplateRevision"], "Default") == ["1"], child
        lines = main_ssm.read_text().splitlines()
        key = lines.index("        - ParameterKey: pTemplateRevision")
        assert lines[key + 1].strip() == "ParameterValue: '2'", main_ssm
    assert pairs == 6


SOLUTIONS = {
    "alternate_contacts": "aws_sra_examples/solutions/account/account_alternate_contacts/lambda/src",
    "ebs_encryption": "aws_sra_examples/solutions/ec2/ec2_default_ebs_encryption/lambda/src",
    "s3_bpa": "aws_sra_examples/solutions/s3/s3_block_account_public_access/lambda/src",
    "securityhub": "aws_sra_examples/solutions/securityhub/securityhub_org/lambda/src",
}
TAG_RESOURCE_SOLUTIONS = ["alternate_contacts", "ebs_encryption", "s3_bpa"]
MEMBER_ID = "222222222222"


def load_handler(name: str) -> tuple[ModuleType, list]:
    """Load a solution's app.py with account processing replaced by a recorder."""
    module = load_lambda_module(SOLUTIONS[name], "app", f"org_events_app_{name}")
    calls: list = []
    params = {
        "EXCLUDE_ACCOUNT_TAGS": [{"Key": "exclude", "Value": "true"}],
        "ENABLED_REGIONS": "",
        "CONTROL_TOWER_REGIONS_ONLY": "false",
        "CONFIGURATION_ROLE_NAME": "role",
        "AWS_PARTITION": "aws",
    }
    module.get_validated_parameters = lambda _params: params  # type: ignore[attr-defined]
    if name == "securityhub":
        module.common = SimpleNamespace(get_enabled_regions=lambda *_args: ["us-east-1"])  # type: ignore[attr-defined]
        module.get_standards_dictionary = lambda _params: {}  # type: ignore[attr-defined]
        module.securityhub = SimpleNamespace(enable_account_securityhub=lambda account_id, *_args: calls.append(account_id))  # type: ignore[attr-defined]
    else:
        module.process_account = lambda _event, account_id, _params: calls.append(account_id)  # type: ignore[attr-defined]
    return module, calls


def eventbridge_event(detail_type: str, detail: dict) -> dict:
    """Build an EventBridge event as delivered from CloudTrail, with the CloudTrail record under `detail`."""
    return {
        "version": "0",
        "id": "00000000-0000-0000-0000-000000000000",
        "detail-type": detail_type,
        "source": "aws.organizations",
        "account": "111111111111",
        "time": "2026-12-10T00:00:00Z",
        "region": "us-east-1",
        "resources": [],
        "detail": {"eventSource": "organizations.amazonaws.com", **detail},
    }


ACCEPT_HANDSHAKE = eventbridge_event(
    API_CALL,
    {
        "eventName": "AcceptHandshake",
        "responseElements": {
            "handshake": {"state": "ACCEPTED", "parties": [{"id": "o-exampleorgid", "type": "ORGANIZATION"}, {"id": MEMBER_ID, "type": "ACCOUNT"}]}
        },
    },
)
CREATE_ACCOUNT_RESULT = eventbridge_event(
    SERVICE_EVENT,
    {"eventName": "CreateAccountResult", "serviceEventDetails": {"createAccountStatus": {"state": "SUCCEEDED", "accountId": MEMBER_ID}}},
)
TAG_RESOURCE = eventbridge_event(
    API_CALL, {"eventName": "TagResource", "requestParameters": {"resourceId": MEMBER_ID, "tags": [{"key": "exclude", "value": "true"}]}}
)
CREATE_ACCOUNT_RESULT_FAILED = eventbridge_event(
    SERVICE_EVENT,
    {"eventName": "CreateAccountResult", "serviceEventDetails": {"createAccountStatus": {"state": "FAILED", "failureReason": "INTERNAL_FAILURE"}}},
)
TAG_RESOURCE_OU = eventbridge_event(
    API_CALL, {"eventName": "TagResource", "requestParameters": {"resourceId": "ou-ab12-cdefgh34", "tags": [{"key": "exclude", "value": "true"}]}}
)


@pytest.mark.parametrize("name", list(SOLUTIONS))
def test_accept_handshake_processes_the_member_account(name: str) -> None:
    """The ACCOUNT party of an accepted handshake is processed."""
    module, calls = load_handler(name)
    module.process_event_organizations(ACCEPT_HANDSHAKE)
    assert calls == [MEMBER_ID]


@pytest.mark.parametrize("name", list(SOLUTIONS))
def test_create_account_result_processes_the_new_account(name: str) -> None:
    """The account in a CreateAccountResult is processed."""
    module, calls = load_handler(name)
    module.process_event_organizations(CREATE_ACCOUNT_RESULT)
    assert calls == [MEMBER_ID]


@pytest.mark.parametrize("name", list(SOLUTIONS))
def test_failed_create_account_result_is_ignored(name: str) -> None:
    """A FAILED CreateAccountResult has no accountId, so the handler must skip it rather than raise KeyError."""
    module, calls = load_handler(name)
    module.process_event_organizations(CREATE_ACCOUNT_RESULT_FAILED)
    assert calls == []


@pytest.mark.parametrize("name", TAG_RESOURCE_SOLUTIONS)
def test_tag_resource_processes_the_tagged_account(name: str) -> None:
    """The tagged account in a TagResource is processed."""
    module, calls = load_handler(name)
    module.process_event_organizations(TAG_RESOURCE)
    assert calls == [MEMBER_ID]


@pytest.mark.parametrize("name", TAG_RESOURCE_SOLUTIONS)
def test_tag_resource_on_an_organizational_unit_is_ignored(name: str) -> None:
    """Roots, OUs and policies can be tagged too, and their IDs are not account IDs."""
    module, calls = load_handler(name)
    module.process_event_organizations(TAG_RESOURCE_OU)
    assert calls == []
