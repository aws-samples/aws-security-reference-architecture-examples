"""Unit tests for the Inspector ECR re-scan and EC2 scan mode settings (#300, PRs #302 and #278).

The values allowed by the configuration template must be valid in the inspector2 service model shipped with botocore and accepted by
the Lambda, and every other deploy path (main-ssm, easy setup, CfCT, Terraform) must allow the same values. A subset check against the
model keeps a botocore update that adds a value from failing CI; the new value then needs adding to the templates. The request built by
the Lambda is validated against the model, and the defaults are checked to send exactly the request that earlier versions sent.
No AWS calls are made.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import botocore.session
import pytest
from botocore.validate import ParamValidator

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from cfn_yaml import template_parameters  # noqa: E402
from lambda_module import load_lambda_module  # noqa: E402

REPO = Path(__file__).resolve().parents[2]
SRC = "aws_sra_examples/solutions/inspector/inspector_org/lambda/src"
SOLUTION = REPO / "aws_sra_examples/solutions/inspector/inspector_org"
CONFIGURATION_TEMPLATE = SOLUTION / "templates/sra-inspector-org-configuration.yaml"
MAIN_SSM_TEMPLATE = SOLUTION / "templates/sra-inspector-org-main-ssm.yaml"
EASY_SETUP_TEMPLATE = REPO / "aws_sra_examples/easy_setup/templates/sra-easy-setup.yaml"
CFN_TEMPLATES = [CONFIGURATION_TEMPLATE, MAIN_SSM_TEMPLATE, EASY_SETUP_TEMPLATE]
TERRAFORM = REPO / "aws_sra_examples/terraform"
TF_VARIABLE_FILES = [
    TERRAFORM / "solutions/variables.tf",
    TERRAFORM / "solutions/inspector/variables.tf",
    TERRAFORM / "solutions/inspector/configuration/variables.tf",
]

MODEL = botocore.session.get_session().get_service_model("inspector2")
UPDATE_CONFIGURATION: Any = MODEL.operation_model("UpdateConfiguration").input_shape
ECR = UPDATE_CONFIGURATION.members["ecrConfiguration"].members
EC2 = UPDATE_CONFIGURATION.members["ec2Configuration"].members

# CloudFormation parameter -> (Lambda environment variable, Terraform variable, service model enum, required)
SETTINGS = {
    "pEcrRescanDuration": ("ECR_SCAN_DURATION", "ecr_rescan_duration", ECR["rescanDuration"].enum, True),
    "pEcrPullDateRescanDuration": ("ECR_PULL_DATE_RESCAN_DURATION", "ecr_pull_date_rescan_duration", ECR["pullDateRescanDuration"].enum, False),
    "pEcrPullDateRescanMode": ("ECR_PULL_DATE_RESCAN_MODE", "ecr_pull_date_rescan_mode", ECR["pullDateRescanMode"].enum, False),
    "pEc2ScanMode": ("EC2_SCAN_MODE", "ec2_scan_mode", EC2["scanMode"].enum, False),
}
NEW_PARAMETERS = [name for name, (*_, required) in SETTINGS.items() if not required]
BASE_ENV = {
    "AWS_PARTITION": "aws",
    "CONFIGURATION_ROLE_NAME": "sra-inspector-configuration",
    "CONTROL_TOWER_REGIONS_ONLY": "true",
    "DELEGATED_ADMIN_ACCOUNT_ID": "111111111111",
    "MANAGEMENT_ACCOUNT_ID": "222222222222",
    "SNS_TOPIC_ARN": "arn:aws:sns:us-east-1:222222222222:sra-inspector-org-configuration",
    "SCAN_COMPONENTS": "ec2,ecr,lambda,lambda_code",
    "ECR_SCAN_DURATION": "LIFETIME",
    "ENABLED_REGIONS": "",
}


def allowed(values: set, required: bool) -> set:
    return values if required else values | {""}


def cfn_allowed_values(definition: list) -> tuple:
    text = "\n".join(definition)
    allowed_values = re.search(r"AllowedValues: \[(.*)\]", text)
    default = re.search(r"Default: (.*)", text)
    assert allowed_values and default
    return {value.strip().strip("'\"") for value in allowed_values.group(1).split(",")}, default.group(1).strip().strip("'\"")


# CloudFormation parameter -> values allowed by the configuration template, the reference for the other deploy paths
TEMPLATE_VALUES = {name: cfn_allowed_values(template_parameters(CONFIGURATION_TEMPLATE)[name])[0] for name in SETTINGS}


def test_configuration_template_values_are_valid_service_values() -> None:
    for name, (_, _, values, required) in SETTINGS.items():
        assert TEMPLATE_VALUES[name] <= allowed(set(values), required), name
        assert required or "" in TEMPLATE_VALUES[name], f"{name} must allow '' (not sent) so existing stacks keep their behavior"
    # The issue (#300) asked for every value the API accepts; this holds for the locked botocore.
    assert TEMPLATE_VALUES["pEcrRescanDuration"] >= {"DAYS_3", "DAYS_7", "DAYS_14", "DAYS_30", "DAYS_60", "DAYS_90", "DAYS_180", "LIFETIME"}
    assert "LIFETIME" not in TEMPLATE_VALUES["pEcrPullDateRescanDuration"], "pullDateRescanDuration has no LIFETIME value (PR #302)"


@pytest.fixture(scope="module")
def inspector() -> ModuleType:
    return load_lambda_module(SRC, "inspector", "sra_inspector_org_inspector_scan_configuration")


@pytest.fixture(scope="module")
def app() -> ModuleType:
    return load_lambda_module(SRC, "app", "sra_inspector_org_app_scan_configuration")


def validate_request(request: dict) -> None:
    report = ParamValidator().validate(request, UPDATE_CONFIGURATION)
    assert not report.has_errors(), report.generate_report()


def test_defaults_send_the_request_earlier_versions_sent(inspector: ModuleType) -> None:
    assert inspector.build_scan_configuration("LIFETIME") == {"ecrConfiguration": {"rescanDuration": "LIFETIME"}}
    assert inspector.build_scan_configuration("DAYS_30", "", "", "") == {"ecrConfiguration": {"rescanDuration": "DAYS_30"}}


def test_all_settings_are_sent_in_the_service_model_shape(inspector: ModuleType) -> None:
    request = inspector.build_scan_configuration("DAYS_14", "DAYS_7", "LAST_PULL_DATE", "EC2_HYBRID")
    assert request == {
        "ecrConfiguration": {"rescanDuration": "DAYS_14", "pullDateRescanDuration": "DAYS_7", "pullDateRescanMode": "LAST_PULL_DATE"},
        "ec2Configuration": {"scanMode": "EC2_HYBRID"},
    }
    validate_request(request)


def test_ec2_scan_mode_alone_does_not_add_ecr_pull_settings(inspector: ModuleType) -> None:
    request = inspector.build_scan_configuration("LIFETIME", ec2_scan_mode="EC2_SSM_AGENT_BASED")
    assert request == {"ecrConfiguration": {"rescanDuration": "LIFETIME"}, "ec2Configuration": {"scanMode": "EC2_SSM_AGENT_BASED"}}
    validate_request(request)


def test_set_scan_configuration_passes_the_request_to_update_configuration(inspector: ModuleType, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list = []

    class FakeInspector2:
        meta = type("Meta", (), {"region_name": "us-east-1"})

        def update_configuration(self, **kwargs: dict) -> dict:
            calls.append(kwargs)
            return {}

    class FakeSession:
        region_name = "us-east-1"

        def client(self, service: str, region: str) -> FakeInspector2:
            assert (service, region) == ("inspector2", "us-east-1")
            return FakeInspector2()

    monkeypatch.setattr(inspector.common, "assume_role", lambda *args: FakeSession())
    request = inspector.build_scan_configuration("DAYS_90", "DAYS_30")
    inspector.set_scan_configuration("us-east-1", "sra-inspector-configuration", "111111111111", request)
    assert calls == [{"ecrConfiguration": {"rescanDuration": "DAYS_90", "pullDateRescanDuration": "DAYS_30"}}]


def test_environment_without_the_new_variables_is_still_valid(app: ModuleType, monkeypatch: pytest.MonkeyPatch) -> None:
    """A Lambda environment from before the new settings (or with them empty) validates, and the settings are not sent."""
    for name in BASE_ENV:
        monkeypatch.setenv(name, BASE_ENV[name])
    for env, *_ in SETTINGS.values():
        if env != "ECR_SCAN_DURATION":
            monkeypatch.delenv(env, raising=False)
    params = app.get_validated_parameters({})
    assert {key: params[key] for key in ("ECR_PULL_DATE_RESCAN_DURATION", "ECR_PULL_DATE_RESCAN_MODE", "EC2_SCAN_MODE")} == dict.fromkeys(
        ("ECR_PULL_DATE_RESCAN_DURATION", "ECR_PULL_DATE_RESCAN_MODE", "EC2_SCAN_MODE"), ""
    )
    for env in ("ECR_PULL_DATE_RESCAN_DURATION", "ECR_PULL_DATE_RESCAN_MODE", "EC2_SCAN_MODE"):
        monkeypatch.setenv(env, "")
    assert app.get_validated_parameters({})["EC2_SCAN_MODE"] == ""


@pytest.mark.parametrize("parameter", list(SETTINGS))
def test_lambda_accepts_every_template_value_and_rejects_others(app: ModuleType, monkeypatch: pytest.MonkeyPatch, parameter: str) -> None:
    env, _, _, required = SETTINGS[parameter]
    values = TEMPLATE_VALUES[parameter]
    for name in BASE_ENV:
        monkeypatch.setenv(name, BASE_ENV[name])
    for value in values:
        monkeypatch.setenv(env, value)
        assert app.get_validated_parameters({})[env] == value
    rejected = ["DAYS_1", "days_30", "LIFETIME_", "EC2_AGENTLESS", "LAST_SCAN_DATE"]
    rejected += ([""] if required else []) + (["LIFETIME"] if "LIFETIME" not in values else [])
    for value in rejected:
        monkeypatch.setenv(env, value)
        with pytest.raises(ValueError):
            app.get_validated_parameters({})


def test_sns_configure_event_applies_the_configured_settings(app: ModuleType, monkeypatch: pytest.MonkeyPatch) -> None:
    for name in BASE_ENV:
        monkeypatch.setenv(name, BASE_ENV[name])
    monkeypatch.setenv("ECR_PULL_DATE_RESCAN_DURATION", "DAYS_60")
    monkeypatch.setenv("ECR_PULL_DATE_RESCAN_MODE", "LAST_IN_USE_AT")
    monkeypatch.setenv("EC2_SCAN_MODE", "EC2_HYBRID")
    calls: list = []
    monkeypatch.setattr(app, "setup_inspector_in_region", lambda *args: calls.append(args))
    message = {"Action": "configure", "Region": "us-east-1", "Accounts": []}
    app.process_event_sns({"Records": [{"EventSource": "aws:sns", "Sns": {"Message": json.dumps(message)}}]})
    assert len(calls) == 1
    assert calls[0][-1] == {
        "ecrConfiguration": {"rescanDuration": "LIFETIME", "pullDateRescanDuration": "DAYS_60", "pullDateRescanMode": "LAST_IN_USE_AT"},
        "ec2Configuration": {"scanMode": "EC2_HYBRID"},
    }


@pytest.mark.parametrize("template", CFN_TEMPLATES, ids=lambda path: path.name)
def test_cfn_allowed_values_and_defaults_match(template: Path) -> None:
    parameters = template_parameters(template)
    for name, (*_, required) in SETTINGS.items():
        allowed_values, default = cfn_allowed_values(parameters[name])
        assert allowed_values == TEMPLATE_VALUES[name], f"{template.name} {name}"
        assert default == ("LIFETIME" if required else ""), f"{template.name} {name} default changes the behavior of existing stacks"


def test_configuration_template_passes_the_settings_to_the_lambda_and_custom_resource() -> None:
    text = CONFIGURATION_TEMPLATE.read_text()
    for name, (env, *_) in SETTINGS.items():
        # once in the function environment, once in the custom resource properties (a change there re-runs the configuration)
        assert len(re.findall(rf"^ +{env}: !Ref {name}$", text, re.M)) == 2, name


@pytest.mark.parametrize("template", [MAIN_SSM_TEMPLATE, EASY_SETUP_TEMPLATE], ids=lambda path: path.name)
def test_parent_templates_pass_the_settings_to_the_nested_stack(template: Path) -> None:
    text = template.read_text()
    for name in SETTINGS:
        assert re.search(rf"^        {name}: !Ref {name}$", text, re.M), f"{template.name} does not pass {name}"


def test_cfct_parameters_are_present_and_allowed() -> None:
    manifests = [
        SOLUTION / "customizations_for_aws_control_tower/manifest.yaml",
        REPO / "aws_sra_examples/easy_setup/customizations_for_aws_control_tower/manifest.yaml",
    ]
    for manifest in manifests:
        text = manifest.read_text()
        for name in SETTINGS:
            found = re.findall(rf"- parameter_key: {name}\n +parameter_value: (.*)", text)
            assert len(found) == 1, f"{manifest} {name}"
            assert found[0].strip().strip("'\"") in TEMPLATE_VALUES[name]
    parameters = json.loads((SOLUTION / "customizations_for_aws_control_tower/parameters/sra-inspector-org-main-ssm.json").read_text())
    keys = [parameter["ParameterKey"] for parameter in parameters]
    for name in SETTINGS:
        assert keys.count(name) == 1, name
        assert next(p["ParameterValue"] for p in parameters if p["ParameterKey"] == name) in TEMPLATE_VALUES[name]


@pytest.mark.parametrize("path", TF_VARIABLE_FILES, ids=lambda path: str(path.relative_to(TERRAFORM)))
def test_terraform_validation_matches_the_templates(path: Path) -> None:
    text = path.read_text()
    for name, (_, tf_var, _, required) in SETTINGS.items():
        block = re.search(rf'variable "{tf_var}" \{{\n(.*?)\n\}}\n', text, re.S)
        assert block, f"{tf_var} missing in {path}"
        if required and path != TF_VARIABLE_FILES[0]:
            continue  # ecr_rescan_duration is validated where users set it, the root solutions module
        condition = re.search(rf"condition\s+=\s+contains\(\[(.*?)\], var\.{tf_var}\)", block.group(1))
        assert condition, f"{tf_var} in {path} has no contains() validation"
        assert set(re.findall(r'"([^"]*)"', condition.group(1))) == TEMPLATE_VALUES[name], f"{tf_var} in {path}"


def test_terraform_wires_the_settings_to_the_lambda() -> None:
    lambda_tf = (TERRAFORM / "solutions/inspector/configuration/main.tf").read_text()
    invoke_tf = (TERRAFORM / "solutions/inspector/configuration/invoke.tf").read_text()
    root_main = (TERRAFORM / "solutions/main.tf").read_text()
    inspector_main = (TERRAFORM / "solutions/inspector/main.tf").read_text()
    config_tfvars_template = (TERRAFORM / "common/main.tf").read_text()
    for env, tf_var, _, _ in SETTINGS.values():
        assert re.search(rf"^ +{env} += var\.{tf_var}$", lambda_tf, re.M), env
        # The Lambda reads its environment, but a changed invocation input is what re-invokes it after a setting changes.
        assert len(re.findall(rf'"{env}" : "\$\{{var\.{tf_var}\}}"', invoke_tf)) == 2, env
        for text in (root_main, inspector_main):
            assert re.search(rf"^ +{tf_var} += var\.{tf_var}$", text, re.M), tf_var
        assert re.search(rf"^ +{tf_var} += ", config_tfvars_template, re.M), tf_var
