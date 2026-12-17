"""Static checks on the Customizations for Control Tower (CfCT) parameter files and manifests.

A CfCT parameter file entry overrides the template's default. Giving an empty value to a parameter of type
AWS::SSM::Parameter::Value<...> replaces the SSM parameter name with '', so CloudFormation fails with
"Parameter ... should either have input value or default value" (issue #223).
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from cfn_yaml import template_parameters  # noqa: E402

SOLUTIONS = Path(__file__).resolve().parents[2] / "aws_sra_examples" / "solutions"
PARAMETER_FILES = sorted(SOLUTIONS.rglob("customizations_for_aws_control_tower/parameters/*.json"))
MANIFESTS = sorted(SOLUTIONS.rglob("customizations_for_aws_control_tower/manifest.yaml"))


def is_ssm_typed(definition: list) -> bool:
    return any("Type: AWS::SSM::Parameter::Value" in line for line in definition)


def manifest_template_files(manifest: Path) -> list:
    """Return the CloudFormation template file names that the manifest's resources deploy."""
    return re.findall(r"^\s*resource_file:\s*templates/(\S+\.yaml)", manifest.read_text(), re.M)


def template_for_parameter_file(parameter_file: Path) -> Path:
    """Find the template the parameter file belongs to: the template the solution's manifest deploys under the same name."""
    templates = parameter_file.parents[2] / "templates"
    same_name = templates / f"{parameter_file.stem}.yaml"
    if same_name.exists():
        return same_name
    manifest = parameter_file.parents[1] / "manifest.yaml"
    deployed = [templates / name for name in manifest_template_files(manifest) if (templates / name).exists()]
    assert len(deployed) == 1, f"cannot match {parameter_file} to a template"
    return deployed[0]


def test_parameter_files_found() -> None:
    assert len(PARAMETER_FILES) > 10


@pytest.mark.parametrize("parameter_file", PARAMETER_FILES, ids=lambda path: path.name)
def test_parameter_file_does_not_blank_ssm_parameters(parameter_file: Path) -> None:
    parameters = template_parameters(template_for_parameter_file(parameter_file))
    for entry in json.loads(parameter_file.read_text()):
        key, value = entry["ParameterKey"], entry["ParameterValue"]
        assert key in parameters, f"{parameter_file.name}: {key} is not a parameter of the template"
        assert not (value == "" and is_ssm_typed(parameters[key])), (
            f"{parameter_file.name}: {key} is an SSM parameter type; an empty value overrides its default SSM parameter name. Remove the entry."
        )


@pytest.mark.parametrize("manifest", MANIFESTS, ids=lambda path: str(path.parent.parent.relative_to(SOLUTIONS)))
def test_manifest_resource_files_exist(manifest: Path) -> None:
    templates = manifest.parent.parent / "templates"
    for name in manifest_template_files(manifest):
        assert (templates / name).exists(), f"{manifest}: resource_file templates/{name} does not exist in {templates}"


def manifest_parameters(manifest: Path) -> list:
    """(resource_file, key, value) for every parameter_key/parameter_value pair in the manifest, in file order."""
    found, resource_file, key = [], "", None
    for line in manifest.read_text().splitlines():
        if line.lstrip().startswith("#"):
            continue
        if match := re.match(r"^\s*resource_file:\s*(\S+)", line):
            resource_file = match.group(1)
        elif match := re.match(r"^\s*-?\s*parameter_key:\s*['\"]?([\w-]+)", line):
            key = match.group(1)
        elif (match := re.match(r"^\s*parameter_value:\s*(.*?)\s*$", line)) and key:
            found.append((resource_file, key, match.group(1).strip("'\"")))
            key = None
    return found


@pytest.mark.parametrize("manifest", MANIFESTS, ids=lambda path: str(path.parent.parent.relative_to(SOLUTIONS)))
def test_manifest_parameters_exist_and_do_not_blank_ssm_parameters(manifest: Path) -> None:
    entries = manifest_parameters(manifest)
    assert entries, f"positive control: no parameters parsed from {manifest}"
    for resource_file, key, value in entries:
        parameters = template_parameters(manifest.parent.parent / resource_file)
        assert key in parameters, f"{manifest}: {key} is not a parameter of {resource_file}"
        assert not (value == "" and is_ssm_typed(parameters[key])), f"{manifest}: {key} blanks an SSM parameter type in {resource_file}"
