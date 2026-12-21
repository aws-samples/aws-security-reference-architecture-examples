"""Every "only the governed regions" switch is true on every deploy path (issue #313).

Deploy paths checked: CloudFormation template defaults, literal values that a template passes to a nested
stack or StackSet, CfCT manifests, CfCT parameters files, and Terraform variable defaults and literal values.

The governed regions come from AWS Control Tower or, without it, from the Common Prerequisites
solution, so `true` works in both environments. A solution whose default is `false` silently
deploys to every enabled region instead, unlike the rest of SRA.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from cfn_yaml import template_parameters, values  # noqa: E402

REPO = Path(__file__).resolve().parents[2]
ROOT = REPO / "aws_sra_examples"
SWITCH = re.compile(r"^p\w*(ControlTowerRegionsOnly|GovernedRegionsOnly|CommonPrerequisitesRegionsOnly)$")


def template_defaults() -> list:
    """(template, parameter, default) for every regions-only parameter in a CloudFormation template."""
    found = []
    for path in sorted(ROOT.glob("**/templates/*.yaml")):
        if "Parameters:" not in path.read_text().splitlines():
            continue
        for name, lines in template_parameters(path).items():
            if SWITCH.match(name):
                found.append((str(path.relative_to(REPO)), name, values(lines, "Default")))
    return found


def resource_literals() -> list:
    """(template, line number, parameter, value) for every literal value a template passes to a regions-only switch.

    Covers nested-stack ``Parameters`` maps (``pX: value``) and StackSet ``ParameterKey``/``ParameterValue`` pairs
    under ``Resources``. A value that starts with ``!`` or is a ``Ref`` map is not a literal and is skipped.
    """
    found = []
    for path in sorted(ROOT.glob("**/templates/*.yaml")):
        lines = path.read_text().splitlines()
        in_resources = False
        for index, line in enumerate(lines):
            if re.match(r"^\S", line):
                in_resources = line.startswith("Resources:")
                continue
            if not in_resources or line.lstrip().startswith("#"):
                continue
            mapped = re.match(r"^\s+(p\w+):\s*(\S.*?)\s*(#.*)?$", line)
            if mapped and SWITCH.match(mapped.group(1)) and not mapped.group(2).startswith(("!", "{")):
                found.append((str(path.relative_to(REPO)), index + 1, mapped.group(1), mapped.group(2).strip("'\"")))
            key = re.match(r"^\s*-?\s*ParameterKey:\s*['\"]?(\w+)", line)
            if key and SWITCH.match(key.group(1)) and index + 1 < len(lines):
                value = re.match(r"^\s*ParameterValue:\s*(\S.*?)\s*(#.*)?$", lines[index + 1])
                if value and not value.group(1).startswith(("!", "{")):
                    found.append((str(path.relative_to(REPO)), index + 2, key.group(1), value.group(1).strip("'\"")))
    return found


def terraform_values() -> list:
    """(file, name, value) for every regions-only Terraform variable default and every literal value passed."""
    found = []
    for path in sorted((ROOT / "terraform").glob("**/*.tf")):
        text = path.read_text()
        for name, body in re.findall(r'variable\s+"(\w*regions_only)"\s*\{(.*?)\n\}', text, re.S):
            default = re.search(r'^\s*default\s*=\s*"?(\w+)"?', body, re.M)
            if default:
                found.append((str(path.relative_to(REPO)), name, default.group(1)))
        for name, value in re.findall(r'^\s*(\w*regions_only)\s*=\s*"?(\w+)"?\s*$', text, re.M):
            found.append((str(path.relative_to(REPO)), name, value))
    return found


def manifest_values() -> list:
    """(manifest, value) for every regions-only parameter_value in a CfCT manifest."""
    found = []
    for path in sorted(ROOT.glob("**/customizations_for_aws_control_tower/manifest.yaml")):
        lines = path.read_text().splitlines()
        for index, line in enumerate(lines):
            key = re.match(r"^\s*-?\s*parameter_key:\s*['\"]?(\w+)", line)
            if key and SWITCH.match(key.group(1)) and not line.lstrip().startswith("#"):
                value = re.match(r"^\s*parameter_value:\s*['\"]?(\w+)", lines[index + 1])
                found.append((str(path.relative_to(REPO)), value.group(1) if value else lines[index + 1].strip()))
    return found


def parameter_file_values() -> list:
    """(parameters file, key, value) for every regions-only ParameterValue in a CfCT parameters JSON file."""
    found = []
    for path in sorted(ROOT.glob("**/customizations_for_aws_control_tower/parameters/*.json")):
        for entry in json.loads(path.read_text()):
            if SWITCH.match(entry.get("ParameterKey", "")):
                found.append((str(path.relative_to(REPO)), entry["ParameterKey"], entry.get("ParameterValue")))
    return found


DEFAULTS = template_defaults()
MANIFESTS = manifest_values()
PARAMETER_FILES = parameter_file_values()
RESOURCE_LITERALS = resource_literals()
TERRAFORM = terraform_values()


def test_switches_found() -> None:
    """Positive control, so a parser miss fails here instead of skipping everything."""
    assert len(DEFAULTS) >= 26
    assert len(MANIFESTS) >= 8
    assert len(PARAMETER_FILES) >= 8
    assert len(TERRAFORM) >= 11


@pytest.mark.parametrize(("template", "name", "default"), DEFAULTS, ids=[f"{t}:{n}" for t, n, _ in DEFAULTS])
def test_template_default_is_true(template: str, name: str, default: list) -> None:
    """Each template's default is true."""
    assert default == ["true"], f"{template}: {name} defaults to {default}"


@pytest.mark.parametrize(("manifest", "value"), MANIFESTS, ids=[m for m, _ in MANIFESTS])
def test_manifest_value_is_true(manifest: str, value: str) -> None:
    """Each CfCT manifest passes true."""
    assert value == "true", f"{manifest}: passes {value}"


@pytest.mark.parametrize(("parameters_file", "name", "value"), PARAMETER_FILES, ids=[f"{f}:{n}" for f, n, _ in PARAMETER_FILES])
def test_cfct_parameters_file_value_is_true(parameters_file: str, name: str, value: str) -> None:
    """Each CfCT parameters file passes true (CfCT can deploy from these instead of the manifest)."""
    assert value == "true", f"{parameters_file}: {name} passes {value}"


def test_no_literal_false_passed_to_a_switch() -> None:
    """A parent template that passes a literal false overrides the child's true default."""
    offenders = [f"{t}:{n}: {p} = {v}" for t, n, p, v in RESOURCE_LITERALS if v.lower() == "false"]
    assert not offenders, offenders


@pytest.mark.parametrize(("path", "name", "value"), TERRAFORM, ids=[f"{p}:{n}" for p, n, _ in TERRAFORM])
def test_terraform_value_is_true(path: str, name: str, value: str) -> None:
    """Each Terraform default and literal value is true."""
    assert value == "true", f"{path}: {name} is {value}"
