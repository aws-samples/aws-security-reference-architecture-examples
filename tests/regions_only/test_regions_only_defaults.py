"""Every "only the governed regions" switch defaults to true, on every deploy path (issue #313).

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


def test_switches_found() -> None:
    """Positive control, so a parser miss fails here instead of skipping everything."""
    assert len(DEFAULTS) >= 26
    assert len(MANIFESTS) >= 8
    assert len(PARAMETER_FILES) >= 8


@pytest.mark.parametrize(("template", "name", "default"), DEFAULTS, ids=[f"{t}:{n}" for t, n, _ in DEFAULTS])
def test_template_default_is_true(template: str, name: str, default: list) -> None:
    """Each template's default is true."""
    assert default in (["true"], ["'true'"]), f"{template}: {name} defaults to {default}"


@pytest.mark.parametrize(("manifest", "value"), MANIFESTS, ids=[m for m, _ in MANIFESTS])
def test_manifest_value_is_true(manifest: str, value: str) -> None:
    """Each CfCT manifest passes true."""
    assert value == "true", f"{manifest}: passes {value}"


@pytest.mark.parametrize(("parameters_file", "name", "value"), PARAMETER_FILES, ids=[f"{f}:{n}" for f, n, _ in PARAMETER_FILES])
def test_cfct_parameters_file_value_is_true(parameters_file: str, name: str, value: str) -> None:
    """Each CfCT parameters file passes true (CfCT can deploy from these instead of the manifest)."""
    assert value == "true", f"{parameters_file}: {name} passes {value}"
