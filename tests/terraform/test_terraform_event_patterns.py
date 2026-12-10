"""Static check: Terraform EventBridge event patterns use the `detail-type` field name (no AWS calls are made).

EventBridge matches pattern keys against event field names. Events carry `detail-type`, so a
pattern written with the HCL-friendly key `detail_type` asks for a field that no event has,
and the rule never matches. In `jsonencode`, the hyphenated key must be quoted:
`"detail-type" = [...]`.

An Organizations pattern must also list the detail-type of each eventName it matches:
CreateAccountResult arrives as "AWS Service Event via CloudTrail", while API calls such as
AcceptHandshake arrive as "AWS API Call via CloudTrail".
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tf_hcl import block, list_values  # noqa: E402

TERRAFORM = Path(__file__).resolve().parents[2] / "aws_sra_examples/terraform"
SERVICE_EVENT_NAMES = {"CreateAccountResult"}
RULE_HEADER = re.compile(r'^resource "aws_cloudwatch_event_rule" "(\w+)" \{$', re.M)


def event_patterns() -> list:
    """Return (file, rule name, event_pattern text) for every event rule that has an event_pattern (schedule rules have none)."""
    found = []
    for path in sorted(TERRAFORM.rglob("*.tf")):
        for name in RULE_HEADER.findall(path.read_text()):
            body = block(path, f'resource "aws_cloudwatch_event_rule" "{name}"')
            if "event_pattern" in body:
                found.append((str(path.relative_to(TERRAFORM)), name, body[body.index("event_pattern") :]))
    return found


PATTERNS = event_patterns()


def detail_types(pattern: str) -> list:
    """Return the values of the quoted `"detail-type"` key, or [] when it is absent."""
    match = re.search(r'"detail-type"\s*=\s*\[(.*?)\]', pattern, re.S)
    return re.findall(r'"([^"]*)"', match.group(1)) if match else []


def test_event_patterns_found() -> None:
    """Positive control: every event rule with an event_pattern is parsed."""
    expected = sum(len(re.findall(r"^\s*event_pattern\s*=", path.read_text(), re.M)) for path in TERRAFORM.rglob("*.tf"))
    assert len(PATTERNS) == expected >= 3


@pytest.mark.parametrize(("path", "rule", "pattern"), PATTERNS, ids=[f"{p[0]}:{p[1]}" for p in PATTERNS])
def test_pattern_uses_detail_type_field_name(path: str, rule: str, pattern: str) -> None:
    """The pattern filters on the event field `detail-type`, never on `detail_type`."""
    assert not re.search(r"\bdetail_type\b", pattern), f"{path}:{rule} uses detail_type, which never matches an event"
    assert detail_types(pattern), f"{path}:{rule} has no detail-type"


ORGANIZATIONS = [p for p in PATTERNS if "aws.organizations" in p[2]]


@pytest.mark.parametrize(("path", "rule", "pattern"), ORGANIZATIONS, ids=[f"{p[0]}:{p[1]}" for p in ORGANIZATIONS])
def test_organizations_pattern_lists_detail_type_for_every_event_name(path: str, rule: str, pattern: str) -> None:
    """An Organizations pattern lists the detail-type of each eventName it matches."""
    names = list_values(pattern, "eventName")
    required = {"AWS Service Event via CloudTrail" if name in SERVICE_EVENT_NAMES else "AWS API Call via CloudTrail" for name in names}
    assert names, f"{path}:{rule} has no eventName"
    assert required <= set(detail_types(pattern)), f"{path}:{rule} eventNames {names} need {sorted(required)}, has {detail_types(pattern)}"
