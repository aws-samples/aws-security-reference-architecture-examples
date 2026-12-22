"""Static check: IAM policies don't list these five action names, which IAM doesn't define.

IAM ignores an unknown action, so these entries grant nothing; they only mislead reviewers into thinking a
permission is granted. Each one is authorized by a different, real action, which the same statements already
list (Service Authorization Reference):
  sns:PublishBatch                              -> sns:Publish
  s3:PutBucketEncryption, s3:SetBucketEncryption -> s3:PutEncryptionConfiguration
  s3:HeadObject                                 -> s3:GetObject
  s3:ListObjectVersions                         -> s3:ListBucketVersions
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2] / "aws_sra_examples"
NOT_IAM_ACTIONS = ("sns:PublishBatch", "s3:PutBucketEncryption", "s3:SetBucketEncryption", "s3:HeadObject", "s3:ListObjectVersions")
POLICY_FILES = sorted([*ROOT.rglob("*.yaml"), *ROOT.rglob("*.tf"), *ROOT.rglob("*.json")])
# A policy entry: a YAML list item, a quoted string in an HCL/JSON list, or a single action after an
# Action key. Python sources aren't scanned, which is what keeps log strings such as
# {"API_Call": "sns:PublishBatch", ...} out; an inline ZipFile Lambda in a template would be matched.
ENTRY = re.compile(
    r"""(^\s*-\s*['"]?(?P<yaml>[\w-]+:\w+)['"]?\s*$)"""
    r"""|(["'](?P<quoted>[\w-]+:\w+)["']\s*[,\]])"""
    r"""|(\bAction["']?\s*[:=]\s*["']?(?P<single>[\w-]+:\w+)["']?\s*(?:$|[,}]))""",
    re.M,
)


def test_policy_files_found() -> None:
    assert len(POLICY_FILES) > 100


def _matched_actions(match: re.Match) -> set[str]:
    """The action names a match carries, lowercased: IAM compares action names case-insensitively."""
    return {(match.group(group) or "").lower() for group in ("yaml", "quoted", "single")}


@pytest.mark.parametrize("action", NOT_IAM_ACTIONS)
def test_no_policy_lists_a_non_iam_action(action: str) -> None:
    found = [
        f"{path.relative_to(ROOT)}:{text.count(chr(10), 0, match.start()) + 1}"
        for path in POLICY_FILES
        for text in [path.read_text(errors="ignore")]
        for match in ENTRY.finditer(text)
        if action.lower() in _matched_actions(match)
    ]
    assert not found, f"{action} is not an IAM action; remove it (the real action is listed in this module's docstring): {found}"
