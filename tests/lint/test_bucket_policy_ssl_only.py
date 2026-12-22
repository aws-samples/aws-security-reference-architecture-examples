"""Static check: each bucket policy's SSL-only Deny statement has the shape the Control Tower CT.S3.PR.8 rule accepts (issue #208).

The CT.S3.PR.8 Guard rule (s3_bucket_policy_ssl_requests_only_check) only accepts a statement that denies Principal '*' the actions
's3:*' when aws:SecureTransport is 'false', on Resource '*', literal bucket ARNs, or the bucket referenced with list-form
!GetAtt [Bucket, Arn] plus !Join ['', [!GetAtt [Bucket, Arn], '/*']]. A !Sub-built ARN is equivalent at deploy time but fails a
template scan with the rule.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from cfn_yaml import child_block  # noqa: E402

SOLUTIONS = Path(__file__).resolve().parents[2] / "aws_sra_examples" / "solutions"
TEMPLATES = sorted(path for path in SOLUTIONS.rglob("*.yaml") if "Type: AWS::S3::BucketPolicy" in path.read_text())


def ssl_statements(path: Path) -> list:
    """Return the text of each Deny statement in the file that has an aws:SecureTransport condition."""
    lines = path.read_text().splitlines()
    statements = []
    for index, line in enumerate(lines):
        if re.match(r"\s+- Sid: ", line):
            body = "\n".join([line, *child_block(lines, index)])
            if "aws:SecureTransport" in body and re.search(r"Effect: Deny", body):
                statements.append(body)
    return statements


def test_templates_found() -> None:
    assert len(TEMPLATES) >= 6


@pytest.mark.parametrize("template", TEMPLATES, ids=lambda path: path.name)
def test_ssl_only_statement_matches_ct_s3_pr_8(template: Path) -> None:
    statements = ssl_statements(template)
    assert len(statements) == 1, f"{template.name}: expected one SSL-only Deny statement, found {len(statements)}"
    statement = statements[0]
    assert re.search(r"Action: '?s3:\*'?\s*$", statement, re.M), f"{template.name}: Action must be s3:*"
    assert re.search(r"Principal: '\*'\s*$", statement, re.M), f"{template.name}: Principal must be '*'"
    assert re.search(r"aws:SecureTransport: 'false'\s*$", statement, re.M), f"{template.name}: aws:SecureTransport must be the string 'false'"
    bucket = re.search(r"- !GetAtt \[(\w+), Arn\]\s*$", statement, re.M)
    assert bucket, f"{template.name}: Resource must reference the bucket with list-form !GetAtt [Bucket, Arn]"
    assert f"- !Join ['', [!GetAtt [{bucket.group(1)}, Arn], '/*']]" in statement, f"{template.name}: Resource must include the bucket objects"
