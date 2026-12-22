"""config_org: a custom delivery bucket prefix must reach the configuration Lambda.

The configuration stack builds the Lambda's S3_BUCKET_NAME from its own pConfigOrgDeliveryBucketPrefix.
If main-ssm doesn't pass the parameter, that stack uses its default prefix, so with a custom prefix
PutDeliveryChannel targets a bucket that doesn't exist (NoSuchBucket, logged only at INFO) while the
stack still succeeds.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from cfn_yaml import child_block, file_block, values  # noqa: E402

TEMPLATES = Path(__file__).resolve().parents[2] / "aws_sra_examples/solutions/config/config_org/templates"


def test_main_ssm_passes_the_prefix_to_the_configuration_stack() -> None:
    """rConfigConfigurationStack passes pConfigOrgDeliveryBucketPrefix through unchanged."""
    resource = file_block(TEMPLATES / "sra-config-org-main-ssm.yaml", "  rConfigConfigurationStack:")
    index = next(i for i, line in enumerate(resource) if line.strip() == "Parameters:")
    assert values(child_block(resource, index), "pConfigOrgDeliveryBucketPrefix") == ["!Ref pConfigOrgDeliveryBucketPrefix"]


def test_configuration_lambda_bucket_name_uses_the_prefix() -> None:
    """The Lambda's S3_BUCKET_NAME is built from the passed prefix (positive control for the test above)."""
    text = (TEMPLATES / "sra-config-org-configuration.yaml").read_text()
    assert "S3_BUCKET_NAME: !Sub ${pConfigOrgDeliveryBucketPrefix}-${pLogArchiveAccountId}-${pHomeRegion}" in text


def test_a_bucket_name_change_reruns_the_configuration() -> None:
    """The custom resource carries S3_BUCKET_NAME, so changing the prefix sends it an Update and existing delivery channels are set again."""
    resource = file_block(TEMPLATES / "sra-config-org-configuration.yaml", "  rConfigOrgLambdaCustomResource:")
    index = next(i for i, line in enumerate(resource) if line.strip() == "Properties:")
    assert values(child_block(resource, index), "S3_BUCKET_NAME") == ["!Sub ${pConfigOrgDeliveryBucketPrefix}-${pLogArchiveAccountId}-${pHomeRegion}"]
