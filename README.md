# AWS Security Reference Architecture Examples

<!-- markdownlint-disable MD033 -->

**Now available:** [Security Architect Agent for AWS (SA3)](https://github.com/awslabs/security-architect-agent) is an MCP server for Kiro and Claude Code that assesses your AWS Organization against the AWS SRA and turns a natural-language security intent into an architecture design and implementation plan. Setup deploys IAM roles and a knowledge base stack in your account; see the SA3 repository for supported services and setup.

## Introduction

This repository contains code to deploy AWS security services in an `AWS Organizations` multi-account environment, with or without an `AWS Control Tower` landing zone, following the
[AWS Security Reference Architecture](https://docs.aws.amazon.com/prescriptive-guidance/latest/security-reference-architecture/) (AWS SRA). The AWS SRA is a holistic set of guidelines for deploying the full complement of AWS security services in a
multi-account environment.

The service configurations and resources (for example IAM roles and policies) deployed by these templates are deliberately restrictive. They illustrate an implementation pattern rather than a complete solution; tailor them to your environment and
security needs.

Solutions are deployed with AWS CloudFormation (StackSets or Customizations for AWS Control Tower) and, for a subset, with [Terraform](aws_sra_examples/terraform).

## Getting started

### Before you begin

- `AWS Organizations` is always required. The `Security Tooling` (Audit) and `Log Archive` accounts must exist, though they may be named differently in your environment. An OU structure aligned with the
  [AWS SRA design guidance](https://docs.aws.amazon.com/prescriptive-guidance/latest/security-reference-architecture/architecture.html) is recommended.
- Existing environments may need existing service configurations removed before deploying.
- **AWS Control Tower 4.0 and later:** the AWS Config and AWS CloudTrail integrations are optional in the landing zone. Enable **both** in your landing zone settings before deploying AWS SRA; solutions that rely on Control Tower–managed Config or
  CloudTrail will not function correctly without them.

### Easy Setup (recommended)

Easy Setup packages, stages, and deploys the common prerequisites and every selected AWS SRA solution in one step, which reduces the chance of missing a manual step.

| AWS Control Tower environment | AWS Organizations environment (no Control Tower) |
| :---: | :---: |
| ![Easy setup process in AWS Control Tower](./aws_sra_examples/docs/artifacts/easy-setup-process.png) | ![Easy setup process in AWS Organizations](./aws_sra_examples/docs/artifacts/organizations-setup-process.png) |

1. Set up [AWS Control Tower](https://docs.aws.amazon.com/controltower/latest/userguide/getting-started-with-control-tower.html) or [AWS Organizations](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_getting-started.html) as
   described in [Before you begin](#before-you-begin).
2. Choose a deployment method:
   - CloudFormation StackSets/Stacks: [Easy Setup CloudFormation instructions](./aws_sra_examples/easy_setup#cloudformation-implementation-instructions)
   - Customizations for AWS Control Tower (CfCT), Control Tower only: [Easy Setup CfCT instructions](./aws_sra_examples/easy_setup#customizations-for-control-tower-implementation-instructions). Deploy the `AWSControlTowerExecution` role into
     the management account first.
3. Use the Easy Setup template parameters to choose which solutions to deploy. You can change the selection later with a stack update.

See the [AWS SRA Easy Setup](./aws_sra_examples/easy_setup) page for details.

### Manual setup

![Manual install process](./aws_sra_examples/docs/artifacts/where-to-start-process.png)

1. Set up AWS Control Tower or AWS Organizations as described in [Before you begin](#before-you-begin).
2. Deploy the [Common Prerequisites](aws_sra_examples/solutions/common/common_prerequisites) solution once.
3. (CfCT only) Deploy the [Common CfCT Setup](aws_sra_examples/solutions/common/common_cfct_setup) solution.
4. Deploy the [solutions](#solutions) you need, along with their listed prerequisites, using CloudFormation StackSets/Stacks or CfCT.

### Terraform

Follow the [SRA Terraform edition documentation](aws_sra_examples/terraform). Solutions with a Terraform version are marked in the table below.

## Solutions

All solutions require the [Common Prerequisites](aws_sra_examples/solutions/common/common_prerequisites) solution unless noted. Open each solution's page for the full list of deployed resources and parameters.

| Solution | What it deploys | Additional prerequisites | Terraform |
| :--- | :--- | :--- | :---: |
| [Account Alternate Contacts](aws_sra_examples/solutions/account/account_alternate_contacts) | Sets billing, operations, and security alternate contacts on all accounts in the organization. | | |
| [AMI Bakery](aws_sra_examples/solutions/ami_bakery/ami_bakery_org) | CodePipeline-driven EC2 Image Builder pipelines that build hardened AMIs (Amazon Linux 2023 STIG, Ubuntu Pro 20.04 CIS Level 1, Windows Server 2022 STIG). | | |
| [Bedrock](aws_sra_examples/solutions/genai/bedrock_org) | Security controls for Amazon Bedrock (AWS Config rules, CloudWatch metric filters, and alarms) across accounts and Regions. Runs in dry-run mode by default (`pDryRun`). | | |
| [Bedrock Guardrails](aws_sra_examples/solutions/genai/bedrock_guardrails) | Amazon Bedrock guardrails (content, denied-topic, and word filters) across accounts and Regions. Runs in dry-run mode by default (`pDryRun`). | | |
| [CloudTrail](aws_sra_examples/solutions/cloudtrail/cloudtrail_org) | Organization trail. Defaults to data events only (S3 and Lambda) to avoid duplicating the Control Tower trail; set `pEnableDataEventsOnly` to `false` to also log management events (for example, when the Control Tower CloudTrail integration is not enabled). | | ✓ |
| [Config Management Account](aws_sra_examples/solutions/config/config_management_account) | AWS Config in the management account, which Control Tower does not configure. | AWS Control Tower | |
| [Config Organization Aggregator](aws_sra_examples/solutions/config/config_aggregator_org) | Organization Config aggregator in a delegated administrator account. Control Tower already provides aggregators in the management and Audit accounts, so most Control Tower environments do not need this. | AWS Control Tower; [Common Register Delegated Administrator](aws_sra_examples/solutions/common/common_register_delegated_administrator) | |
| [Config Organization Conformance Pack](aws_sra_examples/solutions/config/config_conformance_pack_org) | A conformance pack deployed to all accounts and selected Regions. | [Common Register Delegated Administrator](aws_sra_examples/solutions/common/common_register_delegated_administrator); [Config Management Account](aws_sra_examples/solutions/config/config_management_account) | |
| [Config Organization](aws_sra_examples/solutions/config/config_org) | AWS Config in all accounts and governed Regions, plus an organization aggregator in a delegated administrator account. **Not compatible with AWS Control Tower.** | [Common Register Delegated Administrator](aws_sra_examples/solutions/common/common_register_delegated_administrator) | |
| [Detective](aws_sra_examples/solutions/detective/detective_org) | Amazon Detective with a delegated administrator, enabled for existing and future accounts. | [GuardDuty](aws_sra_examples/solutions/guardduty/guardduty_org), enabled for at least 48 hours | |
| [EC2 Default EBS Encryption](aws_sra_examples/solutions/ec2/ec2_default_ebs_encryption) | Turns on EBS encryption by default, using the AWS managed key (`aws/ebs`), in all accounts and selected Regions. | | |
| [Firewall Manager](aws_sra_examples/solutions/firewall_manager/firewall_manager_org) | Example AWS Firewall Manager security group and AWS WAF policies for all accounts. | | |
| [GuardDuty](aws_sra_examples/solutions/guardduty/guardduty_org) | Amazon GuardDuty with a delegated administrator for all accounts, with optional protection plans. | | ✓ |
| [GuardDuty Malware Protection for S3](aws_sra_examples/solutions/guardduty/guardduty_malware_protection_for_s3) | A GuardDuty Malware Protection plan for a new or existing S3 bucket. | None. Does not require Common Prerequisites. | |
| [IAM Access Analyzer](aws_sra_examples/solutions/iam/iam_access_analyzer) | An organization analyzer in a delegated administrator account and an account analyzer in each account. | [Common Register Delegated Administrator](aws_sra_examples/solutions/common/common_register_delegated_administrator) | ✓ |
| [IAM Account Password Policy](aws_sra_examples/solutions/iam/iam_password_policy) | An account password policy aligned with common compliance standards. | | ✓ |
| [Inspector](aws_sra_examples/solutions/inspector/inspector_org) | Amazon Inspector with a delegated administrator for all accounts and governed Regions. | | ✓ |
| [Macie](aws_sra_examples/solutions/macie/macie_org) | Amazon Macie with a delegated administrator for all accounts. | | ✓ |
| [Patch Manager](aws_sra_examples/solutions/patch_mgmt/patch_mgmt_org) | Systems Manager Patch Manager maintenance windows for accounts and governed Regions. Tasks default to `Scan`; set them to `Install` to apply patches. | | |
| [S3 Block Account Public Access](aws_sra_examples/solutions/s3/s3_block_account_public_access) | Account-level S3 Block Public Access on all accounts. Control Tower only sets it on the buckets it creates. | AWS Control Tower | |
| [Security Hub](aws_sra_examples/solutions/securityhub/securityhub_org) | AWS Security Hub with a delegated administrator for all accounts and governed Regions, with selected standards. Standards are enabled only in Regions where an AWS Config recorder is running. | AWS Config in all accounts and Regions; [Config Management Account](aws_sra_examples/solutions/config/config_management_account) if using Control Tower | ✓ |
| [Security Lake](aws_sra_examples/solutions/security_lake/security_lake_org) | Amazon Security Lake with a delegated administrator for accounts and governed Regions. | | |
| [Shield Advanced](aws_sra_examples/solutions/shield_advanced/shield_advanced) | AWS Shield Advanced for some or all existing and future accounts. | | |

## Utilities

- [`aws_sra_examples/utils/packaging_scripts/stage_solution.sh`](aws_sra_examples/utils/packaging_scripts/stage_solution.sh): packages and stages all AWS SRA solutions. See
  [Staging script details](aws_sra_examples/docs/DOWNLOAD-AND-STAGE-SOLUTIONS.md#staging-script-details).

## Repository and solution layout

Solutions are organized by AWS service. Each solution follows the same layout, for example:

```shell
aws_sra_examples/solutions/guardduty/guardduty_org
├── README.md
├── customizations_for_aws_control_tower   # CfCT manifest and parameters
│   ├── manifest.yaml
│   └── parameters
├── documentation                          # Architecture diagrams
├── lambda
│   └── src                                # Lambda function source code
│       ├── app.py
│       ├── common.py
│       ├── guardduty.py
│       └── requirements.txt
├── layer
│   └── boto3                              # Lambda layer package definition
└── templates                              # CloudFormation templates
    ├── sra-guardduty-org-main-ssm.yaml     # Entry point; reads shared values from SSM Parameter Store
    ├── sra-guardduty-org-configuration-role.yaml
    ├── sra-guardduty-org-configuration.yaml
    ├── sra-guardduty-org-delete-detector-role.yaml
    ├── sra-guardduty-org-delivery-kms-key.yaml
    └── sra-guardduty-org-delivery-s3-bucket.yaml
```

## Frequently asked questions

**How were these solutions chosen?** They are derived from common patterns that customers ask us to help deploy. We drive our roadmap from customer demand and input; if you would like to see additional services added, please [open an issue](https://github.com/aws-samples/aws-security-reference-architecture-examples/issues).

**How were these solutions created?** From multi-account security knowledge collected while working with a variety of AWS customers.

**Who is the audience?** Security professionals looking for illustrative examples of deploying security patterns in AWS. Use the code as a starting point and tailor it to your needs.

**Why are most Lambda functions packaged separately instead of inline in the templates?** Packaging lets the solutions pin their dependencies and ship a current boto3 layer, as recommended in the
[Lambda best practices](https://docs.aws.amazon.com/lambda/latest/dg/best-practices.html), instead of relying on the SDK version bundled with the [Lambda runtime](https://docs.aws.amazon.com/lambda/latest/dg/lambda-runtimes.html). Small
helper functions that need no extra dependencies (for example, custom resources) are defined inline.

**How do I report an issue or suggest an improvement?** [Open a GitHub issue](https://github.com/aws-samples/aws-security-reference-architecture-examples/issues) or submit a pull request.

## License summary

The documentation is made available under the Creative Commons Attribution-ShareAlike 4.0 International License. See the LICENSE file.

The sample code within this documentation is made available under the MIT-0 license. See the LICENSE-SAMPLECODE file.

Some of the configured developer dependencies are subject to copyleft licenses. Review these as needed for your use.
