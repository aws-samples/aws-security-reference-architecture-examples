"""This script performs operations to enable, configure, and disable SecurityHub.

Version: 1.2

'securityhub_org' solution in the repo, https://github.com/aws-samples/aws-security-reference-architecture-examples

Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
SPDX-License-Identifier: MIT-0
"""

from __future__ import annotations

import logging
import os
from time import sleep
from typing import TYPE_CHECKING, Any, Callable, Optional

import boto3
import common
from botocore.config import Config
from botocore.exceptions import ClientError

if TYPE_CHECKING:
    from mypy_boto3_config import ConfigServiceClient
    from mypy_boto3_iam import IAMClient
    from mypy_boto3_securityhub import GetEnabledStandardsPaginator, ListMembersPaginator, ListOrganizationAdminAccountsPaginator, SecurityHubClient
    from mypy_boto3_securityhub.type_defs import BatchDisableStandardsResponseTypeDef, CreateMembersResponseTypeDef, DeleteMembersResponseTypeDef

# Setup Default Logger
LOGGER = logging.getLogger("sra")
log_level = os.environ.get("LOG_LEVEL", logging.INFO)
LOGGER.setLevel(log_level)

# Global variables
UNEXPECTED = "Unexpected!"
MAX_RETRY = 5
SLEEP_SECONDS = 10
DISABLE_STANDARDS_RETRIES = 6  # BatchDisableStandards retries while subscriptions are NOT_READY_FOR_UPDATES
DISABLE_STANDARDS_SLEEP_SECONDS = 20
BATCH_SIZE = 50  # The API model limits Security Hub CreateMembers to 50 accounts per call
SECURITY_HUB_THROTTLE_PERIOD = 0.2
BOTO3_CONFIG = Config(retries={"max_attempts": 10, "mode": "standard"})
AWS_DEFAULT_SBP_VERSION = "1.0.0"
AWS_DEFAULT_CIS_VERSION = "1.2.0"

try:
    MANAGEMENT_ACCOUNT_SESSION = boto3.Session()
except Exception:
    LOGGER.exception(UNEXPECTED)
    raise ValueError("Unexpected error executing Lambda function. Review CloudWatch logs for details.") from None


def is_admin_account_enabled(securityhub_client: SecurityHubClient, admin_account_id: str) -> bool:
    """Is admin account enabled.

    Args:
        securityhub_client: SecurityHubClient
        admin_account_id: Admin Account ID

    Returns:
        True or False
    """
    paginator: ListOrganizationAdminAccountsPaginator = securityhub_client.get_paginator("list_organization_admin_accounts")
    for page in paginator.paginate():
        for admin_account in page["AdminAccounts"]:
            if admin_account["AccountId"] == admin_account_id and admin_account["Status"] == "ENABLED":
                return True
        sleep(SECURITY_HUB_THROTTLE_PERIOD)
    return False


def process_organization_admin_account(admin_account_id: str, regions: list) -> None:  # NOSONAR  # complexipy: ignore
    """Process the delegated admin account for each region.

    Args:
        admin_account_id: Admin account ID
        regions: AWS Region List

    Raises:
        ClientError: boto3 ClientError
    """
    for region in regions:
        securityhub_client: SecurityHubClient = MANAGEMENT_ACCOUNT_SESSION.client("securityhub", region, config=BOTO3_CONFIG)

        if not is_admin_account_enabled(securityhub_client, admin_account_id):
            for _ in range(10):
                try:
                    securityhub_client.enable_organization_admin_account(AdminAccountId=admin_account_id)
                    LOGGER.info(f"Delegated admin '{admin_account_id}' enabled in {region}")
                    break
                except securityhub_client.exceptions.ResourceConflictException:
                    LOGGER.info(f"Delegated admin already enabled in {region}")
                except ClientError as error:
                    if error.response["Error"]["Code"] != "InvalidInputException":
                        raise
                    LOGGER.info(
                        f"Waiting 10 seconds before retrying the enable organization delegated admin '{admin_account_id}' enabled in {region}"
                    )
                    sleep(10)


def disable_organization_admin_account(regions: list) -> None:
    """Disable the organization admin account.

    Args:
        regions: AWS Region List
    """
    for region in regions:
        securityhub_client: SecurityHubClient = MANAGEMENT_ACCOUNT_SESSION.client("securityhub", region, config=BOTO3_CONFIG)
        paginator: ListOrganizationAdminAccountsPaginator = securityhub_client.get_paginator("list_organization_admin_accounts")
        for page in paginator.paginate():
            for admin_account in page["AdminAccounts"]:
                if admin_account["Status"] == "ENABLED":
                    response = securityhub_client.disable_organization_admin_account(AdminAccountId=admin_account["AccountId"])
                    api_call_details = {"API_Call": "securityhub:DisableOrganizationAdminAccount", "API_Response": response}
                    LOGGER.info(api_call_details)
                    LOGGER.info(f"Admin Account {admin_account['AccountId']} Disabled in {region}")
            sleep(SECURITY_HUB_THROTTLE_PERIOD)


def disable_securityhub(account_id: str, configuration_role_name: str, regions: list) -> None:
    """Disable Security Hub.

    Args:
        account_id: Account ID
        configuration_role_name: Configuration Role Name
        regions: AWS Region List
    """
    account_session = common.assume_role(configuration_role_name, "sra-disable-security-hub", account_id)

    for region in regions:
        securityhub_client: SecurityHubClient = account_session.client("securityhub", region, config=BOTO3_CONFIG)
        member_account_ids: list = get_associated_members(securityhub_client)

        if member_account_ids:
            disassociate_members_response = securityhub_client.disassociate_members(AccountIds=member_account_ids)
            api_call_details = {"API_Call": "securityhub:DisassociateMembers", "API_Response": disassociate_members_response}
            LOGGER.info(api_call_details)
            LOGGER.info(f"Member accounts disassociated in {region}")

            delete_members_response: DeleteMembersResponseTypeDef = securityhub_client.delete_members(AccountIds=member_account_ids)
            api_call_details = {"API_Call": "securityhub:DeleteMembers", "API_Response": delete_members_response}
            LOGGER.info(api_call_details)
            LOGGER.info(f"Member accounts deleted in {region}")

        try:
            disable_security_hub_response = securityhub_client.disable_security_hub()
            api_call_details = {"API_Call": "securityhub:DisableSecurityHub", "API_Response": disable_security_hub_response}
            LOGGER.info(api_call_details)
            LOGGER.info(f"SecurityHub disabled in {region}")
        except securityhub_client.exceptions.ResourceNotFoundException:
            LOGGER.info(f"SecurityHub is not enabled in {region}")


def get_associated_members(securityhub_client: SecurityHubClient) -> list:
    """Get SecurityHub members.

    Args:
        securityhub_client: SecurityHub Client

    Returns:
        account_ids

    Raises:
        ClientError: botocore Client Error
    """
    account_ids = []
    paginator: ListMembersPaginator = securityhub_client.get_paginator("list_members")

    try:
        for page in paginator.paginate(OnlyAssociated=False):
            for member in page["Members"]:
                account_ids.append(member["AccountId"])
        sleep(SECURITY_HUB_THROTTLE_PERIOD)
    except securityhub_client.exceptions.InternalException:
        LOGGER.info("No associated members")
    except ClientError as error:
        if error.response["Error"]["Code"] != "BadRequestException":
            raise
        else:
            LOGGER.info("SecurityHub is not enabled")

    return account_ids


def process_in_batches(  # noqa: CFQ002
    api_call: Callable[[list], Any],
    items: list,
    account_id: Callable[[Any], str],
    action: str,
    retries: int = MAX_RETRY,
    is_fatal: Optional[Callable[[dict], bool]] = None,
    is_done: Optional[Callable[[dict], bool]] = None,
    raise_on_unprocessed: bool = True,
) -> None:
    """Call a member API in batches of BATCH_SIZE, retrying the accounts each response reports as unprocessed.

    Args:
        api_call: calls the API with a list of items and returns its response
        items: account records or account IDs to send
        account_id: returns the account ID of an item
        action: description of the operation, used in log and error messages
        retries: number of retries per batch after the first call
        is_fatal: returns True for an UnprocessedAccounts entry that must not be retried
        is_done: returns True for an UnprocessedAccounts entry that needs no retry (for example, already a member)
        raise_on_unprocessed: raise if accounts are still unprocessed after the last retry; otherwise log a warning
    """
    for start in range(0, len(items), BATCH_SIZE):
        process_batch(api_call, items[start : start + BATCH_SIZE], account_id, action, retries, is_fatal, is_done, raise_on_unprocessed)


def process_batch(  # noqa: CFQ002
    api_call: Callable[[list], Any],
    batch: list,
    account_id: Callable[[Any], str],
    action: str,
    retries: int,
    is_fatal: Optional[Callable[[dict], bool]],
    is_done: Optional[Callable[[dict], bool]],
    raise_on_unprocessed: bool,
) -> None:
    """Call a member API for one batch, then retry only the accounts the previous response reported as unprocessed.

    The batch is retried up to `retries` times, SLEEP_SECONDS apart, and is finished as soon as a response
    reports none of its accounts (other than entries `is_done` accepts).

    Args:
        api_call: calls the API with a list of items and returns its response
        batch: up to BATCH_SIZE account records or account IDs
        account_id: returns the account ID of an item
        action: description of the operation, used in log and error messages
        retries: number of retries after the first call
        is_fatal: returns True for an UnprocessedAccounts entry that must not be retried
        is_done: returns True for an UnprocessedAccounts entry that needs no retry
        raise_on_unprocessed: raise if accounts are still unprocessed after the last retry; otherwise log a warning

    Raises:
        ValueError: an entry is fatal, or accounts are still unprocessed after the last retry and raise_on_unprocessed is True
    """
    pending = batch
    for attempt in range(retries + 1):
        unprocessed_accounts = api_call(pending).get("UnprocessedAccounts") or []
        fatal_accounts = [entry for entry in unprocessed_accounts if is_fatal and is_fatal(entry)]
        if fatal_accounts:
            LOGGER.error(f"Error while {action}: {fatal_accounts}")
            raise ValueError(f"Error while {action}: {fatal_accounts}")
        unprocessed_ids = {entry["AccountId"] for entry in unprocessed_accounts if not (is_done and is_done(entry))}
        pending = [item for item in pending if account_id(item) in unprocessed_ids]
        if not pending:
            return
        if attempt < retries:
            LOGGER.info(f"{len(pending)} unprocessed member accounts while {action}; retry {attempt + 1} of {retries} in {SLEEP_SECONDS} seconds")
            sleep(SLEEP_SECONDS)
    message = f"{len(pending)} member accounts still unprocessed after {retries} retries while {action}: {unprocessed_accounts}"
    if raise_on_unprocessed:
        LOGGER.error(message)
        raise ValueError(message)
    LOGGER.warning(message)


def create_members(security_hub_client: SecurityHubClient, accounts: list) -> None:
    """Create members.

    Args:
        security_hub_client: SecurityHubClient
        accounts: list of account details [{"AccountId": "", "Email": ""}]
    """
    process_in_batches(
        lambda account_details: security_hub_client.create_members(AccountDetails=account_details),
        accounts,
        lambda account: account["AccountId"],
        "creating Security Hub members",
    )
    LOGGER.info(f"Member accounts created: {len(accounts)}")


def enable_account_securityhub(account_id: str, regions: list, configuration_role_name: str, aws_partition: str, standards_user_input: dict) -> None:
    """Enable account SecurityHub.

    Args:
        account_id: Account ID
        regions: AWS Region List
        configuration_role_name: Configuration Role Name
        aws_partition: AWS Partition
        standards_user_input: Dictionary of standards
    """
    account_session: boto3.Session = common.assume_role(configuration_role_name, "sra-configure-security-hub", account_id)
    iam_client: IAMClient = account_session.client("iam", config=BOTO3_CONFIG)
    common.create_service_linked_role(
        "AWSServiceRoleForSecurityHub",
        "securityhub.amazonaws.com",
        "A service-linked role required for AWS Security Hub to access your resources.",
        iam_client,
    )

    for region in regions:
        standard_dict: dict = get_standard_dictionary(
            account_id,
            region,
            aws_partition,
            standards_user_input["SecurityBestPracticesVersion"],
            standards_user_input["CISVersion"],
            standards_user_input["PCIVersion"],
            standards_user_input["NISTVersion"],
        )
        securityhub_client: SecurityHubClient = account_session.client("securityhub", region, config=BOTO3_CONFIG)

        try:
            enable_security_hub_response: Any = securityhub_client.enable_security_hub(EnableDefaultStandards=False)
            api_call_details = {"API_Call": "securityhub:EnableSecurityHub", "API_Response": enable_security_hub_response}
            LOGGER.info(api_call_details)
            LOGGER.info(f"SecurityHub enabled in {account_id} {region}")
        except securityhub_client.exceptions.ResourceConflictException:
            LOGGER.info(f"SecurityHub already enabled in {account_id} {region}")

        config_client: ConfigServiceClient = account_session.client("config", region, config=BOTO3_CONFIG)
        if is_config_enabled(config_client):
            process_standards(securityhub_client, standard_dict, standards_user_input["StandardsToEnable"])


def configure_delegated_admin_securityhub(
    accounts: list,
    regions: list,
    delegated_admin_account_id: str,
    configuration_role_name: str,
    region_linking_mode: str,
    home_region: str,
    aws_partition: str,
    root_id: str,
    standards_user_input: dict,
) -> None:
    """Configure delegated admin security hub.

    Args:
        accounts: list of account details [{"AccountId": "", "Email": ""}]
        regions: AWS Region List
        delegated_admin_account_id: Delegated Admin Account ID
        configuration_role_name: Configuration Role Name
        region_linking_mode: Region Linking Mode
        home_region: Home Region
        aws_partition: AWS Partition
        standards_user_input: Dictionary of standards
    """
    process_organization_admin_account(delegated_admin_account_id, regions)
    delegated_admin_session: boto3.Session = common.assume_role(configuration_role_name, "sra-enable-security-hub", delegated_admin_account_id)

    for region in regions:
        securityhub_delegated_admin_region_client: SecurityHubClient = delegated_admin_session.client("securityhub", region, config=BOTO3_CONFIG)

        standard_dict = get_standard_dictionary(
            delegated_admin_account_id,
            region,
            aws_partition,
            AWS_DEFAULT_SBP_VERSION,
            AWS_DEFAULT_CIS_VERSION,
            standards_user_input["PCIVersion"],
            standards_user_input["NISTVersion"],
        )

        for i in range(10):
            standards_subscriptions = get_enabled_standards(securityhub_delegated_admin_region_client)
            if (
                all_standards_in_status(standards_subscriptions, "READY", securityhub_delegated_admin_region_client, require_updatable=True)
                and len(standards_subscriptions) != 0
            ):
                break
            LOGGER.info(f"Waiting 20 seconds before checking if delegated admin default standards are in READY status. {i} of 10")
            sleep(20)

        # Manually disable Security Hub default standards in Admin Account
        batch_disable_standards_response = batch_disable_standards_with_wait(
            securityhub_delegated_admin_region_client,
            [standard_dict["sbp"]["subscription_arn"], standard_dict["cis"]["subscription_arn"]],
        )
        api_call_details = {"API_Call": "securityhub:BatchDisableStandards", "API_Response": batch_disable_standards_response}
        LOGGER.info(api_call_details)
        LOGGER.info(f"SecurityHub default standards disabled in {region}")

        update_security_hub_configuration_response = securityhub_delegated_admin_region_client.update_security_hub_configuration(
            AutoEnableControls=True
        )
        api_call_details = {"API_Call": "securityhub:UpdateSecurityHubConfiguration", "API_Response": update_security_hub_configuration_response}
        LOGGER.info(api_call_details)
        LOGGER.info(f"SecurityHub configuration updated in {region}")

        create_members(securityhub_delegated_admin_region_client, accounts)

    securityhub_delegated_admin_client: SecurityHubClient = delegated_admin_session.client("securityhub", config=BOTO3_CONFIG)
    create_finding_aggregator(securityhub_delegated_admin_client, region_linking_mode, regions, home_region)

    update_organization_configuration_response = securityhub_delegated_admin_client.update_organization_configuration(
        AutoEnable=False, OrganizationConfiguration={"ConfigurationType": "CENTRAL"},
    )
    api_call_details = {"API_Call": "securityhub:UpdateOrganizationConfiguration", "API_Response": update_organization_configuration_response}
    LOGGER.info(api_call_details)
    LOGGER.info("SecurityHub organization configuration updated")

    create_configuration_policy_response = securityhub_delegated_admin_client.create_configuration_policy(
        Name="OrgWideSecurityHubPolicy", Description="Organization wide SecurityHub Configuration Policy", ConfigurationPolicy={"SecurityHub": {"ServiceEnabled": True, "EnabledStandardIdentifiers": [f"arn:aws:securityhub:{home_region}::standards/aws-foundational-security-best-practices/v/1.0.0"], "SecurityControlsConfiguration":{"DisabledSecurityControlIdentifiers": []}}}
    )

    api_call_details = {
        "API_Call": "securityhub:CreateConfigurationPolicy",
        "API_Response": create_configuration_policy_response,
    }
    LOGGER.info(api_call_details)
    LOGGER.info("SecurityHub organization configuration policy association started")

    start_configuration_policy_association_response = securityhub_delegated_admin_client.start_configuration_policy_association(
        ConfigurationPolicyIdentifier=create_configuration_policy_response["Id"], Target={"RootId": root_id}
    )

    api_call_details = {
        "API_Call": "securityhub:StartConfigurationPolicyAssociation",
        "API_Response": start_configuration_policy_association_response,
    }
    LOGGER.info(api_call_details)
    LOGGER.info("SecurityHub organization configuration policy association started")


def configure_member_account(account_id: str, configuration_role_name: str, regions: list, standards_user_input: dict, aws_partition: str) -> None:
    """Configure Member Account.

    Args:
        account_id: Account ID
        configuration_role_name: Configuration Role Name
        regions: AWS Region List
        standards_user_input: Standards user input dictionary
        aws_partition: AWS Partition
    """
    LOGGER.info(f"Configuring account {account_id}")

    account_session = common.assume_role(configuration_role_name, "sra-configure-security-hub", account_id)

    for region in regions:
        securityhub_client: SecurityHubClient = account_session.client("securityhub", region, config=BOTO3_CONFIG)
        standard_dict: dict = get_standard_dictionary(
            account_id,
            region,
            aws_partition,
            standards_user_input["SecurityBestPracticesVersion"],
            standards_user_input["CISVersion"],
            standards_user_input["PCIVersion"],
            standards_user_input["NISTVersion"],
        )
        config_client: ConfigServiceClient = account_session.client("config", region, config=BOTO3_CONFIG)
        if is_config_enabled(config_client):
            process_standards(securityhub_client, standard_dict, standards_user_input["StandardsToEnable"])


def get_standard_dictionary(
    account_id: str, region: str, aws_partition: str, sbp_version: str, cis_version: str, pci_version: str, nist_version: str
) -> dict:
    """Get Standard ARNs.

    Args:
        account_id: Account ID
        region: AWS Region
        aws_partition: AWS Partition
        sbp_version: AWS Security Best Practices Standard Version
        cis_version: CIS Standard Version
        pci_version: PCI Standard Version
        nist_version: NIST version

    Returns:
        Standard ARN Dictionary
    """
    cis_standard_arn: str = f"arn:{aws_partition}:securityhub:::ruleset/cis-aws-foundations-benchmark/v/{cis_version}"
    if cis_version != "1.2.0":
        cis_standard_arn = f"arn:{aws_partition}:securityhub:{region}::standards/cis-aws-foundations-benchmark/v/{cis_version}"

    return {
        "cis": {
            "name": "CIS AWS Foundations Benchmark Security Standard",
            "enabled": False,
            "standard_arn": cis_standard_arn,
            "subscription_arn": f"arn:{aws_partition}:securityhub:{region}:{account_id}:subscription/cis-aws-foundations-benchmark/v/{cis_version}",
        },
        "pci": {
            "name": "Payment Card Industry Data Security Standard (PCI DSS)",
            "enabled": False,
            "standard_arn": f"arn:{aws_partition}:securityhub:{region}::standards/pci-dss/v/{pci_version}",
            "subscription_arn": f"arn:{aws_partition}:securityhub:{region}:{account_id}:subscription/pci-dss/v/{pci_version}",
        },
        "nist": {
            "name": "National Institute of Standards and Technology (NIST) SP 800-53 Rev. 5",
            "enabled": False,
            "standard_arn": f"arn:{aws_partition}:securityhub:{region}::standards/nist-800-53/v/{nist_version}",
            "subscription_arn": f"arn:{aws_partition}:securityhub:{region}:{account_id}:subscription/nist-800-53/v/{nist_version}",
        },
        "sbp": {
            "name": "AWS Foundational Security Best Practices Standard",
            "enabled": False,
            "standard_arn": f"arn:{aws_partition}:securityhub:{region}::standards/aws-foundational-security-best-practices/v/{sbp_version}",
            "subscription_arn": (
                f"arn:{aws_partition}:securityhub:{region}:{account_id}:subscription/aws-foundational-security-best-practices/v/{sbp_version}"
            ),
        },
    }


def get_enabled_standards(securityhub_client: SecurityHubClient) -> list:
    """Get Enabled Standards.

    Args:
        securityhub_client: SecurityHubClient

    Returns:
        standards subscriptions list
    """
    standards_subscriptions = []
    try:
        paginator: GetEnabledStandardsPaginator = securityhub_client.get_paginator("get_enabled_standards")

        for page in paginator.paginate():
            for standards_subscription in page["StandardsSubscriptions"]:
                standards_subscriptions.append(standards_subscription)
    except securityhub_client.exceptions.InvalidAccessException:
        LOGGER.info("Security Hub is not enabled.")
    return standards_subscriptions


def batch_disable_standards_with_wait(
    securityhub_client: SecurityHubClient, standards_subscription_arns: list
) -> BatchDisableStandardsResponseTypeDef:
    """Disable standards, waiting out the NOT_READY_FOR_UPDATES window of freshly enabled subscriptions.

    When Security Hub has just been enabled, its auto-enabled default standards can report
    StandardsControlsUpdatable NOT_READY_FOR_UPDATES for several minutes, and BatchDisableStandards
    rejects them with an InvalidInputException during that window, failing fresh deployments (#414).

    Args:
        securityhub_client: Security Hub boto3 client
        standards_subscription_arns: standards subscription ARNs to disable

    Returns:
        BatchDisableStandards response

    Raises:
        InvalidInputException: for any other invalid input, or when the window outlasts the retries
    """
    attempt = 0
    while True:
        try:
            return securityhub_client.batch_disable_standards(StandardsSubscriptionArns=standards_subscription_arns)
        except securityhub_client.exceptions.InvalidInputException as error:
            attempt += 1
            if "NOT_READY_FOR_UPDATES" not in error.response["Error"]["Message"] or attempt > DISABLE_STANDARDS_RETRIES:
                raise
            LOGGER.info(
                f"Standards subscriptions are not ready for updates; retry {attempt} of {DISABLE_STANDARDS_RETRIES}"
                + f" in {DISABLE_STANDARDS_SLEEP_SECONDS} seconds"
            )
            sleep(DISABLE_STANDARDS_SLEEP_SECONDS)


def disable_then_enable_standard(securityhub_client: SecurityHubClient, standards_subscription_arn: str, standards_arn: str) -> bool:
    """Disable and then re-enable standard.

    Args:
        securityhub_client: Security Hub boto3 client
        standards_subscription_arn: Standard subscription ARN
        standards_arn: Standard ARN

    Returns:
        bool: True if no error when re-enabling standard; false if there was a problem doing so.
    """
    LOGGER.info("Entered disable_then_enable_standard function...")
    LOGGER.info(f"...disabling {standards_subscription_arn} standard")
    batch_disable_standards_with_wait(securityhub_client, [standards_subscription_arn])
    sleep(5)
    standard_enable_retry_sleep = 5
    standard_enable_retry = 0
    while standard_enable_retry < 10:
        try:
            LOGGER.info(f"...enabling {standards_subscription_arn} standard")
            securityhub_client.batch_enable_standards(
                StandardsSubscriptionRequests=[
                    {
                        "StandardsArn": standards_arn,
                    },
                ]
            )
            return True
        except securityhub_client.exceptions.InvalidInputException as error:
            standard_enable_retry = standard_enable_retry + 1
            LOGGER.error(
                f"Retry {standard_enable_retry} due to InvalidInputException "
                + f"while enabling standard: {error.response['Error']['Code']} - {error.response['Error']['Message']}"
            )
            sleep(standard_enable_retry_sleep)
    return False


def all_standards_in_status(
    standards_subscriptions: list, standards_status: str, securityhub_client: SecurityHubClient, require_updatable: bool = False
) -> bool:
    """All standards in status.

    Args:
        standards_subscriptions: list of standards subscriptions
        standards_status: standards status 'PENDING'|'READY'|'FAILED'|'DELETING'|'INCOMPLETE'
        securityhub_client: Security hub boto3 client
        require_updatable: also require StandardsControlsUpdatable READY_FOR_UPDATES. Only for wait
            loops that precede standards updates (#414): freshly enabled subscriptions report
            NOT_READY_FOR_UPDATES for several minutes, during which they are still enabled, so
            reading enablement state must leave this False.

    Returns:
        bool: True or False
    """
    for standards_subscription in standards_subscriptions:
        LOGGER.info("entered all_standards_in_status function...")
        LOGGER.info(f"standard - {standards_subscription} : {standards_subscription.get('StandardsStatus')}")
        incomplete_status_resolved = True
        if standards_subscription.get("StandardsStatus") == "INCOMPLETE":
            incomplete_status_resolved = disable_then_enable_standard(
                securityhub_client, standards_subscription.get("StandardsSubscriptionArn"), standards_subscription.get("StandardsArn")
            )
        if standards_subscription.get("StandardsStatus") != standards_status and standards_subscription.get("StandardsStatus") != "INCOMPLETE":
            return False
        if require_updatable and standards_subscription.get("StandardsControlsUpdatable") == "NOT_READY_FOR_UPDATES":
            LOGGER.info(
                f"standard - {standards_subscription.get('StandardsArn')} :"
                + f" StandardsControlsUpdatable {standards_subscription.get('StandardsControlsUpdatable')}"
            )
            return False
        if incomplete_status_resolved is False:
            return False
    return True


def get_current_enabled_standards(securityhub_client: SecurityHubClient, standard_dict: dict) -> dict:
    """Get current enabled standards.

    Args:
        securityhub_client: SecurityHubClient
        standard_dict: Standard Dictionary

    Returns:
        Standard Dictionary
    """
    standards_subscriptions = get_enabled_standards(securityhub_client)
    if all_standards_in_status(standards_subscriptions, "READY", securityhub_client):
        for item in standards_subscriptions:
            if standard_dict["sbp"]["standard_arn"] == item["StandardsArn"]:
                standard_dict["sbp"]["enabled"] = True
            if standard_dict["cis"]["standard_arn"] == item["StandardsArn"]:
                standard_dict["cis"]["enabled"] = True
            if standard_dict["pci"]["standard_arn"] == item["StandardsArn"]:
                standard_dict["pci"]["enabled"] = True
            if standard_dict["nist"]["standard_arn"] == item["StandardsArn"]:
                standard_dict["nist"]["enabled"] = True
    return standard_dict


def all_standards_ready(securityhub_client: SecurityHubClient) -> bool:
    """All Standards Ready.

    Args:
        securityhub_client: SecurityHubClient

    Returns:
        True or False
    """
    for i in range(10):
        standards_subscriptions = get_enabled_standards(securityhub_client)
        if all_standards_in_status(standards_subscriptions, "READY", securityhub_client, require_updatable=True):
            return True
        LOGGER.info(f"Waiting 20 seconds before checking if standards are in READY status. {i} of 10")
        sleep(20)
    return False


def process_standards(
    securityhub_client: SecurityHubClient,
    standard_dict: dict,
    standards_to_enable: dict,
) -> None:
    """Process Standards.

    Args:
        securityhub_client: SecurityHubClient
        standard_dict: Standard Dictionary
        standards_to_enable: Dictionary of standards to enable
    """
    standard_dict = get_current_enabled_standards(securityhub_client, standard_dict)
    for standard, status in standard_dict.items():
        process_standard(securityhub_client, standards_to_enable, status, standard)


def process_standard(securityhub_client: SecurityHubClient, standards_to_enable: dict, standard_definition: dict, standard_short_name: str) -> bool:
    """Process standard.

    Args:
        securityhub_client: SecurityHubClient
        standards_to_enable: Dictionary of standards to enable
        standard_definition: Specific Standard Information like subscription and standard ARNs
        standard_short_name: Standard short name

    Returns:
        True or False
    """
    if all_standards_ready(securityhub_client):
        try:
            if standards_to_enable[standard_short_name]:
                if not standard_definition["enabled"]:
                    response = securityhub_client.batch_enable_standards(
                        StandardsSubscriptionRequests=[{"StandardsArn": standard_definition["standard_arn"]}]
                    )
                    api_call_details = {"API_Call": "securityhub:BatchEnableStandards", "API_Response": response}
                    LOGGER.info(api_call_details)
                    LOGGER.info(f"Enabled {standard_definition['name']}")
                else:
                    LOGGER.info(f"{standard_definition['name']} is already enabled")
            else:  # Disable Standard
                if standard_definition["enabled"]:
                    LOGGER.info(f"Disabling {standard_definition['name']} in Account")
                    response = batch_disable_standards_with_wait(securityhub_client, [standard_definition["subscription_arn"]])
                    api_call_details = {"API_Call": "securityhub:BatchDisableStandards", "API_Response": response}
                    LOGGER.info(api_call_details)
                    LOGGER.info(f"Disabled {standard_definition['name']} in Account")
                else:
                    LOGGER.info(f"{standard_definition['name']} is already disabled")
        except securityhub_client.exceptions.InvalidInputException:
            LOGGER.error("InvalidInputException while enabling or disabling standard")
    return True


def create_finding_aggregator(securityhub_client: SecurityHubClient, region_linking_mode: str, regions: list, home_region: str) -> str:
    """Create Finding Aggregator.

    Args:
        securityhub_client: Security Hub Client
        region_linking_mode: Region Linking Mode
        regions: AWS Region List
        home_region: Home Region

    Returns:
        status string
    """
    regions_minus_home_region = regions.copy()
    regions_minus_home_region.remove(home_region)
    if not regions_minus_home_region:
        LOGGER.info("Region aggregator not created due to only one governed region.")
        return "Not Created"

    finding_aggregator_arns: list = []
    paginator = securityhub_client.get_paginator("list_finding_aggregators")

    try:
        for page in paginator.paginate():
            for finding_aggregator in page["FindingAggregators"]:
                finding_aggregator_arns.append(finding_aggregator["FindingAggregatorArn"])
    except securityhub_client.exceptions.InternalException:
        LOGGER.info("No existing finding aggregator")

    if finding_aggregator_arns:
        LOGGER.info("...Updating finding aggregator")
        update_finding_aggregator(securityhub_client, region_linking_mode, regions_minus_home_region, finding_aggregator_arns)
    else:
        LOGGER.info("...Creating finding aggregator")
        response = securityhub_client.create_finding_aggregator(RegionLinkingMode=region_linking_mode, Regions=regions_minus_home_region)
        api_call_details = {"API_Call": "securityhub:CreateFindingAggregator", "API_Response": response}
        LOGGER.info(api_call_details)
    return "Aggregator Created or Updated"


def update_finding_aggregator(securityhub_client: SecurityHubClient, region_linking_mode: str, regions: list, finding_aggregator_arns: list) -> None:
    """Update Finding Aggregator.

    Args:
        securityhub_client: Security Hub Client
        region_linking_mode: Region Linking Mode
        regions: AWS Region List
        finding_aggregator_arns: Finding Aggregator Arns
    """
    for finding_aggregator_arn in finding_aggregator_arns:
        response = securityhub_client.get_finding_aggregator(FindingAggregatorArn=finding_aggregator_arn)
        api_call_details = {"API_Call": "securityhub:GetFindingAggregator", "API_Response": response}
        LOGGER.info(api_call_details)

        if response["RegionLinkingMode"] != region_linking_mode or not compare_lists(regions, response["Regions"]):
            LOGGER.info(f"Update finding aggregator: {finding_aggregator_arn}")
            if region_linking_mode != "ALL_REGIONS":
                securityhub_client.update_finding_aggregator(
                    FindingAggregatorArn=finding_aggregator_arn, RegionLinkingMode=region_linking_mode, Regions=regions
                )
                api_call_details = {"API_Call": "securityhub:UpdateFindingAggregator", "API_Response": response}
                LOGGER.info(api_call_details)
            else:
                securityhub_client.update_finding_aggregator(FindingAggregatorArn=finding_aggregator_arn, RegionLinkingMode=region_linking_mode)
                api_call_details = {"API_Call": "securityhub:UpdateFindingAggregator", "API_Response": response}
                LOGGER.info(api_call_details)


def compare_lists(list1: list, list2: list) -> bool:
    """Compare 2 lists.

    Args:
        list1: List 1
        list2: List 2

    Returns:
        True or False
    """
    if len(list1) != len(list2):
        return False

    if set(list1) == set(list2):  # noqa: SIM103
        return True

    return False


def is_config_enabled(config_client: ConfigServiceClient) -> bool:
    """Check if Config is enabled.

    Args:
        config_client: ConfigServiceClient

    Returns:
        True or False
    """
    if (  # noqa: SIM103
        len(config_client.describe_configuration_recorders()["ConfigurationRecorders"]) > 0
        and config_client.describe_configuration_recorder_status()["ConfigurationRecordersStatus"][0]["recording"]
    ):
        return True
    return False
