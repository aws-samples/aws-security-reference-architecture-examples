"""inspector_org: an account that is not yet a member must be associated, not crash the Lambda (issue #316).

Inspector2 GetMember normally reports a non-member as ResourceNotFoundException, but it has also returned an
InternalServerException whose message says the account "is not an associated member of the current account" (#316).
"""

from __future__ import annotations

import sys
from pathlib import Path
from types import ModuleType, SimpleNamespace

import boto3
import pytest
from botocore.stub import Stubber

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from lambda_module import load_lambda_module  # noqa: E402

SRC = "aws_sra_examples/solutions/inspector/inspector_org/lambda/src"
MEMBER_ID = "222222222222"
NOT_A_MEMBER = (
    f"Failure to process account: {MEMBER_ID}, errorMessage: The request is rejected because the given account ID is not an associated member of"
    " the current account."
)


@pytest.fixture
def inspector():  # noqa: ANN201
    """The inspector_org Lambda module, loaded in isolation."""
    return load_lambda_module(SRC, "inspector", "inspector_org_inspector_lookup")


def client_and_stub() -> tuple:
    """An inspector2 client with inert credentials and its Stubber."""
    client = boto3.client("inspector2", region_name="us-east-1", aws_access_key_id="x", aws_secret_access_key="x")  # noqa: S106
    return client, Stubber(client)


@pytest.fixture
def admin_client(inspector: ModuleType, monkeypatch: pytest.MonkeyPatch) -> tuple:
    """An inspector2 client and its Stubber, handed out by the Lambda's assumed delegated-admin session."""
    client, stub = client_and_stub()
    monkeypatch.setattr(inspector.common, "assume_role", lambda *_args: SimpleNamespace(client=lambda *_a, **_k: client))
    return client, stub


def test_not_associated_member_is_reported_as_not_a_member(inspector) -> None:  # noqa: ANN001
    """The not-an-associated-member InternalServerException means not a member."""
    client, stub = client_and_stub()
    stub.add_client_error("get_member", service_error_code="InternalServerException", service_message=NOT_A_MEMBER, http_status_code=500)
    with stub:
        assert inspector.lookup_associated_accounts(client, MEMBER_ID) is False
    stub.assert_no_pending_responses()


def test_caller_associates_the_non_member(inspector, admin_client) -> None:  # noqa: ANN001
    """associate_inspector_member_accounts associates the account instead of raising (the #316 traceback)."""
    _client, stub = admin_client
    stub.add_client_error("get_member", service_error_code="InternalServerException", service_message=NOT_A_MEMBER, http_status_code=500)
    stub.add_response("associate_member", {"accountId": MEMBER_ID}, {"accountId": MEMBER_ID})
    with stub:
        inspector.associate_inspector_member_accounts("role", "333333333333", [{"AccountId": MEMBER_ID}], "us-east-1")
    stub.assert_no_pending_responses()


def test_other_internal_server_errors_still_raise(inspector) -> None:  # noqa: ANN001
    """Any other InternalServerException is still raised."""
    client, stub = client_and_stub()
    stub.add_client_error("get_member", service_error_code="InternalServerException", service_message="Something else failed", http_status_code=500)
    with stub, pytest.raises(client.exceptions.InternalServerException):
        inspector.lookup_associated_accounts(client, MEMBER_ID)


def test_resource_not_found_is_not_a_member(inspector) -> None:  # noqa: ANN001
    """The existing ResourceNotFoundException path is unchanged."""
    client, stub = client_and_stub()
    stub.add_client_error("get_member", service_error_code="ResourceNotFoundException", service_message="not found", http_status_code=404)
    with stub:
        assert inspector.lookup_associated_accounts(client, MEMBER_ID) is False


def _member(status: str) -> dict:
    return {"member": {"accountId": MEMBER_ID, "relationshipStatus": status, "delegatedAdminAccountId": "333333333333"}}


def test_enabled_member_is_a_member_and_not_reassociated(inspector) -> None:  # noqa: ANN001
    """An ENABLED member is reported as a member and AssociateMember is not called (the Stubber fails on any unexpected call)."""
    client, stub = client_and_stub()
    stub.add_response("get_member", _member("ENABLED"), {"accountId": MEMBER_ID})
    with stub:
        assert inspector.lookup_associated_accounts(client, MEMBER_ID) is True
    stub.assert_no_pending_responses()


def test_member_that_is_not_enabled_is_reassociated(inspector) -> None:  # noqa: ANN001
    """A member whose relationship is not ENABLED is still re-associated (behaviour unchanged by the fix)."""
    client, stub = client_and_stub()
    stub.add_response("get_member", _member("REMOVED"), {"accountId": MEMBER_ID})
    stub.add_response("associate_member", {"accountId": MEMBER_ID}, {"accountId": MEMBER_ID})
    with stub:
        assert inspector.lookup_associated_accounts(client, MEMBER_ID) is True
    stub.assert_no_pending_responses()


def test_disable_path_skips_a_non_member_instead_of_raising(inspector, admin_client, monkeypatch) -> None:  # noqa: ANN001
    """On delete, a non-member (for example the delegated admin itself) is skipped: no Disable or DisassociateMember call."""
    _client, stub = admin_client
    stub.add_client_error("get_member", service_error_code="InternalServerException", service_message=NOT_A_MEMBER, http_status_code=500)
    org = SimpleNamespace(list_accounts=lambda *_a, **_k: {"Accounts": [{"Id": MEMBER_ID, "Name": "member"}]})
    monkeypatch.setattr(inspector, "ORG_CLIENT", org)
    with stub:
        inspector.disable_inspector_in_associated_member_accounts("333333333333", "role", ["us-east-1"], ["EC2"])
    stub.assert_no_pending_responses()
