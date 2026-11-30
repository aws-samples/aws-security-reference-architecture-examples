"""Unit tests for handling the NOT_READY_FOR_UPDATES window on freshly enabled Security Hub (#414).

No AWS calls are made: the Security Hub client is a fake, and `sleep` is replaced by a counter.
"""

from __future__ import annotations

import sys
from pathlib import Path
from types import ModuleType, SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from lambda_module import load_lambda_module  # noqa: E402

SRC = "aws_sra_examples/solutions/securityhub/securityhub_org/lambda/src"
NOT_READY_MESSAGE = (
    "The request was rejected because an invalid or out-of-range value was supplied for an input parameter. "
    "StandardsSubscription(s) has StandardsControlsUpdatable: NOT_READY_FOR_UPDATES, please try later"
)


@pytest.fixture
def securityhub(monkeypatch: pytest.MonkeyPatch) -> ModuleType:
    module = load_lambda_module(SRC, "securityhub", "sra_securityhub_org_standards")
    module.sleeps = []
    monkeypatch.setattr(module, "sleep", module.sleeps.append)
    return module


class InvalidInputException(Exception):
    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.response = {"Error": {"Code": "InvalidInputException", "Message": message}}


class FakeSecurityHub:
    """batch_disable_standards fake raising the exceptions returned by `errors`, one per call."""

    exceptions = SimpleNamespace(InvalidInputException=InvalidInputException)

    def __init__(self, errors: list) -> None:
        self.errors = errors
        self.calls: list = []

    def batch_disable_standards(self, StandardsSubscriptionArns: list) -> dict:  # noqa: N803
        self.calls.append(StandardsSubscriptionArns)
        if len(self.calls) <= len(self.errors) and self.errors[len(self.calls) - 1] is not None:
            raise self.errors[len(self.calls) - 1]
        return {"StandardsSubscriptions": []}


def subscription(status: str = "READY", updatable: str | None = None) -> dict:
    item = {"StandardsArn": "arn:aws:securityhub:::standards/x", "StandardsSubscriptionArn": "arn:sub/x", "StandardsStatus": status}
    if updatable is not None:
        item["StandardsControlsUpdatable"] = updatable
    return item


def test_ready_but_not_updatable_is_not_ready(securityhub: ModuleType) -> None:
    """The #414 failure: StandardsStatus turns READY while controls are still NOT_READY_FOR_UPDATES."""
    subscriptions = [subscription("READY", "READY_FOR_UPDATES"), subscription("READY", "NOT_READY_FOR_UPDATES")]
    assert securityhub.all_standards_in_status(subscriptions, "READY", FakeSecurityHub([])) is False


def test_ready_and_updatable_is_ready(securityhub: ModuleType) -> None:
    subscriptions = [subscription("READY", "READY_FOR_UPDATES"), subscription("READY", None)]  # field absent on older responses
    assert securityhub.all_standards_in_status(subscriptions, "READY", FakeSecurityHub([])) is True


def test_real_api_ready_value_passes_the_gate(securityhub: ModuleType) -> None:
    """READY_FOR_UPDATES is the value the API returns once updatable (botocore enum: READY_FOR_UPDATES | NOT_READY_FOR_UPDATES)."""
    assert securityhub.all_standards_in_status([subscription("READY", "READY_FOR_UPDATES")], "READY", FakeSecurityHub([])) is True


def test_updatable_only_gates_the_ready_wait(securityhub: ModuleType) -> None:
    subscriptions = [subscription("DELETING", "NOT_READY_FOR_UPDATES")]
    assert securityhub.all_standards_in_status(subscriptions, "DELETING", FakeSecurityHub([])) is True


def test_batch_disable_retries_through_the_not_ready_window(securityhub: ModuleType) -> None:
    client = FakeSecurityHub([InvalidInputException(NOT_READY_MESSAGE), InvalidInputException(NOT_READY_MESSAGE), None])
    response = securityhub.batch_disable_standards_with_wait(client, ["arn:sub/x"])
    assert response == {"StandardsSubscriptions": []}
    assert client.calls == [["arn:sub/x"]] * 3
    assert securityhub.sleeps == [securityhub.DISABLE_STANDARDS_SLEEP_SECONDS] * 2


def test_batch_disable_raises_when_the_window_outlasts_the_retries(securityhub: ModuleType) -> None:
    client = FakeSecurityHub([InvalidInputException(NOT_READY_MESSAGE)] * 20)
    with pytest.raises(InvalidInputException, match="NOT_READY_FOR_UPDATES"):
        securityhub.batch_disable_standards_with_wait(client, ["arn:sub/x"])
    assert len(client.calls) == securityhub.DISABLE_STANDARDS_RETRIES + 1


def test_batch_disable_raises_other_invalid_input_immediately(securityhub: ModuleType) -> None:
    client = FakeSecurityHub([InvalidInputException("The subscription does not exist")])
    with pytest.raises(InvalidInputException, match="does not exist"):
        securityhub.batch_disable_standards_with_wait(client, ["arn:sub/x"])
    assert len(client.calls) == 1
    assert securityhub.sleeps == []
